package com.modbox.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.google.gson.JsonParser
import com.modbox.vpn.MainActivity
import com.modbox.vpn.R
import com.modbox.vpn.core.ConfigBuilder
import com.modbox.vpn.core.CoreBinaryManager
import com.modbox.vpn.core.CoreProcessUtils
import com.modbox.vpn.core.GlobalBandwidthRelay
import com.modbox.vpn.core.MasqueRelayManager
import com.modbox.vpn.core.RealityFailoverHelper
import com.modbox.vpn.core.RouteUtils
import com.modbox.vpn.core.SshPayloadRelay
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.ServerProfile
import hev.htproxy.TProxyService
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.URL
import java.net.URLEncoder
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class ModBoxVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.modbox.vpn.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.modbox.vpn.ACTION_DISCONNECT"
        const val ACTION_RECONNECT = "com.modbox.vpn.ACTION_RECONNECT"
        private const val CHANNEL_ID = "modbox_vpn_channel"
        private const val NOTIF_ID = 4401

        @Volatile
        private var activeGlobalRelay: GlobalBandwidthRelay? = null

        fun updateLiveGlobalCap(downRate: Double, upRate: Double, unit: String): Boolean {
            val relay = activeGlobalRelay ?: return false
            val downBps = GlobalBandwidthRelay.rateToBytesPerSec(downRate, unit)
            val upBps = GlobalBandwidthRelay.rateToBytesPerSec(upRate, unit)
            relay.updateRates(downBps, upBps)
            AppRepository.addLog("LIMITER", "Live-updated global tunnel cap to ↓$downRate / ↑$upRate $unit.")
            return true
        }

        fun isGlobalCapLive(): Boolean = activeGlobalRelay != null

        fun startConnect(context: Context) {
            val i = Intent(context, ModBoxVpnService::class.java).setAction(ACTION_CONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(i)
            } else {
                context.startService(i)
            }
        }

        fun startDisconnect(context: Context) {
            val i = Intent(context, ModBoxVpnService::class.java).setAction(ACTION_DISCONNECT)
            context.startService(i)
        }

        fun startReconnect(context: Context) {
            val i = Intent(context, ModBoxVpnService::class.java).setAction(ACTION_RECONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(i)
            } else {
                context.startService(i)
            }
        }
    }

    private val coroutineExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException) {
            AppRepository.addLog("ERROR", "VPN service coroutine error: ${throwable.javaClass.simpleName}: ${throwable.message}")
        }
    }
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + coroutineExceptionHandler)
    private val tunnelMutex = Mutex()
    private val tproxyLock = Any()
    private val tproxyRunning = AtomicBoolean(false)
    private var tunInterface: ParcelFileDescriptor? = null
    private var singboxProcess: Process? = null
    @Volatile
    private var singboxPid: Int? = null
    private var statsJob: Job? = null
    private var healthJob: Job? = null
    private var logJob: Job? = null
    private var connectJob: Job? = null
    private val sessionCounter = AtomicLong(0L)
    @Volatile
    private var activeSessionId: Long = 0L
    @Volatile
    private var failoverInProgress: Boolean = false
    @Volatile
    private var activePort: Int = 0
    @Volatile
    private var failoverActive: Boolean = false
    private var currentProfileName: String = ""
    private var sshPayloadRelay: SshPayloadRelay? = null
    private val extraSshPayloadRelays = mutableListOf<SshPayloadRelay>()
    private val activeMasqueRelays = mutableListOf<MasqueRelayManager>()
    private var globalBandwidthRelay: GlobalBandwidthRelay? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val physicalNetworks = ConcurrentHashMap<Long, Network>()
    @Volatile
    private var lastNotifContent: String = ""
    @Volatile
    private var lastNotifAtMs: Long = 0L
    private val wakeLockGuard = Any()
    private var tunnelWakeLock: PowerManager.WakeLock? = null
    @Volatile
    private var consecutiveCoreRestarts: Int = 0
    @Volatile
    private var lastCoreRestartAtMs: Long = 0L

    private fun acquireTunnelWakeLock() {
        synchronized(wakeLockGuard) {
            try {
                val existing = tunnelWakeLock
                if (existing != null && existing.isHeld) return
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
                val wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ModBoxVpn:TunnelKeepAlive").apply {
                    setReferenceCounted(false)
                }
                wl.acquire()
                tunnelWakeLock = wl
            } catch (_: Exception) {
            }
        }
    }

    private fun releaseTunnelWakeLock() {
        synchronized(wakeLockGuard) {
            try {
                val wl = tunnelWakeLock
                tunnelWakeLock = null
                if (wl != null && wl.isHeld) {
                    wl.release()
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun pickFreePort(): Int = ServerSocket(0).use { it.localPort }

    private fun startSshPayloadRelayIfNeeded(
        profile: ServerProfile,
        labelPrefix: String = ""
    ): Pair<SshPayloadRelay, Int>? {
        val obJson = JsonParser.parseString(profile.outboundJson).takeIf { it.isJsonObject }?.asJsonObject ?: return null
        if (obJson.get("type")?.takeIf { it.isJsonPrimitive }?.asString?.equals("ssh", true) != true) return null
        val px = obJson.get("_proxy")?.takeIf { it.isJsonObject }?.asJsonObject ?: return null
        val pm = px.get("mode")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase() ?: "none"
        if (pm != "payload") return null
        val useTls = px.get("tls")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
        val pHost = px.get("host")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.ifEmpty { profile.server } ?: profile.server
        val pPort = runCatching { px.get("port")?.asInt }.getOrNull()?.takeIf { it > 0 } ?: if (useTls) 443 else 80
        val primarySni = px.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""

        val hostEntries = mutableListOf<SshPayloadRelay.HostEntry>()
        val hostsArr = px.get("hosts")?.takeIf { it.isJsonArray }?.asJsonArray
        if (hostsArr != null) {
            for (elem in hostsArr) {
                when {
                    elem.isJsonObject -> {
                        val obj = elem.asJsonObject
                        val eh = obj.get("host")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                        if (eh.isNotEmpty()) {
                            val esni = obj.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""
                            val eport = runCatching { obj.get("port")?.asInt }.getOrNull()?.takeIf { it in 1..65535 } ?: 0
                            hostEntries.add(SshPayloadRelay.HostEntry(host = eh, sni = esni, port = eport))
                        }
                    }
                    elem.isJsonPrimitive -> {
                        val raw = elem.asString.trim()
                        if (raw.isNotEmpty()) {
                            hostEntries.add(SshPayloadRelay.HostEntry(host = raw, sni = primarySni, port = 0))
                        }
                    }
                }
            }
        }
        val hostDailyMb = runCatching { px.get("host_daily_mb")?.asDouble }.getOrNull()
            ?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
        val strictDailyQuota = if (px.has("strict_daily_quota") && px.get("strict_daily_quota").isJsonPrimitive) {
            runCatching { px.get("strict_daily_quota").asBoolean }.getOrDefault(hostDailyMb > 0.0)
        } else {
            hostDailyMb > 0.0
        }

        val relay = SshPayloadRelay(
            proxyHost = pHost,
            proxyPort = pPort,
            targetHost = profile.server,
            targetPort = profile.port,
            payload = px.get("payload")?.takeIf { it.isJsonPrimitive }?.asString ?: "",
            useTls = useTls,
            sni = primarySni,
            allowInsecure = px.get("allow_insecure")?.takeIf { it.isJsonPrimitive }?.asBoolean ?: true,
            onLog = { msg ->
                AppRepository.addLog("VPN", if (labelPrefix.isEmpty()) msg else "[$labelPrefix] $msg")
            },
            hosts = hostEntries,
            hostDailyMb = hostDailyMb,
            strictDailyQuota = strictDailyQuota,
            quotaFile = File(filesDir, "ssh_host_quota.json"),
            profileId = profile.id
        )
        val port = relay.start()
        return relay to port
    }

    override fun onCreate() {
        super.onCreate()
        AppRepository.init(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                connectJob?.cancel()
                serviceScope.launch {
                    stopTunnel(updateState = true)
                    stopSelf()
                }
            }
            ACTION_RECONNECT -> {
                promoteForeground(getString(R.string.vpn_notif_connecting, currentProfileName.ifBlank { "ModBox VPN" }))
                connectJob?.cancel()
                connectJob = serviceScope.launch {
                    stopTunnel(updateState = false)
                    delay(300)
                    startTunnel()
                }
            }
            else -> {
                promoteForeground(getString(R.string.vpn_notif_connecting, currentProfileName.ifBlank { "ModBox VPN" }))
                connectJob?.cancel()
                connectJob = serviceScope.launch {
                    stopTunnel(updateState = false)
                    startTunnel()
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        AppRepository.addLog("VPN", "VPN permission revoked by system.")
        connectJob?.cancel()
        serviceScope.launch {
            stopTunnel(updateState = true)
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        teardownFastOnMainThread()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        AppRepository.addLog("VPN", "App task removed; keeping VPN tunnel alive in background.")
        super.onTaskRemoved(rootIntent)
    }

    private fun teardownFastOnMainThread() {
        activeSessionId = sessionCounter.incrementAndGet()
        failoverInProgress = false
        failoverActive = false
        activePort = 0
        tproxyRunning.set(false)

        connectJob?.cancel()
        connectJob = null
        healthJob?.cancel()
        healthJob = null
        statsJob?.cancel()
        statsJob = null
        logJob?.cancel()
        logJob = null

        unregisterUnderlyingNetworkCallback()
        releaseTunnelWakeLock()

        val pfd = tunInterface
        tunInterface = null
        val proc = singboxProcess
        val trackedPid = singboxPid
        singboxProcess = null
        singboxPid = null
        val primarySsh = sshPayloadRelay
        sshPayloadRelay = null
        val extraSsh = synchronized(extraSshPayloadRelays) {
            extraSshPayloadRelays.toList().also { extraSshPayloadRelays.clear() }
        }
        val masqueRelays = synchronized(activeMasqueRelays) {
            activeMasqueRelays.toList().also { activeMasqueRelays.clear() }
        }
        val capRelay = globalBandwidthRelay
        if (activeGlobalRelay === capRelay) {
            activeGlobalRelay = null
        }
        globalBandwidthRelay = null
        lastNotifContent = ""
        lastNotifAtMs = 0L

        runCatching { proc?.destroyForcibly() }
        runCatching { pfd?.close() }

        AppRepository.updateVpnState {
            it.copy(
                phase = ConnectionPhase.DISCONNECTED,
                connectedSince = 0L,
                upSpeedBps = 0L,
                downSpeedBps = 0L,
                errorMessage = null
            )
        }
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        runCatching { ModBoxTileService.requestUpdate(this) }

        val appFilesDir = filesDir
        Thread {
            synchronized(tproxyLock) {
                runCatching {
                    if (TProxyService.TProxyIsRunning()) {
                        TProxyService.TProxyStopService()
                    }
                }
            }
            if (trackedPid != null) {
                runCatching {
                    CoreProcessUtils.killPidIfMatching(trackedPid, listOf("libsingbox.so", "/bin/sing-box"))
                }
            }
            runCatching { CoreProcessUtils.deletePidFile(CoreProcessUtils.singboxPidFile(appFilesDir)) }
            runCatching { primarySsh?.stop() }
            for (relay in extraSsh) { runCatching { relay.stop() } }
            for (relay in masqueRelays) { runCatching { relay.stop() } }
            runCatching { capRelay?.stop() }
            runCatching { CoreProcessUtils.killOrphanedCoreProcesses(appFilesDir) }
        }.apply {
            name = "modbox-fast-teardown"
            isDaemon = true
            start()
        }
    }

    private fun isValidPhysicalNetwork(cm: ConnectivityManager, network: Network?): Boolean {
        if (network == null) return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    private fun findActivePhysicalNetwork(cm: ConnectivityManager): Network? {
        val active = cm.activeNetwork
        if (isValidPhysicalNetwork(cm, active)) return active
        @Suppress("DEPRECATION")
        val all = cm.allNetworks
        var best: Network? = null
        for (net in all) {
            if (!isValidPhysicalNetwork(cm, net)) continue
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                return net
            }
            if (best == null) best = net
        }
        return best
    }

    private fun extractPhysicalDnsServers(cm: ConnectivityManager, network: Network?): List<String> {
        if (network == null) return emptyList()
        return try {
            val lp = cm.getLinkProperties(network) ?: return emptyList()
            lp.dnsServers.mapNotNull { addr ->
                if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isLinkLocalAddress) {
                    null
                } else {
                    addr.hostAddress?.substringBefore('%')?.trim()?.takeIf {
                        it.isNotEmpty() && !it.startsWith("172.19.0.")
                    }
                }
            }.distinct()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private suspend fun preResolveServerHosts(
        hosts: List<String>,
        network: Network?
    ): Map<String, List<String>> {
        if (hosts.isEmpty()) return emptyMap()
        val resolved = LinkedHashMap<String, List<String>>()
        for (host in hosts) {
            val addrs = withTimeoutOrNull(3_000L) {
                withContext(Dispatchers.IO) {
                    try {
                        if (network != null) {
                            network.getAllByName(host)
                        } else {
                            InetAddress.getAllByName(host)
                        }
                    } catch (_: Throwable) {
                        try {
                            InetAddress.getAllByName(host)
                        } catch (_: Throwable) {
                            emptyArray()
                        }
                    }
                }
            } ?: emptyArray()
            val ips = addrs.mapNotNull { addr ->
                addr.hostAddress?.substringBefore('%')?.trim()?.takeIf { it.isNotEmpty() }
            }.distinct()
            if (ips.isNotEmpty()) {
                resolved[host.trim().lowercase()] = ips
            }
        }
        return resolved
    }

    private fun pickBestTrackedPhysicalNetwork(cm: ConnectivityManager): Network? {
        var fallback: Network? = null
        val iterator = physicalNetworks.entries.iterator()
        while (iterator.hasNext()) {
            val (_, net) = iterator.next()
            if (!isValidPhysicalNetwork(cm, net)) {
                iterator.remove()
                continue
            }
            val caps = cm.getNetworkCapabilities(net)
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                return net
            }
            if (fallback == null) fallback = net
        }
        return fallback ?: findActivePhysicalNetwork(cm)
    }

    private fun registerUnderlyingNetworkCallback(initialNetwork: Network?) {
        unregisterUnderlyingNetworkCallback()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        if (initialNetwork != null && isValidPhysicalNetwork(cm, initialNetwork)) {
            physicalNetworks[initialNetwork.networkHandle] = initialNetwork
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!isValidPhysicalNetwork(cm, network)) return
                physicalNetworks[network.networkHandle] = network
                val chosen = pickBestTrackedPhysicalNetwork(cm)
                if (chosen != null) {
                    try {
                        setUnderlyingNetworks(arrayOf(chosen))
                    } catch (_: Exception) {
                    }
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                    !networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                    !networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    physicalNetworks.remove(network.networkHandle)
                    return
                }
                physicalNetworks[network.networkHandle] = network
                val chosen = pickBestTrackedPhysicalNetwork(cm)
                if (chosen != null) {
                    try {
                        setUnderlyingNetworks(arrayOf(chosen))
                    } catch (_: Exception) {
                    }
                }
            }

            override fun onLost(network: Network) {
                physicalNetworks.remove(network.networkHandle)
                val fallback = pickBestTrackedPhysicalNetwork(cm)
                try {
                    if (fallback != null) {
                        setUnderlyingNetworks(arrayOf(fallback))
                        AppRepository.addLog("NET", "Underlying physical network switched after loss.")
                    } else {
                        setUnderlyingNetworks(null)
                    }
                } catch (_: Exception) {
                }
            }
        }
        try {
            cm.registerNetworkCallback(request, cb)
            networkCallback = cb
        } catch (e: Exception) {
            AppRepository.addLog("NET", "NetworkCallback registration warning: ${e.message}")
        }
    }

    private fun unregisterUnderlyingNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        physicalNetworks.clear()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun promoteForeground(text: String) {
        val notif = buildNotification(text)
        ServiceCompat.startForeground(
            this,
            NOTIF_ID,
            notif,
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            }
        )
    }

    private suspend fun startTunnel() = tunnelMutex.withLock {
        startTunnelLocked()
    }

    private suspend fun startTunnelLocked() {
        AppRepository.awaitInitialized()
        val reaped = CoreProcessUtils.killOrphanedCoreProcesses(filesDir)
        if (reaped > 0) {
            AppRepository.addLog("VPN", "Cleaned up $reaped stale core process(es) before start.")
        }

        val profile = AppRepository.getSelectedProfile()
        if (profile == null) {
            AppRepository.addLog("ERROR", "No server profile selected. Import a server first.")
            AppRepository.updateVpnState {
                it.copy(phase = ConnectionPhase.ERROR, errorMessage = "No server selected")
            }
            stopSelf()
            return
        }
        val sessionId = sessionCounter.incrementAndGet()
        activeSessionId = sessionId
        failoverInProgress = false
        activePort = profile.port
        failoverActive = false
        currentProfileName = profile.name
        promoteForeground(getString(R.string.vpn_notif_connecting, profile.name))
        AppRepository.resetTrafficHistory()
        AppRepository.updateVpnState {
            it.copy(
                phase = ConnectionPhase.CONNECTING,
                activeProfileId = profile.id,
                activeProfileName = profile.name,
                errorMessage = null,
                upSpeedBps = 0,
                downSpeedBps = 0,
                totalUpBytes = 0,
                totalDownBytes = 0
            )
        }
        ModBoxTileService.requestUpdate(this)

        val engine = AppRepository.engineSettings.value
        val split = AppRepository.splitTunnel.value
        val clashSecret = UUID.randomUUID().toString().replace("-", "").take(16)
        val configFile = File(filesDir, "singbox_config.json")
        val cacheDb = File(filesDir, "cache.db")

        // Start optional SSH Payload / WebSocket / SSL+SNI local relay for primary profile
        var sshRelayPort: Int? = null
        try {
            startSshPayloadRelayIfNeeded(profile)?.let { (relay, port) ->
                sshPayloadRelay = relay
                sshRelayPort = port
            }
        } catch (e: Exception) {
            failAndStopLocked("SSH payload relay error: ${e.message}")
            return
        }

        // Start separate SSH Payload relays for any extra profiles needed anywhere in the chain/split graph
        val allProfiles = AppRepository.profilesStore.value.profiles
        val profilesById = allProfiles.associateBy { it.id }
        val neededExtraIds = ConfigBuilder.extractAllNeededProfileIds(profile, engine, split, allProfiles)
        val referencedSplitIds = ConfigBuilder.extractReferencedSplitProfileIds(split, profile.id)
        val extraSshRelayPorts = mutableMapOf<String, Int>()
        for (refId in neededExtraIds) {
            val extraProfile = profilesById[refId] ?: continue
            try {
                startSshPayloadRelayIfNeeded(extraProfile, labelPrefix = "Extra:${extraProfile.name}")?.let { (relay, port) ->
                    synchronized(extraSshPayloadRelays) {
                        extraSshPayloadRelays.add(relay)
                    }
                    extraSshRelayPorts[extraProfile.id] = port
                }
            } catch (e: Exception) {
                AppRepository.addLog("VPN", "SSH payload relay skipped for '${extraProfile.name}': ${e.message}")
            }
        }

        // Start native libusque.so MASQUE relays for primary or any extra WARP MASQUE profiles
        val masqueRelayPorts = mutableMapOf<String, Int>()
        val masqueCandidates = buildList {
            if (AppRepository.isWarpMasqueProfile(profile)) add(profile)
            for (refId in neededExtraIds) {
                val ep = profilesById[refId]
                if (ep != null && AppRepository.isWarpMasqueProfile(ep)) add(ep)
            }
        }.distinctBy { it.id }
        for (mp in masqueCandidates) {
            try {
                val manager = MasqueRelayManager(applicationContext, mp)
                val port = manager.start()
                synchronized(activeMasqueRelays) {
                    activeMasqueRelays.add(manager)
                }
                masqueRelayPorts[mp.id] = port
            } catch (e: Exception) {
                failAndStopLocked("WARP MASQUE relay error (${mp.name}): ${e.message}")
                return
            }
        }

        val chainSummary = ConfigBuilder.inspectChainSummary(profile, engine, split, allProfiles)
        val warpProfile = chainSummary.globalWarpProfile
        val cleanMode = engine.warpCleanMode.trim().lowercase()
        val cleanTargetId = engine.warpCleanTargetProfileId.trim()
        val cleanTargetProfile = cleanTargetId.takeIf { it.isNotEmpty() }?.let { profilesById[it] }
        val cleanTargetLabel = cleanTargetProfile?.name ?: profile.name
        if (warpProfile != null) {
            currentProfileName = "${profile.name} -> ${warpProfile.name}"
            val cleanModeDesc = when (cleanMode) {
                "google_ai" -> "google_ai (Gemini & Google AI -> $cleanTargetLabel)"
                "google_all" -> "google_all (All Google & Antigravity -> $cleanTargetLabel)"
                else -> "off (All traffic -> WARP)"
            }
            AppRepository.addLog(
                "VPN",
                "Cloudflare WARP Chain active: ${profile.name} -> ${warpProfile.name} | warpCleanMode=$cleanModeDesc"
            )
        } else {
            if (engine.warpChainEnabled) {
                AppRepository.addLog("VPN", "Global WARP Chain enabled, but no separate WARP profile found; connecting 1-hop via ${profile.name}.")
            }
            if (cleanMode in setOf("google_ai", "google_all") && cleanTargetProfile != null && cleanTargetProfile.id != profile.id) {
                val scopeLabel = if (cleanMode == "google_all") "All Google & Antigravity" else "Gemini & Google AI"
                AppRepository.addLog(
                    "VPN",
                    "Clean-Exit Guard active ($cleanMode): $scopeLabel -> ${cleanTargetProfile.name}"
                )
            }
        }
        for (warn in chainSummary.wireguardOverSshWarnings) {
            AppRepository.addLog("WARN", warn)
        }

        // Start optional Global Tunnel Speed Cap relay
        var capRelayPort: Int? = null
        var capUpstreamPort: Int? = null
        if (engine.globalSpeedCapEnabled) {
            try {
                val upPort = pickFreePort()
                val downBps = GlobalBandwidthRelay.rateToBytesPerSec(engine.globalDownRate, engine.globalSpeedUnit)
                val upBps = GlobalBandwidthRelay.rateToBytesPerSec(engine.globalUpRate, engine.globalSpeedUnit)
                val capRelay = GlobalBandwidthRelay(
                    upstreamPort = upPort,
                    downBytesPerSec = downBps,
                    upBytesPerSec = upBps,
                    onLog = { msg -> AppRepository.addLog("LIMITER", msg) }
                )
                capRelayPort = capRelay.start()
                capUpstreamPort = upPort
                globalBandwidthRelay = capRelay
                activeGlobalRelay = capRelay
            } catch (e: Exception) {
                failAndStopLocked("Global bandwidth limiter error: ${e.message}")
                return
            }
        }

        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val underlyingNetwork = cm?.let { findActivePhysicalNetwork(it) }
        val physicalDnsServers = if (cm != null && underlyingNetwork != null) {
            extractPhysicalDnsServers(cm, underlyingNetwork)
        } else {
            emptyList()
        }
        val hostsToResolve = ConfigBuilder.extractAllServerHosts(profile, engine, split, allProfiles)
        val preResolvedHosts = preResolveServerHosts(hostsToResolve, underlyingNetwork)
        if (physicalDnsServers.isNotEmpty()) {
            AppRepository.addLog("DNS", "Active physical DNS: ${physicalDnsServers.joinToString(", ")}")
        }
        if (preResolvedHosts.isNotEmpty()) {
            AppRepository.addLog("DNS", "Pre-resolved ${preResolvedHosts.size} server hostname(s) via physical network.")
        }

        val singboxBin = CoreBinaryManager.resolveSingboxBinary(applicationContext)
        if (!singboxBin.exists()) {
            failAndStopLocked("sing-box binary missing (${singboxBin.absolutePath})")
            return
        }
        val coreOrigin = if (CoreBinaryManager.isUsingDynamicSingbox(applicationContext)) "dynamic" else "bundled"
        val activeSplitNames = referencedSplitIds.mapNotNull { profilesById[it]?.name }
        val splitSuffix = if (activeSplitNames.isNotEmpty()) {
            " + ${activeSplitNames.size} split config(s): ${activeSplitNames.joinToString(", ")}"
        } else ""

        suspend fun buildAndStartSingbox(targetProfile: ServerProfile): String? {
            val configJson = try {
                ConfigBuilder.buildConfigJson(
                    profile = targetProfile,
                    engine = engine,
                    splitTunnel = split,
                    ruleSetsDir = AppRepository.ruleSetsDir,
                    cacheDbFile = cacheDb,
                    clashSecret = clashSecret,
                    sshPayloadRelayPort = sshRelayPort,
                    globalCapRelayPort = capRelayPort,
                    globalCapUpstreamPort = capUpstreamPort,
                    extraProfiles = allProfiles,
                    extraSshRelayPorts = extraSshRelayPorts,
                    masqueRelayPorts = masqueRelayPorts,
                    physicalDnsServers = physicalDnsServers,
                    preResolvedHosts = preResolvedHosts
                )
            } catch (e: Exception) {
                AppRepository.addLog("ERROR", "Config build error: ${e.message}")
                return null
            }
            configFile.writeText(configJson, Charsets.UTF_8)
            AppRepository.setLastGeneratedConfigJson(configJson)
            AppRepository.addLog(
                "VPN",
                "Generated sing-box config for ${targetProfile.name} (${targetProfile.protocol.uppercase()}:${targetProfile.port})$splitSuffix."
            )
            AppRepository.addLog("VPN", "Starting $coreOrigin sing-box binary (${singboxBin.name})...")
            return try {
                val pb = ProcessBuilder(singboxBin.absolutePath, "run", "-c", configFile.absolutePath, "-D", filesDir.absolutePath)
                    .redirectErrorStream(true)
                val proc = pb.start()
                singboxProcess = proc
                val spawnedPid = CoreProcessUtils.extractPid(proc)
                singboxPid = spawnedPid
                CoreProcessUtils.writePidFile(CoreProcessUtils.singboxPidFile(filesDir), spawnedPid)
                logJob?.cancel()
                logJob = serviceScope.launch {
                    try {
                        proc.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                            lines.forEach { line ->
                                AppRepository.addLog("CORE", line)
                            }
                        }
                    } catch (_: Exception) {
                    }
                }
                waitForClashApi(proc, engine.clashApiPort, clashSecret, timeoutMs = 10_000)
            } catch (e: Exception) {
                AppRepository.addLog("ERROR", "Failed to start sing-box: ${e.message}")
                null
            }
        }

        // Port 2053 failover is disabled (port 2053 retired from VPS).
        val fallbackProfile: ServerProfile? = null
        val connectOutcome = RealityFailoverHelper.executeWithConnectFailover(
            primary = profile,
            fallback = fallbackProfile,
            attemptConnect = { target -> buildAndStartSingbox(target) },
            verifyConnectivity = { _, _ ->
                val probeProc = singboxProcess
                probeProc != null && probeProc.isAlive && verifyOutboundConnectivity(
                    clashApiPort = engine.clashApiPort,
                    clashSecret = clashSecret,
                    mixedPort = engine.mixedPort,
                    splitMode = split.mode.lowercase()
                )
            },
            cleanupFailedAttempt = { _, _ -> stopSingboxProcessOnly() },
            onFailover = { fromPort, toPort ->
                AppRepository.addLog(
                    "VPN",
                    "Primary port $fromPort failed connectivity check; failing over to alternate port $toPort..."
                )
            }
        )
        if (!connectOutcome.connected) {
            failAndStopLocked(connectOutcome.error ?: "Tunnel started but outbound internet probe failed. Check server or network.")
            return
        }
        activePort = connectOutcome.activePort
        failoverActive = connectOutcome.failoverActive
        val version = connectOutcome.value ?: "sing-box"
        val failoverNote = if (failoverActive) " [failover port $activePort]" else ""
        AppRepository.addLog("VPN", "sing-box ready ($version) on 127.0.0.1:${engine.mixedPort}$failoverNote")
        AppRepository.updateVpnState { it.copy(coreVersion = version) }

        val warpIpv6Active = engine.warpPreferIpv6 && (AppRepository.isWarpProfile(profile) || warpProfile != null)
        val enableTunIpv6 = !engine.blockIpv6 || warpIpv6Active

        // Establish Android VpnService TUN interface
        val pfd: ParcelFileDescriptor = try {
            val builder = Builder()
                .setSession("ModBox VPN")
                .setMtu(engine.tunMtu)
                .addAddress("172.19.0.1", 30)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
            if (enableTunIpv6) {
                builder.addDnsServer("2606:4700:4700::1111")
            }
            if (underlyingNetwork != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                builder.setUnderlyingNetworks(arrayOf(underlyingNetwork))
            }

            if (!engine.killSwitch && engine.bypassLan) {
                builder.allowBypass()
            } else if (engine.killSwitch) {
                AppRepository.addLog("TUN", "Kill Switch active: blocked app-level VPN bypass.")
            }

            if (engine.bypassLan) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    fun excludeRouteSafe(addr: String, prefix: Int) {
                        try {
                            builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefix))
                        } catch (e: IllegalArgumentException) {
                            AppRepository.addLog("TUN", "Skipped unsupported excludeRoute $addr/$prefix: ${e.message}")
                        }
                    }

                    builder.addRoute("0.0.0.0", 0)
                    for ((addr, prefix) in RouteUtils.api33ExcludeIpv4Cidrs()) {
                        excludeRouteSafe(addr, prefix)
                    }
                    if (enableTunIpv6) {
                        builder.addAddress("fdfe:dcba:9876::1", 126)
                        builder.addRoute("::", 0)
                        excludeRouteSafe("fe80::", 10)
                        excludeRouteSafe("ff00::", 8)
                    }
                    AppRepository.addLog("TUN", "OS-level LAN & mDNS route bypass active (API 33+ excludeRoute).")
                } else {
                    for ((addr, prefix) in RouteUtils.apiPre33IncludeIpv4Cidrs()) {
                        builder.addRoute(addr, prefix)
                    }
                    if (enableTunIpv6) {
                        builder.addAddress("fdfe:dcba:9876::1", 126)
                        builder.addRoute("2000::", 3)
                    }
                    AppRepository.addLog("TUN", "OS-level LAN & mDNS route bypass active (split public CIDRs).")
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
                if (enableTunIpv6) {
                    builder.addAddress("fdfe:dcba:9876::1", 126)
                    builder.addRoute("::", 0)
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            // Per-app split tunneling + bulletproof self-bypass & system bypass (ADB/Settings)
            val splitMode = split.mode.lowercase()
            val selectedApps = RouteUtils.filterAppPackages(split.appPackages, packageName)
            if (splitMode == "proxy_only" && selectedApps.isNotEmpty()) {
                for (pkg in selectedApps) {
                    runCatching { builder.addAllowedApplication(pkg) }
                }
                AppRepository.addLog("VPN", "Per-app mode: Proxy Only (${selectedApps.size} app(s)).")
            } else {
                // Always exclude ModBox VPN (and its child sing-box/usque processes!) and system ADB/Settings from TUN
                runCatching { builder.addDisallowedApplication(packageName) }
                for (sysPkg in RouteUtils.SYSTEM_BYPASS_PACKAGES) {
                    runCatching { builder.addDisallowedApplication(sysPkg) }
                }
                if (splitMode == "bypass" && selectedApps.isNotEmpty()) {
                    for (pkg in selectedApps) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                    AppRepository.addLog("VPN", "Per-app mode: Bypass (${selectedApps.size} app(s) excluded).")
                }
            }

            builder.establish() ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
        } catch (e: Exception) {
            failAndStopLocked("TUN setup failed: ${e.message}")
            return
        }
        tunInterface = pfd
        registerUnderlyingNetworkCallback(underlyingNetwork)
        if (underlyingNetwork != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            try {
                setUnderlyingNetworks(arrayOf(underlyingNetwork))
            } catch (_: Exception) {
            }
        }

        // Write hev-socks5-tunnel YAML config & start native TProxyService
        try {
            val ipv6Line = if (enableTunIpv6) "\n  ipv6: 'fdfe:dcba:9876::1'" else ""
            val tproxyConf = File(filesDir, "tproxy.conf")
            tproxyConf.writeText(
                """
                tunnel:
                  mtu: ${engine.tunMtu}
                  ipv4: 172.19.0.1$ipv6Line
                socks5:
                  port: ${engine.mixedPort}
                  address: 127.0.0.1
                  udp: 'udp'
                misc:
                  task-stack-size: 81920
                  tcp-buffer-size: 65536
                  connect-timeout: 5000
                  tcp-read-write-timeout: 300000
                  udp-read-write-timeout: 60000
                  log-level: warn
                """.trimIndent(),
                Charsets.UTF_8
            )
            val started = synchronized(tproxyLock) {
                val ok = TProxyService.TProxyStartService(tproxyConf.absolutePath, pfd.fd)
                if (ok) tproxyRunning.set(true)
                ok
            }
            if (!started) {
                failAndStopLocked("hev-socks5-tunnel failed to start on TUN fd=${pfd.fd}")
                return
            }
            AppRepository.addLog("TUN", "hev-socks5-tunnel attached to TUN (MTU=${engine.tunMtu}) -> 127.0.0.1:${engine.mixedPort}")
        } catch (e: Exception) {
            failAndStopLocked("TUN bridge error: ${e.message}")
            return
        }

        // Ensure sing-box remained alive during TUN setup before marking CONNECTED
        val probeProc = singboxProcess
        if (probeProc == null || !probeProc.isAlive) {
            failAndStopLocked("sing-box exited before connectivity verification.")
            return
        }

        val now = System.currentTimeMillis()
        AppRepository.updateVpnState {
            it.copy(
                phase = ConnectionPhase.CONNECTED,
                connectedSince = now,
                errorMessage = null
            )
        }
        updateNotification(getString(R.string.vpn_notif_connected, currentProfileName), force = true)
        ModBoxTileService.requestUpdate(this)
        acquireTunnelWakeLock()
        startStatsLoop()

        // Launch session-scoped runtime stall watchdog when connected on primary port 443
        if (!failoverActive && fallbackProfile != null) {
            healthJob?.cancel()
            healthJob = serviceScope.launch {
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                RealityFailoverHelper.runStallWatchdog(
                    intervalMs = RealityFailoverHelper.DEFAULT_WATCHDOG_INTERVAL_MS,
                    failureThreshold = RealityFailoverHelper.DEFAULT_STALL_FAILURE_THRESHOLD,
                    isSessionActive = { activeSessionId == sessionId },
                    probe = {
                        val screenOn = pm?.isInteractive ?: true
                        val inDoze = pm?.isDeviceIdleMode == true
                        val hasNet = cm == null || findActivePhysicalNetwork(cm) != null
                        if (!screenOn || inDoze || !hasNet) {
                            true
                        } else {
                            verifyOutboundConnectivity(
                                clashApiPort = engine.clashApiPort,
                                clashSecret = clashSecret,
                                mixedPort = engine.mixedPort,
                                splitMode = split.mode.lowercase()
                            )
                        }
                    },
                    onStallDetected = {
                        if (activeSessionId != sessionId) {
                            true
                        } else {
                            failoverInProgress = true
                            try {
                                AppRepository.addLog(
                                    "VPN",
                                    "Runtime stall detected on port ${profile.port}; failing over to port ${fallbackProfile.port}..."
                                )
                                stopSingboxProcessOnly()
                                if (activeSessionId != sessionId) {
                                    true
                                } else {
                                    val newVer = buildAndStartSingbox(fallbackProfile)
                                    val alive = singboxProcess?.isAlive == true
                                    val ok = newVer != null && alive && verifyOutboundConnectivity(
                                        clashApiPort = engine.clashApiPort,
                                        clashSecret = clashSecret,
                                        mixedPort = engine.mixedPort,
                                        splitMode = split.mode.lowercase()
                                    )
                                    if (ok && activeSessionId == sessionId) {
                                        activePort = fallbackProfile.port
                                        failoverActive = true
                                        AppRepository.updateVpnState { it.copy(coreVersion = newVer) }
                                        AppRepository.addLog(
                                            "VPN",
                                            "Runtime failover to port ${fallbackProfile.port} succeeded."
                                        )
                                        true
                                    } else {
                                        stopSingboxProcessOnly()
                                        false
                                    }
                                }
                            } finally {
                                failoverInProgress = false
                            }
                        }
                    },
                    onFailoverFailed = {
                        if (activeSessionId == sessionId) {
                            AppRepository.addLog(
                                "WARN",
                                "Tunnel stalled on port ${profile.port} and fallback port ${fallbackProfile.port} did not respond; keeping VPN service alive."
                            )
                        }
                    }
                )
            }
        }
    }

    private suspend fun verifyOutboundConnectivity(
        clashApiPort: Int,
        clashSecret: String,
        mixedPort: Int,
        splitMode: String
    ): Boolean = withContext(Dispatchers.IO) {
        // 1. Test proxy-out directly via Clash API delay endpoint (works even in proxy_only mode)
        val encodedProbeUrl = URLEncoder.encode("http://www.gstatic.com/generate_204", "UTF-8")
        val delayResult = runCatching {
            val conn = (URL("http://127.0.0.1:$clashApiPort/proxies/proxy-out/delay?timeout=5000&url=$encodedProbeUrl")
                .openConnection() as HttpURLConnection).apply {
                connectTimeout = 5_500
                readTimeout = 5_500
                if (clashSecret.isNotBlank()) setRequestProperty("Authorization", "Bearer $clashSecret")
            }
            try {
                if (conn.responseCode == 200) {
                    val body = conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
                    val delayMs = runCatching {
                        JsonParser.parseString(body).asJsonObject.get("delay")?.asInt ?: 0
                    }.getOrDefault(0)
                    if (delayMs > 0) {
                        AppRepository.addLog("VPN", "Tunnel outbound verified (${delayMs} ms).")
                        return@runCatching true
                    }
                }
                false
            } finally {
                conn.disconnect()
            }
        }.getOrDefault(false)
        if (delayResult) return@withContext true

        if (splitMode == "proxy_only") {
            return@withContext false
        }

        // 2. Fallback: HTTP 204 probe through mixed-in proxy
        val httpProxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort))
        val urls = listOf(
            "http://connectivitycheck.gstatic.com/generate_204",
            "http://cp.cloudflare.com/generate_204"
        )
        for (probeUrl in urls) {
            val ok = runCatching {
                val conn = (URL(probeUrl).openConnection(httpProxy) as HttpURLConnection).apply {
                    connectTimeout = 5_000
                    readTimeout = 5_000
                    instanceFollowRedirects = false
                }
                try {
                    val code = conn.responseCode
                    code in 200..299
                } finally {
                    conn.disconnect()
                }
            }.getOrDefault(false)
            if (ok) {
                AppRepository.addLog("VPN", "Tunnel HTTP connectivity verified via $probeUrl.")
                return@withContext true
            }
        }
        false
    }

    private suspend fun waitForClashApi(
        proc: Process,
        port: Int,
        secret: String,
        timeoutMs: Long
    ): String? {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) return null
            try {
                val conn = (URL("http://127.0.0.1:$port/version").openConnection() as HttpURLConnection).apply {
                    connectTimeout = 500
                    readTimeout = 500
                    if (secret.isNotBlank()) setRequestProperty("Authorization", "Bearer $secret")
                }
                try {
                    if (conn.responseCode == 200) {
                        val body = conn.inputStream.bufferedReader().readText()
                        val ver = try {
                            JsonParser.parseString(body).asJsonObject.get("version")?.asString
                                ?: CoreBinaryManager.BUNDLED_SINGBOX_FALLBACK_VER
                        } catch (_: Exception) {
                            CoreBinaryManager.BUNDLED_SINGBOX_FALLBACK_VER
                        }
                        return "sing-box $ver"
                    }
                } finally {
                    conn.disconnect()
                }
            } catch (_: Exception) {
            }
            delay(200)
        }
        return null
    }

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            var lastTx = 0L
            var lastRx = 0L
            var prevUpRate = -1L
            var prevDownRate = -1L
            var first = true
            val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
            while (isActive) {
                val isInteractive = powerManager?.isInteractive ?: true
                val idle = !first && prevUpRate == 0L && prevDownRate == 0L
                delay(if (!isInteractive && idle) 2000L else 1000L)

                val proc = singboxProcess
                if (proc == null || !proc.isAlive) {
                    if (failoverInProgress) {
                        continue
                    }
                    val nowMs = System.currentTimeMillis()
                    if (nowMs - lastCoreRestartAtMs > 120_000L) {
                        consecutiveCoreRestarts = 0
                    }
                    lastCoreRestartAtMs = nowMs
                    consecutiveCoreRestarts += 1
                    if (consecutiveCoreRestarts <= 5) {
                        AppRepository.addLog(
                            "WARN",
                            "sing-box core exited unexpectedly; auto-reconnecting (attempt $consecutiveCoreRestarts/5)..."
                        )
                        delay(1500L)
                        startReconnect(this@ModBoxVpnService)
                        return@launch
                    }
                    AppRepository.addLog("ERROR", "sing-box core exited unexpectedly (max auto-restarts reached).")
                    stopTunnel(updateState = true, errorMsg = "Core exited unexpectedly")
                    stopSelf()
                    return@launch
                }
                try {
                    if (!tproxyRunning.get()) continue
                    val stats = synchronized(tproxyLock) {
                        if (tproxyRunning.get()) TProxyService.TProxyGetStats() else null
                    }
                    if (stats != null && stats.size >= 4) {
                        val txBytes = stats[1].coerceAtLeast(0L)
                        val rxBytes = stats[3].coerceAtLeast(0L)
                        val upRate = if (first) 0L else (txBytes - lastTx).coerceAtLeast(0L)
                        val downRate = if (first) 0L else (rxBytes - lastRx).coerceAtLeast(0L)
                        val bytesChanged = first || txBytes != lastTx || rxBytes != lastRx
                        val ratesChanged = first || upRate != prevUpRate || downRate != prevDownRate
                        lastTx = txBytes
                        lastRx = rxBytes
                        first = false

                        if (bytesChanged || ratesChanged) {
                            AppRepository.updateVpnState {
                                it.copy(
                                    upSpeedBps = upRate,
                                    downSpeedBps = downRate,
                                    totalUpBytes = txBytes,
                                    totalDownBytes = rxBytes
                                )
                            }
                        }
                        AppRepository.pushTrafficSample(upRate, downRate)

                        val becameActiveOrIdle = (upRate == 0L && downRate == 0L) != (prevUpRate == 0L && prevDownRate == 0L)
                        prevUpRate = upRate
                        prevDownRate = downRate

                        if (upRate > 0L || downRate > 0L || becameActiveOrIdle) {
                            val text = "$currentProfileName • ↓ ${formatRate(downRate)}  ↑ ${formatRate(upRate)}"
                            updateNotification(text, force = becameActiveOrIdle)
                        }
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    private suspend fun failAndStop(reason: String) = tunnelMutex.withLock {
        failAndStopLocked(reason)
    }

    private suspend fun failAndStopLocked(reason: String) {
        AppRepository.addLog("ERROR", reason)
        stopTunnelLocked(updateState = true, errorMsg = reason)
        stopSelf()
    }

    private suspend fun stopSingboxProcessOnly() {
        val proc = singboxProcess
        val trackedPid = singboxPid
        singboxProcess = null
        singboxPid = null
        if (proc != null) {
            try {
                proc.destroy()
                withTimeoutOrNull(1500) {
                    withContext(Dispatchers.IO) { proc.waitFor() }
                }
                if (proc.isAlive) proc.destroyForcibly()
            } catch (_: Exception) {
            }
        }
        if (trackedPid != null) {
            CoreProcessUtils.killPidIfMatching(trackedPid, listOf("libsingbox.so", "/bin/sing-box"))
        }
        CoreProcessUtils.deletePidFile(CoreProcessUtils.singboxPidFile(filesDir))
        logJob?.cancel()
        logJob = null
    }

    private suspend fun stopTunnel(updateState: Boolean, errorMsg: String? = null) = tunnelMutex.withLock {
        stopTunnelLocked(updateState, errorMsg)
    }

    private suspend fun stopTunnelLocked(updateState: Boolean, errorMsg: String? = null) {
        activeSessionId = sessionCounter.incrementAndGet()
        failoverInProgress = false
        failoverActive = false
        activePort = 0
        tproxyRunning.set(false)
        healthJob?.cancel()
        healthJob = null
        statsJob?.cancel()
        statsJob = null

        unregisterUnderlyingNetworkCallback()
        releaseTunnelWakeLock()

        synchronized(tproxyLock) {
            try {
                if (TProxyService.TProxyIsRunning()) {
                    TProxyService.TProxyStopService()
                }
            } catch (_: Exception) {
            }
        }

        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null

        val proc = singboxProcess
        val trackedPid = singboxPid
        singboxProcess = null
        singboxPid = null
        if (proc != null) {
            try {
                proc.destroy()
                withTimeoutOrNull(1500) {
                    withContext(Dispatchers.IO) { proc.waitFor() }
                }
                if (proc.isAlive) proc.destroyForcibly()
            } catch (_: Exception) {
            }
        }
        if (trackedPid != null) {
            CoreProcessUtils.killPidIfMatching(trackedPid, listOf("libsingbox.so", "/bin/sing-box"))
        }
        CoreProcessUtils.deletePidFile(CoreProcessUtils.singboxPidFile(filesDir))
        logJob?.cancel()
        logJob = null

        try {
            sshPayloadRelay?.stop()
        } catch (_: Exception) {
        }
        sshPayloadRelay = null

        val extraRelaysToStop = synchronized(extraSshPayloadRelays) {
            extraSshPayloadRelays.toList().also { extraSshPayloadRelays.clear() }
        }
        for (relay in extraRelaysToStop) {
            try {
                relay.stop()
            } catch (_: Exception) {
            }
        }

        val masqueRelaysToStop = synchronized(activeMasqueRelays) {
            activeMasqueRelays.toList().also { activeMasqueRelays.clear() }
        }
        for (relay in masqueRelaysToStop) {
            try {
                relay.stop()
            } catch (_: Exception) {
            }
        }

        if (activeGlobalRelay === globalBandwidthRelay) {
            activeGlobalRelay = null
        }
        try {
            globalBandwidthRelay?.stop()
        } catch (_: Exception) {
        }
        globalBandwidthRelay = null
        lastNotifContent = ""
        lastNotifAtMs = 0L
        CoreProcessUtils.killOrphanedCoreProcesses(filesDir)

        if (updateState) {
            AppRepository.updateVpnState {
                it.copy(
                    phase = if (errorMsg != null) ConnectionPhase.ERROR else ConnectionPhase.DISCONNECTED,
                    connectedSince = 0L,
                    upSpeedBps = 0L,
                    downSpeedBps = 0L,
                    errorMessage = errorMsg
                )
            }
            AppRepository.addLog("VPN", if (errorMsg != null) "Disconnected ($errorMsg)" else "VPN disconnected cleanly.")
            try {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (_: Exception) {
            }
            ModBoxTileService.requestUpdate(this)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_tile_label),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_tile_label)
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val disconnectIntent = PendingIntent.getService(
            this, 1,
            Intent(this, ModBoxVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle(getString(R.string.vpn_tile_label))
            .setContentText(contentText)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.vpn_action_disconnect), disconnectIntent)
            .build()
    }

    private fun updateNotification(contentText: String, force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force) {
            if (contentText == lastNotifContent) return
            if (now - lastNotifAtMs < 2000L) return
        }
        lastNotifContent = contentText
        lastNotifAtMs = now
        try {
            getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, buildNotification(contentText))
        } catch (_: Exception) {
        }
    }

    private fun formatRate(bps: Long): String = when {
        bps >= 1_048_576 -> String.format(Locale.US, "%.1f MB/s", bps / 1_048_576.0)
        bps >= 1024 -> String.format(Locale.US, "%.1f KB/s", bps / 1024.0)
        else -> String.format(Locale.US, "%d B/s", bps)
    }
}
