package com.modbox.vpn.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.util.LruCache
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.model.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

object AppRepository {
    private const val MAX_AI_MESSAGES = 60
    private const val MAX_LOG_ENTRIES = 400
    private const val LOG_EMIT_INTERVAL_MS = 200L
    private val ZERO_SAMPLE = TrafficSample(0L, 0L)
    private val SENSITIVE_CONFIG_KEYS = setOf(
        "password",
        "uuid",
        "private_key",
        "private_key_passphrase",
        "pre_shared_key",
        "secret",
        "auth",
        "auth_str",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "x-api-key",
        "proxy-authorization"
    )

    private val gson: Gson = GsonBuilder().setPrettyPrinting().create()
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val initStarted = AtomicBoolean(false)
    private val initDataDeferred = CompletableDeferred<Unit>()
    @Volatile
    private var initialized = false
    lateinit var filesDir: File
        private set

    private val appsMutex = Mutex()
    @Volatile
    private var cachedInstalledApps: List<InstalledAppInfo>? = null
    private val iconCache = object : LruCache<String, Bitmap>(120) {}

    private val _profilesStore = MutableStateFlow(ProfilesStore())
    val profilesStore: StateFlow<ProfilesStore> = _profilesStore.asStateFlow()

    private val _splitTunnel = MutableStateFlow(SplitTunnelConfig())
    val splitTunnel: StateFlow<SplitTunnelConfig> = _splitTunnel.asStateFlow()

    private val _engineSettings = MutableStateFlow(EngineSettings())
    val engineSettings: StateFlow<EngineSettings> = _engineSettings.asStateFlow()

    private val _modules = MutableStateFlow(FeatureModules())
    val modules: StateFlow<FeatureModules> = _modules.asStateFlow()

    private val _updaterSettings = MutableStateFlow(UpdaterSettings())
    val updaterSettings: StateFlow<UpdaterSettings> = _updaterSettings.asStateFlow()

    private val _updateSummary = MutableStateFlow(UpdateCheckSummary())
    val updateSummary: StateFlow<UpdateCheckSummary> = _updateSummary.asStateFlow()

    private val _vpnState = MutableStateFlow(VpnState())
    val vpnState: StateFlow<VpnState> = _vpnState.asStateFlow()

    private val _trafficHistory = MutableStateFlow<List<TrafficSample>>(List(40) { TrafficSample(0, 0) })
    val trafficHistory: StateFlow<List<TrafficSample>> = _trafficHistory.asStateFlow()

    private val logLock = Any()
    private val logBuffer = ArrayDeque<LogEntry>(MAX_LOG_ENTRIES)
    private val lastLogEmitMs = AtomicLong(0L)
    private val logFlushScheduled = AtomicBoolean(false)
    @Volatile
    private var logsDirty = false
    private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
    val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()
    @Volatile
    private var logListener: ((source: String, message: String) -> Unit)? = null

    private val _aiSettings = MutableStateFlow(AiSettings())
    val aiSettings: StateFlow<AiSettings> = _aiSettings.asStateFlow()

    private val _aiMessages = MutableStateFlow<List<AiChatMessage>>(emptyList())
    val aiMessages: StateFlow<List<AiChatMessage>> = _aiMessages.asStateFlow()

    private val _lastGeneratedConfigJson = MutableStateFlow<String?>(null)
    val lastGeneratedConfigJson: StateFlow<String?> = _lastGeneratedConfigJson.asStateFlow()

    private val _presetsPayload = MutableStateFlow(com.modbox.vpn.core.PresetsRepository.bundledDefaults())
    val presetsPayload: StateFlow<PresetsPayload> = _presetsPayload.asStateFlow()

    private val _lastIpQuality = MutableStateFlow<IpQualityReport?>(null)
    val lastIpQuality: StateFlow<IpQualityReport?> = _lastIpQuality.asStateFlow()

    val ruleSetsDir: File
        get() = File(filesDir, "rule_sets").apply { mkdirs() }

    /**
     * Non-blocking initialization safe to call from Application.onCreate / MainActivity.onCreate
     * on the Main Thread (< 1ms). All disk I/O, JSON parsing, rule-set seeding, and binary probing
     * run asynchronously on Dispatchers.IO.
     */
    fun init(context: Context) {
        val appCtx = context.applicationContext
        if (!::filesDir.isInitialized) {
            filesDir = appCtx.filesDir
        }
        if (!initStarted.compareAndSet(false, true)) return
        ioScope.launch {
            try {
                initBlockingOnIo(appCtx)
            } finally {
                if (!initDataDeferred.isCompleted) {
                    initDataDeferred.complete(Unit)
                }
            }
        }
    }

    suspend fun awaitInitialized() {
        if (initialized) return
        initDataDeferred.await()
    }

    private fun initBlockingOnIo(appCtx: Context) {
        if (initialized) return
        filesDir = appCtx.filesDir
        seedBundledRuleSets(appCtx)
        _profilesStore.value = loadJson("profiles.json", ProfilesStore::class.java) ?: ProfilesStore()
        val loadedSplit = sanitizeSplitTunnel(loadJson("split_tunnel.json", SplitTunnelConfig::class.java))
        _splitTunnel.value = migrateLegacyDefaultPornBypass(loadedSplit, filesDir, ruleSetsDir)

        val engineText = readFileText("engine_settings.json")
        val rawEngObj = parseJsonObject(engineText)
        val rawEng = parseGson(engineText, EngineSettings::class.java)
        val hasBypassLan = rawEngObj.hasNonNull("bypassLan")
        val hasAllowInsecureTls = rawEngObj.hasNonNull("allowInsecureTls")
        val hasKillSwitch = rawEngObj.hasNonNull("killSwitch")
        val hasWarpChainEnabled = rawEngObj.hasNonNull("warpChainEnabled")
        val hasCleanLeakGuard = rawEngObj.hasNonNull("cleanLeakGuard")
        val hasWarpPreferIpv6 = rawEngObj.hasNonNull("warpPreferIpv6")
        val hasProtocolSniffer = rawEngObj.hasNonNull("protocolSniffer")
        val hasSniffOverrideDestination = rawEngObj.hasNonNull("sniffOverrideDestination")
        _engineSettings.value = sanitizeEngineSettings(
            loaded = rawEng,
            hasBypassLan = hasBypassLan,
            hasAllowInsecureTls = hasAllowInsecureTls,
            hasKillSwitch = hasKillSwitch,
            hasWarpChainEnabled = hasWarpChainEnabled,
            hasCleanLeakGuard = hasCleanLeakGuard,
            hasWarpPreferIpv6 = hasWarpPreferIpv6,
            hasProtocolSniffer = hasProtocolSniffer,
            hasSniffOverrideDestination = hasSniffOverrideDestination
        )
        _presetsPayload.value = com.modbox.vpn.core.PresetsRepository.loadCachedOrDefault(filesDir)

        val modText = readFileText("modules.json")
        val rawModObj = parseJsonObject(modText)
        val rawMod = parseGson(modText, FeatureModules::class.java)
        _modules.value = sanitizeModules(rawMod, rawModObj)

        val aiText = readFileText("ai_settings.json")
        val rawAiObj = parseJsonObject(aiText)
        val rawAi = parseGson(aiText, AiSettings::class.java)
        _aiSettings.value = sanitizeAiSettings(rawAi, rawAiObj)

        _aiMessages.value = sanitizeAiChatMessages(loadJson("ai_chat.json", AiChatStore::class.java))

        val updText = readFileText("updater_settings.json")
        val rawUpdObj = parseJsonObject(updText)
        val rawUpd = parseGson(updText, UpdaterSettings::class.java)
        val defaultUpd = UpdaterSettings()
        _updaterSettings.value = if (rawUpd == null) {
            defaultUpd
        } else {
            val rawUrl = if (rawUpdObj.hasNonNull("appUpdateUrl")) (rawUpd.appUpdateUrl ?: "") else ""
            val migratedUrl = if (rawUrl.isBlank() || com.modbox.vpn.core.UpdaterManager.isLegacyVpsUrl(rawUrl)) {
                defaultUpd.appUpdateUrl
            } else {
                rawUrl
            }
            val rawRepo = if (rawUpdObj.hasNonNull("appRepo")) (rawUpd.appRepo ?: "") else ""
            rawUpd.copy(
                appUpdateUrl = migratedUrl,
                appRepo = rawRepo.ifBlank { defaultUpd.appRepo }
            )
        }

        val cachedRuleSets = listCachedRuleSets()
        val loadedSummary = loadJson("updater_summary.json", UpdateCheckSummary::class.java)
            ?: UpdateCheckSummary(
                rulesetsCount = cachedRuleSets.size,
                rulesetFiles = cachedRuleSets
            )
        _updateSummary.value = loadedSummary
        initialized = true
        initDataDeferred.complete(Unit)

        // Probe native binary versions after unblocking core data state
        val detectedCoreVer = com.modbox.vpn.core.CoreBinaryManager.probeSingboxVersion(appCtx)
        _vpnState.value = _vpnState.value.copy(coreVersion = "sing-box $detectedCoreVer")
        val reconciledSummary = com.modbox.vpn.core.UpdaterManager.reconcileSummaryWithInstalled(
            summary = loadedSummary,
            coreCurrent = detectedCoreVer,
            coreSource = if (com.modbox.vpn.core.CoreBinaryManager.isUsingDynamicSingbox(appCtx)) "Dynamic" else "Bundled",
            usqueCurrent = com.modbox.vpn.core.CoreBinaryManager.probeUsqueVersion(appCtx),
            usqueSource = if (com.modbox.vpn.core.CoreBinaryManager.isUsingDynamicUsque(appCtx)) "Dynamic" else "Bundled",
            rulesetFiles = cachedRuleSets,
            supportsDynamicCores = com.modbox.vpn.core.CoreBinaryManager.supportsDynamicCoreExecution(appCtx)
        )
        _updateSummary.value = reconciledSummary
        if (reconciledSummary != loadedSummary) {
            saveJson("updater_summary.json", reconciledSummary)
        }
        addLog("APP", "ModBox VPN Android initialized (${cachedRuleSets.size} cached rule-set(s)).")
    }

    suspend fun loadInstalledApps(context: Context, forceRefresh: Boolean = false): List<InstalledAppInfo> {
        if (!forceRefresh) {
            cachedInstalledApps?.let { return it }
        }
        return appsMutex.withLock {
            if (!forceRefresh) {
                cachedInstalledApps?.let { return@withLock it }
            }
            val appCtx = context.applicationContext
            val loaded = withContext(Dispatchers.IO) {
                val pm = appCtx.packageManager
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    .asSequence()
                    .filter { it.packageName != appCtx.packageName }
                    .map { app ->
                        InstalledAppInfo(
                            packageName = app.packageName,
                            label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName),
                            isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        )
                    }
                    .sortedBy { it.label.lowercase() }
                    .toList()
            }
            cachedInstalledApps = loaded
            loaded
        }
    }

    fun getCachedAppIcon(packageName: String): Bitmap? = iconCache.get(packageName)

    suspend fun loadAppIcon(context: Context, packageName: String, sizePx: Int = 96): Bitmap? {
        iconCache.get(packageName)?.let { return it }
        val appCtx = context.applicationContext
        return withContext(Dispatchers.IO) {
            iconCache.get(packageName)?.let { return@withContext it }
            val bmp = runCatching {
                val drawable = appCtx.packageManager.getApplicationIcon(packageName)
                if (drawable is BitmapDrawable && drawable.bitmap != null) {
                    val src = drawable.bitmap
                    if (src.width <= sizePx && src.height <= sizePx) {
                        src
                    } else {
                        Bitmap.createScaledBitmap(src, sizePx, sizePx, true)
                    }
                } else {
                    val out = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
                    val canvas = Canvas(out)
                    drawable.setBounds(0, 0, sizePx, sizePx)
                    drawable.draw(canvas)
                    out
                }
            }.getOrNull()
            if (bmp != null) {
                iconCache.put(packageName, bmp)
            }
            bmp
        }
    }

    private fun seedBundledRuleSets(context: Context) {
        try {
            val assets = context.assets.list("rule_sets") ?: return
            if (assets.isEmpty()) return
            val targetDir = ruleSetsDir
            for (name in assets) {
                if (!name.endsWith(".srs")) continue
                val dst = File(targetDir, name)
                if (!dst.exists()) {
                    context.assets.open("rule_sets/$name").use { inp ->
                        dst.outputStream().use { out -> inp.copyTo(out) }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    internal fun migrateLegacyDefaultPornBypass(
        config: SplitTunnelConfig,
        baseDir: File,
        ruleSetsDirectory: File = File(baseDir, "rule_sets")
    ): SplitTunnelConfig {
        val marker = File(baseDir, ".migrated_no_default_porn")
        if (marker.exists()) return config

        val filteredWebsites = config.websites.filterNot { it.id == "default-porn-bypass" }
        val removedLegacy = filteredWebsites.size != config.websites.size
        val updatedConfig = if (removedLegacy) {
            config.copy(websites = filteredWebsites).also { migrated ->
                try {
                    baseDir.mkdirs()
                    val tmp = File(baseDir, "split_tunnel.json.tmp")
                    val dst = File(baseDir, "split_tunnel.json")
                    tmp.writeText(gson.toJson(migrated), Charsets.UTF_8)
                    if (!tmp.renameTo(dst)) {
                        dst.writeText(tmp.readText(Charsets.UTF_8), Charsets.UTF_8)
                        tmp.delete()
                    }
                } catch (_: Exception) {
                }
            }
        } else {
            config
        }

        val stillReferenced = updatedConfig.websites.any { rule ->
            val v = rule.value.trim().lowercase()
            v.contains("geosite:category-porn") || v.contains("geosite-category-porn")
        }
        if (!stillReferenced) {
            try {
                val legacySrs = File(ruleSetsDirectory, "geosite-category-porn.srs")
                if (legacySrs.exists()) {
                    legacySrs.delete()
                }
            } catch (_: Exception) {
            }
        }

        try {
            baseDir.mkdirs()
            marker.writeText("1\n", Charsets.UTF_8)
        } catch (_: Exception) {
        }
        return updatedConfig
    }

    fun listCachedRuleSets(): List<String> {
        if (!::filesDir.isInitialized) return emptyList()
        return ruleSetsDir.listFiles()
            ?.filter { it.isFile && it.name.endsWith(".srs") }
            ?.map { it.name }
            ?.sorted()
            ?: emptyList()
    }

    private fun readFileText(name: String): String? {
        if (!::filesDir.isInitialized) return null
        val file = File(filesDir, name)
        if (!file.exists()) return null
        return try {
            file.readText(Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    private fun parseJsonObject(text: String?): JsonObject? {
        if (text.isNullOrBlank()) return null
        return try {
            JsonParser.parseString(text).takeIf { it.isJsonObject }?.asJsonObject
        } catch (_: Exception) {
            null
        }
    }

    private fun <T> parseGson(text: String?, clazz: Class<T>): T? {
        if (text.isNullOrBlank()) return null
        return try {
            gson.fromJson(text, clazz)
        } catch (_: Exception) {
            null
        }
    }

    private fun JsonObject?.hasNonNull(key: String): Boolean =
        this?.has(key) == true && !this.get(key).isJsonNull

    private fun <T> loadJson(name: String, clazz: Class<T>): T? =
        parseGson(readFileText(name), clazz)

    private fun saveJson(name: String, obj: Any) {
        if (!::filesDir.isInitialized) return
        try {
            val tmp = File(filesDir, "$name.tmp")
            val dst = File(filesDir, name)
            tmp.writeText(gson.toJson(obj), Charsets.UTF_8)
            if (!tmp.renameTo(dst)) {
                dst.writeText(tmp.readText(Charsets.UTF_8), Charsets.UTF_8)
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    internal fun sanitizeModules(
        loaded: FeatureModules?,
        rawObj: JsonObject? = null
    ): FeatureModules {
        val d = FeatureModules()
        if (loaded == null) return d
        if (rawObj == null) return loaded
        return FeatureModules(
            splitTunnel = if (rawObj.hasNonNull("splitTunnel")) loaded.splitTunnel else d.splitTunnel,
            trafficGraph = if (rawObj.hasNonNull("trafficGraph")) loaded.trafficGraph else d.trafficGraph,
            liveLogs = if (rawObj.hasNonNull("liveLogs")) loaded.liveLogs else d.liveLogs,
            autoUpdater = if (rawObj.hasNonNull("autoUpdater")) loaded.autoUpdater else d.autoUpdater,
            aiAssistant = if (rawObj.hasNonNull("aiAssistant")) loaded.aiAssistant else d.aiAssistant
        )
    }

    internal fun sanitizeSplitTunnel(loaded: SplitTunnelConfig?): SplitTunnelConfig {
        val d = SplitTunnelConfig()
        if (loaded == null) return d
        @Suppress("USELESS_ELVIS")
        val mode = (loaded.mode ?: d.mode).trim().lowercase().takeIf {
            it in setOf("global", "bypass", "proxy_only")
        } ?: d.mode
        @Suppress("USELESS_ELVIS")
        val websites = (loaded.websites ?: d.websites).filterNotNull().map { w ->
            val rawAction = (w.action ?: "direct").trim().ifEmpty { "direct" }
            val normalizedAction: String
            val normalizedTarget: String?
            if (rawAction.startsWith("profile:", ignoreCase = true)) {
                normalizedAction = "profile"
                normalizedTarget = rawAction.substringAfter(':').trim().takeIf { it.isNotEmpty() }
            } else {
                normalizedAction = rawAction.lowercase()
                normalizedTarget = if (normalizedAction == "profile") {
                    w.targetProfileId?.trim()?.takeIf { it.isNotEmpty() }
                } else {
                    null
                }
            }
            WebsiteRule(
                id = (w.id ?: "").ifBlank { UUID.randomUUID().toString() },
                value = (w.value ?: "").trim(),
                matchType = (w.matchType ?: "domain_suffix").ifBlank { "domain_suffix" },
                action = normalizedAction,
                enabled = w.enabled,
                targetProfileId = normalizedTarget
            )
        }
        @Suppress("USELESS_ELVIS")
        val apps = (loaded.appPackages ?: emptyList())
            .filterNotNull()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
        return SplitTunnelConfig(mode = mode, websites = websites, appPackages = apps)
    }

    internal fun sanitizeAiSettings(
        loaded: AiSettings?,
        rawObj: JsonObject? = null
    ): AiSettings {
        val d = AiSettings()
        if (loaded == null) return d
        @Suppress("USELESS_ELVIS")
        val apiFormat = (loaded.apiFormat ?: d.apiFormat).trim().lowercase().takeIf {
            it in setOf("openai", "anthropic", "gemini")
        } ?: d.apiFormat
        val tempValid = !loaded.temperature.isNaN() && !loaded.temperature.isInfinite()
        val temperature = if (rawObj == null || rawObj.hasNonNull("temperature")) {
            if (tempValid) loaded.temperature.coerceIn(0.0, 2.0) else d.temperature
        } else {
            d.temperature
        }
        val routeViaVpn = if (rawObj == null || rawObj.hasNonNull("routeViaVpn")) {
            loaded.routeViaVpn
        } else {
            d.routeViaVpn
        }
        @Suppress("USELESS_ELVIS")
        return AiSettings(
            endpointUrl = (loaded.endpointUrl ?: "").trim(),
            apiFormat = apiFormat,
            apiKey = loaded.apiKey ?: "",
            model = (loaded.model ?: "").trim(),
            customHeadersJson = loaded.customHeadersJson ?: "",
            systemPrompt = loaded.systemPrompt ?: "",
            temperature = temperature,
            maxTokens = if (loaded.maxTokens in 64..131072) loaded.maxTokens else d.maxTokens,
            routeViaVpn = routeViaVpn
        )
    }

    internal fun sanitizeAiChatMessages(store: AiChatStore?): List<AiChatMessage> {
        if (store == null) return emptyList()
        @Suppress("USELESS_ELVIS")
        val raw = store.messages ?: return emptyList()
        return raw.filterNotNull().mapNotNull { m ->
            @Suppress("USELESS_ELVIS")
            val role = (m.role ?: "").trim().ifEmpty { return@mapNotNull null }
            @Suppress("USELESS_ELVIS")
            val calls = (m.toolCalls ?: emptyList()).filterNotNull().map { tc ->
                @Suppress("USELESS_ELVIS")
                AiToolCallRecord(
                    name = tc.name ?: "",
                    argumentsJson = (tc.argumentsJson ?: "{}").ifBlank { "{}" },
                    ok = tc.ok,
                    summary = tc.summary ?: ""
                )
            }
            @Suppress("USELESS_ELVIS")
            AiChatMessage(
                id = (m.id ?: "").ifBlank { UUID.randomUUID().toString() },
                role = role,
                content = m.content ?: "",
                toolCalls = calls,
                timestamp = if (m.timestamp > 0L) m.timestamp else System.currentTimeMillis()
            )
        }.takeLast(MAX_AI_MESSAGES)
    }

    internal fun sanitizeEngineSettings(
        loaded: EngineSettings?,
        hasBypassLan: Boolean = true,
        hasAllowInsecureTls: Boolean = true,
        hasKillSwitch: Boolean = true,
        hasWarpChainEnabled: Boolean = true,
        hasCleanLeakGuard: Boolean = true,
        hasWarpPreferIpv6: Boolean = true,
        hasProtocolSniffer: Boolean = true,
        hasSniffOverrideDestination: Boolean = true
    ): EngineSettings {
        val d = EngineSettings()
        if (loaded == null) return d
        @Suppress("USELESS_ELVIS")
        val cleanMode = (loaded.warpCleanMode ?: d.warpCleanMode).trim().lowercase().takeIf {
            it in setOf("google_ai", "google_all", "off")
        } ?: d.warpCleanMode
        @Suppress("USELESS_ELVIS")
        val gamingFastpath = (loaded.gamingUdpFastpath ?: d.gamingUdpFastpath).trim().lowercase().takeIf {
            it in setOf("off", "1hop", "direct")
        } ?: d.gamingUdpFastpath
        @Suppress("USELESS_ELVIS")
        val normalizedLang = (loaded.appLanguage ?: d.appLanguage).trim().lowercase().takeIf {
            it in setOf("auto", "en", "ar")
        } ?: d.appLanguage
        @Suppress("USELESS_ELVIS")
        return loaded.copy(
            bypassLan = if (hasBypassLan) loaded.bypassLan else d.bypassLan,
            allowInsecureTls = if (hasAllowInsecureTls) loaded.allowInsecureTls else d.allowInsecureTls,
            killSwitch = if (hasKillSwitch) loaded.killSwitch else d.killSwitch,
            dnsStrategy = (loaded.dnsStrategy ?: d.dnsStrategy).ifBlank { d.dnsStrategy },
            remoteDns = (loaded.remoteDns ?: d.remoteDns).ifBlank { d.remoteDns },
            directDns = (loaded.directDns ?: d.directDns).ifBlank { d.directDns },
            tunMtu = if (loaded.tunMtu in 1280..9000) loaded.tunMtu else d.tunMtu,
            mixedPort = if (loaded.mixedPort in 1024..65535) loaded.mixedPort else d.mixedPort,
            clashApiPort = if (loaded.clashApiPort in 1024..65535) loaded.clashApiPort else d.clashApiPort,
            lanProxyPort = if (loaded.lanProxyPort in 1024..65535) loaded.lanProxyPort else d.lanProxyPort,
            logLevel = (loaded.logLevel ?: d.logLevel).ifBlank { d.logLevel },
            theme = (loaded.theme ?: d.theme).ifBlank { d.theme },
            appLanguage = normalizedLang,
            utlsFingerprintOverride = (loaded.utlsFingerprintOverride ?: ""),
            globalDownRate = if (loaded.globalDownRate > 0.05) loaded.globalDownRate else d.globalDownRate,
            globalUpRate = if (loaded.globalUpRate > 0.05) loaded.globalUpRate else d.globalUpRate,
            globalSpeedUnit = if ((loaded.globalSpeedUnit ?: "").trim() == "MB/s") "MB/s" else "Mbps",
            warpChainEnabled = if (hasWarpChainEnabled) loaded.warpChainEnabled else d.warpChainEnabled,
            warpProfileId = (loaded.warpProfileId ?: "").trim(),
            warpCleanMode = cleanMode,
            warpCleanTargetProfileId = (loaded.warpCleanTargetProfileId ?: "").trim(),
            cleanLeakGuard = if (hasCleanLeakGuard) loaded.cleanLeakGuard else d.cleanLeakGuard,
            warpPreferIpv6 = if (hasWarpPreferIpv6) loaded.warpPreferIpv6 else d.warpPreferIpv6,
            gamingUdpFastpath = gamingFastpath,
            protocolSniffer = if (hasProtocolSniffer) loaded.protocolSniffer else d.protocolSniffer,
            sniffOverrideDestination = if (hasSniffOverrideDestination) loaded.sniffOverrideDestination else d.sniffOverrideDestination
        )
    }

    fun extractWgDns(profile: ServerProfile): String {
        val obj = parseJsonObject(profile.outboundJson) ?: return ""
        val el = obj.get("_wg_dns") ?: return ""
        if (!el.isJsonPrimitive) return ""
        return try {
            el.asString.trim()
        } catch (_: Exception) {
            ""
        }
    }

    fun isWarpMasqueProfile(profile: ServerProfile): Boolean {
        if (profile.protocol.equals("masque", ignoreCase = true)) return true
        val obj = parseJsonObject(profile.outboundJson) ?: return false
        val masqueEl = obj.get("_warp_masque") ?: return false
        if (masqueEl.isJsonPrimitive) {
            return runCatching { masqueEl.asBoolean }.getOrDefault(false)
        }
        if (masqueEl.isJsonObject) {
            val enabledEl = masqueEl.asJsonObject.get("enabled")
            if (enabledEl != null && enabledEl.isJsonPrimitive) {
                return runCatching { enabledEl.asBoolean }.getOrDefault(true)
            }
            return true
        }
        return false
    }

    fun isWarpProfile(profile: ServerProfile): Boolean {
        if (isWarpMasqueProfile(profile)) return true
        val obj = parseJsonObject(profile.outboundJson)
        if (obj != null) {
            val warpFlag = obj.get("_warp")
            if (warpFlag != null && warpFlag.isJsonPrimitive) {
                val isTrue = try {
                    warpFlag.asBoolean
                } catch (_: Exception) {
                    false
                }
                if (isTrue) return true
            }
        }
        val proto = profile.protocol.trim().lowercase().ifEmpty {
            obj?.get("type")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase() ?: ""
        }
        return proto == "wireguard" && profile.name.contains("warp", ignoreCase = true)
    }

    fun findWarpProfiles(): List<ServerProfile> =
        findWarpProfiles(_profilesStore.value.profiles)

    fun findWarpProfiles(profiles: List<ServerProfile>): List<ServerProfile> =
        profiles.filter { isWarpProfile(it) }

    fun resolveWarpProfile(
        engine: EngineSettings = _engineSettings.value,
        profiles: List<ServerProfile> = _profilesStore.value.profiles
    ): ServerProfile? {
        val wantedId = engine.warpProfileId.trim()
        if (wantedId.isNotEmpty()) {
            profiles.firstOrNull { it.id == wantedId }?.let { return it }
        }
        return findWarpProfiles(profiles).firstOrNull()
    }

    fun extractDetourProfileId(profile: ServerProfile): String {
        val obj = parseJsonObject(profile.outboundJson) ?: return ""
        val chainObj = obj.get("_chain")?.takeIf { it.isJsonObject }?.asJsonObject ?: return ""
        val detourEl = chainObj.get("detour_profile_id") ?: return ""
        if (!detourEl.isJsonPrimitive) return ""
        return try {
            detourEl.asString.trim()
        } catch (_: Exception) {
            ""
        }
    }

    fun getSelectedProfile(): ServerProfile? {
        val store = _profilesStore.value
        return store.profiles.firstOrNull { it.id == store.selectedId }
            ?: store.profiles.firstOrNull()
    }

    fun getProfileById(id: String): ServerProfile? =
        _profilesStore.value.profiles.firstOrNull { it.id == id }

    fun selectProfile(id: String) {
        val cur = _profilesStore.value
        if (cur.profiles.none { it.id == id }) return
        val updated = cur.copy(selectedId = id)
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
    }

    fun addProfiles(newProfiles: List<ServerProfile>, replaceSubId: String? = null): Int {
        if (newProfiles.isEmpty() && replaceSubId == null) return 0
        val cur = _profilesStore.value
        val kept = if (replaceSubId != null) {
            cur.profiles.filter { it.subscriptionId != replaceSubId }
        } else {
            cur.profiles
        }
        val merged = kept + newProfiles
        val selected = cur.selectedId?.takeIf { id -> merged.any { it.id == id } }
            ?: merged.firstOrNull()?.id
        val updated = cur.copy(selectedId = selected, profiles = merged)
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
        return newProfiles.size
    }

    fun upsertProfile(profile: ServerProfile) {
        val cur = _profilesStore.value
        val idx = cur.profiles.indexOfFirst { it.id == profile.id }
        val updatedList = if (idx >= 0) {
            cur.profiles.toMutableList().also { it[idx] = profile }
        } else {
            cur.profiles + profile
        }
        val selected = cur.selectedId?.takeIf { id -> updatedList.any { it.id == id } } ?: profile.id
        val updated = cur.copy(selectedId = selected, profiles = updatedList)
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
    }

    fun deleteProfile(id: String) {
        val cur = _profilesStore.value
        val remaining = cur.profiles.filterNot { it.id == id }
        val selected = if (cur.selectedId == id) remaining.firstOrNull()?.id else cur.selectedId
        val updated = cur.copy(selectedId = selected, profiles = remaining)
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
        if (_engineSettings.value.warpProfileId == id) {
            val updatedEng = _engineSettings.value.copy(warpProfileId = "")
            _engineSettings.value = updatedEng
            saveJson("engine_settings.json", updatedEng)
        }
    }

    fun updateProfileLatencies(results: Map<String, Int?>) {
        val cur = _profilesStore.value
        val updatedProfiles = cur.profiles.map { p ->
            if (results.containsKey(p.id)) p.copy(latencyMs = results[p.id]) else p
        }
        val updated = cur.copy(profiles = updatedProfiles)
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
    }

    fun saveSubscription(sub: SubscriptionItem) {
        val cur = _profilesStore.value
        val others = cur.subscriptions.filterNot { it.id == sub.id }
        val updated = cur.copy(subscriptions = others + sub)
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
    }

    fun deleteSubscription(id: String) {
        val cur = _profilesStore.value
        val remainingSubs = cur.subscriptions.filterNot { it.id == id }
        val remainingProfiles = cur.profiles.filterNot { it.subscriptionId == id }
        val selected = cur.selectedId?.takeIf { s -> remainingProfiles.any { it.id == s } }
            ?: remainingProfiles.firstOrNull()?.id
        val updated = cur.copy(
            selectedId = selected,
            profiles = remainingProfiles,
            subscriptions = remainingSubs
        )
        _profilesStore.value = updated
        saveJson("profiles.json", updated)
    }

    fun updateSplitTunnel(transform: (SplitTunnelConfig) -> SplitTunnelConfig) {
        val updated = sanitizeSplitTunnel(transform(_splitTunnel.value))
        _splitTunnel.value = updated
        saveJson("split_tunnel.json", updated)
    }

    fun updateEngineSettings(transform: (EngineSettings) -> EngineSettings) {
        val updated = sanitizeEngineSettings(transform(_engineSettings.value))
        _engineSettings.value = updated
        saveJson("engine_settings.json", updated)
    }

    fun resetEngineDefaults() {
        val theme = _engineSettings.value.theme
        val lang = _engineSettings.value.appLanguage
        val updated = EngineSettings(theme = theme, appLanguage = lang)
        _engineSettings.value = updated
        saveJson("engine_settings.json", updated)
    }

    fun updateModules(transform: (FeatureModules) -> FeatureModules) {
        val updated = transform(_modules.value)
        _modules.value = updated
        saveJson("modules.json", updated)
    }

    fun updateUpdaterSettings(transform: (UpdaterSettings) -> UpdaterSettings) {
        val updated = transform(_updaterSettings.value)
        _updaterSettings.value = updated
        saveJson("updater_settings.json", updated)
    }

    fun saveUpdateSummary(summary: UpdateCheckSummary) {
        _updateSummary.value = summary
        saveJson("updater_summary.json", summary)
    }

    fun updateVpnState(transform: (VpnState) -> VpnState) {
        _vpnState.value = transform(_vpnState.value)
    }

    fun pushTrafficSample(upBps: Long, downBps: Long) {
        val sample = if (upBps == 0L && downBps == 0L) ZERO_SAMPLE else TrafficSample(upBps, downBps)
        val cur = _trafficHistory.value
        val list = ArrayList<TrafficSample>(40)
        val start = if (cur.size >= 40) 1 else 0
        for (i in start until cur.size) {
            list.add(cur[i])
        }
        list.add(sample)
        _trafficHistory.value = list
    }

    fun resetTrafficHistory() {
        _trafficHistory.value = List(40) { ZERO_SAMPLE }
    }

    fun addLog(source: String, message: String) {
        val clean = message.trim()
        if (clean.isEmpty()) return
        val entry = LogEntry(source = source, message = clean)
        var immediateSnapshot: List<LogEntry>? = null
        val now = System.currentTimeMillis()
        synchronized(logLock) {
            if (logBuffer.size >= MAX_LOG_ENTRIES) {
                logBuffer.removeFirst()
            }
            logBuffer.addLast(entry)
            if (now - lastLogEmitMs.get() >= LOG_EMIT_INTERVAL_MS && !logFlushScheduled.get()) {
                lastLogEmitMs.set(now)
                logsDirty = false
                immediateSnapshot = logBuffer.toList()
            } else {
                logsDirty = true
            }
        }
        if (immediateSnapshot != null) {
            _logs.value = immediateSnapshot!!
        } else if (logFlushScheduled.compareAndSet(false, true)) {
            ioScope.launch {
                delay(LOG_EMIT_INTERVAL_MS)
                logFlushScheduled.set(false)
                flushLogs()
            }
        }
        runCatching { logListener?.invoke(source, clean) }
    }

    fun setLogListener(listener: ((source: String, message: String) -> Unit)?) {
        logListener = listener
    }

    fun getRecentLogsSnapshot(limit: Int = 60): List<LogEntry> {
        if (limit <= 0) return emptyList()
        return synchronized(logLock) {
            val all = logBuffer.toList()
            if (all.size <= limit) all else all.takeLast(limit)
        }
    }

    fun flushLogs() {
        val snapshot = synchronized(logLock) {
            if (!logsDirty) return
            logsDirty = false
            lastLogEmitMs.set(System.currentTimeMillis())
            logBuffer.toList()
        }
        _logs.value = snapshot
    }

    fun clearLogs() {
        synchronized(logLock) {
            logBuffer.clear()
            logsDirty = false
            lastLogEmitMs.set(System.currentTimeMillis())
        }
        _logs.value = emptyList()
    }

    fun updateAiSettings(transform: (AiSettings) -> AiSettings) {
        val updated = sanitizeAiSettings(transform(_aiSettings.value))
        _aiSettings.value = updated
        saveJson("ai_settings.json", updated)
    }

    fun appendAiMessage(msg: AiChatMessage) {
        val updated = (_aiMessages.value + msg).takeLast(MAX_AI_MESSAGES)
        _aiMessages.value = updated
        saveJson("ai_chat.json", AiChatStore(messages = updated))
    }

    fun setAiMessages(msgs: List<AiChatMessage>) {
        val updated = msgs.takeLast(MAX_AI_MESSAGES)
        _aiMessages.value = updated
        saveJson("ai_chat.json", AiChatStore(messages = updated))
    }

    fun clearAiMessages() {
        _aiMessages.value = emptyList()
        saveJson("ai_chat.json", AiChatStore(messages = emptyList()))
    }

    fun setLastGeneratedConfigJson(json: String?) {
        _lastGeneratedConfigJson.value = json
    }

    suspend fun refreshPresets(): Result<PresetsPayload> {
        val dir = if (::filesDir.isInitialized) filesDir else null
        val res = com.modbox.vpn.core.PresetsRepository.fetchRemote(dir)
        res.onSuccess { payload -> _presetsPayload.value = payload }
        return res
    }

    fun toggleServicePreset(preset: ServicePreset, enable: Boolean) {
        updateSplitTunnel { cur ->
            com.modbox.vpn.core.PresetsRepository.togglePreset(preset, enable, cur)
        }
    }

    fun setLastIpQuality(report: IpQualityReport?) {
        _lastIpQuality.value = report
    }

    fun exportBackupJson(appVersion: String): String {
        return com.modbox.vpn.core.BackupManager.exportJson(
            profilesStore = _profilesStore.value,
            splitTunnel = _splitTunnel.value,
            engineSettings = _engineSettings.value,
            appVersion = appVersion
        )
    }

    fun importBackupJson(json: String): Result<com.modbox.vpn.core.RestoredBackup> {
        val parsed = com.modbox.vpn.core.BackupManager.parseAndValidate(json)
        parsed.onSuccess { restored ->
            _profilesStore.value = restored.profilesStore
            saveJson("profiles.json", restored.profilesStore)

            val cleanSplit = sanitizeSplitTunnel(restored.splitTunnel)
            _splitTunnel.value = cleanSplit
            saveJson("split_tunnel.json", cleanSplit)

            val cleanEngine = sanitizeEngineSettings(restored.engineSettings)
            _engineSettings.value = cleanEngine
            saveJson("engine_settings.json", cleanEngine)
        }
        return parsed
    }

    fun redactConfigJson(json: String): String {
        return try {
            val root = JsonParser.parseString(json)
            redactElement(root)
            gson.toJson(root)
        } catch (_: Exception) {
            json
        }
    }

    fun getRedactedLastGeneratedConfigJson(): String? =
        _lastGeneratedConfigJson.value?.let { redactConfigJson(it) }

    private fun redactElement(elem: JsonElement?) {
        when {
            elem == null || elem.isJsonNull -> return
            elem.isJsonObject -> {
                val obj = elem.asJsonObject
                for (key in obj.keySet().toList()) {
                    val value = obj.get(key)
                    if (key.lowercase() in SENSITIVE_CONFIG_KEYS && value != null && value.isJsonPrimitive) {
                        val s = try { value.asString } catch (_: Exception) { "" }
                        if (s.isNotEmpty()) {
                            obj.addProperty(key, "***REDACTED***")
                        }
                    } else {
                        redactElement(value)
                    }
                }
            }
            elem.isJsonArray -> {
                val arr: JsonArray = elem.asJsonArray
                for (i in 0 until arr.size()) {
                    redactElement(arr.get(i))
                }
            }
        }
    }
}
