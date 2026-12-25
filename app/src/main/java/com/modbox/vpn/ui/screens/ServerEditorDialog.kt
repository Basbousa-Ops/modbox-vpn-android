package com.modbox.vpn.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.R
import com.modbox.vpn.core.WarpGenerator
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.ui.components.LtrBox
import com.modbox.vpn.ui.theme.ModBoxColors
import java.util.Locale
import java.util.UUID

private val prettyGson = GsonBuilder().setPrettyPrinting().create()
private val GUI_PROTOS = listOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "ssh")
private val UTLS_FINGERPRINTS = listOf("", "edge", "firefox", "safari", "ios", "chrome", "qq", "360", "android", "random", "randomized")
private val TRANSPORTS = listOf("tcp", "ws", "grpc", "http", "httpupgrade", "quic")

private data class ParsedProxyHostSpec(val host: String, val port: Int?)

private fun parseProxyHostSpec(raw: String): ParsedProxyHostSpec? {
    val s = raw.trim()
    if (s.isEmpty()) return null
    if (s.startsWith("[")) {
        val close = s.indexOf(']')
        if (close <= 1) return null
        val h = s.substring(1, close).trim()
        if (h.isEmpty()) return null
        val rest = s.substring(close + 1).trim()
        val port = if (rest.startsWith(":")) {
            val portPart = rest.substring(1).trim()
            if (portPart.isNotEmpty() && portPart.all { it.isDigit() }) {
                portPart.toIntOrNull() ?: -1
            } else -1
        } else null
        return ParsedProxyHostSpec(h, port)
    }
    val firstColon = s.indexOf(':')
    val lastColon = s.lastIndexOf(':')
    if (firstColon > 0 && firstColon == lastColon) {
        val portPart = s.substring(lastColon + 1).trim()
        if (portPart.isNotEmpty() && portPart.all { it.isDigit() }) {
            val portNum = portPart.toIntOrNull() ?: -1
            val h = s.substring(0, lastColon).trim()
            if (h.isEmpty()) return null
            return ParsedProxyHostSpec(h, portNum)
        }
    }
    return ParsedProxyHostSpec(s, null)
}

private fun formatDailyMb(value: Double): String {
    if (!value.isFinite() || value <= 0.0) return ""
    val asLong = value.toLong()
    return if (value == asLong.toDouble()) asLong.toString() else value.toString()
}

@Composable
fun ServerEditorDialog(
    initialProfile: ServerProfile?,
    allProfiles: List<ServerProfile> = emptyList(),
    isConnected: Boolean,
    onDismiss: () -> Unit,
    onSave: (ServerProfile, Boolean) -> Unit,
    onToast: (String) -> Unit
) {
    val context = LocalContext.current
    val accent = MaterialTheme.colorScheme.primary
    val initialOb = remember(initialProfile) {
        try {
            if (initialProfile != null) JsonParser.parseString(initialProfile.outboundJson).asJsonObject
            else JsonObject()
        } catch (_: Exception) {
            JsonObject()
        }
    }
    val initialProto = (initialOb.get("type")?.asString ?: initialProfile?.protocol ?: "vless").lowercase()
    val startInGui = initialProfile == null || initialProto in GUI_PROTOS

    var rawMode by remember { mutableStateOf(!startInGui) }
    var name by remember { mutableStateOf(initialProfile?.name ?: "") }
    var proto by remember { mutableStateOf(if (initialProto in GUI_PROTOS) initialProto else "vless") }
    var server by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("443") }

    // VLESS / VMess / Trojan / TUIC / SS
    var uuid by remember { mutableStateOf("") }
    var flow by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var packetEncoding by remember { mutableStateOf("") }
    var vmessSecurity by remember { mutableStateOf("auto") }
    var vmessAlterId by remember { mutableStateOf("0") }
    var vmessGlobalPadding by remember { mutableStateOf(false) }
    var vmessAuthLen by remember { mutableStateOf(false) }
    var ssMethod by remember { mutableStateOf("aes-256-gcm") }
    var ssPlugin by remember { mutableStateOf("") }
    var ssPluginOpts by remember { mutableStateOf("") }
    var ssUdpOverTcp by remember { mutableStateOf(false) }

    // Hysteria2
    var hy2Up by remember { mutableStateOf("") }
    var hy2Down by remember { mutableStateOf("") }
    var hy2ObfsType by remember { mutableStateOf("") }
    var hy2ObfsPass by remember { mutableStateOf("") }
    var hy2Ports by remember { mutableStateOf("") }
    var hy2HopInterval by remember { mutableStateOf("") }

    // TUIC
    var tuicCc by remember { mutableStateOf("bbr") }
    var tuicUdpMode by remember { mutableStateOf("native") }
    var tuicHeartbeat by remember { mutableStateOf("") }
    var tuicZeroRtt by remember { mutableStateOf(false) }

    // WireGuard
    var wgAddr by remember { mutableStateOf("10.0.0.2/32") }
    var wgMtu by remember { mutableStateOf("1400") }
    var wgReserved by remember { mutableStateOf("") }
    var wgPrivKey by remember { mutableStateOf("") }
    var wgPubKey by remember { mutableStateOf("") }
    var wgPsk by remember { mutableStateOf("") }
    var wgAllowedIps by remember { mutableStateOf("0.0.0.0/0, ::/0") }
    var isWarpMeta by remember { mutableStateOf(false) }
    var wgWorkers by remember { mutableStateOf<Int?>(null) }
    var wgUdpTimeout by remember { mutableStateOf("") }
    var wgKeepalive by remember { mutableStateOf<Int?>(null) }

    // Proxy Chaining (Detour)
    var chainDetourId by remember { mutableStateOf("") }
    var chainDropdownExpanded by remember { mutableStateOf(false) }
    val detourCandidates = remember(allProfiles, initialProfile) {
        allProfiles.filter { it.id != initialProfile?.id }
    }

    // SSH & SSH Proxy / Payload
    var sshUser by remember { mutableStateOf("") }
    var sshPassword by remember { mutableStateOf("") }
    var sshClientVer by remember { mutableStateOf("") }
    var sshPrivKey by remember { mutableStateOf("") }
    var sshPassphrase by remember { mutableStateOf("") }
    var sshHostKeyAlg by remember { mutableStateOf("") }
    var sshHostKey by remember { mutableStateOf("") }
    var sshProxyMode by remember { mutableStateOf("none") }
    var sshProxyHost by remember { mutableStateOf("") }
    var sshProxyPort by remember { mutableStateOf("8080") }
    var sshProxySocksVer by remember { mutableStateOf("5") }
    var sshProxyUser by remember { mutableStateOf("") }
    var sshProxyPass by remember { mutableStateOf("") }
    var sshProxyPath by remember { mutableStateOf("") }
    var sshProxyHeaders by remember { mutableStateOf("") }
    var sshProxyTls by remember { mutableStateOf(false) }
    var sshProxyInsecure by remember { mutableStateOf(true) }
    var sshProxySni by remember { mutableStateOf("") }
    var sshProxyFp by remember { mutableStateOf("edge") }
    var sshProxyPayload by remember { mutableStateOf("") }
    var sshProxyDailyMb by remember { mutableStateOf("") }
    var sshProxyStrictQuota by remember { mutableStateOf(false) }

    // Transport
    var network by remember { mutableStateOf("tcp") }
    var trHost by remember { mutableStateOf("") }
    var trPath by remember { mutableStateOf("") }
    var trHttpMethod by remember { mutableStateOf("") }
    var trWsEarlyData by remember { mutableStateOf("") }
    var trWsEarlyHeader by remember { mutableStateOf("") }
    var trGrpcService by remember { mutableStateOf("") }
    var trGrpcIdle by remember { mutableStateOf("") }
    var trGrpcPing by remember { mutableStateOf("") }
    var trGrpcPermit by remember { mutableStateOf(false) }
    var trHeaders by remember { mutableStateOf("") }

    // TLS & REALITY
    var security by remember { mutableStateOf("reality") }
    var sni by remember { mutableStateOf("") }
    var fingerprint by remember { mutableStateOf("edge") }
    var pbk by remember { mutableStateOf("") }
    var sid by remember { mutableStateOf("") }
    var alpn by remember { mutableStateOf("") }
    var tlsMin by remember { mutableStateOf("") }
    var tlsMax by remember { mutableStateOf("") }
    var allowInsecure by remember { mutableStateOf(false) }
    var disableSni by remember { mutableStateOf(false) }

    // Multiplex & Advanced Dialer
    var showAdvanced by remember { mutableStateOf(false) }
    var muxEnabled by remember { mutableStateOf(false) }
    var muxProtocol by remember { mutableStateOf("h2mux") }
    var muxMaxConns by remember { mutableStateOf("4") }
    var muxMinStreams by remember { mutableStateOf("4") }
    var muxMaxStreams by remember { mutableStateOf("") }
    var muxPadding by remember { mutableStateOf(false) }
    var muxBrutalUp by remember { mutableStateOf("") }
    var muxBrutalDown by remember { mutableStateOf("") }
    var dialNetwork by remember { mutableStateOf("") }
    var tcpFastOpen by remember { mutableStateOf(false) }
    var tcpMultiPath by remember { mutableStateOf(false) }

    var rawJsonText by remember {
        mutableStateOf(
            if (initialProfile != null) prettyGson.toJson(initialOb)
            else "{\n  \"type\": \"vless\",\n  \"server\": \"\",\n  \"server_port\": 443,\n  \"uuid\": \"\"\n}"
        )
    }

    fun loadFromOutbound(ob: JsonObject) {
        val p = (ob.get("type")?.asString ?: "vless").lowercase()
        if (p in GUI_PROTOS) proto = p

        isWarpMeta = ob.get("_warp")?.takeIf { it.isJsonPrimitive }?.let {
            runCatching { it.asBoolean }.getOrDefault(false)
        } ?: false
        chainDetourId = ob.get("_chain")?.takeIf { it.isJsonObject }?.asJsonObject
            ?.get("detour_profile_id")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""

        if (p == "wireguard") {
            val peer = ob.getAsJsonArray("peers")?.firstOrNull()?.asJsonObject
            server = peer?.get("address")?.asString ?: ob.get("server")?.asString ?: ""
            port = (peer?.get("port")?.asInt ?: ob.get("server_port")?.asInt ?: 51820).toString()
            wgAddr = ob.getAsJsonArray("address")?.joinToString(", ") { it.asString } ?: "10.0.0.2/32"
            wgMtu = (ob.get("mtu")?.asInt ?: 1400).toString()
            wgPrivKey = ob.get("private_key")?.asString ?: ""
            wgPubKey = peer?.get("public_key")?.asString ?: ""
            wgPsk = peer?.get("pre_shared_key")?.asString ?: ""
            wgReserved = peer?.getAsJsonArray("reserved")?.joinToString(",") { it.asInt.toString() } ?: ""
            wgAllowedIps = peer?.getAsJsonArray("allowed_ips")?.joinToString(", ") { it.asString } ?: "0.0.0.0/0, ::/0"
            wgWorkers = ob.get("workers")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asInt }.getOrNull() }
            wgUdpTimeout = ob.get("udp_timeout")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""
            wgKeepalive = peer?.get("persistent_keepalive_interval")?.takeIf { it.isJsonPrimitive }?.let {
                runCatching { it.asInt }.getOrNull()
            }
            return
        }

        server = ob.get("server")?.asString ?: ""
        port = (ob.get("server_port")?.asInt ?: if (p == "ssh") 22 else 443).toString()
        uuid = ob.get("uuid")?.asString ?: ""
        flow = ob.get("flow")?.asString ?: ""
        password = ob.get("password")?.asString ?: ""
        packetEncoding = ob.get("packet_encoding")?.asString ?: ""

        if (p == "vmess") {
            vmessSecurity = ob.get("security")?.asString ?: "auto"
            vmessAlterId = (ob.get("alter_id")?.asInt ?: 0).toString()
            vmessGlobalPadding = ob.get("global_padding")?.asBoolean == true
            vmessAuthLen = ob.get("authenticated_length")?.asBoolean == true
        }
        if (p == "shadowsocks") {
            ssMethod = ob.get("method")?.asString ?: "aes-256-gcm"
            ssPlugin = ob.get("plugin")?.asString ?: ""
            ssPluginOpts = ob.get("plugin_opts")?.asString ?: ""
            ssUdpOverTcp = ob.get("udp_over_tcp")?.asBoolean == true
        }
        if (p == "hysteria2") {
            hy2Up = ob.get("up_mbps")?.asInt?.toString() ?: ""
            hy2Down = ob.get("down_mbps")?.asInt?.toString() ?: ""
            val obfs = ob.getAsJsonObject("obfs")
            hy2ObfsType = obfs?.get("type")?.asString ?: ""
            hy2ObfsPass = obfs?.get("password")?.asString ?: ""
            hy2Ports = ob.getAsJsonArray("server_ports")?.joinToString(", ") { it.asString } ?: ""
            hy2HopInterval = ob.get("hop_interval")?.asString ?: ""
        }
        if (p == "tuic") {
            tuicCc = ob.get("congestion_control")?.asString ?: "bbr"
            tuicUdpMode = ob.get("udp_relay_mode")?.asString ?: "native"
            tuicHeartbeat = ob.get("heartbeat")?.asString ?: ""
            tuicZeroRtt = ob.get("zero_rtt_handshake")?.asBoolean == true
        }
        if (p == "ssh") {
            sshUser = ob.get("user")?.asString ?: ""
            sshPassword = ob.get("password")?.asString ?: ""
            sshClientVer = ob.get("client_version")?.asString ?: ""
            sshPrivKey = ob.get("private_key")?.asString ?: ""
            sshPassphrase = ob.get("private_key_passphrase")?.asString ?: ""
            sshHostKeyAlg = ob.getAsJsonArray("host_key_algorithms")?.joinToString(", ") { it.asString } ?: ""
            sshHostKey = ob.getAsJsonArray("host_key")?.joinToString("\n") { it.asString } ?: ""
            val px = ob.getAsJsonObject("_proxy")
            val pm = px?.get("mode")?.asString?.lowercase() ?: "none"
            sshProxyMode = pm
            sshProxyTls = px?.get("tls")?.asBoolean == true
            val resolvedPort = px?.get("port")?.asInt ?: when {
                pm == "socks" -> 1080
                sshProxyTls -> 443
                pm == "payload" -> 80
                else -> 8080
            }
            sshProxyPort = resolvedPort.toString()
            val hostsArr = px?.getAsJsonArray("hosts")?.takeIf { it.size() > 0 }
            if (hostsArr != null) {
                val loadedHosts = mutableListOf<String>()
                val loadedSnis = mutableListOf<String>()
                for (el in hostsArr) {
                    when {
                        el.isJsonObject -> {
                            val obj = el.asJsonObject
                            val h = obj.get("host")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                            if (h.isNotEmpty()) {
                                val ep = obj.get("port")?.takeIf { it.isJsonPrimitive }?.let {
                                    runCatching { it.asInt }.getOrNull()
                                }
                                val hostSpec = if (ep != null && ep in 1..65535 && ep != resolvedPort) {
                                    if (h.contains(":") && !h.startsWith("[")) "[$h]:$ep" else "$h:$ep"
                                } else {
                                    h
                                }
                                loadedHosts.add(hostSpec)
                                loadedSnis.add(obj.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty())
                            }
                        }
                        el.isJsonPrimitive -> {
                            val parsed = parseProxyHostSpec(el.asString)
                            if (parsed != null) {
                                val ep = parsed.port
                                val hostSpec = if (ep != null && ep in 1..65535 && ep != resolvedPort) {
                                    if (parsed.host.contains(":") && !parsed.host.startsWith("[")) "[${parsed.host}]:$ep"
                                    else "${parsed.host}:$ep"
                                } else {
                                    parsed.host
                                }
                                loadedHosts.add(hostSpec)
                                loadedSnis.add("")
                            }
                        }
                    }
                }
                sshProxyHost = if (loadedHosts.isNotEmpty()) loadedHosts.joinToString(",") else (px.get("host")?.asString ?: "")
                val topSni = px.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                sshProxySni = when {
                    loadedSnis.isEmpty() -> topSni
                    loadedSnis.all { it.isEmpty() } -> topSni
                    loadedSnis.toSet().size == 1 -> loadedSnis[0]
                    else -> loadedSnis.joinToString(",")
                }
            } else {
                sshProxyHost = px?.get("host")?.asString ?: ""
                sshProxySni = px?.get("sni")?.asString ?: ""
            }
            sshProxySocksVer = px?.get("version")?.asString ?: "5"
            sshProxyUser = px?.get("username")?.asString ?: ""
            sshProxyPass = px?.get("password")?.asString ?: ""
            sshProxyPath = px?.get("path")?.asString ?: ""
            val hdrObj = px?.getAsJsonObject("headers")
            sshProxyHeaders = hdrObj?.entrySet()?.joinToString("\n") { (k, v) -> "$k: ${v.asString}" } ?: ""
            sshProxyInsecure = if (px?.has("allow_insecure") == true) px.get("allow_insecure").asBoolean else true
            sshProxyFp = px?.get("fingerprint")?.asString ?: "edge"
            sshProxyPayload = px?.get("payload")?.asString ?: ""
            val dailyMb = px?.get("host_daily_mb")?.takeIf { it.isJsonPrimitive }
                ?.let { runCatching { it.asDouble }.getOrNull() }
                ?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            sshProxyDailyMb = formatDailyMb(dailyMb)
            sshProxyStrictQuota = if (px?.has("strict_daily_quota") == true) {
                runCatching { px.get("strict_daily_quota").asBoolean }.getOrDefault(dailyMb > 0.0)
            } else {
                dailyMb > 0.0
            }
        }

        val tr = ob.getAsJsonObject("transport")
        val trType = tr?.get("type")?.asString?.lowercase() ?: "tcp"
        network = trType
        val extraHdrs = mutableMapOf<String, String>()
        tr?.getAsJsonObject("headers")?.entrySet()?.forEach { (k, v) ->
            extraHdrs[k] = if (v.isJsonArray) v.asJsonArray.joinToString(", ") { it.asString } else v.asString
        }
        when (trType) {
            "ws" -> {
                trHost = extraHdrs.remove("Host") ?: extraHdrs.remove("host") ?: ""
                trPath = tr?.get("path")?.asString ?: ""
                trWsEarlyData = tr?.get("max_early_data")?.asInt?.toString() ?: ""
                trWsEarlyHeader = tr?.get("early_data_header_name")?.asString ?: ""
            }
            "http" -> {
                trHost = tr?.getAsJsonArray("host")?.joinToString(", ") { it.asString } ?: ""
                trPath = tr?.get("path")?.asString ?: ""
                trHttpMethod = tr?.get("method")?.asString ?: ""
            }
            "httpupgrade" -> {
                trHost = tr?.get("host")?.asString ?: ""
                trPath = tr?.get("path")?.asString ?: ""
            }
            "grpc" -> {
                trGrpcService = tr?.get("service_name")?.asString ?: ""
                trGrpcIdle = tr?.get("idle_timeout")?.asString ?: ""
                trGrpcPing = tr?.get("ping_timeout")?.asString ?: ""
                trGrpcPermit = tr?.get("permit_without_stream")?.asBoolean == true
            }
        }
        trHeaders = extraHdrs.entries.joinToString("\n") { "${it.key}: ${it.value}" }

        val tls = ob.getAsJsonObject("tls")
        val real = tls?.getAsJsonObject("reality")
        security = when {
            real?.get("enabled")?.asBoolean == true -> "reality"
            tls?.get("enabled")?.asBoolean == true -> "tls"
            else -> "none"
        }
        sni = tls?.get("server_name")?.asString ?: ""
        val utls = tls?.getAsJsonObject("utls")
        fingerprint = if (utls != null && utls.get("enabled")?.asBoolean != false) {
            utls.get("fingerprint")?.asString ?: ""
        } else ""
        pbk = real?.get("public_key")?.asString ?: ""
        sid = real?.get("short_id")?.asString ?: ""
        alpn = tls?.getAsJsonArray("alpn")?.joinToString(",") { it.asString } ?: ""
        tlsMin = tls?.get("min_version")?.asString ?: ""
        tlsMax = tls?.get("max_version")?.asString ?: ""
        allowInsecure = tls?.get("insecure")?.asBoolean == true
        disableSni = tls?.get("disable_sni")?.asBoolean == true

        val mux = ob.getAsJsonObject("multiplex")
        muxEnabled = mux?.get("enabled")?.asBoolean == true
        muxProtocol = mux?.get("protocol")?.asString ?: "h2mux"
        muxMaxConns = (mux?.get("max_connections")?.asInt ?: 4).toString()
        muxMinStreams = (mux?.get("min_streams")?.asInt ?: 4).toString()
        muxMaxStreams = mux?.get("max_streams")?.asInt?.toString() ?: ""
        muxPadding = mux?.get("padding")?.asBoolean == true
        val brutal = mux?.getAsJsonObject("brutal")
        muxBrutalUp = brutal?.get("up_mbps")?.asInt?.toString() ?: ""
        muxBrutalDown = brutal?.get("down_mbps")?.asInt?.toString() ?: ""
        dialNetwork = ob.get("network")?.asString ?: ""
        tcpFastOpen = ob.get("tcp_fast_open")?.asBoolean == true
        tcpMultiPath = ob.get("tcp_multi_path")?.asBoolean == true
        showAdvanced = muxEnabled || tcpFastOpen || tcpMultiPath || dialNetwork.isNotEmpty()
    }

    LaunchedEffect(initialProfile) {
        if (initialProfile != null) {
            loadFromOutbound(initialOb)
        }
    }

    fun parseHeadersMap(raw: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        raw.lines().forEach { line ->
            val idx = line.indexOf(':')
            if (idx > 0) {
                val k = line.substring(0, idx).trim()
                val v = line.substring(idx + 1).trim()
                if (k.isNotEmpty()) out[k] = v
            }
        }
        return out
    }

    fun applyChainAndWarpMeta(target: JsonObject): JsonObject {
        if (isWarpMeta) {
            target.addProperty("_warp", true)
        }
        val cleanDetour = chainDetourId.trim()
        if (cleanDetour.isNotEmpty()) {
            target.add("_chain", JsonObject().apply {
                addProperty("detour_profile_id", cleanDetour)
            })
        }
        return target
    }

    fun buildOutboundFromGui(validateStrict: Boolean): JsonObject? {
        val srv = server.trim()
        val pNum = port.toIntOrNull() ?: if (proto == "wireguard") 51820 else if (proto == "ssh") 22 else 443
        if (validateStrict) {
            if (srv.isEmpty()) {
                onToast("Server address is required")
                return null
            }
            if (pNum !in 1..65535) {
                onToast("Port must be between 1 and 65535")
                return null
            }
        }

        if (proto == "wireguard") {
            if (validateStrict && (wgPrivKey.isBlank() || wgPubKey.isBlank())) {
                onToast("WireGuard private key and peer public key are required")
                return null
            }
            val peer = JsonObject().apply {
                addProperty("address", srv)
                addProperty("port", pNum)
                addProperty("public_key", wgPubKey.trim())
                val allowed = JsonArray().apply {
                    wgAllowedIps.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                        .ifEmpty { listOf("0.0.0.0/0", "::/0") }
                        .forEach { add(it) }
                }
                add("allowed_ips", allowed)
                if (wgPsk.isNotBlank()) addProperty("pre_shared_key", wgPsk.trim())
                val res = wgReserved.split(",").mapNotNull { it.trim().toIntOrNull() }
                if (res.size == 3) add("reserved", JsonArray().apply { res.forEach { add(it) } })
                wgKeepalive?.takeIf { it > 0 }?.let { addProperty("persistent_keepalive_interval", it) }
            }
            val wgObj = JsonObject().apply {
                addProperty("type", "wireguard")
                add("address", JsonArray().apply {
                    wgAddr.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                        .ifEmpty { listOf("10.0.0.2/32") }
                        .forEach { add(it) }
                })
                addProperty("private_key", wgPrivKey.trim())
                addProperty("mtu", wgMtu.toIntOrNull() ?: 1400)
                wgWorkers?.takeIf { it > 0 }?.let { addProperty("workers", it) }
                if (wgUdpTimeout.isNotBlank()) addProperty("udp_timeout", wgUdpTimeout.trim())
                add("peers", JsonArray().apply { add(peer) })
            }
            return applyChainAndWarpMeta(wgObj)
        }

        val ob = JsonObject().apply {
            addProperty("type", proto)
            addProperty("server", srv)
            addProperty("server_port", pNum)
        }

        when (proto) {
            "vless" -> {
                if (validateStrict && uuid.isBlank()) { onToast("VLESS UUID is required"); return null }
                ob.addProperty("uuid", uuid.trim())
                if (flow.isNotBlank()) ob.addProperty("flow", flow.trim())
                if (packetEncoding.isNotBlank()) ob.addProperty("packet_encoding", packetEncoding.trim())
            }
            "vmess" -> {
                if (validateStrict && uuid.isBlank()) { onToast("VMess UUID is required"); return null }
                ob.addProperty("uuid", uuid.trim())
                ob.addProperty("alter_id", vmessAlterId.toIntOrNull() ?: 0)
                ob.addProperty("security", vmessSecurity.ifBlank { "auto" })
                if (packetEncoding.isNotBlank()) ob.addProperty("packet_encoding", packetEncoding.trim())
                if (vmessGlobalPadding) ob.addProperty("global_padding", true)
                if (vmessAuthLen) ob.addProperty("authenticated_length", true)
            }
            "trojan" -> {
                if (validateStrict && password.isBlank()) { onToast("Trojan password is required"); return null }
                ob.addProperty("password", password.trim())
            }
            "shadowsocks" -> {
                ob.addProperty("method", ssMethod.ifBlank { "aes-256-gcm" })
                ob.addProperty("password", password)
                if (ssPlugin.isNotBlank()) {
                    ob.addProperty("plugin", ssPlugin.trim())
                    if (ssPluginOpts.isNotBlank()) ob.addProperty("plugin_opts", ssPluginOpts.trim())
                }
                if (ssUdpOverTcp) ob.addProperty("udp_over_tcp", true)
            }
            "hysteria2" -> {
                if (validateStrict && password.isBlank()) { onToast("Hysteria2 password is required"); return null }
                ob.addProperty("password", password)
                hy2Up.toIntOrNull()?.takeIf { it > 0 }?.let { ob.addProperty("up_mbps", it) }
                hy2Down.toIntOrNull()?.takeIf { it > 0 }?.let { ob.addProperty("down_mbps", it) }
                if (hy2ObfsType.isNotBlank()) {
                    ob.add("obfs", JsonObject().apply {
                        addProperty("type", hy2ObfsType)
                        addProperty("password", hy2ObfsPass)
                    })
                }
                val portsList = hy2Ports.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                if (portsList.isNotEmpty()) ob.add("server_ports", JsonArray().apply { portsList.forEach { add(it) } })
                if (hy2HopInterval.isNotBlank()) ob.addProperty("hop_interval", hy2HopInterval.trim())
            }
            "tuic" -> {
                if (validateStrict && uuid.isBlank()) { onToast("TUIC UUID is required"); return null }
                ob.addProperty("uuid", uuid.trim())
                ob.addProperty("password", password)
                ob.addProperty("congestion_control", tuicCc.ifBlank { "bbr" })
                ob.addProperty("udp_relay_mode", tuicUdpMode.ifBlank { "native" })
                if (tuicZeroRtt) ob.addProperty("zero_rtt_handshake", true)
                if (tuicHeartbeat.isNotBlank()) ob.addProperty("heartbeat", tuicHeartbeat.trim())
            }
            "ssh" -> {
                if (validateStrict && sshUser.isBlank()) { onToast("SSH username is required"); return null }
                if (validateStrict && sshPassword.isEmpty() && sshPrivKey.isBlank()) {
                    onToast("SSH password or private key is required"); return null
                }
                if (sshUser.isNotBlank()) ob.addProperty("user", sshUser.trim())
                if (sshPassword.isNotEmpty()) ob.addProperty("password", sshPassword)
                if (sshPrivKey.isNotBlank()) {
                    ob.addProperty("private_key", sshPrivKey.trim())
                    if (sshPassphrase.isNotEmpty()) ob.addProperty("private_key_passphrase", sshPassphrase)
                }
                val hkList = sshHostKey.lines().map { it.trim() }.filter { it.isNotEmpty() }
                if (hkList.isNotEmpty()) ob.add("host_key", JsonArray().apply { hkList.forEach { add(it) } })
                val hkaList = sshHostKeyAlg.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                if (hkaList.isNotEmpty()) ob.add("host_key_algorithms", JsonArray().apply { hkaList.forEach { add(it) } })
                if (sshClientVer.isNotBlank()) ob.addProperty("client_version", sshClientVer.trim())

                if (sshProxyMode != "none") {
                    val hostSegments = sshProxyHost.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    val parsedEntries = hostSegments.mapNotNull { parseProxyHostSpec(it) }
                    if (validateStrict && parsedEntries.isEmpty()) { onToast("SSH proxy host is required"); return null }
                    if (validateStrict && parsedEntries.any { it.port != null && it.port !in 1..65535 }) {
                        onToast("SSH proxy port must be 1..65535"); return null
                    }
                    val explicitPort = sshProxyPort.trim().toIntOrNull()
                    if (validateStrict && sshProxyPort.isNotBlank() && (explicitPort == null || explicitPort !in 1..65535)) {
                        onToast("SSH proxy port must be 1..65535"); return null
                    }
                    val firstEntryPort = parsedEntries.firstOrNull()?.port?.takeIf { it in 1..65535 }
                    val pp = explicitPort ?: firstEntryPort ?: when {
                        sshProxyMode == "socks" -> 1080
                        sshProxyTls -> 443
                        sshProxyMode == "payload" -> 80
                        else -> 8080
                    }
                    if (validateStrict && pp !in 1..65535) { onToast("SSH proxy port must be 1..65535"); return null }
                    val ph = parsedEntries.firstOrNull()?.host ?: sshProxyHost.trim()

                    val rawSniTrimmed = sshProxySni.trim()
                    val rawSnis = if (rawSniTrimmed.isEmpty()) emptyList() else sshProxySni.split(",").map { it.trim() }
                    val pairedSnis = when {
                        parsedEntries.isEmpty() -> emptyList()
                        rawSnis.isEmpty() -> List(parsedEntries.size) { "" }
                        rawSnis.size == 1 -> List(parsedEntries.size) { rawSnis[0] }
                        else -> List(parsedEntries.size) { i -> rawSnis.getOrElse(i) { "" } }
                    }
                    val primarySni = pairedSnis.firstOrNull { it.isNotEmpty() } ?: rawSniTrimmed
                    val dailyMb = sshProxyDailyMb.trim().toDoubleOrNull()?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
                    val strictQuota = if (dailyMb > 0.0) sshProxyStrictQuota else false

                    val pCfg = JsonObject().apply {
                        addProperty("mode", sshProxyMode)
                        addProperty("host", ph)
                        addProperty("port", pp)
                        if (sshProxyMode == "socks") addProperty("version", sshProxySocksVer.ifBlank { "5" })
                        if (sshProxyMode in setOf("http", "socks")) {
                            if (sshProxyUser.isNotBlank()) addProperty("username", sshProxyUser.trim())
                            if (sshProxyPass.isNotEmpty()) addProperty("password", sshProxyPass)
                        }
                        if (sshProxyMode == "http") {
                            if (sshProxyPath.isNotBlank()) addProperty("path", sshProxyPath.trim())
                            val hdrs = parseHeadersMap(sshProxyHeaders)
                            if (hdrs.isNotEmpty()) {
                                add("headers", JsonObject().apply { hdrs.forEach { (k, v) -> addProperty(k, v) } })
                            }
                        }
                        if (sshProxyMode in setOf("http", "payload") && sshProxyTls) {
                            addProperty("tls", true)
                            if (primarySni.isNotEmpty()) addProperty("sni", primarySni)
                            if (sshProxyFp.isNotBlank()) addProperty("fingerprint", sshProxyFp.trim())
                            addProperty("allow_insecure", sshProxyInsecure)
                        } else if (sshProxyMode == "payload" && primarySni.isNotEmpty()) {
                            addProperty("sni", primarySni)
                        }
                        if (sshProxyMode == "payload") {
                            addProperty("payload", sshProxyPayload)
                            if (parsedEntries.size > 1 || dailyMb > 0.0) {
                                val hostsArray = JsonArray()
                                parsedEntries.forEachIndexed { idx, entry ->
                                    hostsArray.add(JsonObject().apply {
                                        addProperty("host", entry.host)
                                        addProperty("sni", pairedSnis.getOrElse(idx) { "" })
                                        val ep = entry.port
                                        if (ep != null && ep in 1..65535 && ep != pp) {
                                            addProperty("port", ep)
                                        }
                                    })
                                }
                                add("hosts", hostsArray)
                            }
                            if (dailyMb > 0.0) {
                                addProperty("host_daily_mb", dailyMb)
                                addProperty("strict_daily_quota", strictQuota)
                            }
                        }
                    }
                    ob.add("_proxy", pCfg)
                }
            }
        }

        val effSec = if (proto in setOf("hysteria2", "tuic")) "tls" else security
        if (proto !in setOf("shadowsocks", "wireguard", "ssh") && effSec in setOf("tls", "reality")) {
            if (validateStrict && effSec == "reality" && pbk.isBlank()) {
                onToast("REALITY Public Key (pbk) is required"); return null
            }
            val tlsObj = JsonObject().apply {
                addProperty("enabled", true)
                if (sni.isNotBlank()) addProperty("server_name", sni.trim())
                if (disableSni) addProperty("disable_sni", true)
                if (effSec == "tls") {
                    if (allowInsecure) addProperty("insecure", true)
                    else if (sni.isNotBlank() && srv.isNotBlank() && !sni.trim().equals(srv, ignoreCase = true)) {
                        addProperty("insecure", false)
                    }
                    val alpnArr = alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    if (alpnArr.isNotEmpty()) add("alpn", JsonArray().apply { alpnArr.forEach { add(it) } })
                }
                if (tlsMin.isNotBlank()) addProperty("min_version", tlsMin)
                if (tlsMax.isNotBlank()) addProperty("max_version", tlsMax)
                val effFp = fingerprint.trim().ifEmpty { if (effSec == "reality") "edge" else "" }
                if (effFp.isNotEmpty()) {
                    add("utls", JsonObject().apply {
                        addProperty("enabled", true)
                        addProperty("fingerprint", effFp)
                    })
                }
                if (effSec == "reality") {
                    add("reality", JsonObject().apply {
                        addProperty("enabled", true)
                        addProperty("public_key", pbk.trim())
                        if (sid.isNotBlank()) addProperty("short_id", sid.trim())
                    })
                }
            }
            ob.add("tls", tlsObj)
        }

        if (proto in setOf("vless", "vmess", "trojan")) {
            val hdrs = parseHeadersMap(trHeaders).toMutableMap()
            val tr: JsonObject? = when (network) {
                "ws" -> JsonObject().apply {
                    addProperty("type", "ws")
                    addProperty("path", trPath.trim().ifEmpty { "/" })
                    if (trHost.isNotBlank() && !hdrs.containsKey("Host")) hdrs["Host"] = trHost.trim()
                    if (hdrs.isNotEmpty()) add("headers", JsonObject().apply { hdrs.forEach { (k, v) -> addProperty(k, v) } })
                    trWsEarlyData.toIntOrNull()?.takeIf { it > 0 }?.let {
                        addProperty("max_early_data", it)
                        addProperty("early_data_header_name", trWsEarlyHeader.trim().ifEmpty { "Sec-WebSocket-Protocol" })
                    }
                }
                "grpc" -> JsonObject().apply {
                    addProperty("type", "grpc")
                    if (trGrpcService.isNotBlank()) addProperty("service_name", trGrpcService.trim())
                    if (trGrpcIdle.isNotBlank()) addProperty("idle_timeout", trGrpcIdle.trim())
                    if (trGrpcPing.isNotBlank()) addProperty("ping_timeout", trGrpcPing.trim())
                    if (trGrpcPermit) addProperty("permit_without_stream", true)
                }
                "http" -> JsonObject().apply {
                    addProperty("type", "http")
                    val hosts = trHost.split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    if (hosts.isNotEmpty()) add("host", JsonArray().apply { hosts.forEach { add(it) } })
                    if (trPath.isNotBlank()) addProperty("path", trPath.trim())
                    if (trHttpMethod.isNotBlank()) addProperty("method", trHttpMethod.trim().uppercase(Locale.US))
                    if (hdrs.isNotEmpty()) add("headers", JsonObject().apply { hdrs.forEach { (k, v) -> addProperty(k, v) } })
                }
                "httpupgrade" -> JsonObject().apply {
                    addProperty("type", "httpupgrade")
                    addProperty("path", trPath.trim().ifEmpty { "/" })
                    if (trHost.isNotBlank()) addProperty("host", trHost.trim())
                    if (hdrs.isNotEmpty()) add("headers", JsonObject().apply { hdrs.forEach { (k, v) -> addProperty(k, v) } })
                }
                "quic" -> JsonObject().apply { addProperty("type", "quic") }
                else -> null
            }
            if (tr != null) ob.add("transport", tr)
        }

        if (proto in setOf("vless", "vmess", "trojan", "shadowsocks") && muxEnabled) {
            val mux = JsonObject().apply {
                addProperty("enabled", true)
                addProperty("protocol", muxProtocol.ifBlank { "h2mux" })
                val maxS = muxMaxStreams.toIntOrNull() ?: 0
                if (maxS > 0) {
                    addProperty("max_streams", maxS)
                } else {
                    muxMaxConns.toIntOrNull()?.takeIf { it > 0 }?.let { addProperty("max_connections", it) }
                    muxMinStreams.toIntOrNull()?.takeIf { it > 0 }?.let { addProperty("min_streams", it) }
                }
                if (muxPadding) addProperty("padding", true)
                val bu = muxBrutalUp.toIntOrNull() ?: 0
                val bd = muxBrutalDown.toIntOrNull() ?: 0
                if (bu > 0 && bd > 0) {
                    add("brutal", JsonObject().apply {
                        addProperty("enabled", true)
                        addProperty("up_mbps", bu)
                        addProperty("down_mbps", bd)
                    })
                }
            }
            ob.add("multiplex", mux)
        }

        if (tcpFastOpen) ob.addProperty("tcp_fast_open", true)
        if (tcpMultiPath) ob.addProperty("tcp_multi_path", true)
        if (dialNetwork in setOf("tcp", "udp")) ob.addProperty("network", dialNetwork)
        return applyChainAndWarpMeta(ob)
    }

    fun submit(reconnectAfter: Boolean) {
        val ob: JsonObject
        val pProto: String
        val pServer: String
        val pPort: Int
        if (rawMode) {
            try {
                ob = JsonParser.parseString(rawJsonText).asJsonObject
            } catch (e: Exception) {
                onToast("Invalid JSON: ${e.message}")
                return
            }
            pProto = ob.get("type")?.asString?.lowercase().orEmpty()
            if (pProto.isEmpty()) {
                onToast("Outbound JSON must have a 'type' field")
                return
            }
            if (pProto == "wireguard") {
                val peer = ob.getAsJsonArray("peers")?.firstOrNull()?.asJsonObject
                pServer = peer?.get("address")?.asString ?: "custom"
                pPort = peer?.get("port")?.asInt ?: 51820
            } else {
                pServer = ob.get("server")?.asString ?: "custom"
                pPort = ob.get("server_port")?.asInt ?: if (pProto == "ssh") 22 else 443
            }
        } else {
            val built = buildOutboundFromGui(validateStrict = true) ?: return
            ob = built
            pProto = proto
            pServer = server.trim()
            pPort = port.toIntOrNull() ?: if (proto == "wireguard") 51820 else if (proto == "ssh") 22 else 443
        }

        val finalName = name.trim().ifEmpty { "${pProto.uppercase(Locale.US)} $pServer:$pPort" }
        val saved = ServerProfile(
            id = initialProfile?.id ?: UUID.randomUUID().toString(),
            name = finalName,
            protocol = pProto,
            server = pServer,
            port = pPort,
            rawUri = "",
            outboundJson = prettyGson.toJson(ob),
            subscriptionId = initialProfile?.subscriptionId,
            latencyMs = initialProfile?.latencyMs,
            addedAt = initialProfile?.addedAt ?: System.currentTimeMillis()
        )
        onSave(saved, reconnectAfter)
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .systemBarsPadding()
                .imePadding()
                .fillMaxWidth(0.95f)
                .fillMaxHeight(0.92f),
            shape = RoundedCornerShape(16.dp),
            color = ModBoxColors.BgElevated,
            border = BorderStroke(1.dp, ModBoxColors.Border)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (initialProfile == null) stringResource(R.string.editor_add_title)
                        else stringResource(R.string.editor_edit_title_fmt, initialProfile.name),
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                        color = ModBoxColors.TextPrimary,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Rounded.Close, contentDescription = stringResource(R.string.action_close), tint = ModBoxColors.TextMuted)
                    }
                }

                Row(
                    modifier = Modifier.padding(horizontal = 18.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = !rawMode,
                        onClick = {
                            if (rawMode) {
                                try {
                                    val parsed = JsonParser.parseString(rawJsonText).asJsonObject
                                    val t = parsed.get("type")?.asString?.lowercase() ?: ""
                                    if (t in GUI_PROTOS) loadFromOutbound(parsed)
                                } catch (_: Exception) {
                                }
                                rawMode = false
                            }
                        },
                        label = { Text(stringResource(R.string.editor_mode_gui)) }
                    )
                    FilterChip(
                        selected = rawMode,
                        onClick = {
                            if (!rawMode) {
                                buildOutboundFromGui(validateStrict = false)?.let {
                                    rawJsonText = prettyGson.toJson(it)
                                }
                                rawMode = true
                            }
                        },
                        label = { Text(stringResource(R.string.editor_mode_json)) }
                    )
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp), color = ModBoxColors.Border)

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 18.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    if (rawMode) {
                        OutlinedTextField(
                            value = name,
                            onValueChange = { name = it },
                            label = { Text(stringResource(R.string.editor_display_name)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        LtrBox {
                            OutlinedTextField(
                                value = rawJsonText,
                                onValueChange = { rawJsonText = it },
                                label = { Text(stringResource(R.string.editor_outbound_json)) },
                                minLines = 12,
                                maxLines = 24,
                                textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    } else {
                        EditorCard(stringResource(R.string.editor_section_server)) {
                            OutlinedTextField(
                                value = name,
                                onValueChange = { name = it },
                                label = { Text(stringResource(R.string.editor_remarks)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Text(stringResource(R.string.editor_protocol), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                GUI_PROTOS.forEach { p ->
                                    FilterChip(
                                        selected = proto == p,
                                        onClick = {
                                            val oldPort = port.toIntOrNull() ?: 443
                                            proto = p
                                            if (p == "ssh" && (oldPort == 443 || oldPort == 51820)) port = "22"
                                            else if (p == "wireguard" && (oldPort == 443 || oldPort == 22)) port = "51820"
                                            else if (p !in setOf("ssh", "wireguard") && (oldPort == 22 || oldPort == 51820)) port = "443"
                                        },
                                        label = { Text(p.uppercase(Locale.US)) }
                                    )
                                }
                            }
                            LtrBox {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                    OutlinedTextField(
                                        value = server,
                                        onValueChange = { server = it },
                                        label = { Text(stringResource(R.string.editor_server_address)) },
                                        singleLine = true,
                                        modifier = Modifier.weight(1.7f)
                                    )
                                    OutlinedTextField(
                                        value = port,
                                        onValueChange = { port = it.filter { c -> c.isDigit() } },
                                        label = { Text(stringResource(R.string.editor_port)) },
                                        singleLine = true,
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                        modifier = Modifier.weight(0.8f)
                                    )
                                }
                            }
                        }

                        EditorCard(stringResource(R.string.editor_section_auth)) {
                            if (proto in setOf("vless", "vmess", "tuic")) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    LtrBox {
                                        OutlinedTextField(
                                            value = uuid,
                                            onValueChange = { uuid = it },
                                            label = { Text(stringResource(R.string.editor_uuid)) },
                                            singleLine = true,
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                    OutlinedButton(onClick = { uuid = UUID.randomUUID().toString() }) {
                                        Text(stringResource(R.string.editor_gen))
                                    }
                                }
                            }
                            if (proto == "vless") {
                                Text(stringResource(R.string.editor_flow), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    listOf("" to stringResource(R.string.editor_none), "xtls-rprx-vision" to "xtls-rprx-vision").forEach { (v, lbl) ->
                                        FilterChip(selected = flow == v, onClick = { flow = v }, label = { Text(lbl) })
                                    }
                                }
                            }
                            if (proto in setOf("trojan", "shadowsocks", "hysteria2", "tuic")) {
                                OutlinedTextField(
                                    value = password,
                                    onValueChange = { password = it },
                                    label = { Text(stringResource(R.string.editor_password)) },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }
                            if (proto in setOf("vless", "vmess")) {
                                Text(stringResource(R.string.editor_packet_encoding), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("" to stringResource(R.string.editor_default), "xudp" to "xudp", "packetaddr" to "packetaddr").forEach { (v, lbl) ->
                                        FilterChip(selected = packetEncoding == v, onClick = { packetEncoding = v }, label = { Text(lbl) })
                                    }
                                }
                            }
                            if (proto == "vmess") {
                                Text(stringResource(R.string.editor_cipher_security), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero").forEach { c ->
                                        FilterChip(selected = vmessSecurity == c, onClick = { vmessSecurity = c }, label = { Text(c) })
                                    }
                                }
                                OutlinedTextField(
                                    value = vmessAlterId,
                                    onValueChange = { vmessAlterId = it.filter { c -> c.isDigit() } },
                                    label = { Text(stringResource(R.string.editor_alter_id)) },
                                    singleLine = true,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                    modifier = Modifier.fillMaxWidth()
                                )
                                EditorCheck(stringResource(R.string.editor_global_padding), vmessGlobalPadding) { vmessGlobalPadding = it }
                                EditorCheck(stringResource(R.string.editor_auth_length), vmessAuthLen) { vmessAuthLen = it }
                            }
                            if (proto == "shadowsocks") {
                                Text(stringResource(R.string.editor_enc_method), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "none").forEach { m ->
                                        FilterChip(selected = ssMethod == m, onClick = { ssMethod = m }, label = { Text(m) })
                                    }
                                }
                                OutlinedTextField(value = ssPlugin, onValueChange = { ssPlugin = it }, label = { Text(stringResource(R.string.editor_plugin)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                OutlinedTextField(value = ssPluginOpts, onValueChange = { ssPluginOpts = it }, label = { Text(stringResource(R.string.editor_plugin_opts)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                EditorCheck(stringResource(R.string.editor_udp_over_tcp), ssUdpOverTcp) { ssUdpOverTcp = it }
                            }
                            if (proto == "hysteria2") {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(value = hy2Up, onValueChange = { hy2Up = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_up_mbps)) }, singleLine = true, modifier = Modifier.weight(1f))
                                    OutlinedTextField(value = hy2Down, onValueChange = { hy2Down = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_down_mbps)) }, singleLine = true, modifier = Modifier.weight(1f))
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("" to stringResource(R.string.editor_no_obfs), "salamander" to "salamander").forEach { (v, l) ->
                                        FilterChip(selected = hy2ObfsType == v, onClick = { hy2ObfsType = v }, label = { Text(l) })
                                    }
                                }
                                if (hy2ObfsType.isNotEmpty()) {
                                    OutlinedTextField(value = hy2ObfsPass, onValueChange = { hy2ObfsPass = it }, label = { Text(stringResource(R.string.editor_obfs_password)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(value = hy2Ports, onValueChange = { hy2Ports = it }, label = { Text(stringResource(R.string.editor_port_hopping)) }, singleLine = true, modifier = Modifier.weight(1.4f))
                                    OutlinedTextField(value = hy2HopInterval, onValueChange = { hy2HopInterval = it }, label = { Text(stringResource(R.string.editor_hop_interval)) }, singleLine = true, modifier = Modifier.weight(1f))
                                }
                            }
                            if (proto == "tuic") {
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("bbr", "cubic", "new_reno").forEach { cc ->
                                        FilterChip(selected = tuicCc == cc, onClick = { tuicCc = cc }, label = { Text(cc) })
                                    }
                                    listOf("native", "quic").forEach { um ->
                                        FilterChip(selected = tuicUdpMode == um, onClick = { tuicUdpMode = um }, label = { Text("UDP: $um") })
                                    }
                                }
                                OutlinedTextField(value = tuicHeartbeat, onValueChange = { tuicHeartbeat = it }, label = { Text(stringResource(R.string.editor_heartbeat)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                EditorCheck(stringResource(R.string.editor_zero_rtt), tuicZeroRtt) { tuicZeroRtt = it }
                            }
                            if (proto == "wireguard") {
                                LtrBox {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedTextField(value = wgAddr, onValueChange = { wgAddr = it }, label = { Text(stringResource(R.string.editor_wg_local_addr)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            OutlinedTextField(value = wgMtu, onValueChange = { wgMtu = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_mtu)) }, singleLine = true, modifier = Modifier.weight(1f))
                                            OutlinedTextField(value = wgReserved, onValueChange = { wgReserved = it }, label = { Text(stringResource(R.string.editor_wg_reserved)) }, singleLine = true, modifier = Modifier.weight(1f))
                                        }
                                        OutlinedTextField(value = wgPrivKey, onValueChange = { wgPrivKey = it }, label = { Text(stringResource(R.string.editor_private_key)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        OutlinedTextField(value = wgPubKey, onValueChange = { wgPubKey = it }, label = { Text(stringResource(R.string.editor_peer_pub_key)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        OutlinedTextField(value = wgPsk, onValueChange = { wgPsk = it }, label = { Text(stringResource(R.string.editor_psk)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        OutlinedTextField(value = wgAllowedIps, onValueChange = { wgAllowedIps = it }, label = { Text(stringResource(R.string.editor_allowed_ips)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    }
                                }
                                val tuningParts = buildList {
                                    if (isWarpMeta) add("Cloudflare WARP")
                                    wgWorkers?.takeIf { it > 0 }?.let { add("workers=$it") }
                                    if (wgUdpTimeout.isNotBlank()) add("udp_timeout=$wgUdpTimeout")
                                    wgKeepalive?.takeIf { it > 0 }?.let { add("keepalive=${it}s") }
                                }
                                if (tuningParts.isNotEmpty()) {
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = accent.copy(alpha = 0.12f),
                                        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f)),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            text = stringResource(R.string.editor_preserved_tuning_fmt, tuningParts.joinToString(" • ")),
                                            color = accent,
                                            fontSize = 11.5.sp,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)
                                        )
                                    }
                                }
                            }
                            if (proto == "ssh") {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(value = sshUser, onValueChange = { sshUser = it }, label = { Text(stringResource(R.string.editor_ssh_user)) }, singleLine = true, modifier = Modifier.weight(1f))
                                    OutlinedTextField(value = sshPassword, onValueChange = { sshPassword = it }, label = { Text(stringResource(R.string.editor_ssh_pass)) }, singleLine = true, modifier = Modifier.weight(1f))
                                }
                                OutlinedTextField(value = sshClientVer, onValueChange = { sshClientVer = it }, label = { Text(stringResource(R.string.editor_ssh_client_ver)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                OutlinedTextField(value = sshPrivKey, onValueChange = { sshPrivKey = it }, label = { Text(stringResource(R.string.editor_ssh_priv_key)) }, minLines = 2, maxLines = 4, modifier = Modifier.fillMaxWidth())
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(value = sshPassphrase, onValueChange = { sshPassphrase = it }, label = { Text(stringResource(R.string.editor_ssh_passphrase)) }, singleLine = true, modifier = Modifier.weight(1f))
                                    OutlinedTextField(value = sshHostKeyAlg, onValueChange = { sshHostKeyAlg = it }, label = { Text(stringResource(R.string.editor_ssh_host_key_algs)) }, singleLine = true, modifier = Modifier.weight(1f))
                                }
                                OutlinedTextField(value = sshHostKey, onValueChange = { sshHostKey = it }, label = { Text(stringResource(R.string.editor_ssh_pinned_keys)) }, minLines = 1, maxLines = 3, modifier = Modifier.fillMaxWidth())
                            }
                        }

                        if (proto == "ssh") {
                            EditorCard(stringResource(R.string.editor_section_ssh_proxy)) {
                                Text(stringResource(R.string.editor_proxy_mode), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(
                                        "none" to stringResource(R.string.split_action_direct),
                                        "http" to "HTTP/HTTPS CONNECT",
                                        "socks" to "SOCKS5/4a",
                                        "payload" to "HTTP Payload / WS / SSL"
                                    ).forEach { (m, lbl) ->
                                        FilterChip(
                                            selected = sshProxyMode == m,
                                            onClick = {
                                                sshProxyMode = m
                                                sshProxyPort = when (m) {
                                                    "socks" -> "1080"
                                                    "http" -> if (sshProxyTls) "443" else "8080"
                                                    "payload" -> if (sshProxyTls) "443" else "80"
                                                    else -> sshProxyPort
                                                }
                                            },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                                if (sshProxyMode != "none") {
                                    LtrBox {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            OutlinedTextField(
                                                value = sshProxyHost,
                                                onValueChange = { sshProxyHost = it },
                                                label = { Text(stringResource(R.string.editor_proxy_host)) },
                                                supportingText = if (sshProxyMode == "payload") {
                                                    { Text(stringResource(R.string.editor_proxy_host_multi_hint), fontSize = 11.sp) }
                                                } else null,
                                                singleLine = true,
                                                modifier = Modifier.weight(1.7f)
                                            )
                                            OutlinedTextField(value = sshProxyPort, onValueChange = { sshProxyPort = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_port)) }, singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.weight(0.8f))
                                        }
                                    }
                                    if (sshProxyMode == "socks") {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf("5" to "SOCKS5", "4a" to "SOCKS4a", "4" to "SOCKS4").forEach { (v, l) ->
                                                FilterChip(selected = sshProxySocksVer == v, onClick = { sshProxySocksVer = v }, label = { Text(l) })
                                            }
                                        }
                                    }
                                    if (sshProxyMode in setOf("http", "socks")) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            OutlinedTextField(value = sshProxyUser, onValueChange = { sshProxyUser = it }, label = { Text(stringResource(R.string.editor_proxy_user)) }, singleLine = true, modifier = Modifier.weight(1f))
                                            OutlinedTextField(value = sshProxyPass, onValueChange = { sshProxyPass = it }, label = { Text(stringResource(R.string.editor_proxy_pass)) }, singleLine = true, modifier = Modifier.weight(1f))
                                        }
                                    }
                                    if (sshProxyMode == "http") {
                                        OutlinedTextField(value = sshProxyPath, onValueChange = { sshProxyPath = it }, label = { Text(stringResource(R.string.editor_http_path)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        OutlinedTextField(value = sshProxyHeaders, onValueChange = { sshProxyHeaders = it }, label = { Text(stringResource(R.string.editor_connect_headers)) }, minLines = 2, maxLines = 4, modifier = Modifier.fillMaxWidth())
                                    }
                                    if (sshProxyMode in setOf("http", "payload")) {
                                        EditorCheck(stringResource(R.string.editor_enable_tls_wrap), sshProxyTls) { checked ->
                                            sshProxyTls = checked
                                            val cp = sshProxyPort.toIntOrNull() ?: 0
                                            if (checked && (cp == 80 || cp == 8080 || cp == 0)) sshProxyPort = "443"
                                            else if (!checked && cp == 443) sshProxyPort = if (sshProxyMode == "payload") "80" else "8080"
                                        }
                                        if (sshProxyMode == "payload" || sshProxyTls) {
                                            LtrBox {
                                                OutlinedTextField(
                                                    value = sshProxySni,
                                                    onValueChange = { sshProxySni = it },
                                                    label = {
                                                        Text(
                                                            stringResource(
                                                                if (sshProxyMode == "payload") R.string.editor_proxy_sni_label
                                                                else R.string.editor_tls_sni_example
                                                            )
                                                        )
                                                    },
                                                    singleLine = true,
                                                    modifier = Modifier.fillMaxWidth()
                                                )
                                            }
                                        }
                                        if (sshProxyTls) {
                                            EditorCheck(stringResource(R.string.editor_allow_insecure_sni), sshProxyInsecure) { sshProxyInsecure = it }
                                            if (sshProxyMode == "http") {
                                                Text(stringResource(R.string.editor_utls_fp), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                    UTLS_FINGERPRINTS.forEach { fp ->
                                                        FilterChip(selected = sshProxyFp == fp, onClick = { sshProxyFp = fp }, label = { Text(fp.ifEmpty { stringResource(R.string.editor_default) }) })
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if (sshProxyMode == "payload") {
                                        OutlinedTextField(
                                            value = sshProxyPayload,
                                            onValueChange = { sshProxyPayload = it },
                                            label = { Text(stringResource(R.string.editor_http_payload_template)) },
                                            minLines = 2,
                                            maxLines = 5,
                                            modifier = Modifier.fillMaxWidth()
                                        )
                                        Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            AssistChip(onClick = {
                                                sshProxyPayload = "GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"
                                            }, label = { Text("WS") })
                                            AssistChip(onClick = {
                                                sshProxyPayload = "CONNECT [host_port] [protocol][crlf]Host: [sni][crlf]Connection: Keep-Alive[crlf][crlf]"
                                            }, label = { Text("CONNECT") })
                                            AssistChip(onClick = {
                                                sshProxyPayload = "GET / [protocol][crlf]Host: [sni][crlf][crlf][delay_split]CONNECT [host_port] [protocol][crlf][crlf]"
                                            }, label = { Text("Split") })
                                            AssistChip(onClick = { sshProxyPayload = "" }, label = { Text(stringResource(R.string.action_clear)) })
                                        }
                                        LtrBox {
                                            OutlinedTextField(
                                                value = sshProxyDailyMb,
                                                onValueChange = { raw ->
                                                    val filtered = buildString {
                                                        var seenDot = false
                                                        for (ch in raw) {
                                                            if (ch.isDigit()) append(ch)
                                                            else if (ch == '.' && !seenDot) {
                                                                seenDot = true
                                                                append(ch)
                                                            }
                                                        }
                                                    }
                                                    val oldPositive = (sshProxyDailyMb.trim().toDoubleOrNull() ?: 0.0) > 0.0
                                                    val newPositive = (filtered.trim().toDoubleOrNull() ?: 0.0) > 0.0
                                                    sshProxyDailyMb = filtered
                                                    if (!oldPositive && newPositive) {
                                                        sshProxyStrictQuota = true
                                                    } else if (!newPositive) {
                                                        sshProxyStrictQuota = false
                                                    }
                                                },
                                                label = { Text(stringResource(R.string.editor_proxy_daily_mb)) },
                                                placeholder = { Text("0") },
                                                singleLine = true,
                                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                                                modifier = Modifier.fillMaxWidth()
                                            )
                                        }
                                        val dailyQuotaActive = (sshProxyDailyMb.trim().toDoubleOrNull() ?: 0.0) > 0.0
                                        if (dailyQuotaActive) {
                                            EditorCheck(
                                                label = stringResource(R.string.editor_proxy_strict_quota),
                                                checked = sshProxyStrictQuota,
                                                onChange = { sshProxyStrictQuota = it }
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        if (proto in setOf("vless", "vmess", "trojan")) {
                            EditorCard(stringResource(R.string.editor_section_transport)) {
                                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    TRANSPORTS.forEach { tr ->
                                        FilterChip(selected = network == tr, onClick = { network = tr }, label = { Text(tr.uppercase(Locale.US)) })
                                    }
                                }
                                if (network in setOf("ws", "http", "httpupgrade")) {
                                    OutlinedTextField(value = trHost, onValueChange = { trHost = it }, label = { Text(stringResource(R.string.editor_host_header)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    OutlinedTextField(value = trPath, onValueChange = { trPath = it }, label = { Text(stringResource(R.string.editor_path)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    if (network == "http") {
                                        OutlinedTextField(value = trHttpMethod, onValueChange = { trHttpMethod = it }, label = { Text(stringResource(R.string.editor_http_method)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    }
                                    if (network == "ws") {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            OutlinedTextField(value = trWsEarlyData, onValueChange = { trWsEarlyData = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_early_data_bytes)) }, singleLine = true, modifier = Modifier.weight(1f))
                                            OutlinedTextField(value = trWsEarlyHeader, onValueChange = { trWsEarlyHeader = it }, label = { Text(stringResource(R.string.editor_early_data_header)) }, singleLine = true, modifier = Modifier.weight(1.4f))
                                        }
                                    }
                                    OutlinedTextField(value = trHeaders, onValueChange = { trHeaders = it }, label = { Text(stringResource(R.string.editor_custom_headers)) }, minLines = 1, maxLines = 3, modifier = Modifier.fillMaxWidth())
                                }
                                if (network == "grpc") {
                                    OutlinedTextField(value = trGrpcService, onValueChange = { trGrpcService = it }, label = { Text(stringResource(R.string.editor_grpc_service)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedTextField(value = trGrpcIdle, onValueChange = { trGrpcIdle = it }, label = { Text(stringResource(R.string.editor_idle_timeout)) }, singleLine = true, modifier = Modifier.weight(1f))
                                        OutlinedTextField(value = trGrpcPing, onValueChange = { trGrpcPing = it }, label = { Text(stringResource(R.string.editor_ping_timeout)) }, singleLine = true, modifier = Modifier.weight(1f))
                                    }
                                    EditorCheck(stringResource(R.string.editor_permit_no_stream), trGrpcPermit) { trGrpcPermit = it }
                                }
                            }
                        }

                        if (proto !in setOf("shadowsocks", "wireguard", "ssh")) {
                            val effSec = if (proto in setOf("hysteria2", "tuic")) "tls" else security
                            EditorCard(stringResource(R.string.editor_section_tls)) {
                                if (proto !in setOf("hysteria2", "tuic")) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        listOf("reality", "tls", "none").forEach { s ->
                                            FilterChip(selected = security == s, onClick = { security = s }, label = { Text(s.uppercase(Locale.US)) })
                                        }
                                    }
                                }
                                if (effSec in setOf("tls", "reality")) {
                                    OutlinedTextField(value = sni, onValueChange = { sni = it }, label = { Text(stringResource(R.string.editor_sni)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    Text(stringResource(R.string.editor_utls_fp), fontSize = 12.sp, color = ModBoxColors.TextMuted)
                                    Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        UTLS_FINGERPRINTS.forEach { fp ->
                                            FilterChip(selected = fingerprint == fp, onClick = { fingerprint = fp }, label = { Text(fp.ifEmpty { stringResource(R.string.editor_none) }) })
                                        }
                                    }
                                    if (effSec == "reality" && fingerprint == "android") {
                                        Surface(
                                            shape = RoundedCornerShape(8.dp),
                                            color = ModBoxColors.Red.copy(alpha = 0.14f),
                                            border = BorderStroke(1.dp, ModBoxColors.Red.copy(alpha = 0.5f))
                                        ) {
                                            Text(
                                                text = stringResource(R.string.editor_reality_android_warn),
                                                color = ModBoxColors.Red,
                                                fontSize = 11.5.sp,
                                                modifier = Modifier.padding(10.dp)
                                            )
                                        }
                                    }
                                    if (effSec == "reality") {
                                        OutlinedTextField(value = pbk, onValueChange = { pbk = it }, label = { Text(stringResource(R.string.editor_reality_pbk)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        OutlinedTextField(value = sid, onValueChange = { sid = it }, label = { Text(stringResource(R.string.editor_reality_sid)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                    } else {
                                        OutlinedTextField(value = alpn, onValueChange = { alpn = it }, label = { Text(stringResource(R.string.editor_alpn)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                                        EditorCheck(stringResource(R.string.editor_allow_insecure), allowInsecure) { allowInsecure = it }
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedTextField(value = tlsMin, onValueChange = { tlsMin = it }, label = { Text(stringResource(R.string.editor_min_tls)) }, singleLine = true, modifier = Modifier.weight(1f))
                                        OutlinedTextField(value = tlsMax, onValueChange = { tlsMax = it }, label = { Text(stringResource(R.string.editor_max_tls)) }, singleLine = true, modifier = Modifier.weight(1f))
                                    }
                                    EditorCheck(stringResource(R.string.editor_disable_sni), disableSni) { disableSni = it }
                                }
                            }
                        }

                        if (proto != "wireguard") {
                            EditorCard(stringResource(R.string.editor_section_mux)) {
                                TextButton(onClick = { showAdvanced = !showAdvanced }, contentPadding = PaddingValues(0.dp)) {
                                    Icon(
                                        imageVector = if (showAdvanced) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                        contentDescription = null,
                                        tint = accent,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Spacer(Modifier.width(4.dp))
                                    Text(
                                        text = stringResource(if (showAdvanced) R.string.editor_hide_mux else R.string.editor_show_mux),
                                        color = accent
                                    )
                                }
                                if (showAdvanced) {
                                    if (proto in setOf("vless", "vmess", "trojan", "shadowsocks")) {
                                        EditorCheck(stringResource(R.string.editor_enable_mux), muxEnabled) { muxEnabled = it }
                                        if (muxEnabled) {
                                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                listOf("h2mux", "smux", "yamux").forEach { mp ->
                                                    FilterChip(selected = muxProtocol == mp, onClick = { muxProtocol = mp }, label = { Text(mp) })
                                                }
                                            }
                                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                                OutlinedTextField(value = muxMaxConns, onValueChange = { muxMaxConns = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_max_conns)) }, singleLine = true, modifier = Modifier.weight(1f))
                                                OutlinedTextField(value = muxMinStreams, onValueChange = { muxMinStreams = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_min_streams)) }, singleLine = true, modifier = Modifier.weight(1f))
                                                OutlinedTextField(value = muxMaxStreams, onValueChange = { muxMaxStreams = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_max_streams)) }, singleLine = true, modifier = Modifier.weight(1f))
                                            }
                                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                                OutlinedTextField(value = muxBrutalUp, onValueChange = { muxBrutalUp = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_brutal_up)) }, singleLine = true, modifier = Modifier.weight(1f))
                                                OutlinedTextField(value = muxBrutalDown, onValueChange = { muxBrutalDown = it.filter { c -> c.isDigit() } }, label = { Text(stringResource(R.string.editor_brutal_down)) }, singleLine = true, modifier = Modifier.weight(1f))
                                            }
                                            EditorCheck(stringResource(R.string.editor_mux_padding), muxPadding) { muxPadding = it }
                                        }
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        listOf("" to "TCP+UDP", "tcp" to "TCP Only", "udp" to "UDP Only").forEach { (dn, lbl) ->
                                            FilterChip(selected = dialNetwork == dn, onClick = { dialNetwork = dn }, label = { Text(lbl) })
                                        }
                                    }
                                    EditorCheck(stringResource(R.string.editor_tcp_fast_open), tcpFastOpen) { tcpFastOpen = it }
                                    EditorCheck(stringResource(R.string.editor_tcp_multipath), tcpMultiPath) { tcpMultiPath = it }
                                }
                            }
                        }

                        EditorCard(stringResource(R.string.editor_section_chain)) {
                            val selectedDetourProfile = detourCandidates.firstOrNull { it.id == chainDetourId }
                            val currentDetourLabel = when {
                                chainDetourId.isBlank() -> stringResource(R.string.editor_chain_none)
                                chainDetourId == WarpGenerator.ACTIVE_DETOUR_ID -> stringResource(R.string.editor_chain_active)
                                selectedDetourProfile != null -> "${selectedDetourProfile.name} (${selectedDetourProfile.protocol.uppercase(Locale.US)})"
                                else -> chainDetourId
                            }

                            Box(modifier = Modifier.fillMaxWidth()) {
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = ModBoxColors.BgElevated,
                                    border = BorderStroke(
                                        1.dp,
                                        if (chainDetourId.isNotBlank()) accent.copy(alpha = 0.5f) else ModBoxColors.Border
                                    ),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { chainDropdownExpanded = true }
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(stringResource(R.string.editor_upstream_detour), fontSize = 10.5.sp, color = ModBoxColors.TextMuted)
                                            Text(
                                                text = currentDetourLabel,
                                                color = if (chainDetourId.isNotBlank()) accent else ModBoxColors.TextPrimary,
                                                fontSize = 13.sp,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                        Icon(
                                            if (chainDropdownExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                            contentDescription = null,
                                            tint = accent
                                        )
                                    }
                                }

                                DropdownMenu(
                                    expanded = chainDropdownExpanded,
                                    onDismissRequest = { chainDropdownExpanded = false },
                                    containerColor = ModBoxColors.BgElevated
                                ) {
                                    DropdownMenuItem(
                                        text = {
                                            Column {
                                                Text(
                                                    stringResource(R.string.editor_chain_none),
                                                    fontWeight = if (chainDetourId.isBlank()) FontWeight.Bold else FontWeight.Medium,
                                                    color = if (chainDetourId.isBlank()) accent else ModBoxColors.TextPrimary,
                                                    fontSize = 13.sp
                                                )
                                                Text(
                                                    stringResource(R.string.editor_chain_none_desc),
                                                    fontSize = 11.sp,
                                                    color = ModBoxColors.TextMuted
                                                )
                                            }
                                        },
                                        onClick = {
                                            chainDetourId = ""
                                            chainDropdownExpanded = false
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = {
                                            Column {
                                                Text(
                                                    stringResource(R.string.editor_chain_active),
                                                    fontWeight = if (chainDetourId == WarpGenerator.ACTIVE_DETOUR_ID) FontWeight.Bold else FontWeight.Medium,
                                                    color = if (chainDetourId == WarpGenerator.ACTIVE_DETOUR_ID) accent else ModBoxColors.TextPrimary,
                                                    fontSize = 13.sp
                                                )
                                                Text(
                                                    stringResource(R.string.editor_chain_active_desc),
                                                    fontSize = 11.sp,
                                                    color = ModBoxColors.TextMuted
                                                )
                                            }
                                        },
                                        onClick = {
                                            chainDetourId = WarpGenerator.ACTIVE_DETOUR_ID
                                            chainDropdownExpanded = false
                                        }
                                    )
                                    detourCandidates.forEach { candidate ->
                                        val chosen = chainDetourId == candidate.id
                                        DropdownMenuItem(
                                            text = {
                                                Column {
                                                    Text(
                                                        "${candidate.name} (${candidate.protocol.uppercase(Locale.US)})",
                                                        fontWeight = if (chosen) FontWeight.Bold else FontWeight.Medium,
                                                        color = if (chosen) accent else ModBoxColors.TextPrimary,
                                                        fontSize = 13.sp
                                                    )
                                                    Text(
                                                        "${candidate.server}:${candidate.port}",
                                                        fontSize = 11.sp,
                                                        color = ModBoxColors.TextMuted
                                                    )
                                                }
                                            },
                                            onClick = {
                                                chainDetourId = candidate.id
                                                chainDropdownExpanded = false
                                            }
                                        )
                                    }
                                }
                            }

                            if (proto == "wireguard" && selectedDetourProfile?.protocol?.equals("ssh", ignoreCase = true) == true) {
                                Text(
                                    stringResource(R.string.editor_ssh_udp_warn),
                                    color = ModBoxColors.Red,
                                    fontSize = 11.5.sp
                                )
                            }

                            Text(
                                stringResource(R.string.editor_chain_hint),
                                color = ModBoxColors.TextMuted,
                                fontSize = 11.5.sp,
                                lineHeight = 15.sp
                            )
                        }
                    }
                }

                HorizontalDivider(color = ModBoxColors.Border)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)
                ) {
                    TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) }
                    OutlinedButton(onClick = { submit(false) }) { Text(stringResource(R.string.action_save)) }
                    Button(
                        onClick = { submit(true) },
                        colors = ButtonDefaults.buttonColors(containerColor = accent, contentColor = ModBoxColors.Bg)
                    ) {
                        Text(
                            stringResource(if (isConnected) R.string.editor_save_reconnect else R.string.editor_save_select),
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun EditorCard(title: String, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ModBoxColors.Card,
        border = BorderStroke(1.dp, ModBoxColors.Border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title.uppercase(Locale.getDefault()), fontSize = 11.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary)
            content()
        }
    }
}

@Composable
private fun EditorCheck(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, fontSize = 13.sp, color = ModBoxColors.TextPrimary, modifier = Modifier.weight(1f).padding(end = 8.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
