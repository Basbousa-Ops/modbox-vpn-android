package com.modbox.vpn.core

import android.util.Base64
import com.google.gson.Gson
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.model.ServerProfile
import java.math.BigDecimal
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder

object UriParser {
    private val gson = Gson()

    private fun b64Decode(text: String): String {
        val cleaned = text.trim().replace("-", "+").replace("_", "/").replace("\\s".toRegex(), "")
        val pad = (4 - cleaned.length % 4) % 4
        val bytes = Base64.decode(cleaned + "=".repeat(pad), Base64.DEFAULT)
        return String(bytes, Charsets.UTF_8)
    }

    private fun urlDecode(s: String?): String {
        if (s.isNullOrEmpty()) return ""
        return try {
            URLDecoder.decode(s, "UTF-8")
        } catch (_: Exception) {
            s
        }
    }

    private fun urlEncode(s: String): String {
        return try {
            URLEncoder.encode(s, "UTF-8").replace("+", "%20")
        } catch (_: Exception) {
            s
        }
    }

    private fun parseHostPortSpec(rawSpec: String): Pair<String, Int?> {
        val s = rawSpec.trim()
        if (s.isEmpty()) return "" to null
        if (s.startsWith("[")) {
            val closeIdx = s.indexOf(']')
            if (closeIdx > 1) {
                val h = s.substring(1, closeIdx).trim()
                val rest = s.substring(closeIdx + 1).trim()
                if (rest.startsWith(":")) {
                    val p = rest.substring(1).trim().toIntOrNull()?.takeIf { it in 1..65535 }
                    return h to p
                }
                return h to null
            }
        }
        val colonCount = s.count { it == ':' }
        if (colonCount == 1) {
            val idx = s.indexOf(':')
            val h = s.substring(0, idx).trim()
            val portStr = s.substring(idx + 1).trim()
            val p = portStr.toIntOrNull()?.takeIf { it in 1..65535 }
            if (p != null) return h to p
            if (portStr.isNotEmpty() && portStr.all { it.isDigit() }) return h to null
        }
        return s to null
    }

    private fun parseQuery(query: String?): Map<String, String> {
        if (query.isNullOrBlank()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (part in query.split("&")) {
            if (part.isBlank()) continue
            val idx = part.indexOf('=')
            if (idx >= 0) {
                map[urlDecode(part.substring(0, idx))] = urlDecode(part.substring(idx + 1))
            } else {
                map[urlDecode(part)] = ""
            }
        }
        return map
    }

    private val SUPPORTED_REALITY_FINGERPRINTS = setOf(
        "chrome", "firefox", "edge", "safari", "ios", "360", "qq", "random", "randomized"
    )

    internal fun sanitizeFingerprint(rawFp: String?, isReality: Boolean): String {
        val fp = (rawFp ?: "").trim().lowercase()
        if (fp.isEmpty()) return if (isReality) "chrome" else ""
        if (fp == "android") return "chrome"
        if (isReality && fp !in SUPPORTED_REALITY_FINGERPRINTS) return "chrome"
        return fp
    }

    private fun boolParam(v: String?): Boolean =
        (v ?: "").trim().lowercase() in setOf("1", "true", "yes", "on")

    private fun buildTransport(net: String, params: Map<String, String>, host: String = "", path: String = ""): JsonObject? {
        return when (net.lowercase()) {
            "", "tcp", "raw", "none" -> {
                val ht = (params["headerType"] ?: params["type"] ?: "").lowercase()
                if (ht == "http") {
                    JsonObject().apply {
                        addProperty("type", "http")
                        if (host.isNotBlank()) {
                            val arr = JsonArray()
                            host.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.add(it) }
                            add("host", arr)
                        }
                        if (path.isNotBlank()) addProperty("path", path)
                    }
                } else null
            }
            "ws" -> JsonObject().apply {
                addProperty("type", "ws")
                addProperty("path", path.ifBlank { "/" })
                if (host.isNotBlank()) {
                    add("headers", JsonObject().apply { addProperty("Host", host) })
                }
                params["ed"]?.toIntOrNull()?.let {
                    addProperty("max_early_data", it)
                    addProperty("early_data_header_name", "Sec-WebSocket-Protocol")
                }
            }
            "grpc" -> JsonObject().apply {
                addProperty("type", "grpc")
                val svc = params["serviceName"] ?: path
                if (svc.isNotBlank()) addProperty("service_name", svc)
            }
            "httpupgrade" -> JsonObject().apply {
                addProperty("type", "httpupgrade")
                addProperty("path", path.ifBlank { "/" })
                if (host.isNotBlank()) addProperty("host", host)
            }
            "h2", "http" -> JsonObject().apply {
                addProperty("type", "http")
                addProperty("path", path.ifBlank { "/" })
                if (host.isNotBlank()) {
                    val arr = JsonArray()
                    host.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.add(it) }
                    add("host", arr)
                }
            }
            else -> null
        }
    }

    private fun buildTls(security: String, params: Map<String, String>, serverHost: String): JsonObject? {
        val sec = security.lowercase()
        if (sec !in setOf("tls", "reality", "xtls")) return null
        val tls = JsonObject()
        tls.addProperty("enabled", true)
        val sni = (params["sni"] ?: params["peer"] ?: params["servername"] ?: serverHost).trim()
        if (sni.isNotBlank()) tls.addProperty("server_name", sni)

        val rawInsecure = params["allowInsecure"]?.takeIf { it.isNotBlank() }
            ?: params["insecure"]?.takeIf { it.isNotBlank() }
        if (sec != "reality") {
            if (rawInsecure != null) {
                tls.addProperty("insecure", boolParam(rawInsecure))
            } else if (sni.isNotBlank() && serverHost.isNotBlank() &&
                sni.lowercase().trim('.') != serverHost.lowercase().trim('.')
            ) {
                // Spoofed SNI (e.g. sni=ea.com on a custom server) cannot match server x509 cert
                tls.addProperty("insecure", true)
            }
        }

        val alpnRaw = params["alpn"] ?: ""
        if (alpnRaw.isNotBlank() && sec != "reality") {
            val arr = JsonArray()
            alpnRaw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.add(it) }
            if (arr.size() > 0) tls.add("alpn", arr)
        }

        val fp = sanitizeFingerprint(params["fp"] ?: params["fingerprint"], isReality = (sec == "reality"))
        if (fp.isNotBlank()) {
            tls.add("utls", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("fingerprint", fp)
            })
        }

        if (sec == "reality") {
            tls.add("reality", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("public_key", params["pbk"] ?: params["publicKey"] ?: "")
                val sid = params["sid"] ?: params["shortId"] ?: ""
                if (sid.isNotBlank()) addProperty("short_id", sid)
            })
        }
        return tls
    }

    fun parseSingle(rawLine: String, subscriptionId: String? = null): ServerProfile? {
        val line = rawLine.trim()
        if (line.isEmpty()) return null
        return try {
            when {
                line.startsWith("vless://", true) -> parseVless(line, subscriptionId)
                line.startsWith("vmess://", true) -> parseVmess(line, subscriptionId)
                line.startsWith("trojan://", true) -> parseTrojan(line, subscriptionId)
                line.startsWith("ss://", true) -> parseShadowsocks(line, subscriptionId)
                line.startsWith("hysteria2://", true) || line.startsWith("hy2://", true) -> parseHysteria2(line, subscriptionId)
                line.startsWith("tuic://", true) -> parseTuic(line, subscriptionId)
                line.startsWith("wireguard://", true) || line.startsWith("wg://", true) -> parseWireguard(line, subscriptionId)
                line.startsWith("ssh://", true) -> parseSsh(line, subscriptionId)
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun parseText(rawText: String, subscriptionId: String? = null): List<ServerProfile> {
        val text = rawText.trim()
        if (text.isEmpty()) return emptyList()

        // 0. Standard WireGuard .conf INI ([Interface] + [Peer])
        if (text.contains("[Interface]", ignoreCase = true) && text.contains("[Peer]", ignoreCase = true)) {
            val wgProfile = parseWireguardConf(text, subscriptionId = subscriptionId)
            if (wgProfile != null) return listOf(wgProfile)
        }

        // 1. Raw sing-box JSON (single outbound or full config with outbounds[])
        if (text.startsWith("{") || text.startsWith("[")) {
            val fromJson = parseSingboxJson(text, subscriptionId)
            if (fromJson.isNotEmpty()) return fromJson
        }

        // 2. Direct lines of share URIs
        val directLines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val parsedDirect = directLines.mapNotNull { parseSingle(it, subscriptionId) }
        if (parsedDirect.isNotEmpty()) return parsedDirect

        // 3. Base64-encoded subscription blob
        return try {
            val decoded = b64Decode(text)
            decoded.lines().map { it.trim() }.filter { it.isNotEmpty() }
                .mapNotNull { parseSingle(it, subscriptionId) }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseSingboxJson(text: String, subscriptionId: String?): List<ServerProfile> {
        val out = mutableListOf<ServerProfile>()
        try {
            val elem = JsonParser.parseString(text)
            val candidates = mutableListOf<JsonObject>()
            when {
                elem.isJsonArray -> elem.asJsonArray.forEach { if (it.isJsonObject) candidates.add(it.asJsonObject) }
                elem.isJsonObject -> {
                    val obj = elem.asJsonObject
                    if (obj.has("outbounds") && obj.get("outbounds").isJsonArray) {
                        obj.getAsJsonArray("outbounds").forEach { if (it.isJsonObject) candidates.add(it.asJsonObject) }
                    }
                    if (obj.has("endpoints") && obj.get("endpoints").isJsonArray) {
                        obj.getAsJsonArray("endpoints").forEach { if (it.isJsonObject) candidates.add(it.asJsonObject) }
                    }
                    if (candidates.isEmpty() && obj.has("type")) {
                        candidates.add(obj)
                    }
                }
            }
            val skipTypes = setOf("direct", "block", "dns", "selector", "urltest")
            val byTag = candidates.mapNotNull { ob ->
                val tag = ob.get("tag")?.asString?.takeIf { it.isNotBlank() }
                if (tag != null) tag to ob else null
            }.toMap()
            val consumedDetourTags = mutableSetOf<String>()
            for (ob in candidates) {
                if (ob.get("type")?.asString?.equals("ssh", true) == true) {
                    val detTag = ob.get("detour")?.asString ?: continue
                    val det = byTag[detTag] ?: continue
                    val dType = det.get("type")?.asString?.lowercase() ?: continue
                    if (dType in setOf("http", "socks")) consumedDetourTags.add(detTag)
                }
            }

            for (obRaw in candidates) {
                var ob = obRaw
                val type = ob.get("type")?.asString?.lowercase() ?: continue
                if (type in skipTypes) continue
                val ownTag = ob.get("tag")?.asString
                if (ownTag != null && ownTag in consumedDetourTags) continue

                if (type == "ssh" && ob.has("detour") && !ob.has("_proxy")) {
                    val det = byTag[ob.get("detour")?.asString]
                    val dType = det?.get("type")?.asString?.lowercase()
                    if (det != null && (dType == "http" || dType == "socks")) {
                        ob = ob.deepCopy()
                        val pCfg = JsonObject().apply {
                            addProperty("mode", dType)
                            addProperty("host", det.get("server")?.asString ?: "")
                            addProperty("port", det.get("server_port")?.asInt ?: if (dType == "http") 443 else 1080)
                            det.get("username")?.asString?.takeIf { it.isNotBlank() }?.let { addProperty("username", it) }
                            det.get("password")?.asString?.takeIf { it.isNotEmpty() }?.let { addProperty("password", it) }
                            if (dType == "http") {
                                det.get("path")?.asString?.takeIf { it.isNotBlank() }?.let { addProperty("path", it) }
                                if (det.get("headers")?.isJsonObject == true) add("headers", det.getAsJsonObject("headers"))
                                val dTls = det.getAsJsonObject("tls")
                                if (dTls?.get("enabled")?.asBoolean == true) {
                                    addProperty("tls", true)
                                    dTls.get("server_name")?.asString?.takeIf { it.isNotBlank() }?.let { addProperty("sni", it) }
                                    if (dTls.has("insecure")) addProperty("allow_insecure", dTls.get("insecure").asBoolean)
                                    dTls.getAsJsonObject("utls")?.get("fingerprint")?.asString?.takeIf { it.isNotBlank() }
                                        ?.let { addProperty("fingerprint", it) }
                                }
                            } else {
                                addProperty("version", det.get("version")?.asString ?: "5")
                            }
                        }
                        ob.add("_proxy", pCfg)
                        ob.remove("detour")
                    }
                }
                val tag = ob.get("tag")?.asString?.takeIf { it.isNotBlank() } ?: "Imported $type"
                val server = ob.get("server")?.asString
                    ?: ob.getAsJsonArray("peers")?.firstOrNull()?.asJsonObject?.get("address")?.asString
                    ?: "custom"
                val port = ob.get("server_port")?.asInt
                    ?: ob.getAsJsonArray("peers")?.firstOrNull()?.asJsonObject?.get("port")?.asInt
                    ?: if (type == "ssh") 22 else 443
                out.add(
                    ServerProfile(
                        name = tag,
                        protocol = type,
                        server = server,
                        port = port,
                        rawUri = "",
                        outboundJson = gson.toJson(ob),
                        subscriptionId = subscriptionId
                    )
                )
            }
        } catch (_: Exception) {
        }
        return out
    }

    private fun parseVless(raw: String, subscriptionId: String?): ServerProfile {
        val uri = URI(raw)
        val params = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Missing host")
        val port = if (uri.port > 0) uri.port else 443
        val uuid = urlDecode(uri.rawUserInfo)
        val name = urlDecode(uri.rawFragment).ifBlank { "VLESS $host:$port" }

        val ob = JsonObject().apply {
            addProperty("type", "vless")
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("uuid", uuid)
            val flow = params["flow"] ?: ""
            if (flow.isNotBlank()) addProperty("flow", flow)
            addProperty("packet_encoding", params["packetEncoding"]?.ifBlank { "xudp" } ?: "xudp")
        }
        val sec = (params["security"] ?: "none").lowercase()
        buildTls(sec, params, host)?.let { ob.add("tls", it) }
        buildTransport(
            params["type"] ?: "tcp",
            params,
            params["host"] ?: "",
            params["path"] ?: ""
        )?.let { ob.add("transport", it) }

        return ServerProfile(
            name = name, protocol = "vless", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseVmess(raw: String, subscriptionId: String?): ServerProfile {
        val body = raw.removePrefix("vmess://").removePrefix("VMESS://")
        val data = JsonParser.parseString(b64Decode(body)).asJsonObject
        val host = data.get("add")?.asString ?: throw IllegalArgumentException("Missing add")
        val port = data.get("port")?.asString?.toIntOrNull() ?: 443
        val uuid = data.get("id")?.asString ?: ""
        val name = data.get("ps")?.asString?.ifBlank { null } ?: "VMess $host:$port"
        val net = data.get("net")?.asString ?: "tcp"
        val tlsFlag = data.get("tls")?.asString ?: ""
        val sni = data.get("sni")?.asString?.ifBlank { null } ?: data.get("host")?.asString ?: host
        val ob = JsonObject().apply {
            addProperty("type", "vmess")
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("uuid", uuid)
            addProperty("security", data.get("scy")?.asString?.ifBlank { "auto" } ?: "auto")
            addProperty("alter_id", data.get("aid")?.asString?.toIntOrNull() ?: 0)
        }
        val params = mapOf(
            "sni" to sni,
            "fp" to (data.get("fp")?.asString ?: ""),
            "alpn" to (data.get("alpn")?.asString ?: ""),
            "headerType" to (data.get("type")?.asString ?: "")
        )
        if (tlsFlag.equals("tls", true)) {
            buildTls("tls", params, host)?.let { ob.add("tls", it) }
        }
        buildTransport(net, params, data.get("host")?.asString ?: "", data.get("path")?.asString ?: "")
            ?.let { ob.add("transport", it) }
        return ServerProfile(
            name = name, protocol = "vmess", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseTrojan(raw: String, subscriptionId: String?): ServerProfile {
        val uri = URI(raw)
        val params = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Missing host")
        val port = if (uri.port > 0) uri.port else 443
        val password = urlDecode(uri.rawUserInfo)
        val name = urlDecode(uri.rawFragment).ifBlank { "Trojan $host:$port" }
        val ob = JsonObject().apply {
            addProperty("type", "trojan")
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("password", password)
        }
        val sec = (params["security"] ?: "tls").lowercase()
        buildTls(sec, params, host)?.let { ob.add("tls", it) }
        buildTransport(params["type"] ?: "tcp", params, params["host"] ?: "", params["path"] ?: "")
            ?.let { ob.add("transport", it) }
        return ServerProfile(
            name = name, protocol = "trojan", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseShadowsocks(raw: String, subscriptionId: String?): ServerProfile {
        val withoutScheme = raw.substring(5)
        val hashIdx = withoutScheme.indexOf('#')
        val name = if (hashIdx >= 0) urlDecode(withoutScheme.substring(hashIdx + 1)) else ""
        val mainPart = (if (hashIdx >= 0) withoutScheme.substring(0, hashIdx) else withoutScheme).substringBefore('?')
        val method: String
        val password: String
        val host: String
        val port: Int
        if (mainPart.contains('@')) {
            val userPart = mainPart.substringBefore('@')
            val hostPart = mainPart.substringAfter('@')
            val creds = if (userPart.contains(':')) urlDecode(userPart) else b64Decode(userPart)
            method = creds.substringBefore(':')
            password = creds.substringAfter(':')
            host = hostPart.substringBeforeLast(':').trim('[', ']')
            port = hostPart.substringAfterLast(':').toInt()
        } else {
            val decoded = b64Decode(mainPart)
            val creds = decoded.substringBefore('@')
            val hostPart = decoded.substringAfter('@')
            method = creds.substringBefore(':')
            password = creds.substringAfter(':')
            host = hostPart.substringBeforeLast(':').trim('[', ']')
            port = hostPart.substringAfterLast(':').toInt()
        }
        val ob = JsonObject().apply {
            addProperty("type", "shadowsocks")
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("method", method)
            addProperty("password", password)
        }
        return ServerProfile(
            name = name.ifBlank { "SS $host:$port" }, protocol = "shadowsocks", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseHysteria2(raw: String, subscriptionId: String?): ServerProfile {
        val normalized = if (raw.startsWith("hy2://", true)) "hysteria2://" + raw.substring(6) else raw
        val uri = URI(normalized)
        val params = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Missing host")
        val port = if (uri.port > 0) uri.port else 443
        val password = urlDecode(uri.rawUserInfo)
        val name = urlDecode(uri.rawFragment).ifBlank { "Hysteria2 $host:$port" }
        val ob = JsonObject().apply {
            addProperty("type", "hysteria2")
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("password", password)
            val obfs = params["obfs"] ?: ""
            if (obfs.isNotBlank()) {
                add("obfs", JsonObject().apply {
                    addProperty("type", obfs)
                    addProperty("password", params["obfs-password"] ?: "")
                })
            }
        }
        buildTls("tls", params, host)?.let { ob.add("tls", it) }
        return ServerProfile(
            name = name, protocol = "hysteria2", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseTuic(raw: String, subscriptionId: String?): ServerProfile {
        val uri = URI(raw)
        val params = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Missing host")
        val port = if (uri.port > 0) uri.port else 443
        val userInfo = urlDecode(uri.rawUserInfo)
        val uuid = userInfo.substringBefore(':')
        val password = userInfo.substringAfter(':', "")
        val name = urlDecode(uri.rawFragment).ifBlank { "TUIC $host:$port" }
        val ob = JsonObject().apply {
            addProperty("type", "tuic")
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("uuid", uuid)
            addProperty("password", password)
            addProperty("congestion_control", params["congestion_control"] ?: "bbr")
            addProperty("udp_relay_mode", params["udp_relay_mode"] ?: "native")
        }
        buildTls("tls", params, host)?.let { ob.add("tls", it) }
        return ServerProfile(
            name = name, protocol = "tuic", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseWireguard(raw: String, subscriptionId: String?): ServerProfile {
        val normalized = if (raw.startsWith("wg://", true)) "wireguard://" + raw.substring(5) else raw
        val uri = URI(normalized)
        val params = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Missing host")
        val port = if (uri.port > 0) uri.port else 51820
        val privateKey = urlDecode(uri.rawUserInfo)
        val name = urlDecode(uri.rawFragment).ifBlank { "WireGuard $host:$port" }
        val addresses = JsonArray().apply {
            (params["address"] ?: "10.0.0.2/32").split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
        }
        val peer = JsonObject().apply {
            addProperty("address", host)
            addProperty("port", port)
            addProperty("public_key", params["publickey"] ?: params["public_key"] ?: "")
            val allowed = JsonArray().apply {
                add("0.0.0.0/0")
                add("::/0")
            }
            add("allowed_ips", allowed)
            val reserved = params["reserved"] ?: ""
            if (reserved.isNotBlank()) {
                val rArr = JsonArray()
                reserved.split(",").mapNotNull { it.trim().toIntOrNull() }.forEach { rArr.add(it) }
                if (rArr.size() == 3) add("reserved", rArr)
            }
        }
        val ob = JsonObject().apply {
            addProperty("type", "wireguard")
            addProperty("private_key", privateKey)
            add("address", addresses)
            addProperty("mtu", params["mtu"]?.toIntOrNull() ?: 1400)
            add("peers", JsonArray().apply { add(peer) })
        }
        return ServerProfile(
            name = name, protocol = "wireguard", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    private fun parseSsh(raw: String, subscriptionId: String?): ServerProfile {
        val uri = URI(raw)
        val params = parseQuery(uri.rawQuery)
        val host = uri.host ?: throw IllegalArgumentException("Missing host")
        val port = if (uri.port > 0) uri.port else 22
        val rawUserInfo = uri.rawUserInfo ?: ""
        var user = if (rawUserInfo.contains(':')) urlDecode(rawUserInfo.substringBefore(':')) else urlDecode(rawUserInfo)
        var password = if (rawUserInfo.contains(':')) urlDecode(rawUserInfo.substringAfter(':')) else ""
        if (user.isBlank()) user = (params["user"] ?: params["username"] ?: "").trim()
        if (password.isEmpty() && !params["password"].isNullOrEmpty()) password = params["password"] ?: ""
        val name = urlDecode(uri.rawFragment).ifBlank { "SSH $host:$port" }

        val ob = JsonObject().apply {
            addProperty("type", "ssh")
            addProperty("server", host)
            addProperty("server_port", port)
            if (user.isNotBlank()) addProperty("user", user)
            if (password.isNotEmpty()) addProperty("password", password)
            val pk = params["privateKey"] ?: params["private_key"] ?: ""
            if (pk.isNotBlank()) addProperty("private_key", pk)
            val passp = params["passphrase"] ?: params["private_key_passphrase"] ?: ""
            if (passp.isNotEmpty()) addProperty("private_key_passphrase", passp)
            val hk = params["hostKey"] ?: params["host_key"] ?: ""
            if (hk.isNotBlank()) {
                val arr = JsonArray()
                hk.lines().map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.add(it) }
                if (arr.size() > 0) add("host_key", arr)
            }
            val cv = params["clientVersion"] ?: params["client_version"] ?: ""
            if (cv.isNotBlank()) addProperty("client_version", cv)
        }

        val proxyUrl = (params["proxy"] ?: "").trim()
        var proxyMode = (params["proxyMode"] ?: params["proxy_mode"] ?: "").trim().lowercase()
        val payloadStr = params["payload"] ?: ""

        if (proxyUrl.contains("://")) {
            val pu = URI(proxyUrl)
            val pScheme = (pu.scheme ?: "").lowercase()
            val pHost = pu.host ?: ""
            if (pHost.isNotBlank()) {
                val pUserInfo = pu.rawUserInfo ?: ""
                val pUser = if (pUserInfo.contains(':')) urlDecode(pUserInfo.substringBefore(':')) else urlDecode(pUserInfo)
                val pPass = if (pUserInfo.contains(':')) urlDecode(pUserInfo.substringAfter(':')) else ""
                if (pScheme in setOf("http", "https")) {
                    val useTls = pScheme == "https" || boolParam(params["tls"])
                    val pCfg = JsonObject().apply {
                        addProperty("mode", "http")
                        addProperty("host", pHost)
                        addProperty("port", if (pu.port > 0) pu.port else if (useTls) 443 else 8080)
                        if (useTls) addProperty("tls", true)
                        if (pUser.isNotBlank()) addProperty("username", pUser)
                        if (pPass.isNotEmpty()) addProperty("password", pPass)
                        pu.rawPath?.takeIf { it.isNotBlank() && it != "/" }?.let { addProperty("path", it) }
                        params["sni"]?.takeIf { it.isNotBlank() }?.let { addProperty("sni", it) }
                        (params["fp"] ?: params["fingerprint"])?.takeIf { it.isNotBlank() }?.let { addProperty("fingerprint", it) }
                        if (boolParam(params["allowInsecure"] ?: params["insecure"])) addProperty("allow_insecure", true)
                        params["host"]?.takeIf { it.isNotBlank() }?.let { h ->
                            add("headers", JsonObject().apply { addProperty("Host", h) })
                        }
                    }
                    ob.add("_proxy", pCfg)
                } else if (pScheme in setOf("socks", "socks5", "socks4", "socks4a")) {
                    val ver = when (pScheme) {
                        "socks4a" -> "4a"
                        "socks4" -> "4"
                        else -> "5"
                    }
                    val pCfg = JsonObject().apply {
                        addProperty("mode", "socks")
                        addProperty("host", pHost)
                        addProperty("port", if (pu.port > 0) pu.port else 1080)
                        addProperty("version", ver)
                        if (pUser.isNotBlank()) addProperty("username", pUser)
                        if (pPass.isNotEmpty()) addProperty("password", pPass)
                    }
                    ob.add("_proxy", pCfg)
                }
            }
        } else if (proxyMode != "none" && (
                proxyMode in setOf("http", "socks", "payload") ||
                    payloadStr.isNotEmpty() ||
                    boolParam(params["tls"]) ||
                    boolParam(params["ssl"]) ||
                    !params["proxyHost"].isNullOrBlank() ||
                    !params["proxy_host"].isNullOrBlank()
                )
        ) {
            if (proxyMode.isEmpty()) proxyMode = "payload"
            val useTls = boolParam(params["tls"] ?: params["ssl"])
            val rawProxyHost = (params["proxyHost"] ?: params["proxy_host"] ?: "").trim()
            val parsedEntries = if (rawProxyHost.isNotEmpty()) {
                rawProxyHost.split(",")
                    .map { parseHostPortSpec(it) }
                    .filter { it.first.isNotEmpty() }
            } else {
                emptyList()
            }
            val entries = if (parsedEntries.isNotEmpty()) parsedEntries else listOf(host to null)
            val explicitProxyPort = (params["proxyPort"] ?: params["proxy_port"])
                ?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 }
            val defaultPPort = when {
                proxyMode == "socks" -> 1080
                useTls -> 443
                else -> 8080
            }
            val pPort = explicitProxyPort ?: entries[0].second ?: defaultPPort

            val rawSni = (params["sni"] ?: "").trim()
            val sniParts = if (rawSni.isEmpty()) emptyList() else rawSni.split(",").map { it.trim() }
            val pairedSnis = entries.indices.map { i ->
                when {
                    sniParts.isEmpty() -> ""
                    sniParts.size == 1 -> sniParts[0]
                    i < sniParts.size -> sniParts[i]
                    else -> ""
                }
            }
            val primarySni = pairedSnis.firstOrNull { it.isNotEmpty() } ?: ""

            val rawDailyMb = (params["hostDailyMb"] ?: params["host_daily_mb"])?.trim()
            val dailyMb = rawDailyMb?.toDoubleOrNull()?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            val rawStrict = params["strictQuota"]?.takeIf { it.isNotBlank() }
                ?: params["strict_quota"]?.takeIf { it.isNotBlank() }
                ?: params["strict_daily_quota"]?.takeIf { it.isNotBlank() }
            val strictQuota = if (rawStrict != null) boolParam(rawStrict) else (dailyMb > 0.0)

            val pCfg = JsonObject().apply {
                addProperty("mode", proxyMode)
                addProperty("host", entries[0].first)
                addProperty("port", pPort)
                (params["proxyUser"] ?: params["proxy_user"])?.takeIf { it.isNotBlank() }?.let { addProperty("username", it) }
                (params["proxyPass"] ?: params["proxy_pass"])?.takeIf { it.isNotEmpty() }?.let { addProperty("password", it) }
                if (proxyMode == "socks") addProperty("version", params["socksVersion"] ?: "5")
                if (proxyMode == "http" || proxyMode == "payload") {
                    if (useTls) addProperty("tls", true)
                    if (primarySni.isNotEmpty()) addProperty("sni", primarySni)
                    (params["fp"] ?: params["fingerprint"])?.takeIf { it.isNotBlank() }?.let { addProperty("fingerprint", it) }
                    val rawAllowInsecure = params["allowInsecure"]?.takeIf { it.isNotBlank() }
                        ?: params["insecure"]?.takeIf { it.isNotBlank() }
                    if (rawAllowInsecure != null) {
                        addProperty("allow_insecure", boolParam(rawAllowInsecure))
                    }
                    params["host"]?.takeIf { it.isNotBlank() }?.let { h ->
                        add("headers", JsonObject().apply { addProperty("Host", h) })
                    }
                    params["path"]?.takeIf { it.isNotBlank() }?.let { addProperty("path", it) }
                }
                if (proxyMode == "payload" && payloadStr.isNotEmpty()) addProperty("payload", payloadStr)

                val hasSinglePortOverride = entries.isNotEmpty() && entries[0].second != null && entries[0].second != pPort
                if (entries.size > 1 || dailyMb > 0.0 || hasSinglePortOverride) {
                    val hostsArr = JsonArray()
                    for (i in entries.indices) {
                        val (eh, ep) = entries[i]
                        val esni = pairedSnis[i]
                        hostsArr.add(JsonObject().apply {
                            addProperty("host", eh)
                            addProperty("sni", esni)
                            if (ep != null && ep != pPort) {
                                addProperty("port", ep)
                            }
                        })
                    }
                    add("hosts", hostsArr)
                }
                if (dailyMb > 0.0 || rawDailyMb != null) {
                    addProperty("host_daily_mb", dailyMb)
                }
                if (dailyMb > 0.0 || rawStrict != null) {
                    addProperty("strict_daily_quota", strictQuota)
                }
            }
            ob.add("_proxy", pCfg)
        }

        return ServerProfile(
            name = name, protocol = "ssh", server = host, port = port,
            rawUri = raw, outboundJson = gson.toJson(ob), subscriptionId = subscriptionId
        )
    }

    fun exportProfileUri(profile: ServerProfile): String {
        val ob = runCatching {
            JsonParser.parseString(profile.outboundJson).takeIf { it.isJsonObject }?.asJsonObject
        }.getOrNull()
        val proto = (ob?.get("type")?.takeIf { it.isJsonPrimitive }?.asString ?: profile.protocol).lowercase()
        if (proto != "ssh" || ob == null) {
            return profile.rawUri.trim()
        }

        val server = ob.get("server")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            ?.takeIf { it.isNotEmpty() } ?: profile.server.trim()
        if (server.isEmpty()) return profile.rawUri.trim()

        val port = runCatching { ob.get("server_port")?.asInt }.getOrNull()?.takeIf { it in 1..65535 }
            ?: profile.port.takeIf { it in 1..65535 }
            ?: 22
        val user = ob.get("user")?.takeIf { it.isJsonPrimitive }?.asString ?: ""
        val password = ob.get("password")?.takeIf { it.isJsonPrimitive }?.asString ?: ""

        val sb = StringBuilder("ssh://")
        if (user.isNotEmpty() || password.isNotEmpty()) {
            sb.append(urlEncode(user))
            if (password.isNotEmpty()) {
                sb.append(':').append(urlEncode(password))
            }
            sb.append('@')
        }
        if (server.contains(':') && !server.startsWith("[")) {
            sb.append('[').append(server).append(']')
        } else {
            sb.append(server)
        }
        sb.append(':').append(port)

        val q = mutableListOf<Pair<String, String>>()
        val px = ob.get("_proxy")?.takeIf { it.isJsonObject }?.asJsonObject
        val mode = px?.get("mode")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase() ?: "none"
        if (px != null && mode != "none") {
            val useTls = px.get("tls")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
            val defaultPort = when {
                mode == "socks" -> 1080
                useTls -> 443
                else -> 8080
            }
            val pPort = runCatching { px.get("port")?.asInt }.getOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
            val primaryHost = px.get("host")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty().ifEmpty { server }
            val primarySni = px.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()

            data class ExportHost(val host: String, val sni: String, val port: Int?)

            val hostItems = mutableListOf<ExportHost>()
            val hostsArr = px.get("hosts")?.takeIf { it.isJsonArray }?.asJsonArray
            if (hostsArr != null) {
                for (el in hostsArr) {
                    when {
                        el.isJsonObject -> {
                            val obj = el.asJsonObject
                            val eh = obj.get("host")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                            if (eh.isNotEmpty()) {
                                val esni = obj.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                                val ep = runCatching { obj.get("port")?.asInt }.getOrNull()?.takeIf { it in 1..65535 }
                                hostItems.add(ExportHost(eh, esni, ep))
                            }
                        }
                        el.isJsonPrimitive -> {
                            val (eh, ep) = parseHostPortSpec(el.asString)
                            if (eh.isNotEmpty()) {
                                hostItems.add(ExportHost(eh, primarySni, ep))
                            }
                        }
                    }
                }
            }
            if (hostItems.isEmpty()) {
                hostItems.add(ExportHost(primaryHost, primarySni, null))
            }

            q.add("proxyMode" to mode)
            q.add("proxyPort" to pPort.toString())

            val proxyHostStr = hostItems.joinToString(",") { item ->
                val ep = item.port
                if (ep != null && ep != pPort) {
                    if (item.host.contains(':') && !item.host.startsWith("[")) {
                        "[${item.host}]:$ep"
                    } else {
                        "${item.host}:$ep"
                    }
                } else {
                    item.host
                }
            }
            q.add("proxyHost" to proxyHostStr)

            val allSnis = hostItems.map { it.sni }
            if (allSnis.any { it.isNotEmpty() }) {
                val distinctSnis = allSnis.distinct()
                if (distinctSnis.size == 1 && distinctSnis[0].isNotEmpty()) {
                    q.add("sni" to distinctSnis[0])
                } else {
                    q.add("sni" to allSnis.joinToString(","))
                }
            }

            if (useTls) {
                q.add("tls" to "1")
            }
            if (px.has("allow_insecure") && px.get("allow_insecure").isJsonPrimitive) {
                val allowInsecure = runCatching { px.get("allow_insecure").asBoolean }.getOrDefault(false)
                if (allowInsecure) {
                    q.add("allowInsecure" to "1")
                } else if (useTls) {
                    q.add("allowInsecure" to "0")
                }
            }

            val dailyMb = runCatching { px.get("host_daily_mb")?.asDouble }.getOrNull()
                ?.takeIf { it.isFinite() && it > 0.0 } ?: 0.0
            if (dailyMb > 0.0) {
                val formattedMb = if (dailyMb == dailyMb.toLong().toDouble()) {
                    dailyMb.toLong().toString()
                } else {
                    BigDecimal.valueOf(dailyMb).stripTrailingZeros().toPlainString()
                }
                q.add("hostDailyMb" to formattedMb)
                val strict = if (px.has("strict_daily_quota") && px.get("strict_daily_quota").isJsonPrimitive) {
                    runCatching { px.get("strict_daily_quota").asBoolean }.getOrDefault(true)
                } else {
                    true
                }
                q.add("strictQuota" to if (strict) "1" else "0")
            } else if (px.has("strict_daily_quota") && px.get("strict_daily_quota").isJsonPrimitive) {
                val strict = runCatching { px.get("strict_daily_quota").asBoolean }.getOrDefault(false)
                if (strict) {
                    q.add("strictQuota" to "1")
                }
            }

            px.get("payload")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotEmpty() }?.let {
                q.add("payload" to it)
            }
            val hdrObj = px.get("headers")?.takeIf { it.isJsonObject }?.asJsonObject
            val hostHdr = hdrObj?.entrySet()
                ?.firstOrNull { it.key.equals("Host", ignoreCase = true) }
                ?.value?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            if (!hostHdr.isNullOrEmpty()) {
                q.add("host" to hostHdr)
            }
            px.get("username")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotBlank() }?.let {
                q.add("proxyUser" to it)
            }
            px.get("password")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotEmpty() }?.let {
                q.add("proxyPass" to it)
            }
            px.get("path")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotBlank() }?.let {
                q.add("path" to it)
            }
            px.get("fingerprint")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotBlank() }?.let {
                q.add("fp" to it)
            }
            if (mode == "socks") {
                px.get("version")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotBlank() }?.let {
                    q.add("socksVersion" to it)
                }
            }
        }

        ob.get("private_key")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotBlank() }?.let {
            q.add("privateKey" to it)
        }
        ob.get("private_key_passphrase")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotEmpty() }?.let {
            q.add("passphrase" to it)
        }
        ob.get("host_key")?.takeIf { it.isJsonArray }?.asJsonArray
            ?.mapNotNull { it.takeIf { e -> e.isJsonPrimitive }?.asString?.trim() }
            ?.filter { it.isNotEmpty() }
            ?.takeIf { it.isNotEmpty() }
            ?.let { q.add("hostKey" to it.joinToString("\n")) }
        ob.get("client_version")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotBlank() }?.let {
            q.add("clientVersion" to it)
        }

        if (q.isNotEmpty()) {
            sb.append('?')
            sb.append(q.joinToString("&") { (k, v) -> "${urlEncode(k)}=${urlEncode(v)}" })
        }
        if (profile.name.isNotBlank()) {
            sb.append('#').append(urlEncode(profile.name))
        }
        return sb.toString()
    }

    fun pingTarget(profile: ServerProfile): Pair<String, Int> {
        if (profile.protocol.equals("ssh", true)) {
            try {
                val ob = JsonParser.parseString(profile.outboundJson).asJsonObject
                val px = ob.getAsJsonObject("_proxy")
                val mode = px?.get("mode")?.asString?.lowercase() ?: "none"
                if (px != null && mode != "none") {
                    val ph = px.get("host")?.asString?.trim().orEmpty()
                    val pp = px.get("port")?.asInt ?: 0
                    if (ph.isNotEmpty() && pp in 1..65535) return ph to pp
                }
            } catch (_: Exception) {
            }
        }
        return profile.server to profile.port
    }

    fun fetchSubscription(url: String, subscriptionId: String): List<ServerProfile> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15000
            readTimeout = 20000
            setRequestProperty("User-Agent", "ModBoxVPN/1.0 Android sing-box")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) throw IllegalStateException("HTTP $code")
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
            return parseText(body, subscriptionId)
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Parses a standard WireGuard `.conf` INI file (Proton VPN Free, Windscribe, Mullvad, etc.)
     * into a sing-box 1.14 WireGuard [ServerProfile], preserving custom in-tunnel `DNS` (`_wg_dns`)
     * and optional 1-click chaining (`_chain.detour_profile_id`).
     */
    fun parseWireguardConf(
        confText: String,
        name: String = "",
        detourProfileId: String = "",
        subscriptionId: String? = null
    ): ServerProfile? {
        var section = ""
        val iface = LinkedHashMap<String, String>()
        val peer = LinkedHashMap<String, String>()
        var commentHint = ""

        for (rawLine in confText.lineSequence()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) continue
            if (trimmed.startsWith("#") || trimmed.startsWith(";")) {
                if (commentHint.isEmpty()) {
                    val candidate = trimmed.trimStart('#', ';', ' ').trim()
                    if (candidate.isNotEmpty() && candidate.length <= 48 && !candidate.contains("=")) {
                        commentHint = candidate
                    }
                }
                continue
            }
            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                section = trimmed.substring(1, trimmed.length - 1).trim().lowercase()
                continue
            }
            val eq = trimmed.indexOf('=')
            if (eq <= 0) continue
            val key = trimmed.substring(0, eq).trim().lowercase()
            val value = trimmed.substring(eq + 1)
                .substringBefore('#')
                .substringBefore(';')
                .trim()
            if (value.isEmpty()) continue
            when (section) {
                "interface" -> iface[key] = value
                "peer" -> if (!peer.containsKey(key)) peer[key] = value
            }
        }

        val privateKey = iface["privatekey"]?.trim().orEmpty()
        val rawAddresses = iface["address"]?.trim().orEmpty()
        val publicKey = peer["publickey"]?.trim().orEmpty()
        val rawEndpoint = peer["endpoint"]?.trim().orEmpty()
        if (privateKey.isEmpty() || rawAddresses.isEmpty() || publicKey.isEmpty() || rawEndpoint.isEmpty()) {
            return null
        }

        // Parse Endpoint: host:port or [ipv6]:port
        val epHost: String
        val epPort: Int
        if (rawEndpoint.startsWith("[")) {
            val closeIdx = rawEndpoint.indexOf(']')
            if (closeIdx <= 1) return null
            epHost = rawEndpoint.substring(1, closeIdx).trim()
            val portPart = rawEndpoint.substring(closeIdx + 1).removePrefix(":").trim()
            epPort = portPart.toIntOrNull()?.takeIf { it in 1..65535 } ?: 51820
        } else {
            val lastColon = rawEndpoint.lastIndexOf(':')
            if (lastColon <= 0) return null
            epHost = rawEndpoint.substring(0, lastColon).trim()
            epPort = rawEndpoint.substring(lastColon + 1).trim().toIntOrNull()?.takeIf { it in 1..65535 } ?: 51820
        }
        if (epHost.isEmpty()) return null

        val addressArr = JsonArray()
        for (part in rawAddresses.split(',')) {
            val item = part.trim()
            if (item.isEmpty()) continue
            val cidr = if (item.contains('/')) item else if (item.contains(':')) "$item/128" else "$item/32"
            addressArr.add(cidr)
        }
        if (addressArr.size() == 0) return null

        // Extract first IPv4 literal from DNS= (e.g. 10.2.0.1 for Proton Free, 1.1.1.1 for WARP)
        val wgDns = iface["dns"]?.split(',')
            ?.map { it.trim() }
            ?.firstOrNull { candidate ->
                val parts = candidate.split('.')
                parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() in 0..255) }
            }.orEmpty()

        val cleanDetour = detourProfileId.trim()
        val defaultMtu = if (cleanDetour.isNotEmpty()) 1280 else 1420
        val mtu = iface["mtu"]?.toIntOrNull()?.coerceIn(576, 1500) ?: defaultMtu
        val presharedKey = peer["presharedkey"]?.trim().orEmpty()
        val keepalive = peer["persistentkeepalive"]?.toIntOrNull()?.takeIf { it > 0 } ?: 25

        val allowedIpsArr = JsonArray()
        val rawAllowed = peer["allowedips"]?.trim().orEmpty()
        if (rawAllowed.isNotEmpty()) {
            rawAllowed.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { allowedIpsArr.add(it) }
        }
        if (allowedIpsArr.size() == 0) {
            allowedIpsArr.add("0.0.0.0/0")
            allowedIpsArr.add("::/0")
        }

        val peerObj = JsonObject().apply {
            addProperty("address", epHost)
            addProperty("port", epPort)
            addProperty("public_key", publicKey)
            if (presharedKey.isNotEmpty()) addProperty("pre_shared_key", presharedKey)
            add("allowed_ips", allowedIpsArr)
            addProperty("persistent_keepalive_interval", keepalive)
        }

        val ob = JsonObject().apply {
            addProperty("type", "wireguard")
            add("address", addressArr)
            addProperty("private_key", privateKey)
            addProperty("mtu", mtu)
            addProperty("workers", 4)
            addProperty("udp_timeout", "5m")
            add("peers", JsonArray().apply { add(peerObj) })
            if (wgDns.isNotEmpty()) {
                addProperty("_wg_dns", wgDns)
            }
            if (cleanDetour.isNotEmpty()) {
                add("_chain", JsonObject().apply {
                    addProperty("detour_profile_id", cleanDetour)
                })
            }
        }

        val resolvedName = name.trim().ifEmpty {
            commentHint.ifEmpty { "WireGuard ($epHost)" }
        }
        return ServerProfile(
            name = resolvedName,
            protocol = "wireguard",
            server = epHost,
            port = epPort,
            rawUri = "",
            outboundJson = gson.toJson(ob),
            subscriptionId = subscriptionId
        )
    }

    fun tcpPing(host: String, port: Int, timeoutMs: Int = 3000): Int? {
        return try {
            val start = System.nanoTime()
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), timeoutMs)
            }
            ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
        } catch (_: Exception) {
            null
        }
    }
}
