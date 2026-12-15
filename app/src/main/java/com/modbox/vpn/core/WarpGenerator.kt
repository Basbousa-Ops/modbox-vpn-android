package com.modbox.vpn.core

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.ServerProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.ProtocolException
import java.net.Proxy
import java.net.URL
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Pure-Kotlin Cloudflare WARP registration & RFC 7748 X25519 keypair generator.
 *
 * Works across all Android API levels (24–36) and plain JVM tests with zero extra dependencies.
 */
object WarpGenerator {
    const val ACTIVE_DETOUR_ID = "__active__"
    const val DEFAULT_PORT = 2408
    const val DEFAULT_MTU = 1280
    const val DEFAULT_CLEAN_ENDPOINT_V4 = "188.114.97.3"
    const val DEFAULT_FALLBACK_ENDPOINT_V4 = DEFAULT_CLEAN_ENDPOINT_V4
    const val DEFAULT_CLOUDFLARE_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

    val RECOMMENDED_PORTS: List<Int> = listOf(2408, 500, 1701, 4500)
    val CLEAN_ENDPOINT_CANDIDATES: List<String> = listOf(
        "188.114.97.3",
        "188.114.99.3",
        "188.114.96.3",
        "188.114.98.3",
        "162.159.192.1"
    )
    val RESTRICTED_GOOGLE_REGIONS: Set<String> = setOf("RU", "BY", "CN", "IR", "KP", "SY", "CU", "HK")
    val GEMINI_TASK_EXCLUDED_REGIONS: Set<String> = setOf(
        "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
        "HU", "IS", "IE", "IT", "LV", "LI", "LT", "LU", "MT", "NL", "NO", "PL",
        "PT", "RO", "SK", "SI", "ES", "SE", "CH", "GB"
    )
    val GEMINI_TASK_SUPPORTED_REGIONS: Set<String> = setOf("US", "CA", "JP", "KR", "AU", "IN")

    private val API_VERSIONS = listOf("v0a2158", "v0a4005", "v0a2483")
    private val gson = GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create()

    // Curve25519 parameters (RFC 7748 Section 4.1 & 5)
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val P_MINUS_2: BigInteger = P.subtract(BigInteger.valueOf(2))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val BASE_POINT_U: ByteArray = ByteArray(32).apply { this[0] = 9 }

    private const val B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    data class WarpAccountData(
        val accountId: String,
        val privateKey: String,
        val publicKey: String,
        val peerPublicKey: String,
        val addressV4: String,
        val addressV6: String,
        val endpointV4: String,
        val reserved: List<Int>
    )

    data class ChainHealthResult(
        val ok: Boolean,
        val exitIp: String = "",
        val exitIpv6: String = "",
        val colo: String = "",
        val loc: String = "",
        val warp: String = "",
        val country: String = "",
        val countryCode: String = "",
        val isp: String = "",
        val org: String = "",
        val asn: String = "",
        val hosting: Boolean = false,
        val proxyFlag: Boolean = false,
        val mobile: Boolean = false,
        val purityGrade: String = "",
        val googleGl: String = "",
        val geminiStatus: String = "",
        val geminiTaskStatus: String = "",
        val chatgptStatus: String = "",
        val latencyMs: Long = 0L,
        val isClean: Boolean = false,
        val summary: String = "",
        val error: String = ""
    )

    /**
     * Generates a fresh WireGuard/X25519 keypair using pure-Kotlin RFC 7748 scalar multiplication.
     *
     * @return Pair of (privateKeyBase64, publicKeyBase64)
     */
    fun generateWgKeypair(): Pair<String, String> {
        val priv = ByteArray(32)
        SecureRandom().nextBytes(priv)
        clampScalarInPlace(priv)
        val pub = x25519PublicKey(priv)
        return base64Encode(priv) to base64Encode(pub)
    }

    /**
     * Computes X25519(privateKey, 9) per RFC 7748 Section 5.
     * Does not mutate the caller's byte array.
     */
    internal fun x25519PublicKey(privateKey: ByteArray): ByteArray =
        x25519(privateKey, BASE_POINT_U)

    /**
     * Pure-Kotlin RFC 7748 X25519 Montgomery ladder using [java.math.BigInteger].
     */
    internal fun x25519(scalarBytes: ByteArray, uCoordinateBytes: ByteArray): ByteArray {
        require(scalarBytes.size == 32) { "X25519 scalar must be 32 bytes" }
        require(uCoordinateBytes.size == 32) { "X25519 u-coordinate must be 32 bytes" }

        val clamped = scalarBytes.copyOf()
        clampScalarInPlace(clamped)
        val k = decodeLittleEndian(clamped)

        val uCopy = uCoordinateBytes.copyOf()
        uCopy[31] = (uCopy[31].toInt() and 127).toByte()
        val x1 = decodeLittleEndian(uCopy).mod(P)

        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap != 0) {
                val tx = x2
                x2 = x3
                x3 = tx
                val tz = z2
                z2 = z3
                z3 = tz
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)

            val daPlusCb = da.add(cb).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e).mod(P)).mod(P)).mod(P)
        }

        if (swap != 0) {
            val tx = x2
            x2 = x3
            x3 = tx
            val tz = z2
            z2 = z3
            z3 = tz
        }

        val result = x2.multiply(z2.modPow(P_MINUS_2, P)).mod(P)
        return encodeLittleEndian(result)
    }

    private fun clampScalarInPlace(scalar: ByteArray) {
        scalar[0] = (scalar[0].toInt() and 248).toByte()
        scalar[31] = (scalar[31].toInt() and 127).toByte()
        scalar[31] = (scalar[31].toInt() or 64).toByte()
    }

    private fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        val be = ByteArray(bytes.size)
        for (i in bytes.indices) {
            be[bytes.size - 1 - i] = bytes[i]
        }
        return BigInteger(1, be)
    }

    private fun encodeLittleEndian(value: BigInteger): ByteArray {
        val out = ByteArray(32)
        val be = value.toByteArray()
        var outIdx = 0
        for (i in be.size - 1 downTo 0) {
            if (outIdx >= 32) break
            out[outIdx++] = be[i]
        }
        return out
    }

    internal fun base64Encode(data: ByteArray): String {
        val sb = StringBuilder(((data.size + 2) / 3) * 4)
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val hasB1 = i + 1 < data.size
            val hasB2 = i + 2 < data.size
            val b1 = if (hasB1) data[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) data[i + 2].toInt() and 0xFF else 0
            val triple = (b0 shl 16) or (b1 shl 8) or b2
            sb.append(B64_ALPHABET[(triple ushr 18) and 0x3F])
            sb.append(B64_ALPHABET[(triple ushr 12) and 0x3F])
            sb.append(if (hasB1) B64_ALPHABET[(triple ushr 6) and 0x3F] else '=')
            sb.append(if (hasB2) B64_ALPHABET[triple and 0x3F] else '=')
            i += 3
        }
        return sb.toString()
    }

    internal fun base64Decode(input: String): ByteArray {
        val clean = input.trim().replace('-', '+').replace('_', '/')
        val out = ByteArrayOutputStream((clean.length * 3) / 4)
        var buf = 0
        var bits = 0
        for (ch in clean) {
            if (ch == '=' || ch.isWhitespace()) continue
            val v = when (ch) {
                in 'A'..'Z' -> ch - 'A'
                in 'a'..'z' -> ch - 'a' + 26
                in '0'..'9' -> ch - '0' + 52
                '+' -> 62
                '/' -> 63
                else -> -1
            }
            if (v < 0) continue
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((buf ushr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }

    private fun isIpv4Literal(host: String): Boolean {
        val parts = host.trim().split('.')
        return parts.size == 4 && parts.all { p ->
            p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() in 0..255)
        }
    }

    private fun isoUtcNow(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date())
    }

    private fun openCloudflareConnection(urlStr: String, proxy: Proxy?, timeoutMs: Int): HttpURLConnection {
        val url = URL(urlStr)
        val conn = (if (proxy != null) url.openConnection(proxy) else url.openConnection()) as HttpURLConnection
        conn.connectTimeout = timeoutMs
        conn.readTimeout = timeoutMs
        conn.useCaches = false
        conn.doInput = true
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8")
        conn.setRequestProperty("Accept", "application/json")
        conn.setRequestProperty("User-Agent", "okhttp/3.12.1")
        conn.setRequestProperty("CF-Client-Version", "a-6.11-2223")
        return conn
    }

    private fun readResponseBody(conn: HttpURLConnection): String {
        val stream = try {
            conn.inputStream
        } catch (_: IOException) {
            conn.errorStream
        } ?: return ""
        return stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
    }

    private fun executeJsonRequest(
        urlStr: String,
        method: String,
        bodyJson: String,
        bearerToken: String? = null,
        proxy: Proxy? = null,
        timeoutMs: Int = 12_000
    ): Pair<Int, String> {
        val conn = openCloudflareConnection(urlStr, proxy, timeoutMs)
        try {
            if (method.equals("PATCH", ignoreCase = true)) {
                try {
                    conn.requestMethod = "PATCH"
                } catch (_: ProtocolException) {
                    conn.setRequestProperty("X-HTTP-Method-Override", "PATCH")
                    conn.requestMethod = "POST"
                }
            } else {
                conn.requestMethod = method
            }
            if (!bearerToken.isNullOrBlank()) {
                conn.setRequestProperty("Authorization", "Bearer $bearerToken")
            }
            val payload = bodyJson.toByteArray(Charsets.UTF_8)
            conn.setFixedLengthStreamingMode(payload.size)
            conn.outputStream.use { it.write(payload) }
            val code = conn.responseCode
            val resp = readResponseBody(conn)
            return code to resp
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Registers a free Cloudflare WARP account via POST + PATCH `{"warp_enabled": true}`.
     */
    suspend fun registerWarpAccount(timeoutMs: Int = 12_000): WarpAccountData = withContext(Dispatchers.IO) {
        val (privateKeyB64, publicKeyB64) = generateWgKeypair()
        val regBodyObj = JsonObject().apply {
            addProperty("key", publicKeyB64)
            addProperty("install_id", "")
            addProperty("fcm_token", "")
            addProperty("tos", isoUtcNow())
            addProperty("model", "Android")
            addProperty("serial_number", "")
            addProperty("locale", "en_US")
        }
        val regBody = gson.toJson(regBodyObj)
        val enableBody = """{"warp_enabled":true}"""

        val proxyCandidates: List<Proxy?> = if (AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED) {
            val mixedPort = AppRepository.engineSettings.value.mixedPort
            listOf(
                Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort)),
                null
            )
        } else {
            listOf(null)
        }

        val errors = mutableListOf<String>()
        for (proxy in proxyCandidates) {
            val routeLabel = if (proxy != null) "via VPN proxy" else "direct"
            for (ver in API_VERSIONS) {
                val baseUrl = "https://api.cloudflareclient.com/$ver/reg"
                try {
                    val (postCode, postBody) = executeJsonRequest(
                        urlStr = baseUrl,
                        method = "POST",
                        bodyJson = regBody,
                        proxy = proxy,
                        timeoutMs = timeoutMs
                    )
                    if (postCode !in 200..299) {
                        errors.add("$ver ($routeLabel) POST HTTP $postCode")
                        continue
                    }

                    val parsed = JsonParser.parseString(postBody).asJsonObject
                    val regData = if (parsed.has("result") && parsed.get("result").isJsonObject) {
                        parsed.getAsJsonObject("result")
                    } else {
                        parsed
                    }
                    val accountId = regData.get("id")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    val token = regData.get("token")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    if (accountId.isEmpty() || token.isEmpty()) {
                        errors.add("$ver ($routeLabel) missing account id/token")
                        continue
                    }

                    // Activate WARP on the newly registered device (starts disabled until PATCHed!)
                    val (patchCode, patchBody) = executeJsonRequest(
                        urlStr = "$baseUrl/$accountId",
                        method = "PATCH",
                        bodyJson = enableBody,
                        bearerToken = token,
                        proxy = proxy,
                        timeoutMs = timeoutMs
                    )
                    if (patchCode !in 200..299) {
                        errors.add("$ver ($routeLabel) PATCH HTTP $patchCode")
                        continue
                    }

                    val patchedObj = try {
                        val p = JsonParser.parseString(patchBody).asJsonObject
                        if (p.has("result") && p.get("result").isJsonObject) p.getAsJsonObject("result") else p
                    } catch (_: Exception) {
                        null
                    }

                    val cfgObj = patchedObj?.get("config")?.takeIf { it.isJsonObject }?.asJsonObject
                        ?: regData.get("config")?.takeIf { it.isJsonObject }?.asJsonObject
                        ?: throw IOException("Cloudflare WARP response missing 'config' block")

                    val ifaceObj = cfgObj.get("interface")?.takeIf { it.isJsonObject }?.asJsonObject
                    val addrsObj = ifaceObj?.get("addresses")?.takeIf { it.isJsonObject }?.asJsonObject
                    val rawV4 = addrsObj?.get("v4")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    val rawV6 = addrsObj?.get("v6")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    val addressV4 = rawV4.substringBefore('/').trim().ifEmpty { "172.16.0.2" }
                    val addressV6 = rawV6.substringBefore('/').trim()

                    val peer0 = cfgObj.get("peers")?.takeIf { it.isJsonArray }?.asJsonArray
                        ?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
                    val peerPublicKey = peer0?.get("public_key")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                        ?.ifEmpty { DEFAULT_CLOUDFLARE_PUBKEY }
                        ?: DEFAULT_CLOUDFLARE_PUBKEY

                    val epObj = peer0?.get("endpoint")?.takeIf { it.isJsonObject }?.asJsonObject
                    val rawEpV4 = epObj?.get("v4")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    val candidateEpV4 = rawEpV4.substringBefore(':').trim()
                    val endpointV4 = if (isIpv4Literal(candidateEpV4)) candidateEpV4 else DEFAULT_FALLBACK_ENDPOINT_V4

                    val clientId = cfgObj.get("client_id")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                    val reserved = if (clientId.isNotEmpty()) {
                        val decoded = base64Decode(clientId)
                        if (decoded.size >= 3) {
                            listOf(
                                decoded[0].toInt() and 0xFF,
                                decoded[1].toInt() and 0xFF,
                                decoded[2].toInt() and 0xFF
                            )
                        } else {
                            emptyList()
                        }
                    } else {
                        emptyList()
                    }

                    return@withContext WarpAccountData(
                        accountId = accountId,
                        privateKey = privateKeyB64,
                        publicKey = publicKeyB64,
                        peerPublicKey = peerPublicKey,
                        addressV4 = addressV4,
                        addressV6 = addressV6,
                        endpointV4 = endpointV4,
                        reserved = reserved
                    )
                } catch (e: Exception) {
                    errors.add("$ver ($routeLabel): ${e.message ?: e.javaClass.simpleName}")
                }
            }
        }
        throw IOException("Cloudflare WARP registration failed: ${errors.joinToString("; ").ifEmpty { "unknown error" }}")
    }

    internal fun resolveCleanEndpointV4(
        rawEndpointV4: String,
        endpointOverride: String = "",
        preferCleanEndpoint: Boolean = true
    ): String {
        val overrideTrim = endpointOverride.trim()
        if (overrideTrim.isNotEmpty() && isIpv4Literal(overrideTrim)) {
            return overrideTrim
        }
        val rawTrim = rawEndpointV4.trim()
        if (preferCleanEndpoint && (rawTrim.startsWith("162.159.192.") || !isIpv4Literal(rawTrim))) {
            return DEFAULT_CLEAN_ENDPOINT_V4
        }
        return if (isIpv4Literal(rawTrim)) rawTrim else DEFAULT_CLEAN_ENDPOINT_V4
    }

    /**
     * Builds a low-latency sing-box 1.14 WireGuard endpoint JSON object for Cloudflare WARP.
     */
    fun buildWarpOutboundJson(
        data: WarpAccountData,
        detourProfileId: String = ACTIVE_DETOUR_ID,
        port: Int = DEFAULT_PORT,
        mtu: Int = DEFAULT_MTU,
        endpointOverride: String = "",
        preferCleanEndpoint: Boolean = true
    ): JsonObject {
        val resolvedPort = if (port in 1..65535) port else DEFAULT_PORT
        val resolvedMtu = if (mtu in 1280..1500) mtu else DEFAULT_MTU
        val resolvedEndpointV4 = resolveCleanEndpointV4(
            rawEndpointV4 = data.endpointV4,
            endpointOverride = endpointOverride,
            preferCleanEndpoint = preferCleanEndpoint
        )
        val addrArr = JsonArray().apply {
            add("${data.addressV4}/32")
            if (data.addressV6.isNotBlank()) {
                add("${data.addressV6}/128")
            }
        }
        val peerObj = JsonObject().apply {
            addProperty("address", resolvedEndpointV4)
            addProperty("port", resolvedPort)
            addProperty("public_key", data.peerPublicKey)
            add("allowed_ips", JsonArray().apply {
                add("0.0.0.0/0")
                add("::/0")
            })
            if (data.reserved.size == 3) {
                add("reserved", JsonArray().apply {
                    data.reserved.forEach { add(it) }
                })
            }
            addProperty("persistent_keepalive_interval", 25)
        }
        return JsonObject().apply {
            addProperty("type", "wireguard")
            add("address", addrArr)
            addProperty("private_key", data.privateKey)
            addProperty("mtu", resolvedMtu)
            addProperty("workers", 4)
            addProperty("udp_timeout", "5m")
            add("peers", JsonArray().apply { add(peerObj) })
            addProperty("_warp", true)
            val cleanDetour = detourProfileId.trim()
            if (cleanDetour.isNotEmpty()) {
                add("_chain", JsonObject().apply {
                    addProperty("detour_profile_id", cleanDetour)
                })
            }
        }
    }

    /**
     * Registers a fresh free Cloudflare WARP profile, builds its low-latency sing-box 1.14 JSON,
     * saves it into [AppRepository], and returns [Result.success] with the created [ServerProfile].
     */
    suspend fun generateAndSaveWarpProfile(
        name: String = "",
        detourProfileId: String = ACTIVE_DETOUR_ID,
        port: Int = DEFAULT_PORT,
        endpointIp: String = ""
    ): Result<ServerProfile> = withContext(Dispatchers.IO) {
        try {
            val resolvedPort = if (port in 1..65535) port else DEFAULT_PORT
            val cleanDetour = detourProfileId.trim()
            val account = registerWarpAccount()
            val resolvedEndpoint = resolveCleanEndpointV4(
                rawEndpointV4 = account.endpointV4,
                endpointOverride = endpointIp,
                preferCleanEndpoint = true
            )
            val outboundObj = buildWarpOutboundJson(
                data = account,
                detourProfileId = cleanDetour,
                port = resolvedPort,
                mtu = DEFAULT_MTU,
                endpointOverride = resolvedEndpoint,
                preferCleanEndpoint = true
            )
            val resolvedName = name.trim().ifEmpty {
                if (cleanDetour.isNotEmpty()) "Cloudflare WARP (Chained)" else "Cloudflare WARP"
            }
            val profile = ServerProfile(
                name = resolvedName,
                protocol = "wireguard",
                server = resolvedEndpoint,
                port = resolvedPort,
                rawUri = "",
                outboundJson = gson.toJson(outboundObj)
            )
            AppRepository.upsertProfile(profile)
            val chainDesc = when {
                cleanDetour == ACTIVE_DETOUR_ID -> "chained via Active Server"
                cleanDetour.isNotEmpty() -> "chained via $cleanDetour"
                else -> "direct"
            }
            AppRepository.addLog(
                "WARP",
                "Generated Cloudflare WARP profile '${profile.name}' ($resolvedEndpoint:$resolvedPort, $chainDesc)."
            )
            Result.success(profile)
        } catch (e: Exception) {
            AppRepository.addLog("ERROR", "WARP generation failed: ${e.message ?: e.javaClass.simpleName}")
            Result.failure(e)
        }
    }

    /**
     * Creates and saves a direct full-speed Cloudflare WARP MASQUE profile powered by `libusque.so`.
     */
    fun createAndSaveWarpMasqueProfile(
        name: String = "Cloudflare WARP MASQUE (Direct)",
        http2: Boolean = false
    ): ServerProfile {
        val outboundObj = JsonObject().apply {
            addProperty("type", "socks")
            addProperty("server", "127.0.0.1")
            addProperty("server_port", 1080)
            addProperty("version", "5")
            addProperty("_warp", true)
            add("_warp_masque", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("http2", http2)
                addProperty("connect_port", 443)
                addProperty("mtu", DEFAULT_MTU)
            })
        }
        val profile = ServerProfile(
            name = name.trim().ifEmpty { "Cloudflare WARP MASQUE (Direct)" },
            protocol = "masque",
            server = "162.159.198.2",
            port = 443,
            rawUri = "",
            outboundJson = gson.toJson(outboundObj)
        )
        AppRepository.upsertProfile(profile)
        AppRepository.selectProfile(profile.id)
        AppRepository.addLog(
            "MASQUE",
            "Created Cloudflare WARP MASQUE profile '${profile.name}' (162.159.198.2:443, HTTP/3 QUIC)."
        )
        return profile
    }

    private fun readBoundedText(conn: HttpURLConnection, maxBytes: Int): String {
        val stream = try {
            conn.inputStream
        } catch (_: IOException) {
            conn.errorStream
        } ?: return ""
        return stream.use { inp ->
            val out = ByteArrayOutputStream(minOf(maxBytes, 16_384))
            val buf = ByteArray(4096)
            var total = 0
            while (total < maxBytes) {
                val toRead = minOf(buf.size, maxBytes - total)
                val n = inp.read(buf, 0, toRead)
                if (n <= 0) break
                out.write(buf, 0, n)
                total += n
            }
            out.toString(Charsets.UTF_8.name())
        }
    }

    /**
     * Probes the active VPN tunnel through the local sing-box mixed HTTP proxy (`127.0.0.1:mixedPort`)
     * to check Cloudflare exit IP/PoP/WARP status, YouTube/Google GeoIP (`INNERTUBE_CONTEXT_GL`),
     * Gemini reachability/cleanliness, and ChatGPT reachability.
     */
    suspend fun checkActiveChainHealth(): ChainHealthResult = withContext(Dispatchers.IO) {
        if (AppRepository.vpnState.value.phase != ConnectionPhase.CONNECTED) {
            return@withContext ChainHealthResult(
                ok = false,
                summary = "VPN is not connected.",
                error = "Connect the VPN first to check active chain health."
            )
        }
        val mixedPort = AppRepository.engineSettings.value.mixedPort
        val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort))
        val userAgent = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"

        var exitIp = ""
        var colo = ""
        var loc = ""
        var warp = ""
        var latencyMs = 0L

        // 1. Cloudflare trace
        try {
            val t0 = System.currentTimeMillis()
            val conn = (URL("https://www.cloudflare.com/cdn-cgi/trace").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 8_000
                useCaches = false
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", userAgent)
            }
            val traceText = try {
                val _code = conn.responseCode
                latencyMs = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                readBoundedText(conn, 8_192)
            } finally {
                conn.disconnect()
            }
            for (line in traceText.lineSequence()) {
                val idx = line.indexOf('=')
                if (idx <= 0) continue
                val k = line.substring(0, idx).trim()
                val v = line.substring(idx + 1).trim()
                when (k) {
                    "ip" -> exitIp = v
                    "colo" -> colo = v
                    "loc" -> loc = v.uppercase(Locale.US)
                    "warp" -> warp = v
                }
            }
        } catch (e: Exception) {
            val errMsg = "Cloudflare trace probe failed: ${e.message ?: e.javaClass.simpleName}"
            AppRepository.addLog("WARN", errMsg)
            return@withContext ChainHealthResult(
                ok = false,
                summary = "Trace probe failed (${e.message ?: e.javaClass.simpleName})",
                error = errMsg
            )
        }

        if (exitIp.isBlank()) {
            return@withContext ChainHealthResult(
                ok = false,
                summary = "Could not determine exit IP from Cloudflare trace.",
                error = "Empty exit IP from Cloudflare trace."
            )
        }

        // 2. YouTube INNERTUBE_CONTEXT_GL -> Google Region (GL)
        var googleGl = ""
        try {
            val conn = (URL("https://www.youtube.com/").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 8_000
                useCaches = false
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", userAgent)
                setRequestProperty("Accept-Language", "en-US,en;q=0.9")
            }
            val ytHtml = try {
                val _code = conn.responseCode
                readBoundedText(conn, 180 * 1024)
            } finally {
                conn.disconnect()
            }
            val match = Regex(""""INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"""").find(ytHtml)
                ?: Regex(""""gl"\s*:\s*"([A-Z]{2})"""").find(ytHtml)
            if (match != null) {
                googleGl = match.groupValues[1].uppercase(Locale.US)
            }
        } catch (_: Exception) {
        }

        // 3. Gemini status
        val geminiStatus = try {
            val conn = (URL("https://gemini.google.com/app").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 8_000
                useCaches = false
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", userAgent)
                setRequestProperty("Accept-Language", "en-US,en;q=0.9")
            }
            try {
                val code = conn.responseCode
                val location = conn.getHeaderField("Location").orEmpty()
                val body = readBoundedText(conn, 32 * 1024)
                when {
                    location.contains("/sorry", ignoreCase = true) ||
                        location.contains("google.com/sorry", ignoreCase = true) ||
                        body.contains("g-recaptcha", ignoreCase = true) ||
                        body.contains("/sorry/index", ignoreCase = true) -> "captcha"
                    location.contains("/faq", ignoreCase = true) ||
                        location.contains("unsupported", ignoreCase = true) ||
                        body.contains("isn't currently supported in your country", ignoreCase = true) ||
                        body.contains("not available in your country", ignoreCase = true) ||
                        code == 451 -> "geo_blocked"
                    code in 200..399 -> "clean"
                    code == 403 -> "geo_blocked"
                    else -> "error"
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
            "error"
        }

        // 4. ChatGPT status
        val chatgptStatus = try {
            val conn = (URL("https://chatgpt.com/").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 8_000
                useCaches = false
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", userAgent)
            }
            try {
                val code = conn.responseCode
                val cfMitigated = conn.getHeaderField("cf-mitigated").orEmpty()
                val body = readBoundedText(conn, 32 * 1024)
                when {
                    cfMitigated.contains("challenge", ignoreCase = true) ||
                        code in setOf(403, 429) ||
                        body.contains("cf-chl-bypass", ignoreCase = true) ||
                        body.contains("challenge-platform", ignoreCase = true) ||
                        body.contains("Just a moment...", ignoreCase = true) -> "challenge"
                    code in 200..399 -> "clean"
                    else -> "error"
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
            "error"
        }

        // 5. ip-api.com CleanIP Audit (Country, ASN/Org, Hosting/Datacenter, Proxy, Mobile)
        var country = ""
        var countryCode = loc
        var isp = ""
        var org = ""
        var asn = ""
        var hosting = false
        var proxyFlag = false
        var mobile = false
        try {
            val conn = (URL("http://ip-api.com/json/?fields=status,country,countryCode,isp,org,as,hosting,proxy,mobile,query").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 8_000
                useCaches = false
                setRequestProperty("User-Agent", userAgent)
            }
            val ipApiBody = try {
                val _code = conn.responseCode
                readBoundedText(conn, 8_192)
            } finally {
                conn.disconnect()
            }
            val obj = JsonParser.parseString(ipApiBody).takeIf { it.isJsonObject }?.asJsonObject
            if (obj?.get("status")?.takeIf { it.isJsonPrimitive }?.asString == "success") {
                country = obj.get("country")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                countryCode = obj.get("countryCode")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.uppercase(Locale.US)?.ifEmpty { loc } ?: loc
                isp = obj.get("isp")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                org = obj.get("org")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                asn = obj.get("as")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                hosting = obj.get("hosting")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
                proxyFlag = obj.get("proxy")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
                mobile = obj.get("mobile")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
            }
        } catch (_: Exception) {
        }

        // 6. Dual-Stack Exit Probes (api.ipify.org for IPv4 + api64.ipify.org for IPv6)
        var exitIpv4 = if (exitIp.contains('.')) exitIp else ""
        var exitIpv6 = if (exitIp.contains(':')) exitIp else ""
        try {
            val conn4 = (URL("https://api.ipify.org").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 6_000
                readTimeout = 6_000
                useCaches = false
                setRequestProperty("User-Agent", userAgent)
            }
            val ip4 = try {
                if (conn4.responseCode in 200..299) readBoundedText(conn4, 128).trim() else ""
            } finally {
                conn4.disconnect()
            }
            if (ip4.isNotBlank() && ip4.contains('.')) {
                exitIpv4 = ip4
            }
        } catch (_: Exception) {
        }
        try {
            val conn64 = (URL("https://api64.ipify.org").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 6_000
                readTimeout = 6_000
                useCaches = false
                setRequestProperty("User-Agent", userAgent)
            }
            val ip64 = try {
                if (conn64.responseCode in 200..299) readBoundedText(conn64, 128).trim() else ""
            } finally {
                conn64.disconnect()
            }
            if (ip64.isNotBlank() && ip64.contains(':')) {
                exitIpv6 = ip64
            } else if (ip64.isNotBlank() && ip64.contains('.') && exitIpv4.isBlank()) {
                exitIpv4 = ip64
            }
        } catch (_: Exception) {
        }
        if (exitIpv4.isNotBlank()) {
            exitIp = exitIpv4
        }

        val isWarpActive = warp.equals("on", ignoreCase = true) || warp.equals("plus", ignoreCase = true)
        val isCloudflareWarp = isWarpActive ||
            asn.contains("AS13335", ignoreCase = true) ||
            org.contains("Cloudflare", ignoreCase = true)
        val purityGrade = when {
            geminiStatus == "geo_blocked" || geminiStatus == "captcha" || googleGl in RESTRICTED_GOOGLE_REGIONS -> "Flagged"
            isCloudflareWarp && !hosting && geminiStatus == "clean" ->
                if (exitIpv6.isNotBlank()) "Clean WARP (IPv6)" else "Clean WARP"
            proxyFlag -> "Flagged"
            isWarpActive || (hosting && !proxyFlag) -> "Datacenter/WARP"
            else -> "Clean Residential"
        }

        val geminiTaskStatus = when {
            geminiStatus == "geo_blocked" || googleGl in RESTRICTED_GOOGLE_REGIONS -> "blocked"
            googleGl in GEMINI_TASK_EXCLUDED_REGIONS -> "eea_excluded"
            googleGl in GEMINI_TASK_SUPPORTED_REGIONS && geminiStatus == "clean" -> "ready"
            googleGl in GEMINI_TASK_SUPPORTED_REGIONS && geminiStatus == "captcha" -> "region_ready_captcha"
            googleGl.isNotBlank() -> "limited_region"
            else -> "unknown"
        }

        val isClean = (exitIp.isNotBlank() || exitIpv6.isNotBlank()) &&
            purityGrade != "Flagged" &&
            googleGl !in RESTRICTED_GOOGLE_REGIONS &&
            geminiStatus != "geo_blocked"

        val glDisplay = googleGl.ifEmpty { "?" }
        val orgDisplay = asn.ifEmpty { org.ifEmpty { isp } }
        val v6Suffix = if (exitIpv6.isNotBlank()) " | IPv6 $exitIpv6" else ""
        val summary = "[$purityGrade] Exit $exitIp$v6Suffix (${countryCode.ifEmpty { loc }}/$colo, $orgDisplay) • GL=$glDisplay • Gemini=$geminiStatus • Task=$geminiTaskStatus • ChatGPT=$chatgptStatus • ${latencyMs}ms"
        AppRepository.addLog("WARP", "CleanIP Audit: $summary")

        ChainHealthResult(
            ok = true,
            exitIp = exitIp,
            exitIpv6 = exitIpv6,
            colo = colo,
            loc = loc,
            warp = warp,
            country = country,
            countryCode = countryCode,
            isp = isp,
            org = org,
            asn = asn,
            hosting = hosting,
            proxyFlag = proxyFlag,
            mobile = mobile,
            purityGrade = purityGrade,
            googleGl = googleGl,
            geminiStatus = geminiStatus,
            geminiTaskStatus = geminiTaskStatus,
            chatgptStatus = chatgptStatus,
            latencyMs = latencyMs,
            isClean = isClean,
            summary = summary,
            error = ""
        )
    }

    /**
     * Switches a saved Cloudflare WARP profile's WireGuard endpoint IP to a clean EU/FRA Anycast IP
     * (moving away from `162.159.192.*` -> `188.114.97.3` first, or cycling through [CLEAN_ENDPOINT_CANDIDATES]).
     */
    fun switchWarpEndpoint(profileId: String, newEndpointIp: String = ""): Result<ServerProfile> {
        return try {
            val wantedId = profileId.trim()
            val profile = (if (wantedId.isNotEmpty()) AppRepository.getProfileById(wantedId) else null)
                ?: AppRepository.resolveWarpProfile()
                ?: return Result.failure(IllegalArgumentException("No Cloudflare WARP profile found."))

            val obObj = JsonParser.parseString(profile.outboundJson).asJsonObject.deepCopy()
            val peersArr = obObj.get("peers")?.takeIf { it.isJsonArray }?.asJsonArray
            val peer0 = peersArr?.firstOrNull()?.takeIf { it.isJsonObject }?.asJsonObject
            val currentIp = peer0?.get("address")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?: profile.server.trim()

            val explicitIp = newEndpointIp.trim()
            val targetIp = if (explicitIp.isNotEmpty()) {
                if (!isIpv4Literal(explicitIp)) {
                    return Result.failure(IllegalArgumentException("Invalid IPv4 endpoint address: $explicitIp"))
                }
                explicitIp
            } else {
                val cleanPool = CLEAN_ENDPOINT_CANDIDATES.filterNot { it.startsWith("162.159.192.") }
                    .ifEmpty { listOf(DEFAULT_CLEAN_ENDPOINT_V4) }
                if (currentIp.startsWith("162.159.192.")) {
                    DEFAULT_CLEAN_ENDPOINT_V4
                } else {
                    val idx = cleanPool.indexOf(currentIp)
                    if (idx < 0) DEFAULT_CLEAN_ENDPOINT_V4 else cleanPool[(idx + 1) % cleanPool.size]
                }
            }

            if (peer0 != null) {
                peer0.addProperty("address", targetIp)
            } else if (obObj.has("server")) {
                obObj.addProperty("server", targetIp)
            }

            val updatedProfile = profile.copy(
                server = targetIp,
                outboundJson = gson.toJson(obObj)
            )
            AppRepository.upsertProfile(updatedProfile)
            AppRepository.addLog(
                "WARP",
                "Switched WARP profile '${updatedProfile.name}' endpoint: $currentIp -> $targetIp:${updatedProfile.port}"
            )
            Result.success(updatedProfile)
        } catch (e: Exception) {
            AppRepository.addLog("ERROR", "Failed to switch WARP endpoint: ${e.message ?: e.javaClass.simpleName}")
            Result.failure(e)
        }
    }
}
