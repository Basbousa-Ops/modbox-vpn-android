package com.modbox.vpn.core

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.model.IpQualityChecks
import com.modbox.vpn.model.IpQualityReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

object IpQualityChecker {
    private const val IPAPI_IS_URL = "https://api.ipapi.is/"
    private const val IPLOCATE_IO_URL = "https://www.iplocate.io/api/lookup/"
    private const val TIMEOUT_MS = 6000
    private const val USER_AGENT = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"

    suspend fun check(useLocalProxy: Boolean, mixedPort: Int): IpQualityReport = withContext(Dispatchers.IO) {
        val proxy = if (useLocalProxy && mixedPort in 1024..65535) {
            Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort))
        } else {
            Proxy.NO_PROXY
        }

        coroutineScope {
            val intelDeferred = async { fetchIpIntel(proxy) }
            val googleDeferred = async { probeGoogleCaptcha(proxy) }
            val chatgptDeferred = async { probeChatGpt(proxy) }
            val netflixDeferred = async { probeNetflix(proxy) }
            val youtubeDeferred = async { probeYouTube(proxy) }

            val base = intelDeferred.await()
            val checks = IpQualityChecks(
                google_captcha = googleDeferred.await(),
                chatgpt = chatgptDeferred.await(),
                netflix = netflixDeferred.await(),
                youtube = youtubeDeferred.await()
            )
            base.copy(checks = checks)
        }
    }

    private fun fetchIpIntel(proxy: Proxy): IpQualityReport {
        // Primary: ipapi.is
        runCatching {
            val (code, body) = httpGet(IPAPI_IS_URL, proxy)
            if (code in 200..299 && body.isNotBlank()) {
                val parsed = parseIpApiIs(body)
                if (parsed.ok) return parsed
            }
        }
        // Fallback: iplocate.io
        runCatching {
            val (code, body) = httpGet(IPLOCATE_IO_URL, proxy)
            if (code in 200..299 && body.isNotBlank()) {
                val parsed = parseIpLocateIo(body)
                if (parsed.ok) return parsed
            }
        }
        return IpQualityReport(
            ok = false,
            source = "fallback",
            error = "Unable to reach IP intelligence providers"
        )
    }

    internal fun parseIpApiIs(json: String): IpQualityReport {
        val root = runCatching { JsonParser.parseString(json).asJsonObject }.getOrNull()
            ?: return IpQualityReport(ok = false, source = "ipapi.is", error = "Invalid JSON")
        val ip = root.str("ip")
        if (ip.isBlank()) return IpQualityReport(ok = false, source = "ipapi.is", error = "Missing IP")

        val loc = root.obj("location")
        val asnObj = root.obj("asn")
        val company = root.obj("company")
        val country = loc?.str("country").orEmpty()
        val countryCode = loc?.str("country_code").orEmpty().uppercase()
        val asnNum = asnObj?.str("asn").orEmpty()
        val asn = if (asnNum.isNotBlank() && !asnNum.startsWith("AS", true)) "AS$asnNum" else asnNum
        val org = asnObj?.str("org")?.ifBlank { company?.str("name").orEmpty() } ?: company?.str("name").orEmpty()

        val isDatacenter = root.bool("is_datacenter")
        val isMobile = root.bool("is_mobile")
        val isVpn = root.bool("is_vpn")
        val isProxy = root.bool("is_proxy")
        val isTor = root.bool("is_tor")
        val isAbuser = root.bool("is_abuser")
        val companyType = company?.str("type")?.lowercase().orEmpty()

        val ipType = when {
            isMobile || companyType == "isp" && isMobile -> "mobile"
            isDatacenter || companyType == "hosting" -> "datacenter"
            companyType == "isp" || companyType == "business" -> "residential"
            else -> "unknown"
        }

        var score = 10
        if (isDatacenter) score += 30
        if (isVpn) score += 20
        if (isProxy) score += 20
        if (isTor) score += 35
        if (isAbuser) score += 25
        if (ipType == "residential" || ipType == "mobile") score = (score - 10).coerceAtLeast(0)
        score = score.coerceIn(0, 100)

        return IpQualityReport(
            ok = true,
            ip = ip,
            country = country,
            country_code = countryCode,
            asn = asn,
            org = org,
            ip_type = ipType,
            risk_score = score,
            risk_level = classifyRiskLevel(score),
            source = "ipapi.is"
        )
    }

    internal fun parseIpLocateIo(json: String): IpQualityReport {
        val root = runCatching { JsonParser.parseString(json).asJsonObject }.getOrNull()
            ?: return IpQualityReport(ok = false, source = "iplocate.io", error = "Invalid JSON")
        val ip = root.str("ip")
        if (ip.isBlank()) return IpQualityReport(ok = false, source = "iplocate.io", error = "Missing IP")

        val country = root.str("country")
        val countryCode = root.str("country_code").uppercase()
        val asnObj = root.obj("asn")
        val privacy = root.obj("privacy")
        val asn = asnObj?.str("asn").orEmpty().ifBlank { root.str("asn") }
        val org = asnObj?.str("name").orEmpty().ifBlank { root.str("org") }

        val isHosting = privacy?.bool("is_hosting") == true
        val isVpn = privacy?.bool("is_vpn") == true
        val isProxy = privacy?.bool("is_proxy") == true
        val isTor = privacy?.bool("is_tor") == true
        val isAbuser = privacy?.bool("is_abuser") == true

        val ipType = when {
            isHosting -> "datacenter"
            org.contains("mobile", true) || org.contains("cellular", true) -> "mobile"
            org.isNotBlank() && !isVpn && !isProxy -> "residential"
            else -> "unknown"
        }

        var score = 12
        if (isHosting) score += 30
        if (isVpn) score += 20
        if (isProxy) score += 20
        if (isTor) score += 35
        if (isAbuser) score += 25
        score = score.coerceIn(0, 100)

        return IpQualityReport(
            ok = true,
            ip = ip,
            country = country,
            country_code = countryCode,
            asn = asn,
            org = org,
            ip_type = ipType,
            risk_score = score,
            risk_level = classifyRiskLevel(score),
            source = "iplocate.io"
        )
    }

    internal fun classifyRiskLevel(score: Int): String = when {
        score < 35 -> "low"
        score < 70 -> "medium"
        else -> "high"
    }

    private fun probeGoogleCaptcha(proxy: Proxy): String = runCatching {
        val (code, body) = httpGet("https://www.google.com/search?q=modbox", proxy, followRedirects = false)
        when {
            code == 429 || body.contains("sorry/index", true) || body.contains("recaptcha", true) -> "captcha"
            code in 200..399 -> "clean"
            code == 403 -> "blocked"
            else -> "error"
        }
    }.getOrDefault("error")

    private fun probeChatGpt(proxy: Proxy): String = runCatching {
        val (code, body) = httpGet("https://chatgpt.com/cdn-cgi/trace", proxy)
        when {
            code in 200..299 && body.contains("ip=") -> "accessible"
            code == 403 || code == 451 -> "blocked"
            else -> "error"
        }
    }.getOrDefault("error")

    private fun probeNetflix(proxy: Proxy): String = runCatching {
        val (codeOrig, _) = httpGet("https://www.netflix.com/title/80018499", proxy)
        if (codeOrig == 403 || codeOrig == 404) return@runCatching "blocked"
        val (codeFull, _) = httpGet("https://www.netflix.com/title/70143836", proxy)
        when {
            codeFull in 200..399 -> "full"
            codeOrig in 200..399 -> "originals"
            else -> "blocked"
        }
    }.getOrDefault("error")

    private fun probeYouTube(proxy: Proxy): String = runCatching {
        val (code, _) = httpGet("https://www.youtube.com/generate_204", proxy)
        when {
            code == 204 || code in 200..399 -> "accessible"
            code == 403 || code == 451 -> "blocked"
            else -> "error"
        }
    }.getOrDefault("error")

    private fun httpGet(urlStr: String, proxy: Proxy, followRedirects: Boolean = true): Pair<Int, String> {
        val conn = (URL(urlStr).openConnection(proxy) as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
            instanceFollowRedirects = followRedirects
            setRequestProperty("User-Agent", USER_AGENT)
            setRequestProperty("Accept", "application/json,text/html,*/*")
        }
        return try {
            val code = conn.responseCode
            val stream = if (code in 200..399) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader()?.use { it.readText().take(8192) } ?: ""
            code to body
        } finally {
            conn.disconnect()
        }
    }

    private fun JsonObject.str(key: String): String =
        get(key)?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asString.trim() }.getOrDefault("") } ?: ""

    private fun JsonObject.bool(key: String): Boolean =
        get(key)?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrDefault(false) } ?: false

    private fun JsonObject.obj(key: String): JsonObject? =
        get(key)?.takeIf { it.isJsonObject }?.asJsonObject
}
