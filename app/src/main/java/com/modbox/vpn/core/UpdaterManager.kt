package com.modbox.vpn.core

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.google.gson.JsonParser
import com.modbox.vpn.BuildConfig
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ConnectionPhase
import com.modbox.vpn.model.UpdateCheckSummary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest

object UpdaterManager {
    const val DEFAULT_GITHUB_REPO = "Basbousa-Ops/modbox-vpn"
    const val GITHUB_APP_REPO = DEFAULT_GITHUB_REPO
    const val DEFAULT_APP_UPDATE_URL = "https://github.com/$DEFAULT_GITHUB_REPO/releases/latest/download/manifest-android.json"
    const val LEGACY_VPS_HOST = "updates.elhadary.cfd"
    const val TUNNEL_CURRENT = "2.21.0"

    private val SHA256_HEX_REGEX = Regex("^[0-9a-f]{64}$")
    private val SHA256_LINE_REGEX = Regex("^([0-9a-fA-F]{64})\\s+[* ]?(.+)$")
    private val VERSION_CODE_REGEX = Regex("(?:version_code|versionCode)\\s*[:=]\\s*(\\d+)")

    fun isLegacyVpsUrl(url: String?): Boolean =
        url?.contains(LEGACY_VPS_HOST, ignoreCase = true) == true

    fun isValidSha256(value: String?): Boolean =
        SHA256_HEX_REGEX.matches(value?.trim()?.lowercase().orEmpty())

    fun extractGithubRepo(url: String?): String {
        val raw = url?.trim().orEmpty()
        val ghMatch = Regex("^https?://(?:www\\.)?github\\.com/([^/]+/[^/]+)/", RegexOption.IGNORE_CASE).find(raw)
        if (ghMatch != null) return ghMatch.groupValues[1].trim('/')
        val apiMatch = Regex("^https?://api\\.github\\.com/repos/([^/]+/[^/]+)/", RegexOption.IGNORE_CASE).find(raw)
        if (apiMatch != null) return apiMatch.groupValues[1].trim('/')
        return ""
    }

    fun normalizeAppUpdateUrl(rawUrl: String?, repo: String = ""): String {
        val trimmed = rawUrl?.trim().orEmpty()
        val cleanRepo = repo.trim().trim('/')
        if (trimmed.isEmpty() || isLegacyVpsUrl(trimmed)) {
            val targetRepo = if (cleanRepo.contains("/")) cleanRepo else DEFAULT_GITHUB_REPO
            return "https://github.com/$targetRepo/releases/latest/download/manifest-android.json"
        }
        return trimmed
    }

    internal fun parseSha256Digest(digest: String?): String {
        val cleaned = digest?.trim()?.lowercase().orEmpty().removePrefix("sha256:").trim()
        return if (isValidSha256(cleaned)) cleaned else ""
    }

    internal fun parseSha256Sums(text: String, assetName: String): String {
        val target = File(assetName).name.lowercase()
        if (target.isEmpty()) return ""
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val m = SHA256_LINE_REGEX.matchEntire(line) ?: continue
            val hash = m.groupValues[1].lowercase()
            val candidateName = File(m.groupValues[2].trim()).name.lowercase()
            if (candidateName == target) return hash
        }
        return ""
    }

    fun parseSemver(raw: String): List<Int> {
        val match = Regex("(\\d+)(?:\\.(\\d+))?(?:\\.(\\d+))?").find(raw) ?: return emptyList()
        return listOfNotNull(
            match.groupValues[1].toIntOrNull(),
            match.groupValues[2].takeIf { it.isNotEmpty() }?.toIntOrNull(),
            match.groupValues[3].takeIf { it.isNotEmpty() }?.toIntOrNull()
        )
    }

    fun isNewer(candidate: String, current: String): Boolean {
        val a = parseSemver(candidate)
        val b = parseSemver(current)
        if (a.isEmpty() || b.isEmpty()) return false
        val maxLen = maxOf(a.size, b.size)
        for (i in 0 until maxLen) {
            val av = a.getOrElse(i) { 0 }
            val bv = b.getOrElse(i) { 0 }
            if (av != bv) return av > bv
        }
        return false
    }

    data class AppManifestUpdate(
        val version: String,
        val versionCode: Int?,
        val downloadUrl: String,
        val sha256: String,
        val notes: String,
        val updateAvailable: Boolean
    )

    fun parseAppManifest(
        jsonText: String,
        currentVersionName: String,
        currentVersionCode: Int
    ): AppManifestUpdate? {
        val root = JsonParser.parseString(jsonText).asJsonObject
        val androidObj = if (root.has("android") && root.get("android").isJsonObject) {
            root.getAsJsonObject("android")
        } else {
            val platform = root.get("platform")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase().orEmpty()
            if (platform.isNotEmpty() && platform != "android") return null
            if (root.has("version") || root.has("url")) root else return null
        }
        val ver = (androidObj.get("version")?.takeIf { it.isJsonPrimitive }?.asString ?: "").trimStart('v', 'V').trim()
        if (ver.isBlank()) return null
        val verCode = runCatching { androidObj.get("version_code")?.takeIf { it.isJsonPrimitive }?.asInt }.getOrNull()
        val url = androidObj.get("url")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""
        val sha = androidObj.get("sha256")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase() ?: ""
        val notes = androidObj.get("notes")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""
        val newerBySemver = isNewer(ver, currentVersionName)
        val newerByCode = verCode != null && verCode > currentVersionCode
        val avail = (newerBySemver || newerByCode) && url.isNotBlank()
        return AppManifestUpdate(
            version = ver,
            versionCode = verCode,
            downloadUrl = url,
            sha256 = sha,
            notes = notes,
            updateAvailable = avail
        )
    }

    internal fun parseGitHubAppRelease(
        releaseJson: String,
        currentVersionName: String,
        currentVersionCode: Int,
        fetchText: ((String) -> String)? = null
    ): AppManifestUpdate? {
        val rel = JsonParser.parseString(releaseJson).asJsonObject
        val tag = (rel.get("tag_name")?.takeIf { it.isJsonPrimitive }?.asString ?: "").trimStart('v', 'V').trim()
        if (tag.isBlank()) return null

        val assets = rel.getAsJsonArray("assets")
        var apkName = ""
        var apkUrl = ""
        var apkSha = ""
        var sumsUrl = ""
        var manifestAndroidUrl = ""
        var manifestFallbackUrl = ""

        assets?.forEach { el ->
            if (!el.isJsonObject) return@forEach
            val obj = el.asJsonObject
            val name = obj.get("name")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""
            val low = name.lowercase()
            val dl = obj.get("browser_download_url")?.takeIf { it.isJsonPrimitive }?.asString?.trim() ?: ""
            if (low.endsWith(".apk")) {
                val isPreferred = low.contains("modboxvpn-android") || apkUrl.isEmpty()
                if (isPreferred && dl.isNotEmpty()) {
                    apkName = name
                    apkUrl = dl
                    apkSha = parseSha256Digest(obj.get("digest")?.takeIf { it.isJsonPrimitive }?.asString)
                }
            } else if (low in setOf("sha256sums.txt", "sha256sums", "checksums.txt") && sumsUrl.isEmpty()) {
                sumsUrl = dl
            } else if (low == "manifest-android.json" && manifestAndroidUrl.isEmpty()) {
                manifestAndroidUrl = dl
            } else if (low == "manifest.json" && manifestFallbackUrl.isEmpty()) {
                manifestFallbackUrl = dl
            }
        }
        val manifestAssetUrl = manifestAndroidUrl.ifEmpty { manifestFallbackUrl }

        if (apkSha.isEmpty() && apkName.isNotEmpty() && sumsUrl.isNotEmpty() && fetchText != null) {
            runCatching { fetchText(sumsUrl) }.getOrNull()?.let { sumsText ->
                apkSha = parseSha256Sums(sumsText, apkName)
            }
        }

        val body = rel.get("body")?.takeIf { it.isJsonPrimitive }?.asString ?: ""
        var verCode = VERSION_CODE_REGEX.find(body)?.groupValues?.getOrNull(1)?.toIntOrNull()
        if (verCode == null && manifestAssetUrl.isNotEmpty() && fetchText != null) {
            runCatching {
                val mText = fetchText(manifestAssetUrl)
                parseAppManifest(mText, currentVersionName, currentVersionCode)
            }.getOrNull()?.let { m ->
                verCode = m.versionCode
                if (apkSha.isEmpty() && isValidSha256(m.sha256)) {
                    apkSha = m.sha256
                }
            }
        }

        val notes = (rel.get("name")?.takeIf { it.isJsonPrimitive }?.asString ?: "").trim().ifBlank { body.trim() }
        val newerBySemver = isNewer(tag, currentVersionName)
        val newerByCode = verCode != null && verCode > currentVersionCode
        val avail = (newerBySemver || newerByCode) && apkUrl.isNotBlank()
        return AppManifestUpdate(
            version = tag,
            versionCode = verCode,
            downloadUrl = apkUrl,
            sha256 = apkSha,
            notes = notes,
            updateAvailable = avail
        )
    }

    internal fun resolveAppUpdate(
        updateUrl: String,
        repo: String,
        currentVersionName: String,
        currentVersionCode: Int,
        fetchTextWithAccept: (url: String, accept: String) -> String
    ): Pair<AppManifestUpdate?, List<String>> {
        val errors = mutableListOf<String>()
        val normalizedUrl = normalizeAppUpdateUrl(updateUrl, repo)
        val resolvedRepo = repo.trim().trim('/').takeIf { it.contains("/") }
            ?: extractGithubRepo(normalizedUrl).ifBlank { DEFAULT_GITHUB_REPO }

        // Primary: GitHub Releases manifest.json (zero VPS traffic)
        if (normalizedUrl.startsWith("http://") || normalizedUrl.startsWith("https://")) {
            try {
                val text = fetchTextWithAccept(normalizedUrl, "application/json")
                val parsed = parseAppManifest(text, currentVersionName, currentVersionCode)
                if (parsed != null) {
                    return parsed to errors
                }
            } catch (e: Exception) {
                errors.add("Manifest app check failed: ${e.message}")
            }
        }

        // Fallback: GitHub Releases API /repos/<owner>/<repo>/releases/latest
        if (resolvedRepo.contains("/")) {
            try {
                val apiUrl = "https://api.github.com/repos/$resolvedRepo/releases/latest"
                val text = fetchTextWithAccept(apiUrl, "application/vnd.github+json")
                val parsed = parseGitHubAppRelease(
                    releaseJson = text,
                    currentVersionName = currentVersionName,
                    currentVersionCode = currentVersionCode,
                    fetchText = { url -> fetchTextWithAccept(url, "*/*") }
                )
                if (parsed != null) {
                    // Clear primary manifest error when GitHub API fallback succeeds
                    errors.clear()
                    return parsed to errors
                }
            } catch (e: Exception) {
                errors.add("GitHub Releases API app check failed: ${e.message}")
            }
        }

        return null to errors
    }

    fun reconcileSummaryWithInstalled(
        summary: UpdateCheckSummary,
        coreCurrent: String,
        coreSource: String,
        usqueCurrent: String,
        usqueSource: String,
        tunnelCurrent: String = TUNNEL_CURRENT,
        appVersionName: String = BuildConfig.VERSION_NAME,
        appVersionCode: Int = BuildConfig.VERSION_CODE,
        rulesetFiles: List<String>? = null,
        supportsDynamicCores: Boolean = false
    ): UpdateCheckSummary {
        @Suppress("USELESS_ELVIS")
        val coreLatest = (summary.coreLatest ?: "").trim()
        @Suppress("USELESS_ELVIS")
        val coreReleaseUrl = summary.coreReleaseUrl ?: ""
        @Suppress("USELESS_ELVIS")
        val coreDownloadUrl = summary.coreDownloadUrl ?: ""
        @Suppress("USELESS_ELVIS")
        val coreAssetName = summary.coreAssetName ?: ""
        @Suppress("USELESS_ELVIS")
        val usqueLatest = (summary.usqueLatest ?: "").trim()
        @Suppress("USELESS_ELVIS")
        val usqueDownloadUrl = summary.usqueDownloadUrl ?: ""
        @Suppress("USELESS_ELVIS")
        val tunnelLatest = (summary.tunnelLatest ?: "").trim()
        @Suppress("USELESS_ELVIS")
        val appLatest = (summary.appLatest ?: "").trim()
        @Suppress("USELESS_ELVIS")
        val appDownloadUrl = summary.appDownloadUrl ?: ""
        @Suppress("USELESS_ELVIS")
        val appSha256 = summary.appSha256 ?: ""
        @Suppress("USELESS_ELVIS")
        val appNotes = summary.appNotes ?: ""
        @Suppress("USELESS_ELVIS")
        val resolvedRulesets = rulesetFiles ?: (summary.rulesetFiles ?: emptyList())
        @Suppress("USELESS_ELVIS")
        val resolvedErrors = summary.errors ?: emptyList()

        val coreAvail = supportsDynamicCores &&
            coreLatest.isNotBlank() &&
            isNewer(coreLatest, coreCurrent) &&
            coreDownloadUrl.isNotBlank()
        val usqueAvail = supportsDynamicCores &&
            usqueLatest.isNotBlank() &&
            isNewer(usqueLatest, usqueCurrent) &&
            usqueDownloadUrl.isNotBlank()
        val resolvedCoreSource = if (supportsDynamicCores) coreSource else "Bundled"
        val resolvedUsqueSource = if (supportsDynamicCores) usqueSource else "Bundled"
        val tunnelAvail = tunnelLatest.isNotBlank() &&
            isNewer(tunnelLatest, tunnelCurrent)
        val appNewerBySemver = appLatest.isNotBlank() && isNewer(appLatest, appVersionName)
        val appNewerByCode = summary.appLatestVersionCode > appVersionCode
        val appAvail = (appNewerBySemver || appNewerByCode) && appDownloadUrl.isNotBlank()

        return UpdateCheckSummary(
            checkedAt = summary.checkedAt,
            coreCurrent = coreCurrent,
            coreLatest = coreLatest,
            coreUpdateAvailable = coreAvail,
            coreReleaseUrl = coreReleaseUrl,
            coreDownloadUrl = coreDownloadUrl,
            coreAssetName = coreAssetName,
            coreSource = resolvedCoreSource,
            usqueCurrent = usqueCurrent,
            usqueLatest = usqueLatest,
            usqueUpdateAvailable = usqueAvail,
            usqueDownloadUrl = usqueDownloadUrl,
            usqueSource = resolvedUsqueSource,
            tunnelCurrent = tunnelCurrent,
            tunnelLatest = tunnelLatest,
            tunnelUpdateAvailable = tunnelAvail,
            appLatest = appLatest,
            appLatestVersionCode = summary.appLatestVersionCode,
            appUpdateAvailable = appAvail,
            appDownloadUrl = appDownloadUrl,
            appSha256 = appSha256,
            appNotes = appNotes,
            rulesetsCount = resolvedRulesets.size,
            rulesetFiles = resolvedRulesets,
            errors = resolvedErrors
        )
    }

    fun isValidApkFile(file: File): Boolean {
        if (!file.isFile || file.length() < 4L) return false
        val header = ByteArray(4)
        val read = file.inputStream().use { it.read(header) }
        return read == 4 &&
            header[0] == 0x50.toByte() &&
            header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() &&
            header[3] == 0x04.toByte()
    }

    private fun resolveProxyPort(): Int? {
        return if (AppRepository.vpnState.value.phase == ConnectionPhase.CONNECTED) {
            AppRepository.engineSettings.value.mixedPort.takeIf { it > 0 }
        } else {
            null
        }
    }

    private fun openSingleConnection(
        urlStr: String,
        timeoutMs: Int,
        accept: String,
        proxyPort: Int?,
        followRedirects: Boolean
    ): HttpURLConnection {
        val url = URL(urlStr)
        val conn = if (proxyPort != null && proxyPort > 0) {
            val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", proxyPort))
            url.openConnection(proxy) as HttpURLConnection
        } else {
            url.openConnection() as HttpURLConnection
        }
        conn.instanceFollowRedirects = followRedirects
        conn.connectTimeout = timeoutMs
        conn.readTimeout = timeoutMs
        conn.setRequestProperty("User-Agent", "ModBoxVPN/${BuildConfig.VERSION_NAME} Android")
        conn.setRequestProperty("Accept", accept)
        return conn
    }

    private fun openConnected(
        urlStr: String,
        timeoutMs: Int,
        accept: String,
        proxyPort: Int?,
        followRedirects: Boolean
    ): Pair<HttpURLConnection, Int> {
        if (proxyPort != null && proxyPort > 0) {
            var proxyConn: HttpURLConnection? = null
            try {
                proxyConn = openSingleConnection(urlStr, timeoutMs, accept, proxyPort, followRedirects)
                val code = proxyConn.responseCode
                return proxyConn to code
            } catch (_: IOException) {
                proxyConn?.disconnect()
            }
        }
        val directConn = openSingleConnection(urlStr, timeoutMs, accept, null, followRedirects)
        return try {
            val code = directConn.responseCode
            directConn to code
        } catch (e: IOException) {
            directConn.disconnect()
            throw e
        }
    }

    private fun fetchBytes(
        urlStr: String,
        timeoutMs: Int = 20_000,
        accept: String = "application/vnd.github+json",
        proxyPort: Int? = resolveProxyPort()
    ): ByteArray {
        val (conn, code) = openConnected(urlStr, timeoutMs, accept, proxyPort, followRedirects = true)
        try {
            if (code !in 200..299) throw IllegalStateException("HTTP $code")
            return conn.inputStream.readBytes()
        } finally {
            conn.disconnect()
        }
    }

    internal fun downloadToFile(
        urlStr: String,
        destFile: File,
        expectedSha256: String = "",
        timeoutMs: Int = 120_000,
        proxyPort: Int? = resolveProxyPort(),
        requireSha256: Boolean = false
    ): File {
        val wantSha = expectedSha256.trim().lowercase()
        if (requireSha256 && !isValidSha256(wantSha)) {
            throw IOException("Refusing unverified download: missing or invalid SHA-256 checksum.")
        }
        destFile.parentFile?.mkdirs()
        val tmpFile = File(destFile.parentFile, "${destFile.name}.part")
        tmpFile.delete()

        var currentUrl = urlStr
        var redirects = 0
        var conn: HttpURLConnection
        while (true) {
            val (openedConn, code) = openConnected(currentUrl, timeoutMs, "*/*", proxyPort, followRedirects = false)
            conn = openedConn
            if (code in listOf(301, 302, 303, 307, 308) && redirects < 6) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank()) throw IOException("Redirect without Location header")
                currentUrl = URL(URL(currentUrl), loc).toString()
                redirects++
                continue
            }
            if (code !in 200..299) {
                conn.disconnect()
                throw IOException("HTTP $code downloading $currentUrl")
            }
            break
        }

        try {
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(65_536)
            conn.inputStream.use { inp ->
                FileOutputStream(tmpFile).use { fos ->
                    while (true) {
                        val n = inp.read(buf)
                        if (n < 0) break
                        fos.write(buf, 0, n)
                        md.update(buf, 0, n)
                    }
                }
            }
            val actualSha = md.digest().joinToString("") { "%02x".format(it) }
            if ((requireSha256 || wantSha.isNotEmpty()) && actualSha != wantSha) {
                tmpFile.delete()
                throw IOException("SHA-256 mismatch (expected ${wantSha.take(12)}..., got ${actualSha.take(12)}...)")
            }
            if (destFile.exists()) destFile.delete()
            if (!tmpFile.renameTo(destFile)) {
                tmpFile.copyTo(destFile, overwrite = true)
                tmpFile.delete()
            }
            return destFile
        } catch (e: Exception) {
            tmpFile.delete()
            throw e
        } finally {
            conn.disconnect()
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    suspend fun checkAll(context: Context? = null): UpdateCheckSummary = withContext(Dispatchers.IO) {
        val errors = mutableListOf<String>()
        val settings = AppRepository.updaterSettings.value

        val coreCurrent = if (context != null) {
            CoreBinaryManager.probeSingboxVersion(context)
        } else {
            parseSemver(AppRepository.vpnState.value.coreVersion)
                .takeIf { it.isNotEmpty() }?.joinToString(".") ?: CoreBinaryManager.BUNDLED_SINGBOX_FALLBACK_VER
        }
        val dynamicCoreSupported = context != null && CoreBinaryManager.supportsDynamicCoreExecution(context)
        val coreSource = if (dynamicCoreSupported && CoreBinaryManager.isUsingDynamicSingbox(context!!)) "Dynamic" else "Bundled"

        val usqueCurrent = if (context != null) {
            CoreBinaryManager.probeUsqueVersion(context)
        } else {
            CoreBinaryManager.BUNDLED_USQUE_FALLBACK_VER
        }
        val usqueSource = if (dynamicCoreSupported && CoreBinaryManager.isUsingDynamicUsque(context!!)) "Dynamic" else "Bundled"

        // 1. Check sing-box official Android ARM64 release
        var coreLatest = coreCurrent
        var coreAvail = false
        var coreUrl = ""
        var coreDownloadUrl = ""
        var coreAssetName = ""
        try {
            val apiUrl = if (settings.includePrerelease) {
                "https://api.github.com/repos/SagerNet/sing-box/releases?per_page=1"
            } else {
                "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
            }
            val text = String(fetchBytes(apiUrl), Charsets.UTF_8)
            val parsed = JsonParser.parseString(text)
            val rel = if (parsed.isJsonArray) parsed.asJsonArray[0].asJsonObject else parsed.asJsonObject
            val tag = (rel.get("tag_name")?.asString ?: "").trimStart('v', 'V')
            if (tag.isNotBlank()) {
                coreLatest = tag
                coreAvail = isNewer(tag, coreCurrent)
                coreUrl = rel.get("html_url")?.asString ?: ""
                rel.getAsJsonArray("assets")?.forEach { a ->
                    val obj = a.asJsonObject
                    val name = obj.get("name")?.asString ?: ""
                    val low = name.lowercase()
                    if (low.contains("android-arm64") && low.endsWith(".tar.gz") && coreDownloadUrl.isEmpty()) {
                        coreAssetName = name
                        coreDownloadUrl = obj.get("browser_download_url")?.asString ?: ""
                    }
                }
            }
        } catch (e: Exception) {
            errors.add("sing-box check failed: ${e.message}")
        }

        // 2. Check usque official Android ARM64 release
        var usqueLatest = usqueCurrent
        var usqueAvail = false
        var usqueDownloadUrl = ""
        try {
            val text = String(fetchBytes("https://api.github.com/repos/Diniboy1123/usque/releases/latest"), Charsets.UTF_8)
            val rel = JsonParser.parseString(text).asJsonObject
            val tag = (rel.get("tag_name")?.asString ?: "").trimStart('v', 'V')
            if (tag.isNotBlank()) {
                usqueLatest = tag
                usqueAvail = isNewer(tag, usqueCurrent)
                rel.getAsJsonArray("assets")?.forEach { a ->
                    val obj = a.asJsonObject
                    val name = obj.get("name")?.asString?.lowercase() ?: ""
                    if (name.contains("android") && name.contains("arm64") && name.endsWith(".zip") && usqueDownloadUrl.isEmpty()) {
                        usqueDownloadUrl = obj.get("browser_download_url")?.asString ?: ""
                    }
                }
            }
        } catch (e: Exception) {
            errors.add("usque check failed: ${e.message}")
        }

        // 3. Check hev-socks5-tunnel upstream version
        var tunnelLatest = TUNNEL_CURRENT
        var tunnelAvail = false
        try {
            val text = String(fetchBytes("https://api.github.com/repos/heiher/hev-socks5-tunnel/releases/latest"), Charsets.UTF_8)
            val rel = JsonParser.parseString(text).asJsonObject
            val tag = (rel.get("tag_name")?.asString ?: "").trimStart('v', 'V')
            if (tag.isNotBlank()) {
                tunnelLatest = tag
                tunnelAvail = isNewer(tag, TUNNEL_CURRENT)
            }
        } catch (e: Exception) {
            errors.add("hev-socks5-tunnel check failed: ${e.message}")
        }

        // 4. Check ModBox VPN App APK release (Primary: GitHub Releases manifest.json; Fallback: GitHub Releases API)
        var appLatest = BuildConfig.VERSION_NAME
        var appLatestVersionCode = BuildConfig.VERSION_CODE
        var appAvail = false
        var appDownloadUrl = ""
        var appSha256 = ""
        var appNotes = ""
        val rawUpdateUrl = settings.appUpdateUrl.trim()
        val repo = settings.appRepo.trim().trim('/')
        val migratedUpdateUrl = normalizeAppUpdateUrl(rawUpdateUrl, repo)
        if (isLegacyVpsUrl(rawUpdateUrl) || rawUpdateUrl.isEmpty()) {
            AppRepository.updateUpdaterSettings {
                it.copy(
                    appUpdateUrl = migratedUpdateUrl,
                    appRepo = it.appRepo.ifBlank { DEFAULT_GITHUB_REPO }
                )
            }
        }

        val (resolvedApp, appErrors) = resolveAppUpdate(
            updateUrl = migratedUpdateUrl,
            repo = repo,
            currentVersionName = BuildConfig.VERSION_NAME,
            currentVersionCode = BuildConfig.VERSION_CODE
        ) { url, accept ->
            String(fetchBytes(url, accept = accept), Charsets.UTF_8)
        }
        if (resolvedApp != null) {
            appLatest = resolvedApp.version
            appLatestVersionCode = resolvedApp.versionCode ?: 0
            appDownloadUrl = resolvedApp.downloadUrl
            appSha256 = resolvedApp.sha256
            appNotes = resolvedApp.notes
            appAvail = resolvedApp.updateAvailable
        }
        errors.addAll(appErrors)

        val rsFiles = AppRepository.listCachedRuleSets()
        val now = System.currentTimeMillis()
        val summary = UpdateCheckSummary(
            checkedAt = now,
            coreCurrent = coreCurrent,
            coreLatest = coreLatest,
            coreUpdateAvailable = dynamicCoreSupported && coreAvail && coreDownloadUrl.isNotBlank(),
            coreReleaseUrl = coreUrl,
            coreDownloadUrl = coreDownloadUrl,
            coreAssetName = coreAssetName,
            coreSource = coreSource,
            usqueCurrent = usqueCurrent,
            usqueLatest = usqueLatest,
            usqueUpdateAvailable = dynamicCoreSupported && usqueAvail && usqueDownloadUrl.isNotBlank(),
            usqueDownloadUrl = usqueDownloadUrl,
            usqueSource = usqueSource,
            tunnelCurrent = TUNNEL_CURRENT,
            tunnelLatest = tunnelLatest,
            tunnelUpdateAvailable = tunnelAvail,
            appLatest = appLatest,
            appLatestVersionCode = appLatestVersionCode,
            appUpdateAvailable = appAvail && appDownloadUrl.isNotBlank(),
            appDownloadUrl = appDownloadUrl,
            appSha256 = appSha256,
            appNotes = appNotes,
            rulesetsCount = rsFiles.size,
            rulesetFiles = rsFiles,
            errors = errors
        )
        AppRepository.updateUpdaterSettings {
            it.copy(lastCheckedAt = now, lastCheckedAppVersionCode = BuildConfig.VERSION_CODE)
        }
        AppRepository.saveUpdateSummary(summary)
        AppRepository.addLog(
            "UPDATER",
            "Check done: app v${BuildConfig.VERSION_NAME}->v$appLatest, sing-box $coreCurrent ($coreSource)->$coreLatest, usque $usqueCurrent->$usqueLatest, ${rsFiles.size} rule-set(s)."
        )
        summary
    }

    suspend fun updateSingboxCore(context: Context, force: Boolean = false): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (!CoreBinaryManager.supportsDynamicCoreExecution(context)) {
                return@runCatching "sing-box core is bundled in the APK (v${CoreBinaryManager.probeSingboxVersion(context)}). Update the app to upgrade the core."
            }
            val cur = AppRepository.updateSummary.value
            val summary = if (cur.coreDownloadUrl.isBlank()) checkAll(context) else cur
            val dlUrl = summary.coreDownloadUrl
            if (dlUrl.isBlank()) throw IOException("No Android ARM64 sing-box release URL found. Tap Check Now first.")
            if (!force && !summary.coreUpdateAvailable) {
                return@runCatching "sing-box is already up to date (v${summary.coreCurrent})."
            }

            AppRepository.addLog("UPDATER", "Downloading sing-box v${summary.coreLatest} (${summary.coreAssetName})...")
            val tmpArchive = File(File(context.filesDir, "updates"), "singbox_arm64.tar.gz")
            try {
                downloadToFile(dlUrl, tmpArchive, timeoutMs = 150_000)
                val installedVer = CoreBinaryManager.installSingboxFromTarGz(
                    context = context,
                    tarGzFile = tmpArchive,
                    versionTag = summary.coreLatest
                ).getOrThrow()

                AppRepository.saveUpdateSummary(
                    AppRepository.updateSummary.value.copy(
                        coreCurrent = installedVer,
                        coreUpdateAvailable = false,
                        coreSource = "Dynamic"
                    )
                )
                "Updated sing-box core to v$installedVer (no rebuild needed!)"
            } finally {
                tmpArchive.delete()
            }
        }
    }

    suspend fun updateUsqueCore(context: Context, force: Boolean = false): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (!CoreBinaryManager.supportsDynamicCoreExecution(context)) {
                return@runCatching "usque WARP core is bundled in the APK (v${CoreBinaryManager.probeUsqueVersion(context)}). Update the app to upgrade the core."
            }
            val cur = AppRepository.updateSummary.value
            val summary = if (cur.usqueDownloadUrl.isBlank()) checkAll(context) else cur
            val dlUrl = summary.usqueDownloadUrl
            if (dlUrl.isBlank()) throw IOException("No Android ARM64 usque release URL found. Tap Check Now first.")
            if (!force && !summary.usqueUpdateAvailable) {
                return@runCatching "usque WARP core is already up to date (v${summary.usqueCurrent})."
            }

            AppRepository.addLog("UPDATER", "Downloading usque v${summary.usqueLatest}...")
            val tmpZip = File(File(context.filesDir, "updates"), "usque_arm64.zip")
            try {
                downloadToFile(dlUrl, tmpZip, timeoutMs = 120_000)
                val installedVer = CoreBinaryManager.installUsqueFromZip(
                    context = context,
                    zipFile = tmpZip,
                    versionTag = summary.usqueLatest
                ).getOrThrow()

                AppRepository.saveUpdateSummary(
                    AppRepository.updateSummary.value.copy(
                        usqueCurrent = installedVer,
                        usqueUpdateAvailable = false,
                        usqueSource = "Dynamic"
                    )
                )
                "Updated usque WARP core to v$installedVer"
            } finally {
                tmpZip.delete()
            }
        }
    }

    data class RuleSetRefreshResult(
        val checked: Int,
        val updated: Int,
        val errors: List<String>
    )

    suspend fun refreshRuleSets(): RuleSetRefreshResult = withContext(Dispatchers.IO) {
        val dir = AppRepository.ruleSetsDir
        val targets = linkedMapOf<String, String>()
        AppRepository.listCachedRuleSets().forEach { fname ->
            ConfigBuilder.ruleSetTagAndUrl(fname)?.let { (tag, url) -> targets[tag] = url }
        }
        AppRepository.splitTunnel.value.websites.forEach { w ->
            ConfigBuilder.ruleSetTagAndUrl(w.value)?.let { (tag, url) -> targets[tag] = url }
        }

        var updated = 0
        val errors = mutableListOf<String>()
        for ((tag, url) in targets) {
            try {
                val bytes = fetchBytes(url, timeoutMs = 25_000, accept = "*/*")
                if (bytes.size < 4 || bytes[0].toInt() != 'S'.code || bytes[1].toInt() != 'R'.code || bytes[2].toInt() != 'S'.code) {
                    errors.add("$tag: invalid SRS header")
                    continue
                }
                val dst = File(dir, "$tag.srs")
                val changed = !dst.exists() || sha256(dst.readBytes()) != sha256(bytes)
                if (changed) {
                    val tmp = File(dir, "$tag.srs.tmp")
                    tmp.writeBytes(bytes)
                    if (!tmp.renameTo(dst)) {
                        dst.writeBytes(bytes)
                        tmp.delete()
                    }
                    updated++
                    AppRepository.addLog("UPDATER", "Updated rule-set $tag.srs (${bytes.size} bytes).")
                }
            } catch (e: Exception) {
                errors.add("$tag: ${e.message}")
                AppRepository.addLog("UPDATER", "Failed to refresh $tag.srs: ${e.message}")
            }
        }
        val now = System.currentTimeMillis()
        AppRepository.updateUpdaterSettings { it.copy(lastRulesetsUpdatedAt = now) }
        val files = AppRepository.listCachedRuleSets()
        val curSummary = AppRepository.updateSummary.value
        AppRepository.saveUpdateSummary(curSummary.copy(rulesetsCount = files.size, rulesetFiles = files))
        RuleSetRefreshResult(targets.size, updated, errors)
    }

    suspend fun downloadAndInstallApk(
        context: Context,
        downloadUrl: String,
        expectedSha256: String = "",
        allowUnverified: Boolean = false
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val appCtx = context.applicationContext
            if (downloadUrl.isBlank()) throw IOException("No APK download URL available.")
            if (!allowUnverified && !isValidSha256(expectedSha256)) {
                throw IOException("Refusing unverified APK update: missing or invalid SHA-256 checksum.")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !appCtx.packageManager.canRequestPackageInstalls()) {
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${appCtx.packageName}")
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                withContext(Dispatchers.Main) {
                    appCtx.startActivity(permIntent)
                }
                return@runCatching "Allow 'Install unknown apps' for ModBox VPN, then tap Update App again."
            }

            AppRepository.addLog("UPDATER", "Downloading ModBox VPN APK from $downloadUrl...")
            val dir = File(appCtx.filesDir, "updates").apply { mkdirs() }
            val apkFile = File(dir, "ModBoxVPN_update.apk")
            downloadToFile(
                urlStr = downloadUrl,
                destFile = apkFile,
                expectedSha256 = expectedSha256,
                timeoutMs = 180_000,
                requireSha256 = !allowUnverified
            )

            if (!isValidApkFile(apkFile)) {
                apkFile.delete()
                throw IOException("Downloaded file is not a valid APK.")
            }

            val uri = FileProvider.getUriForFile(appCtx, "${appCtx.packageName}.fileprovider", apkFile)
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                clipData = ClipData.newRawUri("apk", uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (installIntent.resolveActivity(appCtx.packageManager) == null) {
                throw IOException("No package installer activity available on this device.")
            }
            withContext(Dispatchers.Main) {
                appCtx.startActivity(installIntent)
            }
            "Launching in-place APK update..."
        }
    }
}
