package com.modbox.vpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

class UpdaterManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    @Test
    fun parseSemverAndIsNewer() {
        assertEquals(listOf(1, 3, 0), UpdaterManager.parseSemver("v1.3.0"))
        assertEquals(listOf(1, 14, 9), UpdaterManager.parseSemver("1.14.9"))
        assertEquals(emptyList<Int>(), UpdaterManager.parseSemver("invalid"))

        assertTrue(UpdaterManager.isNewer("1.3.0", "1.2.1"))
        assertTrue(UpdaterManager.isNewer("v1.3.0", "1.2.1"))
        assertFalse(UpdaterManager.isNewer("1.3.0", "1.3.0"))
        assertFalse(UpdaterManager.isNewer("1.2.1", "1.3.0"))
    }

    @Test
    fun defaultUpdateUrlUsesGitHubReleasesAndMigratesLegacyVpsUrl() {
        assertFalse(UpdaterManager.DEFAULT_APP_UPDATE_URL.contains("updates.elhadary.cfd"))
        assertEquals(
            "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/latest/download/manifest-android.json",
            UpdaterManager.DEFAULT_APP_UPDATE_URL
        )
        assertTrue(UpdaterManager.isLegacyVpsUrl("https://updates.elhadary.cfd/manifest.json"))
        assertEquals(
            UpdaterManager.DEFAULT_APP_UPDATE_URL,
            UpdaterManager.normalizeAppUpdateUrl("https://updates.elhadary.cfd/manifest.json")
        )
        assertEquals(
            "https://github.com/custom-org/modbox-vpn/releases/latest/download/manifest-android.json",
            UpdaterManager.normalizeAppUpdateUrl("https://updates.elhadary.cfd/manifest.json", repo = "custom-org/modbox-vpn")
        )
        assertEquals(
            "https://github.com/custom-org/custom-repo/releases/latest/download/manifest.json",
            UpdaterManager.normalizeAppUpdateUrl("https://github.com/custom-org/custom-repo/releases/latest/download/manifest.json")
        )
    }

    @Test
    fun tunnelBridgeVersionMatchesBundledAar() {
        assertEquals("2.21.0", UpdaterManager.TUNNEL_CURRENT)
        assertFalse(UpdaterManager.isNewer("2.21.0", UpdaterManager.TUNNEL_CURRENT))
        assertTrue(UpdaterManager.isNewer("2.22.0", UpdaterManager.TUNNEL_CURRENT))
    }

    @Test
    fun reconcileSummaryClearsStaleTunnelAndAppUpdatesAfterUpgrade() {
        val stale = com.modbox.vpn.model.UpdateCheckSummary(
            coreCurrent = "1.13.0",
            coreLatest = "1.14.4",
            coreUpdateAvailable = true,
            coreDownloadUrl = "https://example.com/sing-box.tar.gz",
            usqueCurrent = "4.1.0",
            usqueLatest = "4.2.1",
            usqueUpdateAvailable = true,
            usqueDownloadUrl = "https://example.com/usque.zip",
            tunnelCurrent = "2.10.0",
            tunnelLatest = "2.21.0",
            tunnelUpdateAvailable = true,
            appLatest = "1.3.0",
            appLatestVersionCode = 6,
            appUpdateAvailable = true,
            appDownloadUrl = "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/ModBoxVPN-android-1.3.0.apk"
        )

        val reconciled = UpdaterManager.reconcileSummaryWithInstalled(
            summary = stale,
            coreCurrent = "1.14.11",
            coreSource = "Bundled",
            usqueCurrent = "5.0.0",
            usqueSource = "Bundled",
            tunnelCurrent = "2.21.0",
            appVersionName = "1.3.13",
            appVersionCode = 19,
            rulesetFiles = listOf("geosite-youtube.srs")
        )

        assertEquals("1.14.11", reconciled.coreCurrent)
        assertEquals("5.0.0", reconciled.usqueCurrent)
        assertEquals("2.21.0", reconciled.tunnelCurrent)
        assertFalse(reconciled.tunnelUpdateAvailable)
        assertFalse(reconciled.appUpdateAvailable)
        assertFalse(reconciled.coreUpdateAvailable)
        assertFalse(reconciled.usqueUpdateAvailable)
        assertEquals(1, reconciled.rulesetsCount)

        // In bundled-core mode (default on targetSdk 35), core hot-swap updates stay disabled
        // while tunnel/app updates are still reported when genuinely newer.
        val genuinelyNewer = stale.copy(
            coreLatest = "1.14.12",
            usqueLatest = "5.1.0",
            tunnelLatest = "2.22.0",
            appLatest = "1.3.13",
            appLatestVersionCode = 20
        )
        val reconciledNewer = UpdaterManager.reconcileSummaryWithInstalled(
            summary = genuinelyNewer,
            coreCurrent = "1.14.11",
            coreSource = "Dynamic",
            usqueCurrent = "5.0.0",
            usqueSource = "Dynamic",
            tunnelCurrent = "2.21.0",
            appVersionName = "1.3.13",
            appVersionCode = 19
        )
        assertEquals("2.21.0", reconciledNewer.tunnelCurrent)
        assertEquals("Bundled", reconciledNewer.coreSource)
        assertEquals("Bundled", reconciledNewer.usqueSource)
        assertFalse(reconciledNewer.coreUpdateAvailable)
        assertFalse(reconciledNewer.usqueUpdateAvailable)
        assertTrue(reconciledNewer.tunnelUpdateAvailable)
        assertTrue(reconciledNewer.appUpdateAvailable)
    }

    @Test
    fun reconcileSummaryWithInstalledChecks136Against135AndEqualOrOlder() {
        val remote136 = com.modbox.vpn.model.UpdateCheckSummary(
            appLatest = "1.3.6",
            appLatestVersionCode = 12,
            appUpdateAvailable = true,
            appDownloadUrl = "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.6/ModBoxVPN-android-1.3.6.apk"
        )

        val newer = UpdaterManager.reconcileSummaryWithInstalled(
            summary = remote136,
            coreCurrent = "1.14.9",
            coreSource = "Bundled",
            usqueCurrent = "4.2.1",
            usqueSource = "Bundled",
            tunnelCurrent = "2.21.0",
            appVersionName = "1.3.5",
            appVersionCode = 11
        )
        assertTrue(newer.appUpdateAvailable)
        assertEquals("1.3.6", newer.appLatest)
        assertEquals(12, newer.appLatestVersionCode)

        val equal = UpdaterManager.reconcileSummaryWithInstalled(
            summary = remote136,
            coreCurrent = "1.14.9",
            coreSource = "Bundled",
            usqueCurrent = "4.2.1",
            usqueSource = "Bundled",
            tunnelCurrent = "2.21.0",
            appVersionName = "1.3.6",
            appVersionCode = 12
        )
        assertFalse(equal.appUpdateAvailable)

        val older = UpdaterManager.reconcileSummaryWithInstalled(
            summary = remote136,
            coreCurrent = "1.14.9",
            coreSource = "Bundled",
            usqueCurrent = "4.2.1",
            usqueSource = "Bundled",
            tunnelCurrent = "2.21.0",
            appVersionName = "1.3.7",
            appVersionCode = 13
        )
        assertFalse(older.appUpdateAvailable)
    }

    @Test
    fun reconcileSummaryHandlesLegacyGsonNullFields() {
        val legacy = com.google.gson.Gson().fromJson(
            """{"tunnelCurrent":"2.19.3","tunnelLatest":"2.21.0","tunnelUpdateAvailable":true}""",
            com.modbox.vpn.model.UpdateCheckSummary::class.java
        )
        val reconciled = UpdaterManager.reconcileSummaryWithInstalled(
            summary = legacy,
            coreCurrent = "1.14.4",
            coreSource = "Bundled",
            usqueCurrent = "4.2.1",
            usqueSource = "Bundled",
            tunnelCurrent = "2.21.0",
            appVersionName = "1.2.0",
            appVersionCode = 4
        )
        assertEquals("2.21.0", reconciled.tunnelCurrent)
        assertEquals("2.21.0", reconciled.tunnelLatest)
        assertFalse(reconciled.tunnelUpdateAvailable)
        assertFalse(reconciled.appUpdateAvailable)
        assertEquals("", reconciled.appDownloadUrl)
        assertEquals(emptyList<String>(), reconciled.rulesetFiles)
        assertEquals(emptyList<String>(), reconciled.errors)
    }

    @Test
    fun parseAppManifestWithDeterministicAndLegacySchemas() {
        val sha = "a".repeat(64)
        val deterministicManifest = """
            {
              "platform": "android",
              "version": "1.3.0",
              "version_code": 6,
              "filename": "ModBoxVPN-android-1.3.0.apk",
              "url": "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/ModBoxVPN-android-1.3.0.apk",
              "sha256": "$sha",
              "size": 12345678,
              "notes": "Offloaded to GitHub Releases."
            }
        """.trimIndent()

        // Newer by semver and version_code (1.2.1 code 5 -> 1.3.0 code 6)
        val newer = UpdaterManager.parseAppManifest(deterministicManifest, "1.2.1", 5)
        assertNotNull(newer)
        assertEquals("1.3.0", newer!!.version)
        assertEquals(6, newer.versionCode)
        assertEquals(
            "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/ModBoxVPN-android-1.3.0.apk",
            newer.downloadUrl
        )
        assertEquals(sha, newer.sha256)
        assertEquals("Offloaded to GitHub Releases.", newer.notes)
        assertTrue(newer.updateAvailable)

        // Newer by version_code only (same versionName)
        val newerByCode = UpdaterManager.parseAppManifest(deterministicManifest, "1.3.0", 5)
        assertNotNull(newerByCode)
        assertTrue(newerByCode!!.updateAvailable)

        // Already up to date
        val upToDate = UpdaterManager.parseAppManifest(deterministicManifest, "1.3.0", 6)
        assertNotNull(upToDate)
        assertFalse(upToDate!!.updateAvailable)

        // Reject Windows-only manifest
        assertNull(
            UpdaterManager.parseAppManifest(
                """{"platform":"windows","version":"1.3.0","url":"https://github.com/x/y/z.zip"}""",
                "1.2.1",
                5
            )
        )

        // Legacy nested schema still supported cleanly
        val legacyNested = """
            {
              "android": {
                "version": "1.3.0",
                "version_code": 6,
                "url": "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/ModBoxVPN-android-1.3.0.apk",
                "sha256": "$sha",
                "notes": "Legacy nested"
              }
            }
        """.trimIndent()
        val parsedLegacy = UpdaterManager.parseAppManifest(legacyNested, "1.2.1", 5)
        assertNotNull(parsedLegacy)
        assertTrue(parsedLegacy!!.updateAvailable)
        assertNull(UpdaterManager.parseAppManifest("""{"windows":{}}""", "1.2.1", 5))
    }

    @Test
    fun resolveAppUpdateFallsBackToGitHubApiWithDigestAndSha256Sums() {
        val apkSha = "b".repeat(64)
        val releaseWithDigest = """
            {
              "tag_name": "v1.3.0",
              "name": "ModBox VPN 1.3.0",
              "body": "version_code: 6",
              "assets": [
                {
                  "name": "ModBoxVPN-android-1.3.0.apk",
                  "browser_download_url": "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/ModBoxVPN-android-1.3.0.apk",
                  "digest": "sha256:$apkSha"
                }
              ]
            }
        """.trimIndent()

        val requested = mutableListOf<String>()
        val (resolvedDigest, errors1) = UpdaterManager.resolveAppUpdate(
            updateUrl = "https://updates.elhadary.cfd/manifest.json",
            repo = "",
            currentVersionName = "1.2.1",
            currentVersionCode = 5
        ) { url, _ ->
            requested.add(url)
            if (url.endsWith("/manifest.json")) {
                throw IOException("HTTP 404")
            }
            releaseWithDigest
        }

        assertEquals(2, requested.size)
        assertFalse(requested[0].contains("updates.elhadary.cfd"))
        assertEquals(UpdaterManager.DEFAULT_APP_UPDATE_URL, requested[0])
        assertEquals(
            "https://api.github.com/repos/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/latest",
            requested[1]
        )
        assertTrue(errors1.isEmpty())
        assertNotNull(resolvedDigest)
        assertEquals("1.3.0", resolvedDigest!!.version)
        assertEquals(6, resolvedDigest.versionCode)
        assertEquals(apkSha, resolvedDigest.sha256)
        assertTrue(resolvedDigest.updateAvailable)

        // Fallback to SHA256SUMS.txt when asset digest is absent
        val releaseWithSums = """
            {
              "tag_name": "v1.3.0",
              "name": "ModBox VPN 1.3.0",
              "body": "versionCode=6",
              "assets": [
                {
                  "name": "ModBoxVPN-android-1.3.0.apk",
                  "browser_download_url": "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/ModBoxVPN-android-1.3.0.apk"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://github.com/${UpdaterManager.DEFAULT_GITHUB_REPO}/releases/download/v1.3.0/SHA256SUMS.txt"
                }
              ]
            }
        """.trimIndent()

        val (resolvedSums, errors2) = UpdaterManager.resolveAppUpdate(
            updateUrl = UpdaterManager.DEFAULT_APP_UPDATE_URL,
            repo = UpdaterManager.DEFAULT_GITHUB_REPO,
            currentVersionName = "1.2.1",
            currentVersionCode = 5
        ) { url, _ ->
            when {
                url.endsWith("/manifest.json") -> throw IOException("HTTP 404")
                url.endsWith("/releases/latest") -> releaseWithSums
                url.endsWith("/SHA256SUMS.txt") -> "$apkSha  ModBoxVPN-android-1.3.0.apk\n"
                else -> throw IOException("Unexpected $url")
            }
        }
        assertTrue(errors2.isEmpty())
        assertNotNull(resolvedSums)
        assertEquals(apkSha, resolvedSums!!.sha256)
        assertEquals(6, resolvedSums.versionCode)
        assertTrue(resolvedSums.updateAvailable)
    }

    @Test
    fun parseGitHubAppReleasePrioritizesManifestAndroidJson() {
        val apkSha = "c".repeat(64)
        val releaseJson = """
            {
              "tag_name": "v1.3.12",
              "name": "ModBox VPN v1.3.12",
              "body": "Synchronized release",
              "assets": [
                {
                  "name": "manifest.json",
                  "browser_download_url": "https://example.invalid/manifest.json"
                },
                {
                  "name": "manifest-android.json",
                  "browser_download_url": "https://example.invalid/manifest-android.json"
                },
                {
                  "name": "ModBoxVPN-android-1.3.12.apk",
                  "browser_download_url": "https://example.invalid/ModBoxVPN-android-1.3.12.apk"
                }
              ]
            }
        """.trimIndent()

        val fetchedUrls = mutableListOf<String>()
        val parsed = UpdaterManager.parseGitHubAppRelease(
            releaseJson = releaseJson,
            currentVersionName = "1.3.11",
            currentVersionCode = 17,
            fetchText = { url ->
                fetchedUrls.add(url)
                when {
                    url.endsWith("manifest-android.json") -> """
                        {
                          "platform": "android",
                          "version": "1.3.12",
                          "version_code": 18,
                          "url": "https://example.invalid/ModBoxVPN-android-1.3.12.apk",
                          "sha256": "$apkSha"
                        }
                    """.trimIndent()
                    else -> """{"platform":"windows","version":"1.3.12","url":"https://example.invalid/win.zip"}"""
                }
            }
        )

        assertNotNull(parsed)
        assertEquals(listOf("https://example.invalid/manifest-android.json"), fetchedUrls)
        assertEquals("1.3.12", parsed!!.version)
        assertEquals(18, parsed.versionCode)
        assertEquals(apkSha, parsed.sha256)
        assertTrue(parsed.updateAvailable)
    }

    @Test
    fun isValidApkFileChecksZipMagicBytes() {
        val validApk = File(tempFolder.root, "valid.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00))
        }
        assertTrue(UpdaterManager.isValidApkFile(validApk))

        val htmlFile = File(tempFolder.root, "error.apk").apply {
            writeText("<html>502 Bad Gateway</html>")
        }
        assertFalse(UpdaterManager.isValidApkFile(htmlFile))

        val emptyFile = File(tempFolder.root, "empty.apk").apply {
            writeBytes(ByteArray(0))
        }
        assertFalse(UpdaterManager.isValidApkFile(emptyFile))

        val missingFile = File(tempFolder.root, "missing.apk")
        assertFalse(UpdaterManager.isValidApkFile(missingFile))
    }

    private fun startMiniHttpServer(apkPayload: ByteArray): Pair<Int, () -> Unit> {
        val serverSocket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)
        val thread = Thread {
            while (running.get()) {
                val client = try {
                    serverSocket.accept()
                } catch (_: IOException) {
                    break
                }
                client.use { sock ->
                    val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                    val requestLine = reader.readLine() ?: return@use
                    while (true) {
                        val line = reader.readLine()
                        if (line.isNullOrEmpty()) break
                    }
                    val path = requestLine.split(" ").getOrNull(1) ?: "/"
                    val out = sock.getOutputStream()
                    when (path) {
                        "/direct.apk" -> {
                            val headers = "HTTP/1.1 200 OK\r\nContent-Length: ${apkPayload.size}\r\nConnection: close\r\n\r\n"
                            out.write(headers.toByteArray(Charsets.US_ASCII))
                            out.write(apkPayload)
                            out.flush()
                        }
                        "/redirect.apk" -> {
                            val headers = "HTTP/1.1 302 Found\r\nLocation: /direct.apk\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(headers.toByteArray(Charsets.US_ASCII))
                            out.flush()
                        }
                        else -> {
                            val headers = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            out.write(headers.toByteArray(Charsets.US_ASCII))
                            out.flush()
                        }
                    }
                }
            }
        }.apply {
            isDaemon = true
            start()
        }
        return serverSocket.localPort to {
            running.set(false)
            runCatching { serverSocket.close() }
            thread.join(1_000)
        }
    }

    @Test
    fun downloadToFileDirectRedirectShaAndProxyFallback() {
        val apkPayload = byteArrayOf(0x50, 0x4B, 0x03, 0x04) + "mock-apk-content-1.2.0".toByteArray()
        val expectedSha = sha256Hex(apkPayload)

        val (port, stopServer) = startMiniHttpServer(apkPayload)

        try {
            val baseUrl = "http://127.0.0.1:$port"

            // 1. Direct HTTP 200 with matching SHA-256
            val destDirect = File(tempFolder.root, "direct.apk")
            UpdaterManager.downloadToFile(
                urlStr = "$baseUrl/direct.apk",
                destFile = destDirect,
                expectedSha256 = expectedSha,
                timeoutMs = 5_000,
                proxyPort = null
            )
            assertTrue(destDirect.exists())
            assertTrue(UpdaterManager.isValidApkFile(destDirect))
            assertEquals(expectedSha, sha256Hex(destDirect.readBytes()))

            // 2. HTTP 302 redirect
            val destRedirect = File(tempFolder.root, "redirect.apk")
            UpdaterManager.downloadToFile(
                urlStr = "$baseUrl/redirect.apk",
                destFile = destRedirect,
                expectedSha256 = expectedSha,
                timeoutMs = 5_000,
                proxyPort = null
            )
            assertTrue(destRedirect.exists())
            assertEquals(expectedSha, sha256Hex(destRedirect.readBytes()))

            // 3. SHA-256 mismatch throws IOException and cleans up .part file
            val destBadSha = File(tempFolder.root, "badsha.apk")
            try {
                UpdaterManager.downloadToFile(
                    urlStr = "$baseUrl/direct.apk",
                    destFile = destBadSha,
                    expectedSha256 = "0".repeat(64),
                    timeoutMs = 5_000,
                    proxyPort = null
                )
                fail("Expected IOException on SHA-256 mismatch")
            } catch (e: IOException) {
                assertTrue(e.message?.contains("SHA-256 mismatch") == true)
            }
            assertFalse(destBadSha.exists())
            assertFalse(File(tempFolder.root, "badsha.apk.part").exists())

            // 3b. Missing/empty SHA-256 throws IOException when requireSha256 = true
            val destMissingSha = File(tempFolder.root, "nosha.apk")
            try {
                UpdaterManager.downloadToFile(
                    urlStr = "$baseUrl/direct.apk",
                    destFile = destMissingSha,
                    expectedSha256 = "",
                    timeoutMs = 5_000,
                    proxyPort = null,
                    requireSha256 = true
                )
                fail("Expected IOException on missing SHA-256")
            } catch (e: IOException) {
                assertTrue(e.message?.contains("missing or invalid SHA-256") == true)
            }
            assertFalse(destMissingSha.exists())

            // 4. Proxy-to-direct fallback when proxyPort is unreachable
            val unusedPort = ServerSocket(0).use { it.localPort }
            val destFallback = File(tempFolder.root, "fallback.apk")
            UpdaterManager.downloadToFile(
                urlStr = "$baseUrl/direct.apk",
                destFile = destFallback,
                expectedSha256 = expectedSha,
                timeoutMs = 5_000,
                proxyPort = unusedPort
            )
            assertTrue(destFallback.exists())
            assertTrue(UpdaterManager.isValidApkFile(destFallback))
            assertEquals(expectedSha, sha256Hex(destFallback.readBytes()))
        } finally {
            stopServer()
        }
    }
}
