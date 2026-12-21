package com.modbox.vpn.core

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class LogScrubberTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun scrub_redactsJsonAndKeyValueSecrets() {
        val input = """
            {
              "password": "mySecretPass123",
              "uuid": "550e8400-e29b-41d4-a716-446655440000",
              "private_key": "MIIEvgIBADANBgkqhki",
              "private_key_passphrase": "passphrase99",
              "pre_shared_key": "pskValue",
              "secret": "topSecret",
              "auth": "basicAuthVal",
              "auth_str": "hy2AuthStr",
              "token": "tok_abc123",
              "api_key": "key_12345",
              "apikey": "key_67890",
              "authorization": "Basic dXNlcjpwYXNz",
              "x-api-key": "xkey_abc",
              "proxy-authorization": "Basic cHJveHk6cGFzcw==",
              "x-modbox-ingest-key": "ingest_secret_value_xyz"
            }
            X-ModBox-Ingest-Key: header_ingest_secret
            password=inline_pass_val
            api_key="quoted_api_key"
        """.trimIndent()

        val scrubbed = LogScrubber.scrub(input)

        val leakedSecrets = listOf(
            "mySecretPass123",
            "550e8400-e29b-41d4-a716-446655440000",
            "MIIEvgIBADANBgkqhki",
            "passphrase99",
            "pskValue",
            "topSecret",
            "basicAuthVal",
            "hy2AuthStr",
            "tok_abc123",
            "key_12345",
            "key_67890",
            "dXNlcjpwYXNz",
            "xkey_abc",
            "cHJveHk6cGFzcw==",
            "ingest_secret_value_xyz",
            "header_ingest_secret",
            "inline_pass_val",
            "quoted_api_key"
        )
        for (secret in leakedSecrets) {
            assertFalse("Expected secret '$secret' to be redacted in:\n$scrubbed", scrubbed.contains(secret))
        }
        assertTrue(scrubbed.contains("<REDACTED>"))
    }

    @Test
    fun scrub_redactsBasicAuthorizationHeaders() {
        val input = "Authorization: Basic dXNlcjpwYXNz\nProxy-Authorization: Basic cHJveHk6cGFzcw=="
        val scrubbed = LogScrubber.scrub(input)
        assertFalse("Expected Basic Authorization credentials to be redacted in:\n$scrubbed", scrubbed.contains("dXNlcjpwYXNz"))
        assertFalse("Expected Basic Proxy-Authorization credentials to be redacted in:\n$scrubbed", scrubbed.contains("cHJveHk6cGFzcw=="))
    }

    @Test
    fun scrub_redactsBearerGithubAndApiTokens() {
        val input = "Auth: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig " +
            "ghp_1234567890abcdefGHIJ " +
            "github_pat_11ABCDEF_0123456789 " +
            "sk-proj-abc123XYZ_999"

        val scrubbed = LogScrubber.scrub(input)

        assertFalse(scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"))
        assertFalse(scrubbed.contains("ghp_1234567890abcdefGHIJ"))
        assertFalse(scrubbed.contains("github_pat_11ABCDEF_0123456789"))
        assertFalse(scrubbed.contains("sk-proj-abc123XYZ_999"))
        assertTrue(scrubbed.contains("Bearer <REDACTED>"))
        assertTrue(scrubbed.contains("<REDACTED_TOKEN>"))
    }

    @Test
    fun scrub_redactsInlineUrlCredentials() {
        val input = "Connecting to https://alice:s3cr3t@proxy.example.com:8443/path and http://bob:pw@1.2.3.4/"
        val scrubbed = LogScrubber.scrub(input)

        assertFalse(scrubbed.contains("alice"))
        assertFalse(scrubbed.contains("s3cr3t"))
        assertFalse(scrubbed.contains("bob"))
        assertTrue(scrubbed.contains("https://<REDACTED>@proxy.example.com:8443/path"))
        assertTrue(scrubbed.contains("http://<REDACTED>@1.2.3.4/"))
    }

    @Test
    fun scrub_redactsAllProxyAndVpnUris() {
        val schemes = listOf(
            "vless", "vmess", "trojan", "ss", "ssr",
            "hysteria2", "hy2", "tuic", "wg", "ssh"
        )
        for (scheme in schemes) {
            val line = "Imported profile: $scheme://user-secret@host.example.com:443?security=reality#MyNode"
            val scrubbed = LogScrubber.scrub(line)
            assertEquals("Imported profile: $scheme://<REDACTED>", scrubbed)
        }
    }

    @Test
    fun scrub_redactsEmailsAndWindowsUserPaths() {
        val input = "User john.doe@example.org opened C:\\Users\\john_doe\\AppData\\Local\\ModBox and C:/Users/alice/config.json"
        val scrubbed = LogScrubber.scrub(input)

        assertFalse(scrubbed.contains("john.doe@example.org"))
        assertFalse(scrubbed.contains("john_doe"))
        assertFalse(scrubbed.contains("alice"))
        assertTrue(scrubbed.contains("<REDACTED_EMAIL>"))
        assertTrue(scrubbed.contains("C:\\Users\\<REDACTED>\\AppData\\Local\\ModBox"))
        assertTrue(scrubbed.contains("C:/Users/<REDACTED>/config.json"))
    }

    @Test
    fun crashUploader_enqueueSyncScrubsAndWritesValidSchema() {
        val dir = File(tempFolder.root, "pending_crash_reports")
        val now = AtomicLong(1_765_976_400_000L) // 2025-12-17T13:00:00Z
        val engine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "",
            ingestKey = "",
            appVersion = "1.3.2",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now.get() }
        )

        val written = engine.enqueueCrashSync(
            summary = "RuntimeException: failed for vless://secret-uuid@example.com:443",
            stacktrace = "at com.modbox.vpn.Test(C:\\Users\\dev\\Test.kt:10) Bearer tok_secret",
            recentLogs = listOf("[12:00:00] [VPN] user@example.com ghp_secret123")
        )

        assertNotNull(written)
        assertTrue(written!!.exists())

        val json = JsonParser.parseString(written.readText(Charsets.UTF_8)).asJsonObject
        assertEquals(1, json.get("schema_version").asInt)
        assertEquals("android", json.get("platform").asString)
        assertEquals("1.3.2", json.get("app_version").asString)
        assertEquals("Android 14 (API 34)", json.get("os_version").asString)
        assertEquals("crash", json.get("event_type").asString)
        assertEquals("abcdef012345", json.get("device_hash").asString)
        assertFalse(json.get("summary").asString.contains("secret-uuid"))
        assertFalse(json.get("stacktrace").asString.contains("tok_secret"))
        assertFalse(json.get("stacktrace").asString.contains("\\dev\\"))
        val recent = json.getAsJsonArray("recent_logs")
        assertEquals(1, recent.size())
        assertFalse(recent[0].asString.contains("user@example.com"))
        assertFalse(recent[0].asString.contains("ghp_secret123"))
    }

    @Test
    fun crashUploader_prunesByMaxFilesAndMaxAge() {
        val dir = File(tempFolder.root, "pending_prune")
        dir.mkdirs()
        val now = 1_800_000_000_000L
        val engine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "",
            ingestKey = "",
            appVersion = "1.3.2",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now }
        )

        // Create 1 expired file (8 days old) + 25 fresh files
        val expired = File(dir, "crash_expired.json")
        expired.writeText("{}")
        expired.setLastModified(now - 8L * 24L * 60L * 60L * 1000L)

        for (i in 1..25) {
            val f = File(dir, "crash_%02d.json".format(i))
            f.writeText("{}")
            f.setLastModified(now - (26 - i) * 1000L)
        }

        engine.prunePendingQueue(now)

        assertFalse("Expired file should be pruned", expired.exists())
        val remaining = dir.listFiles { f -> f.name.endsWith(".json") }?.map { it.name }?.sorted().orEmpty()
        assertEquals(CrashLogUploaderEngine.MAX_PENDING_FILES, remaining.size)
        assertFalse("Oldest excess file should be pruned", remaining.contains("crash_01.json"))
        assertTrue("Newest file should be kept", remaining.contains("crash_25.json"))
    }

    @Test
    fun crashUploader_flushDeletesOn2xxAndRetainsOnFailureAndNoOpsWhenBlank() {
        val dir = File(tempFolder.root, "pending_flush")
        val now = AtomicLong(1_800_000_000_000L)

        // Blank URL: graceful no-op, file remains queued
        val blankEngine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "",
            ingestKey = "",
            appVersion = "1.3.2",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now.get() }
        )
        val f1 = blankEngine.enqueueCrashSync("crash 1", "", emptyList())!!
        now.addAndGet(1000L)
        val f2 = blankEngine.enqueueCrashSync("crash 2", "", emptyList())!!
        assertEquals(0, blankEngine.flushPending())
        assertTrue(f1.exists())
        assertTrue(f2.exists())

        // First succeeds (201), second fails (503) -> f1 deleted, f2 retained
        val calls = AtomicInteger(0)
        val liveEngine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "https://logs.example.test/api/v1/logs",
            ingestKey = "test-key",
            appVersion = "1.3.2",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now.get() },
            httpSender = { _, key, _ ->
                assertEquals("test-key", key)
                if (calls.incrementAndGet() == 1) 201 else 503
            }
        )
        val uploaded = liveEngine.flushPending()
        assertEquals(1, uploaded)
        assertFalse(f1.exists())
        assertTrue(f2.exists())
    }

    @Test
    fun crashUploader_debouncesNonFatalErrorsAndPreventsReentrancy() {
        val dir = File(tempFolder.root, "pending_debounce")
        val now = AtomicLong(1_800_000_000_000L)
        val sendCount = AtomicInteger(0)
        lateinit var engine: CrashLogUploaderEngine
        engine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "https://logs.example.test/api/v1/logs",
            ingestKey = "test-key",
            appVersion = "1.3.2",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now.get() },
            httpSender = { _, _, _ ->
                sendCount.incrementAndGet()
                // Attempt re-entrant upload while inFlight is true: must be suppressed
                val reentrant = engine.reportNonFatalError("reentrant error", "", emptyList())
                assertFalse(reentrant)
                200
            }
        )

        // First error succeeds
        assertTrue(engine.reportNonFatalError("first error", "", emptyList()))
        assertEquals(1, sendCount.get())

        // 2 minutes later: debounced
        now.addAndGet(2L * 60L * 1000L)
        assertFalse(engine.reportNonFatalError("second error", "", emptyList()))
        assertEquals(1, sendCount.get())

        // 5 minutes after first: allowed again
        now.addAndGet(3L * 60L * 1000L)
        assertTrue(engine.reportNonFatalError("third error", "", emptyList()))
        assertEquals(2, sendCount.get())
    }

    @Test
    fun crashUploader_payloadStrictlyCappedAt60KbUtf8() {
        assertTrue(CrashLogUploaderEngine.MAX_PAYLOAD_BYTES <= 60 * 1024)
        val dir = File(tempFolder.root, "pending_cap")
        val engine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "",
            ingestKey = "",
            appVersion = "1.3.5",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345"
        )
        // Multi-byte UTF-8 stacktrace (4 bytes/char in UTF-8) + large recent_logs
        val multiByteLine = "\uD83D\uDE80".repeat(200) // 400 UTF-16 chars = 800 UTF-8 bytes
        val hugeStack = multiByteLine.repeat(75) // 30,000 chars (< 32,000 MAX_STACKTRACE_CHARS), 60,000+ bytes
        val hugeLogs = (1..60).map { "line $it: " + "x".repeat(1500) }
        val payload = engine.buildPayload(
            eventType = "crash",
            summary = "Oversized payload test",
            stacktrace = hugeStack,
            recentLogs = hugeLogs
        )
        val serialized = engine.serializePayload(payload)
        val utf8Bytes = serialized.toByteArray(Charsets.UTF_8).size
        assertTrue(
            "Expected serialized payload <= ${CrashLogUploaderEngine.MAX_PAYLOAD_BYTES} bytes, got $utf8Bytes",
            utf8Bytes <= CrashLogUploaderEngine.MAX_PAYLOAD_BYTES
        )
    }

    @Test
    fun crashUploader_isErrorLogIgnoresCoreInfoAndProcessSearchNoise() {
        // Ignored lines
        assertFalse(CrashLogUploader.isErrorLog("CRASH_UPLOADER", "Upload failed with HTTP 500"))
        assertFalse(CrashLogUploader.isErrorLog("CORE", "INFO[0001] router: failed to search process: uid=10123"))
        assertFalse(CrashLogUploader.isErrorLog("CORE", "+0000 2026-12-21 00:00:01 INFO router: process not found for tcp:127.0.0.1:1234"))
        assertFalse(CrashLogUploader.isErrorLog("CORE", "INFO[0002] router: found process path /system/bin/app_process"))
        assertFalse(CrashLogUploader.isErrorLog("CORE", "INFO[0003] inbound/mixed: connection failed: EOF"))

        // Genuine errors
        assertTrue(CrashLogUploader.isErrorLog("CORE", "ERROR[0004] outbound/vless: dial tcp failed"))
        assertTrue(CrashLogUploader.isErrorLog("CORE", "FATAL[0005] start core failed"))
        assertTrue(CrashLogUploader.isErrorLog("CORE", "INFO[0006] runtime PANIC: nil pointer"))
        assertTrue(CrashLogUploader.isErrorLog("ERROR", "Tunnel stopped unexpectedly"))
        assertTrue(CrashLogUploader.isErrorLog("VPN", "Failed to start sing-box daemon"))
    }

    @Test
    fun crashUploader_failedNonFatalDoesNotBurnDebounceEnqueuesAndHonorsCooldown() {
        val dir = File(tempFolder.root, "pending_nonfatal_fail")
        val now = AtomicLong(1_800_000_000_000L)
        val calls = AtomicInteger(0)
        val nextCode = AtomicInteger(503)

        val engine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "https://logs.example.test/api/v1/logs",
            ingestKey = "test-key",
            appVersion = "1.3.5",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now.get() },
            httpSender = { _, _, _ ->
                calls.incrementAndGet()
                nextCode.get()
            },
            failureCooldownMs = 30_000L
        )

        // First call fails with 503 -> returns false, enqueues error_*.json, does NOT set 5-min debounce
        assertFalse(engine.reportNonFatalError("transient error 1", "", emptyList()))
        assertEquals(1, calls.get())
        val queued = dir.listFiles { f -> f.name.startsWith("error_") && f.name.endsWith(".json") }.orEmpty()
        assertEquals(1, queued.size)

        // 10s later (inside 30s failureCooldownMs): suppressed without calling httpSender
        now.addAndGet(10_000L)
        assertFalse(engine.reportNonFatalError("transient error 2", "", emptyList()))
        assertEquals(1, calls.get())

        // 25s later (35s total, past failureCooldownMs, still well within 5-min ERROR_DEBOUNCE_MS):
        // retry IS allowed and succeeds with 200 -> advances 5-min debounce
        now.addAndGet(25_000L)
        nextCode.set(200)
        assertTrue(engine.reportNonFatalError("recovered error 3", "", emptyList()))
        assertEquals(2, calls.get())

        // 60s later: now blocked by 5-min ERROR_DEBOUNCE_MS because 200 succeeded
        now.addAndGet(60_000L)
        assertFalse(engine.reportNonFatalError("debounced error 4", "", emptyList()))
        assertEquals(2, calls.get())
    }

    @Test
    fun crashUploader_pruneEvictsOldestErrorsBeforeFatalCrashes() {
        val dir = File(tempFolder.root, "pending_priority_prune")
        dir.mkdirs()
        val now = 1_800_000_000_000L
        val engine = CrashLogUploaderEngine(
            pendingDir = dir,
            ingestUrl = "",
            ingestKey = "",
            appVersion = "1.3.5",
            osVersion = "Android 14 (API 34)",
            deviceHash = "abcdef012345",
            clockMs = { now }
        )

        // 5 older crash files + 20 newer error files = 25 total
        for (i in 1..5) {
            val f = File(dir, "crash_%02d.json".format(i))
            f.writeText("{}")
            f.setLastModified(now - 100_000L + i * 1000L)
        }
        for (i in 1..20) {
            val f = File(dir, "error_%02d.json".format(i))
            f.writeText("{}")
            f.setLastModified(now - 50_000L + i * 1000L)
        }

        engine.prunePendingQueue(now)

        val remaining = dir.listFiles { f -> f.name.endsWith(".json") }?.map { it.name }?.sorted().orEmpty()
        assertEquals(CrashLogUploaderEngine.MAX_PENDING_FILES, remaining.size)
        // All 5 crash_*.json files must survive
        for (i in 1..5) {
            assertTrue("Expected crash_%02d.json to be preserved".format(i), remaining.contains("crash_%02d.json".format(i)))
        }
        // Oldest 5 error_*.json (error_01..error_05) must be evicted
        for (i in 1..5) {
            assertFalse("Expected error_%02d.json to be evicted".format(i), remaining.contains("error_%02d.json".format(i)))
        }
        assertTrue(remaining.contains("error_20.json"))
    }
}
