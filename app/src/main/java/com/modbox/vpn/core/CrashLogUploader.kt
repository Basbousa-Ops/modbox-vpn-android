package com.modbox.vpn.core

import android.content.Context
import android.os.Build
import android.provider.Settings
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.annotations.SerializedName
import com.modbox.vpn.BuildConfig
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.LogEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class CrashLogPayload(
    @SerializedName("schema_version") val schemaVersion: Int = 1,
    @SerializedName("platform") val platform: String = "android",
    @SerializedName("app_version") val appVersion: String,
    @SerializedName("os_version") val osVersion: String,
    @SerializedName("event_type") val eventType: String,
    @SerializedName("timestamp_utc") val timestampUtc: String,
    @SerializedName("device_hash") val deviceHash: String,
    @SerializedName("summary") val summary: String,
    @SerializedName("stacktrace") val stacktrace: String,
    @SerializedName("recent_logs") val recentLogs: List<String>
)

internal class CrashLogUploaderEngine(
    private val pendingDir: File,
    private val ingestUrl: String,
    private val ingestKey: String,
    private val appVersion: String,
    private val osVersion: String,
    private val deviceHash: String,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val httpSender: (url: String, ingestKey: String, jsonBody: String) -> Int = ::defaultHttpPost,
    private val failureCooldownMs: Long = DEFAULT_FAILURE_COOLDOWN_MS
) {
    companion object {
        const val MAX_PENDING_FILES = 20
        const val MAX_PENDING_AGE_MS = 7L * 24L * 60L * 60L * 1000L
        const val ERROR_DEBOUNCE_MS = 5L * 60L * 1000L
        const val DEFAULT_FAILURE_COOLDOWN_MS = 30_000L
        const val MAX_PAYLOAD_BYTES = 60 * 1024
        const val MAX_SUMMARY_CHARS = 240
        const val MAX_STACKTRACE_CHARS = 32_000

        private val gson: Gson = GsonBuilder().disableHtmlEscaping().create()

        fun formatUtcTimestamp(epochMs: Long): String {
            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
            sdf.timeZone = TimeZone.getTimeZone("UTC")
            return sdf.format(Date(epochMs))
        }

        fun defaultHttpPost(url: String, ingestKey: String, jsonBody: String): Int {
            var conn: HttpURLConnection? = null
            return try {
                conn = (URL(url).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 8_000
                    readTimeout = 10_000
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    if (ingestKey.isNotBlank()) {
                        setRequestProperty("X-ModBox-Ingest-Key", ingestKey)
                    }
                }
                conn.outputStream.use { os ->
                    os.write(jsonBody.toByteArray(Charsets.UTF_8))
                }
                conn.responseCode
            } catch (_: Throwable) {
                -1
            } finally {
                runCatching { conn?.disconnect() }
            }
        }
    }

    private val inFlight = AtomicBoolean(false)
    private val lastErrorReportMs = AtomicLong(0L)
    private val lastFailureMs = AtomicLong(0L)

    fun buildPayload(
        eventType: String,
        summary: String,
        stacktrace: String,
        recentLogs: List<String>
    ): CrashLogPayload {
        val scrubbedSummary = LogScrubber.scrub(summary).trim().take(MAX_SUMMARY_CHARS)
        val scrubbedStack = LogScrubber.scrub(stacktrace).take(MAX_STACKTRACE_CHARS)
        val scrubbedLogs = LogScrubber.scrubLines(recentLogs)
        return CrashLogPayload(
            schemaVersion = 1,
            platform = "android",
            appVersion = appVersion,
            osVersion = osVersion,
            eventType = eventType,
            timestampUtc = formatUtcTimestamp(clockMs()),
            deviceHash = deviceHash,
            summary = scrubbedSummary,
            stacktrace = scrubbedStack,
            recentLogs = scrubbedLogs
        )
    }

    private fun truncateToLength(text: String, maxChars: Int): String {
        if (maxChars <= 0) return ""
        if (text.length <= maxChars) return text
        var end = maxChars
        if (end > 0 && Character.isHighSurrogate(text[end - 1])) {
            end--
        }
        return text.substring(0, end)
    }

    fun serializePayload(payload: CrashLogPayload): String {
        var current = payload
        var json = gson.toJson(current)
        if (json.toByteArray(Charsets.UTF_8).size <= MAX_PAYLOAD_BYTES) return json

        for (limit in listOf(20, 10, 0)) {
            if (current.recentLogs.size > limit) {
                current = current.copy(recentLogs = current.recentLogs.takeLast(limit))
                json = gson.toJson(current)
                if (json.toByteArray(Charsets.UTF_8).size <= MAX_PAYLOAD_BYTES) return json
            }
        }

        if (current.stacktrace.isNotEmpty()) {
            var maxChars = minOf(current.stacktrace.length, 8_000)
            while (maxChars >= 0) {
                current = current.copy(stacktrace = truncateToLength(current.stacktrace, maxChars))
                json = gson.toJson(current)
                if (json.toByteArray(Charsets.UTF_8).size <= MAX_PAYLOAD_BYTES) return json
                if (maxChars == 0) break
                maxChars /= 2
            }
        }

        var summaryChars = current.summary.length
        while (summaryChars > 0) {
            summaryChars /= 2
            current = current.copy(summary = truncateToLength(current.summary, summaryChars))
            json = gson.toJson(current)
            if (json.toByteArray(Charsets.UTF_8).size <= MAX_PAYLOAD_BYTES) return json
        }

        return json
    }

    fun enqueuePayloadSync(
        eventType: String,
        summary: String,
        stacktrace: String,
        recentLogs: List<String>,
        nowMs: Long = clockMs()
    ): File? {
        return try {
            if (!pendingDir.exists()) pendingDir.mkdirs()
            val payload = buildPayload(
                eventType = eventType,
                summary = summary,
                stacktrace = stacktrace,
                recentLogs = recentLogs
            )
            val json = serializePayload(payload)
            val prefix = if (eventType == "error") "error" else "crash"
            val shortId = UUID.randomUUID().toString().replace("-", "").take(8)
            val file = File(pendingDir, "${prefix}_${nowMs}_$shortId.json")
            file.writeText(json, Charsets.UTF_8)
            file.setLastModified(nowMs)
            prunePendingQueue(nowMs)
            file
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Synchronously writes a scrubbed crash payload to pending_crash_reports/ and prunes queue.
     * Safe to call from Thread.UncaughtExceptionHandler.
     */
    fun enqueueCrashSync(
        summary: String,
        stacktrace: String,
        recentLogs: List<String>
    ): File? = enqueuePayloadSync(
        eventType = "crash",
        summary = summary,
        stacktrace = stacktrace,
        recentLogs = recentLogs
    )

    /**
     * Prunes pending_crash_reports/ to max 7 days age and max 20 files.
     * Evicts oldest error_*.json files before evicting any fatal crash_*.json files.
     */
    fun prunePendingQueue(nowMs: Long = clockMs()) {
        if (!pendingDir.exists()) return
        val files = pendingDir.listFiles { f -> f.isFile && f.name.endsWith(".json") } ?: return
        val cutoff = nowMs - MAX_PENDING_AGE_MS
        val kept = mutableListOf<File>()
        for (file in files) {
            if (file.lastModified() < cutoff) {
                runCatching { file.delete() }
            } else {
                kept.add(file)
            }
        }
        if (kept.size > MAX_PENDING_FILES) {
            val sortedForEviction = kept.sortedWith(
                compareBy<File> { if (it.name.startsWith("error_")) 0 else 1 }
                    .thenBy { it.lastModified() }
                    .thenBy { it.name }
            )
            val toRemove = sortedForEviction.size - MAX_PENDING_FILES
            for (i in 0 until toRemove) {
                runCatching { sortedForEviction[i].delete() }
            }
        }
    }

    /**
     * Flushes pending_crash_reports/ to the ingest endpoint, deleting each file on HTTP 2xx.
     * Guarded by inFlight AtomicBoolean so failures never re-trigger uploads.
     */
    fun flushPending(): Int {
        if (!inFlight.compareAndSet(false, true)) return 0
        return try {
            prunePendingQueue()
            if (ingestUrl.isBlank()) return 0
            if (!pendingDir.exists()) return 0
            val files = pendingDir.listFiles { f -> f.isFile && f.name.endsWith(".json") }
                ?.sortedWith(compareBy<File> { it.lastModified() }.thenBy { it.name })
                ?: return 0
            var uploaded = 0
            for (file in files) {
                val body = runCatching { file.readText(Charsets.UTF_8) }.getOrNull() ?: continue
                val code = httpSender(ingestUrl, ingestKey, body)
                if (code in 200..299) {
                    runCatching { file.delete() }
                    uploaded++
                } else {
                    // Stop flushing on failure (offline, 429, 5xx) without re-triggering logs
                    break
                }
            }
            uploaded
        } catch (_: Throwable) {
            0
        } finally {
            inFlight.set(false)
        }
    }

    /**
     * Reports a non-fatal error event with 5-minute success debounce, failure cooldown,
     * offline enqueue fallback, and re-entrancy guard.
     * Returns true if an upload succeeded (HTTP 2xx).
     */
    fun reportNonFatalError(
        summary: String,
        stacktrace: String,
        recentLogs: List<String>
    ): Boolean {
        if (ingestUrl.isBlank()) return false
        val now = clockMs()
        val prev = lastErrorReportMs.get()
        if (prev != 0L && now - prev < ERROR_DEBOUNCE_MS) return false
        val prevFailure = lastFailureMs.get()
        if (failureCooldownMs > 0L && prevFailure != 0L && now - prevFailure < failureCooldownMs) return false
        if (!inFlight.compareAndSet(false, true)) return false
        return try {
            val recheckPrev = lastErrorReportMs.get()
            if (recheckPrev != 0L && now - recheckPrev < ERROR_DEBOUNCE_MS) return false
            val recheckFail = lastFailureMs.get()
            if (failureCooldownMs > 0L && recheckFail != 0L && now - recheckFail < failureCooldownMs) return false

            val payload = buildPayload(
                eventType = "error",
                summary = summary,
                stacktrace = stacktrace,
                recentLogs = recentLogs
            )
            val json = serializePayload(payload)
            val code = runCatching { httpSender(ingestUrl, ingestKey, json) }.getOrElse { -1 }
            if (code in 200..299) {
                lastErrorReportMs.set(now)
                true
            } else {
                lastFailureMs.set(now)
                enqueuePayloadSync(
                    eventType = "error",
                    summary = summary,
                    stacktrace = stacktrace,
                    recentLogs = recentLogs,
                    nowMs = now
                )
                false
            }
        } catch (_: Throwable) {
            lastFailureMs.set(now)
            false
        } finally {
            inFlight.set(false)
        }
    }
}

object CrashLogUploader {
    private const val PENDING_DIR_NAME = "pending_crash_reports"
    private const val INTERNAL_SOURCE_TAG = "CRASH_UPLOADER"
    private const val MAX_RECENT_LOGS = 60

    private val uploadScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val initialized = AtomicBoolean(false)
    private val handlerInstalled = AtomicBoolean(false)

    @Volatile
    private var engine: CrashLogUploaderEngine? = null

    private val BENIGN_PROCESS_SEARCH_SUBSTRINGS = listOf(
        "router: failed to search process",
        "process not found for",
        "found process path"
    )

    private val CORE_INFO_REGEX = Regex("""\bINFO\b""")
    private val CORE_SEVERE_REGEX = Regex(
        """\b(?:ERROR|FATAL|PANIC|CRASH|SEGFAULT)\b|OUT OF MEMORY|STOPPED UNEXPECTEDLY""",
        RegexOption.IGNORE_CASE
    )

    private val ERROR_KEYWORDS = listOf(
        "error",
        "exception",
        "fatal",
        "crash",
        "failed",
        "panic",
        "segfault"
    )

    fun init(context: Context) {
        val appCtx = context.applicationContext
        if (!initialized.compareAndSet(false, true)) return

        val pendingDir = File(appCtx.filesDir, PENDING_DIR_NAME)
        val ingestUrl = BuildConfig.LOG_INGEST_URL.trim()
        val ingestKey = BuildConfig.LOG_INGEST_KEY.trim()
        val appVersion = BuildConfig.VERSION_NAME
        val osVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
        val deviceHash = computeDeviceHash(appCtx)

        val eng = CrashLogUploaderEngine(
            pendingDir = pendingDir,
            ingestUrl = ingestUrl,
            ingestKey = ingestKey,
            appVersion = appVersion,
            osVersion = osVersion,
            deviceHash = deviceHash
        )
        engine = eng

        installUncaughtExceptionHandler(eng)
        flushPendingAsync()
    }

    private fun installUncaughtExceptionHandler(eng: CrashLogUploaderEngine) {
        if (!handlerInstalled.compareAndSet(false, true)) return
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                val sw = StringWriter()
                throwable.printStackTrace(PrintWriter(sw))
                val summary = "${throwable.javaClass.simpleName}: ${throwable.message.orEmpty()}".trim()
                val recentLogs = formatRecentLogs(AppRepository.getRecentLogsSnapshot(MAX_RECENT_LOGS))
                eng.enqueueCrashSync(
                    summary = summary,
                    stacktrace = sw.toString(),
                    recentLogs = recentLogs
                )
            } catch (_: Throwable) {
                // Never interfere with default crash handling
            } finally {
                previous?.uncaughtException(thread, throwable)
            }
        }
    }

    fun flushPendingAsync() {
        val eng = engine ?: return
        uploadScope.launch {
            eng.flushPending()
        }
    }

    fun onAppLog(source: String, message: String) {
        if (source.equals(INTERNAL_SOURCE_TAG, ignoreCase = true)) return
        if (!isErrorLog(source, message)) return
        val eng = engine ?: return
        val recentLogs = formatRecentLogs(AppRepository.getRecentLogsSnapshot(MAX_RECENT_LOGS))
        uploadScope.launch {
            eng.reportNonFatalError(
                summary = "[$source] $message",
                stacktrace = "",
                recentLogs = recentLogs
            )
        }
    }

    internal fun isErrorLog(source: String, message: String): Boolean {
        val src = source.trim().lowercase(Locale.US)
        if (src == INTERNAL_SOURCE_TAG.lowercase(Locale.US)) return false
        if (src == "error" || src == "crash" || src == "fatal") return true
        val msg = message.lowercase(Locale.US)
        if (BENIGN_PROCESS_SEARCH_SUBSTRINGS.any { sub -> msg.contains(sub) }) return false
        if (src == "core" && CORE_INFO_REGEX.containsMatchIn(message) && !CORE_SEVERE_REGEX.containsMatchIn(message)) {
            return false
        }
        return ERROR_KEYWORDS.any { kw -> msg.contains(kw) }
    }

    private fun formatRecentLogs(entries: List<LogEntry>): List<String> =
        entries.map { "[${it.timestamp}] [${it.source}] ${it.message}" }

    private fun computeDeviceHash(context: Context): String {
        val rawId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull().orEmpty().ifBlank { "unknown-android" }
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(rawId.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(12)
    }

}
