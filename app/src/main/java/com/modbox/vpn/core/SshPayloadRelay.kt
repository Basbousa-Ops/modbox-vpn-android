package com.modbox.vpn.core

import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.LocalDate
import java.util.Collections
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.math.roundToLong

class SshPayloadRelay(
    private val proxyHost: String,
    private val proxyPort: Int,
    private val targetHost: String,
    private val targetPort: Int,
    private val payload: String,
    private val useTls: Boolean,
    private val sni: String,
    private val allowInsecure: Boolean,
    private val onLog: ((String) -> Unit)? = null,
    hosts: List<HostEntry> = emptyList(),
    private val hostDailyMb: Double = 0.0,
    private val strictDailyQuota: Boolean = hostDailyMb > 0.0,
    quotaFile: File? = null,
    profileId: String = "",
    private val stallTimeoutMs: Long = 12_000L,
    private val cooldownMs: Long = 60_000L,
    private val dateProvider: () -> String = { LocalDate.now().toString() },
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() }
) {
    data class HostEntry(
        val host: String,
        val sni: String = "",
        val port: Int = 0
    )

    data class PayloadStep(val bytes: ByteArray, val delayMs: Long)

    private data class NormalizedHost(
        val host: String,
        val sni: String,
        val port: Int,
        val key: String
    )

    private data class UpstreamConn(
        val socket: Socket,
        val rawSocket: Socket
    )

    companion object {
        private val SPLIT_REGEX = Regex("(\\[delay_split]|\\[split])", RegexOption.IGNORE_CASE)
        private const val MAX_HANDSHAKE_ATTEMPTS = 5
        private const val FLUSH_BYTES_THRESHOLD = 512L * 1024L
        private const val FLUSH_INTERVAL_MS = 5_000L
        private const val STRICT_LOG_INTERVAL_MS = 15_000L
        const val STRICT_QUOTA_EXHAUSTED_MESSAGE =
            "All SSH rotation hosts reached their daily quota today — paused until midnight to protect your main bundle"

        private val FILE_LOCKS = ConcurrentHashMap<String, Any>()
        private val quotaGson = GsonBuilder().setPrettyPrinting().create()

        private fun lockForFile(file: File): Any {
            val canonical = runCatching { file.canonicalPath }.getOrElse { file.absolutePath }
            return FILE_LOCKS.computeIfAbsent(canonical) { Any() }
        }

        fun expandPayloadTemplate(
            template: String,
            targetHost: String,
            targetPort: Int,
            sni: String
        ): List<PayloadStep> {
            val raw = template.trim()
            if (raw.isEmpty()) return emptyList()
            val hostPort = "$targetHost:$targetPort"
            val effectiveSni = sni.trim().ifEmpty { targetHost }
            val replacements = listOf(
                "[host_port]" to hostPort,
                "[host]" to targetHost,
                "[port]" to targetPort.toString(),
                "[sni]" to effectiveSni,
                "[protocol]" to "HTTP/1.1",
                "[crlf]" to "\r\n",
                "[lfcr]" to "\n\r",
                "[cr]" to "\r",
                "[lf]" to "\n"
            )
            var text = raw
            for ((tok, value) in replacements) {
                text = text.replace(tok, value, ignoreCase = true)
            }
            if (!text.endsWith("\r\n\r\n") && !text.endsWith("\n\n")) {
                text += when {
                    text.endsWith("\r\n") -> "\r\n"
                    text.endsWith("\n") -> "\n"
                    else -> "\r\n\r\n"
                }
            }

            val steps = mutableListOf<PayloadStep>()
            var lastEnd = 0
            var pendingDelayMs = 0L
            for (m in SPLIT_REGEX.findAll(text)) {
                val chunk = text.substring(lastEnd, m.range.first)
                if (chunk.isNotEmpty()) {
                    steps.add(PayloadStep(chunk.toByteArray(Charsets.UTF_8), pendingDelayMs))
                    pendingDelayMs = 0L
                }
                pendingDelayMs = maxOf(
                    pendingDelayMs,
                    if (m.value.equals("[delay_split]", ignoreCase = true)) 60L else 10L
                )
                lastEnd = m.range.last + 1
            }
            if (lastEnd < text.length) {
                val tail = text.substring(lastEnd)
                if (tail.isNotEmpty()) {
                    steps.add(PayloadStep(tail.toByteArray(Charsets.UTF_8), pendingDelayMs))
                }
            }
            return steps
        }
    }

    private class NonRetryableProxyError(message: String) : IllegalStateException(message)
    private class StrictQuotaExhaustedException(message: String) : IllegalStateException(message)

    private inner class QuotaTracker(
        private val file: File?,
        private val profileKey: String
    ) {
        private val memLock = Any()
        private var currentDate: String = dateProvider()
        private val usageByHost = LinkedHashMap<String, Long>()
        private var unflushedBytes: Long = 0L
        private var lastFlushMs: Long = nowMsProvider()
        private var pendingRollover: Boolean = false

        init {
            if (file != null) {
                synchronized(lockForFile(file)) {
                    val today = dateProvider()
                    currentDate = today
                    val diskObj = readDiskJson(file)
                    val diskDate = diskObj?.get("date")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                    if (diskDate == today) {
                        val profiles = diskObj.get("profiles")?.takeIf { it.isJsonObject }?.asJsonObject
                        val profObj = profiles?.get(profileKey)?.takeIf { it.isJsonObject }?.asJsonObject
                        if (profObj != null) {
                            for ((k, v) in profObj.entrySet()) {
                                val bytes = runCatching { v.asLong }.getOrDefault(0L)
                                if (bytes > 0L) {
                                    usageByHost[k] = bytes
                                }
                            }
                        }
                    } else if (diskObj != null) {
                        pendingRollover = true
                    }
                }
            }
        }

        private fun readDiskJson(target: File): JsonObject? {
            if (!target.exists() || !target.isFile) return null
            return runCatching {
                val raw = target.readText(Charsets.UTF_8)
                if (raw.isBlank()) return null
                JsonParser.parseString(raw).takeIf { it.isJsonObject }?.asJsonObject
            }.getOrNull()
        }

        private fun checkRolloverLocked(today: String): Boolean {
            if (today != currentDate) {
                currentDate = today
                usageByHost.clear()
                unflushedBytes = 0L
                lastFlushMs = nowMsProvider()
                pendingRollover = true
                return true
            }
            return false
        }

        fun getBytes(hostKey: String): Long {
            var rolled = false
            val result = synchronized(memLock) {
                rolled = checkRolloverLocked(dateProvider())
                usageByHost[hostKey] ?: 0L
            }
            if (rolled && file != null) {
                flush(force = true)
            }
            return result
        }

        fun addBytes(hostKey: String, delta: Long): Long {
            var rolled = false
            var shouldFlush = false
            val updated = synchronized(memLock) {
                rolled = checkRolloverLocked(dateProvider())
                val cur = usageByHost[hostKey] ?: 0L
                val next = if (delta > 0L) cur + delta else cur
                if (delta > 0L) {
                    usageByHost[hostKey] = next
                    unflushedBytes += delta
                }
                val now = nowMsProvider()
                shouldFlush = unflushedBytes >= FLUSH_BYTES_THRESHOLD ||
                    (unflushedBytes > 0L && (now - lastFlushMs) >= FLUSH_INTERVAL_MS)
                next
            }
            if (rolled || shouldFlush) {
                flush(force = rolled)
            }
            return updated
        }

        fun flushIfDirty() {
            if (file == null) return
            synchronized(lockForFile(file)) {
                val dirty = synchronized(memLock) {
                    checkRolloverLocked(dateProvider())
                    unflushedBytes > 0L || pendingRollover
                }
                if (dirty) {
                    flush(force = true)
                }
            }
        }

        fun flush(force: Boolean = false) {
            if (file == null) return
            synchronized(lockForFile(file)) {
                val today = dateProvider()
                val existing = readDiskJson(file)
                val diskDate = existing?.get("date")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
                val diskProfiles = if (diskDate == today) {
                    existing.get("profiles")?.takeIf { it.isJsonObject }?.asJsonObject?.deepCopy() ?: JsonObject()
                } else {
                    JsonObject()
                }

                val snapDate: String
                val snapUsage: Map<String, Long>
                synchronized(memLock) {
                    checkRolloverLocked(today)
                    val now = nowMsProvider()
                    val thresholdMet = unflushedBytes >= FLUSH_BYTES_THRESHOLD ||
                        (unflushedBytes > 0L && (now - lastFlushMs) >= FLUSH_INTERVAL_MS)
                    if (!force && !thresholdMet && !pendingRollover) {
                        return
                    }
                    snapDate = currentDate
                    snapUsage = LinkedHashMap(usageByHost)
                    unflushedBytes = 0L
                    lastFlushMs = now
                    pendingRollover = false
                }

                if (snapUsage.isNotEmpty()) {
                    val profObj = JsonObject()
                    for ((k, v) in snapUsage) {
                        profObj.addProperty(k, v)
                    }
                    diskProfiles.add(profileKey, profObj)
                } else {
                    diskProfiles.remove(profileKey)
                }

                val root = JsonObject().apply {
                    addProperty("version", 1)
                    addProperty("date", snapDate)
                    add("profiles", diskProfiles)
                }
                writeAtomically(file, quotaGson.toJson(root))
            }
        }

        private fun writeAtomically(target: File, json: String) {
            runCatching {
                val parent = target.parentFile
                if (parent != null && !parent.exists()) {
                    parent.mkdirs()
                }
                val tmp = File(parent ?: File("."), "${target.name}.tmp.${Thread.currentThread().id}")
                tmp.writeText(json, Charsets.UTF_8)
                try {
                    Files.move(
                        tmp.toPath(),
                        target.toPath(),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE
                    )
                } catch (_: Exception) {
                    try {
                        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    } catch (_: Exception) {
                        if (!tmp.renameTo(target)) {
                            target.writeText(json, Charsets.UTF_8)
                            tmp.delete()
                        }
                    }
                }
            }
        }
    }

    private val effectiveHosts: List<NormalizedHost> = run {
        val rawValid = hosts.mapNotNull { entry ->
            val h = entry.host.trim()
            if (h.isEmpty()) null else Triple(h, entry.sni.trim(), if (entry.port in 1..65535) entry.port else proxyPort)
        }
        val base = if (rawValid.isNotEmpty()) {
            rawValid
        } else {
            listOf(Triple(proxyHost.trim(), sni.trim(), proxyPort))
        }
        val nameCounts = base.groupingBy { it.first.lowercase() }.eachCount()
        base.map { (h, esni, eport) ->
            val lower = h.lowercase()
            val key = if ((nameCounts[lower] ?: 0) > 1) "$lower:$eport" else lower
            NormalizedHost(host = h, sni = esni, port = eport, key = key)
        }
    }

    private val quotaBytes: Long = if (hostDailyMb > 0.0) {
        (hostDailyMb * 1024.0 * 1024.0).roundToLong()
    } else {
        0L
    }

    private val resolvedProfileKey: String = profileId.trim().ifEmpty {
        val hostSig = effectiveHosts.joinToString(",") { it.host.lowercase() }
        "${targetHost.trim()}:$targetPort|$hostSig"
    }

    private val tracker = QuotaTracker(quotaFile, resolvedProfileKey)

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val activeSockets = Collections.synchronizedSet(mutableSetOf<Socket>())
    private val cachedAddrsByHost = ConcurrentHashMap<String, List<InetAddress>>()
    private val cooldownUntil = ConcurrentHashMap<String, Long>()
    private val lastStrictLogMs = AtomicLong(Long.MIN_VALUE)

    @Volatile
    var port: Int = 0
        private set

    fun start(): Int {
        stop()
        val srv = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        serverSocket = srv
        port = srv.localPort
        running.set(true)
        acceptThread = Thread({
            while (running.get()) {
                val client = try {
                    srv.accept()
                } catch (_: Exception) {
                    break
                }
                try {
                    client.tcpNoDelay = true
                    client.keepAlive = true
                } catch (_: Exception) {
                }
                activeSockets.add(client)
                Thread({ handleClient(client) }, "mb-ssh-conn").apply { isDaemon = true }.start()
            }
        }, "mb-ssh-accept").apply {
            isDaemon = true
            start()
        }
        val mode = buildString {
            if (useTls) append("TLS+")
            append(if (payload.isNotBlank()) "Payload" else "Raw")
        }
        val hostSummary = if (effectiveHosts.size > 1) {
            "${effectiveHosts[0].host}:${effectiveHosts[0].port} (+${effectiveHosts.size - 1} rotation)"
        } else {
            "${effectiveHosts[0].host}:${effectiveHosts[0].port}"
        }
        onLog?.invoke("SSH $mode relay listening on 127.0.0.1:$port -> $hostSummary")
        return port
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        val snapshot = synchronized(activeSockets) {
            activeSockets.toList().also { activeSockets.clear() }
        }
        for (s in snapshot) {
            if (s !is SSLSocket) {
                try {
                    s.close()
                } catch (_: Exception) {
                }
            }
        }
        for (s in snapshot) {
            if (s is SSLSocket) {
                try {
                    s.close()
                } catch (_: Exception) {
                }
            }
        }
        tracker.flushIfDirty()
        port = 0
    }

    private fun logStrictExhaustedRateLimited() {
        val now = nowMsProvider()
        val prev = lastStrictLogMs.get()
        if (prev == Long.MIN_VALUE || (now - prev) >= STRICT_LOG_INTERVAL_MS) {
            if (lastStrictLogMs.compareAndSet(prev, now)) {
                onLog?.invoke(STRICT_QUOTA_EXHAUSTED_MESSAGE)
            }
        }
    }

    private fun selectCandidateHosts(): List<NormalizedHost> {
        val now = nowMsProvider()
        if (quotaBytes > 0L) {
            val underQuota = effectiveHosts.filter { tracker.getBytes(it.key) < quotaBytes }
            if (underQuota.isEmpty()) {
                if (strictDailyQuota) {
                    logStrictExhaustedRateLimited()
                    throw StrictQuotaExhaustedException(STRICT_QUOTA_EXHAUSTED_MESSAGE)
                }
                return effectiveHosts.withIndex()
                    .sortedWith(
                        compareBy<IndexedValue<NormalizedHost>>(
                            { (cooldownUntil[it.value.key] ?: 0L) > now },
                            { tracker.getBytes(it.value.key) },
                            { it.index }
                        )
                    )
                    .map { it.value }
            }
            val ready = underQuota.filter { (cooldownUntil[it.key] ?: 0L) <= now }
            return if (ready.isNotEmpty()) {
                ready
            } else {
                underQuota.sortedBy { cooldownUntil[it.key] ?: 0L }
            }
        }
        val ready = effectiveHosts.filter { (cooldownUntil[it.key] ?: 0L) <= now }
        return if (ready.isNotEmpty()) {
            ready
        } else {
            effectiveHosts.sortedBy { cooldownUntil[it.key] ?: 0L }
        }
    }

    private fun findNextEligibleHost(excludeKey: String): NormalizedHost? {
        val now = nowMsProvider()
        val others = effectiveHosts.filter { it.key != excludeKey }
        if (others.isEmpty()) return null
        val eligible = if (quotaBytes > 0L) {
            others.filter { tracker.getBytes(it.key) < quotaBytes }
        } else {
            others
        }
        if (eligible.isEmpty()) return null
        return eligible.firstOrNull { (cooldownUntil[it.key] ?: 0L) <= now } ?: eligible.firstOrNull()
    }

    private fun resolveProxyAddresses(hostEntry: NormalizedHost): List<InetAddress> {
        val host = hostEntry.host.trim()
        if (host.isEmpty()) return emptyList()
        return try {
            val all = InetAddress.getAllByName(host)
            val v4 = all.filterIsInstance<Inet4Address>()
            val v6 = all.filter { it !is Inet4Address }
            // Prefer IPv4 first to avoid broken IPv6 attempts on IPv4-only cellular links
            val ordered = if (v4.isNotEmpty()) v4 + v6 else all.toList()
            if (ordered.isNotEmpty()) cachedAddrsByHost[host.lowercase()] = ordered
            ordered
        } catch (e: Exception) {
            cachedAddrsByHost[host.lowercase()]?.takeIf { it.isNotEmpty() } ?: throw e
        }
    }

    private fun openSingleUpstream(addr: InetAddress?, hostEntry: NormalizedHost): UpstreamConn {
        val raw = Socket()
        try {
            val endpoint = if (addr != null) {
                InetSocketAddress(addr, hostEntry.port)
            } else {
                InetSocketAddress(hostEntry.host, hostEntry.port)
            }
            raw.connect(endpoint, 5_000)
            try {
                raw.tcpNoDelay = true
                raw.keepAlive = true
                raw.soTimeout = 7_000
            } catch (_: Exception) {
            }
            if (!useTls) return UpstreamConn(raw, raw)

            val effectiveSni = hostEntry.sni.trim().ifEmpty { hostEntry.host }
            val sslContext = if (allowInsecure || !effectiveSni.equals(hostEntry.host, ignoreCase = true)) {
                val tm = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
            } else {
                SSLContext.getDefault()
            }

            val sslSock = sslContext.socketFactory.createSocket(raw, hostEntry.host, hostEntry.port, true) as SSLSocket
            if (effectiveSni.isNotEmpty() && !isIpLiteral(effectiveSni)) {
                val sslParams = sslSock.sslParameters
                sslParams.serverNames = listOf(SNIHostName(effectiveSni))
                sslSock.sslParameters = sslParams
            }
            sslSock.startHandshake()
            return UpstreamConn(sslSock, raw)
        } catch (e: Exception) {
            try {
                raw.close()
            } catch (_: Exception) {
            }
            throw e
        }
    }

    private fun closeUpstreamConn(conn: UpstreamConn?) {
        if (conn == null) return
        if (conn.rawSocket !== conn.socket) {
            try {
                conn.rawSocket.close()
            } catch (_: Exception) {
            }
        }
        try {
            conn.socket.close()
        } catch (_: Exception) {
        }
    }

    private fun abortStreamSockets(client: Socket, upstreamConn: UpstreamConn?) {
        try {
            client.close()
        } catch (_: Exception) {
        }
        closeUpstreamConn(upstreamConn)
    }

    private fun isIpLiteral(host: String): Boolean {
        val c = host.trim('[', ']')
        val parts = c.split('.')
        return (parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }) || c.contains(':')
    }

    private fun peekInitialClientBanner(cIn: InputStream, client: Socket): ByteArray? {
        return try {
            client.soTimeout = 2_000
            val buf = ByteArray(256)
            val n = cIn.read(buf)
            if (n > 0) buf.copyOf(n) else null
        } catch (_: SocketTimeoutException) {
            null
        } finally {
            try {
                client.soTimeout = 0
            } catch (_: Exception) {
            }
        }
    }

    private data class HandshakeResult(
        val upstream: UpstreamConn,
        val initialServerBytes: ByteArray,
        val clientBannerSent: Boolean,
        val selectedHost: NormalizedHost
    )

    private fun attemptHostHandshake(
        hostEntry: NormalizedHost,
        targetAddr: InetAddress?,
        attemptIndex: Int,
        clientBanner: ByteArray?,
        steps: List<PayloadStep>
    ): HandshakeResult {
        var conn: UpstreamConn? = null
        try {
            conn = openSingleUpstream(targetAddr, hostEntry)
            val sock = conn.socket
            val uIn = sock.getInputStream()
            val uOut = sock.getOutputStream()

            var initialOut = ByteArray(0)
            var bannerSent = false

            if (steps.isNotEmpty()) {
                for (step in steps) {
                    if (step.delayMs > 0) Thread.sleep(step.delayMs)
                    uOut.write(step.bytes)
                    uOut.flush()
                }
                val headerBuf = ByteArrayOutputStream()
                val tmp = ByteArray(1024)
                var sepIdx = -1
                var firstLine = ""
                while (headerBuf.size() < 16_384) {
                    val n = uIn.read(tmp)
                    if (n <= 0) throw IllegalStateException("Upstream closed before HTTP payload response")
                    headerBuf.write(tmp, 0, n)
                    val arr = headerBuf.toByteArray()
                    val headStr = String(arr, Charsets.ISO_8859_1)
                    if (headStr.startsWith("SSH-")) {
                        initialOut = arr
                        sepIdx = -2
                        break
                    }
                    val idx = headStr.indexOf("\r\n\r\n")
                    if (idx >= 0) {
                        sepIdx = idx
                        firstLine = headStr.substring(0, idx).substringBefore("\r\n")
                        val code = firstLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0
                        if (code != 101 && code !in 200..299) {
                            if (code in 400..499 && code != 408 && code != 429) {
                                throw NonRetryableProxyError("Proxy rejected payload: $firstLine")
                            }
                            throw IllegalStateException("Transient proxy error ($firstLine)")
                        }
                        val bodyStart = idx + 4
                        if (bodyStart < arr.size) {
                            initialOut = arr.copyOfRange(bodyStart, arr.size)
                        }
                        break
                    }
                }
                if (sepIdx == -1) throw IllegalStateException("HTTP payload response header too large")

                // Replay sing-box's initial SSH client banner and verify upstream responds
                val inlineHasSsh = initialOut.isNotEmpty() &&
                    String(initialOut, 0, minOf(initialOut.size, 4), Charsets.ISO_8859_1).startsWith("SSH-")
                if (clientBanner != null && clientBanner.isNotEmpty()) {
                    uOut.write(clientBanner)
                    uOut.flush()
                    bannerSent = true
                    if (!inlineHasSsh) {
                        try {
                            sock.soTimeout = 3_500
                        } catch (_: Exception) {
                        }
                        val srvBuf = ByteArray(4096)
                        val nSrv = uIn.read(srvBuf)
                        if (nSrv <= 0) {
                            throw IllegalStateException("Upstream closed after $firstLine before SSH banner")
                        }
                        val srvBytes = srvBuf.copyOf(nSrv)
                        initialOut = if (initialOut.isEmpty()) srvBytes else initialOut + srvBytes
                    }
                }

                val bannerTag = extractSshBannerTag(initialOut)
                val addrLabel = targetAddr?.hostAddress ?: hostEntry.host
                val suffix = if (bannerTag.isNotEmpty()) " [$bannerTag]" else ""
                val retryNote = if (attemptIndex > 0) " (attempt ${attemptIndex + 1})" else ""
                onLog?.invoke("SSH payload handshake OK ($firstLine via $addrLabel:${hostEntry.port})$suffix$retryNote")
            } else if (clientBanner != null && clientBanner.isNotEmpty()) {
                uOut.write(clientBanner)
                uOut.flush()
                bannerSent = true
            }

            return HandshakeResult(conn, initialOut, bannerSent, hostEntry)
        } catch (e: Exception) {
            closeUpstreamConn(conn)
            throw e
        }
    }

    private fun openAndHandshake(clientBanner: ByteArray?): HandshakeResult {
        val candidates = selectCandidateHosts()

        if (effectiveHosts.size <= 1) {
            val hostEntry = candidates[0]
            val steps = expandPayloadTemplate(payload, targetHost, targetPort, hostEntry.sni)
            val addrs = try {
                resolveProxyAddresses(hostEntry)
            } catch (_: Exception) {
                emptyList()
            }
            var lastEx: Exception? = null
            for (attempt in 0 until MAX_HANDSHAKE_ATTEMPTS) {
                if (!running.get()) throw IllegalStateException("Relay stopped")
                try {
                    val targetAddr = if (addrs.isNotEmpty()) addrs[attempt % addrs.size] else null
                    return attemptHostHandshake(hostEntry, targetAddr, attempt, clientBanner, steps)
                } catch (e: NonRetryableProxyError) {
                    throw e
                } catch (e: Exception) {
                    lastEx = e
                    if (attempt + 1 < MAX_HANDSHAKE_ATTEMPTS && running.get()) {
                        onLog?.invoke("SSH handshake attempt ${attempt + 1} retrying: ${e.message}")
                        try {
                            Thread.sleep(200)
                        } catch (_: InterruptedException) {
                        }
                    }
                }
            }
            throw (lastEx ?: IllegalStateException("Failed to connect upstream"))
        }

        // Multi-host failover across eligible candidates
        var lastEx: Exception? = null
        for (idx in candidates.indices) {
            if (!running.get()) throw IllegalStateException("Relay stopped")
            val hostEntry = candidates[idx]
            val effectiveSni = hostEntry.sni.ifEmpty { hostEntry.host }
            val steps = expandPayloadTemplate(payload, targetHost, targetPort, effectiveSni)
            val addrs = try {
                resolveProxyAddresses(hostEntry)
            } catch (e: Exception) {
                lastEx = e
                emptyList()
            }
            val maxAttemptsForHost = if (addrs.isNotEmpty()) minOf(2, addrs.size) else 1
            var hostErr: Exception? = null
            for (attempt in 0 until maxAttemptsForHost) {
                if (!running.get()) throw IllegalStateException("Relay stopped")
                try {
                    val targetAddr = if (addrs.isNotEmpty()) addrs[attempt % addrs.size] else null
                    return attemptHostHandshake(hostEntry, targetAddr, attempt, clientBanner, steps)
                } catch (e: Exception) {
                    hostErr = e
                    lastEx = e
                }
            }
            val errMsg = (hostErr ?: lastEx)?.message ?: "connect failed"
            cooldownUntil[hostEntry.key] = nowMsProvider() + cooldownMs
            if (idx + 1 < candidates.size) {
                val nextHost = candidates[idx + 1]
                onLog?.invoke("[SSH-Rotate] Host ${hostEntry.host} handshake failed ($errMsg) -> failing over to ${nextHost.host}")
            }
        }
        throw (lastEx ?: IllegalStateException("Failed to connect any upstream rotation host"))
    }

    private fun extractSshBannerTag(bytes: ByteArray): String {
        if (bytes.size < 4) return ""
        val s = String(bytes, 0, minOf(bytes.size, 64), Charsets.ISO_8859_1)
        if (!s.startsWith("SSH-")) return ""
        return s.substringBefore("\r").substringBefore("\n").trim()
    }

    private fun creditBytesAndCheckQuota(
        selectedHost: NormalizedHost,
        byteCount: Long,
        quotaTriggered: AtomicBoolean,
        quotaAborted: AtomicBoolean,
        client: Socket,
        upstreamConn: UpstreamConn
    ) {
        if (byteCount <= 0L) return
        val newUsed = tracker.addBytes(selectedHost.key, byteCount)
        if (quotaBytes > 0L && newUsed >= quotaBytes && quotaTriggered.compareAndSet(false, true)) {
            val nextHost = findNextEligibleHost(excludeKey = selectedHost.key)
            if (nextHost != null) {
                tracker.flush(force = true)
                val usedMb = newUsed / (1024.0 * 1024.0)
                onLog?.invoke(
                    String.format(
                        Locale.US,
                        "[SSH-Rotate] Host %s reached daily limit (%.1f MB / %.1f MB) -> switching to %s",
                        selectedHost.host,
                        usedMb,
                        hostDailyMb,
                        nextHost.host
                    )
                )
                quotaAborted.set(true)
                abortStreamSockets(client, upstreamConn)
            } else if (strictDailyQuota) {
                tracker.flush(force = true)
                logStrictExhaustedRateLimited()
                quotaAborted.set(true)
                abortStreamSockets(client, upstreamConn)
            }
        }
    }

    private fun handleClient(client: Socket) {
        var upstreamConn: UpstreamConn? = null
        var watchdogThread: Thread? = null
        val streamClosed = AtomicBoolean(false)
        val startedAt = nowMsProvider()
        try {
            // Pre-check strict quota before peeking or opening any upstream socket
            selectCandidateHosts()

            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()

            val clientBanner = peekInitialClientBanner(cIn, client)
            val res = openAndHandshake(clientBanner)
            upstreamConn = res.upstream
            activeSockets.add(upstreamConn.socket)
            if (upstreamConn.rawSocket !== upstreamConn.socket) {
                activeSockets.add(upstreamConn.rawSocket)
            }

            val upstream = upstreamConn.socket
            val uIn = upstream.getInputStream()
            val uOut = upstream.getOutputStream()

            if (res.initialServerBytes.isNotEmpty()) {
                cOut.write(res.initialServerBytes)
                cOut.flush()
            }
            if (!res.clientBannerSent && clientBanner != null && clientBanner.isNotEmpty()) {
                uOut.write(clientBanner)
                uOut.flush()
            }

            try {
                upstream.soTimeout = 0
                client.soTimeout = 0
            } catch (_: Exception) {
            }

            val initTx = clientBanner?.size?.toLong() ?: 0L
            val initRx = res.initialServerBytes.size.toLong()
            val upBytes = AtomicLong(initTx)
            val downBytes = AtomicLong(initRx)
            val quotaTriggered = AtomicBoolean(false)
            val quotaAborted = AtomicBoolean(false)
            val stallTriggered = AtomicBoolean(false)
            val txWaitingSinceMs = AtomicLong(
                if (initTx > 0L && initRx == 0L) nowMsProvider() else -1L
            )

            creditBytesAndCheckQuota(
                selectedHost = res.selectedHost,
                byteCount = initTx + initRx,
                quotaTriggered = quotaTriggered,
                quotaAborted = quotaAborted,
                client = client,
                upstreamConn = upstreamConn
            )

            if (!quotaAborted.get() && stallTimeoutMs > 0L && effectiveHosts.size > 1) {
                val checkIntervalMs = minOf(1_000L, maxOf(20L, stallTimeoutMs / 3L))
                watchdogThread = Thread({
                    while (running.get() && !streamClosed.get() && !quotaAborted.get() && !stallTriggered.get()) {
                        try {
                            Thread.sleep(checkIntervalMs)
                        } catch (_: InterruptedException) {
                            break
                        }
                        if (!running.get() || streamClosed.get() || quotaAborted.get() || stallTriggered.get()) break
                        val waitingSince = txWaitingSinceMs.get()
                        if (waitingSince >= 0L) {
                            val elapsed = nowMsProvider() - waitingSince
                            if (elapsed >= stallTimeoutMs && stallTriggered.compareAndSet(false, true)) {
                                cooldownUntil[res.selectedHost.key] = nowMsProvider() + cooldownMs
                                val nextHost = findNextEligibleHost(excludeKey = res.selectedHost.key)
                                val nextLabel = nextHost?.host ?: res.selectedHost.host
                                onLog?.invoke(
                                    "[SSH-Rotate] Host ${res.selectedHost.host} stalled (0 RX after TX) -> switching to $nextLabel"
                                )
                                abortStreamSockets(client, upstreamConn)
                                break
                            }
                        }
                    }
                }, "mb-ssh-stall").apply {
                    isDaemon = true
                    start()
                }
            }

            if (!quotaAborted.get()) {
                val t1 = Thread({
                    pipe(
                        src = cIn,
                        dst = uOut,
                        counter = upBytes,
                        onChunk = { chunkBytes ->
                            txWaitingSinceMs.compareAndSet(-1L, nowMsProvider())
                            creditBytesAndCheckQuota(
                                res.selectedHost,
                                chunkBytes,
                                quotaTriggered,
                                quotaAborted,
                                client,
                                upstreamConn
                            )
                        },
                        onFinish = {
                            if (upstreamConn.socket is SSLSocket) {
                                closeUpstreamConn(upstreamConn)
                            } else {
                                try {
                                    upstreamConn.socket.shutdownOutput()
                                } catch (_: Exception) {
                                }
                            }
                        }
                    )
                }, "mb-ssh-up").apply {
                    isDaemon = true
                    start()
                }
                pipe(
                    src = uIn,
                    dst = cOut,
                    counter = downBytes,
                    onChunk = { chunkBytes ->
                        txWaitingSinceMs.set(-1L)
                        creditBytesAndCheckQuota(
                            res.selectedHost,
                            chunkBytes,
                            quotaTriggered,
                            quotaAborted,
                            client,
                            upstreamConn
                        )
                    },
                    onFinish = {
                        try {
                            client.shutdownOutput()
                        } catch (_: Exception) {
                        }
                    }
                )
                t1.join(1000)
            }

            if (running.get()) {
                val secs = (nowMsProvider() - startedAt) / 1000.0
                onLog?.invoke(
                    String.format(
                        Locale.US,
                        "SSH tunnel stream closed after %.1fs (up=%d KB, down=%d KB)",
                        secs,
                        upBytes.get() / 1024L,
                        downBytes.get() / 1024L
                    )
                )
            }
        } catch (_: StrictQuotaExhaustedException) {
            // Rate-limited message already logged in selectCandidateHosts()
        } catch (e: Exception) {
            if (running.get()) {
                onLog?.invoke("SSH payload relay error: ${e.message}")
            }
        } finally {
            streamClosed.set(true)
            watchdogThread?.interrupt()
            tracker.flushIfDirty()
            activeSockets.remove(client)
            try {
                client.close()
            } catch (_: Exception) {
            }
            if (upstreamConn != null) {
                activeSockets.remove(upstreamConn.socket)
                if (upstreamConn.rawSocket !== upstreamConn.socket) {
                    activeSockets.remove(upstreamConn.rawSocket)
                }
                closeUpstreamConn(upstreamConn)
            }
        }
    }

    private fun pipe(
        src: InputStream,
        dst: OutputStream,
        counter: AtomicLong,
        onChunk: (Long) -> Unit,
        onFinish: () -> Unit
    ) {
        val buf = ByteArray(32_768)
        try {
            while (running.get()) {
                val n = src.read(buf)
                if (n <= 0) break
                val nLong = n.toLong()
                counter.addAndGet(nLong)
                onChunk(nLong)
                dst.write(buf, 0, n)
                dst.flush()
            }
        } catch (_: Exception) {
        } finally {
            onFinish()
        }
    }
}
