package com.modbox.vpn.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class SshPayloadRelay(
    private val proxyHost: String,
    private val proxyPort: Int,
    private val targetHost: String,
    private val targetPort: Int,
    private val payload: String,
    private val useTls: Boolean,
    private val sni: String,
    private val allowInsecure: Boolean,
    private val onLog: ((String) -> Unit)? = null
) {
    data class PayloadStep(val bytes: ByteArray, val delayMs: Long)

    companion object {
        private val SPLIT_REGEX = Regex("(\\[delay_split]|\\[split])", RegexOption.IGNORE_CASE)
        private const val MAX_HANDSHAKE_ATTEMPTS = 5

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

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val activeSockets = Collections.synchronizedSet(mutableSetOf<Socket>())

    @Volatile
    private var cachedAddrs: List<InetAddress> = emptyList()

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
        onLog?.invoke("SSH $mode relay listening on 127.0.0.1:$port -> $proxyHost:$proxyPort")
        return port
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        synchronized(activeSockets) {
            activeSockets.forEach {
                try {
                    it.close()
                } catch (_: Exception) {
                }
            }
            activeSockets.clear()
        }
        port = 0
    }

    private fun resolveProxyAddresses(): List<InetAddress> {
        val host = proxyHost.trim()
        if (host.isEmpty()) return emptyList()
        return try {
            val all = InetAddress.getAllByName(host)
            val v4 = all.filterIsInstance<Inet4Address>()
            val v6 = all.filter { it !is Inet4Address }
            // Prefer IPv4 first to avoid broken IPv6 attempts on IPv4-only cellular links
            val ordered = if (v4.isNotEmpty()) v4 + v6 else all.toList()
            if (ordered.isNotEmpty()) cachedAddrs = ordered
            ordered
        } catch (e: Exception) {
            if (cachedAddrs.isNotEmpty()) cachedAddrs else throw e
        }
    }

    private fun openSingleUpstream(addr: InetAddress?): Socket {
        val raw = Socket()
        try {
            val endpoint = if (addr != null) {
                InetSocketAddress(addr, proxyPort)
            } else {
                InetSocketAddress(proxyHost, proxyPort)
            }
            raw.connect(endpoint, 5_000)
            try {
                raw.tcpNoDelay = true
                raw.keepAlive = true
                raw.soTimeout = 7_000
            } catch (_: Exception) {
            }
            if (!useTls) return raw

            val effectiveSni = sni.trim().ifEmpty { proxyHost }
            val sslContext = if (allowInsecure || !effectiveSni.equals(proxyHost, ignoreCase = true)) {
                val tm = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
            } else {
                SSLContext.getDefault()
            }

            val sslSock = sslContext.socketFactory.createSocket(raw, proxyHost, proxyPort, true) as SSLSocket
            if (effectiveSni.isNotEmpty() && !isIpLiteral(effectiveSni)) {
                val sslParams = sslSock.sslParameters
                sslParams.serverNames = listOf(SNIHostName(effectiveSni))
                sslSock.sslParameters = sslParams
            }
            sslSock.startHandshake()
            return sslSock
        } catch (e: Exception) {
            try {
                raw.close()
            } catch (_: Exception) {
            }
            throw e
        }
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
        val upstream: Socket,
        val initialServerBytes: ByteArray,
        val clientBannerSent: Boolean
    )

    private fun openAndHandshake(clientBanner: ByteArray?): HandshakeResult {
        val steps = expandPayloadTemplate(payload, targetHost, targetPort, sni)
        val addrs = try {
            resolveProxyAddresses()
        } catch (_: Exception) {
            emptyList()
        }
        var lastEx: Exception? = null

        for (attempt in 0 until MAX_HANDSHAKE_ATTEMPTS) {
            if (!running.get()) throw IllegalStateException("Relay stopped")
            var sock: Socket? = null
            try {
                val targetAddr = if (addrs.isNotEmpty()) addrs[attempt % addrs.size] else null
                sock = openSingleUpstream(targetAddr)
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
                    // (catches Cloudflare/nginx/Dropbear post-101 2s silent EOFs and retries cleanly)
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
                    val addrLabel = targetAddr?.hostAddress ?: proxyHost
                    val suffix = if (bannerTag.isNotEmpty()) " [$bannerTag]" else ""
                    val retryNote = if (attempt > 0) " (attempt ${attempt + 1})" else ""
                    onLog?.invoke("SSH payload handshake OK ($firstLine via $addrLabel:$proxyPort)$suffix$retryNote")
                } else if (clientBanner != null && clientBanner.isNotEmpty()) {
                    uOut.write(clientBanner)
                    uOut.flush()
                    bannerSent = true
                }

                return HandshakeResult(sock, initialOut, bannerSent)
            } catch (e: NonRetryableProxyError) {
                try {
                    sock?.close()
                } catch (_: Exception) {
                }
                throw e
            } catch (e: Exception) {
                lastEx = e
                try {
                    sock?.close()
                } catch (_: Exception) {
                }
                if (attempt + 1 < MAX_HANDSHAKE_ATTEMPTS && running.get()) {
                    onLog?.invoke("SSH handshake attempt ${attempt + 1} retrying: ${e.message}")
                    try {
                        Thread.sleep(200)
                    } catch (_: InterruptedException) {
                    }
                    continue
                }
            }
        }
        throw (lastEx ?: IllegalStateException("Failed to connect upstream"))
    }

    private fun extractSshBannerTag(bytes: ByteArray): String {
        if (bytes.size < 4) return ""
        val s = String(bytes, 0, minOf(bytes.size, 64), Charsets.ISO_8859_1)
        if (!s.startsWith("SSH-")) return ""
        return s.substringBefore("\r").substringBefore("\n").trim()
    }

    private fun handleClient(client: Socket) {
        var upstream: Socket? = null
        val startedAt = System.currentTimeMillis()
        try {
            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()

            val clientBanner = peekInitialClientBanner(cIn, client)
            val res = openAndHandshake(clientBanner)
            upstream = res.upstream
            activeSockets.add(upstream)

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

            val upBytes = AtomicLong(clientBanner?.size?.toLong() ?: 0L)
            val downBytes = AtomicLong(res.initialServerBytes.size.toLong())

            val t1 = Thread({ pipe(cIn, uOut, upstream, upBytes) }, "mb-ssh-up").apply {
                isDaemon = true
                start()
            }
            pipe(uIn, cOut, client, downBytes)
            t1.join(1000)

            if (running.get()) {
                val secs = (System.currentTimeMillis() - startedAt) / 1000.0
                onLog?.invoke(
                    String.format(
                        "SSH tunnel stream closed after %.1fs (up=%d KB, down=%d KB)",
                        secs,
                        upBytes.get() / 1024L,
                        downBytes.get() / 1024L
                    )
                )
            }
        } catch (e: Exception) {
            if (running.get()) {
                onLog?.invoke("SSH payload relay error: ${e.message}")
            }
        } finally {
            activeSockets.remove(client)
            try {
                client.close()
            } catch (_: Exception) {
            }
            if (upstream != null) {
                activeSockets.remove(upstream)
                try {
                    upstream.close()
                } catch (_: Exception) {
                }
            }
        }
    }

    private fun pipe(src: InputStream, dst: OutputStream, dstSock: Socket, counter: AtomicLong) {
        val buf = ByteArray(32_768)
        try {
            while (running.get()) {
                val n = src.read(buf)
                if (n <= 0) break
                counter.addAndGet(n.toLong())
                dst.write(buf, 0, n)
                dst.flush()
            }
        } catch (_: Exception) {
        } finally {
            if (dstSock is SSLSocket) {
                try {
                    dstSock.close()
                } catch (_: Exception) {
                }
            } else {
                try {
                    dstSock.shutdownOutput()
                } catch (_: Exception) {
                }
            }
        }
    }
}
