package com.modbox.vpn.core

import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max
import kotlin.math.min

class TokenBucket(initialBytesPerSec: Double) {
    private val lock = Object()
    @Volatile
    private var rate: Double = max(1024.0, initialBytesPerSec)
    private var capacity: Double = computeCapacity(rate)
    private var tokens: Double = capacity
    private var lastNs: Long = System.nanoTime()

    private fun computeCapacity(r: Double): Double =
        max(16_384.0, min(r * 0.05, 131_072.0))

    fun setRate(bytesPerSec: Double) {
        synchronized(lock) {
            rate = max(1024.0, bytesPerSec)
            capacity = computeCapacity(rate)
            if (tokens > capacity) tokens = capacity
        }
    }

    fun consume(nBytes: Int) {
        if (nBytes <= 0) return
        var remaining = nBytes.toDouble()
        while (remaining > 0.0) {
            var sleepMs = 0L
            synchronized(lock) {
                val now = System.nanoTime()
                val elapsedSec = max(0.0, (now - lastNs) / 1_000_000_000.0)
                lastNs = now
                tokens = min(capacity, tokens + elapsedSec * rate)
                if (tokens >= 1.0) {
                    val take = min(tokens, remaining)
                    tokens -= take
                    remaining -= take
                    if (remaining <= 0.0) return
                }
                val need = min(remaining, capacity) - tokens
                val waitSec = max(0.001, min(need / rate, 0.25))
                sleepMs = (waitSec * 1000.0).toLong().coerceAtLeast(1L)
            }
            try {
                Thread.sleep(sleepMs)
            } catch (_: InterruptedException) {
                return
            }
        }
    }
}

class GlobalBandwidthRelay(
    private val upstreamPort: Int,
    downBytesPerSec: Double,
    upBytesPerSec: Double,
    private val onLog: ((String) -> Unit)? = null
) {
    companion object {
        fun rateToBytesPerSec(rate: Double, unit: String): Double {
            val v = max(0.05, rate)
            return if (unit.trim() == "MB/s") v * 1_000_000.0 else (v * 1_000_000.0) / 8.0
        }
    }

    private val downBucket = TokenBucket(downBytesPerSec)
    private val upBucket = TokenBucket(upBytesPerSec)
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val activeSockets = Collections.synchronizedSet(mutableSetOf<Socket>())

    @Volatile
    var port: Int = 0
        private set

    fun updateRates(downBytesPerSec: Double, upBytesPerSec: Double) {
        downBucket.setRate(downBytesPerSec)
        upBucket.setRate(upBytesPerSec)
    }

    fun start(): Int {
        stop()
        val srv = ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"))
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
                    client.receiveBufferSize = 65_536
                    client.sendBufferSize = 65_536
                } catch (_: Exception) {
                }
                activeSockets.add(client)
                Thread({ handleClient(client) }, "mb-cap-conn").apply { isDaemon = true }.start()
            }
        }, "mb-cap-accept").apply {
            isDaemon = true
            start()
        }
        onLog?.invoke("Global bandwidth cap relay listening on 127.0.0.1:$port -> :$upstreamPort")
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

    private fun handleClient(client: Socket) {
        var upstream: Socket? = null
        try {
            upstream = Socket("127.0.0.1", upstreamPort).apply {
                tcpNoDelay = true
                soTimeout = 0
                try {
                    receiveBufferSize = 65_536
                    sendBufferSize = 65_536
                } catch (_: Exception) {
                }
            }
            activeSockets.add(upstream)
            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()
            val uIn = upstream.getInputStream()
            val uOut = upstream.getOutputStream()

            val tUp = Thread({ pipe(cIn, uOut, upBucket, upstream) }, "mb-cap-up").apply {
                isDaemon = true
                start()
            }
            pipe(uIn, cOut, downBucket, client)
            tUp.join()
        } catch (_: Exception) {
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

    private fun pipe(src: InputStream, dst: OutputStream, bucket: TokenBucket, dstSock: Socket) {
        val buf = ByteArray(16_384)
        try {
            while (running.get()) {
                val n = src.read(buf)
                if (n <= 0) break
                bucket.consume(n)
                dst.write(buf, 0, n)
                dst.flush()
            }
        } catch (_: Exception) {
        } finally {
            try {
                dstSock.shutdownOutput()
            } catch (_: Exception) {
            }
        }
    }
}
