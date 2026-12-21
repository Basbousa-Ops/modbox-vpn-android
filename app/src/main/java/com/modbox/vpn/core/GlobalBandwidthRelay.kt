package com.modbox.vpn.core

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.CancelledKeyException
import java.nio.channels.ClosedSelectorException
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.ceil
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

    private fun refillLocked(nowNs: Long) {
        val elapsedSec = max(0.0, (nowNs - lastNs) / 1_000_000_000.0)
        lastNs = nowNs
        tokens = min(capacity, tokens + elapsedSec * rate)
    }

    fun setRate(bytesPerSec: Double) {
        synchronized(lock) {
            refillLocked(System.nanoTime())
            rate = max(1024.0, bytesPerSec)
            capacity = computeCapacity(rate)
            if (tokens > capacity) {
                tokens = capacity
            }
        }
    }

    fun tryConsume(requestedBytes: Int): Int {
        if (requestedBytes <= 0) return 0
        synchronized(lock) {
            refillLocked(System.nanoTime())
            if (tokens < 1.0) return 0
            val granted = min(requestedBytes, tokens.toInt()).coerceAtLeast(1)
            tokens -= granted.toDouble()
            return granted
        }
    }

    fun refund(unusedBytes: Int) {
        if (unusedBytes <= 0) return
        synchronized(lock) {
            tokens = min(capacity, tokens + unusedBytes.toDouble())
        }
    }

    fun hasTokens(): Boolean {
        synchronized(lock) {
            refillLocked(System.nanoTime())
            return tokens >= 1.0
        }
    }

    fun nextAvailableDelayMs(minBytes: Int = 1): Long {
        synchronized(lock) {
            refillLocked(System.nanoTime())
            val target = minBytes.coerceAtLeast(1).toDouble()
            if (tokens >= target) return 0L
            val deficit = target - tokens
            val delayMs = ceil((deficit / rate) * 1000.0).toLong()
            return delayMs.coerceIn(1L, 250L)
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
        const val MAX_CONCURRENT_CONNECTIONS = 1024
        private const val BUFFER_BYTES = 32_768
        private const val FAIR_WRITE_SLICE = 16_384
        private const val SOCKET_BUF_BYTES = 65_536
        private const val SERVER_BACKLOG = 256
        private const val STOP_JOIN_TIMEOUT_MS = 2000L

        fun rateToBytesPerSec(rate: Double, unit: String): Double {
            val v = max(0.05, rate)
            return if (unit.trim() == "MB/s") v * 1_000_000.0 else (v * 1_000_000.0) / 8.0
        }
    }

    private class DirectionState(
        val isUpstream: Boolean,
        val bucket: TokenBucket
    ) {
        val buf: ByteBuffer = ByteBuffer.allocate(BUFFER_BYTES).apply { limit(0) }
        var srcEof: Boolean = false
        var dstShutdownSent: Boolean = false
        var waitingForTokens: Boolean = false
        var fairYieldPending: Boolean = false
    }

    private class RelaySession(
        val client: SocketChannel,
        val upstream: SocketChannel,
        val upDir: DirectionState,
        val downDir: DirectionState,
        var upstreamConnected: Boolean
    ) {
        lateinit var clientKey: SelectionKey
        lateinit var upstreamKey: SelectionKey
        var closed: Boolean = false
    }

    private val lifecycleLock = Object()
    private val downBucket = TokenBucket(downBytesPerSec)
    private val upBucket = TokenBucket(upBytesPerSec)
    private val running = AtomicBoolean(false)

    private var selector: Selector? = null
    private var serverChannel: ServerSocketChannel? = null

    private val activeSessions = LinkedHashSet<RelaySession>()
    private val activeSessionCount = AtomicInteger(0)
    private var fairCursor: Int = 0
    private var selectedCursor: Int = 0

    @Volatile
    var port: Int = 0
        private set

    @Volatile
    internal var selectorThread: Thread? = null
        private set

    internal val activeConnectionCount: Int
        get() = activeSessionCount.get()

    fun updateRates(downBytesPerSec: Double, upBytesPerSec: Double) {
        downBucket.setRate(downBytesPerSec)
        upBucket.setRate(upBytesPerSec)
        selector?.wakeup()
    }

    fun start(): Int {
        synchronized(lifecycleLock) {
            stop()
            val sel = Selector.open()
            val srv = ServerSocketChannel.open()
            try {
                srv.configureBlocking(false)
                srv.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), SERVER_BACKLOG)
                val boundPort = (srv.localAddress as InetSocketAddress).port
                srv.register(sel, SelectionKey.OP_ACCEPT)

                selector = sel
                serverChannel = srv
                port = boundPort
                fairCursor = 0
                selectedCursor = 0
                running.set(true)

                val thread = Thread({
                    runSelectorLoop(sel, srv)
                }, "mb-cap-selector").apply {
                    isDaemon = true
                }
                selectorThread = thread
                thread.start()

                onLog?.invoke("Global bandwidth cap relay listening on 127.0.0.1:$boundPort -> :$upstreamPort")
                return boundPort
            } catch (e: Exception) {
                running.set(false)
                port = 0
                selectorThread = null
                selector = null
                serverChannel = null
                runCatching { srv.close() }
                runCatching { sel.close() }
                throw e
            }
        }
    }

    fun stop() {
        synchronized(lifecycleLock) {
            val thread = selectorThread
            val sel = selector
            val srv = serverChannel
            running.set(false)
            sel?.wakeup()
            runCatching { srv?.close() }
            if (thread != null && Thread.currentThread() !== thread) {
                try {
                    thread.join(STOP_JOIN_TIMEOUT_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            if (thread == null || !thread.isAlive) {
                selectorThread = null
            }
            runCatching { sel?.close() }
            selector = null
            serverChannel = null
            port = 0
        }
    }

    private fun runSelectorLoop(sel: Selector, srv: ServerSocketChannel) {
        try {
            while (running.get()) {
                try {
                    serviceWaitingSessionsFairly()

                    var hasWaitingUp = false
                    var hasWaitingDown = false
                    var hasFairYieldPending = false
                    for (session in activeSessions) {
                        if (session.closed) continue
                        if (session.upDir.waitingForTokens) hasWaitingUp = true
                        if (session.downDir.waitingForTokens) hasWaitingDown = true
                        if (session.upDir.fairYieldPending || session.downDir.fairYieldPending) {
                            hasFairYieldPending = true
                        }
                    }
                    val hasWaitingForTokens = hasWaitingUp || hasWaitingDown

                    if (!running.get()) break

                    val readyCount = if (!hasWaitingForTokens && !hasFairYieldPending) {
                        sel.select()
                    } else {
                        var delayMs = if (hasFairYieldPending) 0L else Long.MAX_VALUE
                        if (hasWaitingUp) {
                            delayMs = min(delayMs, upBucket.nextAvailableDelayMs(1))
                        }
                        if (hasWaitingDown) {
                            delayMs = min(delayMs, downBucket.nextAvailableDelayMs(1))
                        }
                        if (delayMs <= 0L) {
                            sel.selectNow()
                        } else {
                            sel.select(delayMs)
                        }
                    }

                    for (session in activeSessions) {
                        session.upDir.fairYieldPending = false
                        session.downDir.fairYieldPending = false
                    }

                    if (!running.get()) break

                    val selected = sel.selectedKeys()
                    if (readyCount > 0 || selected.isNotEmpty()) {
                        processSelectedKeys(sel, srv, selected)
                    } else {
                        selected.clear()
                    }
                } catch (_: ClosedSelectorException) {
                    break
                } catch (e: IOException) {
                    if (!running.get()) break
                    onLog?.invoke("Global bandwidth relay selector error: ${e.message}")
                }
            }
        } finally {
            val toClose = activeSessions.toList()
            for (session in toClose) {
                closeSession(session)
            }
            activeSessions.clear()
            activeSessionCount.set(0)
            runCatching { srv.close() }
            runCatching { sel.close() }
        }
    }

    private fun serviceWaitingSessionsFairly() {
        if (activeSessions.isEmpty()) return
        val snapshot = activeSessions.toList()
        val count = snapshot.size
        if (count == 0) return

        val upHasTokens = upBucket.hasTokens()
        val downHasTokens = downBucket.hasTokens()
        if (!upHasTokens && !downHasTokens) return

        val startIdx = ((fairCursor % count) + count) % count
        var servicedAny = false
        for (offset in 0 until count) {
            val session = snapshot[(startIdx + offset) % count]
            if (session.closed) continue
            try {
                if (session.upDir.waitingForTokens && upBucket.hasTokens()) {
                    flushDirection(session, session.upDir)
                    servicedAny = true
                }
                if (!session.closed && session.downDir.waitingForTokens && downBucket.hasTokens()) {
                    flushDirection(session, session.downDir)
                    servicedAny = true
                }
            } catch (_: IOException) {
                closeSession(session)
            } catch (_: CancelledKeyException) {
                closeSession(session)
            }
        }
        if (servicedAny) {
            val remaining = activeSessions.size
            fairCursor = if (remaining > 0) (startIdx + 1) % remaining else 0
        }
    }

    private fun processSelectedKeys(
        sel: Selector,
        srv: ServerSocketChannel,
        selected: MutableSet<SelectionKey>
    ) {
        val keys = selected.toList()
        selected.clear()
        val count = keys.size
        if (count == 0) return

        val startIdx = ((selectedCursor % count) + count) % count
        for (offset in 0 until count) {
            if (!running.get()) break
            val key = keys[(startIdx + offset) % count]
            if (!key.isValid) continue
            if (key.channel() === srv) {
                if (key.isAcceptable) {
                    acceptPendingClients(sel, srv)
                }
            } else {
                handleSessionKey(key)
            }
        }
        selectedCursor = (startIdx + 1) % Int.MAX_VALUE
    }

    private fun acceptPendingClients(sel: Selector, srv: ServerSocketChannel) {
        while (running.get()) {
            val client = try {
                srv.accept()
            } catch (_: IOException) {
                break
            } ?: break

            if (activeSessions.size >= MAX_CONCURRENT_CONNECTIONS) {
                runCatching { client.close() }
                continue
            }

            var upstream: SocketChannel? = null
            var clientKey: SelectionKey? = null
            var upstreamKey: SelectionKey? = null
            try {
                configureChannel(client)
                upstream = SocketChannel.open()
                configureChannel(upstream)
                val connected = upstream.connect(
                    InetSocketAddress(InetAddress.getByName("127.0.0.1"), upstreamPort)
                )

                val session = RelaySession(
                    client = client,
                    upstream = upstream,
                    upDir = DirectionState(isUpstream = true, bucket = upBucket),
                    downDir = DirectionState(isUpstream = false, bucket = downBucket),
                    upstreamConnected = connected
                )
                clientKey = client.register(
                    sel,
                    if (connected) SelectionKey.OP_READ else 0,
                    session
                )
                upstreamKey = upstream.register(
                    sel,
                    if (connected) SelectionKey.OP_READ else SelectionKey.OP_CONNECT,
                    session
                )
                session.clientKey = clientKey
                session.upstreamKey = upstreamKey
                activeSessions.add(session)
                activeSessionCount.set(activeSessions.size)
            } catch (_: IOException) {
                runCatching { clientKey?.cancel() }
                runCatching { upstreamKey?.cancel() }
                runCatching { client.close() }
                runCatching { upstream?.close() }
            }
        }
    }

    private fun configureChannel(ch: SocketChannel) {
        ch.configureBlocking(false)
        ch.socket().apply {
            tcpNoDelay = true
            receiveBufferSize = SOCKET_BUF_BYTES
            sendBufferSize = SOCKET_BUF_BYTES
        }
    }

    private fun handleSessionKey(key: SelectionKey) {
        val session = key.attachment() as? RelaySession ?: return
        if (session.closed) return
        try {
            if (key === session.upstreamKey && key.isConnectable) {
                if (session.upstream.finishConnect()) {
                    session.upstreamConnected = true
                    session.upstreamKey.interestOps(SelectionKey.OP_READ)
                    addInterest(session.clientKey, SelectionKey.OP_READ)
                }
            }
            if (key.isValid && !session.closed && key.isWritable) {
                val dir = if (key === session.upstreamKey) session.upDir else session.downDir
                flushDirection(session, dir)
            }
            if (key.isValid && !session.closed && key.isReadable) {
                val dir = if (key === session.clientKey) session.upDir else session.downDir
                readDirection(session, dir)
            }
        } catch (_: IOException) {
            closeSession(session)
        } catch (_: CancelledKeyException) {
            closeSession(session)
        }
    }

    private fun readDirection(session: RelaySession, dir: DirectionState) {
        if (session.closed || !session.upstreamConnected) return
        val src = if (dir.isUpstream) session.client else session.upstream
        val dst = if (dir.isUpstream) session.upstream else session.client
        val srcKey = if (dir.isUpstream) session.clientKey else session.upstreamKey

        if (dir.buf.hasRemaining() || dir.srcEof) {
            removeInterest(srcKey, SelectionKey.OP_READ)
            return
        }

        dir.buf.clear()
        val n = src.read(dir.buf)
        when {
            n == -1 -> {
                dir.srcEof = true
                dir.buf.limit(0)
                removeInterest(srcKey, SelectionKey.OP_READ)
                if (!dir.dstShutdownSent) {
                    runCatching { dst.shutdownOutput() }
                    dir.dstShutdownSent = true
                }
                closeIfBothDone(session)
            }
            n == 0 -> {
                dir.buf.limit(0)
            }
            else -> {
                dir.buf.flip()
                flushDirection(session, dir)
                if (!session.closed && dir.buf.hasRemaining()) {
                    removeInterest(srcKey, SelectionKey.OP_READ)
                }
            }
        }
    }

    private fun flushDirection(session: RelaySession, dir: DirectionState) {
        if (session.closed || !session.upstreamConnected) return
        val dst = if (dir.isUpstream) session.upstream else session.client
        val srcKey = if (dir.isUpstream) session.clientKey else session.upstreamKey
        val dstKey = if (dir.isUpstream) session.upstreamKey else session.clientKey

        if (!dir.buf.hasRemaining()) {
            removeInterest(dstKey, SelectionKey.OP_WRITE)
            dir.waitingForTokens = false
            dir.fairYieldPending = false
            if (dir.srcEof && !dir.dstShutdownSent) {
                runCatching { dst.shutdownOutput() }
                dir.dstShutdownSent = true
            }
            closeIfBothDone(session)
            return
        }

        val toSend = min(dir.buf.remaining(), FAIR_WRITE_SLICE)
        val granted = dir.bucket.tryConsume(toSend)
        if (granted == 0) {
            removeInterest(dstKey, SelectionKey.OP_WRITE)
            dir.waitingForTokens = true
            dir.fairYieldPending = false
            removeInterest(srcKey, SelectionKey.OP_READ)
            return
        }

        var written = 0
        val oldLimit = dir.buf.limit()
        try {
            dir.buf.limit(dir.buf.position() + granted)
            written = dst.write(dir.buf)
        } catch (e: IOException) {
            dir.bucket.refund(granted)
            throw e
        } finally {
            dir.buf.limit(oldLimit)
        }

        val unused = granted - written
        if (unused > 0) {
            dir.bucket.refund(unused)
        }

        if (!dir.buf.hasRemaining()) {
            dir.buf.clear()
            dir.buf.limit(0)
            removeInterest(dstKey, SelectionKey.OP_WRITE)
            dir.waitingForTokens = false
            dir.fairYieldPending = false
            if (dir.srcEof) {
                if (!dir.dstShutdownSent) {
                    runCatching { dst.shutdownOutput() }
                    dir.dstShutdownSent = true
                }
                closeIfBothDone(session)
            } else if (srcKey.isValid && session.upstreamConnected) {
                addInterest(srcKey, SelectionKey.OP_READ)
            }
        } else {
            removeInterest(srcKey, SelectionKey.OP_READ)
            if (written == 0) {
                addInterest(dstKey, SelectionKey.OP_WRITE)
                dir.waitingForTokens = false
                dir.fairYieldPending = false
            } else if (!dir.bucket.hasTokens()) {
                removeInterest(dstKey, SelectionKey.OP_WRITE)
                dir.waitingForTokens = true
                dir.fairYieldPending = false
            } else {
                addInterest(dstKey, SelectionKey.OP_WRITE)
                dir.waitingForTokens = false
                dir.fairYieldPending = true
            }
        }
    }

    private fun addInterest(key: SelectionKey, op: Int) {
        if (!key.isValid) return
        val current = key.interestOps()
        val next = current or op
        if (next != current) {
            key.interestOps(next)
        }
    }

    private fun removeInterest(key: SelectionKey, op: Int) {
        if (!key.isValid) return
        val current = key.interestOps()
        val next = current and op.inv()
        if (next != current) {
            key.interestOps(next)
        }
    }

    private fun closeIfBothDone(session: RelaySession): Boolean {
        val upDone = session.upDir.srcEof && !session.upDir.buf.hasRemaining() && session.upDir.dstShutdownSent
        val downDone = session.downDir.srcEof && !session.downDir.buf.hasRemaining() && session.downDir.dstShutdownSent
        if (upDone && downDone) {
            closeSession(session)
            return true
        }
        return false
    }

    private fun closeSession(session: RelaySession) {
        if (session.closed) return
        session.closed = true
        activeSessions.remove(session)
        activeSessionCount.set(activeSessions.size)
        runCatching { session.clientKey.cancel() }
        runCatching { session.upstreamKey.cancel() }
        runCatching { session.client.close() }
        runCatching { session.upstream.close() }
    }
}
