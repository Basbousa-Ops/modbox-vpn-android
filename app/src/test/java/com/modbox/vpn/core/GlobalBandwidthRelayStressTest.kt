package com.modbox.vpn.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class GlobalBandwidthRelayStressTest {

    /**
     * Single-threaded NIO echo server so stress tests with 256-1024+ simultaneous connections
     * do not spawn 1000+ test-side threads.
     */
    private class NioEchoServer(backlog: Int = 1024) : AutoCloseable {
        private val selector: Selector = Selector.open()
        private val server: ServerSocketChannel = ServerSocketChannel.open().apply {
            configureBlocking(false)
            bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), backlog)
            register(selector, SelectionKey.OP_ACCEPT)
        }
        val port: Int = (server.localAddress as InetSocketAddress).port
        private val running = AtomicBoolean(true)
        private val acceptEnabled = AtomicBoolean(true)
        private val channels = mutableListOf<SocketChannel>()
        private val thread: Thread

        private class ConnBuf {
            val buf: ByteBuffer = ByteBuffer.allocate(32_768).apply { limit(0) }
            var eof = false
        }

        init {
            thread = Thread({
                try {
                    while (running.get()) {
                        selector.select(50)
                        val iter = selector.selectedKeys().iterator()
                        while (iter.hasNext()) {
                            val key = iter.next()
                            iter.remove()
                            if (!key.isValid) continue
                            try {
                                if (key.isAcceptable && acceptEnabled.get()) {
                                    while (true) {
                                        val ch = server.accept() ?: break
                                        ch.configureBlocking(false)
                                        ch.socket().tcpNoDelay = true
                                        channels.add(ch)
                                        ch.register(selector, SelectionKey.OP_READ, ConnBuf())
                                    }
                                } else if (key.isReadable) {
                                    val ch = key.channel() as SocketChannel
                                    val state = key.attachment() as ConnBuf
                                    if (!state.buf.hasRemaining() && !state.eof) {
                                        state.buf.clear()
                                        val n = ch.read(state.buf)
                                        when {
                                            n < 0 -> {
                                                state.eof = true
                                                state.buf.limit(0)
                                                key.interestOps(key.interestOps() and SelectionKey.OP_READ.inv())
                                                runCatching { ch.shutdownOutput() }
                                                runCatching { ch.close() }
                                                key.cancel()
                                            }
                                            n == 0 -> state.buf.limit(0)
                                            else -> {
                                                state.buf.flip()
                                                ch.write(state.buf)
                                                if (state.buf.hasRemaining()) {
                                                    key.interestOps((key.interestOps() and SelectionKey.OP_READ.inv()) or SelectionKey.OP_WRITE)
                                                }
                                            }
                                        }
                                    }
                                } else if (key.isWritable) {
                                    val ch = key.channel() as SocketChannel
                                    val state = key.attachment() as ConnBuf
                                    if (state.buf.hasRemaining()) {
                                        ch.write(state.buf)
                                    }
                                    if (!state.buf.hasRemaining()) {
                                        if (state.eof) {
                                            runCatching { ch.shutdownOutput() }
                                            runCatching { ch.close() }
                                            key.cancel()
                                        } else {
                                            key.interestOps((key.interestOps() and SelectionKey.OP_WRITE.inv()) or SelectionKey.OP_READ)
                                        }
                                    }
                                }
                            } catch (_: Exception) {
                                runCatching { key.channel().close() }
                                runCatching { key.cancel() }
                            }
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    channels.forEach { runCatching { it.close() } }
                    channels.clear()
                    runCatching { server.close() }
                    runCatching { selector.close() }
                }
            }, "test-nio-echo").apply {
                isDaemon = true
                start()
            }
        }

        fun stopAcceptingNewConnections() {
            acceptEnabled.set(false)
            runCatching { server.close() }
            selector.wakeup()
        }

        override fun close() {
            running.set(false)
            selector.wakeup()
            thread.join(2000)
        }
    }

    private fun readExactBytes(inp: InputStream, count: Int): ByteArray {
        val out = ByteArray(count)
        var off = 0
        while (off < count) {
            val n = inp.read(out, off, count - off)
            if (n < 0) throw AssertionError("Unexpected EOF after $off of $count bytes")
            off += n
        }
        return out
    }

    private fun readFullyUntilEof(inp: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        while (true) {
            val n = inp.read(buf)
            if (n < 0) break
            if (n > 0) out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun makePatternPayload(size: Int, seed: Int): ByteArray =
        ByteArray(size) { idx -> ((idx * 31 + seed * 17 + 7) and 0xFF).toByte() }

    @Test
    fun stress_256SimultaneousConnections_onSingleSelectorThread() {
        val totalConnections = 256
        NioEchoServer(backlog = 512).use { echo ->
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 50_000_000.0,
                upBytesPerSec = 50_000_000.0
            )
            val pool = Executors.newFixedThreadPool(64)
            val clients = CopyOnWriteArrayList<Socket>()
            val successes = AtomicInteger(0)
            val errors = CopyOnWriteArrayList<String>()

            try {
                val relayPort = relay.start()
                val selectorThread = relay.selectorThread
                assertNotNull(selectorThread)

                // Open and hold all 256 sockets simultaneously before exchanging payloads.
                for (i in 0 until totalConnections) {
                    val sock = Socket("127.0.0.1", relayPort).apply {
                        soTimeout = 15_000
                        tcpNoDelay = true
                    }
                    clients.add(sock)
                }

                // Wait briefly for selector to accept all 256 connections.
                val deadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (relay.activeConnectionCount < totalConnections && System.nanoTime() < deadlineNs) {
                    Thread.sleep(10)
                }
                assertEquals(
                    "Expected all 256 connections active simultaneously",
                    totalConnections,
                    relay.activeConnectionCount
                )

                val selectorThreads = Thread.getAllStackTraces().keys.filter {
                    it.isAlive && it.name == "mb-cap-selector"
                }
                assertEquals("Expected exactly 1 selector thread", 1, selectorThreads.size)

                // Exchange payloads concurrently across all 256 held-open connections.
                val doneLatch = CountDownLatch(totalConnections)
                for (i in 0 until totalConnections) {
                    val client = clients[i]
                    pool.submit {
                        try {
                            val payload = makePatternPayload(1024, seed = i)
                            val out = client.getOutputStream()
                            val inp = client.getInputStream()
                            out.write(payload)
                            out.flush()
                            val echoed = readExactBytes(inp, payload.size)
                            assertArrayEquals("Payload mismatch on conn $i", payload, echoed)

                            client.shutdownOutput()
                            val tail = readFullyUntilEof(inp)
                            assertEquals("Unexpected trailing bytes on conn $i", 0, tail.size)
                            successes.incrementAndGet()
                        } catch (t: Throwable) {
                            errors.add("conn#$i: ${t.javaClass.simpleName}: ${t.message}")
                        } finally {
                            runCatching { client.close() }
                            doneLatch.countDown()
                        }
                    }
                }

                assertTrue("Timed out waiting for 256 connections", doneLatch.await(20, TimeUnit.SECONDS))
                assertTrue("Errors on 256 concurrent connections: $errors", errors.isEmpty())
                assertEquals(totalConnections, successes.get())
                assertTrue("Selector thread must remain alive", selectorThread!!.isAlive)
            } finally {
                clients.forEach { runCatching { it.close() } }
                pool.shutdownNow()
                relay.stop()
            }
        }
    }

    @Test
    fun boundary_maxConcurrentConnections1024Cap_rejectsOverflowWithoutCrashing() {
        NioEchoServer(backlog = 1024).use { echo ->
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 50_000_000.0,
                upBytesPerSec = 50_000_000.0
            )
            val held = ArrayList<SocketChannel>(GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS)
            try {
                val relayPort = relay.start()
                val addr = InetSocketAddress("127.0.0.1", relayPort)

                // Open MAX_CONCURRENT_CONNECTIONS (1024) simultaneous connections in batches
                // within the OS TCP listen backlog (256) so setup tests the relay cap rather than OS SYN backlog.
                val batchSize = 128
                for (i in 0 until GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS) {
                    val ch = SocketChannel.open(addr)
                    ch.configureBlocking(true)
                    ch.socket().soTimeout = 5000
                    held.add(ch)
                    if ((i + 1) % batchSize == 0) {
                        val expected = i + 1
                        val batchDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                        while (relay.activeConnectionCount < expected && System.nanoTime() < batchDeadline) {
                            Thread.sleep(5)
                        }
                    }
                }

                val deadlineNs = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (relay.activeConnectionCount < GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS &&
                    System.nanoTime() < deadlineNs
                ) {
                    Thread.sleep(10)
                }
                assertEquals(GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS, relay.activeConnectionCount)

                // Connection #1025 must be rejected cleanly (closed immediately, never exceeds 1024).
                Socket("127.0.0.1", relayPort).use { overflow ->
                    overflow.soTimeout = 3000
                    val eofOrReset = try {
                        overflow.getOutputStream().write("overflow".toByteArray())
                        overflow.getOutputStream().flush()
                        overflow.getInputStream().read() == -1
                    } catch (_: IOException) {
                        true
                    }
                    assertTrue("Expected overflow connection #1025 to be closed/reset", eofOrReset)
                }
                assertEquals(GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS, relay.activeConnectionCount)
                assertTrue("Selector thread must remain alive after cap overflow", relay.selectorThread!!.isAlive)

                // Verify one of the existing 1024 connections is still completely healthy.
                val probe = held[0]
                val msg = "healthy-at-1024".toByteArray()
                probe.write(ByteBuffer.wrap(msg))
                val recv = ByteBuffer.allocate(msg.size)
                while (recv.hasRemaining()) {
                    val n = probe.read(recv)
                    assertTrue("Unexpected EOF on healthy connection at 1024 cap", n >= 0)
                }
                assertArrayEquals(msg, recv.array())

                // Close 1 connection -> slot frees up and a new connection succeeds.
                held.removeAt(held.lastIndex).close()
                val dropDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                while (relay.activeConnectionCount >= GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS &&
                    System.nanoTime() < dropDeadline
                ) {
                    Thread.sleep(10)
                }
                assertTrue(relay.activeConnectionCount < GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS)

                Socket("127.0.0.1", relayPort).use { replacement ->
                    replacement.soTimeout = 5000
                    val payload = "slot-reclaimed".toByteArray()
                    replacement.getOutputStream().write(payload)
                    replacement.getOutputStream().flush()
                    replacement.shutdownOutput()
                    assertArrayEquals(payload, readFullyUntilEof(replacement.getInputStream()))
                }
            } finally {
                held.forEach { runCatching { it.close() } }
                relay.stop()
            }
        }
    }

    @Test
    fun errorContract_upstreamConnectFailure_doesNotCrashSelectorOrDisruptHealthySessions() {
        NioEchoServer(backlog = 64).use { echo ->
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 10_000_000.0,
                upBytesPerSec = 10_000_000.0
            )
            val healthyClients = mutableListOf<Socket>()
            try {
                val relayPort = relay.start()

                // Establish 4 healthy active sessions and exchange initial phase payload.
                for (i in 0 until 4) {
                    val sock = Socket("127.0.0.1", relayPort).apply {
                        soTimeout = 5000
                        tcpNoDelay = true
                    }
                    val initMsg = "init-$i".toByteArray()
                    sock.getOutputStream().write(initMsg)
                    sock.getOutputStream().flush()
                    assertArrayEquals(initMsg, readExactBytes(sock.getInputStream(), initMsg.size))
                    healthyClients.add(sock)
                }
                assertEquals(4, relay.activeConnectionCount)

                // Shut down ONLY the upstream listening socket so new OP_CONNECT calls get ConnectException,
                // while existing accepted upstream sockets remain connected and healthy.
                echo.stopAcceptingNewConnections()

                // Trigger multiple failed upstream connections.
                for (i in 0 until 5) {
                    Socket("127.0.0.1", relayPort).use { doomed ->
                        doomed.soTimeout = 3000
                        val closedCleanly = try {
                            doomed.getOutputStream().write("fail-$i".toByteArray())
                            doomed.getOutputStream().flush()
                            doomed.getInputStream().read() == -1
                        } catch (_: IOException) {
                            true
                        }
                        assertTrue("Expected failed upstream session #$i to close", closedCleanly)
                    }
                }

                // Wait briefly for failed sessions to finish cleanup.
                val cleanupDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
                while (relay.activeConnectionCount > 4 && System.nanoTime() < cleanupDeadline) {
                    Thread.sleep(10)
                }
                assertEquals(4, relay.activeConnectionCount)
                assertTrue("Selector thread must survive ConnectException", relay.selectorThread!!.isAlive)

                // Existing 4 healthy connections must continue transferring intact.
                for (i in healthyClients.indices) {
                    val sock = healthyClients[i]
                    val payload = makePatternPayload(8192, seed = i + 50)
                    sock.getOutputStream().write(payload)
                    sock.getOutputStream().flush()
                    sock.shutdownOutput()
                    assertArrayEquals(payload, readFullyUntilEof(sock.getInputStream()))
                }
            } finally {
                healthyClients.forEach { runCatching { it.close() } }
                relay.stop()
            }
        }
    }

    @Test
    fun fairnessUnderSaturation_8ConcurrentStreamsAt80KBps_allProgressAndFinish() {
        val streamCount = 8
        val payloadBytes = 24 * 1024 // 8 * 24 KB = 192 KB -> ~2.2s at 80 KB/s
        NioEchoServer(backlog = 64).use { echo ->
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 80_000.0,
                upBytesPerSec = 80_000.0
            )
            val pool = Executors.newFixedThreadPool(streamCount)
            val startGate = CountDownLatch(1)
            val doneLatch = CountDownLatch(streamCount)
            val completionMs = LongArray(streamCount)
            val bytesEchoed = IntArray(streamCount)
            val errors = CopyOnWriteArrayList<String>()

            try {
                val relayPort = relay.start()
                val baseNs = AtomicLong(0L)

                for (i in 0 until streamCount) {
                    pool.submit {
                        try {
                            Socket("127.0.0.1", relayPort).use { client ->
                                client.soTimeout = 15_000
                                client.tcpNoDelay = true
                                val payload = makePatternPayload(payloadBytes, seed = i + 200)

                                startGate.await(5, TimeUnit.SECONDS)

                                val writer = Thread({
                                    try {
                                        client.getOutputStream().write(payload)
                                        client.getOutputStream().flush()
                                        client.shutdownOutput()
                                    } catch (_: Throwable) {
                                    }
                                }, "test-fair-writer-$i").apply {
                                    isDaemon = true
                                    start()
                                }

                                val echoed = readFullyUntilEof(client.getInputStream())
                                writer.join(10_000)
                                assertArrayEquals("Stream $i byte mismatch", payload, echoed)
                                bytesEchoed[i] = echoed.size
                                completionMs[i] = (System.nanoTime() - baseNs.get()) / 1_000_000L
                            }
                        } catch (t: Throwable) {
                            errors.add("stream#$i: ${t.javaClass.simpleName}: ${t.message}")
                        } finally {
                            doneLatch.countDown()
                        }
                    }
                }

                Thread.sleep(50)
                baseNs.set(System.nanoTime())
                startGate.countDown()

                assertTrue("Timed out waiting for 8 saturated streams", doneLatch.await(15, TimeUnit.SECONDS))
                assertTrue("Errors in 8-stream saturation test: $errors", errors.isEmpty())

                for (i in 0 until streamCount) {
                    assertEquals(payloadBytes, bytesEchoed[i])
                }

                val minMs = completionMs.minOrNull()!!
                val maxMs = completionMs.maxOrNull()!!
                // Total ~192 KB with 16 KB initial burst -> ~2.0s+ total duration.
                assertTrue("Expected saturated 80 KB/s transfer to be paced (>= 1200ms), max=${maxMs}ms", maxMs >= 1200L)
                // Fair scheduling should keep all 8 streams progressing together rather than serializing 1-by-1.
                assertTrue(
                    "Severe starvation detected: min=${minMs}ms, max=${maxMs}ms",
                    minMs >= maxMs / 4
                )
            } finally {
                startGate.countDown()
                pool.shutdownNow()
                relay.stop()
            }
        }
    }

    @Test
    fun concurrency_hammerUpdateRatesAndConcurrentStop_zeroDeadlocksOrExceptions() {
        NioEchoServer(backlog = 128).use { echo ->
            val uncaught = CopyOnWriteArrayList<String>()
            val previousHandler = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                uncaught.add("${thread.name}: ${throwable.javaClass.simpleName}: ${throwable.message}")
            }

            try {
                repeat(4) { round ->
                    val relay = GlobalBandwidthRelay(
                        upstreamPort = echo.port,
                        downBytesPerSec = 100_000.0,
                        upBytesPerSec = 100_000.0
                    )
                    val relayPort = relay.start()
                    val stopFlag = AtomicBoolean(false)
                    val workerErrors = CopyOnWriteArrayList<String>()

                    // 3 threads hammering updateRates() concurrently
                    val rateThreads = (0 until 3).map { idx ->
                        Thread({
                            var tick = 0
                            while (!stopFlag.get()) {
                                try {
                                    val rate = if ((tick++ + idx) % 2 == 0) 20_000.0 else 5_000_000.0
                                    relay.updateRates(rate, rate)
                                    Thread.sleep(2)
                                } catch (t: Throwable) {
                                    workerErrors.add("rate#$idx: ${t.javaClass.simpleName}: ${t.message}")
                                    break
                                }
                            }
                        }, "test-rate-hammer-$idx").apply {
                            isDaemon = true
                            start()
                        }
                    }

                    // 6 active traffic threads pumping data continuously until stop() closes sockets
                    val trafficThreads = (0 until 6).map { idx ->
                        Thread({
                            try {
                                Socket("127.0.0.1", relayPort).use { sock ->
                                    sock.soTimeout = 3000
                                    sock.tcpNoDelay = true
                                    val chunk = makePatternPayload(2048, seed = idx + round * 10)
                                    val recvBuf = ByteArray(chunk.size)
                                    val inp = sock.getInputStream()
                                    val out = sock.getOutputStream()
                                    while (!stopFlag.get()) {
                                        out.write(chunk)
                                        out.flush()
                                        var off = 0
                                        var hitEof = false
                                        while (off < chunk.size) {
                                            val n = inp.read(recvBuf, off, chunk.size - off)
                                            if (n < 0) {
                                                hitEof = true
                                                break
                                            }
                                            off += n
                                        }
                                        // Verify every received byte matches the sent pattern, even on partial read before stop() EOF.
                                        for (b in 0 until off) {
                                            if (recvBuf[b] != chunk[b]) {
                                                throw AssertionError("Byte mismatch at offset $b on traffic#$idx")
                                            }
                                        }
                                        if (hitEof) break
                                    }
                                }
                            } catch (_: IOException) {
                                // Expected once stop() tears down active connections.
                            } catch (t: Throwable) {
                                workerErrors.add("traffic#$idx: ${t.javaClass.simpleName}: ${t.message}")
                            }
                        }, "test-traffic-$idx").apply {
                            isDaemon = true
                            start()
                        }
                    }

                    Thread.sleep(150)

                    // Invoke stop() concurrently from 2 threads while updateRates() is still hammering!
                    val stopBarrier = CountDownLatch(1)
                    val stopDone = CountDownLatch(2)
                    val stopErrors = CopyOnWriteArrayList<Throwable>()
                    val stoppers = (0 until 2).map {
                        Thread({
                            try {
                                stopBarrier.await(3, TimeUnit.SECONDS)
                                relay.stop()
                            } catch (t: Throwable) {
                                stopErrors.add(t)
                            } finally {
                                stopDone.countDown()
                            }
                        }, "test-concurrent-stop-$it").apply {
                            isDaemon = true
                            start()
                        }
                    }

                    stopBarrier.countDown()
                    assertTrue("Deadlock on concurrent stop() in round $round", stopDone.await(5, TimeUnit.SECONDS))
                    stopFlag.set(true)

                    stoppers.forEach { it.join(2000) }
                    rateThreads.forEach { it.join(2000) }
                    trafficThreads.forEach { it.join(3000) }

                    assertTrue("stop() threw exceptions in round $round: $stopErrors", stopErrors.isEmpty())
                    assertTrue("Unexpected worker errors in round $round: $workerErrors", workerErrors.isEmpty())
                    assertEquals(0, relay.port)
                    assertNull(relay.selectorThread)
                    assertEquals(0, relay.activeConnectionCount)
                }

                val leakedSelectors = Thread.getAllStackTraces().keys.filter {
                    it.isAlive && it.name == "mb-cap-selector"
                }
                assertTrue("Leaked selector threads: $leakedSelectors", leakedSelectors.isEmpty())
                assertTrue("Uncaught exceptions detected: $uncaught", uncaught.isEmpty())
            } finally {
                Thread.setDefaultUncaughtExceptionHandler(previousHandler)
            }
        }
    }
}
