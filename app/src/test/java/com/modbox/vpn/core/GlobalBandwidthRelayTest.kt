package com.modbox.vpn.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class GlobalBandwidthRelayTest {

    private class EchoServer(backlog: Int = 256) : AutoCloseable {
        val server = ServerSocket(0, backlog, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort
        val acceptedCount = AtomicInteger(0)
        private val running = AtomicBoolean(true)
        private val sockets = Collections.synchronizedList(mutableListOf<Socket>())
        private val acceptThread: Thread

        init {
            acceptThread = Thread({
                while (running.get()) {
                    val sock = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    acceptedCount.incrementAndGet()
                    sockets.add(sock)
                    Thread({
                        try {
                            sock.tcpNoDelay = true
                            val inp = sock.getInputStream()
                            val out = sock.getOutputStream()
                            val buf = ByteArray(16_384)
                            while (true) {
                                val n = inp.read(buf)
                                if (n < 0) break
                                if (n > 0) {
                                    out.write(buf, 0, n)
                                    out.flush()
                                }
                            }
                            runCatching { sock.shutdownOutput() }
                        } catch (_: Exception) {
                        } finally {
                            runCatching { sock.close() }
                        }
                    }, "test-echo-conn").apply {
                        isDaemon = true
                        start()
                    }
                }
            }, "test-echo-accept").apply {
                isDaemon = true
                start()
            }
        }

        override fun close() {
            running.set(false)
            runCatching { server.close() }
            synchronized(sockets) {
                sockets.forEach { runCatching { it.close() } }
                sockets.clear()
            }
            acceptThread.join(1000)
        }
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

    private fun readExactBytes(inp: InputStream, count: Int): ByteArray {
        val out = ByteArray(count)
        var off = 0
        while (off < count) {
            val n = inp.read(out, off, count - off)
            if (n < 0) {
                throw AssertionError("Unexpected EOF after $off of $count bytes")
            }
            off += n
        }
        return out
    }

    private fun makePatternPayload(size: Int, seed: Int = 0): ByteArray {
        return ByteArray(size) { idx -> ((idx * 31 + seed * 17 + 7) and 0xFF).toByte() }
    }

    @Test
    fun rateToBytesPerSec_convertsUnitsAndEnforcesMinimumFloor() {
        assertEquals(1024, GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS)
        assertEquals(1_000_000.0, GlobalBandwidthRelay.rateToBytesPerSec(8.0, "Mbps"), 0.001)
        assertEquals(2_500_000.0, GlobalBandwidthRelay.rateToBytesPerSec(2.5, " MB/s "), 0.001)
        assertEquals((0.05 * 1_000_000.0) / 8.0, GlobalBandwidthRelay.rateToBytesPerSec(0.0, "Mbps"), 0.001)
        assertEquals(0.05 * 1_000_000.0, GlobalBandwidthRelay.rateToBytesPerSec(-5.0, "MB/s"), 0.001)
    }

    @Test
    fun singleSelectorThread_cleanLifecycleOnStartStopAndRestart() {
        EchoServer().use { echo ->
            val logs = CopyOnWriteArrayList<String>()
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 5_000_000.0,
                upBytesPerSec = 5_000_000.0,
                onLog = { logs.add(it) }
            )
            var heldSocket: Socket? = null
            try {
                val port1 = relay.start()
                assertTrue(port1 > 0)
                assertEquals(port1, relay.port)

                val t1 = relay.selectorThread
                assertNotNull("Expected single NIO selectorThread to be created", t1)
                assertTrue("selectorThread must be daemon", t1!!.isDaemon)
                assertTrue("selectorThread must be alive after start()", t1.isAlive)
                assertEquals("mb-cap-selector", t1.name)

                assertTrue(
                    "Expected startup log message",
                    logs.any { it.contains("127.0.0.1:$port1 -> :${echo.port}") }
                )

                val legacyThreads = Thread.getAllStackTraces().keys.filter {
                    it.isAlive && (it.name.startsWith("mb-cap-conn-") || it.name.startsWith("mb-cap-up-"))
                }
                assertTrue("Unexpected legacy executor threads: $legacyThreads", legacyThreads.isEmpty())

                // Keep an active connection open when stop() is called to verify clean teardown.
                heldSocket = Socket("127.0.0.1", port1).apply {
                    soTimeout = 5000
                    tcpNoDelay = true
                    getOutputStream().write("ping".toByteArray())
                    getOutputStream().flush()
                    assertArrayEquals("ping".toByteArray(), readExactBytes(getInputStream(), 4))
                }
                assertTrue("Expected activeConnectionCount >= 1", relay.activeConnectionCount >= 1)

                relay.stop()
                assertEquals(0, relay.port)
                assertNull(relay.selectorThread)
                assertEquals(0, relay.activeConnectionCount)
                assertFalse("selectorThread must terminate on stop()", t1.isAlive)

                val leakedSelectors = Thread.getAllStackTraces().keys.filter {
                    it.isAlive && it.name == "mb-cap-selector"
                }
                assertTrue("Leaked selector threads after stop(): $leakedSelectors", leakedSelectors.isEmpty())

                // Verify restart works cleanly on a new port
                val port2 = relay.start()
                assertTrue(port2 > 0)
                val t2 = relay.selectorThread
                assertNotNull(t2)
                assertNotSame(t1, t2)
                assertTrue(t2!!.isDaemon)
                assertTrue(t2.isAlive)

                Socket("127.0.0.1", port2).use { client ->
                    client.soTimeout = 5000
                    val payload = "restart-ok-payload".toByteArray()
                    client.getOutputStream().write(payload)
                    client.getOutputStream().flush()
                    client.shutdownOutput()
                    assertArrayEquals(payload, readFullyUntilEof(client.getInputStream()))
                }
            } finally {
                runCatching { heldSocket?.close() }
                relay.stop()
            }
        }
    }

    @Test
    fun highConcurrency_100SimultaneousConnections_exactIntegrity() {
        val totalConnections = 100
        EchoServer(backlog = 256).use { echo ->
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 20_000_000.0,
                upBytesPerSec = 20_000_000.0
            )
            val pool = Executors.newCachedThreadPool()
            val allConnectedLatch = CountDownLatch(totalConnections)
            val proceedLatch = CountDownLatch(1)
            val doneLatch = CountDownLatch(totalConnections)
            val successes = AtomicInteger(0)
            val errors = CopyOnWriteArrayList<String>()

            try {
                val relayPort = relay.start()

                for (i in 0 until totalConnections) {
                    pool.submit {
                        try {
                            Socket("127.0.0.1", relayPort).use { client ->
                                client.soTimeout = 15_000
                                client.tcpNoDelay = true
                                val inp = client.getInputStream()
                                val out = client.getOutputStream()

                                // Phase 1: Verify active round-trip while all 100 stay open simultaneously.
                                val phase1 = makePatternPayload(128, seed = i)
                                out.write(phase1)
                                out.flush()
                                val echoed1 = readExactBytes(inp, phase1.size)
                                assertArrayEquals("Phase 1 mismatch on conn $i", phase1, echoed1)

                                allConnectedLatch.countDown()
                                assertTrue("Barrier wait timed out on conn $i", proceedLatch.await(15, TimeUnit.SECONDS))

                                // Phase 2: Exchange second unique payload and verify clean half-close + EOF.
                                val phase2 = makePatternPayload(4096, seed = i + 1000)
                                out.write(phase2)
                                out.flush()
                                client.shutdownOutput()

                                val echoed2 = readFullyUntilEof(inp)
                                assertArrayEquals("Phase 2 mismatch on conn $i", phase2, echoed2)
                                successes.incrementAndGet()
                            }
                        } catch (t: Throwable) {
                            errors.add("conn#$i: ${t.javaClass.simpleName}: ${t.message}")
                        } finally {
                            allConnectedLatch.countDown()
                            doneLatch.countDown()
                        }
                    }
                }

                assertTrue("Timed out waiting for all 100 connections to reach barrier", allConnectedLatch.await(15, TimeUnit.SECONDS))
                assertTrue("Expected all $totalConnections connections active simultaneously, errors=$errors", errors.isEmpty())
                assertEquals(totalConnections, relay.activeConnectionCount)
                proceedLatch.countDown()

                assertTrue("Timed out waiting for all 100 connections to finish", doneLatch.await(20, TimeUnit.SECONDS))
                assertTrue("Errors occurred across 100 connections: $errors", errors.isEmpty())
                assertEquals(totalConnections, successes.get())
            } finally {
                proceedLatch.countDown()
                pool.shutdownNow()
                relay.stop()
            }
        }
    }

    @Test
    fun bandwidthThrottling_respectsCapAndAppliesLiveUpdateRatesWithoutDropping() {
        EchoServer().use { echo ->
            // Part 1: Strict cap pacing (~220 KB at 200 KB/s -> burst 16 KB + ~204 KB paced => ~1.02s)
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 200_000.0,
                upBytesPerSec = 200_000.0
            )
            try {
                val relayPort = relay.start()
                val payload = makePatternPayload(220_000, seed = 42)

                val startNs = System.nanoTime()
                Socket("127.0.0.1", relayPort).use { client ->
                    client.soTimeout = 15_000
                    client.tcpNoDelay = true
                    val writerErr = arrayOfNulls<Throwable>(1)
                    val writer = Thread({
                        try {
                            client.getOutputStream().write(payload)
                            client.getOutputStream().flush()
                            client.shutdownOutput()
                        } catch (t: Throwable) {
                            writerErr[0] = t
                        }
                    }, "test-throttle-writer").apply {
                        isDaemon = true
                        start()
                    }
                    val echoed = readFullyUntilEof(client.getInputStream())
                    writer.join(10_000)
                    assertNull("Writer error: ${writerErr[0]}", writerErr[0])
                    assertArrayEquals(payload, echoed)
                }
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                assertTrue("Expected throttled 220KB transfer at 200KB/s to take >= 650ms, took ${elapsedMs}ms", elapsedMs >= 650L)

                // Part 2: Live updateRates() on an in-flight slow connection without dropping
                relay.stop()
            } finally {
                relay.stop()
            }

            val liveRelay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 16_384.0,
                upBytesPerSec = 16_384.0
            )
            try {
                val relayPort = liveRelay.start()
                val slowPayload = makePatternPayload(128 * 1024, seed = 99) // ~7s at 16 KB/s if un-updated

                Socket("127.0.0.1", relayPort).use { client ->
                    client.soTimeout = 15_000
                    client.tcpNoDelay = true
                    val writerErr = arrayOfNulls<Throwable>(1)
                    val readerDone = CountDownLatch(1)
                    val echoedHolder = arrayOfNulls<ByteArray>(1)
                    val readerErr = arrayOfNulls<Throwable>(1)

                    val writer = Thread({
                        try {
                            client.getOutputStream().write(slowPayload)
                            client.getOutputStream().flush()
                            client.shutdownOutput()
                        } catch (t: Throwable) {
                            writerErr[0] = t
                        }
                    }, "test-live-writer").apply {
                        isDaemon = true
                        start()
                    }

                    val reader = Thread({
                        try {
                            echoedHolder[0] = readFullyUntilEof(client.getInputStream())
                        } catch (t: Throwable) {
                            readerErr[0] = t
                        } finally {
                            readerDone.countDown()
                        }
                    }, "test-live-reader").apply {
                        isDaemon = true
                        start()
                    }

                    // Let the initial 16 KB burst drain so the connection is actively throttled
                    Thread.sleep(200)
                    assertEquals("Slow transfer should still be in flight before updateRates", 1L, readerDone.count)

                    val boostNs = System.nanoTime()
                    liveRelay.updateRates(20_000_000.0, 20_000_000.0)

                    assertTrue("In-flight connection stalled or timed out after updateRates", readerDone.await(3, TimeUnit.SECONDS))
                    val afterBoostMs = (System.nanoTime() - boostNs) / 1_000_000L
                    writer.join(2000)
                    reader.join(2000)

                    assertNull("Writer error: ${writerErr[0]}", writerErr[0])
                    assertNull("Reader error: ${readerErr[0]}", readerErr[0])
                    assertArrayEquals(slowPayload, echoedHolder[0])
                    assertTrue("Expected rapid completion (< 2000ms) after rate boost, took ${afterBoostMs}ms", afterBoostMs < 2000L)
                }
            } finally {
                liveRelay.stop()
            }
        }
    }

    @Test
    fun largeTransfer_512KB_andBidirectionalHalfClosePropagation() {
        // 1. 512 KB transfer with immediate client shutdownOutput()
        EchoServer().use { echo ->
            val relay = GlobalBandwidthRelay(
                upstreamPort = echo.port,
                downBytesPerSec = 20_000_000.0,
                upBytesPerSec = 20_000_000.0
            )
            try {
                val relayPort = relay.start()
                val payload = makePatternPayload(512 * 1024, seed = 7)

                Socket("127.0.0.1", relayPort).use { client ->
                    client.soTimeout = 15_000
                    client.tcpNoDelay = true
                    val writerErr = arrayOfNulls<Throwable>(1)
                    val writer = Thread({
                        try {
                            client.getOutputStream().write(payload)
                            client.getOutputStream().flush()
                            client.shutdownOutput()
                        } catch (t: Throwable) {
                            writerErr[0] = t
                        }
                    }, "test-512k-writer").apply {
                        isDaemon = true
                        start()
                    }
                    val echoed = readFullyUntilEof(client.getInputStream())
                    writer.join(10_000)
                    assertNull("Writer error: ${writerErr[0]}", writerErr[0])
                    assertArrayEquals(payload, echoed)
                }
            } finally {
                relay.stop()
            }
        }

        // 2. Server-initiated half-close first, then client sends data & closes
        val serverBanner = "server-greeting-before-half-close".toByteArray()
        val clientMessage = makePatternPayload(64 * 1024, seed = 11)
        val serverReceived = arrayOfNulls<ByteArray>(1)
        val serverErr = arrayOfNulls<Throwable>(1)
        val serverSocket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val serverDone = CountDownLatch(1)

        val serverThread = Thread({
            try {
                serverSocket.accept().use { sock ->
                    sock.soTimeout = 10_000
                    sock.tcpNoDelay = true
                    sock.getOutputStream().write(serverBanner)
                    sock.getOutputStream().flush()
                    sock.shutdownOutput() // half-close downDir while upDir remains open

                    serverReceived[0] = readFullyUntilEof(sock.getInputStream())
                }
            } catch (t: Throwable) {
                serverErr[0] = t
            } finally {
                serverDone.countDown()
            }
        }, "test-halfclose-srv").apply {
            isDaemon = true
            start()
        }

        val relay = GlobalBandwidthRelay(
            upstreamPort = serverSocket.localPort,
            downBytesPerSec = 10_000_000.0,
            upBytesPerSec = 10_000_000.0
        )
        try {
            val relayPort = relay.start()
            Socket("127.0.0.1", relayPort).use { client ->
                client.soTimeout = 10_000
                client.tcpNoDelay = true

                // Client observes EOF on its InputStream while its OutputStream stays open
                val gotBanner = readFullyUntilEof(client.getInputStream())
                assertArrayEquals(serverBanner, gotBanner)

                // Client can still transmit 64 KB upstream after downDir half-closed
                client.getOutputStream().write(clientMessage)
                client.getOutputStream().flush()
                client.shutdownOutput()
            }
            assertTrue("Timed out waiting for half-close server", serverDone.await(10, TimeUnit.SECONDS))
            assertNull("Server error: ${serverErr[0]}", serverErr[0])
            assertArrayEquals(clientMessage, serverReceived[0])
        } finally {
            relay.stop()
            runCatching { serverSocket.close() }
            serverThread.join(1000)
        }
    }
}
