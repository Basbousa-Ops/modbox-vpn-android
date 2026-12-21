package com.modbox.vpn.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class GlobalBandwidthRelayTest {

    @Test
    fun boundedExecutors_lifecycleOnStartStopAndRestart() {
        val relay = GlobalBandwidthRelay(
            upstreamPort = 19999,
            downBytesPerSec = 1_000_000.0,
            upBytesPerSec = 1_000_000.0
        )
        try {
            val port1 = relay.start()
            assertTrue(port1 > 0)
            val c1 = relay.clientExecutor
            val p1 = relay.pipeExecutor
            assertNotNull(c1)
            assertNotNull(p1)
            assertEquals(GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS, c1!!.maximumPoolSize)
            assertEquals(GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS, p1!!.corePoolSize)
            assertEquals(GlobalBandwidthRelay.MAX_CONCURRENT_CONNECTIONS, p1.maximumPoolSize)
            assertTrue(c1.queue is SynchronousQueue)
            assertTrue(p1.queue is SynchronousQueue)
            assertFalse(c1.isShutdown)
            assertFalse(p1.isShutdown)

            relay.stop()
            assertTrue(c1.isShutdown)
            assertTrue(p1.isShutdown)
            assertNull(relay.clientExecutor)
            assertNull(relay.pipeExecutor)
            assertEquals(0, relay.port)

            val port2 = relay.start()
            assertTrue(port2 > 0)
            val c2 = relay.clientExecutor
            val p2 = relay.pipeExecutor
            assertNotNull(c2)
            assertNotNull(p2)
            assertNotSame(c1, c2)
            assertNotSame(p1, p2)
            assertFalse(c2!!.isShutdown)
            assertFalse(p2!!.isShutdown)
        } finally {
            relay.stop()
        }
    }

    @Test
    fun relay_forwardsEchoAndHandlesSaturationAbove32Connections() {
        val upstreamServer = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
        val running = AtomicBoolean(true)
        val holdLatch = CountDownLatch(1)
        val holdMode = AtomicBoolean(false)
        val upstreamAcceptedSockets = Collections.synchronizedList(mutableListOf<Socket>())

        val upstreamThread = Thread {
            while (running.get()) {
                val sock = try {
                    upstreamServer.accept()
                } catch (_: Exception) {
                    break
                }
                upstreamAcceptedSockets.add(sock)
                Thread {
                    try {
                        val inp = sock.getInputStream()
                        val out = sock.getOutputStream()
                        if (holdMode.get()) {
                            holdLatch.await(10, TimeUnit.SECONDS)
                        } else {
                            val buf = ByteArray(1024)
                            while (true) {
                                val n = inp.read(buf)
                                if (n <= 0) break
                                out.write(buf, 0, n)
                                out.flush()
                            }
                        }
                    } catch (_: Exception) {
                    } finally {
                        runCatching { sock.close() }
                    }
                }.apply {
                    isDaemon = true
                    start()
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        val relay = GlobalBandwidthRelay(
            upstreamPort = upstreamServer.localPort,
            downBytesPerSec = 10_000_000.0,
            upBytesPerSec = 10_000_000.0
        )

        val heldClients = mutableListOf<Socket>()
        try {
            val relayPort = relay.start()

            // 1. Basic echo verification
            Socket("127.0.0.1", relayPort).use { client ->
                client.soTimeout = 5000
                val payload = "hello-modbox-v1.3.5".toByteArray(Charsets.UTF_8)
                client.getOutputStream().write(payload)
                client.getOutputStream().flush()
                client.shutdownOutput()
                val echoed = client.getInputStream().readBytes()
                assertArrayEquals(payload, echoed)
            }

            // 2. Saturate pool with >32 simultaneous open connections
            holdMode.set(true)
            var rejectedOrClosed = 0
            for (i in 1..38) {
                try {
                    val s = Socket("127.0.0.1", relayPort)
                    s.soTimeout = 1000
                    s.getOutputStream().write(1)
                    s.getOutputStream().flush()
                    heldClients.add(s)
                } catch (_: Exception) {
                    rejectedOrClosed++
                }
            }

            // Wait briefly for relay threads to settle
            Thread.sleep(250)
            val cExec = relay.clientExecutor!!
            val pExec = relay.pipeExecutor!!
            assertTrue("clientExecutor pool size must stay <= 32, was ${cExec.poolSize}", cExec.poolSize <= 32)
            assertTrue("pipeExecutor pool size must stay <= 32, was ${pExec.poolSize}", pExec.poolSize <= 32)
            assertTrue(
                "Expected some connections above 32 to be rejected or closed (${heldClients.size} open, $rejectedOrClosed errored)",
                rejectedOrClosed > 0 || upstreamAcceptedSockets.size <= 33
            )

            // Release held connections and verify relay still works
            holdMode.set(false)
            holdLatch.countDown()
            heldClients.forEach { runCatching { it.close() } }
            heldClients.clear()
            Thread.sleep(250)

            Socket("127.0.0.1", relayPort).use { client ->
                client.soTimeout = 5000
                val payload = "post-saturation-ok".toByteArray(Charsets.UTF_8)
                client.getOutputStream().write(payload)
                client.getOutputStream().flush()
                client.shutdownOutput()
                val echoed = client.getInputStream().readBytes()
                assertArrayEquals(payload, echoed)
            }
        } finally {
            holdLatch.countDown()
            heldClients.forEach { runCatching { it.close() } }
            relay.stop()
            running.set(false)
            runCatching { upstreamServer.close() }
            upstreamAcceptedSockets.forEach { runCatching { it.close() } }
            upstreamThread.join(1000)
        }
    }
}
