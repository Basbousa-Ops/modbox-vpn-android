package com.modbox.vpn.core

import com.google.gson.JsonParser
import com.modbox.vpn.model.EngineSettings
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.SplitTunnelConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.Collections
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket

class SshRotationTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // --- 1. URI Parsing & Round-Trip Export ---

    @Test
    fun parseSsh_singleHostBackwardsCompatibility_andPayloadSniWithoutTls() {
        val uri = "ssh://alice:s3cr3t@198.51.100.10:22" +
            "?proxyMode=payload&proxyHost=www.speedtest.net&proxyPort=80" +
            "&sni=www.speedtest.net.elhadary.cfd" +
            "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5D%5Bcrlf%5D#LegacySingle"

        val profile = UriParser.parseSingle(uri)
        assertNotNull(profile)
        assertEquals("LegacySingle", profile!!.name)
        assertEquals("ssh", profile.protocol)
        assertEquals("198.51.100.10", profile.server)
        assertEquals(22, profile.port)

        val ob = JsonParser.parseString(profile.outboundJson).asJsonObject
        assertEquals("alice", ob.get("user").asString)
        assertEquals("s3cr3t", ob.get("password").asString)

        val px = ob.getAsJsonObject("_proxy")
        assertEquals("payload", px.get("mode").asString)
        assertEquals("www.speedtest.net", px.get("host").asString)
        assertEquals(80, px.get("port").asInt)
        assertFalse(px.has("tls"))
        assertEquals("www.speedtest.net.elhadary.cfd", px.get("sni").asString)
        assertTrue(px.get("payload").asString.contains("[sni]"))
    }

    @Test
    fun parseSsh_multiHostQuotaOverrides_andExportRoundTrip() {
        val uri = "ssh://u1:p%40ss@203.0.113.9:2222" +
            "?proxyMode=payload" +
            "&proxyHost=www.speedtest.net,www.nagwa.com:8080" +
            "&sni=www.speedtest.net.elhadary.cfd,www.nagwa.com.elhadary.cfd" +
            "&hostDailyMb=92" +
            "&strictQuota=1" +
            "&host=cdn.example.net" +
            "&payload=GET%20%2F%20HTTP%2F1.1%5Bcrlf%5DHost%3A%20%5Bsni%5D%5Bcrlf%5D%5Bcrlf%5D" +
            "#VodafoneMulti"

        val profile = UriParser.parseSingle(uri)
        assertNotNull(profile)
        val ob = JsonParser.parseString(profile!!.outboundJson).asJsonObject
        val px = ob.getAsJsonObject("_proxy")

        assertEquals("payload", px.get("mode").asString)
        assertEquals("www.speedtest.net", px.get("host").asString)
        assertEquals(8080, px.get("port").asInt)
        assertEquals("www.speedtest.net.elhadary.cfd", px.get("sni").asString)
        assertEquals(92.0, px.get("host_daily_mb").asDouble, 0.001)
        assertTrue(px.get("strict_daily_quota").asBoolean)
        assertEquals("cdn.example.net", px.getAsJsonObject("headers").get("Host").asString)

        val hosts = px.getAsJsonArray("hosts")
        assertEquals(2, hosts.size())
        assertEquals("www.speedtest.net", hosts[0].asJsonObject.get("host").asString)
        assertEquals("www.speedtest.net.elhadary.cfd", hosts[0].asJsonObject.get("sni").asString)
        assertEquals("www.nagwa.com", hosts[1].asJsonObject.get("host").asString)
        assertEquals("www.nagwa.com.elhadary.cfd", hosts[1].asJsonObject.get("sni").asString)

        // Round-trip export -> re-parse
        val exported = UriParser.exportProfileUri(profile)
        val reimported = UriParser.parseSingle(exported)
        assertNotNull(reimported)
        assertEquals(profile.name, reimported!!.name)
        assertEquals(profile.server, reimported.server)
        assertEquals(profile.port, reimported.port)

        val ob2 = JsonParser.parseString(reimported.outboundJson).asJsonObject
        assertEquals("u1", ob2.get("user").asString)
        assertEquals("p@ss", ob2.get("password").asString)
        val px2 = ob2.getAsJsonObject("_proxy")
        assertEquals("payload", px2.get("mode").asString)
        assertEquals("www.speedtest.net", px2.get("host").asString)
        assertEquals(8080, px2.get("port").asInt)
        assertEquals("www.speedtest.net.elhadary.cfd", px2.get("sni").asString)
        assertEquals(92.0, px2.get("host_daily_mb").asDouble, 0.001)
        assertTrue(px2.get("strict_daily_quota").asBoolean)
        assertEquals("cdn.example.net", px2.getAsJsonObject("headers").get("Host").asString)
        assertEquals(2, px2.getAsJsonArray("hosts").size())
        assertEquals("www.nagwa.com", px2.getAsJsonArray("hosts")[1].asJsonObject.get("host").asString)
    }

    @Test
    fun parseSsh_singleSniBroadcast_portInheritance_positionalSni_andStrictOverride() {
        // Single SNI broadcast + entries[0].port inheritance + strictQuota=0 override
        val uri1 = "ssh://u:p@1.1.1.1:22?proxyMode=payload&proxyHost=h1.example:8443,h2.example:8080" +
            "&sni=shared.elhadary.cfd&hostDailyMb=50&strictQuota=0"
        val p1 = UriParser.parseSingle(uri1)!!
        val px1 = JsonParser.parseString(p1.outboundJson).asJsonObject.getAsJsonObject("_proxy")
        assertEquals(8443, px1.get("port").asInt)
        assertFalse(px1.get("strict_daily_quota").asBoolean)
        val hosts1 = px1.getAsJsonArray("hosts")
        assertEquals("shared.elhadary.cfd", hosts1[0].asJsonObject.get("sni").asString)
        assertEquals("shared.elhadary.cfd", hosts1[1].asJsonObject.get("sni").asString)
        assertEquals(8080, hosts1[1].asJsonObject.get("port").asInt)

        // Positional trailing empty SNI preserved through export -> re-import
        val uri2 = "ssh://u:p@1.1.1.1:22?proxyMode=payload&proxyHost=h1.example,h2.example&sni=only1.cfd,&hostDailyMb=10"
        val p2 = UriParser.parseSingle(uri2)!!
        val px2 = JsonParser.parseString(p2.outboundJson).asJsonObject.getAsJsonObject("_proxy")
        assertTrue(px2.get("strict_daily_quota").asBoolean) // defaults to true when hostDailyMb > 0
        assertEquals("only1.cfd", px2.getAsJsonArray("hosts")[0].asJsonObject.get("sni").asString)
        assertEquals("", px2.getAsJsonArray("hosts")[1].asJsonObject.get("sni").asString)

        val exported2 = UriParser.exportProfileUri(p2)
        val reimported2 = UriParser.parseSingle(exported2)!!
        val px2b = JsonParser.parseString(reimported2.outboundJson).asJsonObject.getAsJsonObject("_proxy")
        assertEquals("only1.cfd", px2b.getAsJsonArray("hosts")[0].asJsonObject.get("sni").asString)
        assertEquals("", px2b.getAsJsonArray("hosts")[1].asJsonObject.get("sni").asString)
    }

    // --- 2. ConfigBuilder Bypass / Direct Routing ---

    @Test
    fun configBuilder_includesAllRotationHostsInDnsRulesAndStripsProxyMeta() {
        val uri = "ssh://u:p@ssh.elhadary.cfd:22?proxyMode=payload" +
            "&proxyHost=www.speedtest.net:80,www.nagwa.com:80,[2001:db8::1]:443" +
            "&sni=s1.cfd,s2.cfd,s3.cfd&hostDailyMb=92#MultiRoute"
        val profile = UriParser.parseSingle(uri)!!

        val extracted = ConfigBuilder.extractAllServerHosts(
            profile = profile,
            engine = EngineSettings(),
            splitTunnel = SplitTunnelConfig(),
            allProfiles = listOf(profile)
        )
        assertTrue(extracted.contains("ssh.elhadary.cfd"))
        assertTrue(extracted.contains("www.speedtest.net"))
        assertTrue(extracted.contains("www.nagwa.com"))
        // IPv6 literal stripped cleanly and excluded from non-IP hostname list
        assertFalse(extracted.any { it.contains("443") || it.contains("[") })

        val cfgJson = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = EngineSettings(),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = tempFolder.newFolder("rs_rot"),
            cacheDbFile = File(tempFolder.root, "cache_rot.db"),
            clashSecret = "sec",
            sshPayloadRelayPort = 18080,
            preResolvedHosts = mapOf(
                "www.speedtest.net" to listOf("151.101.1.1"),
                "www.nagwa.com" to listOf("104.21.2.2")
            )
        )
        assertFalse("_proxy must be stripped from emitted sing-box config", cfgJson.contains("\"_proxy\""))

        val root = JsonParser.parseString(cfgJson).asJsonObject
        val dns = root.getAsJsonObject("dns")
        val hostsDns = dns.getAsJsonArray("servers")
            .map { it.asJsonObject }
            .first { it.get("tag").asString == "hosts-dns" }
        val predefined = hostsDns.getAsJsonObject("predefined")
        assertTrue(predefined.has("www.speedtest.net"))
        assertTrue(predefined.has("www.nagwa.com"))

        val dnsRules = dns.getAsJsonArray("rules").map { it.asJsonObject }
        val pinnedDomains = dnsRules
            .filter { it.get("server")?.asString == "hosts-dns" }
            .flatMap { it.getAsJsonArray("domain").map { d -> d.asString } }
        assertTrue(pinnedDomains.contains("www.speedtest.net"))
        assertTrue(pinnedDomains.contains("www.nagwa.com"))

        val directDomains = dnsRules
            .filter { it.get("server")?.asString == "direct-dns" }
            .flatMap { it.getAsJsonArray("domain")?.map { d -> d.asString } ?: emptyList() }
        assertTrue(directDomains.contains("ssh.elhadary.cfd"))
    }

    // --- Helpers for Local Mock Upstreams ---

    private class MockSshProxyServer(
        private val rejectWith403: Boolean = false,
        private val stallAfterHandshake: Boolean = false,
        private val bannerTag: String = "SSH-2.0-Mock",
        sslContext: SSLContext? = null
    ) : AutoCloseable {
        val server: ServerSocket = if (sslContext != null) {
            (sslContext.serverSocketFactory.createServerSocket(0, 16, InetAddress.getByName("127.0.0.1")) as SSLServerSocket)
        } else {
            ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        }
        val port: Int = server.localPort
        val acceptedCount = AtomicInteger(0)
        private val sockets = Collections.synchronizedList(mutableListOf<Socket>())
        @Volatile
        private var closed = false

        private val thread = Thread({
            while (!closed) {
                val sock = try {
                    server.accept()
                } catch (_: Exception) {
                    break
                }
                acceptedCount.incrementAndGet()
                sockets.add(sock)
                Thread({
                    try {
                        sock.use { s ->
                            val input = s.getInputStream()
                            val output = s.getOutputStream()
                            readHttpHeaders(input)
                            if (rejectWith403) {
                                output.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".toByteArray())
                                output.flush()
                                return@use
                            }
                            output.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".toByteArray())
                            output.flush()

                            // Read initial client banner and send SSH server banner
                            val buf = ByteArray(4096)
                            val n0 = input.read(buf)
                            if (n0 <= 0) return@use
                            output.write("$bannerTag\r\n".toByteArray(Charsets.ISO_8859_1))
                            output.flush()

                            while (!closed) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                if (!stallAfterHandshake) {
                                    output.write(buf, 0, n)
                                    output.flush()
                                }
                            }
                        }
                    } catch (_: Exception) {
                    }
                }, "mock-upstream-$port").apply {
                    isDaemon = true
                    start()
                }
            }
        }, "mock-accept-$port").apply {
            isDaemon = true
            start()
        }

        private fun readHttpHeaders(input: InputStream) {
            val acc = ByteArrayOutputStream()
            val b = ByteArray(1)
            while (acc.size() < 8192) {
                val n = input.read(b)
                if (n <= 0) break
                acc.write(b[0].toInt())
                val arr = acc.toByteArray()
                val len = arr.size
                if (len >= 4 &&
                    arr[len - 4] == '\r'.code.toByte() &&
                    arr[len - 3] == '\n'.code.toByte() &&
                    arr[len - 2] == '\r'.code.toByte() &&
                    arr[len - 1] == '\n'.code.toByte()
                ) {
                    break
                }
            }
        }

        override fun close() {
            closed = true
            runCatching { server.close() }
            synchronized(sockets) {
                sockets.forEach { runCatching { it.close() } }
                sockets.clear()
            }
            runCatching { thread.join(500) }
        }
    }

    private fun exchangeThroughRelay(relayPort: Int, payloadBytes: ByteArray): ByteArray {
        Socket("127.0.0.1", relayPort).use { client ->
            client.soTimeout = 3_000
            val out = client.getOutputStream()
            val input = client.getInputStream()
            out.write("SSH-2.0-Client\r\n".toByteArray(Charsets.ISO_8859_1))
            out.flush()

            // Read server banner
            val bannerBuf = ByteArray(256)
            val bn = input.read(bannerBuf)
            assertTrue("Expected SSH server banner", bn > 0)

            // Send payloadBytes and read echoed bytes
            out.write(payloadBytes)
            out.flush()
            val recv = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (recv.size() < payloadBytes.size) {
                val n = input.read(buf)
                if (n <= 0) break
                recv.write(buf, 0, n)
            }
            return recv.toByteArray()
        }
    }

    // --- 3. Persistent Daily Quota & Midnight Rollover ---

    @Test
    fun quotaTracker_persistsAcrossRestarts_mergesConcurrentProfiles_andResetsOnMidnightRollover() {
        val quotaFile = File(tempFolder.root, "ssh_host_quota.json")
        val currentDate = AtomicReference("2026-12-25")

        MockSshProxyServer(bannerTag = "SSH-2.0-Host1").use { up1 ->
            MockSshProxyServer(bannerTag = "SSH-2.0-Host2").use { up2 ->
                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "sni1", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "sni2", up2.port)
                )
                // ~4 KB daily quota so 1 small exchange does NOT exhaust it, 2nd does or persists cleanly
                val dailyMb = 4096.0 / (1024.0 * 1024.0)

                val relay1 = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    hosts = hosts,
                    hostDailyMb = dailyMb,
                    strictDailyQuota = true,
                    quotaFile = quotaFile,
                    profileId = "prof-A",
                    dateProvider = { currentDate.get() }
                )
                val p1 = relay1.start()
                exchangeThroughRelay(p1, ByteArray(1024) { 0x41 })
                relay1.stop()

                assertTrue(quotaFile.exists())
                val json1 = JsonParser.parseString(quotaFile.readText()).asJsonObject
                assertEquals(1, json1.get("version").asInt)
                assertEquals("2026-12-25", json1.get("date").asString)
                val profA = json1.getAsJsonObject("profiles").getAsJsonObject("prof-A")
                val usedHost1 = profA.get("127.0.0.1:${up1.port}").asLong
                assertTrue("Expected > 2048 TX+RX bytes recorded, got $usedHost1", usedHost1 > 2048L)

                // A second profile sharing the same file must merge cleanly without clobbering prof-A
                val relayOther = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up2.port,
                    targetHost = "target2.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    hosts = listOf(SshPayloadRelay.HostEntry("127.0.0.1", "sni2", up2.port)),
                    hostDailyMb = 10.0,
                    quotaFile = quotaFile,
                    profileId = "prof-B",
                    dateProvider = { currentDate.get() }
                )
                val pOther = relayOther.start()
                exchangeThroughRelay(pOther, ByteArray(512) { 0x42 })
                relayOther.stop()

                val jsonMerged = JsonParser.parseString(quotaFile.readText()).asJsonObject
                assertTrue(jsonMerged.getAsJsonObject("profiles").has("prof-A"))
                assertTrue(jsonMerged.getAsJsonObject("profiles").has("prof-B"))

                // Restart prof-A on the SAME day -> resumes persisted counter and reaches quota on remaining bytes
                val up2BeforeRelay2 = up2.acceptedCount.get()
                val relay2 = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    hosts = hosts,
                    hostDailyMb = dailyMb,
                    strictDailyQuota = true,
                    quotaFile = quotaFile,
                    profileId = "prof-A",
                    dateProvider = { currentDate.get() }
                )
                val p2 = relay2.start()
                // Transfer enough to push host1 over 4096 bytes -> closes mid-stream or on completion
                Socket("127.0.0.1", p2).use { client ->
                    client.soTimeout = 3_000
                    client.getOutputStream().write("SSH-2.0-Client\r\n".toByteArray())
                    client.getOutputStream().flush()
                    val buf = ByteArray(256)
                    client.getInputStream().read(buf)
                    client.getOutputStream().write(ByteArray(3072) { 0x43 })
                    client.getOutputStream().flush()
                    while (client.getInputStream().read(buf) > 0) {
                        // drain until relay aborts socket on quota hit
                    }
                }
                // Next connection on same day must route to host 2
                exchangeThroughRelay(p2, ByteArray(256) { 0x44 })
                assertEquals(up2BeforeRelay2 + 1, up2.acceptedCount.get())

                // Midnight rollover to next day -> resets counters and selects host 1 again!
                currentDate.set("2026-12-26")
                val beforeRolloverUp1 = up1.acceptedCount.get()
                exchangeThroughRelay(p2, ByteArray(256) { 0x45 })
                relay2.stop()

                assertEquals(beforeRolloverUp1 + 1, up1.acceptedCount.get())
                val jsonAfterRollover = JsonParser.parseString(quotaFile.readText()).asJsonObject
                assertEquals("2026-12-26", jsonAfterRollover.get("date").asString)
            }
        }
    }

    // --- 4. Mid-Stream Quota-Triggered Rotation ---

    @Test
    fun midStreamQuotaRotation_flushesLogsClosesSocketsAndSwitchesToHost2() {
        val quotaFile = File(tempFolder.root, "midstream_quota.json")
        val logs = CopyOnWriteArrayList<String>()

        MockSshProxyServer(bannerTag = "SSH-2.0-Host1").use { up1 ->
            MockSshProxyServer(bannerTag = "SSH-2.0-Host2").use { up2 ->
                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "s1", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "s2", up2.port)
                )
                val dailyMb = 8192.0 / (1024.0 * 1024.0) // 8 KB quota
                val relay = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    onLog = { logs.add(it) },
                    hosts = hosts,
                    hostDailyMb = dailyMb,
                    strictDailyQuota = true,
                    quotaFile = quotaFile,
                    profileId = "midstream-prof"
                )
                val relayPort = relay.start()
                try {
                    // Stream until host 1 hits 8 KB TX+RX and relay closes client socket immediately
                    val closedLatch = CountDownLatch(1)
                    Socket("127.0.0.1", relayPort).use { client ->
                        client.soTimeout = 3_000
                        val out = client.getOutputStream()
                        val input = client.getInputStream()
                        out.write("SSH-2.0-Client\r\n".toByteArray())
                        out.flush()
                        val b = ByteArray(1024)
                        assertTrue(input.read(b) > 0)

                        // Send 10 KB chunk -> exceeds 8 KB quota
                        out.write(ByteArray(10_240) { 0x5A })
                        out.flush()

                        // Expect EOF within 3s because relay aborts both sockets immediately
                        while (true) {
                            val n = try {
                                input.read(b)
                            } catch (_: Exception) {
                                -1
                            }
                            if (n <= 0) {
                                closedLatch.countDown()
                                break
                            }
                        }
                    }
                    assertTrue("Client socket must close promptly on quota hit", closedLatch.await(3, TimeUnit.SECONDS))
                    assertEquals(1, up1.acceptedCount.get())
                    assertEquals(0, up2.acceptedCount.get())
                    assertTrue(
                        "Expected rotation log, got: $logs",
                        logs.any { it.contains("[SSH-Rotate]") && it.contains("reached daily limit") && it.contains("-> switching to") }
                    )

                    // Next connection must seamlessly route to host #2
                    val echoed = exchangeThroughRelay(relayPort, "hello-host2".toByteArray())
                    assertEquals("hello-host2", String(echoed))
                    assertEquals(1, up2.acceptedCount.get())
                } finally {
                    relay.stop()
                }
            }
        }
    }

    // --- 5. Handshake Failover & Cooldown ---

    @Test
    fun handshakeFailover_putsFailingHostInCooldownAndSucceedsOnSameConnectionViaHost2() {
        val logs = CopyOnWriteArrayList<String>()
        val nowMs = AtomicLong(1_000L)

        MockSshProxyServer(rejectWith403 = true, bannerTag = "SSH-2.0-Host1").use { up1 ->
            MockSshProxyServer(rejectWith403 = false, bannerTag = "SSH-2.0-Host2").use { up2 ->
                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "s1", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "s2", up2.port)
                )
                val relay = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    onLog = { logs.add(it) },
                    hosts = hosts,
                    cooldownMs = 60_000L,
                    nowMsProvider = { nowMs.get() }
                )
                val relayPort = relay.start()
                try {
                    // First connection: host 1 rejects (403) -> same connection fails over to host 2
                    val res1 = exchangeThroughRelay(relayPort, "ping1".toByteArray())
                    assertEquals("ping1", String(res1))
                    assertEquals(1, up1.acceptedCount.get())
                    assertEquals(1, up2.acceptedCount.get())
                    assertTrue(
                        logs.any { it.contains("[SSH-Rotate]") && it.contains("handshake failed") && it.contains("failing over") }
                    )

                    // Second connection while host 1 is in cooldown -> goes straight to host 2 without touching host 1
                    nowMs.addAndGet(5_000L)
                    val res2 = exchangeThroughRelay(relayPort, "ping2".toByteArray())
                    assertEquals("ping2", String(res2))
                    assertEquals(1, up1.acceptedCount.get())
                    assertEquals(2, up2.acceptedCount.get())
                } finally {
                    relay.stop()
                }
            }
        }
    }

    // --- 6. Zero-Bundle Active-TX / 0-RX Stall Failover ---

    @Test
    fun stallDetection_closesStalledActiveTxAndSwitchesToHost2_withoutKillingIdleConnections() {
        val logs = CopyOnWriteArrayList<String>()

        MockSshProxyServer(stallAfterHandshake = true, bannerTag = "SSH-2.0-Host1").use { up1 ->
            MockSshProxyServer(stallAfterHandshake = false, bannerTag = "SSH-2.0-Host2").use { up2 ->
                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "s1", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "s2", up2.port)
                )
                val relay = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    onLog = { logs.add(it) },
                    hosts = hosts,
                    stallTimeoutMs = 250L,
                    cooldownMs = 60_000L
                )
                val relayPort = relay.start()
                try {
                    Socket("127.0.0.1", relayPort).use { client ->
                        client.soTimeout = 1_500
                        val out = client.getOutputStream()
                        val input = client.getInputStream()
                        out.write("SSH-2.0-Client\r\n".toByteArray())
                        out.flush()
                        val bannerBuf = ByteArray(256)
                        assertTrue(input.read(bannerBuf) > 0)

                        // Idle for 450ms (> 250ms stallTimeoutMs) with 0 TX -> must NOT be killed!
                        Thread.sleep(450L)
                        assertFalse(logs.any { it.contains("stalled (0 RX after TX)") })

                        // Now actively send TX data while upstream #1 returns 0 RX -> must detect stall and close
                        out.write("ACTIVE_TX_STALL_TEST".toByteArray())
                        out.flush()
                        val eof = input.read(bannerBuf)
                        assertTrue("Expected stall watchdog to abort stalled connection, got $eof", eof <= 0)
                    }

                    assertTrue(
                        "Expected stall log, got: $logs",
                        logs.any { it.contains("[SSH-Rotate]") && it.contains("stalled (0 RX after TX)") }
                    )

                    // Next connection rotates to host #2 (since host #1 is in cooldown)
                    val res = exchangeThroughRelay(relayPort, "after-stall".toByteArray())
                    assertEquals("after-stall", String(res))
                    assertEquals(1, up2.acceptedCount.get())
                } finally {
                    relay.stop()
                }
            }
        }
    }

    // --- 7. Strict-Quota Bundle Protection ---

    @Test
    fun strictQuotaExhausted_refusesNewConnectionsWithoutOpeningUpstream_andRateLimitsLogs() {
        val quotaFile = File(tempFolder.root, "strict_exhausted.json")
        val logs = CopyOnWriteArrayList<String>()
        val nowMs = AtomicLong(10_000L)

        MockSshProxyServer(bannerTag = "SSH-2.0-Host1").use { up1 ->
            MockSshProxyServer(bannerTag = "SSH-2.0-Host2").use { up2 ->
                // Pre-seed ssh_host_quota.json with both hosts already at daily limit for today
                val today = java.time.LocalDate.now().toString()
                val quotaBytes = 10_240L
                quotaFile.writeText(
                    """
                    {
                      "version": 1,
                      "date": "$today",
                      "profiles": {
                        "strict-prof": {
                          "127.0.0.1:${up1.port}": $quotaBytes,
                          "127.0.0.1:${up2.port}": $quotaBytes
                        }
                      }
                    }
                    """.trimIndent()
                )

                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "s1", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "s2", up2.port)
                )
                val dailyMb = quotaBytes.toDouble() / (1024.0 * 1024.0)
                val relay = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    onLog = { logs.add(it) },
                    hosts = hosts,
                    hostDailyMb = dailyMb,
                    strictDailyQuota = true,
                    quotaFile = quotaFile,
                    profileId = "strict-prof",
                    nowMsProvider = { nowMs.get() }
                )
                val relayPort = relay.start()
                try {
                    // Attempt 3 rapid connections; all should be closed immediately with 0 upstream accepts
                    repeat(3) {
                        Socket("127.0.0.1", relayPort).use { c ->
                            c.soTimeout = 1_500
                            val n = runCatching { c.getInputStream().read(ByteArray(64)) }.getOrDefault(-1)
                            assertTrue("Expected immediate refusal/EOF, got $n", n <= 0)
                        }
                    }
                    assertEquals(0, up1.acceptedCount.get())
                    assertEquals(0, up2.acceptedCount.get())

                    val strictLogs = logs.filter { it == SshPayloadRelay.STRICT_QUOTA_EXHAUSTED_MESSAGE }
                    assertEquals("Expected rate-limited single strict-quota log within 15s, got $logs", 1, strictLogs.size)

                    // Advance clock past 15s -> one more log is allowed
                    nowMs.addAndGet(16_000L)
                    Socket("127.0.0.1", relayPort).use { c ->
                        c.soTimeout = 1_500
                        runCatching { c.getInputStream().read(ByteArray(64)) }
                    }
                    val strictLogsAfter = logs.filter { it == SshPayloadRelay.STRICT_QUOTA_EXHAUSTED_MESSAGE }
                    assertEquals(2, strictLogsAfter.size)
                } finally {
                    relay.stop()
                }
            }
        }
    }

    // --- 8. Gate 2 Regression Tests ---

    @Test
    fun parseSsh_singleHostPortOverrideDifferingFromProxyPort_roundTripsCleanly() {
        val uri = "ssh://u:p@1.2.3.4:22?proxyMode=payload&proxyHost=a.com:9090&proxyPort=8080#SinglePortOverride"
        val profile = UriParser.parseSingle(uri)
        assertNotNull(profile)

        val px = JsonParser.parseString(profile!!.outboundJson).asJsonObject.getAsJsonObject("_proxy")
        assertEquals("a.com", px.get("host").asString)
        assertEquals(8080, px.get("port").asInt)
        val hosts = px.getAsJsonArray("hosts")
        assertNotNull("Expected _proxy.hosts to preserve single-host :port override", hosts)
        assertEquals(1, hosts.size())
        assertEquals("a.com", hosts[0].asJsonObject.get("host").asString)
        assertEquals(9090, hosts[0].asJsonObject.get("port").asInt)

        val exported = UriParser.exportProfileUri(profile)
        val reimported = UriParser.parseSingle(exported)
        assertNotNull(reimported)
        val px2 = JsonParser.parseString(reimported!!.outboundJson).asJsonObject.getAsJsonObject("_proxy")
        assertEquals(8080, px2.get("port").asInt)
        assertEquals(9090, px2.getAsJsonArray("hosts")[0].asJsonObject.get("port").asInt)
    }

    @Test
    fun strictQuotaFalse_wrapsAroundAfterAllHostsExceedQuotaWithoutAborting() {
        val quotaFile = File(tempFolder.root, "nonstrict_wrap.json")
        val logs = CopyOnWriteArrayList<String>()

        MockSshProxyServer(bannerTag = "SSH-2.0-Host1").use { up1 ->
            MockSshProxyServer(bannerTag = "SSH-2.0-Host2").use { up2 ->
                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "s1", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "s2", up2.port)
                )
                val dailyMb = 4096.0 / (1024.0 * 1024.0) // 4 KB per host
                val relay = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = false,
                    sni = "",
                    allowInsecure = true,
                    onLog = { logs.add(it) },
                    hosts = hosts,
                    hostDailyMb = dailyMb,
                    strictDailyQuota = false,
                    quotaFile = quotaFile,
                    profileId = "nonstrict-prof"
                )
                val relayPort = relay.start()
                try {
                    // 1. Exhaust host #1 mid-stream -> switches to host #2
                    Socket("127.0.0.1", relayPort).use { client ->
                        client.soTimeout = 3_000
                        client.getOutputStream().write("SSH-2.0-Client\r\n".toByteArray())
                        client.getOutputStream().flush()
                        val b = ByteArray(1024)
                        assertTrue(client.getInputStream().read(b) > 0)
                        client.getOutputStream().write(ByteArray(5120) { 0x41 })
                        client.getOutputStream().flush()
                        while (runCatching { client.getInputStream().read(b) }.getOrDefault(-1) > 0) {
                            // wait for switch abort on host #1
                        }
                    }
                    assertEquals(1, up1.acceptedCount.get())

                    // 2. Host #2 reaches quota mid-stream, with NO remaining under-quota hosts and strictDailyQuota=false:
                    //    must NOT abort the stream; full echo must complete cleanly!
                    val largePayload = ByteArray(6144) { 0x42 }
                    val echoed2 = exchangeThroughRelay(relayPort, largePayload)
                    assertEquals(largePayload.size, echoed2.size)
                    assertEquals(1, up2.acceptedCount.get())

                    // 3. Subsequent connection when ALL hosts are already over quota must wrap around cleanly without aborting!
                    val wrapPayload = ByteArray(2048) { 0x43 }
                    val echoed3 = exchangeThroughRelay(relayPort, wrapPayload)
                    assertEquals(wrapPayload.size, echoed3.size)
                    assertFalse(logs.any { it == SshPayloadRelay.STRICT_QUOTA_EXHAUSTED_MESSAGE })
                } finally {
                    relay.stop()
                }
            }
        }
    }

    private fun buildSelfSignedSslContext(): SSLContext {
        val ksFile = File(tempFolder.root, "test_keystore_${System.nanoTime()}.p12")
        val javaHome = System.getProperty("java.home")
        val isWin = System.getProperty("os.name").orEmpty().lowercase().contains("win")
        val keytool = File(javaHome, "bin/keytool" + if (isWin) ".exe" else "").absolutePath
        val pass = "changeit"
        val proc = ProcessBuilder(
            keytool,
            "-genkeypair",
            "-alias", "test",
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "1",
            "-keystore", ksFile.absolutePath,
            "-storetype", "PKCS12",
            "-storepass", pass,
            "-keypass", pass,
            "-dname", "CN=localhost"
        ).redirectErrorStream(true).start()
        val out = proc.inputStream.bufferedReader().readText()
        val exit = proc.waitFor()
        assertEquals("keytool failed: $out", 0, exit)

        val ks = KeyStore.getInstance("PKCS12")
        ksFile.inputStream().use { ks.load(it, pass.toCharArray()) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pass.toCharArray())
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
    }

    @Test
    fun useTlsTrue_midStreamQuotaAbort_unblocksImmediatelyWithoutHanging() {
        val sslContext = buildSelfSignedSslContext()
        val quotaFile = File(tempFolder.root, "tls_midstream_quota.json")
        val logs = CopyOnWriteArrayList<String>()

        MockSshProxyServer(bannerTag = "SSH-2.0-TlsHost1", sslContext = sslContext).use { up1 ->
            MockSshProxyServer(bannerTag = "SSH-2.0-TlsHost2", sslContext = sslContext).use { up2 ->
                val hosts = listOf(
                    SshPayloadRelay.HostEntry("127.0.0.1", "s1.example", up1.port),
                    SshPayloadRelay.HostEntry("127.0.0.1", "s2.example", up2.port)
                )
                val dailyMb = 8192.0 / (1024.0 * 1024.0) // 8 KB quota
                val relay = SshPayloadRelay(
                    proxyHost = "127.0.0.1",
                    proxyPort = up1.port,
                    targetHost = "target.example",
                    targetPort = 22,
                    payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]",
                    useTls = true,
                    sni = "",
                    allowInsecure = true,
                    onLog = { logs.add(it) },
                    hosts = hosts,
                    hostDailyMb = dailyMb,
                    strictDailyQuota = true,
                    quotaFile = quotaFile,
                    profileId = "tls-midstream"
                )
                val relayPort = relay.start()
                try {
                    val closedLatch = CountDownLatch(1)
                    var abortStartMs = 0L
                    Socket("127.0.0.1", relayPort).use { client ->
                        client.soTimeout = 3_000
                        val out = client.getOutputStream()
                        val input = client.getInputStream()
                        out.write("SSH-2.0-Client\r\n".toByteArray())
                        out.flush()
                        val b = ByteArray(1024)
                        assertTrue(input.read(b) > 0)

                        abortStartMs = System.currentTimeMillis()
                        out.write(ByteArray(10_240) { 0x6A })
                        out.flush()

                        while (true) {
                            val n = runCatching { input.read(b) }.getOrDefault(-1)
                            if (n <= 0) {
                                closedLatch.countDown()
                                break
                            }
                        }
                    }
                    val elapsedMs = System.currentTimeMillis() - abortStartMs
                    assertTrue("TLS stream must abort immediately without hanging on close_notify", closedLatch.await(3, TimeUnit.SECONDS))
                    assertTrue("Expected fast TLS abort (< 2500ms), took ${elapsedMs}ms", elapsedMs < 2500L)
                    assertTrue(
                        logs.any { it.contains("[SSH-Rotate]") && it.contains("reached daily limit") && it.contains("-> switching to") }
                    )

                    // Next TLS connection rotates cleanly to host #2
                    val echoed = exchangeThroughRelay(relayPort, "tls-host2-ok".toByteArray())
                    assertEquals("tls-host2-ok", String(echoed))
                    assertEquals(1, up2.acceptedCount.get())
                } finally {
                    relay.stop()
                }
            }
        }
    }
}
