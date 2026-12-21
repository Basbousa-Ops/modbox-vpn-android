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
import java.io.File

class ConfigBuilderTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun realityFingerprintAndroidAndUnsupportedMapToChrome() {
        val vless = "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443" +
            "?type=tcp&security=reality&pbk=testpubkey123&fp=android&sni=www.google.com#RealityTest"
        val profile = UriParser.parseSingle(vless)
        assertNotNull(profile)

        val parsedOb = JsonParser.parseString(profile!!.outboundJson).asJsonObject
        val fpParsed = parsedOb.getAsJsonObject("tls")
            .getAsJsonObject("utls")
            .get("fingerprint").asString
        assertEquals("chrome", fpParsed)

        // Also ensure ConfigBuilder sanitizes legacy saved outboundJson with fp=android and override=android
        val legacyOb = parsedOb.deepCopy().apply {
            getAsJsonObject("tls").getAsJsonObject("utls").addProperty("fingerprint", "android")
        }
        val legacyProfile = profile.copy(outboundJson = legacyOb.toString())
        val configStr = ConfigBuilder.buildConfigJson(
            profile = legacyProfile,
            engine = EngineSettings(utlsFingerprintOverride = "android"),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = tempFolder.newFolder("rs"),
            cacheDbFile = File(tempFolder.root, "cache.db"),
            clashSecret = "secret123"
        )
        val root = JsonParser.parseString(configStr).asJsonObject
        val proxyOut = root.getAsJsonArray("outbounds")
            .map { it.asJsonObject }
            .first { it.get("tag").asString == "proxy-out" }
        val builtFp = proxyOut.getAsJsonObject("tls")
            .getAsJsonObject("utls")
            .get("fingerprint").asString
        assertEquals("chrome", builtFp)

        // Unsupported custom fingerprint on REALITY must also normalize to chrome
        assertEquals("chrome", UriParser.sanitizeFingerprint("weird_client", isReality = true))
        assertEquals("firefox", UriParser.sanitizeFingerprint("firefox", isReality = true))
    }

    @Test
    fun physicalDnsAndPreResolvedHostsPinningWithoutLocalOrDhcp() {
        val vless = "vless://11111111-1111-1111-1111-111111111111@myproxy.example.net:443" +
            "?type=tcp&security=tls&sni=myproxy.example.net#HostTest"
        val profile = UriParser.parseSingle(vless)!!

        val hosts = ConfigBuilder.extractAllServerHosts(
            profile = profile,
            engine = EngineSettings(),
            splitTunnel = SplitTunnelConfig(),
            allProfiles = listOf(profile)
        )
        assertEquals(listOf("myproxy.example.net"), hosts)

        val configStr = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = EngineSettings(directDns = "local"),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = tempFolder.newFolder("rs2"),
            cacheDbFile = File(tempFolder.root, "cache2.db"),
            clashSecret = "secret123",
            physicalDnsServers = listOf("192.168.50.1"),
            preResolvedHosts = mapOf("myproxy.example.net" to listOf("203.0.113.42"))
        )
        val root = JsonParser.parseString(configStr).asJsonObject
        val dns = root.getAsJsonObject("dns")
        val servers = dns.getAsJsonArray("servers").map { it.asJsonObject }

        // Never emit local or dhcp DNS types
        assertFalse(servers.any { it.get("type").asString in setOf("local", "dhcp") })

        // direct-dns uses physical DNS server
        val directDns = servers.first { it.get("tag").asString == "direct-dns" }
        assertEquals("udp", directDns.get("type").asString)
        assertEquals("192.168.50.1", directDns.get("server").asString)

        // Literal fallbacks present
        assertTrue(servers.any { it.get("server")?.asString == "1.1.1.1" && it.get("type").asString == "udp" })
        assertTrue(servers.any { it.get("server")?.asString == "9.9.9.9" && it.get("type").asString == "udp" })
        assertTrue(servers.any { it.get("server")?.asString == "8.8.8.8" && it.get("type").asString == "udp" })

        // hosts-dns pins pre-resolved server IP
        val hostsDns = servers.first { it.get("tag").asString == "hosts-dns" }
        assertEquals("hosts", hostsDns.get("type").asString)
        val pinnedIps = hostsDns.getAsJsonObject("predefined")
            .getAsJsonArray("myproxy.example.net")
            .map { it.asString }
        assertEquals(listOf("203.0.113.42"), pinnedIps)

        // proxy-out uses hosts-dns as domain_resolver
        val proxyOut = root.getAsJsonArray("outbounds")
            .map { it.asJsonObject }
            .first { it.get("tag").asString == "proxy-out" }
        assertEquals("hosts-dns", proxyOut.getAsJsonObject("domain_resolver").get("server").asString)

        // Port 853 (Android Private DNS) must NOT be unconditionally rejected
        val routeRules = root.getAsJsonObject("route").getAsJsonArray("rules").map { it.asJsonObject }
        val rejectsPort853 = routeRules.any {
            it.get("port")?.asInt == 853 && it.get("action")?.asString == "reject"
        }
        assertFalse(rejectsPort853)
    }

    @Test
    fun legacyTcp8888DirectDnsUpgradesToPhysicalDnsWhenAvailable() {
        val profile = ServerProfile(
            id = "p1",
            name = "Test",
            protocol = "socks",
            server = "1.2.3.4",
            port = 1080,
            outboundJson = """{"type":"socks","server":"1.2.3.4","server_port":1080}"""
        )
        val configStr = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = EngineSettings(directDns = "tcp://8.8.8.8"),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = tempFolder.newFolder("rs3"),
            cacheDbFile = File(tempFolder.root, "cache3.db"),
            clashSecret = "secret",
            physicalDnsServers = listOf("10.0.0.1")
        )
        val root = JsonParser.parseString(configStr).asJsonObject
        val servers = root.getAsJsonObject("dns").getAsJsonArray("servers").map { it.asJsonObject }
        val directDns = servers.first { it.get("tag").asString == "direct-dns" }
        assertEquals("udp", directDns.get("type").asString)
        assertEquals("10.0.0.1", directDns.get("server").asString)
    }

    @Test
    fun routeUtilsKeepsTunSubnetAndPublicDnsRoutable() {
        val api33Excludes = RouteUtils.api33ExcludeIpv4Cidrs()
        assertFalse(api33Excludes.any { it.first == "172.19.0.0" && it.second == 30 })

        val pre33Includes = RouteUtils.apiPre33IncludeIpv4Cidrs()
        // 1.1.1.1 (1.0.0.0/8) and 8.8.8.8 (8.0.0.0/8) must be covered
        assertTrue(pre33Includes.any { (net, prefix) ->
            val ipLong = RouteUtils.ipv4ToLong("1.1.1.1")
            val netLong = RouteUtils.ipv4ToLong(net)
            val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            (ipLong and mask) == (netLong and mask)
        })
        assertTrue(pre33Includes.any { (net, prefix) ->
            val ipLong = RouteUtils.ipv4ToLong("8.8.8.8")
            val netLong = RouteUtils.ipv4ToLong(net)
            val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            (ipLong and mask) == (netLong and mask)
        })
    }

    @Test
    fun engineSettingsAllowInsecureTlsDefaultsToTrue() {
        assertTrue(EngineSettings().allowInsecureTls)
    }
}
