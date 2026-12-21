package com.modbox.vpn.core

import com.google.gson.Gson
import com.google.gson.JsonParser
import com.modbox.vpn.model.EngineSettings
import com.modbox.vpn.model.ProfilesStore
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.SplitTunnelConfig
import com.modbox.vpn.model.SubscriptionItem
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class V138FeaturesTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun sampleProfile(): ServerProfile = ServerProfile(
        id = "p1",
        name = "Frankfurt VLESS",
        protocol = "vless",
        server = "207.244.199.55",
        port = 443,
        outboundJson = """{"type":"vless","server":"207.244.199.55","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}"""
    )

    @Test
    fun configBuilder_protocolSniffer_respectsToggleAndNeverEmitsFakeIp() {
        val profile = sampleProfile()

        val rsDir = tempFolder.newFolder("rs_v138")
        val cacheDb = File(tempFolder.root, "cache_v138.db")

        val defaultJson = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = EngineSettings(protocolSniffer = true, sniffOverrideDestination = false),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = rsDir,
            cacheDbFile = cacheDb,
            clashSecret = "test"
        )
        assertFalse("fakeip must never be emitted", defaultJson.contains("fakeip", ignoreCase = true))
        val defaultRules = JsonParser.parseString(defaultJson).asJsonObject
            .getAsJsonObject("route").getAsJsonArray("rules")
        val sniffRule = defaultRules.firstOrNull { it.asJsonObject.get("action")?.asString == "sniff" }?.asJsonObject
        assertNotNull(sniffRule)
        assertFalse(sniffRule!!.has("override_destination"))

        val overrideJson = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = EngineSettings(protocolSniffer = true, sniffOverrideDestination = true),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = rsDir,
            cacheDbFile = cacheDb,
            clashSecret = "test"
        )
        val overrideRules = JsonParser.parseString(overrideJson).asJsonObject
            .getAsJsonObject("route").getAsJsonArray("rules")
        val sniffOverride = overrideRules.firstOrNull { it.asJsonObject.get("action")?.asString == "sniff" }?.asJsonObject
        assertNotNull(sniffOverride)
        assertTrue(sniffOverride!!.get("override_destination").asBoolean)

        val disabledJson = ConfigBuilder.buildConfigJson(
            profile = profile,
            engine = EngineSettings(protocolSniffer = false),
            splitTunnel = SplitTunnelConfig(),
            ruleSetsDir = rsDir,
            cacheDbFile = cacheDb,
            clashSecret = "test"
        )
        val disabledRules = JsonParser.parseString(disabledJson).asJsonObject
            .getAsJsonObject("route").getAsJsonArray("rules")
        assertNull(disabledRules.firstOrNull { it.asJsonObject.get("action")?.asString == "sniff" })
    }

    @Test
    fun ipQualityChecker_parsesIpApiIsAndIpLocateIo() {
        val ipApiSample = """
            {
              "ip": "207.244.199.55",
              "is_datacenter": true,
              "is_vpn": false,
              "is_proxy": false,
              "location": {"country": "Germany", "country_code": "DE"},
              "asn": {"asn": "212238", "org": "Datacamp Limited"},
              "company": {"name": "Datacamp", "type": "hosting"}
            }
        """.trimIndent()
        val report1 = IpQualityChecker.parseIpApiIs(ipApiSample)
        assertTrue(report1.ok)
        assertEquals("207.244.199.55", report1.ip)
        assertEquals("Germany", report1.country)
        assertEquals("DE", report1.country_code)
        assertEquals("AS212238", report1.asn)
        assertEquals("datacenter", report1.ip_type)
        assertEquals("medium", report1.risk_level)

        val ipLocateSample = """
            {
              "ip": "1.1.1.1",
              "country": "Australia",
              "country_code": "AU",
              "asn": {"asn": "AS13335", "name": "Cloudflare"},
              "privacy": {"is_hosting": false, "is_vpn": false, "is_proxy": false}
            }
        """.trimIndent()
        val report2 = IpQualityChecker.parseIpLocateIo(ipLocateSample)
        assertTrue(report2.ok)
        assertEquals("1.1.1.1", report2.ip)
        assertEquals("residential", report2.ip_type)
        assertEquals("low", report2.risk_level)
    }

    @Test
    fun presetsRepository_togglesRulesCleanly() {
        val defaults = PresetsRepository.bundledDefaults()
        assertTrue(defaults.presets.isEmpty())

        val parsedEmpty = PresetsRepository.parsePayload("""{"schema_version":1,"version":2,"updated_at":"2026-12-21T18:00:00Z","presets":[]}""")
        assertNotNull(parsedEmpty)
        assertTrue(parsedEmpty!!.presets.isEmpty())

        val yt = com.modbox.vpn.model.ServicePreset(
            id = "youtube",
            name = "YouTube",
            name_ar = "يوتيوب",
            icon = "▶",
            category = "streaming",
            default_action = "proxy",
            android_packages = listOf("com.google.android.youtube"),
            domains = listOf("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be")
        )

        val initial = SplitTunnelConfig(websites = emptyList())
        assertFalse(PresetsRepository.isPresetActive(yt, initial))

        val enabled = PresetsRepository.togglePreset(yt, true, initial)
        assertTrue(PresetsRepository.isPresetActive(yt, enabled))
        assertEquals(yt.domains.size, enabled.websites.size)

        val disabled = PresetsRepository.togglePreset(yt, false, enabled)
        assertFalse(PresetsRepository.isPresetActive(yt, disabled))
        assertTrue(disabled.websites.isEmpty())
    }

    @Test
    fun backupManager_roundtripAndValidation() {
        val store = ProfilesStore(
            selectedId = "p1",
            profiles = listOf(sampleProfile()),
            subscriptions = listOf(SubscriptionItem(id = "s1", name = "Main", url = "https://example.com/sub"))
        )
        val eng = EngineSettings(protocolSniffer = false, sniffOverrideDestination = true)

        val exported = BackupManager.exportJson(store, SplitTunnelConfig(), eng, "1.3.10")
        assertFalse(exported.contains("wifi_rules"))
        val restored = BackupManager.parseAndValidate(exported).getOrThrow()
        assertEquals("android", restored.sourcePlatform)
        assertEquals("1.3.10", restored.sourceAppVersion)
        assertEquals(1, restored.profilesStore.profiles.size)
        assertEquals("p1", restored.profilesStore.selectedId)
        assertFalse(restored.engineSettings.protocolSniffer)
        assertTrue(restored.engineSettings.sniffOverrideDestination)

        // Legacy backups & EngineSettings JSON containing removed wifi_rules / wifi_bypass keys must be ignored cleanly
        val legacyBackupJson = """
            {
              "format": "modbox-vpn-backup",
              "schema_version": 1,
              "platform": "android",
              "app_version": "1.3.9",
              "data": {
                "profiles": [],
                "subscriptions": [],
                "wifi_rules": {"enabled": true, "bypassSsids": ["HomeWiFi"], "autoReconnect": true},
                "settings": {
                  "tunMtu": 1380,
                  "wifi_bypass": {"enabled": true, "bypassSsids": ["Office"]},
                  "allowInsecureTls": true
                }
              }
            }
        """.trimIndent()
        val legacyRestored = BackupManager.parseAndValidate(legacyBackupJson).getOrThrow()
        assertEquals("1.3.9", legacyRestored.sourceAppVersion)
        assertEquals(1380, legacyRestored.engineSettings.tunMtu)
        assertTrue(legacyRestored.engineSettings.allowInsecureTls)

        val legacyEngine = Gson().fromJson(
            """{"tunMtu": 1360, "wifi_bypass": {"enabled": true, "bypassSsids": ["Home"]}}""",
            EngineSettings::class.java
        )
        assertEquals(1360, legacyEngine.tunMtu)

        val invalid = BackupManager.parseAndValidate("""{"format":"wrong","schema_version":1,"data":{}}""")
        assertTrue(invalid.isFailure)
    }
}
