package com.modbox.vpn.data

import com.google.gson.Gson
import com.modbox.vpn.model.EngineSettings
import com.modbox.vpn.model.SplitTunnelConfig
import com.modbox.vpn.model.WebsiteRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class AppRepositoryTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun addLogRingBufferIsBoundedAndFastForBursts() {
        AppRepository.clearLogs()
        val startNs = System.nanoTime()
        for (i in 1..1000) {
            AppRepository.addLog("CORE", "Log line number $i")
        }
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0
        AppRepository.flushLogs()

        val logs = AppRepository.logs.value
        assertEquals(400, logs.size)
        assertEquals("Log line number 601", logs.first().message)
        assertEquals("Log line number 1000", logs.last().message)
        assertTrue("Expected burst addLog < 250ms, took ${elapsedMs}ms", elapsedMs < 250.0)
        AppRepository.clearLogs()
    }

    @Test
    fun sanitizeEngineSettingsNormalizesLanguageAndIgnoresRemovedWirelessAdbFields() {
        val legacyJson = """
            {
              "bypassLan": true,
              "allowWirelessDebugging": true,
              "keepWirelessDebuggingOn": true,
              "appLanguage": "AR"
            }
        """.trimIndent()
        val loaded = Gson().fromJson(legacyJson, EngineSettings::class.java)
        val sanitized = AppRepository.sanitizeEngineSettings(loaded)
        assertEquals("ar", sanitized.appLanguage)
        assertTrue(sanitized.bypassLan)

        val invalidLang = AppRepository.sanitizeEngineSettings(EngineSettings(appLanguage = "fr"))
        assertEquals("auto", invalidLang.appLanguage)
    }

    @Test
    fun engineSettingsDefaultAllowInsecureTlsIsTrue() {
        val defaults = EngineSettings()
        assertTrue(defaults.allowInsecureTls)
        val sanitized = AppRepository.sanitizeEngineSettings(defaults, hasAllowInsecureTls = false)
        assertTrue(sanitized.allowInsecureTls)
    }

    @Test
    fun splitTunnelDefaultWebsitesIsEmpty() {
        val config = SplitTunnelConfig()
        assertTrue(config.websites.isEmpty())
    }

    @Test
    fun migrateLegacyDefaultPornBypassRemovesDefaultRuleAndUnreferencedSrsOnce() {
        val baseDir = tempFolder.newFolder("app_files")
        val ruleSetsDir = File(baseDir, "rule_sets").apply { mkdirs() }
        val legacySrs = File(ruleSetsDir, "geosite-category-porn.srs").apply {
            writeBytes("SRS\u0001porn".toByteArray())
        }
        val otherSrs = File(ruleSetsDir, "geosite-youtube.srs").apply {
            writeBytes("SRS\u0001yt".toByteArray())
        }

        val legacyConfig = SplitTunnelConfig(
            mode = "global",
            websites = listOf(
                WebsiteRule(
                    id = "default-porn-bypass",
                    value = "geosite:category-porn",
                    matchType = "rule_set",
                    action = "direct",
                    enabled = true
                ),
                WebsiteRule(
                    id = "user-rule-1",
                    value = "youtube.com",
                    matchType = "domain_suffix",
                    action = "direct",
                    enabled = true
                )
            )
        )

        val migrated = AppRepository.migrateLegacyDefaultPornBypass(legacyConfig, baseDir, ruleSetsDir)
        assertEquals(listOf("user-rule-1"), migrated.websites.map { it.id })
        assertFalse(legacySrs.exists())
        assertTrue(otherSrs.exists())
        assertTrue(File(baseDir, ".migrated_no_default_porn").exists())

        val persisted = Gson().fromJson(File(baseDir, "split_tunnel.json").readText(Charsets.UTF_8), SplitTunnelConfig::class.java)
        assertEquals(listOf("user-rule-1"), persisted.websites.map { it.id })

        // Future user-added geosite:category-porn rule (new UUID) must NOT be deleted on subsequent launches
        val userAddedConfig = migrated.copy(
            websites = migrated.websites + WebsiteRule(
                id = "custom-user-uuid",
                value = "geosite:category-porn",
                matchType = "rule_set",
                action = "direct",
                enabled = true
            )
        )
        legacySrs.writeBytes("SRS\u0001user".toByteArray())
        val afterSecondRun = AppRepository.migrateLegacyDefaultPornBypass(userAddedConfig, baseDir, ruleSetsDir)
        assertEquals(listOf("user-rule-1", "custom-user-uuid"), afterSecondRun.websites.map { it.id })
        assertTrue(legacySrs.exists())
    }

    @Test
    fun migrateLegacyDefaultPornBypassKeepsSrsIfAnotherRuleReferencesIt() {
        val baseDir = tempFolder.newFolder("app_files_ref")
        val ruleSetsDir = File(baseDir, "rule_sets").apply { mkdirs() }
        val legacySrs = File(ruleSetsDir, "geosite-category-porn.srs").apply {
            writeBytes("SRS\u0001shared".toByteArray())
        }

        val configWithUserRef = SplitTunnelConfig(
            websites = listOf(
                WebsiteRule(
                    id = "default-porn-bypass",
                    value = "geosite:category-porn",
                    matchType = "rule_set",
                    action = "direct"
                ),
                WebsiteRule(
                    id = "user-custom-porn",
                    value = "geosite:category-porn",
                    matchType = "rule_set",
                    action = "block"
                )
            )
        )

        val migrated = AppRepository.migrateLegacyDefaultPornBypass(configWithUserRef, baseDir, ruleSetsDir)
        assertEquals(listOf("user-custom-porn"), migrated.websites.map { it.id })
        assertTrue(legacySrs.exists())
    }
}
