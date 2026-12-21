package com.modbox.vpn.core

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.modbox.vpn.model.PresetsPayload
import com.modbox.vpn.model.ServicePreset
import com.modbox.vpn.model.SplitTunnelConfig
import com.modbox.vpn.model.WebsiteRule
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

object PresetsRepository {
    const val DEFAULT_PRESETS_URL = "https://elhadary.cfd/api/presets.json"
    private const val CACHE_FILENAME = "presets_cache.json"
    private const val ETAG_FILENAME = "presets_etag.txt"
    private const val TIMEOUT_MS = 5000

    private val gson: Gson = GsonBuilder().setPrettyPrinting().create()

    fun bundledDefaults(): PresetsPayload = PresetsPayload(
        schema_version = 1,
        version = 1,
        updated_at = "2026-12-21T18:00:00Z",
        presets = listOf(
            ServicePreset(
                id = "youtube",
                name = "YouTube",
                name_ar = "يوتيوب",
                icon = "▶️",
                category = "streaming",
                default_action = "proxy",
                android_packages = listOf("com.google.android.youtube"),
                domains = listOf("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be")
            ),
            ServicePreset(
                id = "discord",
                name = "Discord",
                name_ar = "ديسكورد",
                icon = "💬",
                category = "communication",
                default_action = "proxy",
                android_packages = listOf("com.discord"),
                domains = listOf("discord.com", "discord.gg", "discordapp.com", "discordapp.net")
            ),
            ServicePreset(
                id = "openai",
                name = "ChatGPT / OpenAI",
                name_ar = "شات جي بي تي",
                icon = "🤖",
                category = "ai",
                default_action = "proxy",
                android_packages = listOf("com.openai.chatgpt"),
                domains = listOf("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")
            ),
            ServicePreset(
                id = "egyptian_banks",
                name = "Egyptian Banks",
                name_ar = "البنوك المصرية",
                icon = "🏦",
                category = "banking",
                default_action = "direct",
                domains = listOf("nbe.com.eg", "banquemisr.com", "cibeg.com", "instapay.eg")
            ),
            ServicePreset(
                id = "gaming",
                name = "Gaming",
                name_ar = "الألعاب",
                icon = "🎮",
                category = "gaming",
                default_action = "direct",
                domains = listOf("steampowered.com", "steamcommunity.com", "epicgames.com", "riotgames.com")
            ),
            ServicePreset(
                id = "netflix",
                name = "Netflix",
                name_ar = "نتفليكس",
                icon = "🎬",
                category = "streaming",
                default_action = "proxy",
                android_packages = listOf("com.netflix.mediaclient"),
                domains = listOf("netflix.com", "nflxvideo.net", "nflximg.net")
            ),
            ServicePreset(
                id = "telegram",
                name = "Telegram",
                name_ar = "تيليجرام",
                icon = "✈️",
                category = "communication",
                default_action = "proxy",
                android_packages = listOf("org.telegram.messenger"),
                domains = listOf("telegram.org", "t.me", "tdesktop.com")
            )
        )
    )

    fun parsePayload(json: String): PresetsPayload? {
        return runCatching {
            val parsed = gson.fromJson(json, PresetsPayload::class.java)
            if (parsed != null && parsed.presets.isNotEmpty()) parsed else null
        }.getOrNull()
    }

    fun loadCachedOrDefault(filesDir: File?): PresetsPayload {
        if (filesDir != null) {
            val file = File(filesDir, CACHE_FILENAME)
            if (file.exists()) {
                val cached = runCatching { parsePayload(file.readText(Charsets.UTF_8)) }.getOrNull()
                if (cached != null) return cached
            }
        }
        return bundledDefaults()
    }

    suspend fun fetchRemote(filesDir: File?, url: String = DEFAULT_PRESETS_URL): Result<PresetsPayload> =
        withContext(Dispatchers.IO) {
            runCatching {
                val etagFile = filesDir?.let { File(it, ETAG_FILENAME) }
                val savedEtag = etagFile?.takeIf { it.exists() }?.readText(Charsets.UTF_8)?.trim().orEmpty()

                val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = TIMEOUT_MS
                    readTimeout = TIMEOUT_MS
                    setRequestProperty("Accept", "application/json")
                    if (savedEtag.isNotEmpty()) {
                        setRequestProperty("If-None-Match", savedEtag)
                    }
                }
                try {
                    val code = conn.responseCode
                    if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                        return@runCatching loadCachedOrDefault(filesDir)
                    }
                    if (code !in 200..299) {
                        throw IllegalStateException("HTTP $code fetching presets")
                    }
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    val parsed = parsePayload(body) ?: throw IllegalStateException("Invalid presets payload")
                    if (filesDir != null) {
                        val tmp = File(filesDir, "$CACHE_FILENAME.tmp")
                        val dst = File(filesDir, CACHE_FILENAME)
                        tmp.writeText(body, Charsets.UTF_8)
                        if (!tmp.renameTo(dst)) {
                            dst.writeText(body, Charsets.UTF_8)
                            tmp.delete()
                        }
                        conn.getHeaderField("ETag")?.trim()?.takeIf { it.isNotEmpty() }?.let { etag ->
                            etagFile?.writeText(etag, Charsets.UTF_8)
                        }
                    }
                    parsed
                } finally {
                    conn.disconnect()
                }
            }
        }

    fun presetRuleIdPrefix(presetId: String): String = "preset:${presetId.trim()}:"

    fun isPresetActive(preset: ServicePreset, splitConfig: SplitTunnelConfig): Boolean {
        val prefix = presetRuleIdPrefix(preset.id)
        val hasTaggedRule = splitConfig.websites.any { it.id.startsWith(prefix) && it.enabled }
        if (hasTaggedRule) return true
        if (preset.domains.isNotEmpty()) {
            val existingDomains = splitConfig.websites
                .filter { it.enabled }
                .map { it.value.trim().lowercase() }
                .toSet()
            if (preset.domains.all { it.trim().lowercase() in existingDomains }) return true
        }
        return false
    }

    fun togglePreset(preset: ServicePreset, enable: Boolean, splitConfig: SplitTunnelConfig): SplitTunnelConfig {
        val prefix = presetRuleIdPrefix(preset.id)
        val action = preset.default_action.trim().lowercase().takeIf { it in setOf("direct", "proxy", "block") } ?: "proxy"
        val cleanedWebsites = splitConfig.websites.filterNot { it.id.startsWith(prefix) }
        val updatedWebsites = if (enable) {
            val domainRules = preset.domains.mapNotNull { d ->
                val clean = d.trim().lowercase()
                if (clean.isEmpty()) null else WebsiteRule(
                    id = "${prefix}dom:$clean",
                    value = clean,
                    matchType = "domain_suffix",
                    action = action,
                    enabled = true
                )
            }
            val cidrRules = preset.ip_cidrs.mapNotNull { c ->
                val clean = c.trim()
                if (clean.isEmpty()) null else WebsiteRule(
                    id = "${prefix}cidr:$clean",
                    value = clean,
                    matchType = "ip_cidr",
                    action = action,
                    enabled = true
                )
            }
            cleanedWebsites + domainRules + cidrRules
        } else {
            cleanedWebsites
        }
        return splitConfig.copy(websites = updatedWebsites)
    }
}
