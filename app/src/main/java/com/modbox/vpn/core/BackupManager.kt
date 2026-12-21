package com.modbox.vpn.core

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.model.EngineSettings
import com.modbox.vpn.model.ProfilesStore
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.SplitTunnelConfig
import com.modbox.vpn.model.SubscriptionItem
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class RestoredBackup(
    val profilesStore: ProfilesStore,
    val splitTunnel: SplitTunnelConfig,
    val engineSettings: EngineSettings,
    val sourcePlatform: String,
    val sourceAppVersion: String
)

object BackupManager {
    const val BACKUP_FORMAT = "modbox-vpn-backup"
    const val SCHEMA_VERSION = 1

    private val gson: Gson = GsonBuilder().setPrettyPrinting().create()

    fun exportJson(
        profilesStore: ProfilesStore,
        splitTunnel: SplitTunnelConfig,
        engineSettings: EngineSettings,
        appVersion: String
    ): String {
        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        val data = JsonObject().apply {
            add("profiles", gson.toJsonTree(profilesStore.profiles))
            add("subscriptions", gson.toJsonTree(profilesStore.subscriptions))
            if (!profilesStore.selectedId.isNullOrBlank()) {
                addProperty("selected_profile_id", profilesStore.selectedId)
            }
            add("split_tunnel", gson.toJsonTree(splitTunnel))
            add("settings", gson.toJsonTree(engineSettings))
        }

        val envelope = JsonObject().apply {
            addProperty("format", BACKUP_FORMAT)
            addProperty("schema_version", SCHEMA_VERSION)
            addProperty("platform", "android")
            addProperty("app_version", appVersion)
            addProperty("exported_at", iso)
            add("data", data)
        }
        return gson.toJson(envelope)
    }

    fun parseAndValidate(json: String): Result<RestoredBackup> = runCatching {
        val rootEl = JsonParser.parseString(json)
        require(rootEl != null && rootEl.isJsonObject) { "Backup file is not a valid JSON object." }
        val root = rootEl.asJsonObject

        val format = root.get("format")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
        require(format == BACKUP_FORMAT) { "Unsupported backup format: '$format'." }

        val schemaVersion = root.get("schema_version")?.takeIf { it.isJsonPrimitive }?.asInt ?: 0
        require(schemaVersion >= 1) { "Missing or invalid schema_version." }

        val data = root.get("data")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: throw IllegalArgumentException("Missing 'data' object in backup.")

        val platform = root.get("platform")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty().ifBlank { "unknown" }
        val appVersion = root.get("app_version")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()

        val profiles = mutableListOf<ServerProfile>()
        data.get("profiles")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { el ->
            runCatching { gson.fromJson(el, ServerProfile::class.java) }.getOrNull()?.let { p ->
                if (p.name.isNotBlank() && p.server.isNotBlank()) profiles.add(p)
            }
        }

        val subscriptions = mutableListOf<SubscriptionItem>()
        data.get("subscriptions")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { el ->
            runCatching { gson.fromJson(el, SubscriptionItem::class.java) }.getOrNull()?.let { s ->
                if (s.url.isNotBlank()) subscriptions.add(s)
            }
        }

        val selectedId = data.get("selected_profile_id")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            ?.takeIf { id -> profiles.any { it.id == id } }
            ?: profiles.firstOrNull()?.id

        val splitTunnel = data.get("split_tunnel")?.takeIf { it.isJsonObject }?.let { el ->
            runCatching { gson.fromJson(el, SplitTunnelConfig::class.java) }.getOrNull()
        } ?: SplitTunnelConfig()

        val engineSettings = data.get("settings")?.takeIf { it.isJsonObject }?.let { el ->
            runCatching { gson.fromJson(el, EngineSettings::class.java) }.getOrNull()
        } ?: EngineSettings()

        RestoredBackup(
            profilesStore = ProfilesStore(
                selectedId = selectedId,
                profiles = profiles,
                subscriptions = subscriptions
            ),
            splitTunnel = splitTunnel,
            engineSettings = engineSettings,
            sourcePlatform = platform,
            sourceAppVersion = appVersion
        )
    }
}
