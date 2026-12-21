package com.modbox.vpn.model

import java.util.UUID

data class ServerProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val rawUri: String = "",
    val outboundJson: String,
    val subscriptionId: String? = null,
    val latencyMs: Int? = null,
    val addedAt: Long = System.currentTimeMillis()
)

data class SubscriptionItem(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val url: String,
    val updatedAt: Long = 0L,
    val profileCount: Int = 0
)

data class WebsiteRule(
    val id: String = UUID.randomUUID().toString(),
    val value: String,
    val matchType: String = "domain_suffix", // domain, domain_suffix, domain_keyword, ip_cidr, rule_set
    val action: String = "direct", // direct, proxy, block, mode, profile
    val enabled: Boolean = true,
    val targetProfileId: String? = null
)

data class SplitTunnelConfig(
    val mode: String = "global", // global, bypass, proxy_only
    val websites: List<WebsiteRule> = listOf(
        WebsiteRule(
            id = "default-porn-bypass",
            value = "geosite:category-porn",
            matchType = "rule_set",
            action = "direct",
            enabled = true
        )
    ),
    val appPackages: List<String> = emptyList()
)

data class EngineSettings(
    val blockQuicUdp443: Boolean = true,
    val blockIpv6: Boolean = true,
    val bypassLan: Boolean = true,
    val allowInsecureTls: Boolean = true,
    val killSwitch: Boolean = true,
    val dnsStrategy: String = "ipv4_only", // ipv4_only, prefer_ipv4, auto
    val remoteDns: String = "https://1.1.1.1/dns-query",
    val directDns: String = "auto",
    val tunMtu: Int = 1400,
    val mixedPort: Int = 12081,
    val clashApiPort: Int = 19090,
    val lanProxyEnabled: Boolean = false,
    val lanProxyPort: Int = 12082,
    val logLevel: String = "info",
    val theme: String = "obsidian-gold", // obsidian-gold, emerald-velvet, midnight-sapphire, crimson-ruby
    val appLanguage: String = "auto", // auto, en, ar
    val utlsFingerprintOverride: String = "", // "", edge, firefox, safari, ios, chrome, randomized, random
    val globalSpeedCapEnabled: Boolean = false,
    val globalDownRate: Double = 25.0,
    val globalUpRate: Double = 25.0,
    val globalSpeedUnit: String = "Mbps", // Mbps or MB/s
    val warpChainEnabled: Boolean = false,
    val warpProfileId: String = "",
    val warpCleanMode: String = "off", // off, google_ai, google_all
    val warpCleanTargetProfileId: String = "",
    val cleanLeakGuard: Boolean = true,
    val warpPreferIpv6: Boolean = true,
    val gamingUdpFastpath: String = "off", // off, 1hop, direct
    val protocolSniffer: Boolean = true,
    val sniffOverrideDestination: Boolean = false
)

data class FeatureModules(
    val splitTunnel: Boolean = true,
    val trafficGraph: Boolean = true,
    val liveLogs: Boolean = true,
    val autoUpdater: Boolean = true,
    val aiAssistant: Boolean = true
)

data class AiSettings(
    val endpointUrl: String = "",
    val apiFormat: String = "openai", // openai, anthropic, gemini
    val apiKey: String = "",
    val model: String = "",
    val customHeadersJson: String = "",
    val systemPrompt: String = "",
    val temperature: Double = 0.3,
    val maxTokens: Int = 2048,
    val routeViaVpn: Boolean = true
)

data class AiToolCallRecord(
    val name: String,
    val argumentsJson: String = "{}",
    val ok: Boolean = true,
    val summary: String = ""
)

data class AiChatMessage(
    val id: String = UUID.randomUUID().toString(),
    val role: String, // user, assistant, system
    val content: String,
    val toolCalls: List<AiToolCallRecord> = emptyList(),
    val timestamp: Long = System.currentTimeMillis()
)

data class AiChatStore(
    val messages: List<AiChatMessage> = emptyList()
)

data class UpdaterSettings(
    val autoCheck: Boolean = true,
    val autoUpdateRulesets: Boolean = true,
    val checkIntervalHours: Int = 24,
    val includePrerelease: Boolean = false,
    val appUpdateUrl: String = com.modbox.vpn.core.UpdaterManager.DEFAULT_APP_UPDATE_URL,
    val appRepo: String = com.modbox.vpn.core.UpdaterManager.DEFAULT_GITHUB_REPO,
    val lastCheckedAt: Long = 0L,
    val lastRulesetsUpdatedAt: Long = 0L,
    val lastCheckedAppVersionCode: Int = 0
)

data class UpdateCheckSummary(
    val checkedAt: Long = 0L,
    val coreCurrent: String = "1.14.4",
    val coreLatest: String = "",
    val coreUpdateAvailable: Boolean = false,
    val coreReleaseUrl: String = "",
    val coreDownloadUrl: String = "",
    val coreAssetName: String = "",
    val coreSource: String = "Bundled",
    val usqueCurrent: String = "4.2.1",
    val usqueLatest: String = "",
    val usqueUpdateAvailable: Boolean = false,
    val usqueDownloadUrl: String = "",
    val usqueSource: String = "Bundled",
    val tunnelCurrent: String = "2.21.0",
    val tunnelLatest: String = "",
    val tunnelUpdateAvailable: Boolean = false,
    val appLatest: String = "",
    val appLatestVersionCode: Int = 0,
    val appUpdateAvailable: Boolean = false,
    val appDownloadUrl: String = "",
    val appSha256: String = "",
    val appNotes: String = "",
    val rulesetsCount: Int = 0,
    val rulesetFiles: List<String> = emptyList(),
    val errors: List<String> = emptyList()
)

enum class ConnectionPhase {
    DISCONNECTED, CONNECTING, CONNECTED, ERROR
}

data class VpnState(
    val phase: ConnectionPhase = ConnectionPhase.DISCONNECTED,
    val activeProfileId: String? = null,
    val activeProfileName: String = "",
    val connectedSince: Long = 0L,
    val upSpeedBps: Long = 0L,
    val downSpeedBps: Long = 0L,
    val totalUpBytes: Long = 0L,
    val totalDownBytes: Long = 0L,
    val errorMessage: String? = null,
    val coreVersion: String = "sing-box 1.14.4"
)

data class TrafficSample(
    val upBps: Long,
    val downBps: Long
)

data class LogEntry(
    val timestamp: Long = System.currentTimeMillis(),
    val source: String,
    val message: String
)

data class ProfilesStore(
    val selectedId: String? = null,
    val profiles: List<ServerProfile> = emptyList(),
    val subscriptions: List<SubscriptionItem> = emptyList()
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystem: Boolean
)

data class WifiBypassConfig(
    val enabled: Boolean = false,
    val bypassSsids: List<String> = emptyList(),
    val autoReconnect: Boolean = true
)

data class ServicePreset(
    val id: String,
    val name: String,
    val name_ar: String = "",
    val icon: String = "🌐",
    val category: String = "general",
    val default_action: String = "proxy",
    val windows_processes: List<String> = emptyList(),
    val android_packages: List<String> = emptyList(),
    val domains: List<String> = emptyList(),
    val ip_cidrs: List<String> = emptyList()
)

data class PresetsPayload(
    val schema_version: Int = 1,
    val version: Int = 1,
    val updated_at: String = "",
    val presets: List<ServicePreset> = emptyList()
)

data class IpQualityChecks(
    val google_captcha: String = "error",
    val chatgpt: String = "error",
    val netflix: String = "error",
    val youtube: String = "error"
)

data class IpQualityReport(
    val ok: Boolean = false,
    val ip: String = "",
    val country: String = "",
    val country_code: String = "",
    val asn: String = "",
    val org: String = "",
    val ip_type: String = "unknown",
    val risk_score: Int = 0,
    val risk_level: String = "low",
    val source: String = "fallback",
    val checks: IpQualityChecks = IpQualityChecks(),
    val error: String? = null
)
