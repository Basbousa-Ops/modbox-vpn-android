package com.modbox.vpn.core

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.EngineSettings
import com.modbox.vpn.model.ServerProfile
import com.modbox.vpn.model.SplitTunnelConfig
import com.modbox.vpn.model.WebsiteRule
import java.io.File
import java.net.URI
import java.security.MessageDigest

object ConfigBuilder {
    private const val MAX_CHAIN_DEPTH = 3
    private const val CHAIN_HOP_PRIMARY_TAG = "chain-hop-primary"

    val WARP_CLEAN_GOOGLE_AI_DOMAINS: List<String> = listOf(
        "gemini.google.com",
        "bard.google.com",
        "aistudio.google.com",
        "makersuite.google.com",
        "notebooklm.google.com",
        "labs.google",
        "deepmind.google",
        "antigravity.google",
        "ai.google",
        "ai.google.dev",
        "jules.google",
        "jules.google.com",
        "opal.google",
        "mariner.google",
        "flow.google",
        "idx.google.com",
        "generativelanguage.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.sandbox.googleapis.com",
        "autopush-cloudcode-pa.sandbox.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "aisandbox-pa.googleapis.com",
        "proactivebackend-pa.googleapis.com",
        "waa-pa.clients6.google.com",
        "clients6.google.com",
        "play.google.com",
        "accounts.google.com",
        "myaccount.google.com",
        "ogs.google.com"
    )

    val WARP_CLEAN_GOOGLE_ALL_SUFFIXES: List<String> = listOf(
        "google",
        "goog",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "google.dev",
        "google.ai",
        "g.co",
        "withgoogle.com",
        "youtube.com",
        "googlevideo.com",
        "youtu.be",
        "ytimg.com",
        "ggpht.com",
        "gvt1.com",
        "gvt2.com",
        "gvt3.com",
        "1e100.net",
        "gmail.com",
        "googlemail.com",
        "googlesource.com",
        "android.com",
        "chrome.com",
        "chromium.org",
        "firebaseio.com",
        "firebaseapp.com",
        "web.dev",
        "google.co.uk",
        "google.de",
        "google.com.eg",
        "google.ca",
        "google.fr",
        "recaptcha.net",
        "googleadservices.com",
        "googletagmanager.com",
        "google-analytics.com",
        "doubleclick.net",
        "kaggle.com",
        "tensorflow.org"
    )

    private val gson = GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create()
    private val LAN_CIDRS = listOf(
        "127.0.0.0/8",
        "10.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32"
    )

    data class ChainSummary(
        val globalWarpProfile: ServerProfile?,
        val wireguardOverSshWarnings: List<String>
    )

    private val LITERAL_FALLBACK_DNS = listOf("1.1.1.1", "9.9.9.9", "8.8.8.8")

    private fun isIpLiteral(host: String): Boolean {
        val cleaned = host.trim().trim('[', ']')
        if (cleaned.isEmpty()) return false
        if (cleaned.all { it.isDigit() || it == '.' }) {
            val parts = cleaned.split('.')
            return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
        }
        return cleaned.contains(':')
    }

    private fun isIpv4Literal(host: String): Boolean {
        val cleaned = host.trim().trim('[', ']')
        val parts = cleaned.split('.')
        return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }

    private fun parseDnsServer(
        rawInput: String,
        tag: String,
        detour: String? = null,
        defaultType: String = "udp",
        domainResolver: String? = null,
        fallbackLiteral: String = "1.1.1.1"
    ): JsonObject {
        val safeDefaultType = if (defaultType in setOf("local", "dhcp")) "udp" else defaultType
        val rawTrimmed = rawInput.trim()
        val raw = if (
            rawTrimmed.isEmpty() ||
            rawTrimmed.equals("auto", ignoreCase = true) ||
            rawTrimmed.equals("system", ignoreCase = true) ||
            rawTrimmed.equals("local", ignoreCase = true) ||
            rawTrimmed.equals("dhcp", ignoreCase = true)
        ) {
            fallbackLiteral
        } else {
            rawTrimmed
        }
        val entry = JsonObject().apply { addProperty("tag", tag) }
        if (raw.contains("://")) {
            val uri = URI(raw)
            val scheme = (uri.scheme ?: safeDefaultType).lowercase()
            val host = uri.host?.takeIf { it.isNotBlank() } ?: fallbackLiteral
            val port = uri.port
            when (scheme) {
                "https", "h3" -> {
                    entry.addProperty("type", scheme)
                    entry.addProperty("server", host)
                    entry.addProperty("path", uri.path?.takeIf { it.isNotBlank() } ?: "/dns-query")
                    if (port > 0 && port != 443) entry.addProperty("server_port", port)
                }
                "tls", "quic" -> {
                    entry.addProperty("type", scheme)
                    entry.addProperty("server", host)
                    if (port > 0 && port != 853) entry.addProperty("server_port", port)
                }
                "tcp", "udp" -> {
                    entry.addProperty("type", scheme)
                    entry.addProperty("server", host)
                    if (port > 0 && port != 53) entry.addProperty("server_port", port)
                }
                "local", "dhcp" -> {
                    // Never emit local/dhcp sing-box DNS types (unsupported with CGO=disabled on Android)
                    entry.addProperty("type", "udp")
                    entry.addProperty("server", fallbackLiteral)
                }
                else -> {
                    entry.addProperty("type", safeDefaultType)
                    entry.addProperty("server", host)
                }
            }
        } else {
            entry.addProperty("type", safeDefaultType)
            entry.addProperty("server", raw.trim('[', ']'))
        }
        if (!detour.isNullOrBlank()) entry.addProperty("detour", detour)
        val srv = entry.get("server")?.asString ?: ""
        if (!isIpLiteral(srv) && !domainResolver.isNullOrBlank() && tag != domainResolver) {
            entry.addProperty("domain_resolver", domainResolver)
        }
        return entry
    }

    fun ruleSetTagAndUrl(value: String): Pair<String, String>? {
        val low = value.trim().lowercase()
        return when {
            low.startsWith("geosite:") -> {
                val name = low.substringAfter(':').trim()
                if (name.isEmpty()) null else "geosite-$name" to "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-$name.srs"
            }
            low.startsWith("geoip:") -> {
                val name = low.substringAfter(':').trim()
                if (name.isEmpty()) null else "geoip-$name" to "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-$name.srs"
            }
            low.startsWith("geosite-") -> {
                val tag = low.removeSuffix(".srs")
                tag to "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/$tag.srs"
            }
            low.startsWith("geoip-") -> {
                val tag = low.removeSuffix(".srs")
                tag to "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/$tag.srs"
            }
            else -> null
        }
    }

    private data class GroupedMatch(
        val domains: MutableList<String> = mutableListOf(),
        val suffixes: MutableList<String> = mutableListOf(),
        val keywords: MutableList<String> = mutableListOf(),
        val ipCidrs: MutableList<String> = mutableListOf(),
        val ruleSets: MutableList<String> = mutableListOf()
    )

    private fun groupWebsites(rules: List<WebsiteRule>): GroupedMatch {
        val g = GroupedMatch()
        for (r in rules) {
            if (!r.enabled) continue
            val v = r.value.trim()
            if (v.isEmpty()) continue
            val low = v.lowercase()
            if (r.matchType == "rule_set" || low.startsWith("geosite:") || low.startsWith("geoip:")) {
                val rs = ruleSetTagAndUrl(v)
                if (rs != null && rs.first !in g.ruleSets) g.ruleSets.add(rs.first)
            } else if (r.matchType == "ip_cidr" || isIpLiteral(v.substringBefore('/'))) {
                val cidr = if (v.contains('/')) v else if (v.contains(':')) "$v/128" else "$v/32"
                if (cidr !in g.ipCidrs) g.ipCidrs.add(cidr)
            } else {
                val clean = low.trimStart('.')
                when (r.matchType) {
                    "domain" -> if (clean !in g.domains) g.domains.add(clean)
                    "domain_keyword" -> if (clean !in g.keywords) g.keywords.add(clean)
                    else -> if (clean !in g.suffixes) g.suffixes.add(clean)
                }
            }
        }
        return g
    }

    private fun toJsonArray(items: List<String>): JsonArray = JsonArray().apply { items.forEach { add(it) } }

    private fun emitRouteRules(websites: List<WebsiteRule>, outbound: String? = null, action: String? = null): List<JsonObject> {
        val g = groupWebsites(websites)
        val out = mutableListOf<JsonObject>()
        if (g.domains.isNotEmpty() || g.suffixes.isNotEmpty() || g.keywords.isNotEmpty()) {
            out.add(JsonObject().apply {
                if (g.domains.isNotEmpty()) add("domain", toJsonArray(g.domains))
                if (g.suffixes.isNotEmpty()) add("domain_suffix", toJsonArray(g.suffixes))
                if (g.keywords.isNotEmpty()) add("domain_keyword", toJsonArray(g.keywords))
                if (action != null) addProperty("action", action) else if (outbound != null) addProperty("outbound", outbound)
            })
        }
        if (g.ipCidrs.isNotEmpty()) {
            out.add(JsonObject().apply {
                add("ip_cidr", toJsonArray(g.ipCidrs))
                if (action != null) addProperty("action", action) else if (outbound != null) addProperty("outbound", outbound)
            })
        }
        if (g.ruleSets.isNotEmpty()) {
            out.add(JsonObject().apply {
                add("rule_set", toJsonArray(g.ruleSets))
                if (action != null) addProperty("action", action) else if (outbound != null) addProperty("outbound", outbound)
            })
        }
        return out
    }

    private fun emitDnsRules(websites: List<WebsiteRule>, serverTag: String): List<JsonObject> {
        val g = groupWebsites(websites)
        val out = mutableListOf<JsonObject>()
        if (g.domains.isNotEmpty() || g.suffixes.isNotEmpty() || g.keywords.isNotEmpty()) {
            out.add(JsonObject().apply {
                if (g.domains.isNotEmpty()) add("domain", toJsonArray(g.domains))
                if (g.suffixes.isNotEmpty()) add("domain_suffix", toJsonArray(g.suffixes))
                if (g.keywords.isNotEmpty()) add("domain_keyword", toJsonArray(g.keywords))
                addProperty("server", serverTag)
            })
        }
        val geosites = g.ruleSets.filter { it.startsWith("geosite-") }
        if (geosites.isNotEmpty()) {
            out.add(JsonObject().apply {
                add("rule_set", toJsonArray(geosites))
                addProperty("server", serverTag)
            })
        }
        return out
    }

    private fun applyTlsEnginePolicies(tlsObj: JsonObject, serverHost: String, engine: EngineSettings) {
        if (tlsObj.get("enabled")?.takeIf { it.isJsonPrimitive }?.asBoolean != true) return
        val isReality = tlsObj.get("reality")?.takeIf { it.isJsonObject }?.asJsonObject
            ?.get("enabled")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
        if (!isReality) {
            if (engine.allowInsecureTls) {
                tlsObj.addProperty("insecure", true)
            } else if (!tlsObj.has("insecure")) {
                val sni = tlsObj.get("server_name")?.asString?.lowercase()?.trim('.') ?: ""
                val srv = serverHost.lowercase().trim('.')
                if (sni.isNotEmpty() && srv.isNotEmpty() && sni != srv) {
                    tlsObj.addProperty("insecure", true)
                }
            }
        }

        // Sanitize existing uTLS fingerprint (prevents Go nil ecdheKey crash on fp=android with REALITY)
        val existingUtls = tlsObj.get("utls")?.takeIf { it.isJsonObject }?.asJsonObject
        if (existingUtls != null) {
            val rawExisting = existingUtls.get("fingerprint")?.takeIf { it.isJsonPrimitive }?.asString
            val safeExisting = UriParser.sanitizeFingerprint(rawExisting, isReality)
            if (safeExisting.isNotBlank()) {
                existingUtls.addProperty("fingerprint", safeExisting)
            }
        } else if (isReality) {
            tlsObj.add("utls", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("fingerprint", "chrome")
            })
        }

        val fpOverrideRaw = engine.utlsFingerprintOverride.trim().lowercase()
        if (fpOverrideRaw.isNotEmpty()) {
            val safeOverride = UriParser.sanitizeFingerprint(fpOverrideRaw, isReality)
            tlsObj.add("utls", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("fingerprint", safeOverride)
            })
        }
    }

    internal fun sanitizeProfileSuffix(profileId: String): String {
        val trimmed = profileId.trim()
        val safe = trimmed.replace(Regex("[^a-zA-Z0-9_-]"), "_").trim('_', '-')
        val needsHash = safe.isEmpty() || safe != trimmed || safe.length > 36
        if (!needsHash) return safe
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(trimmed.toByteArray(Charsets.UTF_8))
            .take(4)
            .joinToString("") { "%02x".format(it) }
        val prefix = safe.take(24).ifEmpty { "cfg" }
        return "${prefix}_$digest"
    }

    fun splitOutboundTag(profileId: String): String =
        "split-out-${sanitizeProfileSuffix(profileId)}"

    fun chainHopTag(profileId: String): String =
        "chain-hop-${sanitizeProfileSuffix(profileId)}"

    private fun isProfileWebsiteAction(rule: WebsiteRule): Boolean {
        val act = rule.action.trim()
        return act.equals("profile", ignoreCase = true) || act.startsWith("profile:", ignoreCase = true)
    }

    private fun resolveWebsiteTargetProfileId(rule: WebsiteRule): String? {
        val act = rule.action.trim()
        if (act.startsWith("profile:", ignoreCase = true)) {
            return act.substringAfter(':').trim().takeIf { it.isNotEmpty() }
        }
        if (act.equals("profile", ignoreCase = true)) {
            return rule.targetProfileId?.trim()?.takeIf { it.isNotEmpty() }
        }
        return null
    }

    private fun isSshProfile(profile: ServerProfile): Boolean {
        if (profile.protocol.equals("ssh", ignoreCase = true)) return true
        return try {
            JsonParser.parseString(profile.outboundJson).asJsonObject
                .get("type")?.takeIf { it.isJsonPrimitive }?.asString?.equals("ssh", ignoreCase = true) == true
        } catch (_: Exception) {
            false
        }
    }

    private fun isWireguardProfile(profile: ServerProfile): Boolean {
        if (profile.protocol.equals("wireguard", ignoreCase = true)) return true
        return try {
            JsonParser.parseString(profile.outboundJson).asJsonObject
                .get("type")?.takeIf { it.isJsonPrimitive }?.asString?.equals("wireguard", ignoreCase = true) == true
        } catch (_: Exception) {
            false
        }
    }

    internal fun resolveGlobalWarpProfile(
        primaryProfile: ServerProfile,
        engine: EngineSettings,
        allProfiles: List<ServerProfile>
    ): ServerProfile? = null

    fun extractReferencedSplitProfileIds(
        splitTunnel: SplitTunnelConfig,
        primaryProfileId: String? = null
    ): List<String> {
        val primary = primaryProfileId?.trim()?.takeIf { it.isNotEmpty() }
        val ids = LinkedHashSet<String>()
        for (w in splitTunnel.websites) {
            if (!w.enabled || w.value.isBlank()) continue
            val targetId = resolveWebsiteTargetProfileId(w) ?: continue
            if (primary != null && targetId == primary) continue
            ids.add(targetId)
        }
        return ids.toList()
    }

    /**
     * Collects ALL extra profile IDs needed across Global WARP Chain, Split-Tunnel targets,
     * and recursive `_chain.detour_profile_id` hops (up to depth 3 with cycle detection).
     * Excludes [primaryProfile].id since the primary profile is always handled separately.
     */
    fun extractAllNeededProfileIds(
        primaryProfile: ServerProfile,
        engine: EngineSettings,
        splitTunnel: SplitTunnelConfig,
        allProfiles: List<ServerProfile>
    ): List<String> {
        val profilesById = LinkedHashMap<String, ServerProfile>()
        profilesById[primaryProfile.id] = primaryProfile
        for (p in allProfiles) {
            if (p.id.isNotBlank() && !profilesById.containsKey(p.id)) {
                profilesById[p.id] = p
            }
        }

        val globalWarp = resolveGlobalWarpProfile(primaryProfile, engine, profilesById.values.toList())
        val needed = LinkedHashSet<String>()

        fun walkChain(startProfile: ServerProfile, visiting: MutableSet<String>, depth: Int) {
            if (depth >= MAX_CHAIN_DEPTH) return
            val detourId = AppRepository.extractDetourProfileId(startProfile)
            if (detourId.isEmpty() || detourId == WarpGenerator.ACTIVE_DETOUR_ID || detourId == primaryProfile.id) {
                return
            }
            if (detourId in visiting) return
            val hop = profilesById[detourId] ?: return
            needed.add(hop.id)
            if (globalWarp != null && hop.id == globalWarp.id) {
                // Under Global WARP Chain, globalWarp already detours to chain-hop-primary
                return
            }
            visiting.add(hop.id)
            walkChain(hop, visiting, depth + 1)
            visiting.remove(hop.id)
        }

        // 1. Primary profile's own chain hops
        walkChain(primaryProfile, mutableSetOf(primaryProfile.id), depth = 0)

        // 2. Global WARP profile
        if (globalWarp != null) {
            needed.add(globalWarp.id)
        }

        // 3. Split-tunnel target profiles + their recursive chain hops
        val splitIds = extractReferencedSplitProfileIds(splitTunnel, primaryProfile.id)
        for (sid in splitIds) {
            if (globalWarp != null && sid == globalWarp.id) {
                needed.add(sid)
                continue
            }
            val target = profilesById[sid] ?: continue
            needed.add(target.id)
            walkChain(target, mutableSetOf(primaryProfile.id, target.id), depth = 0)
        }

        // 4. Dedicated Clean-Exit Guard Google/Antigravity target profile + its recursive chain hops
        val cleanMode = engine.warpCleanMode.trim().lowercase()
        val cleanTargetId = engine.warpCleanTargetProfileId.trim()
        val activeExitId = globalWarp?.id ?: primaryProfile.id
        if (cleanMode in setOf("google_ai", "google_all") && cleanTargetId.isNotEmpty() && cleanTargetId != activeExitId) {
            val cleanTarget = profilesById[cleanTargetId]
            if (cleanTarget != null && cleanTarget.id != primaryProfile.id) {
                needed.add(cleanTarget.id)
                walkChain(cleanTarget, mutableSetOf(primaryProfile.id, cleanTarget.id), depth = 0)
            }
        }

        needed.remove(primaryProfile.id)
        return needed.toList()
    }

    /**
     * Inspects active chaining relationships for logging & UX warnings (e.g. WireGuard over TCP-only SSH).
     */
    fun inspectChainSummary(
        primaryProfile: ServerProfile,
        engine: EngineSettings,
        splitTunnel: SplitTunnelConfig,
        allProfiles: List<ServerProfile>
    ): ChainSummary {
        val profilesById = LinkedHashMap<String, ServerProfile>()
        profilesById[primaryProfile.id] = primaryProfile
        for (p in allProfiles) {
            if (p.id.isNotBlank() && !profilesById.containsKey(p.id)) {
                profilesById[p.id] = p
            }
        }
        val globalWarp = resolveGlobalWarpProfile(primaryProfile, engine, profilesById.values.toList())
        val warnings = LinkedHashSet<String>()

        fun findSshInChain(start: ServerProfile, includeSelf: Boolean, visiting: MutableSet<String>, depth: Int): ServerProfile? {
            if (includeSelf && isSshProfile(start)) return start
            if (depth >= MAX_CHAIN_DEPTH) return null
            val detourId = AppRepository.extractDetourProfileId(start)
            if (detourId.isEmpty()) return null
            val nextProfile = when (detourId) {
                WarpGenerator.ACTIVE_DETOUR_ID, primaryProfile.id -> primaryProfile
                else -> profilesById[detourId]
            } ?: return null
            if (nextProfile.id in visiting) return null
            if (isSshProfile(nextProfile)) return nextProfile
            visiting.add(nextProfile.id)
            val found = findSshInChain(nextProfile, includeSelf = false, visiting = visiting, depth = depth + 1)
            visiting.remove(nextProfile.id)
            return found
        }

        if (globalWarp != null) {
            val sshHop = findSshInChain(primaryProfile, includeSelf = true, visiting = mutableSetOf(globalWarp.id, primaryProfile.id), depth = 0)
            if (sshHop != null) {
                warnings.add(
                    "Cloudflare WARP (${globalWarp.name}) is chained over TCP-only SSH (${sshHop.name}). WireGuard/WARP requires a UDP-capable transport (VLESS/VMess/Trojan/SS/Hysteria2/TUIC)."
                )
            }
        } else if (isWireguardProfile(primaryProfile)) {
            val sshHop = findSshInChain(primaryProfile, includeSelf = false, visiting = mutableSetOf(primaryProfile.id), depth = 0)
            if (sshHop != null) {
                warnings.add(
                    "WireGuard/WARP (${primaryProfile.name}) is chained over TCP-only SSH (${sshHop.name}). WireGuard requires a UDP-capable transport."
                )
            }
        }

        for (sid in extractReferencedSplitProfileIds(splitTunnel, primaryProfile.id)) {
            if (globalWarp != null && sid == globalWarp.id) continue
            val target = profilesById[sid] ?: continue
            if (!isWireguardProfile(target)) continue
            val sshHop = findSshInChain(target, includeSelf = false, visiting = mutableSetOf(target.id), depth = 0)
            if (sshHop != null) {
                warnings.add(
                    "Split target WireGuard/WARP (${target.name}) is chained over TCP-only SSH (${sshHop.name}). WireGuard requires a UDP-capable transport."
                )
            }
        }

        return ChainSummary(
            globalWarpProfile = globalWarp,
            wireguardOverSshWarnings = warnings.toList()
        )
    }

    private data class ProcessedOutbound(
        val profileId: String,
        val tag: String,
        val outbound: JsonObject,
        val isWireguard: Boolean,
        val isSsh: Boolean,
        val isWarp: Boolean,
        val isWarpMasque: Boolean,
        val wgDns: String,
        val chainDetourId: String,
        val sshDetourOutbound: JsonObject?,
        val hosts: List<String>
    )

    private data class ResolvedSplitTarget(
        val profileId: String,
        val tag: String,
        val dnsTag: String,
        val processed: ProcessedOutbound,
        val isPrimaryProxyOut: Boolean
    )

    private fun buildSshProxyDetour(
        proxyCfg: JsonObject,
        engine: EngineSettings,
        tag: String = "ssh-proxy"
    ): JsonObject? {
        val mode = proxyCfg.get("mode")?.asString?.trim()?.lowercase() ?: "none"
        val host = proxyCfg.get("host")?.asString?.trim().orEmpty()
        if (mode !in setOf("http", "socks") || host.isEmpty()) return null

        if (mode == "http") {
            val useTls = proxyCfg.get("tls")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
            val port = runCatching { proxyCfg.get("port")?.asInt }.getOrNull()?.takeIf { it > 0 } ?: if (useTls) 443 else 8080
            return JsonObject().apply {
                addProperty("type", "http")
                addProperty("tag", tag)
                addProperty("server", host)
                addProperty("server_port", port)
                add("domain_resolver", JsonObject().apply { addProperty("server", "direct-dns") })
                proxyCfg.get("username")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { addProperty("username", it) }
                proxyCfg.get("password")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotEmpty() }?.let { addProperty("password", it) }
                proxyCfg.get("path")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { addProperty("path", it) }
                proxyCfg.get("headers")?.takeIf { it.isJsonObject }?.asJsonObject?.takeIf { it.size() > 0 }?.let { add("headers", it.deepCopy()) }
                if (useTls) {
                    val sni = proxyCfg.get("sni")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.ifEmpty { host } ?: host
                    val tlsObj = JsonObject().apply {
                        addProperty("enabled", true)
                        addProperty("server_name", sni)
                        if (proxyCfg.get("allow_insecure")?.isJsonPrimitive == true) {
                            addProperty("insecure", proxyCfg.get("allow_insecure").asBoolean)
                        }
                        val fp = proxyCfg.get("fingerprint")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
                        if (fp.isNotEmpty()) {
                            add("utls", JsonObject().apply {
                                addProperty("enabled", true)
                                addProperty("fingerprint", fp)
                            })
                        }
                    }
                    applyTlsEnginePolicies(tlsObj, host, engine)
                    add("tls", tlsObj)
                }
            }
        }

        val port = runCatching { proxyCfg.get("port")?.asInt }.getOrNull()?.takeIf { it > 0 } ?: 1080
        val ver = proxyCfg.get("version")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it in setOf("4", "4a", "5") } ?: "5"
        return JsonObject().apply {
            addProperty("type", "socks")
            addProperty("tag", tag)
            addProperty("server", host)
            addProperty("server_port", port)
            addProperty("version", ver)
            add("domain_resolver", JsonObject().apply { addProperty("server", "direct-dns") })
            proxyCfg.get("username")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { addProperty("username", it) }
            proxyCfg.get("password")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotEmpty() }?.let { addProperty("password", it) }
        }
    }

    private fun processProfileOutbound(
        profile: ServerProfile,
        tag: String,
        sshDetourTag: String,
        sshPayloadRelayPort: Int?,
        engine: EngineSettings,
        masqueRelayPort: Int? = null
    ): ProcessedOutbound {
        val ob = JsonParser.parseString(profile.outboundJson).asJsonObject.deepCopy()
        val isWireguard = ob.get("type")?.asString?.equals("wireguard", true) == true
        val isSsh = ob.get("type")?.asString?.equals("ssh", true) == true

        // Extract and ALWAYS strip internal ModBox metadata (_warp, _warp_masque, _wg_dns, _chain, _proxy)
        val warpMetaFlag = ob.remove("_warp")?.takeIf { it.isJsonPrimitive }?.let {
            runCatching { it.asBoolean }.getOrDefault(false)
        } == true
        val masqueMeta = ob.remove("_warp_masque")
        val isWarpMasque = profile.protocol.equals("masque", ignoreCase = true) ||
            (masqueMeta != null && (
                (masqueMeta.isJsonPrimitive && runCatching { masqueMeta.asBoolean }.getOrDefault(false)) ||
                (masqueMeta.isJsonObject && masqueMeta.asJsonObject.get("enabled")?.takeIf { it.isJsonPrimitive }?.let {
                    runCatching { it.asBoolean }.getOrDefault(true)
                } != false)
            ))
        val isWarp = warpMetaFlag || isWarpMasque || (isWireguard && profile.name.contains("warp", ignoreCase = true))
        val wgDns = ob.remove("_wg_dns")?.takeIf { it.isJsonPrimitive }?.let {
            runCatching { it.asString.trim() }.getOrDefault("")
        } ?: ""

        val chainMeta = ob.remove("_chain")?.takeIf { it.isJsonObject }?.asJsonObject
        val chainDetourId = chainMeta?.get("detour_profile_id")?.takeIf { it.isJsonPrimitive }?.let {
            runCatching { it.asString.trim() }.getOrDefault("")
        } ?: ""

        ob.addProperty("tag", tag)

        // Collect all real upstream endpoints (including SSH proxy host & WireGuard peers) before payload relay rewrites
        val hosts = LinkedHashSet<String>()
        ob.get("server")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
        profile.server.trim().takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
        ob.get("peers")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { p ->
            if (p.isJsonObject) {
                val peerObj = p.asJsonObject
                peerObj.get("address")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
                peerObj.get("server")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
            }
        }
        val sshProxyMeta = ob.remove("_proxy")?.takeIf { it.isJsonObject }?.asJsonObject
        if (sshProxyMeta != null) {
            extractProxyHosts(sshProxyMeta, hosts)
        }

        var sshDetourOutbound: JsonObject? = null
        if (isSsh) {
            if (!ob.has("tcp_keep_alive")) ob.addProperty("tcp_keep_alive", "30s")
            if (!ob.has("tcp_keep_alive_interval")) ob.addProperty("tcp_keep_alive_interval", "15s")
        }
        if (isSsh && sshProxyMeta != null) {
            val pm = sshProxyMeta.get("mode")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase() ?: "none"
            if (pm in setOf("http", "socks")) {
                sshDetourOutbound = buildSshProxyDetour(sshProxyMeta, engine, tag = sshDetourTag)
                if (sshDetourOutbound != null) {
                    ob.addProperty("detour", sshDetourOutbound.get("tag").asString)
                }
            } else if (pm == "payload" && sshPayloadRelayPort != null && sshPayloadRelayPort > 0) {
                ob.addProperty("server", "127.0.0.1")
                ob.addProperty("server_port", sshPayloadRelayPort)
                ob.remove("detour")
            }
        }

        // Auto-enable tls.insecure for spoofed SNI + global allowInsecureTls + global uTLS override
        ob.get("tls")?.takeIf { it.isJsonObject }?.asJsonObject?.let { tlsObj ->
            applyTlsEnginePolicies(tlsObj, ob.get("server")?.takeIf { it.isJsonPrimitive }?.asString ?: "", engine)
        }

        if (isWarpMasque) {
            ob.addProperty("type", "socks")
            ob.addProperty("server", "127.0.0.1")
            ob.addProperty("version", "5")
            if (masqueRelayPort != null && masqueRelayPort > 0) {
                ob.addProperty("server_port", masqueRelayPort)
            }
        }

        return ProcessedOutbound(
            profileId = profile.id,
            tag = tag,
            outbound = ob,
            isWireguard = isWireguard,
            isSsh = isSsh,
            isWarp = isWarp,
            isWarpMasque = isWarpMasque,
            wgDns = wgDns,
            chainDetourId = chainDetourId,
            sshDetourOutbound = sshDetourOutbound,
            hosts = hosts.toList()
        )
    }

    /**
     * Applies proven low-latency optimizations whenever a WireGuard endpoint is chained over a detour:
     * 1. Clamp `mtu` <= 1280 (avoids outer VLESS/TLS fragmentation)
     * 2. Ensure `workers = 4` if absent
     * 3. Ensure `udp_timeout = "5m"` if absent
     * 4. Ensure every peer has `persistent_keepalive_interval = 25` if absent
     * 5. Filter `address` to IPv4-only CIDRs when `engine.blockIpv6` is true
     * 6. Ensure upstream `vless` hop(s) have `packet_encoding = "xudp"` if absent
     */
    private fun applyChainedWireguardOptimizations(
        wgProcessed: ProcessedOutbound,
        engine: EngineSettings,
        emittedByTag: Map<String, ProcessedOutbound>
    ) {
        if (!wgProcessed.isWireguard) return
        val ob = wgProcessed.outbound
        val detourTag = ob.get("detour")?.takeIf { it.isJsonPrimitive }?.asString?.trim().orEmpty()
        if (detourTag.isEmpty()) return

        // 1. Clamp MTU to <= 1280
        val existingMtu = runCatching { ob.get("mtu")?.asInt }.getOrNull()
        val clampedMtu = if (existingMtu != null && existingMtu > 0) minOf(existingMtu, 1280) else 1280
        ob.addProperty("mtu", clampedMtu)

        // 2. workers = 4 if absent
        if (!ob.has("workers") || ob.get("workers").isJsonNull) {
            ob.addProperty("workers", 4)
        }

        // 3. udp_timeout = "5m" if absent
        val existingUdpTimeout = ob.get("udp_timeout")?.takeIf { it.isJsonPrimitive }?.let {
            runCatching { it.asString.trim() }.getOrDefault("")
        } ?: ""
        if (existingUdpTimeout.isEmpty()) {
            ob.addProperty("udp_timeout", "5m")
        }

        // 4. persistent_keepalive_interval = 25 on every peer if absent
        ob.get("peers")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { elem ->
            if (elem.isJsonObject) {
                val peerObj = elem.asJsonObject
                if (!peerObj.has("persistent_keepalive_interval") || peerObj.get("persistent_keepalive_interval").isJsonNull) {
                    peerObj.addProperty("persistent_keepalive_interval", 25)
                }
            }
        }

        // 5. Filter WireGuard address to IPv4-only CIDRs when blockIpv6 or cleanLeakGuard is enabled
        //    EXCEPT when WARP in-tunnel dual-stack IPv6 (warpPreferIpv6) is enabled on a WARP endpoint.
        if ((engine.blockIpv6 || engine.cleanLeakGuard) && !(engine.warpPreferIpv6 && wgProcessed.isWarp)) {
            val addrArr = ob.get("address")?.takeIf { it.isJsonArray }?.asJsonArray
            if (addrArr != null && addrArr.size() > 0) {
                val ipv4Only = JsonArray()
                for (i in 0 until addrArr.size()) {
                    val el = addrArr.get(i)
                    if (el.isJsonPrimitive) {
                        val s = runCatching { el.asString.trim() }.getOrDefault("")
                        if (s.isNotEmpty() && !s.contains(':')) {
                            ipv4Only.add(s)
                        }
                    }
                }
                if (ipv4Only.size() > 0) {
                    ob.add("address", ipv4Only)
                }
            }
        }

        // 6. On upstream VLESS hop outbound(s), set packet_encoding = "xudp" if absent
        var curTag: String? = detourTag
        val visitedTags = mutableSetOf(wgProcessed.tag)
        var hops = 0
        while (!curTag.isNullOrBlank() && curTag !in visitedTags && hops <= MAX_CHAIN_DEPTH + 1) {
            visitedTags.add(curTag)
            val upstream = emittedByTag[curTag] ?: break
            val upOb = upstream.outbound
            if (upOb.get("type")?.takeIf { it.isJsonPrimitive }?.asString?.equals("vless", ignoreCase = true) == true) {
                val existingEnc = upOb.get("packet_encoding")?.takeIf { it.isJsonPrimitive }?.let {
                    runCatching { it.asString.trim() }.getOrDefault("")
                } ?: ""
                if (existingEnc.isEmpty()) {
                    upOb.addProperty("packet_encoding", "xudp")
                }
            }
            curTag = upOb.get("detour")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            hops++
        }
    }

    private fun buildRemoteDnsForOutbound(
        dnsTag: String,
        processed: ProcessedOutbound,
        engine: EngineSettings
    ): JsonObject {
        val inTunnelDns = processed.wgDns.takeIf { it.isNotBlank() && isIpLiteral(it) }
            ?: if (processed.isWarp) "1.1.1.1" else null
        if (inTunnelDns != null) {
            return JsonObject().apply {
                addProperty("tag", dnsTag)
                if (processed.isWarpMasque) {
                    addProperty("type", "https")
                    addProperty("server", inTunnelDns)
                    addProperty("path", "/dns-query")
                } else {
                    addProperty("type", "udp")
                    addProperty("server", inTunnelDns)
                }
                addProperty("detour", processed.tag)
            }
        }
        val entry = parseDnsServer(
            engine.remoteDns,
            dnsTag,
            detour = processed.tag,
            defaultType = "https",
            domainResolver = "direct-dns"
        )
        if (processed.isSsh) {
            when (entry.get("type")?.takeIf { it.isJsonPrimitive }?.asString?.lowercase()) {
                "udp" -> entry.addProperty("type", "tcp")
                "h3" -> entry.addProperty("type", "https")
                "quic" -> entry.addProperty("type", "tls")
            }
        }
        return entry
    }

    private fun extractHostFromProxySpec(rawSpec: String): String {
        val s = rawSpec.trim()
        if (s.isEmpty()) return ""
        if (s.startsWith("[")) {
            val closeIdx = s.indexOf(']')
            if (closeIdx > 1) return s.substring(1, closeIdx).trim()
        }
        val colonCount = s.count { it == ':' }
        if (colonCount == 1) {
            val idx = s.indexOf(':')
            val h = s.substring(0, idx).trim()
            val portStr = s.substring(idx + 1).trim()
            if (portStr.isNotEmpty() && portStr.all { it.isDigit() }) {
                return h
            }
        }
        return s.trim('[', ']')
    }

    private fun extractProxyHosts(px: JsonObject, target: MutableSet<String>) {
        val pm = px.get("mode")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase() ?: "none"
        if (pm == "none") return
        px.get("host")?.takeIf { it.isJsonPrimitive }?.asString?.let { raw ->
            extractHostFromProxySpec(raw).takeIf { it.isNotEmpty() }?.let { target.add(it) }
        }
        px.get("hosts")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { elem ->
            val rawHost = when {
                elem.isJsonObject -> elem.asJsonObject.get("host")?.takeIf { it.isJsonPrimitive }?.asString
                elem.isJsonPrimitive -> elem.asString
                else -> null
            }
            if (rawHost != null) {
                extractHostFromProxySpec(rawHost).takeIf { it.isNotEmpty() }?.let { target.add(it) }
            }
        }
    }

    fun extractAllServerHosts(
        profile: ServerProfile,
        engine: EngineSettings,
        splitTunnel: SplitTunnelConfig,
        allProfiles: List<ServerProfile>
    ): List<String> {
        val profilesById = LinkedHashMap<String, ServerProfile>()
        profilesById[profile.id] = profile
        for (p in allProfiles) {
            if (p.id.isNotBlank() && !profilesById.containsKey(p.id)) {
                profilesById[p.id] = p
            }
        }
        val neededIds = extractAllNeededProfileIds(profile, engine, splitTunnel, allProfiles)
        val hosts = LinkedHashSet<String>()
        fun collectFromProfile(p: ServerProfile) {
            p.server.trim().takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
            runCatching {
                val ob = JsonParser.parseString(p.outboundJson).asJsonObject
                ob.get("server")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
                ob.get("peers")?.takeIf { it.isJsonArray }?.asJsonArray?.forEach { peerEl ->
                    if (peerEl.isJsonObject) {
                        val peerObj = peerEl.asJsonObject
                        peerObj.get("address")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
                        peerObj.get("server")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.takeIf { it.isNotEmpty() }?.let { hosts.add(it) }
                    }
                }
                val px = ob.get("_proxy")?.takeIf { it.isJsonObject }?.asJsonObject
                if (px != null) {
                    extractProxyHosts(px, hosts)
                }
            }
        }
        collectFromProfile(profile)
        for (id in neededIds) {
            profilesById[id]?.let { collectFromProfile(it) }
        }
        return hosts.filterNot { isIpLiteral(it) || it.equals("localhost", ignoreCase = true) }
    }

    fun buildConfigJson(
        profile: ServerProfile,
        engine: EngineSettings,
        splitTunnel: SplitTunnelConfig,
        ruleSetsDir: File,
        cacheDbFile: File,
        clashSecret: String,
        sshPayloadRelayPort: Int? = null,
        globalCapRelayPort: Int? = null,
        globalCapUpstreamPort: Int? = null,
        extraProfiles: List<ServerProfile> = emptyList(),
        extraSshRelayPorts: Map<String, Int> = emptyMap(),
        masqueRelayPorts: Map<String, Int> = emptyMap(),
        physicalDnsServers: List<String> = emptyList(),
        preResolvedHosts: Map<String, List<String>> = emptyMap()
    ): String {
        val proxyTag = "proxy-out"

        val profilesById = LinkedHashMap<String, ServerProfile>()
        profilesById[profile.id] = profile
        for (ep in extraProfiles) {
            if (ep.id.isNotBlank() && !profilesById.containsKey(ep.id)) {
                profilesById[ep.id] = ep
            }
        }

        fun sshRelayPortFor(pid: String): Int? =
            if (pid == profile.id) sshPayloadRelayPort else extraSshRelayPorts[pid]

        val globalWarpProfile = resolveGlobalWarpProfile(profile, engine, profilesById.values.toList())
        val globalWarpActive = globalWarpProfile != null

        // Registry of every emitted outbound/endpoint (preserving emission order & preventing duplicates)
        val emittedByTag = LinkedHashMap<String, ProcessedOutbound>()
        val emittedChainHopByProfileId = LinkedHashMap<String, ProcessedOutbound>()

        fun attachDetour(consumer: ProcessedOutbound, upstreamTag: String) {
            if (consumer.isWarpMasque) return
            if (consumer.sshDetourOutbound != null) {
                consumer.sshDetourOutbound.addProperty("detour", upstreamTag)
            } else {
                consumer.outbound.addProperty("detour", upstreamTag)
            }
        }

        // Base transport (primary profile): emitted as "chain-hop-primary" if Global WARP Chain ON, else "proxy-out"
        val baseTransportTag = if (globalWarpActive) CHAIN_HOP_PRIMARY_TAG else proxyTag
        val baseTransport = processProfileOutbound(
            profile = profile,
            tag = baseTransportTag,
            sshDetourTag = "ssh-proxy",
            sshPayloadRelayPort = sshPayloadRelayPort,
            engine = engine,
            masqueRelayPort = masqueRelayPorts[profile.id]
        )

        val proxyOut: ProcessedOutbound = if (globalWarpActive) {
            val warpProcessed = processProfileOutbound(
                profile = globalWarpProfile!!,
                tag = proxyTag,
                sshDetourTag = "ssh-proxy-warp",
                sshPayloadRelayPort = sshRelayPortFor(globalWarpProfile.id),
                engine = engine,
                masqueRelayPort = masqueRelayPorts[globalWarpProfile.id]
            )
            attachDetour(warpProcessed, CHAIN_HOP_PRIMARY_TAG)
            emittedByTag[warpProcessed.tag] = warpProcessed
            emittedByTag[baseTransport.tag] = baseTransport
            warpProcessed
        } else {
            emittedByTag[baseTransport.tag] = baseTransport
            baseTransport
        }

        // Recursive chain hop resolver (depth-limited to MAX_CHAIN_DEPTH with cycle guard)
        fun resolveAndEmitChainHop(
            detourId: String,
            visitingIds: MutableSet<String>,
            depth: Int
        ): ProcessedOutbound? {
            val cleanId = detourId.trim()
            if (cleanId.isEmpty() || depth >= MAX_CHAIN_DEPTH) return null

            if (cleanId == WarpGenerator.ACTIVE_DETOUR_ID || cleanId == profile.id) {
                if (profile.id in visitingIds) return null
                return baseTransport
            }

            if (globalWarpActive && cleanId == globalWarpProfile!!.id) {
                if (globalWarpProfile.id in visitingIds) return null
                return proxyOut
            }

            if (cleanId in visitingIds) return null

            emittedChainHopByProfileId[cleanId]?.let { return it }

            val hopProfile = profilesById[cleanId] ?: return null
            val suffix = sanitizeProfileSuffix(hopProfile.id)
            val hopTag = chainHopTag(hopProfile.id)
            val hopProcessed = try {
                processProfileOutbound(
                    profile = hopProfile,
                    tag = hopTag,
                    sshDetourTag = "ssh-proxy-hop-$suffix",
                    sshPayloadRelayPort = sshRelayPortFor(hopProfile.id),
                    engine = engine,
                    masqueRelayPort = masqueRelayPorts[hopProfile.id]
                )
            } catch (_: Exception) {
                return null
            }

            emittedChainHopByProfileId[hopProfile.id] = hopProcessed
            emittedByTag[hopProcessed.tag] = hopProcessed

            visitingIds.add(hopProfile.id)
            val upstream = resolveAndEmitChainHop(hopProcessed.chainDetourId, visitingIds, depth + 1)
            visitingIds.remove(hopProfile.id)
            if (upstream != null && upstream.tag != hopProcessed.tag) {
                attachDetour(hopProcessed, upstream.tag)
            }
            return hopProcessed
        }

        // Resolve primary profile's own _chain (works both when Global WARP Chain is OFF and ON!)
        if (baseTransport.chainDetourId.isNotEmpty()) {
            val primaryVisiting = mutableSetOf(profile.id).apply {
                if (globalWarpProfile != null) add(globalWarpProfile.id)
            }
            val primaryUpstream = resolveAndEmitChainHop(baseTransport.chainDetourId, primaryVisiting, depth = 0)
            if (primaryUpstream != null && primaryUpstream.tag != baseTransport.tag) {
                attachDetour(baseTransport, primaryUpstream.tag)
            }
        }

        // Resolve split-tunnel target profiles
        val referencedSplitIds = extractReferencedSplitProfileIds(splitTunnel, profile.id)
        val extraSplitTargets = LinkedHashMap<String, ResolvedSplitTarget>()
        for (targetId in referencedSplitIds) {
            if (globalWarpActive && targetId == globalWarpProfile!!.id) {
                // Split rules targeting the active Global WARP profile reuse proxy-out directly
                continue
            }
            val alreadyHop = emittedChainHopByProfileId[targetId]
            if (alreadyHop != null) {
                val suffix = sanitizeProfileSuffix(targetId)
                extraSplitTargets[targetId] = ResolvedSplitTarget(
                    profileId = targetId,
                    tag = alreadyHop.tag,
                    dnsTag = "remote-dns-$suffix",
                    processed = alreadyHop,
                    isPrimaryProxyOut = false
                )
                continue
            }
            val targetProfile = profilesById[targetId] ?: continue
            val suffix = sanitizeProfileSuffix(targetId)
            val outTag = splitOutboundTag(targetId)
            val dnsTag = "remote-dns-$suffix"
            val processed = try {
                processProfileOutbound(
                    profile = targetProfile,
                    tag = outTag,
                    sshDetourTag = "ssh-proxy-$suffix",
                    sshPayloadRelayPort = sshRelayPortFor(targetId),
                    engine = engine,
                    masqueRelayPort = masqueRelayPorts[targetId]
                )
            } catch (_: Exception) {
                continue
            }
            emittedByTag[processed.tag] = processed

            if (processed.chainDetourId.isNotEmpty()) {
                val splitUpstream = resolveAndEmitChainHop(
                    detourId = processed.chainDetourId,
                    visitingIds = mutableSetOf(targetId),
                    depth = 0
                )
                if (splitUpstream != null && splitUpstream.tag != processed.tag) {
                    attachDetour(processed, splitUpstream.tag)
                }
            }

            extraSplitTargets[targetId] = ResolvedSplitTarget(
                profileId = targetId,
                tag = processed.tag,
                dnsTag = dnsTag,
                processed = processed,
                isPrimaryProxyOut = false
            )
        }

        // Resolve dedicated Clean-Exit Guard target (works both when WARP Chain is ON and when OFF)
        val normalizedWarpCleanMode = "off"
        val cleanModeActive = false
        val cleanTargetProfileId = engine.warpCleanTargetProfileId.trim()
        val activeExitProfileId = if (globalWarpActive) globalWarpProfile!!.id else profile.id
        val warpCleanTarget: ResolvedSplitTarget? = if (!cleanModeActive) {
            null
        } else if (cleanTargetProfileId.isNotEmpty()) {
            when {
                cleanTargetProfileId == activeExitProfileId -> null
                cleanTargetProfileId == profile.id -> ResolvedSplitTarget(
                    profileId = profile.id,
                    tag = baseTransport.tag,
                    dnsTag = "remote-dns-primary",
                    processed = baseTransport,
                    isPrimaryProxyOut = false
                )
                else -> {
                    val existingSplit = extraSplitTargets[cleanTargetProfileId]
                    val existingHop = emittedChainHopByProfileId[cleanTargetProfileId]
                    val resolvedProcessed = existingSplit?.processed ?: existingHop ?: run {
                        val targetProfile = profilesById[cleanTargetProfileId]
                        if (targetProfile == null) {
                            null
                        } else {
                            val suffix = sanitizeProfileSuffix(cleanTargetProfileId)
                            val outTag = splitOutboundTag(cleanTargetProfileId)
                            val processed = try {
                                processProfileOutbound(
                                    profile = targetProfile,
                                    tag = outTag,
                                    sshDetourTag = "ssh-proxy-$suffix",
                                    sshPayloadRelayPort = sshRelayPortFor(cleanTargetProfileId),
                                    engine = engine,
                                    masqueRelayPort = masqueRelayPorts[cleanTargetProfileId]
                                )
                            } catch (_: Exception) {
                                null
                            }
                            if (processed != null) {
                                emittedByTag[processed.tag] = processed
                                if (processed.chainDetourId.isNotEmpty()) {
                                    val cleanUpstream = resolveAndEmitChainHop(
                                        detourId = processed.chainDetourId,
                                        visitingIds = mutableSetOf(cleanTargetProfileId),
                                        depth = 0
                                    )
                                    if (cleanUpstream != null && cleanUpstream.tag != processed.tag) {
                                        attachDetour(processed, cleanUpstream.tag)
                                    }
                                }
                            }
                            processed
                        }
                    }
                    resolvedProcessed?.let {
                        ResolvedSplitTarget(
                            profileId = cleanTargetProfileId,
                            tag = it.tag,
                            dnsTag = "remote-dns-clean",
                            processed = it,
                            isPrimaryProxyOut = false
                        )
                    }
                }
            }
        } else if (globalWarpActive) {
            ResolvedSplitTarget(
                profileId = profile.id,
                tag = baseTransport.tag,
                dnsTag = "remote-dns-primary",
                processed = baseTransport,
                isPrimaryProxyOut = false
            )
        } else {
            null
        }

        // Apply low-latency chained optimizations across ALL emitted WireGuard endpoints with a detour
        for (p in emittedByTag.values) {
            applyChainedWireguardOptimizations(p, engine, emittedByTag)
        }

        fun resolveSplitTarget(targetId: String): ResolvedSplitTarget? {
            if (targetId.isBlank()) return null
            if (globalWarpActive && targetId == globalWarpProfile!!.id) {
                return ResolvedSplitTarget(
                    profileId = targetId,
                    tag = proxyTag,
                    dnsTag = "remote-dns",
                    processed = proxyOut,
                    isPrimaryProxyOut = true
                )
            }
            if (targetId == profile.id) {
                return ResolvedSplitTarget(
                    profileId = targetId,
                    tag = baseTransport.tag,
                    dnsTag = if (globalWarpActive) "remote-dns-primary" else "remote-dns",
                    processed = baseTransport,
                    isPrimaryProxyOut = !globalWarpActive
                )
            }
            return extraSplitTargets[targetId]
        }

        val isPrimarySsh = proxyOut.isSsh

        // Collect ALL real upstream hosts from ALL emitted outbounds/hops so direct-dns resolves them without loops
        val serverHosts = LinkedHashSet<String>()
        for (p in emittedByTag.values) {
            serverHosts.addAll(p.hosts)
        }

        val splitMode = splitTunnel.mode.lowercase()
        val enabledWebsites = splitTunnel.websites.filter { it.enabled }

        // Group enabled profile-routed websites by resolved target profile ID (preserving order)
        val profileWebsiteGroups = LinkedHashMap<String, MutableList<WebsiteRule>>()
        for (w in enabledWebsites) {
            if (!isProfileWebsiteAction(w) || w.value.isBlank()) continue
            val targetId = resolveWebsiteTargetProfileId(w) ?: continue
            if (resolveSplitTarget(targetId) == null) continue
            profileWebsiteGroups.getOrPut(targetId) { mutableListOf() }.add(w)
        }

        val warpCleanSuffixes: List<String> = if (warpCleanTarget != null) {
            when (normalizedWarpCleanMode) {
                "google_ai" -> WARP_CLEAN_GOOGLE_AI_DOMAINS
                "google_all" -> WARP_CLEAN_GOOGLE_ALL_SUFFIXES
                else -> emptyList()
            }
        } else {
            emptyList()
        }

        // --- DNS ---
        val cleanPhysicalDns = physicalDnsServers
            .map { it.trim().trim('[', ']') }
            .filter { isIpLiteral(it) && !it.startsWith("172.19.0.") && it != "127.0.0.1" && it != "::1" }
            .distinct()
        val orderedPhysicalDns = if (engine.blockIpv6) {
            cleanPhysicalDns.filter { isIpv4Literal(it) } + cleanPhysicalDns.filterNot { isIpv4Literal(it) }
        } else {
            cleanPhysicalDns
        }
        val fallbackDirectLiteral = orderedPhysicalDns.firstOrNull() ?: LITERAL_FALLBACK_DNS.first()

        val rawDirectCfg = engine.directDns.trim()
        val useDynamicDirect = rawDirectCfg.isEmpty() ||
            rawDirectCfg.equals("auto", ignoreCase = true) ||
            rawDirectCfg.equals("system", ignoreCase = true) ||
            rawDirectCfg.equals("local", ignoreCase = true) ||
            rawDirectCfg.equals("dhcp", ignoreCase = true) ||
            (rawDirectCfg.equals("tcp://8.8.8.8", ignoreCase = true) && orderedPhysicalDns.isNotEmpty())
        val effectiveDirectInput = if (useDynamicDirect) fallbackDirectLiteral else rawDirectCfg

        val cleanPreResolved = LinkedHashMap<String, List<String>>()
        for ((hostKey, ips) in preResolvedHosts) {
            val hostClean = hostKey.trim().lowercase()
            if (hostClean.isEmpty() || isIpLiteral(hostClean) || hostClean == "localhost") continue
            val validIps = ips.map { it.trim().trim('[', ']') }.filter { isIpLiteral(it) }.distinct()
            if (validIps.isNotEmpty()) {
                val ordered = validIps.filter { isIpv4Literal(it) } + validIps.filterNot { isIpv4Literal(it) }
                cleanPreResolved[hostClean] = ordered
            }
        }
        val hasPreResolvedHosts = cleanPreResolved.isNotEmpty()

        val directDns = parseDnsServer(
            rawInput = effectiveDirectInput,
            tag = "direct-dns",
            defaultType = "udp",
            fallbackLiteral = fallbackDirectLiteral
        )
        val remoteDns = buildRemoteDnsForOutbound("remote-dns", proxyOut, engine)
        val addedDnsTags = mutableSetOf("remote-dns", "direct-dns")
        val dnsServers = JsonArray().apply {
            if (hasPreResolvedHosts) {
                addedDnsTags.add("hosts-dns")
                add(JsonObject().apply {
                    addProperty("tag", "hosts-dns")
                    addProperty("type", "hosts")
                    add("predefined", JsonObject().apply {
                        for ((host, ips) in cleanPreResolved) {
                            add(host, toJsonArray(ips))
                        }
                    })
                })
            }
            add(remoteDns)
            // Add dedicated DNS server for chain-hop-primary if split rules explicitly target primary
            if (globalWarpActive && profileWebsiteGroups.containsKey(profile.id)) {
                if (addedDnsTags.add("remote-dns-primary")) {
                    add(buildRemoteDnsForOutbound("remote-dns-primary", baseTransport, engine))
                }
            }
            if (warpCleanTarget != null && warpCleanSuffixes.isNotEmpty()) {
                if (addedDnsTags.add(warpCleanTarget.dnsTag)) {
                    add(buildRemoteDnsForOutbound(warpCleanTarget.dnsTag, warpCleanTarget.processed, engine))
                }
            }
            for (extra in extraSplitTargets.values) {
                if (addedDnsTags.add(extra.dnsTag)) {
                    add(buildRemoteDnsForOutbound(extra.dnsTag, extra.processed, engine))
                }
            }
            add(directDns)
            // Literal fallback resolvers (never local/dhcp) for offline/unreachable primary DNS recovery
            for ((idx, fbIp) in LITERAL_FALLBACK_DNS.withIndex()) {
                val fbTag = "direct-dns-fallback-${idx + 1}"
                if (addedDnsTags.add(fbTag)) {
                    add(JsonObject().apply {
                        addProperty("tag", fbTag)
                        addProperty("type", "udp")
                        addProperty("server", fbIp)
                    })
                }
            }
        }
        val directSrvHost = directDns.get("server")?.asString ?: ""
        if (!isIpLiteral(directSrvHost)) {
            val hostLower = directSrvHost.trim().lowercase()
            if (cleanPreResolved.containsKey(hostLower)) {
                directDns.addProperty("domain_resolver", "hosts-dns")
            } else {
                dnsServers.add(JsonObject().apply {
                    addProperty("tag", "bootstrap-dns")
                    addProperty("type", "udp")
                    addProperty("server", orderedPhysicalDns.firstOrNull() ?: LITERAL_FALLBACK_DNS.first())
                })
                directDns.addProperty("domain_resolver", "bootstrap-dns")
            }
        }

        val warpIpv6Active = engine.warpPreferIpv6 && proxyOut.isWarp
        val dnsRules = JsonArray()
        val nonIpHosts = serverHosts.filterNot { isIpLiteral(it) || it.equals("localhost", ignoreCase = true) }
        val pinnedServerDomains = nonIpHosts.filter { cleanPreResolved.containsKey(it.trim().lowercase()) }
        val unpinnedServerDomains = nonIpHosts.filterNot { cleanPreResolved.containsKey(it.trim().lowercase()) }
        if (pinnedServerDomains.isNotEmpty()) {
            val anyIpv4Pinned = pinnedServerDomains.any { d ->
                cleanPreResolved[d.trim().lowercase()]?.any { isIpv4Literal(it) } == true
            }
            dnsRules.add(JsonObject().apply {
                add("domain", toJsonArray(pinnedServerDomains))
                addProperty("server", "hosts-dns")
                if (warpIpv6Active && anyIpv4Pinned) {
                    addProperty("strategy", "ipv4_only")
                }
            })
        }
        if (unpinnedServerDomains.isNotEmpty()) {
            dnsRules.add(JsonObject().apply {
                add("domain", toJsonArray(unpinnedServerDomains))
                addProperty("server", "direct-dns")
                if (warpIpv6Active) {
                    addProperty("strategy", "ipv4_only")
                }
            })
        }

        val directWebsites = enabledWebsites.filter {
            val a = it.action.lowercase()
            a == "direct" || (a == "mode" && splitMode == "bypass")
        }
        if (directWebsites.isNotEmpty()) {
            emitDnsRules(directWebsites, "direct-dns").forEach { rule ->
                if (warpIpv6Active) rule.addProperty("strategy", "ipv4_only")
                dnsRules.add(rule)
            }
        }

        for ((targetId, targetRules) in profileWebsiteGroups) {
            val target = resolveSplitTarget(targetId) ?: continue
            emitDnsRules(targetRules, target.dnsTag).forEach { rule ->
                if (warpIpv6Active && !target.processed.isWarp) {
                    rule.addProperty("strategy", "ipv4_only")
                }
                dnsRules.add(rule)
            }
        }

        // Smart Clean-Exit Guard DNS rule (after explicit user direct & profile DNS rules)
        if (warpCleanTarget != null && warpCleanSuffixes.isNotEmpty()) {
            dnsRules.add(JsonObject().apply {
                add("domain_suffix", toJsonArray(warpCleanSuffixes))
                addProperty("server", warpCleanTarget.dnsTag)
                if (warpIpv6Active && !warpCleanTarget.processed.isWarp) {
                    addProperty("strategy", "ipv4_only")
                }
            })
        } else if (warpIpv6Active && !proxyOut.isWarpMasque) {
            // WireGuard WARP EU IPv6 is often geo-mapped by Google to RU (blocking Gemini),
            // whereas WARP IPv4 maps to US (Gemini + Task enabled). Keep prefer_ipv6 for all
            // other domains, and resolve Google/Gemini IPv4-only over WARP.
            dnsRules.add(JsonObject().apply {
                add("domain_suffix", toJsonArray(WARP_CLEAN_GOOGLE_ALL_SUFFIXES))
                addProperty("server", "remote-dns")
                addProperty("strategy", "ipv4_only")
            })
        }

        val dnsFinal = if (splitMode == "proxy_only") {
            val proxyWebsites = enabledWebsites.filter { it.action.lowercase() in setOf("mode", "proxy") }
            if (proxyWebsites.isNotEmpty()) {
                emitDnsRules(proxyWebsites, "remote-dns").forEach { dnsRules.add(it) }
            }
            "direct-dns"
        } else "remote-dns"

        val dnsBlock = JsonObject().apply {
            addProperty("cache_capacity", 2048)
            add("servers", dnsServers)
            add("rules", dnsRules)
            addProperty("final", dnsFinal)
            val effectiveDnsStrategy = when {
                warpIpv6Active -> "prefer_ipv6"
                engine.dnsStrategy.isNotBlank() && engine.dnsStrategy != "auto" -> engine.dnsStrategy
                engine.cleanLeakGuard -> "ipv4_only"
                else -> ""
            }
            if (effectiveDnsStrategy.isNotBlank()) {
                addProperty("strategy", effectiveDnsStrategy)
            }
        }

        val capActive = globalCapRelayPort != null && globalCapRelayPort > 0 &&
            globalCapUpstreamPort != null && globalCapUpstreamPort > 0

        // --- Inbounds ---
        val inbounds = JsonArray().apply {
            add(JsonObject().apply {
                addProperty("type", "mixed")
                addProperty("tag", "mixed-in")
                addProperty("listen", "127.0.0.1")
                addProperty("listen_port", engine.mixedPort)
            })
            if (capActive) {
                add(JsonObject().apply {
                    addProperty("type", "socks")
                    addProperty("tag", "mixed-cap-in")
                    addProperty("listen", "127.0.0.1")
                    addProperty("listen_port", globalCapUpstreamPort)
                })
            }
            if (engine.lanProxyEnabled) {
                add(JsonObject().apply {
                    addProperty("type", "mixed")
                    addProperty("tag", "lan-in")
                    addProperty("listen", "0.0.0.0")
                    addProperty("listen_port", engine.lanProxyPort)
                })
            }
        }

        // --- Outbounds & Endpoints ---
        val outbounds = JsonArray()
        val endpoints = JsonArray()
        val emittedTagsGuard = mutableSetOf<String>()
        fun resolverTagForHost(host: String?): String {
            val clean = host?.trim()?.lowercase().orEmpty()
            return if (clean.isNotEmpty() && cleanPreResolved.containsKey(clean)) "hosts-dns" else "direct-dns"
        }
        fun addProcessedOutbound(p: ProcessedOutbound) {
            if (!emittedTagsGuard.add(p.tag)) return
            if (p.isWireguard) {
                p.outbound.remove("domain_resolver")
                endpoints.add(p.outbound)
            } else {
                val srvHost = p.outbound.get("server")?.takeIf { it.isJsonPrimitive }?.asString
                p.outbound.add("domain_resolver", JsonObject().apply { addProperty("server", resolverTagForHost(srvHost)) })
                outbounds.add(p.outbound)
                if (p.sshDetourOutbound != null) {
                    val sshDetTag = p.sshDetourOutbound.get("tag")?.asString ?: ""
                    if (sshDetTag.isNotEmpty() && emittedTagsGuard.add(sshDetTag)) {
                        val detSrv = p.sshDetourOutbound.get("server")?.takeIf { it.isJsonPrimitive }?.asString
                        p.sshDetourOutbound.add("domain_resolver", JsonObject().apply { addProperty("server", resolverTagForHost(detSrv)) })
                        outbounds.add(p.sshDetourOutbound)
                    }
                }
            }
        }
        for (p in emittedByTag.values) {
            addProcessedOutbound(p)
        }
        if (capActive) {
            outbounds.add(JsonObject().apply {
                addProperty("type", "socks")
                addProperty("tag", "throttle-global")
                addProperty("server", "127.0.0.1")
                addProperty("server_port", globalCapRelayPort)
                addProperty("version", "5")
            })
        }
        outbounds.add(JsonObject().apply {
            addProperty("type", "direct")
            addProperty("tag", "direct")
        })

        // --- Route Rules ---
        val rules = JsonArray().apply {
            if (capActive) {
                // Traffic already throttled by GlobalBandwidthRelay returns on mixed-cap-in -> exit straight via proxy-out (before sniff)
                add(JsonObject().apply {
                    add("inbound", toJsonArray(listOf("mixed-cap-in")))
                    addProperty("outbound", proxyTag)
                })
            }
            add(JsonObject().apply {
                addProperty("port", 53)
                addProperty("action", "hijack-dns")
            })
            if (engine.protocolSniffer) {
                add(JsonObject().apply {
                    addProperty("action", "sniff")
                    if (engine.sniffOverrideDestination) {
                        addProperty("override_destination", true)
                    }
                })
            }
            add(JsonObject().apply {
                addProperty("protocol", "dns")
                addProperty("action", "hijack-dns")
            })
            // Note: Do NOT blindly reject DoT/DoQ (port 853) — let Android Private DNS validate cleanly via tunnel
            if (engine.blockQuicUdp443) {
                add(JsonObject().apply {
                    addProperty("network", "udp")
                    addProperty("port", 443)
                    addProperty("protocol", "quic")
                    addProperty("action", "reject")
                })
            }
            if (engine.bypassLan) {
                add(JsonObject().apply {
                    add("ip_cidr", toJsonArray(LAN_CIDRS))
                    addProperty("outbound", "direct")
                })
            }
            if ((engine.blockIpv6 || engine.cleanLeakGuard) && !warpIpv6Active) {
                add(JsonObject().apply {
                    addProperty("ip_version", 6)
                    addProperty("action", "reject")
                })
            }
        }

        val blockWebsites = enabledWebsites.filter { it.action.lowercase() == "block" }
        emitRouteRules(blockWebsites, action = "reject").forEach { rules.add(it) }
        emitRouteRules(directWebsites, outbound = "direct").forEach { rules.add(it) }

        // Per-config split tunnel website rules (after direct, before Clean-Exit Guard / primary SSH catch-all / throttle / proxy rules)
        for ((targetId, targetRules) in profileWebsiteGroups) {
            val target = resolveSplitTarget(targetId) ?: continue
            if (target.processed.isSsh) {
                emitRouteRules(targetRules, action = "reject").forEach { udpRule ->
                    udpRule.addProperty("network", "udp")
                    rules.add(udpRule)
                }
            }
            emitRouteRules(targetRules, outbound = target.tag).forEach { rules.add(it) }
        }

        // Smart Clean-Exit Guard route rule (1-Hop Primary under Global WARP Chain, OR dedicated target profile):
        // Routes Gemini & Google AI (or all Google & Antigravity) cleanly out via the chosen clean exit
        // strictly AFTER explicit user block/direct/profile split rules and BEFORE limiters & proxy catch-alls.
        if (warpCleanTarget != null && warpCleanSuffixes.isNotEmpty()) {
            if (warpCleanTarget.processed.isSsh) {
                rules.add(JsonObject().apply {
                    addProperty("network", "udp")
                    add("domain_suffix", toJsonArray(warpCleanSuffixes))
                    addProperty("action", "reject")
                })
            }
            rules.add(JsonObject().apply {
                add("domain_suffix", toJsonArray(warpCleanSuffixes))
                addProperty("outbound", warpCleanTarget.tag)
            })
        }

        val gamingFastpath = engine.gamingUdpFastpath.trim().lowercase()
        if (gamingFastpath == "direct") {
            rules.add(JsonObject().apply {
                addProperty("network", "udp")
                addProperty("outbound", "direct")
            })
        } else if (gamingFastpath == "1hop" && globalWarpActive) {
            rules.add(JsonObject().apply {
                addProperty("network", "udp")
                addProperty("outbound", CHAIN_HOP_PRIMARY_TAG)
            })
        }

        if (isPrimarySsh && splitMode != "proxy_only") {
            // SSH outbound only carries TCP; reject remaining non-DNS/non-LAN UDP cleanly
            // so YouTube/Chrome never stall waiting on unsupported UDP streams.
            rules.add(JsonObject().apply {
                addProperty("network", "udp")
                addProperty("action", "reject")
            })
        }

        val proxyWebsites = enabledWebsites.filter {
            val a = it.action.lowercase()
            a == "proxy" || (a == "mode" && splitMode == "proxy_only")
        }
        if (capActive && proxyWebsites.isNotEmpty()) {
            emitRouteRules(proxyWebsites, outbound = "throttle-global").forEach { rule ->
                rule.add("inbound", toJsonArray(listOf("mixed-in")))
                rule.addProperty("network", "tcp")
                rules.add(rule)
            }
        }
        emitRouteRules(proxyWebsites, outbound = proxyTag).forEach { rules.add(it) }

        if (capActive && splitMode != "proxy_only") {
            rules.add(JsonObject().apply {
                add("inbound", toJsonArray(listOf("mixed-in")))
                addProperty("network", "tcp")
                addProperty("outbound", "throttle-global")
            })
        }

        // Rule-set definitions (prefer local cached .srs, fallback remote)
        val ruleSetDefs = JsonArray()
        val seenTags = mutableSetOf<String>()
        for (w in enabledWebsites) {
            if (isProfileWebsiteAction(w)) {
                val targetId = resolveWebsiteTargetProfileId(w)
                if (targetId == null || resolveSplitTarget(targetId) == null) {
                    continue
                }
            }
            val rs = ruleSetTagAndUrl(w.value) ?: continue
            if (!seenTags.add(rs.first)) continue
            val localFile = File(ruleSetsDir, "${rs.first}.srs")
            if (localFile.exists() && localFile.isFile) {
                ruleSetDefs.add(JsonObject().apply {
                    addProperty("tag", rs.first)
                    addProperty("type", "local")
                    addProperty("format", "binary")
                    addProperty("path", localFile.absolutePath)
                })
            } else {
                ruleSetDefs.add(JsonObject().apply {
                    addProperty("tag", rs.first)
                    addProperty("type", "remote")
                    addProperty("format", "binary")
                    addProperty("url", rs.second)
                    addProperty("download_detour", proxyTag)
                })
            }
        }

        val routeFinal = if (splitMode == "proxy_only") "direct" else proxyTag
        val routeBlock = JsonObject().apply {
            add("rules", rules)
            if (ruleSetDefs.size() > 0) add("rule_set", ruleSetDefs)
            addProperty("final", routeFinal)
            add("default_domain_resolver", JsonObject().apply { addProperty("server", "direct-dns") })
        }

        val root = JsonObject().apply {
            add("log", JsonObject().apply {
                addProperty("level", engine.logLevel)
                addProperty("timestamp", true)
            })
            add("dns", dnsBlock)
            add("inbounds", inbounds)
            add("outbounds", outbounds)
            if (endpoints.size() > 0) add("endpoints", endpoints)
            add("route", routeBlock)
            add("experimental", JsonObject().apply {
                add("clash_api", JsonObject().apply {
                    addProperty("external_controller", "127.0.0.1:${engine.clashApiPort}")
                    addProperty("secret", clashSecret)
                })
                add("cache_file", JsonObject().apply {
                    addProperty("enabled", true)
                    addProperty("path", cacheDbFile.absolutePath)
                })
            })
        }
        return gson.toJson(root)
    }
}
