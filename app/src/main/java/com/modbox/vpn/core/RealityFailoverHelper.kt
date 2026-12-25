package com.modbox.vpn.core

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.modbox.vpn.model.ServerProfile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Pure-Kotlin helper for automatic VLESS Reality port failover (443 -> 2053).
 *
 * Provides:
 * - Detection of VLESS Reality profiles on primary port 443 and resolution of a fallback
 *   profile on port 2053 (preferring a matching sibling profile, else cloning the outbound).
 * - Tunnel egress probing over the local sing-box mixed HTTP proxy.
 * - Consecutive-failure stall tracking, connect-time failover coordination, and a
 *   session-scoped runtime stall watchdog.
 */
object RealityFailoverHelper {
    const val DEFAULT_FAILOVER_ENABLED = false
    const val DEFAULT_PRIMARY_PORT = 443
    const val DEFAULT_ALT_PORT = 2053
    const val DEFAULT_WATCHDOG_INTERVAL_MS = 15_000L
    const val DEFAULT_STALL_FAILURE_THRESHOLD = 2
    const val DEFAULT_PROBE_TIMEOUT_MS = 4_000

    val DEFAULT_PROBE_URLS = listOf(
        "http://cp.cloudflare.com/generate_204",
        "http://connectivitycheck.gstatic.com/generate_204"
    )

    data class ConnectFailoverOutcome<T>(
        val connected: Boolean,
        val activePort: Int,
        val failoverActive: Boolean,
        val value: T? = null,
        val error: String? = null
    )

    /**
     * Tracks consecutive runtime probe failures; triggers failover once [failureThreshold]
     * consecutive failures occur and resets immediately on any successful probe.
     */
    class StallTracker(val failureThreshold: Int = DEFAULT_STALL_FAILURE_THRESHOLD) {
        init {
            require(failureThreshold >= 1) { "failureThreshold must be >= 1" }
        }

        var consecutiveFailures: Int = 0
            private set

        fun recordProbeResult(ok: Boolean): Boolean {
            if (ok) {
                consecutiveFailures = 0
                return false
            }
            consecutiveFailures += 1
            return consecutiveFailures >= failureThreshold
        }

        fun reset() {
            consecutiveFailures = 0
        }
    }

    private fun parseOutboundObject(outboundJson: String): JsonObject? {
        return runCatching {
            JsonParser.parseString(outboundJson).takeIf { it.isJsonObject }?.asJsonObject
        }.getOrNull()
    }

    private fun isVlessRealityOutbound(ob: JsonObject): Boolean {
        val type = ob.get("type")?.takeIf { it.isJsonPrimitive }?.asString?.trim()?.lowercase()
        if (type != "vless") return false
        val tls = ob.get("tls")?.takeIf { it.isJsonObject }?.asJsonObject ?: return false
        val reality = tls.get("reality")?.takeIf { it.isJsonObject }?.asJsonObject ?: return false
        return reality.get("enabled")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
    }

    private fun extractOutboundPort(ob: JsonObject, fallbackPort: Int): Int {
        return runCatching {
            ob.get("server_port")?.takeIf { it.isJsonPrimitive }?.asInt
        }.getOrNull()?.takeIf { it > 0 } ?: fallbackPort
    }

    private fun extractServer(ob: JsonObject, fallbackServer: String): String {
        return ob.get("server")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            ?.takeIf { it.isNotEmpty() } ?: fallbackServer.trim()
    }

    private fun extractUuid(ob: JsonObject): String? {
        return ob.get("uuid")?.takeIf { it.isJsonPrimitive }?.asString?.trim()
            ?.takeIf { it.isNotEmpty() }
    }

    /**
     * Returns true if [profile] is a VLESS Reality profile whose outbound port is [primaryPort].
     */
    fun isVlessRealityOnPrimaryPort(
        profile: ServerProfile,
        primaryPort: Int = DEFAULT_PRIMARY_PORT
    ): Boolean {
        val ob = parseOutboundObject(profile.outboundJson) ?: return false
        if (!isVlessRealityOutbound(ob)) return false
        val port = extractOutboundPort(ob, profile.port)
        return port == primaryPort
    }

    /**
     * Resolves an alternate-port fallback [ServerProfile] for a VLESS Reality profile on port 443.
     *
     * - Returns `null` when [failoverEnabled] is false (default: disabled).
     * - Returns `null` for non-VLESS, non-Reality, or non-443 profiles.
     * - If [allProfiles] contains a sibling VLESS Reality profile with the same `server` and
     *   `uuid` on an alternate port (preferring [altPort]), uses that sibling's outbound JSON
     *   and port while preserving [primary]'s `id` so split-tunnel / WARP chain references stay valid.
     * - Otherwise clones [primary]'s outbound JSON with `server_port = altPort` without mutating
     *   the original [primary] profile.
     */
    fun resolveFallbackProfile(
        primary: ServerProfile,
        allProfiles: List<ServerProfile> = emptyList(),
        altPort: Int = DEFAULT_ALT_PORT,
        failoverEnabled: Boolean = DEFAULT_FAILOVER_ENABLED
    ): ServerProfile? {
        if (!failoverEnabled) return null
        if (altPort <= 0 || altPort == DEFAULT_PRIMARY_PORT) return null
        val primaryOb = parseOutboundObject(primary.outboundJson) ?: return null
        if (!isVlessRealityOutbound(primaryOb)) return null
        val primaryPort = extractOutboundPort(primaryOb, primary.port)
        if (primaryPort != DEFAULT_PRIMARY_PORT) return null

        val primaryServer = extractServer(primaryOb, primary.server).lowercase()
        val primaryUuid = extractUuid(primaryOb)?.lowercase()

        if (primaryUuid != null && allProfiles.isNotEmpty()) {
            val matchingSiblings = allProfiles.mapNotNull { candidate ->
                if (candidate.id == primary.id) return@mapNotNull null
                val candOb = parseOutboundObject(candidate.outboundJson) ?: return@mapNotNull null
                if (!isVlessRealityOutbound(candOb)) return@mapNotNull null
                val candPort = extractOutboundPort(candOb, candidate.port)
                if (candPort <= 0 || candPort == DEFAULT_PRIMARY_PORT) return@mapNotNull null
                val candServer = extractServer(candOb, candidate.server).lowercase()
                val candUuid = extractUuid(candOb)?.lowercase()
                if (candServer == primaryServer && candUuid == primaryUuid) {
                    candidate to candPort
                } else {
                    null
                }
            }
            val chosen = matchingSiblings.firstOrNull { it.second == altPort }
                ?: matchingSiblings.firstOrNull()
            if (chosen != null) {
                val (sibling, siblingPort) = chosen
                return primary.copy(
                    port = siblingPort,
                    rawUri = sibling.rawUri.ifEmpty { primary.rawUri },
                    outboundJson = sibling.outboundJson
                )
            }
        }

        val clonedOb = primaryOb.deepCopy()
        clonedOb.addProperty("server_port", altPort)
        return primary.copy(
            port = altPort,
            outboundJson = clonedOb.toString()
        )
    }

    /**
     * Probes tunnel egress over `127.0.0.1:[mixedPort]` using HTTP GET to 204 endpoints.
     * Returns `true` as soon as any probe URL returns HTTP 2xx.
     */
    fun probeTunnelConnectivity(
        mixedPort: Int,
        timeoutMs: Int = DEFAULT_PROBE_TIMEOUT_MS,
        probeUrls: List<String> = DEFAULT_PROBE_URLS
    ): Boolean {
        if (mixedPort <= 0) return false
        val httpProxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", mixedPort))
        for (probeUrl in probeUrls) {
            val ok = runCatching {
                val conn = (URL(probeUrl).openConnection(httpProxy) as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = timeoutMs
                    readTimeout = timeoutMs
                    instanceFollowRedirects = false
                }
                try {
                    conn.responseCode in 200..299
                } finally {
                    conn.disconnect()
                }
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }

    /**
     * Executes a connect-time failover sequence: tries [primary] first, and if startup or
     * connectivity verification fails and [fallback] is available, cleans up the failed attempt,
     * notifies [onFailover], and retries with [fallback].
     */
    suspend fun <T> executeWithConnectFailover(
        primary: ServerProfile,
        fallback: ServerProfile?,
        attemptConnect: suspend (ServerProfile) -> T?,
        verifyConnectivity: suspend (ServerProfile, T) -> Boolean,
        cleanupFailedAttempt: suspend (ServerProfile, T?) -> Unit,
        onFailover: (fromPort: Int, toPort: Int) -> Unit = { _, _ -> }
    ): ConnectFailoverOutcome<T> {
        val primaryResult = attemptConnect(primary)
        if (primaryResult != null && verifyConnectivity(primary, primaryResult)) {
            return ConnectFailoverOutcome(
                connected = true,
                activePort = primary.port,
                failoverActive = false,
                value = primaryResult
            )
        }
        cleanupFailedAttempt(primary, primaryResult)

        if (fallback == null) {
            return ConnectFailoverOutcome(
                connected = false,
                activePort = primary.port,
                failoverActive = false,
                error = "Primary port ${primary.port} connectivity failed."
            )
        }

        onFailover(primary.port, fallback.port)

        val fallbackResult = attemptConnect(fallback)
        if (fallbackResult != null && verifyConnectivity(fallback, fallbackResult)) {
            return ConnectFailoverOutcome(
                connected = true,
                activePort = fallback.port,
                failoverActive = true,
                value = fallbackResult
            )
        }
        cleanupFailedAttempt(fallback, fallbackResult)

        return ConnectFailoverOutcome(
            connected = false,
            activePort = fallback.port,
            failoverActive = true,
            error = "Both primary port ${primary.port} and fallback port ${fallback.port} failed."
        )
    }

    /**
     * Session-scoped runtime stall watchdog.
     *
     * Periodically invokes [probe] every [intervalMs]. After [failureThreshold] consecutive
     * failures while [isSessionActive] remains true, invokes [onStallDetected] to fail over.
     * Stops watching once failover is attempted (preventing oscillation). If [onStallDetected]
     * returns `false` while the session is still active, invokes [onFailoverFailed].
     */
    suspend fun runStallWatchdog(
        intervalMs: Long = DEFAULT_WATCHDOG_INTERVAL_MS,
        failureThreshold: Int = DEFAULT_STALL_FAILURE_THRESHOLD,
        isSessionActive: () -> Boolean,
        probe: suspend () -> Boolean,
        onStallDetected: suspend () -> Boolean,
        onFailoverFailed: suspend (String) -> Unit
    ) {
        val tracker = StallTracker(failureThreshold)
        while (currentCoroutineContext().isActive && isSessionActive()) {
            delay(intervalMs)
            if (!currentCoroutineContext().isActive || !isSessionActive()) return

            val ok = try {
                probe()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                false
            }

            if (!currentCoroutineContext().isActive || !isSessionActive()) return

            if (tracker.recordProbeResult(ok)) {
                if (!currentCoroutineContext().isActive || !isSessionActive()) return
                val switched = try {
                    onStallDetected()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    false
                }
                if (!switched && currentCoroutineContext().isActive && isSessionActive()) {
                    onFailoverFailed("Runtime failover to alternate port failed.")
                }
                return
            }
        }
    }
}
