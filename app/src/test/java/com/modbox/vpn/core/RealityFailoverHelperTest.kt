package com.modbox.vpn.core

import com.google.gson.JsonParser
import com.modbox.vpn.model.ServerProfile
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class RealityFailoverHelperTest {

    private fun realityProfile(
        id: String = "p-443",
        name: String = "ModBox Reality",
        server: String = "207.244.199.55",
        port: Int = 443,
        uuid: String = "11111111-2222-3333-4444-555555555555",
        sni: String = "store.epicgames.com"
    ): ServerProfile {
        val ob = """
            {
              "type": "vless",
              "tag": "proxy-out",
              "server": "$server",
              "server_port": $port,
              "uuid": "$uuid",
              "flow": "xtls-rprx-vision",
              "tls": {
                "enabled": true,
                "server_name": "$sni",
                "reality": {
                  "enabled": true,
                  "public_key": "test-pbk",
                  "short_id": "abcd1234"
                }
              }
            }
        """.trimIndent()
        return ServerProfile(
            id = id,
            name = name,
            protocol = "vless",
            server = server,
            port = port,
            rawUri = "vless://$uuid@$server:$port?security=reality&sni=$sni#$name",
            outboundJson = ob
        )
    }

    @Test
    fun resolveFallbackProfile_returnsNullByDefault_whenFailoverDisabled() {
        assertFalse(RealityFailoverHelper.DEFAULT_FAILOVER_ENABLED)
        val primary = realityProfile(port = 443)
        assertNull(RealityFailoverHelper.resolveFallbackProfile(primary, listOf(primary)))
        assertNull(RealityFailoverHelper.resolveFallbackProfile(primary))
    }

    @Test
    fun resolveFallbackProfile_clonesOutboundTo2053_whenNoSiblingExists() {
        val primary = realityProfile(port = 443)
        val fallback = RealityFailoverHelper.resolveFallbackProfile(
            primary,
            listOf(primary),
            failoverEnabled = true
        )

        assertNotNull(fallback)
        assertEquals(primary.id, fallback!!.id)
        assertEquals(2053, fallback.port)
        val fbOb = JsonParser.parseString(fallback.outboundJson).asJsonObject
        assertEquals(2053, fbOb.get("server_port").asInt)
        assertEquals("207.244.199.55", fbOb.get("server").asString)
        // Original profile remains untouched
        assertEquals(443, primary.port)
        assertEquals(443, JsonParser.parseString(primary.outboundJson).asJsonObject.get("server_port").asInt)
    }

    @Test
    fun resolveFallbackProfile_prefersMatchingSiblingProfile() {
        val primary = realityProfile(id = "p-443", port = 443, sni = "store.epicgames.com")
        val sibling = realityProfile(id = "p-2053", name = "ModBox Reality (Alt 2053)", port = 2053, sni = "alt.example.com")
        val unrelated = realityProfile(id = "p-other", port = 2053, uuid = "99999999-9999-9999-9999-999999999999")

        val fallback = RealityFailoverHelper.resolveFallbackProfile(
            primary,
            listOf(primary, unrelated, sibling),
            failoverEnabled = true
        )

        assertNotNull(fallback)
        assertEquals(primary.id, fallback!!.id)
        assertEquals(2053, fallback.port)
        val fbOb = JsonParser.parseString(fallback.outboundJson).asJsonObject
        assertEquals(2053, fbOb.get("server_port").asInt)
        assertEquals("alt.example.com", fbOb.getAsJsonObject("tls").get("server_name").asString)
    }

    @Test
    fun resolveFallbackProfile_returnsNullForNon443OrNonRealityOrNonVless() {
        val alreadyAlt = realityProfile(port = 2053)
        assertNull(RealityFailoverHelper.resolveFallbackProfile(alreadyAlt, failoverEnabled = true))
        assertFalse(RealityFailoverHelper.isVlessRealityOnPrimaryPort(alreadyAlt))

        val vlessTlsOnly = ServerProfile(
            id = "vless-tls",
            name = "VLESS TLS",
            protocol = "vless",
            server = "207.244.199.55",
            port = 443,
            outboundJson = """{"type":"vless","server":"207.244.199.55","server_port":443,"uuid":"abc","tls":{"enabled":true}}"""
        )
        assertNull(RealityFailoverHelper.resolveFallbackProfile(vlessTlsOnly, failoverEnabled = true))
        assertFalse(RealityFailoverHelper.isVlessRealityOnPrimaryPort(vlessTlsOnly))

        val trojanProfile = ServerProfile(
            id = "trojan-443",
            name = "Trojan",
            protocol = "trojan",
            server = "207.244.199.55",
            port = 443,
            outboundJson = """{"type":"trojan","server":"207.244.199.55","server_port":443,"password":"secret","tls":{"enabled":true}}"""
        )
        assertNull(RealityFailoverHelper.resolveFallbackProfile(trojanProfile, failoverEnabled = true))
        assertFalse(RealityFailoverHelper.isVlessRealityOnPrimaryPort(trojanProfile))
    }

    @Test
    fun stallTracker_triggersOnlyOnConsecutiveFailuresAndResetsOnSuccess() {
        val tracker = RealityFailoverHelper.StallTracker(failureThreshold = 2)
        assertFalse(tracker.recordProbeResult(false))
        assertEquals(1, tracker.consecutiveFailures)
        assertFalse(tracker.recordProbeResult(true))
        assertEquals(0, tracker.consecutiveFailures)
        assertFalse(tracker.recordProbeResult(false))
        assertTrue(tracker.recordProbeResult(false))
        assertEquals(2, tracker.consecutiveFailures)
    }

    @Test
    fun executeWithConnectFailover_switchesTo2053WhenPrimary443FailsProbe() = runTest {
        val primary = realityProfile(port = 443)
        val fallback = RealityFailoverHelper.resolveFallbackProfile(primary, failoverEnabled = true)!!
        val cleanedPorts = mutableListOf<Int>()
        var failoverLogged: Pair<Int, Int>? = null

        val outcome = RealityFailoverHelper.executeWithConnectFailover(
            primary = primary,
            fallback = fallback,
            attemptConnect = { p -> "sing-box-${p.port}" },
            verifyConnectivity = { p, _ -> p.port == 2053 },
            cleanupFailedAttempt = { p, _ -> cleanedPorts.add(p.port) },
            onFailover = { from, to -> failoverLogged = from to to }
        )

        assertTrue(outcome.connected)
        assertEquals(2053, outcome.activePort)
        assertTrue(outcome.failoverActive)
        assertEquals("sing-box-2053", outcome.value)
        assertEquals(listOf(443), cleanedPorts)
        assertEquals(443 to 2053, failoverLogged)
    }

    @Test
    fun executeWithConnectFailover_cleansUpBothAttemptsWhenFallbackAlsoFails() = runTest {
        val primary = realityProfile(port = 443)
        val fallback = RealityFailoverHelper.resolveFallbackProfile(primary, failoverEnabled = true)!!
        val cleanedPorts = mutableListOf<Int>()

        val outcome = RealityFailoverHelper.executeWithConnectFailover(
            primary = primary,
            fallback = fallback,
            attemptConnect = { p -> "sing-box-${p.port}" },
            verifyConnectivity = { _, _ -> false },
            cleanupFailedAttempt = { p, _ -> cleanedPorts.add(p.port) }
        )

        assertFalse(outcome.connected)
        assertEquals(listOf(443, 2053), cleanedPorts)
        assertNotNull(outcome.error)
    }

    @Test
    fun runStallWatchdog_triggersFailoverAfterTwoConsecutiveFailuresAndStopsWatching() = runTest {
        val probeResults = ArrayDeque(listOf(true, false, true, false, false, false))
        val stallCalls = AtomicInteger(0)
        val failureCalls = AtomicInteger(0)

        val job = launch {
            RealityFailoverHelper.runStallWatchdog(
                intervalMs = 1_000L,
                failureThreshold = 2,
                isSessionActive = { true },
                probe = { if (probeResults.isNotEmpty()) probeResults.removeFirst() else false },
                onStallDetected = {
                    stallCalls.incrementAndGet()
                    true
                },
                onFailoverFailed = {
                    failureCalls.incrementAndGet()
                }
            )
        }

        // 1: true, 2: false, 3: true, 4: false -> still 0 stall triggers
        advanceTimeBy(4_000L)
        runCurrent()
        assertEquals(0, stallCalls.get())

        // 5: false -> 2nd consecutive failure -> triggers failover once and exits
        advanceTimeBy(1_000L)
        runCurrent()
        assertEquals(1, stallCalls.get())
        assertEquals(0, failureCalls.get())
        assertTrue(job.isCompleted)
    }

    @Test
    fun runStallWatchdog_callsOnFailoverFailedWhenFallbackAlsoFails() = runTest {
        val failureMessage = StringBuilder()
        val job = launch {
            RealityFailoverHelper.runStallWatchdog(
                intervalMs = 1_000L,
                failureThreshold = 2,
                isSessionActive = { true },
                probe = { false },
                onStallDetected = { false },
                onFailoverFailed = { msg -> failureMessage.append(msg) }
            )
        }

        advanceTimeBy(2_000L)
        runCurrent()
        assertTrue(job.isCompleted)
        assertTrue(failureMessage.isNotEmpty())
    }

    @Test
    fun runStallWatchdog_respectsCancellationAndSessionInactiveRace() = runTest {
        val sessionActive = AtomicBoolean(true)
        val stallCalls = AtomicInteger(0)
        val failureCalls = AtomicInteger(0)

        val job = launch {
            RealityFailoverHelper.runStallWatchdog(
                intervalMs = 1_000L,
                failureThreshold = 2,
                isSessionActive = { sessionActive.get() },
                probe = { false },
                onStallDetected = {
                    stallCalls.incrementAndGet()
                    false
                },
                onFailoverFailed = {
                    failureCalls.incrementAndGet()
                }
            )
        }

        advanceTimeBy(1_000L)
        runCurrent()
        // Session disconnects before second probe
        sessionActive.set(false)
        advanceTimeBy(2_000L)
        runCurrent()

        assertTrue(job.isCompleted)
        assertEquals(0, stallCalls.get())
        assertEquals(0, failureCalls.get())
    }
}
