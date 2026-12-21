package com.modbox.vpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteUtilsTest {

    @Test
    fun systemBypassPackagesIncludesAdbShellAndSettings() {
        assertTrue(RouteUtils.SYSTEM_BYPASS_PACKAGES.contains("com.android.shell"))
        assertTrue(RouteUtils.SYSTEM_BYPASS_PACKAGES.contains("com.android.settings"))
    }

    @Test
    fun filterAppPackagesRemovesSelfAndSystemBypassPackagesAndDeduplicates() {
        val input = listOf(
            "com.modbox.vpn",
            "com.android.shell",
            "com.android.settings",
            "com.example.browser",
            "com.example.browser",
            "org.telegram.messenger"
        )
        val filtered = RouteUtils.filterAppPackages(input, "com.modbox.vpn")
        assertEquals(listOf("com.example.browser", "org.telegram.messenger"), filtered)
        assertFalse(filtered.contains("com.android.shell"))
        assertFalse(filtered.contains("com.android.settings"))
        assertFalse(filtered.contains("com.modbox.vpn"))
    }

    @Test
    fun filterAppPackagesReturnsEmptyWhenOnlySystemOrSelfSelected() {
        val input = listOf("com.android.shell", "com.android.settings", "com.modbox.vpn")
        val filtered = RouteUtils.filterAppPackages(input, "com.modbox.vpn")
        assertTrue(filtered.isEmpty())
    }

    @Test
    fun api33ExcludesLanAndMdnsWhilePreservingTunCidr() {
        val excludes = RouteUtils.api33ExcludeIpv4Cidrs()
        assertTrue(excludes.contains("192.168.0.0" to 16))
        assertTrue(excludes.contains("10.0.0.0" to 8))
        assertTrue(excludes.contains("224.0.0.0" to 4))
        assertFalse(excludes.contains("172.19.0.0" to 30))
    }
}
