package com.modbox.vpn.core

object RouteUtils {
    const val TUN_IPV4_CIDR = "172.19.0.0/30"

    val SYSTEM_BYPASS_PACKAGES = listOf(
        "com.android.shell",
        "com.android.settings"
    )

    fun filterAppPackages(packages: Collection<String>, selfPackage: String): List<String> =
        packages.filter { it != selfPackage && it !in SYSTEM_BYPASS_PACKAGES }.distinct()

    val LAN_EXCLUDE_IPV4_CIDRS = listOf(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32"
    )

    val API33_EXCLUDE_IPV4_CIDRS = listOf(
        "10.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32"
    )

    fun api33ExcludeIpv4Cidrs(): List<Pair<String, Int>> {
        val result = mutableListOf<Pair<String, Int>>()
        for (cidr in API33_EXCLUDE_IPV4_CIDRS) {
            if (cidr == "172.16.0.0/12") {
                result.addAll(subtractIpv4Cidrs("172.16.0.0/12", listOf(TUN_IPV4_CIDR)))
            } else {
                val (network, prefix) = parseCidr(cidr)
                result.add(longToIpv4(network) to prefix)
            }
        }
        return result
    }

    fun apiPre33IncludeIpv4Cidrs(): List<Pair<String, Int>> =
        subtractIpv4Cidrs("0.0.0.0/0", LAN_EXCLUDE_IPV4_CIDRS)

    fun subtractIpv4Cidrs(baseCidr: String, excludes: List<String>): List<Pair<String, Int>> {
        val (baseStart, baseEnd) = cidrToRange(baseCidr)

        val clamped = excludes.mapNotNull { ex ->
            val (s, e) = cidrToRange(ex)
            if (e < baseStart || s > baseEnd) {
                null
            } else {
                maxOf(s, baseStart) to minOf(e, baseEnd)
            }
        }.sortedWith(compareBy<Pair<Long, Long>> { it.first }.thenBy { it.second })

        val merged = mutableListOf<Pair<Long, Long>>()
        for ((s, e) in clamped) {
            if (merged.isEmpty()) {
                merged.add(s to e)
            } else {
                val last = merged.last()
                if (s <= last.second + 1L) {
                    merged[merged.lastIndex] = last.first to maxOf(last.second, e)
                } else {
                    merged.add(s to e)
                }
            }
        }

        val remaining = mutableListOf<Pair<Long, Long>>()
        var cursor = baseStart
        for ((exStart, exEnd) in merged) {
            if (cursor < exStart) {
                remaining.add(cursor to (exStart - 1L))
            }
            cursor = exEnd + 1L
        }
        if (cursor <= baseEnd) {
            remaining.add(cursor to baseEnd)
        }

        val cidrs = mutableListOf<Pair<String, Int>>()
        for ((s, e) in remaining) {
            var cur = s
            while (cur <= e) {
                var maxBits = if (cur == 0L) 32 else java.lang.Long.numberOfTrailingZeros(cur).coerceAtMost(32)
                val len = e - cur + 1L
                while (maxBits > 0 && (1L shl maxBits) > len) {
                    maxBits--
                }
                val prefix = 32 - maxBits
                cidrs.add(longToIpv4(cur) to prefix)
                cur += (1L shl maxBits)
            }
        }
        return cidrs
    }

    fun ipv4ToLong(ip: String): Long {
        val parts = ip.trim().split('.')
        require(parts.size == 4) { "Invalid IPv4 address: $ip" }
        var acc = 0L
        for (part in parts) {
            val octet = part.toIntOrNull()
                ?: throw IllegalArgumentException("Invalid IPv4 octet '$part' in $ip")
            require(octet in 0..255) { "IPv4 octet out of range '$part' in $ip" }
            acc = (acc shl 8) or octet.toLong()
        }
        return acc
    }

    fun longToIpv4(value: Long): String {
        val v = value and 0xFFFFFFFFL
        return "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"
    }

    private fun parseCidr(cidr: String): Pair<Long, Int> {
        val trimmed = cidr.trim()
        val slash = trimmed.indexOf('/')
        val ipStr = if (slash >= 0) trimmed.substring(0, slash) else trimmed
        val prefix = if (slash >= 0) trimmed.substring(slash + 1).toInt() else 32
        require(prefix in 0..32) { "Invalid IPv4 prefix '$prefix' in $cidr" }
        val hostBits = 32 - prefix
        val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl hostBits) and 0xFFFFFFFFL
        val network = ipv4ToLong(ipStr) and mask
        return network to prefix
    }

    private fun cidrToRange(cidr: String): Pair<Long, Long> {
        val (network, prefix) = parseCidr(cidr)
        val size = 1L shl (32 - prefix)
        return network to (network + size - 1L)
    }
}
