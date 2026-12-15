package com.modbox.vpn.core

import android.os.Process as AndroidProcess
import android.system.Os
import android.system.OsConstants
import java.io.File

/**
 * Tracks and cleans up spawned native core subprocesses (`libsingbox.so` / `sing-box`
 * and `libusque.so` / `usque`) by PID + `/proc/<pid>/cmdline` verification so stale
 * orphans never hold ports or clash APIs across crashes, task swipes, or restarts.
 */
object CoreProcessUtils {
    private val SINGBOX_MARKERS = listOf("libsingbox.so", "/bin/sing-box")
    private val USQUE_MARKERS = listOf("libusque.so", "/bin/usque")
    private val ALL_MARKERS = SINGBOX_MARKERS + USQUE_MARKERS

    fun extractPid(process: Process): Int? {
        try {
            val field = process.javaClass.getDeclaredField("pid")
            field.isAccessible = true
            val v = field.getInt(process)
            if (v > 0) return v
        } catch (_: Throwable) {
        }
        val match = Regex("pid=(\\d+)").find(process.toString())
        return match?.groupValues?.getOrNull(1)?.toIntOrNull()?.takeIf { it > 0 }
    }

    fun singboxPidFile(filesDir: File): File = File(filesDir, "singbox.pid")

    fun usquePidFile(filesDir: File, profileKey: String): File = File(filesDir, "usque_$profileKey.pid")

    fun writePidFile(pidFile: File, pid: Int?) {
        if (pid == null || pid <= 0) return
        try {
            pidFile.writeText(pid.toString(), Charsets.UTF_8)
        } catch (_: Exception) {
        }
    }

    fun deletePidFile(pidFile: File) {
        try {
            if (pidFile.exists()) pidFile.delete()
        } catch (_: Exception) {
        }
    }

    private fun readCmdline(pid: Int): String? {
        val f = File("/proc/$pid/cmdline")
        if (!f.exists()) return null
        return try {
            f.readBytes().toString(Charsets.UTF_8).replace('\u0000', ' ').trim()
        } catch (_: Exception) {
            null
        }
    }

    fun isPidMatching(pid: Int, markers: List<String>): Boolean {
        if (pid <= 0) return false
        val cmd = readCmdline(pid) ?: return false
        if (cmd.isEmpty()) return false
        return markers.any { cmd.contains(it, ignoreCase = false) }
    }

    fun killPidIfMatching(pid: Int, markers: List<String>): Boolean {
        if (!isPidMatching(pid, markers)) return false
        return try {
            try {
                Os.kill(pid, OsConstants.SIGTERM)
            } catch (_: Throwable) {
                AndroidProcess.killProcess(pid)
            }
            val deadline = System.currentTimeMillis() + 350L
            while (System.currentTimeMillis() < deadline && File("/proc/$pid").exists()) {
                Thread.sleep(30)
            }
            if (File("/proc/$pid").exists()) {
                try {
                    Os.kill(pid, OsConstants.SIGKILL)
                } catch (_: Throwable) {
                    AndroidProcess.killProcess(pid)
                }
            }
            true
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Kills any orphaned `libsingbox.so`/`sing-box` or `libusque.so`/`usque` processes
     * belonging to our app (via saved PID files and `/proc` cmdline scan), excluding [keepPids].
     */
    fun killOrphanedCoreProcesses(filesDir: File, keepPids: Set<Int> = emptySet()): Int {
        var killed = 0
        val myPid = AndroidProcess.myPid()

        // 1. Check tracked PID files first
        val pidFiles = filesDir.listFiles { _, name ->
            name == "singbox.pid" || (name.startsWith("usque_") && name.endsWith(".pid"))
        } ?: emptyArray()
        for (pf in pidFiles) {
            val pid = runCatching { pf.readText(Charsets.UTF_8).trim().toIntOrNull() }.getOrNull()
            if (pid != null && pid > 0 && pid != myPid && pid !in keepPids) {
                val markers = if (pf.name == "singbox.pid") SINGBOX_MARKERS else USQUE_MARKERS
                if (killPidIfMatching(pid, markers)) {
                    killed++
                }
            }
            if (pid == null || pid !in keepPids) {
                deletePidFile(pf)
            }
        }

        // 2. Scan /proc for any remaining orphaned core processes owned by our UID
        val procDir = File("/proc")
        val procEntries = procDir.listFiles() ?: return killed
        for (entry in procEntries) {
            val pid = entry.name.toIntOrNull() ?: continue
            if (pid <= 1 || pid == myPid || pid in keepPids) continue
            if (killPidIfMatching(pid, ALL_MARKERS)) {
                killed++
            }
        }
        return killed
    }
}
