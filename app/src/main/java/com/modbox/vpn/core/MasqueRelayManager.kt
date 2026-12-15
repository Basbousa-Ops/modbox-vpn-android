package com.modbox.vpn.core

import android.content.Context
import com.google.gson.JsonParser
import com.modbox.vpn.data.AppRepository
import com.modbox.vpn.model.ServerProfile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Manages a native `libusque.so` (usque v4.2.1) Cloudflare WARP MASQUE subprocess
 * exposing a local dual-stack SOCKS5 proxy on `127.0.0.1:<port>`.
 *
 * Auto-registers a free Cloudflare WARP MASQUE config at `${filesDir}/masque_<id>.json`
 * if it does not already exist.
 */
class MasqueRelayManager(
    private val context: Context,
    private val profile: ServerProfile,
    private val onLog: (String) -> Unit = { msg -> AppRepository.addLog("MASQUE", msg) }
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var process: Process? = null
    private var logJob: Job? = null

    @Volatile
    var localPort: Int = 0
        private set

    @Volatile
    var pid: Int? = null
        private set

    fun isAlive(): Boolean = process?.isAlive == true

    private fun pickFreePort(): Int = ServerSocket(0).use { it.localPort }

    private fun safeProfileId(): String {
        val cleaned = profile.id.trim().replace(Regex("[^a-zA-Z0-9_-]"), "_")
        return cleaned.ifEmpty { "default" }.take(40)
    }

    private fun parseMasqueMeta(): Pair<Boolean, Triple<Int, Int, String>> {
        var http2 = false
        var connectPort = 443
        var mtu = 1280
        var sni = ""
        try {
            val root = JsonParser.parseString(profile.outboundJson).takeIf { it.isJsonObject }?.asJsonObject
            val meta = root?.get("_warp_masque")?.takeIf { it.isJsonObject }?.asJsonObject
            if (meta != null) {
                http2 = meta.get("http2")?.takeIf { it.isJsonPrimitive }?.let {
                    runCatching { it.asBoolean }.getOrDefault(false)
                } == true
                connectPort = meta.get("connect_port")?.takeIf { it.isJsonPrimitive }?.let {
                    runCatching { it.asInt }.getOrNull()?.takeIf { p -> p in 1..65535 }
                } ?: 443
                mtu = meta.get("mtu")?.takeIf { it.isJsonPrimitive }?.let {
                    runCatching { it.asInt }.getOrNull()?.takeIf { m -> m in 1280..1500 }
                } ?: 1280
                sni = meta.get("sni")?.takeIf { it.isJsonPrimitive }?.let {
                    runCatching { it.asString.trim() }.getOrDefault("")
                } ?: ""
            }
        } catch (_: Exception) {
        }
        return http2 to Triple(connectPort, mtu, sni)
    }

    private suspend fun ensureRegistered(usqueBin: File, configFile: File) = withContext(Dispatchers.IO) {
        if (configFile.exists() && configFile.length() > 64L) {
            return@withContext
        }
        onLog("Registering free Cloudflare WARP MASQUE config (${configFile.name})...")
        val pb = ProcessBuilder(
            usqueBin.absolutePath,
            "register",
            "-a",
            "-c", configFile.absolutePath,
            "-l", "en_US",
            "-m", "Android"
        ).redirectErrorStream(true)
        val regProc = pb.start()
        val output = StringBuilder()
        val readerJob = launch {
            try {
                regProc.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.forEach { line ->
                        output.append(line).append('\n')
                        onLog("[reg] $line")
                    }
                }
            } catch (_: Exception) {
            }
        }
        val exitCode = withTimeoutOrNull(25_000L) {
            regProc.waitFor()
        }
        if (exitCode == null) {
            regProc.destroyForcibly()
            readerJob.cancel()
            throw IOException("libusque.so registration timed out after 25s")
        }
        readerJob.join()
        if (exitCode != 0 || !configFile.exists() || configFile.length() <= 64L) {
            throw IOException("libusque.so registration failed (exit=$exitCode): ${output.toString().take(300)}")
        }
        onLog("Registered Cloudflare WARP MASQUE config successfully.")
    }

    suspend fun start(timeoutMs: Long = 10_000L): Int = withContext(Dispatchers.IO) {
        val usqueBin = CoreBinaryManager.resolveUsqueBinary(context)
        if (!usqueBin.exists()) {
            throw IOException("usque binary missing (${usqueBin.absolutePath})")
        }

        val configFile = File(context.filesDir, "masque_${safeProfileId()}.json")
        ensureRegistered(usqueBin, configFile)

        val port = pickFreePort()
        val (http2, extras) = parseMasqueMeta()
        val (connectPort, mtu, sni) = extras

        val cmd = mutableListOf(
            usqueBin.absolutePath,
            "socks",
            "-c", configFile.absolutePath,
            "-b", "127.0.0.1",
            "-p", port.toString(),
            "-P", connectPort.toString(),
            "-m", mtu.toString(),
            "-d", "1.1.1.1",
            "-d", "2606:4700:4700::1111",
            "-k", "60s",
            "--always-reconnect"
        )
        if (http2) {
            cmd.add("--http2")
        }
        if (sni.isNotBlank()) {
            cmd.add("-s")
            cmd.add(sni)
        }

        onLog("Starting WARP MASQUE (${profile.name}) on 127.0.0.1:$port (http2=$http2, mtu=$mtu)...")
        val pidFile = CoreProcessUtils.usquePidFile(context.filesDir, safeProfileId())
        val proc = ProcessBuilder(cmd)
            .redirectErrorStream(true)
            .start()
        process = proc
        localPort = port
        val spawnedPid = CoreProcessUtils.extractPid(proc)
        pid = spawnedPid
        CoreProcessUtils.writePidFile(pidFile, spawnedPid)

        logJob = scope.launch {
            try {
                proc.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.forEach { line -> onLog(line) }
                }
            } catch (_: Exception) {
            }
        }

        val deadline = System.currentTimeMillis() + timeoutMs
        var ready = false
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) {
                stop()
                throw IOException("libusque.so exited prematurely (code=${runCatching { proc.exitValue() }.getOrDefault(-1)})")
            }
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress("127.0.0.1", port), 250)
                    ready = true
                }
                break
            } catch (_: Exception) {
                delay(150)
            }
        }
        if (!ready) {
            stop()
            throw IOException("libusque.so SOCKS5 port 127.0.0.1:$port did not become ready within ${timeoutMs}ms")
        }
        onLog("WARP MASQUE ready on 127.0.0.1:$port")
        port
    }

    fun stop() {
        val proc = process
        val trackedPid = pid
        process = null
        pid = null
        localPort = 0
        if (proc != null) {
            try {
                proc.destroy()
                val deadline = System.currentTimeMillis() + 1000L
                while (proc.isAlive && System.currentTimeMillis() < deadline) {
                    Thread.sleep(50)
                }
                if (proc.isAlive) proc.destroyForcibly()
            } catch (_: Exception) {
            }
        }
        if (trackedPid != null) {
            CoreProcessUtils.killPidIfMatching(trackedPid, listOf("libusque.so", "/bin/usque"))
        }
        CoreProcessUtils.deletePidFile(CoreProcessUtils.usquePidFile(context.filesDir, safeProfileId()))
        logJob?.cancel()
        logJob = null
        scope.cancel()
    }
}
