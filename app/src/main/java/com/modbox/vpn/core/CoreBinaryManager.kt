package com.modbox.vpn.core

import android.content.Context
import android.system.Os
import com.modbox.vpn.data.AppRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

/**
 * Resolves and dynamically hot-swaps native ARM64 binaries (`sing-box` and `usque`)
 * inside `${filesDir}/bin/` without rebuilding the APK.
 *
 * Because the app targets API 28 (compileSdk 35), Android permits executing verified
 * ELF binaries in private app storage just like Termux. If a dynamic binary is absent
 * or fails validation, resolution seamlessly falls back to bundled `jniLibs`.
 */
object CoreBinaryManager {
    private const val SINGBOX_BIN_NAME = "sing-box"
    private const val USQUE_BIN_NAME = "usque"
    private const val BUNDLED_SINGBOX_FALLBACK_VER = "1.14.4"
    private const val BUNDLED_USQUE_FALLBACK_VER = "4.2.1"

    @Volatile
    private var cachedSingboxVer: Pair<String, String>? = null

    fun binDir(context: Context): File =
        File(context.applicationContext.filesDir, "bin").apply { mkdirs() }

    private fun isValidElfBinary(file: File): Boolean {
        if (!file.exists() || !file.isFile || file.length() < 65_536L) return false
        return try {
            FileInputStream(file).use { fis ->
                val magic = ByteArray(4)
                fis.read(magic) == 4 &&
                    magic[0] == 0x7F.toByte() &&
                    magic[1] == 'E'.code.toByte() &&
                    magic[2] == 'L'.code.toByte() &&
                    magic[3] == 'F'.code.toByte()
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun chmodExecutable(file: File) {
        try {
            Os.chmod(file.absolutePath, 0b111_101_101) // 0755
        } catch (_: Throwable) {
            file.setExecutable(true, false)
        }
    }

    fun dynamicSingboxFile(context: Context): File = File(binDir(context), SINGBOX_BIN_NAME)
    fun dynamicUsqueFile(context: Context): File = File(binDir(context), USQUE_BIN_NAME)

    fun isUsingDynamicSingbox(context: Context): Boolean = isValidElfBinary(dynamicSingboxFile(context))
    fun isUsingDynamicUsque(context: Context): Boolean = isValidElfBinary(dynamicUsqueFile(context))

    fun resolveSingboxBinary(context: Context): File {
        val dyn = dynamicSingboxFile(context)
        if (isValidElfBinary(dyn)) {
            chmodExecutable(dyn)
            return dyn
        }
        val bundled = File(context.applicationContext.applicationInfo.nativeLibraryDir, "libsingbox.so")
        bundled.setExecutable(true, false)
        return bundled
    }

    fun resolveUsqueBinary(context: Context): File {
        val dyn = dynamicUsqueFile(context)
        if (isValidElfBinary(dyn)) {
            chmodExecutable(dyn)
            return dyn
        }
        val bundled = File(context.applicationContext.applicationInfo.nativeLibraryDir, "libusque.so")
        bundled.setExecutable(true, false)
        return bundled
    }

    fun invalidateVersionCache() {
        cachedSingboxVer = null
    }

    fun probeSingboxVersion(context: Context): String {
        val bin = resolveSingboxBinary(context)
        val cacheKey = "${bin.absolutePath}:${bin.lastModified()}:${bin.length()}"
        cachedSingboxVer?.let { (k, v) -> if (k == cacheKey) return v }

        val parsed = runCatching {
            val proc = ProcessBuilder(bin.absolutePath, "version")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader(Charsets.UTF_8).readText()
            proc.waitFor()
            val first = out.lineSequence().firstOrNull { it.isNotBlank() }?.trim() ?: ""
            Regex("(\\d+\\.\\d+(?:\\.\\d+)?)").find(first)?.groupValues?.get(1)
        }.getOrNull()

        val ver = parsed?.takeIf { it.isNotBlank() }
            ?: File(binDir(context), ".singbox_version").takeIf { it.exists() }?.readText()?.trim()?.trimStart('v', 'V')
            ?: BUNDLED_SINGBOX_FALLBACK_VER
        cachedSingboxVer = cacheKey to ver
        return ver
    }

    fun probeUsqueVersion(context: Context): String {
        if (isUsingDynamicUsque(context)) {
            val vFile = File(binDir(context), ".usque_version")
            if (vFile.exists()) {
                val txt = runCatching { vFile.readText(Charsets.UTF_8).trim().trimStart('v', 'V') }.getOrDefault("")
                if (txt.isNotBlank()) return txt
            }
        }
        return BUNDLED_USQUE_FALLBACK_VER
    }

    private fun readFully(inp: InputStream, buf: ByteArray, len: Int): Int {
        var total = 0
        while (total < len) {
            val n = inp.read(buf, total, len - total)
            if (n < 0) break
            total += n
        }
        return total
    }

    private fun skipFully(inp: InputStream, bytes: Long) {
        var remaining = bytes
        val sink = ByteArray(8192)
        while (remaining > 0L) {
            val n = inp.read(sink, 0, minOf(sink.size.toLong(), remaining).toInt())
            if (n < 0) break
            remaining -= n.toLong()
        }
    }

    private fun parseTarOctal(header: ByteArray, offset: Int, length: Int): Long {
        var end = offset + length
        while (end > offset && (header[end - 1].toInt() == 0 || header[end - 1].toInt() == ' '.code)) {
            end--
        }
        var start = offset
        while (start < end && (header[start].toInt() == 0 || header[start].toInt() == ' '.code)) {
            start++
        }
        if (start >= end) return 0L
        // GNU base-256 extension
        if ((header[start].toInt() and 0x80) != 0) {
            var v = 0L
            for (i in (start + 1) until (offset + length)) {
                v = (v shl 8) or (header[i].toInt() and 0xFF).toLong()
            }
            return v
        }
        var result = 0L
        for (i in start until end) {
            val digit = header[i].toInt() - '0'.code
            if (digit in 0..7) {
                result = (result shl 3) + digit
            }
        }
        return result
    }

    private fun extractEntryFromTarGz(tarGzFile: File, targetBasename: String, outFile: File): Boolean {
        val header = ByteArray(512)
        val copyBuf = ByteArray(65_536)
        GZIPInputStream(BufferedInputStream(FileInputStream(tarGzFile), 65_536)).use { gzis ->
            while (true) {
                val read = readFully(gzis, header, 512)
                if (read < 512) break
                // Two consecutive zero blocks mark end of TAR archive
                if (header.all { it.toInt() == 0 }) break

                val nameEnd = (0 until 100).firstOrNull { header[it].toInt() == 0 } ?: 100
                val entryName = String(header, 0, nameEnd, Charsets.UTF_8).trim()
                val typeFlag = header[156].toInt().toChar()
                val fileSize = parseTarOctal(header, 124, 12)
                val baseName = entryName.substringAfterLast('/')
                val isRegular = (typeFlag == '\u0000' || typeFlag == '0')

                if (isRegular && fileSize > 65_536L && baseName == targetBasename) {
                    FileOutputStream(outFile).use { fos ->
                        var rem = fileSize
                        while (rem > 0L) {
                            val chunk = gzis.read(copyBuf, 0, minOf(copyBuf.size.toLong(), rem).toInt())
                            if (chunk < 0) throw IOException("Unexpected EOF extracting $targetBasename")
                            fos.write(copyBuf, 0, chunk)
                            rem -= chunk.toLong()
                        }
                    }
                    return true
                } else {
                    val paddedSize = ((fileSize + 511L) / 512L) * 512L
                    if (paddedSize > 0L) skipFully(gzis, paddedSize)
                }
            }
        }
        return false
    }

    suspend fun installSingboxFromTarGz(
        context: Context,
        tarGzFile: File,
        versionTag: String
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val dir = binDir(context)
            val tmpBin = File(dir, "$SINGBOX_BIN_NAME.new")
            tmpBin.delete()

            val extracted = extractEntryFromTarGz(tarGzFile, SINGBOX_BIN_NAME, tmpBin)
            if (!extracted || !isValidElfBinary(tmpBin)) {
                tmpBin.delete()
                throw IOException("Archive did not contain a valid ARM64 sing-box ELF binary.")
            }
            chmodExecutable(tmpBin)

            // Verify binary executes cleanly on this device BEFORE replacing active binary
            val checkProc = try {
                ProcessBuilder(tmpBin.absolutePath, "version")
                    .redirectErrorStream(true)
                    .start()
            } catch (e: Exception) {
                tmpBin.delete()
                throw IOException("Device blocked executing dynamic sing-box binary (${e.message}).")
            }
            val verOutput = checkProc.inputStream.bufferedReader(Charsets.UTF_8).readText().trim()
            val exitCode = checkProc.waitFor()
            if (exitCode != 0 || !verOutput.lowercase().contains("sing-box")) {
                tmpBin.delete()
                throw IOException("sing-box verification failed (exit=$exitCode): ${verOutput.take(200)}")
            }

            val finalBin = dynamicSingboxFile(context)
            val backupBin = File(dir, "$SINGBOX_BIN_NAME.bak")
            if (finalBin.exists()) {
                backupBin.delete()
                finalBin.renameTo(backupBin)
            }
            if (!tmpBin.renameTo(finalBin)) {
                tmpBin.copyTo(finalBin, overwrite = true)
                tmpBin.delete()
            }
            chmodExecutable(finalBin)
            backupBin.delete()

            val detectedVer = Regex("(\\d+\\.\\d+(?:\\.\\d+)?)").find(verOutput)?.groupValues?.get(1)
                ?: versionTag.trimStart('v', 'V')
            File(dir, ".singbox_version").writeText(detectedVer, Charsets.UTF_8)
            invalidateVersionCache()
            AppRepository.updateVpnState { it.copy(coreVersion = "sing-box $detectedVer") }
            AppRepository.addLog("UPDATER", "Installed dynamic sing-box v$detectedVer to ${finalBin.absolutePath}")
            detectedVer
        }
    }

    suspend fun installUsqueFromZip(
        context: Context,
        zipFile: File,
        versionTag: String
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val dir = binDir(context)
            val tmpBin = File(dir, "$USQUE_BIN_NAME.new")
            tmpBin.delete()

            var found = false
            val buf = ByteArray(65_536)
            ZipInputStream(BufferedInputStream(FileInputStream(zipFile), 65_536)).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    val base = entry.name.replace('\\', '/').substringAfterLast('/')
                    if (!entry.isDirectory && base.equals(USQUE_BIN_NAME, ignoreCase = true)) {
                        FileOutputStream(tmpBin).use { fos ->
                            while (true) {
                                val n = zis.read(buf)
                                if (n < 0) break
                                fos.write(buf, 0, n)
                            }
                        }
                        found = true
                        break
                    }
                    zis.closeEntry()
                }
            }
            if (!found || !isValidElfBinary(tmpBin)) {
                tmpBin.delete()
                throw IOException("Archive did not contain a valid ARM64 usque ELF binary.")
            }
            chmodExecutable(tmpBin)

            val checkProc = try {
                ProcessBuilder(tmpBin.absolutePath, "--help")
                    .redirectErrorStream(true)
                    .start()
            } catch (e: Exception) {
                tmpBin.delete()
                throw IOException("Device blocked executing dynamic usque binary (${e.message}).")
            }
            val helpOut = checkProc.inputStream.bufferedReader(Charsets.UTF_8).readText()
            val exitCode = checkProc.waitFor()
            if (exitCode >= 126 || helpOut.isBlank()) {
                tmpBin.delete()
                throw IOException("usque verification failed (exit=$exitCode).")
            }

            val finalBin = dynamicUsqueFile(context)
            val backupBin = File(dir, "$USQUE_BIN_NAME.bak")
            if (finalBin.exists()) {
                backupBin.delete()
                finalBin.renameTo(backupBin)
            }
            if (!tmpBin.renameTo(finalBin)) {
                tmpBin.copyTo(finalBin, overwrite = true)
                tmpBin.delete()
            }
            chmodExecutable(finalBin)
            backupBin.delete()

            val cleanVer = versionTag.trimStart('v', 'V')
            File(dir, ".usque_version").writeText(cleanVer, Charsets.UTF_8)
            AppRepository.addLog("UPDATER", "Installed dynamic usque v$cleanVer to ${finalBin.absolutePath}")
            cleanVer
        }
    }
}
