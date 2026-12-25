package com.modbox.vpn.core

import android.content.Context
import android.os.Build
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
 * Resolves native ARM64 binaries (`sing-box` and `usque`).
 *
 * On Android `targetSdk >= 29` (API 29+), W^X SELinux forbids executing binaries from
 * `filesDir/bin/`, so bundled `jniLibs` (`libsingbox.so` and `libusque.so` in
 * `applicationInfo.nativeLibraryDir`) are always used and any legacy dynamic binaries are
 * purged. On `targetSdk < 29`, verified dynamic ELF binaries in `${filesDir}/bin/` can
 * override bundled binaries.
 */
object CoreBinaryManager {
    private const val SINGBOX_BIN_NAME = "sing-box"
    private const val USQUE_BIN_NAME = "usque"
    internal const val BUNDLED_SINGBOX_FALLBACK_VER = "1.14.11"
    internal const val BUNDLED_USQUE_FALLBACK_VER = "5.0.0"
    private val USQUE_VERSION_REGEX = Regex("usque\\s+version:\\s*v?(\\d+(?:\\.\\d+)+)", RegexOption.IGNORE_CASE)

    @Volatile
    private var cachedSingboxVer: Pair<String, String>? = null

    fun supportsDynamicCoreExecution(context: Context): Boolean =
        supportsDynamicCoreExecution(context.applicationContext.applicationInfo.targetSdkVersion)

    internal fun supportsDynamicCoreExecution(targetSdkVersion: Int): Boolean =
        targetSdkVersion < Build.VERSION_CODES.Q

    fun purgeLegacyDynamicBinaries(context: Context): Int {
        val dir = File(context.applicationContext.filesDir, "bin")
        if (!dir.exists() || !dir.isDirectory) return 0
        val artifacts = listOf(
            SINGBOX_BIN_NAME,
            "$SINGBOX_BIN_NAME.bak",
            "$SINGBOX_BIN_NAME.new",
            ".singbox_version",
            USQUE_BIN_NAME,
            "$USQUE_BIN_NAME.bak",
            "$USQUE_BIN_NAME.new",
            ".usque_version"
        )
        var removedCount = 0
        var removedSingbox = false
        for (name in artifacts) {
            val f = File(dir, name)
            if (f.exists() && runCatching { f.delete() }.getOrDefault(false)) {
                removedCount++
                if (name.contains("singbox", ignoreCase = true) || name.startsWith(SINGBOX_BIN_NAME)) {
                    removedSingbox = true
                }
            }
        }
        if (removedSingbox) {
            invalidateVersionCache()
        }
        val remaining = dir.listFiles()
        if (remaining != null && remaining.isEmpty()) {
            runCatching { dir.delete() }
        }
        return removedCount
    }

    fun binDir(context: Context): File =
        File(context.applicationContext.filesDir, "bin").apply { mkdirs() }

    internal fun shouldPreferDynamicVersion(dynamicVer: String?, bundledVer: String): Boolean {
        val cleanDyn = dynamicVer?.trim()?.trimStart('v', 'V').orEmpty()
        if (cleanDyn.isEmpty()) return false
        return UpdaterManager.isNewer(cleanDyn, bundledVer)
    }

    internal fun parseUsqueVersionOutput(output: String): String? =
        USQUE_VERSION_REGEX.find(output)?.groupValues?.get(1)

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

    private fun safeProbeSingboxBinaryVersion(bin: File): String? {
        return try {
            chmodExecutable(bin)
            val proc = ProcessBuilder(bin.absolutePath, "version")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader(Charsets.UTF_8).readText()
            proc.waitFor()
            val first = out.lineSequence().firstOrNull { it.isNotBlank() }?.trim() ?: ""
            Regex("(\\d+\\.\\d+(?:\\.\\d+)?)").find(first)?.groupValues?.get(1)
        } catch (_: Throwable) {
            null
        }
    }

    private fun safeProbeUsqueBinaryVersion(bin: File): String? {
        return try {
            chmodExecutable(bin)
            val proc = ProcessBuilder(bin.absolutePath, "version")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader(Charsets.UTF_8).readText()
            proc.waitFor()
            parseUsqueVersionOutput(out)
        } catch (_: Throwable) {
            null
        }
    }

    private fun resolveActiveDynamicSingbox(context: Context): File? {
        if (!supportsDynamicCoreExecution(context)) {
            purgeLegacyDynamicBinaries(context)
            return null
        }
        val dir = binDir(context)
        val dyn = File(dir, SINGBOX_BIN_NAME)
        if (!isValidElfBinary(dyn)) return null

        val verFile = File(dir, ".singbox_version")
        val fileVer = runCatching {
            verFile.takeIf { it.isFile }?.readText(Charsets.UTF_8)?.trim()?.trimStart('v', 'V')
        }.getOrNull().orEmpty()
        val dynamicVer = fileVer.ifBlank { safeProbeSingboxBinaryVersion(dyn).orEmpty() }

        if (!shouldPreferDynamicVersion(dynamicVer, BUNDLED_SINGBOX_FALLBACK_VER)) {
            runCatching { dyn.delete() }
            runCatching { File(dir, "$SINGBOX_BIN_NAME.bak").delete() }
            runCatching { verFile.delete() }
            invalidateVersionCache()
            return null
        }
        chmodExecutable(dyn)
        return dyn
    }

    private fun resolveActiveDynamicUsque(context: Context): File? {
        if (!supportsDynamicCoreExecution(context)) {
            purgeLegacyDynamicBinaries(context)
            return null
        }
        val dir = binDir(context)
        val dyn = File(dir, USQUE_BIN_NAME)
        if (!isValidElfBinary(dyn)) return null

        val verFile = File(dir, ".usque_version")
        val fileVer = runCatching {
            verFile.takeIf { it.isFile }?.readText(Charsets.UTF_8)?.trim()?.trimStart('v', 'V')
        }.getOrNull().orEmpty()
        val dynamicVer = fileVer.ifBlank { safeProbeUsqueBinaryVersion(dyn).orEmpty() }

        if (!shouldPreferDynamicVersion(dynamicVer, BUNDLED_USQUE_FALLBACK_VER)) {
            runCatching { dyn.delete() }
            runCatching { File(dir, "$USQUE_BIN_NAME.bak").delete() }
            runCatching { verFile.delete() }
            return null
        }
        chmodExecutable(dyn)
        return dyn
    }

    fun isUsingDynamicSingbox(context: Context): Boolean = resolveActiveDynamicSingbox(context) != null
    fun isUsingDynamicUsque(context: Context): Boolean = resolveActiveDynamicUsque(context) != null

    fun resolveSingboxBinary(context: Context): File {
        resolveActiveDynamicSingbox(context)?.let { return it }
        val bundled = File(context.applicationContext.applicationInfo.nativeLibraryDir, "libsingbox.so")
        runCatching { bundled.setExecutable(true, false) }
        return bundled
    }

    fun resolveUsqueBinary(context: Context): File {
        resolveActiveDynamicUsque(context)?.let { return it }
        val bundled = File(context.applicationContext.applicationInfo.nativeLibraryDir, "libusque.so")
        runCatching { bundled.setExecutable(true, false) }
        return bundled
    }

    fun invalidateVersionCache() {
        cachedSingboxVer = null
    }

    fun probeSingboxVersion(context: Context): String {
        val dyn = resolveActiveDynamicSingbox(context)
        val bin = dyn ?: File(context.applicationContext.applicationInfo.nativeLibraryDir, "libsingbox.so").also {
            runCatching { it.setExecutable(true, false) }
        }
        val cacheKey = "${bin.absolutePath}:${bin.lastModified()}:${bin.length()}"
        cachedSingboxVer?.let { (k, v) -> if (k == cacheKey) return v }

        val parsed = if (bin.exists() && bin.isFile) safeProbeSingboxBinaryVersion(bin) else null
        val ver = parsed?.takeIf { it.isNotBlank() }
            ?: if (dyn != null) {
                runCatching {
                    File(binDir(context), ".singbox_version").takeIf { it.exists() }?.readText(Charsets.UTF_8)?.trim()?.trimStart('v', 'V')
                }.getOrNull()?.takeIf { it.isNotBlank() }
            } else {
                null
            }
            ?: BUNDLED_SINGBOX_FALLBACK_VER
        cachedSingboxVer = cacheKey to ver
        return ver
    }

    fun probeUsqueVersion(context: Context): String {
        val dyn = resolveActiveDynamicUsque(context)
        if (dyn != null) {
            val vFile = File(binDir(context), ".usque_version")
            val fileVer = runCatching {
                vFile.takeIf { it.exists() }?.readText(Charsets.UTF_8)?.trim()?.trimStart('v', 'V')
            }.getOrNull().orEmpty()
            if (fileVer.isNotBlank()) return fileVer
            return safeProbeUsqueBinaryVersion(dyn) ?: BUNDLED_USQUE_FALLBACK_VER
        }
        val bundled = File(context.applicationContext.applicationInfo.nativeLibraryDir, "libusque.so")
        if (bundled.exists() && bundled.isFile) {
            safeProbeUsqueBinaryVersion(bundled)?.let { return it }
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
            if (!supportsDynamicCoreExecution(context)) {
                throw IOException("Dynamic core execution is disabled on Android targetSdk >= 29; bundled cores are used.")
            }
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
            if (!supportsDynamicCoreExecution(context)) {
                throw IOException("Dynamic core execution is disabled on Android targetSdk >= 29; bundled cores are used.")
            }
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

            val detectedVer = safeProbeUsqueBinaryVersion(tmpBin)
                ?: versionTag.trimStart('v', 'V')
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

            File(dir, ".usque_version").writeText(detectedVer, Charsets.UTF_8)
            AppRepository.addLog("UPDATER", "Installed dynamic usque v$detectedVer to ${finalBin.absolutePath}")
            detectedVer
        }
    }
}
