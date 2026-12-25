package com.modbox.vpn.core

import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class CoreBinaryManagerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class StubContext : ContextWrapper(null) {
        lateinit var testFilesDir: File
        lateinit var testAppInfo: ApplicationInfo
        override fun getApplicationContext(): Context = this
        override fun getFilesDir(): File = testFilesDir
        override fun getApplicationInfo(): ApplicationInfo = testAppInfo
    }

    private fun newFakeContext(filesDir: File, nativeLibDir: File, targetSdkVersion: Int = 28): Context {
        val unsafeClass = Class.forName("sun.misc.Unsafe")
        val unsafe = unsafeClass.getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null)
        val allocate = unsafeClass.getMethod("allocateInstance", Class::class.java)

        val appInfo = allocate.invoke(unsafe, ApplicationInfo::class.java) as ApplicationInfo
        appInfo.nativeLibraryDir = nativeLibDir.absolutePath
        appInfo.targetSdkVersion = targetSdkVersion

        val ctx = allocate.invoke(unsafe, StubContext::class.java) as StubContext
        ctx.testFilesDir = filesDir
        ctx.testAppInfo = appInfo
        return ctx
    }

    private fun writeValidElfStub(file: File) {
        val bytes = ByteArray(70_000)
        bytes[0] = 0x7F.toByte()
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        file.parentFile?.mkdirs()
        file.writeBytes(bytes)
    }

    @Test
    fun bundledFallbackConstantsMatchV11411AndV500() {
        assertEquals("1.14.11", CoreBinaryManager.BUNDLED_SINGBOX_FALLBACK_VER)
        assertEquals("5.0.0", CoreBinaryManager.BUNDLED_USQUE_FALLBACK_VER)
    }

    @Test
    fun shouldPreferDynamicVersionRequiresStrictlyNewerSemver() {
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion(null, "1.14.11"))
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion("", "1.14.11"))
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion("   ", "1.14.11"))
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion("1.14.9", "1.14.11"))
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion("v1.14.11", "1.14.11"))
        assertTrue(CoreBinaryManager.shouldPreferDynamicVersion("1.14.12", "1.14.11"))
        assertTrue(CoreBinaryManager.shouldPreferDynamicVersion("v5.0.1", "5.0.0"))
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion("4.2.1", "5.0.0"))
        assertFalse(CoreBinaryManager.shouldPreferDynamicVersion("5.0.0", "5.0.0"))
    }

    @Test
    fun parseUsqueVersionOutputHandlesStderrConfigNotFoundPrefix() {
        val output = """
            2026/12/25 20:41:12 EET Config file not found: failed to open config file: open config.json: No such file or directory
            2026/12/25 20:41:12 EET You may only use the register command to generate one.
            usque version: v5.0.0
            Commit: 671805cc9fd54748ace416710c886d556fb33bd0
            Build Date: 2026-12-13T20:51:44Z
        """.trimIndent()

        assertEquals("5.0.0", CoreBinaryManager.parseUsqueVersionOutput(output))
        assertEquals("5.1.2", CoreBinaryManager.parseUsqueVersionOutput("USQUE VERSION: 5.1.2"))
        assertNull(CoreBinaryManager.parseUsqueVersionOutput("2026/12/25 20:41:12 EET Config file not found"))
    }

    @Test
    fun staleDynamicBinariesAreCleanedUpAndFallbackToBundled() {
        val filesDir = tempFolder.newFolder("files_stale")
        val nativeDir = tempFolder.newFolder("native_stale")
        val ctx = newFakeContext(filesDir, nativeDir)
        CoreBinaryManager.invalidateVersionCache()

        val binDir = File(filesDir, "bin").apply { mkdirs() }
        val dynSb = File(binDir, "sing-box").also { writeValidElfStub(it) }
        val dynSbBak = File(binDir, "sing-box.bak").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val dynSbVer = File(binDir, ".singbox_version").apply { writeText("1.14.9") }

        val dynUq = File(binDir, "usque").also { writeValidElfStub(it) }
        val dynUqBak = File(binDir, "usque.bak").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val dynUqVer = File(binDir, ".usque_version").apply { writeText("4.2.1") }

        assertFalse(CoreBinaryManager.isUsingDynamicSingbox(ctx))
        assertEquals(File(nativeDir, "libsingbox.so").absolutePath, CoreBinaryManager.resolveSingboxBinary(ctx).absolutePath)
        assertFalse(dynSb.exists())
        assertFalse(dynSbBak.exists())
        assertFalse(dynSbVer.exists())
        assertEquals("1.14.11", CoreBinaryManager.probeSingboxVersion(ctx))

        assertFalse(CoreBinaryManager.isUsingDynamicUsque(ctx))
        assertEquals(File(nativeDir, "libusque.so").absolutePath, CoreBinaryManager.resolveUsqueBinary(ctx).absolutePath)
        assertFalse(dynUq.exists())
        assertFalse(dynUqBak.exists())
        assertFalse(dynUqVer.exists())
        assertEquals("5.0.0", CoreBinaryManager.probeUsqueVersion(ctx))
    }

    @Test
    fun newerDynamicBinariesArePreferredAndPreserved() {
        val filesDir = tempFolder.newFolder("files_newer")
        val nativeDir = tempFolder.newFolder("native_newer")
        val ctx = newFakeContext(filesDir, nativeDir)
        CoreBinaryManager.invalidateVersionCache()

        val binDir = File(filesDir, "bin").apply { mkdirs() }
        val dynSb = File(binDir, "sing-box").also { writeValidElfStub(it) }
        File(binDir, ".singbox_version").writeText("1.15.0")

        val dynUq = File(binDir, "usque").also { writeValidElfStub(it) }
        File(binDir, ".usque_version").writeText("5.1.0")

        assertTrue(CoreBinaryManager.isUsingDynamicSingbox(ctx))
        assertEquals(dynSb.absolutePath, CoreBinaryManager.resolveSingboxBinary(ctx).absolutePath)
        assertTrue(dynSb.exists())
        assertEquals("1.15.0", CoreBinaryManager.probeSingboxVersion(ctx))

        assertTrue(CoreBinaryManager.isUsingDynamicUsque(ctx))
        assertEquals(dynUq.absolutePath, CoreBinaryManager.resolveUsqueBinary(ctx).absolutePath)
        assertTrue(dynUq.exists())
        assertEquals("5.1.0", CoreBinaryManager.probeUsqueVersion(ctx))
    }

    @Test
    fun targetSdk35AlwaysUsesBundledAndPurgesDynamicBinaries() {
        val filesDir = tempFolder.newFolder("files_api35")
        val nativeDir = tempFolder.newFolder("native_api35")
        val ctx = newFakeContext(filesDir, nativeDir, targetSdkVersion = 35)
        CoreBinaryManager.invalidateVersionCache()

        val binDir = File(filesDir, "bin").apply { mkdirs() }
        val dynSb = File(binDir, "sing-box").also { writeValidElfStub(it) }
        File(binDir, ".singbox_version").writeText("1.15.0")
        val dynUq = File(binDir, "usque").also { writeValidElfStub(it) }
        File(binDir, ".usque_version").writeText("5.1.0")

        assertFalse(CoreBinaryManager.supportsDynamicCoreExecution(ctx))
        assertFalse(CoreBinaryManager.isUsingDynamicSingbox(ctx))
        assertEquals(File(nativeDir, "libsingbox.so").absolutePath, CoreBinaryManager.resolveSingboxBinary(ctx).absolutePath)
        assertFalse(dynSb.exists())
        assertEquals("1.14.11", CoreBinaryManager.probeSingboxVersion(ctx))

        assertFalse(CoreBinaryManager.isUsingDynamicUsque(ctx))
        assertEquals(File(nativeDir, "libusque.so").absolutePath, CoreBinaryManager.resolveUsqueBinary(ctx).absolutePath)
        assertFalse(dynUq.exists())
        assertEquals("5.0.0", CoreBinaryManager.probeUsqueVersion(ctx))
    }
}
