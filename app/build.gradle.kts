import java.io.File
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.modbox.vpn"
    compileSdk = 35

    val keystorePropsFile = rootProject.file("keystore.properties")
    val keystoreProps = Properties().apply {
        if (keystorePropsFile.exists()) {
            keystorePropsFile.inputStream().use { load(it) }
        }
    }
    fun resolveConfigValue(propName: String, keystoreKey: String, envName: String): String {
        val raw = (project.findProperty(propName) as? String)
            ?: keystoreProps.getProperty(keystoreKey)
            ?: keystoreProps.getProperty(propName)
            ?: System.getenv(envName)
            ?: ""
        return raw.trim()
    }
    fun quoteBuildConfigString(value: String): String {
        val escaped = value.replace("\\", "\\\\").replace("\"", "\\\"")
        return "\"$escaped\""
    }
    val logIngestUrl = resolveConfigValue("MODBOX_LOG_INGEST_URL", "logIngestUrl", "MODBOX_LOG_INGEST_URL")
    val logIngestKey = resolveConfigValue("MODBOX_LOG_INGEST_KEY", "logIngestKey", "MODBOX_LOG_INGEST_KEY")

    defaultConfig {
        applicationId = "com.modbox.vpn"
        minSdk = 28
        // Target API 28 (compileSdk 35) so Android permits executing dynamically updated
        // sing-box & usque ARM64 binaries from private app storage without rebuilding the APK.
        targetSdk = 28
        versionCode = 16
        versionName = "1.3.10"

        buildConfigField("String", "LOG_INGEST_URL", quoteBuildConfigString(logIngestUrl))
        buildConfigField("String", "LOG_INGEST_KEY", quoteBuildConfigString(logIngestKey))

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    gradle.taskGraph.whenReady {
        val isReleaseBuild = allTasks.any { task ->
            task.project == project &&
                task.name in setOf(
                    "assembleRelease",
                    "bundleRelease",
                    "packageRelease",
                    "packageReleaseBundle",
                    "generateReleaseBuildConfig",
                    "compileReleaseKotlin"
                )
        }
        if (isReleaseBuild && (logIngestUrl.isBlank() || logIngestKey.isBlank())) {
            throw org.gradle.api.GradleException(
                "Release build requires non-blank MODBOX_LOG_INGEST_URL (logIngestUrl) and " +
                    "MODBOX_LOG_INGEST_KEY (logIngestKey) via -P properties, keystore.properties, or env vars."
            )
        }
    }

    val rawKsPath = keystoreProps.getProperty("storeFile") ?: System.getenv("MODBOX_KEYSTORE_PATH")
    val rawKsPassword = keystoreProps.getProperty("storePassword") ?: System.getenv("MODBOX_KEYSTORE_PASSWORD")
    val rawKeyAliasName = keystoreProps.getProperty("keyAlias") ?: System.getenv("MODBOX_KEY_ALIAS")
    val rawKeyAliasPassword = keystoreProps.getProperty("keyPassword") ?: System.getenv("MODBOX_KEY_PASSWORD")

    val hasExplicitReleaseSigning = !rawKsPath.isNullOrBlank() &&
        !rawKsPassword.isNullOrBlank() &&
        !rawKeyAliasName.isNullOrBlank() &&
        !rawKeyAliasPassword.isNullOrBlank() &&
        file(rawKsPath).exists()

    val fallbackDebugKeystore = File(System.getProperty("user.home"), ".android/debug.keystore")
    val ksPath = if (hasExplicitReleaseSigning) rawKsPath else fallbackDebugKeystore.takeIf { it.exists() }?.absolutePath
    val ksPassword = if (hasExplicitReleaseSigning) rawKsPassword else "android"
    val keyAliasName = if (hasExplicitReleaseSigning) rawKeyAliasName else "androiddebugkey"
    val keyAliasPassword = if (hasExplicitReleaseSigning) rawKeyAliasPassword else "android"
    val hasReleaseSigning = !ksPath.isNullOrBlank() && file(ksPath).exists()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(ksPath!!)
                storePassword = ksPassword
                keyAlias = keyAliasName
                keyPassword = keyAliasPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    lint {
        disable += "ExpiredTargetSdkVersion"
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation(files("libs/hev-socks5-tunnel.aar"))

    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.google.code.gson:gson:2.11.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}
