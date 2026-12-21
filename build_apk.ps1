param(
    [switch]$Debug,
    [switch]$Install,
    [string]$Device = "",
    [string]$LogIngestUrl = "",
    [string]$LogIngestKey = ""
)
$ErrorActionPreference = 'Stop'
if (-not $env:JAVA_HOME -or -not (Test-Path $env:JAVA_HOME)) {
    $env:JAVA_HOME = 'C:\Program Files\Microsoft\jdk-17.0.21.102-hotspot'
}
if (-not $env:ANDROID_HOME -or -not (Test-Path $env:ANDROID_HOME)) {
    $env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
}

$gradleBuildText = Get-Content -Path '.\app\build.gradle.kts' -Raw -Encoding UTF8
$verMatch = [regex]::Match($gradleBuildText, 'versionName\s*=\s*"([^"]+)"')
if (-not $verMatch.Success) {
    throw 'Failed to parse versionName from app/build.gradle.kts'
}
$appVersion = $verMatch.Groups[1].Value.Trim()

$keystoreProps = @{}
if (Test-Path '.\keystore.properties') {
    foreach ($line in (Get-Content -Path '.\keystore.properties' -Encoding UTF8)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#') -or -not $trimmed.Contains('=')) { continue }
        $idx = $trimmed.IndexOf('=')
        $k = $trimmed.Substring(0, $idx).Trim()
        $v = $trimmed.Substring($idx + 1).Trim()
        $keystoreProps[$k] = $v
    }
}

$cliOrEnvUrl = if ($LogIngestUrl) { $LogIngestUrl.Trim() } elseif ($env:MODBOX_LOG_INGEST_URL) { $env:MODBOX_LOG_INGEST_URL.Trim() } else { "" }
$cliOrEnvKey = if ($LogIngestKey) { $LogIngestKey.Trim() } elseif ($env:MODBOX_LOG_INGEST_KEY) { $env:MODBOX_LOG_INGEST_KEY.Trim() } else { "" }

$effectiveIngestUrl = if ($cliOrEnvUrl) { $cliOrEnvUrl } elseif ($keystoreProps['logIngestUrl']) { $keystoreProps['logIngestUrl'] } elseif ($keystoreProps['MODBOX_LOG_INGEST_URL']) { $keystoreProps['MODBOX_LOG_INGEST_URL'] } else { "" }
$effectiveIngestKey = if ($cliOrEnvKey) { $cliOrEnvKey } elseif ($keystoreProps['logIngestKey']) { $keystoreProps['logIngestKey'] } elseif ($keystoreProps['MODBOX_LOG_INGEST_KEY']) { $keystoreProps['MODBOX_LOG_INGEST_KEY'] } else { "" }

if (-not $Debug) {
    if ([string]::IsNullOrWhiteSpace($effectiveIngestUrl) -or [string]::IsNullOrWhiteSpace($effectiveIngestKey)) {
        throw 'Release build aborted: LOG_INGEST_URL and LOG_INGEST_KEY must be configured via -LogIngestUrl/-LogIngestKey, env MODBOX_LOG_INGEST_*, or keystore.properties.'
    }
}

$gradleArgs = @('--no-daemon')
if ($cliOrEnvUrl) {
    $gradleArgs += "-PMODBOX_LOG_INGEST_URL=$cliOrEnvUrl"
}
if ($cliOrEnvKey) {
    $gradleArgs += "-PMODBOX_LOG_INGEST_KEY=$cliOrEnvKey"
}

if ($Debug) {
    Write-Host "[1/2] Building ModBox VPN Android v$appVersion APK (Debug)..."
    & .\gradlew.bat assembleDebug @gradleArgs
    if ($LASTEXITCODE -ne 0) { throw 'Gradle build failed' }
    $apk = Get-Item '.\app\build\outputs\apk\debug\app-debug.apk'
} else {
    Write-Host "[1/2] Building ModBox VPN Android v$appVersion APK (Release + R8)..."
    & .\gradlew.bat assembleRelease @gradleArgs
    if ($LASTEXITCODE -ne 0) { throw 'Gradle build failed' }
    $signedApk = '.\app\build\outputs\apk\release\app-release.apk'
    $unsignedApk = '.\app\build\outputs\apk\release\app-release-unsigned.apk'
    if (Test-Path $signedApk) {
        $apk = Get-Item $signedApk
    } elseif (Test-Path $unsignedApk) {
        $apk = Get-Item $unsignedApk
    } else {
        throw 'Release APK not found in app/build/outputs/apk/release/'
    }
}

$outApk = ".\ModBoxVPN-android-$appVersion.apk"
Copy-Item $apk.FullName $outApk -Force
$mb = [math]::Round((Get-Item $outApk).Length / 1MB, 2)
Write-Host "SUCCESS: $outApk ($mb MB)"

if (-not $Debug) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    $foundUrl = $false
    $foundHeader = $false
    $foundKey = $false
    $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $outApk).Path)
    try {
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName -match '^classes\d*\.dex$') {
                $ms = New-Object System.IO.MemoryStream
                $stream = $entry.Open()
                try {
                    $stream.CopyTo($ms)
                } finally {
                    $stream.Dispose()
                }
                $dexStr = $latin1.GetString($ms.ToArray())
                $ms.Dispose()
                if ($dexStr.Contains($effectiveIngestUrl)) { $foundUrl = $true }
                if ($dexStr.Contains('X-ModBox-Ingest-Key')) { $foundHeader = $true }
                if ($dexStr.Contains($effectiveIngestKey)) { $foundKey = $true }
            }
        }
    } finally {
        $zip.Dispose()
    }
    if (-not $foundUrl) { throw "Release APK verification failed: ingest URL missing from classes*.dex" }
    if (-not $foundHeader) { throw "Release APK verification failed: X-ModBox-Ingest-Key header missing from classes*.dex" }
    if (-not $foundKey) { throw "Release APK verification failed: ingest key missing from classes*.dex" }
    Write-Host "Verified classes*.dex telemetry configuration (URL, header, and $($effectiveIngestKey.Length)-char key embedded)."
}

$apksigner = Join-Path $env:ANDROID_HOME 'build-tools\35.0.0\apksigner.bat'
if (Test-Path $apksigner) {
    & $apksigner verify --print-certs $outApk
}

if ($Install) {
    Write-Host '[2/2] Installing APK via ADB...'
    if ($Device) {
        adb -s $Device install -r $outApk
    } else {
        adb install -r $outApk
    }
}
