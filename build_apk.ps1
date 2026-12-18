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

$gradleArgs = @('--no-daemon')
$resolvedIngestUrl = if ($LogIngestUrl) { $LogIngestUrl } else { $env:MODBOX_LOG_INGEST_URL }
$resolvedIngestKey = if ($LogIngestKey) { $LogIngestKey } else { $env:MODBOX_LOG_INGEST_KEY }
if ($resolvedIngestUrl) {
    $gradleArgs += "-PMODBOX_LOG_INGEST_URL=$resolvedIngestUrl"
}
if ($resolvedIngestKey) {
    $gradleArgs += "-PMODBOX_LOG_INGEST_KEY=$resolvedIngestKey"
}

if ($Debug) {
    Write-Host '[1/2] Building ModBox VPN Android APK (Debug)...'
    & .\gradlew.bat assembleDebug @gradleArgs
    if ($LASTEXITCODE -ne 0) { throw 'Gradle build failed' }
    $apk = Get-Item '.\app\build\outputs\apk\debug\app-debug.apk'
} else {
    Write-Host '[1/2] Building ModBox VPN Android APK (Release + R8)...'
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

$outApk = '.\ModBoxVPN-android-1.3.3.apk'
Copy-Item $apk.FullName $outApk -Force
$mb = [math]::Round((Get-Item $outApk).Length / 1MB, 2)
Write-Host "SUCCESS: $outApk ($mb MB)"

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
