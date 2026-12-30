#requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][string]$Version,
    [string]$AndroidApk
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$android = Join-Path $root 'BijouShare.Android'
$project = ([xml](Get-Content -Raw -LiteralPath (Join-Path $android 'BijouShare.Android.csproj'))).Project.PropertyGroup
$build = [int]$project.ApplicationVersion
$local = Join-Path $root 'artifacts\android'
$localSdk = Test-Path -LiteralPath (Join-Path $local 'sdk\build-tools') -PathType Container
$sdk = if ($localSdk) { Join-Path $local 'sdk' }
    elseif ($env:ANDROID_HOME) { $env:ANDROID_HOME }
    elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT }
    else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
$java = if (Test-Path -LiteralPath (Join-Path $local 'jdk\bin\java.exe')) { Join-Path $local 'jdk\bin\java.exe' }
    elseif ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\java.exe' }
    else { 'java.exe' }
$tools = Get-ChildItem -LiteralPath (Join-Path $sdk 'build-tools') -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' } | Sort-Object { [version]$_.Name } -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $tools) { throw 'Android SDK build tools are required to verify the update APK.' }

$key = Join-Path $Destination 'ClientUpdate.pub'
if (-not $AndroidApk) {
    $useLocal = $localSdk -and (Test-Path -LiteralPath (Join-Path $local 'dotnet\dotnet.exe')) -and
        (Test-Path -LiteralPath (Join-Path $local 'jdk\bin\java.exe'))
    & (Join-Path $android 'Build.ps1') -UseLocalSdk:$useLocal -AndroidUpdatePublicKey $key | Out-Host
    $AndroidApk = Join-Path $root "artifacts\bijoushare\android\BijouShare-Android-$Version-$build.apk"
}
# Inspect the exact staged file before the release signer authenticates its bytes.
$apk = Join-Path $Destination 'AndroidUpdate.apk'
$size = (Get-Item -LiteralPath $AndroidApk).Length
if ($size -le 0 -or $size -gt 128MB) { throw 'Invalid APK size.' }
Copy-Item -LiteralPath $AndroidApk -Destination $apk
$certificate = & $java -jar (Join-Path $tools 'lib\apksigner.jar') verify --verbose --print-certs $apk
if ($certificate -cnotcontains 'Number of signers: 1' -or
    -not ($certificate -cmatch '^Verified using v[23] .*: true$')) { throw 'Expected one APK signer using APK signature scheme v2 or v3.' }
$digest = @(($certificate -cmatch '^Signer #1 certificate SHA-256 digest: ') -replace '^.*: ', '')
if ($digest.Count -ne 1 -or $digest[0] -notmatch '^[a-f0-9]{64}$' -or
    ($env:BIJOUSHARE_ANDROID_SIGNER_SHA256 -and $env:BIJOUSHARE_ANDROID_SIGNER_SHA256 -ne $digest[0])) {
    throw 'Unexpected Android signing certificate.'
}
Write-Host "Android signing certificate SHA-256 $($digest[0])"
$badging = & (Join-Path $tools 'aapt2.exe') dump badging $apk
$expected = "package: name='$($project.ApplicationId)' versionCode='$build' versionName='$Version'"
if (-not $badging[0].StartsWith($expected, [StringComparison]::Ordinal) -or $badging[0] -match ' split=' -or
    $badging -cnotcontains "native-code: 'arm64-v8a' 'x86_64'") {
    throw "Expected the universal BijouShare Android APK for $Version ($build)."
}

$zip = [IO.Compression.ZipFile]::OpenRead($apk)
try {
    $entry = $zip.GetEntry('assets/ClientUpdate.pub')
    if (-not $entry -or $entry.Length -ne 1952) { throw 'Missing APK update key.' }
    $stream = $entry.Open()
    try {
        if ((Get-FileHash -InputStream $stream).Hash -ne (Get-FileHash -LiteralPath $key).Hash) { throw 'Wrong APK update key.' }
    } finally { $stream.Dispose() }
    $entry = $zip.GetEntry('assets/AndroidChangelog.json')
    if (-not $entry -or $entry.Length -gt 128KB) { throw 'Missing or oversized APK changelog.' }
    $reader = [IO.StreamReader]::new($entry.Open())
    try { $notes = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $source = [IO.File]::ReadAllText((Join-Path $android 'AndroidChangelog.json'))
    if ($notes.ReplaceLineEndings() -cne $source.ReplaceLineEndings() -or
        ($notes | ConvertFrom-Json)[0].version -cne $Version) { throw 'Stale APK changelog.' }
} finally { $zip.Dispose() }
return $build
