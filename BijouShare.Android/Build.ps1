# On Windows, use the release profile. Elsewhere, supply its exported public key.
[CmdletBinding()]
param(
    [switch] $UseLocalSdk,
    [string] $AndroidSdkDirectory = $env:ANDROID_HOME,
    [string] $JavaSdkDirectory = $env:JAVA_HOME,
    [string] $OutputDirectory = (Join-Path $PSScriptRoot '..\artifacts\bijoushare\android'),
    [string] $AndroidUpdatePublicKey
)
$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'BijouShare.Android.csproj'
$version = ([xml](Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\Directory.Build.props'))).Project.PropertyGroup.Version
$build = ([xml](Get-Content -Raw -LiteralPath $project)).Project.PropertyGroup.ApplicationVersion
if ((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'AndroidChangelog.json') -Raw | ConvertFrom-Json)[0].version -cne $version) {
    throw "Add the Android changes for $version at the top of BijouShare.Android/AndroidChangelog.json before building."
}
# The app pins a public key at build time. No release signing credentials enter MSBuild.
if ($AndroidUpdatePublicKey) {
    $AndroidUpdatePublicKey = (Resolve-Path -LiteralPath $AndroidUpdatePublicKey).Path
    if ((Get-Item -LiteralPath $AndroidUpdatePublicKey).Length -ne 1952) { throw 'Expected a raw ML-DSA-65 update public key.' }
} else {
    if (-not $IsWindows -or $PSVersionTable.PSVersion -lt [version]'7.6') {
        throw 'Pass -AndroidUpdatePublicKey with ClientUpdate.pub from the Windows release build.'
    }
    . (Join-Path $PSScriptRoot '..\Installer\ClientRelease.ps1')
    $signer = Open-ReleaseSigner
    try { $publicKey = $signer.ExportMLDsaPublicKey() } finally { $signer.Dispose() }
    $directory = New-Item -ItemType Directory -Force -Path $OutputDirectory
    $AndroidUpdatePublicKey = Join-Path $directory.FullName 'ClientUpdate.pub'
    [IO.File]::WriteAllBytes($AndroidUpdatePublicKey, $publicKey)
}
$dotnet = 'dotnet'
$previous = @{}
if ($UseLocalSdk) {
    $root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\artifacts\android')).Path
    $dotnet = Join-Path $root 'dotnet\dotnet.exe'
    $AndroidSdkDirectory = Join-Path $root 'sdk'
    $JavaSdkDirectory = Join-Path $root 'jdk'
    $variables = @{
        DOTNET_ROOT = (Join-Path $root 'dotnet')
        DOTNET_CLI_HOME = (Join-Path $root 'home')
        NUGET_PACKAGES = (Join-Path $root 'nuget')
        ANDROID_USER_HOME = (Join-Path $root 'android-home')
        ANDROID_HOME = $AndroidSdkDirectory
        ANDROID_SDK_ROOT = $AndroidSdkDirectory
        JAVA_HOME = $JavaSdkDirectory
        PATH = "$root\dotnet;$JavaSdkDirectory\bin;$env:PATH"
    }
}
$options = @("-p:AndroidUpdatePublicKey=$AndroidUpdatePublicKey")
if ($AndroidSdkDirectory) { $options += "-p:AndroidSdkDirectory=$AndroidSdkDirectory" }
if ($JavaSdkDirectory) { $options += "-p:JavaSdkDirectory=$JavaSdkDirectory" }

try {
    if ($UseLocalSdk) {
        foreach ($key in $variables.Keys) {
            $previous[$key] = [Environment]::GetEnvironmentVariable($key)
            [Environment]::SetEnvironmentVariable($key, $variables[$key])
        }
    }
    & $dotnet publish $project -c Release -o $OutputDirectory @options
    if ($LASTEXITCODE) { throw 'Publishing BijouShare for Android failed.' }
} finally {
    foreach ($key in $previous.Keys) { [Environment]::SetEnvironmentVariable($key, $previous[$key]) }
}
$apk = Get-Item -LiteralPath (Join-Path $OutputDirectory 'com.tizzyt.bijoushare-Signed.apk')
$target = Join-Path $apk.DirectoryName "BijouShare-Android-$version-$build.apk"
Copy-Item -LiteralPath $apk.FullName -Destination $target -Force
Get-FileHash -Algorithm SHA256 -LiteralPath $target | Format-List
