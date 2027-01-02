#requires -Version 7.6
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\artifacts\bijoushare\installers'),
    [string]$AndroidApk
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
if (-not $IsWindows -or -not [Environment]::Is64BitProcess) { throw 'Build setup with 64-bit PowerShell on Windows.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$version = [string]([xml](Get-Content -LiteralPath (Join-Path $root 'Directory.Build.props') -Raw)).Project.PropertyGroup.Version
if ((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'ClientChangelog.json') -Raw | ConvertFrom-Json)[0].version -cne $version) {
    throw "Add the client changes for $version at the top of Installer/ClientChangelog.json before building."
}
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Use a three-part Windows Installer product version.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
$run = Join-Path $root 'artifacts\installer-build' ([Guid]::NewGuid().ToString('N'))
$payloads = Join-Path $run 'publish'
$setups = Join-Path $run 'setups'
$null = New-Item -ItemType Directory -Path $setups -Force
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) { throw 'Install the Windows .NET Framework 4.x compiler to build the setup launchers.' }

$wixVersion = '5.0.2'
$tools = Join-Path $root 'artifacts\installer-tools\wix'
$wix = Join-Path $tools 'wix.exe'
$util = Join-Path $tools ".wix\extensions\WixToolset.Util.wixext\$wixVersion\wixext5\WixToolset.Util.wixext.dll"
if (-not (Test-Path -LiteralPath $wix)) { & dotnet tool install wix --version $wixVersion --tool-path $tools }
if ((& $wix --version).Split('+')[0] -ne $wixVersion) { throw "Expected WiX $wixVersion at $wix." }
if (-not (Test-Path -LiteralPath $util)) {
    Push-Location -LiteralPath $tools
    try { & $wix extension add "WixToolset.Util.wixext/$wixVersion" } finally { Pop-Location }
}

. (Join-Path $PSScriptRoot 'ClientRelease.ps1')
$signer = Open-ReleaseSigner
try { $publicKey = $signer.ExportMLDsaPublicKey() }
finally { $signer.Dispose() }
Write-Host ('Client update key SHA3-256 ' + [Convert]::ToHexString([Security.Cryptography.SHA3_256]::HashData($publicKey)))
$editions = 'win11','win10'
$updates = [IO.Directory]::CreateDirectory((Join-Path $run 'updates')).FullName
[IO.File]::WriteAllBytes((Join-Path $updates 'ClientUpdate.pub'), $publicKey)

function New-WindowsPackage([string]$role, [string]$edition) {
    $work = [IO.Directory]::CreateDirectory((Join-Path $run $edition)).FullName
    $name = "BijouShare.$role"
    $payload = Join-Path $payloads $edition $role
    $editionLabel = if ($edition -eq 'win10') { 'Windows 10' } else { 'Windows 11' }
    Write-Host "Building $name $version for $editionLabel x64"
    $project = Join-Path $root $name "$name.csproj"
    & dotnet publish $project -c Release -r win-x64 --self-contained true "-p:BijouWindowsEdition=$edition" `
        --artifacts-path (Join-Path $work 'dotnet') -o $payload
    if ($role -eq 'Client') {
        Copy-Item -LiteralPath (Join-Path $updates 'ClientUpdate.pub') -Destination $payload
        & (Join-Path $PSScriptRoot 'Get-Wintun.ps1') -Destination $payload
        $dokan = & (Join-Path $PSScriptRoot 'Get-Dokan.ps1') -Destination $payload
    }
    $assembly = Get-Item -LiteralPath (Join-Path $payload "$name.dll")
    if ($assembly.VersionInfo.ProductVersion.Split('+')[0] -cne $version) { throw "$name is out of sync with version $version." }
    if ($role -eq 'Server') {
        Get-ChildItem -LiteralPath $updates -File | Copy-Item -Destination $payload
        # Build from the same project against the staged service, using the runtime already in its payload.
        $trayOutput = Join-Path $work 'tray'
        & dotnet build $project -c Release -r win-x64 --self-contained true --artifacts-path (Join-Path $work 'tray-dotnet') `
            "-p:BijouWindowsEdition=$edition" "-p:TrayServerAssembly=$($assembly.FullName)" -o $trayOutput
        foreach ($extension in 'exe','dll','deps.json','runtimeconfig.json') {
            Copy-Item -LiteralPath (Join-Path $trayOutput "$name.Tray.$extension") -Destination $payload
        }
    }

    $msi = Join-Path $work "$name.msi"
    & $wix build -arch x64 -ext $util -d "Role=$role" -d "WindowsEdition=$edition" -d "ProductVersion=$version" -d "PublishDir=$payload" `
        -intermediatefolder (Join-Path $work "wix-$role") -pdbtype none -o $msi (Join-Path $PSScriptRoot 'Service.wxs')
    $info = Join-Path $work "$role.AssemblyInfo.cs"
    @"
using System.Reflection;
[assembly: AssemblyTitle("BijouShare $role Setup for $editionLabel x64")]
[assembly: AssemblyProduct("BijouShare $role")]
[assembly: AssemblyCompany("BijouShare")]
[assembly: AssemblyVersion("$version.0")]
[assembly: AssemblyFileVersion("$version.0")]
[assembly: AssemblyInformationalVersion("$version")]
"@ | Set-Content -LiteralPath $info -Encoding utf8
    $exe = Join-Path $setups "$name-$version-$edition-x64-Setup.exe"
    $roleDefine = '/define:' + $role.ToUpperInvariant()
    if ($edition -eq 'win10') { $roleDefine += ';BIJOU_WIN10' }
    $manifest = Join-Path $PSScriptRoot 'setup.manifest'
    $icon = Join-Path $root 'Shared\Icons' "$name.ico"
    $launcherSources = @($info, (Join-Path $PSScriptRoot 'Setup.cs'))
    $launcherReferences = @('/reference:System.Windows.Forms.dll')
    if ($role -eq 'Client') {
        Add-Content -LiteralPath $info -Value ('namespace BijouShare.Installer { internal static class DokanPackage { internal const string Sha256 = "' + $dokan.Hash + '"; } }')
        $launcherReferences += "/resource:$($dokan.Path),BijouShare.Dokan.x64.msi"
    }
    if ($role -eq 'Server') {
        $launcherSources += Join-Path $PSScriptRoot 'ExplorerDesktop.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServerTrayRegistration.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServerInstallAccount.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServerSetupData.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServerInitialSetup.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServerConsoleOwner.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ConsoleOwnerRegistry.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServiceLogon.cs'
        $launcherSources += Join-Path $PSScriptRoot 'ServerAccountMaintenance.cs'
        $launcherReferences += '/reference:System.ServiceProcess.dll','/reference:System.Drawing.dll','/reference:System.Management.dll'
    }
    & $csc /nologo /target:winexe /platform:x64 /optimize+ /warnaserror+ $roleDefine "/win32manifest:$manifest" `
        "/win32icon:$icon" @launcherReferences "/resource:$msi,BijouShare.Package.msi" "/out:$exe" `
        @launcherSources
}

foreach ($edition in $editions) { New-WindowsPackage 'Client' $edition }

# Both server editions distribute exactly the same three signed updates.
$build = & (Join-Path $PSScriptRoot 'Get-AndroidUpdate.ps1') -Destination $updates -Version $version -AndroidApk $AndroidApk
$signer = Open-ReleaseSigner
try {
    foreach ($edition in $editions) {
        $stem = if ($edition -eq 'win10') { 'ClientUpdate.win10' } else { 'ClientUpdate' }
        $package = Join-Path $updates "$stem.msi"
        Copy-Item -LiteralPath (Join-Path $run $edition 'BijouShare.Client.msi') -Destination $package
        $signed = New-ClientReleaseManifest $package $version $signer -WindowsEdition $edition
        [IO.File]::WriteAllBytes((Join-Path $updates "$stem.sig"), $signed)
    }
    $apkSigned = New-ClientReleaseManifest (Join-Path $updates 'AndroidUpdate.apk') $version $signer -AndroidBuild $build
    [IO.File]::WriteAllBytes((Join-Path $updates 'AndroidUpdate.sig'), $apkSigned)
} finally { $signer.Dispose() }
foreach ($edition in $editions) { New-WindowsPackage 'Server' $edition }
foreach ($edition in $editions) {
    $published = Join-Path $payloads $edition
    foreach ($update in Get-ChildItem -LiteralPath $updates -File) {
        if ((Get-FileHash -LiteralPath $update.FullName).Hash -ne (Get-FileHash -LiteralPath (Join-Path $published 'Server' $update.Name)).Hash) {
            throw "$edition server is missing the original $($update.Name)"
        }
    }
    & (Join-Path $PSScriptRoot 'Test-Packages.ps1') -PackageDirectory $setups -PublishDirectory $published -WindowsEdition $edition
}
$null = New-Item -ItemType Directory -Path $output -Force
$checksums = foreach ($setup in Get-ChildItem -LiteralPath $setups -Filter '*.exe' -File | Sort-Object Name) {
    $stream = $setup.OpenRead()
    try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA3_256]::HashData($stream)).ToLowerInvariant() } finally { $stream.Dispose() }
    Copy-Item -LiteralPath $setup.FullName -Destination (Join-Path $output $setup.Name) -Force
    "$hash  $($setup.Name)"
}
$checksums | Set-Content -LiteralPath (Join-Path $output "SHA3-256SUMS-$version.txt") -Encoding utf8
Write-Output "Validated Windows installers are in $output"
