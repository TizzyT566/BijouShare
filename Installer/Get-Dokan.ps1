#requires -Version 7.6
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$version = '2.3.1.1000'
$cache = Join-Path $PSScriptRoot "..\artifacts\installer-tools\dokan\$version"
$null = New-Item -ItemType Directory -Path $cache -Force

function Get-VerifiedAsset([string]$Name, [string]$Uri, [string]$Hash) {
    $path = Join-Path $cache $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $temporary = Join-Path $cache ([Guid]::NewGuid().ToString('N') + '.download')
        try {
            Invoke-WebRequest -Uri $Uri -OutFile $temporary
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $temporary).Hash -ne $Hash) { throw "Invalid download for $Name." }
            Move-Item -LiteralPath $temporary -Destination $path
        } finally {
            if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
        }
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash -ne $Hash) {
        throw "Cached $Name failed verification. Remove that file from $cache and rebuild."
    }
    return $path
}

$hash = '69FF8CB37BFEC3A75921C85FFD1C6370B50A9EC4ECEF2CF3A009D488DCBF5465'
$msi = Get-VerifiedAsset 'Dokan_x64.msi' "https://github.com/dokan-dev/dokany/releases/download/v$version/Dokan_x64.msi" $hash
$signature = Get-AuthenticodeSignature -LiteralPath $msi
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '7BCFE8FE4BF821AC83AAD6D7ED60F4D21194E5E0') {
    throw 'The official Dokan x64 MSI signature could not be verified.'
}

# Install the exact corresponding source and all notices for offline access.
# Only the setup launcher embeds the driver MSI. The signed update has no driver installer.
$source = Get-VerifiedAsset "dokany-$version.zip" "https://codeload.github.com/dokan-dev/dokany/zip/refs/tags/v$version" 'E017405580BF1CEDE17A7D5FE0D310571FF81DBB10CF4C9F8033FF89EE477FC8'
$gpl = Get-VerifiedAsset 'GPL-3.0.txt' 'https://www.gnu.org/licenses/gpl-3.0.txt' '3972DC9744F6499F0F9B2DBF76696F2AE7AD8AF9B23DDE66D6AF86C9DFB36986'
$binding = Get-VerifiedAsset 'DokanNet-MIT.txt' 'https://raw.githubusercontent.com/dokan-dev/dokan-dotnet/e67b7afd6fa3d97ed38c88393d496ab3b1356021/license.txt' '2481E64DA7CAAE6558A6B99C70575C8F32DD342C556052B4D9CE995BE530649A'
$notices = Join-Path $Destination 'ThirdParty\Dokan'
$null = New-Item -ItemType Directory -Path $notices -Force
Copy-Item -LiteralPath $source,$gpl,$binding,(Join-Path $PSScriptRoot 'Dokan-NOTICE.txt') -Destination $notices -Force
$zip = [IO.Compression.ZipFile]::OpenRead($source)
try {
    foreach ($name in 'license.lgpl.txt','license.mit.txt') {
        $entry = $zip.GetEntry("dokany-$version/$name")
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $notices $name), $true)
    }
} finally { $zip.Dispose() }

[pscustomobject]@{ Path = $msi; Hash = $hash }
