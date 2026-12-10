#requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference = 'Stop'

# Pin the official distribution and the precise DLL loaded by the privileged helper.
$cache = Join-Path $PSScriptRoot '..\artifacts\installer-tools\wintun'
$null = New-Item -ItemType Directory -Path $cache -Force
$archive = Join-Path $cache 'wintun-0.14.1.zip'
$archiveHash = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
    $temporary = Join-Path $cache ([guid]::NewGuid().ToString('N') + '.zip')
    try {
        Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $temporary
        if ((Get-FileHash -LiteralPath $temporary).Hash -ne $archiveHash) { throw 'Wintun download failed verification.' }
        Move-Item -LiteralPath $temporary -Destination $archive
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
    }
}
$inputFile = [IO.File]::OpenRead($archive)
try {
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($inputFile)) -ne $archiveHash) {
        throw 'Cached Wintun archive failed verification. Remove the cached archive and try again.'
    }
    $inputFile.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($inputFile, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        $null = New-Item -ItemType Directory -Path $Destination -Force
        foreach ($pair in @(@('bin/amd64/wintun.dll', 'wintun.dll'), @('LICENSE.txt', 'Wintun-LICENSE.txt'))) {
            $entry = $zip.GetEntry('wintun/' + $pair[0])
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $Destination $pair[1]), $true)
        }
    } finally { $zip.Dispose() }
} finally { $inputFile.Dispose() }
$dll = Join-Path $Destination 'wintun.dll'
if ((Get-FileHash -LiteralPath $dll).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') {
    throw 'Unexpected Wintun x64 binary.'
}
