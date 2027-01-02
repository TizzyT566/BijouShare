#requires -Version 7.6
# Signing happens only on the build machine. The packages carry a public
# verification key. A server has no authority to issue new client releases.
function Open-ReleaseSigner {
    if (-not [Security.Cryptography.MLDsa]::IsSupported) { throw 'This build requires Windows ML-DSA support.' }
    $directory = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'BijouShare\ReleaseSigning'
    $null = [IO.Directory]::CreateDirectory($directory)
    $path = Join-Path $directory 'client-v1.dpapi'
    if (-not [IO.File]::Exists($path)) {
        $newKey = [Security.Cryptography.MLDsa]::GenerateKey([Security.Cryptography.MLDsaAlgorithm]::MLDsa65)
        try {
            $encoded = $newKey.ExportPkcs8PrivateKey()
            try { $sealed = [Security.Cryptography.ProtectedData]::Protect($encoded, $null, 'CurrentUser') }
            finally { [Array]::Clear($encoded) }
            $file = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
            try { $file.Write($sealed, 0, $sealed.Length); $file.Flush($true) }
            finally { $file.Dispose() }
            Write-Host "Created a new Windows user-protected client release key in $directory. Keep this build profile for future updates."
        } finally { $newKey.Dispose() }
    }
    $encoded = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path), $null, 'CurrentUser')
    try { return [Security.Cryptography.MLDsa]::ImportPkcs8PrivateKey($encoded) }
    finally { [Array]::Clear($encoded) }
}

function New-ClientReleaseManifest([string]$package, [version]$version, $signer, [int]$AndroidBuild,
                                  [ValidateSet('win10','win11')][string]$WindowsEdition = 'win11') {
    $stream = [IO.File]::OpenRead($package)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 128MB) { throw 'Invalid update package size.' }
        if ($PSBoundParameters.ContainsKey('AndroidBuild')) {
            if ($PSBoundParameters.ContainsKey('WindowsEdition')) { throw 'Choose a single target platform.' }
            if ($AndroidBuild -le 0) { throw 'Invalid Android version code.' }
            $header = [byte[]]::new(54)
            [Text.Encoding]::ASCII.GetBytes('BSAU0001').CopyTo($header, 0)
            [BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder($AndroidBuild)).CopyTo($header, 50)
        } else {
            $header = [byte[]]::new(50)
            # Bind the edition inside the signed data. Older Windows clients
            # continue to accept only the original native Windows 11 format.
            $magic = if ($WindowsEdition -eq 'win10') { 'BSCU0010' } else { 'BSCU0001' }
            [Text.Encoding]::ASCII.GetBytes($magic).CopyTo($header, 0)
        }
        $offset = 8
        foreach ($part in $version.Major, $version.Minor, $version.Build) {
            $header[$offset] = $part -shr 8
            $header[$offset + 1] = $part -band 255
            $offset += 2
        }
        [BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder([int]$stream.Length)).CopyTo($header, 14)
        [Security.Cryptography.SHA3_256]::HashData($stream).CopyTo($header, 18)
        $signature = $signer.SignData($header, [byte[]]@())
        if ($signature.Length -ne 3309) { throw 'Expected an ML-DSA-65 signature.' }
        return ,([byte[]]($header + $signature))
    } finally { $stream.Dispose() }
}
