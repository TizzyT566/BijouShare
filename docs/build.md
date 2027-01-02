# Build from source

From the repository root on x64 Windows, run the following in 64-bit PowerShell 7.6 or later. The build needs the .NET 10 SDK, the Windows .NET Framework 4.x compiler, Windows support for SHA3-256 and ML-DSA-65, and the [Android toolchain](android.md#build). With a prebuilt APK, Android SDK Build Tools and Java are still needed for verification.

```powershell
.\Installer\Build.ps1
```

The first build downloads the official Dokan x64 MSI, matching source archive and license files into the ignored build cache. The build verifies their SHA-256 hashes and checks the MSI signature. Only the standalone client setup contains the driver installer.

The client setup bundles the official signed Wintun 0.14.1 x64 DLL and its license. The build downloads the [official package](https://www.wintun.net/) on first use and verifies both archive and DLL SHA-256 values. To join a VPN, install the client and open the console from its tray icon. Only a worker started by the installed Windows service can request a Wintun adapter. A standalone build can run the VPN self-tests.

The script restores its dependencies, including WiX 5.0.2 and its Util extension, so the first build needs access to NuGet. It publishes the client and server, builds all four setup executables, and verifies the files inside each package. The installers and checksums are written to `artifacts\bijoushare\installers\`.

For standalone Windows builds, `dotnet build BijouShare.slnx -c Release` defaults to `win11`. To build the Windows 10 edition, use `dotnet build BijouShare.slnx -c Release -p:BijouWindowsEdition=win10 --artifacts-path artifacts/win10`. The installer build uses separate output directories for each edition.

To check the shared console's polling, cancellation and retry behavior without running either service, use `node --test tests/Console/transfer-monitor.test.cjs` with Node.js 20 or newer.

Run `node tests/Console/layout.cjs` with Playwright and Chrome to check invite actions, share rows and editor controls from 320 to 1964 pixels wide. The test supplies its own data and never connects to an installed service.

**Build the Android update.** The server build uses the [Android build tools](android.md#build) and packages an APK automatically. To supply an existing signed APK, pass `-AndroidApk <path>` to `Installer/Build.ps1`. The build checks the APK signature, version, ABI support, release verification key and changelog. Set `BIJOUSHARE_ANDROID_SIGNER_SHA256` to the expected signing certificate digest in hexadecimal to enforce a specific Android signer during packaging.

**Write both changelogs.** When bumping the version, increment `ApplicationVersion` in the Android project and prepend entries to [Installer/ClientChangelog.json](../Installer/ClientChangelog.json) and [BijouShare.Android/AndroidChangelog.json](../BijouShare.Android/AndroidChangelog.json). Describe what changed for users and any action they need to take. Keep previous releases in descending version order so clients can show changes across skipped updates.

**Keep the release signing profile.** On first build the script creates an ML-DSA-65 signing key protected with Windows DPAPI for the current account in `%LOCALAPPDATA%\BijouShare\ReleaseSigning\client-v1.dpapi`. Protect and back up the Windows profile including its DPAPI keys. Use the same build account and key for future releases and check the printed public-key fingerprint. A missing key creates a new publisher. Existing installations will reject those updates until manually reinstalled from a trusted package. Never distribute the private key. Only the public key goes into the packages. This signature is separate from Windows Authenticode.
