# BijouShare for Android

The Android client speaks the same [v7 protocol](client-protocol.md) as the Windows client. Use it with the Windows server from this source tree. It runs on 64-bit ARM and x86-64 Android devices from Android 10 (API 29) onward.

<p>
  <img src="screenshots/android-overview.png" width="19%" alt="Overview with connection status, file transfer rates and shortcuts">
  <img src="screenshots/android-drives.png" width="19%" alt="Drives and their connected servers">
  <img src="screenshots/android-files.png" width="19%" alt="Browsing a shared folder and its files on Android">
  <img src="screenshots/android-services.png" width="19%" alt="An enabled TCP and UDP listener and a shared printer">
  <img src="screenshots/android-vpn.png" width="19%" alt="A joined private network with its assigned IP address">
</p>

## Connect a phone

1. Install the signed APK from a trusted source. Open it and give this device a name. Each Android profile gets a new identity. The first launch creates no drive.
2. Under **Overview**, tap **Add drive** and choose a name. The name appears in the Android system file picker.
3. On the server, create an invitation for a group with the desired permissions. Use a server address reachable from the phone. A loopback address on the phone points to the phone itself.
4. Open the `wad://host:port/fingerprint#invite` link or paste it into **Overview → Connect**. Treat the invite as a secret. Confirm the drive, destination and fingerprint before connecting. Links without an invite follow the server's enrollment policy. Tap **Refresh** after an administrator approves the device.
5. Tap the server row to browse its shares, or select the drive in an app's Android **Open** or **Save as** dialog. Use the info icon to check the pinned fingerprint or disconnect. Disconnecting removes this server's saved listeners and VPN choices.

## Overview

The app opens on **Overview**. Tap a count to manage servers, local services or VPNs. The server count reflects the last connection check. **Refresh** checks again. Local ports and VPNs update as listeners start and tunnels receive addresses.

**Browse files** opens your server directly or lets you choose one. **Copy device ID** copies the full fingerprint shown on **Device**. The app version appears beside BijouShare and the Android build number is on **Device**.

The **File transfers** panel shows read, write and combined speeds over the last 60 seconds. Tap the panel for exact cumulative byte counts. Printer, VPN and relay traffic are excluded from these counters.

## Files

The in-app browser supports creating folders, uploads, local copies, opening files, renaming and deletion, subject to server permissions. Uploads use exclusive creation. If a transfer is interrupted, check for a partial destination before retrying. Keep the app open during long manual copies.

The Android Storage Access Framework exposes named roots, server folders and seekable file descriptors. Apps can request a read or write grant through the system picker. The in-app viewer action gives the selected app read access to that file. Apps that only accept traditional filesystem paths need a local copy. The client does not request broad storage access.

## Services and printing

- Choose **Services → Enable** to bind a TCP, UDP or combined listener on `127.0.0.1`. Choose an unused port from 1024 through 65535. **Other apps with network access on the device may use that port with your permissions.** Use services with their own authentication where appropriate. Disable a listener to release the port.
- In **Services → Print settings**, enable BijouShare if necessary. Choose the server's printer in the usual Android print dialog. The client advertises the server's DPI options and supports A4 and Letter. Android controls which options its dialog displays.
- The print service renders the Android spool PDF locally in strips. Only the validated raster format goes to the server. The spool input limit is 32 MiB. The protocol limits each job to 100 pages including copies and 256 million pixels. Large jobs need free temporary storage for four bytes per pixel. If an acknowledgement is lost after submission, check the queue before submitting again.

## VPNs and background behavior

Tap **VPN → Join** and grant Android's VPN consent when asked. One Android VPN interface can serve multiple non-overlapping BijouShare subnets. Android uses one active VPN per profile, so joining can displace another VPN. The client routes the selected private IPv4 networks, excludes its own sockets to avoid loops, and leaves ordinary internet traffic on the underlying network. Each VPN has its own server lease and packet rules. The router is at the first usable IP. Some games require device-specific broadcast behavior.

Listener settings and VPN choices persist. Reopening the app restores them when Android still permits access. Active connections use foreground services. Android can stop them, especially after a force stop, restart or permission change. Reopen BijouShare to resume. If VPN consent has been revoked, use **Reconnect**. **Leave** and **Disable** remove the saved choices.

## Identity and updates

The app uses P-256, ML-KEM-768, SHA3-256 and AES-256-GCM. It uses the existing handshake, authenticated sessions, permission enforcement and direct-first child server routing. Bouncy Castle supplies ML-KEM and SHA3 on Android. An Android Keystore AES key protects the private key bundle and the saved profile in app-private, backup-excluded storage. Clearing app data or uninstalling destroys access to that identity and requires enrollment again.

Install updates over the current app using APKs with the same package ID and signing certificate. Windows client MSI updates do not apply to Android. The local build uses the SDK's development signing key unless release signing is configured. Use a dedicated protected signing key for distribution and retain it for future releases. Keep credentials and keystores outside Git.

## Build

Build the [Android project](../BijouShare.Android/BijouShare.Android.csproj) separately from the Windows solution. Use a .NET SDK supporting `net10.0-android`, the Android workload, JDK 21, Android platform 36 and build tools 36.0.0. Set `ANDROID_HOME` and `JAVA_HOME` if the SDKs are outside the default locations. See Microsoft's [Android dependency installation guide](https://learn.microsoft.com/en-us/dotnet/android/getting-started/installation/dependencies).

From the repository root in PowerShell, run the following commands.

```powershell
dotnet workload install android
.\BijouShare.Android\Build.ps1
```

The APK is written to `artifacts/bijoushare/android/BijouShare-Android-<version>-<build>.apk`. The build number is the Android version code. The project does not require Dokan, Wintun or a running Windows service to build.

On the Windows workstation with an isolated .NET SDK, Android SDK and JDK already provisioned under `artifacts/android/{dotnet,sdk,jdk}`, run `.\BijouShare.Android\Build.ps1 -UseLocalSdk`. These local tools are excluded from Git.

## Interoperability tests

On a Windows development machine with native ML-KEM support, run the following commands. The test launches its own loopback server and uses fresh test data under `artifacts/android-tests`.

```powershell
dotnet build BijouShare.slnx -c Release
dotnet run --project tests/AndroidProtocol -c Release
```

The tests use the mobile cryptography and file code against the Windows server. For an emulator check, connect to a separate server using the emulator's host alias `10.0.2.2`. Verify enrollment, picker reads and uploads, a listener with an echo destination, VPN gateway access, and a print to a test queue. Reinstall with `adb install -r` and verify the fingerprint is unchanged.
