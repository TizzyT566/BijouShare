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

The app opens on **Overview**. Tap a count to manage servers, local services or VPNs. The server count reflects the last connection check. **Refresh** checks again. You can use connected servers while others are still responding. When two servers share a name, the app adds a short fingerprint prefix to help distinguish them. Use the info icon in **Drives** to copy the full fingerprint.

**Browse files** opens your server directly or lets you choose one. **Copy device ID** copies the full fingerprint shown on **Device**. The app version appears beside BijouShare and the Android build number is on **Device**.

The **File transfers** panel shows read, write and combined speeds over the last 60 seconds. Tap the panel for exact cumulative byte counts. Printer, VPN and relay traffic are excluded from these counters.

## Files

The in-app browser supports creating folders, uploads, local copies, opening files, renaming and deletion, subject to server permissions. Files shared individually can be opened and copied. You cannot rename or delete a share itself. Returning from a subfolder restores your position in the parent folder. Uploads use exclusive creation. If a transfer is interrupted, check for a partial destination before retrying. Keep the app open during long manual copies.

The Android Storage Access Framework exposes named roots, server folders and seekable file descriptors. Apps can request a read or write grant through the system picker. The in-app viewer action gives the selected app read access to that file. Apps that only accept traditional filesystem paths need a local copy. The client does not request broad storage access.

Tap an audio or video file to open it in Android's default player for that file type. If several apps can open it and no default is set, Android asks you to choose one. The player controls what happens when you press **Back**.

## Services and printing

Android automatically negotiates compression for file shares, network services, printers and VPNs when the server administrator enables it for that share. The optional disk cache and adaptive file prefetching are Windows client features.

- Choose **Services → Enable** to bind a TCP, UDP or combined listener on `127.0.0.1`. Choose an unused port from 1024 through 65535. **Other apps with network access on the device may use that port with your permissions.** Use services with their own authentication where appropriate. Disable a listener to release the port.
- In **Services → Print settings**, enable BijouShare if necessary. Choose the server's printer in the usual Android print dialog. The client advertises the server's DPI options and supports A4 and Letter. Android controls which options its dialog displays.
- The print service renders the Android spool PDF locally in strips. Only the validated raster format goes to the server. The spool input limit is 32 MiB. The protocol limits each job to 100 pages including copies and 256 million pixels. Allow temporary storage for the PDF and four bytes per pixel for one set of pages, even when printing multiple copies. If an acknowledgement is lost after submission, check the queue before submitting again.

## VPNs and background behavior

Tap **VPN → Join** and grant Android's VPN consent when asked. One Android VPN interface can serve multiple non-overlapping BijouShare subnets. Android uses one active VPN per profile, so joining can displace another VPN. The client routes the selected private IPv4 networks, excludes its own sockets to avoid loops, and leaves ordinary internet traffic on the underlying network. Each VPN has its own server lease and packet rules. The router is at the first usable IP. Some games require device-specific broadcast behavior.

Listener settings and VPN choices persist. Reopening the app restores them when Android still permits access. Active connections use foreground services. Android can stop them, especially after a force stop, restart or permission change. Reopen BijouShare to resume. If VPN consent has been revoked, use **Reconnect**. **Leave** and **Disable** remove the saved choices.

With Android and server 3.0.6 or later, BijouShare can reclaim a VPN connection after sleep or a change of network even if the old socket still appears active on the server. It reauthenticates and checks the same saved join. The Android client pauses game datagram probes while idle. Traffic uses the encrypted TCP tunnel until the UDP path is confirmed again. A long outage can still interrupt an active game, stream or transfer.

## Identity

The app uses P-256, ML-KEM-768, SHA3-256 and AES-256-GCM. It uses the existing handshake, authenticated sessions, permission enforcement and direct-first child server routing. Bouncy Castle supplies ML-KEM and SHA3 on Android. An Android Keystore AES key protects the private key bundle and the saved profile in app-private, backup-excluded storage. Clearing app data or uninstalling destroys access to that identity and requires enrollment again.

## App updates

Install Android 3.0.7 or newer once from a trusted source and upgrade the server. Older Android clients need this first update manually. Install over the current app. Uninstalling or clearing its data removes the identity and saved connections.

1. Open BijouShare or tap **Refresh**. Enrolled servers can offer their bundled Android release over the encrypted connection. No separate share or web download is needed.
2. **Device → App updates → Download automatically** is on by default, including on mobile data. Turn it off to choose **Download** yourself. Interrupted downloads can resume when you reconnect. A downloaded update stays on this device for offline review.
3. Tap **Review changes** on Overview or open **Device**. Read the changes, finish active transfers and tap **Install now**. Android may ask you to allow BijouShare to install apps from this source. Confirm the update in Android. If you cancel, the current version keeps working.

The app verifies the signed release manifest using its bundled publisher key before downloading. It checks the APK digest, package ID, build, version, Android signer and embedded release key before showing the packaged notes. The app rechecks the selected update before handing it to Android. An in-place update retains the Android Keystore identity, drives, servers, local port settings and VPN memberships.

## Build

Build the [Android project](../BijouShare.Android/BijouShare.Android.csproj) separately from the Windows solution. Use a .NET SDK supporting `net10.0-android`, the Android workload, JDK 21, Android platform 36 and build tools 36.0.0. Set `ANDROID_HOME` and `JAVA_HOME` if the SDKs are outside the default locations. See Microsoft's [Android dependency installation guide](https://learn.microsoft.com/en-us/dotnet/android/getting-started/installation/dependencies).

From the repository root in PowerShell, run the following commands.

```powershell
dotnet workload install android
.\BijouShare.Android\Build.ps1
```

The APK is written to `artifacts/bijoushare/android/BijouShare-Android-<version>-<build>.apk`. The build number is the Android version code. Increment it for each release and add the latest changes to `BijouShare.Android/AndroidChangelog.json`. The project does not require Dokan, Wintun or a running Windows service to build.

On Windows with PowerShell 7.6, the script exports the public portion of the installer’s release key. On other build machines, pass `-AndroidUpdatePublicKey <path-to-ClientUpdate.pub>` with the same 1,952-byte public key. Direct developer builds without that asset require manual updates. Keep both signing identities stable. The local build uses the SDK development Android keystore unless release signing is configured. For distribution, use a dedicated protected Android signing key and keep credentials and keystores outside Git.

On the Windows workstation with an isolated .NET SDK, Android SDK and JDK already provisioned under `artifacts/android/{dotnet,sdk,jdk}`, run `.\BijouShare.Android\Build.ps1 -UseLocalSdk`. These local tools are excluded from Git.

## Interoperability tests

On a Windows development machine with native ML-KEM and ML-DSA support, run the following commands. The test launches its own loopback server and uses fresh test data under `artifacts/android-tests`.

```powershell
dotnet build BijouShare.slnx -c Release
dotnet run --project tests/AndroidProtocol -c Release
```

The tests exercise mobile cryptography, file transfers, network services and update checks. Pass the server executable from a completed installer build to exercise the packaged update RPCs as well.

```powershell
dotnet run --project tests/AndroidProtocol -c Release -- "artifacts/installer-build/<build-id>/publish/Server/BijouShare.Server.exe"
```

For an emulator check, connect to a separate server using the emulator's host alias `10.0.2.2`. Verify enrollment, picker reads and uploads, a listener with an echo destination, VPN gateway access, and a print to a test queue. To test an actual update, start with a lower version code that includes the updater and uses the same release and Android signing keys. After the download, restart the app offline, review the changes and confirm the Android system prompt. Reopen the app and verify the fingerprint and saved settings are unchanged.
