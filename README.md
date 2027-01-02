<img src="Shared/Web/bijou-mark.svg" width="60" height="60" alt="BijouShare diamond">

# BijouShare

Share files, printers and network services from a Windows PC. Open shared folders in **File Explorer** or the **Android file picker**, send files to another device with **Data Drop**, or join a private network for multiplayer games.

One **Web Attached Data** (`wad://`) link connects a device to a server. The server controls access through groups, and clients can offer their own shares for the administrator to publish.

## Screenshots

### Server console

See which devices are online, compare transfer speeds and review recent activity. Create an invite or add a share directly from **Overview**.

[![Server overview showing live file transfers, connected devices and recent activity](docs/screenshots/server.png)](docs/screenshots/server.png)

### Windows client console

Select a drive to connect another server, copy its path or open the controls for network services, VPNs and printers.

[![Windows client showing the Studio drive mounted as W, its connected server and connection latency](docs/screenshots/client.png)](docs/screenshots/client.png)

### Android app

Monitor transfers, browse shared folders and enable network services. Shared drives also appear in the Android file picker.

| Overview | Shared files | Services |
| :---: | :---: | :---: |
| [![Android overview with transfer history and quick actions](docs/screenshots/android-overview.png)](docs/screenshots/android-overview.png) | [![Media folder with file sizes, upload and new folder actions](docs/screenshots/android-files.png)](docs/screenshots/android-files.png) | [![Network services with suggested local ports and printer settings](docs/screenshots/android-services.png)](docs/screenshots/android-services.png) |

[Drives](docs/screenshots/android-drives.png) · [Private networks](docs/screenshots/android-vpn.png) · [Android guide](docs/android.md)

## Get started

Choose the [release](https://github.com/TizzyT566/BijouShare/releases) for each machine. The Windows installers require x64 and administrator approval. The client installer includes [Dokan](https://github.com/dokan-dev/dokany/releases/tag/v2.3.1.1000).

| Package | Supported systems |
| --- | --- |
| `win10` | Windows 10 1809 or later, Windows Server 2019 or 2022 |
| `win11` | Windows 11 24H2 or later, Windows Server 2025 with current updates |
| Android APK | Android 10 or later on ARM64 or x86-64 |

1. **Install the server.** Enter a name, a hostname or IP address your devices can reach, and console credentials. Open BijouShare Server from the system tray.
2. **Share a folder.** Choose **Shares → Add share**. Under **Groups**, grant a group access to the folder. The [Windows service account](docs/installation.md#changing-the-server-service-account) also needs access.
3. **Invite a device.** Choose **Invites → Create invite**, select the group and send the full link privately.
4. **Connect.** Install the Windows client or [Android app](docs/android.md#connect-a-phone). Name the device, add a drive and open the invite. Check the server fingerprint and confirm the connection.

Clients need access to the server on TCP port **7443** by default. The management console stays local.

## Documentation

- [Installation and upgrades](docs/installation.md) · [Build from source](docs/build.md)
- [Files, Data Drop, printers, services and VPNs](docs/sharing.md) · [Publishing from Windows](docs/windows-sharing.md) · [Android guide](docs/android.md)
- [Groups, devices and federation](docs/administration.md) · [Application monitoring](docs/applications.md)
- [Architecture and performance](docs/architecture.md) · [Client protocol](docs/client-protocol.md) · [Cryptographic sessions](docs/crypto-sessions.md)
