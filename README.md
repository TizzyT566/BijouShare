<img src="Shared/Web/bijou-mark.svg" width="60" height="60" alt="BijouShare diamond">

# BijouShare

Share files, printers and network services from a Windows PC. Open shared folders in **File Explorer** or the **Android file picker**, send files to another device with **Data Drop**, or join a private network for multiplayer games.

One **Web Attached Data** (`wad://`) link connects a device to a server. The server controls access through groups, and clients can offer their own shares for the administrator to publish.

## Screenshots

The consoles and Android app are shown with sample devices and shares.

| Server console | Windows client |
| --- | --- |
| [![Server overview with live transfers, connected devices and recent activity](docs/screenshots/server.png)](docs/screenshots/server.png) | [![Windows drive with a connected server and shortcuts to its services](docs/screenshots/client.png)](docs/screenshots/client.png) |

<p>
  <img src="docs/screenshots/android-overview.png" width="23%" alt="Android overview">
  <img src="docs/screenshots/android-drives.png" width="23%" alt="Drives on Android">
  <img src="docs/screenshots/android-files.png" width="23%" alt="Browsing shared files">
  <img src="docs/screenshots/android-services.png" width="23%" alt="Network services and printers">
</p>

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
