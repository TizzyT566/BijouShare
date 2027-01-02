# Installation and updates

[Requirements](#windows) · [First connection](#setup) · [Dokan](#dokan-installation-and-maintenance) · [Console access](#who-can-open-the-server-console) · [Service account](#changing-the-server-service-account) · [Updates](#automatic-client-updates)

For the Android client, see the [Android setup guide](android.md).

## Windows

Choose the installer for **each PC**. The client and server can run different Windows editions. Type `winver` in Start to check the version and build. Setup requires administrator privileges and an x64 Intel or AMD processor.

| Installer label | Windows desktop | Windows Server |
| --- | --- | --- |
| `win10` | Windows 10 version 1809 or later (build 17763 through 19045) | 2019 or 2022 |
| `win11` | Windows 11 version 24H2 or later with current updates | 2025 with current updates |

Both editions use the same device identities, file formats and encrypted protocol. The `win10` edition includes Bouncy Castle for SHA3-256, ML-KEM-768 and ML-DSA-65. The `win11` edition uses [Windows cryptography](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers). If Setup reports missing algorithms on Windows 11, install cumulative Windows updates and restart. Earlier Windows 11 builds require an OS update. The Windows 10 installer rejects Windows 11.

Use a Windows edition that still receives security updates. See [Microsoft’s .NET support table for Windows](https://learn.microsoft.com/en-us/dotnet/articles/core/install/windows) for servicing coverage.

- **Dokan on each client.** The x64 client installer includes the official [Dokan 2.3.1.1000 release](https://github.com/dokan-dev/dokany/releases/tag/v2.3.1.1000). Setup installs the driver and runtime automatically, retaining a compatible 2.x installation from 2.3 onward. No separate download is needed on x64 Windows. Server-only installations do not require Dokan.
- **LAN access.** Clients must be able to reach the server's LAN hostname or IP address on TCP **7443** by default. Allow inbound traffic on that port from your LAN in the server's firewall.

## Setup

1. **Install the server.** On the host PC, run `BijouShare.Server-3.1.18-win10-x64-Setup.exe` or `BijouShare.Server-3.1.18-win11-x64-Setup.exe` and approve elevation. Enter a server name, a hostname or IP address clients can reach, a console administrator name and a password of at least 14 characters. Omit the scheme, port and path from the address. Choose the Windows service account separately. After installation, open **BijouShare Server** from the system tray and sign in with the console credentials.
2. **Publish a share.** Choose **Shares → Add share**, name the share, and enter its local path. Give the server's Windows account (by default, **LOCAL SERVICE**) the NTFS access it needs there. Under **Groups**, add a group and set its permissions for that share. [Changing the server service account](#changing-the-server-service-account)
3. **Invite the client.** Under **Invites → Create invite**, select the group and set the use limit and expiration. Check the address in the generated link. You can change it for this invite alone. Send the complete link privately. It contains the server fingerprint and a code that approves the device.
4. **Install the client.** Run `BijouShare.Client-3.1.18-win10-x64-Setup.exe` or `BijouShare.Client-3.1.18-win11-x64-Setup.exe` and approve elevation. Open **BijouShare Client** from the system tray or Start menu and choose a device name. Select **Add drive**, choose an unused letter, and enter a drive name.
5. **Open the share.** Select that drive in the client sidebar, paste the invite under **Connect a server**, and click **Connect**. Once the status reads **Connected**, open the drive in File Explorer and open the folder for the server or device that hosts the share.

For manual approval, open **Settings → Device enrollment**, turn off **Invite only**, and save. In step 3, send the connection link from **Overview → Connect a client → Copy link**. After the client connects, open **Devices**, choose its groups, and approve it. Turning **Invite only** back on pauses manual approval, including requests already waiting. Upgrades preserve your existing enrollment setting.

**Upgrades** reuse your server configuration, including its identity, console login, shares and permissions. The installer still lets you keep or change the Windows service account. Servers without a saved link address use the Windows computer name. Change it under **Settings → Client links** to set the default for new invites and connection links. This leaves existing links and connections unchanged.

To change ports, open **Settings → Listening ports** on the server. The file service defaults to TCP **7443** and the local web UI to **5080**. After a web UI port change, the console reopens on the new port and the tray icon uses that address. Keep the web port private. Remote and proxied management are unsupported.

For [child server setup](administration.md#link-a-child-server), finish the steps above on the parent first.

## Dokan installation and maintenance

Use the full client setup executable for new installations and repairs. The same prerequisite checks apply to interactive setup, `/quiet` and `/passive`. Setup verifies the embedded x64 package and runs it silently before installing the client. It never forces a restart. A return code of `3010` means a Windows restart is needed. If Dokan could not become available before restarting, run Client Setup again afterward.

If an older installation prevents setup, check other applications that use Dokan before repairing or updating the driver. Removing BijouShare Client leaves Dokan installed. On Windows on Arm, the x64 setup cannot install a native Arm64 driver.

The client uses the dynamically linked Dokan library under the GNU LGPL v3 or later. The matching source, copyright notices, GPL and LGPL texts, and MIT licenses are in `%ProgramFiles%\BijouShare\Client\ThirdParty\Dokan`. The [Dokan source archive](https://github.com/dokan-dev/dokany/archive/refs/tags/v2.3.1.1000.zip) is also available upstream.

## Who can open the server console

Open **BijouShare Server** from the tray or Start menu. The service checks the Windows identity of the caller and issues a single-use launch ticket valid for 60 seconds. The browser tab keeps access for up to four hours. A copied URL alone cannot authorize a new session. Reopen from the tray after a restart or when access expires. For a portable server started with `--no-browser`, run the `--open-management --server-pid` command printed at startup from the same account or a local administrator account.

Server Setup records the Windows account on the first installation or first upgrade that supports console ownership. If you use a different administrator account for elevation, Setup can authorize the signed-in desktop user instead. Unattended setup uses the installer’s account. A SYSTEM installation or missing or invalid owner record allows local administrators only. Upgrades, repairs, changes of the service account and reinstalls preserve an existing owner. Portable runs use the account that launched the server.

After a file service port change, existing connections can finish on the old port. Update your firewall rule and copy a fresh connection link from **Overview**. Once file transfers finish, clients can disconnect the old server entry from their drive and reconnect using the new link. Device approvals and group memberships carry over.

## Unattended installation

For unattended installation, run the matching installer from an elevated terminal with `/quiet /norestart`. Both services start automatically with Windows. On a new server, `/quiet` and `/passive` skip the interactive account and profile screens. Open the local server console from the tray or Start menu to finish setup before clients can connect. Portable servers also use console setup. Setup returns exit code `1633` for an unsupported OS or processor before installing Dokan or changing service settings.

## Changing the server service account

Finish active transfers before upgrading. Setup restarts the service and Windows may ask for elevation. On an interactive upgrade, **Update** stays disabled until you choose how the service will sign in.

- **Keep current account and credentials** uses the displayed Windows account without requesting its password. This works for accounts configured in Windows Services too.
- **Use new credentials** lets you enter a different local administrator or update the current administrator’s password. Enter an existing Windows username and its password. Setup checks the credentials before installing and changes the service logon only after the update succeeds.
- **Switch to Local Service** uses the built-in account without a password. This option appears when the service uses another account. Check that Local Service has access to the shared files and printers.

Unattended upgrades and repairs keep the current account. A fresh unattended installation or a repair that recreates a missing service uses **Local Service**. Uninstalling removes the service registration. BijouShare saves no copy of the password.

To enter local administrator credentials without upgrading, finish active transfers and run this from the folder containing Server Setup. This example uses the Windows 11 installer. On Windows 10 replace `win11` with `win10`.

```powershell
.\BijouShare.Server-3.1.18-win11-x64-Setup.exe /serviceaccount
```

Approve elevation and enter the Windows username and password. Setup suggests the built-in Administrator when it is enabled, including when it has been renamed. You can enter another local administrator. Setup checks that Windows permits a service logon, changes the account, restarts the server, and reports when it is running. The web console has its own administrator login.

To use another Windows account or change back to Local Service, use the service’s **Log On** tab.

If a device can browse a share but cannot create a folder, check **Activity** in the server web UI for the failed operation. For an NTFS denial, you can grant the service account **Create folders / append data** on the affected directory. If you choose to run the service under an existing Windows administrator account, follow these steps on the server PC. This gives the entire server process local administrator privileges. BijouShare still enforces its device and group rules.

1. Open **Services** from Start using **Run as administrator**. Elevating the BijouShare tray shortcut only elevates the tray.
2. Open **BijouShare Server → Properties → Log On → This account**. Enter `.\YourAdminUser`, replacing `YourAdminUser` with the local administrator's username. Enter and confirm the account password. Windows Hello PINs cannot be used for service logon.
3. Click **Apply → OK**. Keep the startup type set to **Automatic**. Once active transfers finish, right-click **BijouShare Server** and select **Restart**.
4. Open **Shares** in the server web UI. Check that it shows the selected account, then retry the operation from the client.

## Automatic client updates

### Android

Install server and Android version 3.0.7 or later. Open **Device → App updates** to control automatic downloads, enabled by default on Wi-Fi and mobile data. Connected servers can supply a newer signed APK through the existing encrypted connection. Tap **Review changes** on Overview to read the release notes, then **Install now** to open Android’s confirmation screen. Keep the existing app installed to preserve your identity and connections. See [Android updates](android.md#app-updates) for more details.

### Windows

Install the matching edition manually once. Windows 10 support starts with 3.1.7. **Device settings → Automatic client updates** is on by default. This setting applies to every Windows user on the PC and requires administrator approval to change. Updates require the installed service and signature verification with ML-DSA-65.

Each Windows server installer includes the signed Windows 10, Windows 11 and Android client updates. The Windows client downloads only its own edition over the authenticated BijouShare connection. It checks the edition inside the signed manifest before downloading the MSI and the service checks it again before installation. No additional share, port or Internet download is needed. With multiple servers the client prefers the newest trusted release. Servers before 3.1.7 cannot update Windows 10 clients. After upgrading Windows 10 to a supported version of Windows 11, run the win11 client installer to resume automatic updates.

**Review an update.** Starting with the Windows client in version 3.0.3, a **Review changes** notice appears when an update is ready. You can also open **Device settings → Automatic client updates**. Read the latest changes above **Install now** and expand earlier versions to see anything you skipped. The notes come with the signed package and remain available offline. Clients on older versions gain this screen after upgrading, so their first chance to use it is the following update.

The service verifies the release signature and package digest before staging and again before installation. The update applies at the next Windows restart. Restarting just the service, signing out or waking from sleep leaves it queued. Turning updates off pauses downloads and prevents installation of a pending update. A package signed by a different publisher requires a manual installation.

**Install now** disconnects active sessions on this PC. Save open files first. Starting with an installed 3.1.16 client, the Windows service can install the exact update you reviewed without a separate administrator prompt when yours is the only active Windows session and the only client worker. Windows still asks for approval if another session could be interrupted or you run the client outside the service. Earlier clients may prompt during the upgrade to 3.1.16. If the pending version changes, review the new version before installing.
