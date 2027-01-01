<img src="Shared/Web/bijou-mark.svg" width="72" height="72" alt="BijouShare diamond logo">

# BijouShare

BijouShare shares files, folders, entire Windows drives, printers, TCP or UDP services, and private VPNs. File shares open in Explorer, shared printers appear in the Windows Print dialog, and network services listen on a local port you choose. Each Windows user has their own connections and device identity. Administrators manage access through groups in the server console.

The [Android client](docs/android.md) connects to the same server. It integrates with the Android file picker and print dialog, opens local TCP and UDP listeners, and joins private VPNs. It has its own [Android build project](BijouShare.Android/BijouShare.Android.csproj) so building the Windows solution does not require the Android SDK.

## Screenshots

The BijouShare **2.0.14** consoles are shown below with sample devices and shares. The version under the BijouShare logo identifies the running client or server.

**Server overview.** The administrator can see which locations are shared, review a device awaiting approval, and create an invite.

![Server console for North-Archive showing four shared locations, one pending device, and recent file activity](docs/screenshots/server.png)

**Client drive.** Drive N: has two connected servers and a third awaiting approval. The sidebar lets the user switch drives or add another drive letter.

![Client console showing the servers on drive N, their File Explorer paths, and their connection status](docs/screenshots/client.png)

## Features

### Data Drop

Send files to other devices without mounting a shared folder. In the server console, add a **Data Drop** under **Shares**. In **Groups**, allow **Send and receive files** for the groups that should participate. Devices can belong to different groups as long as both have access to the same drop. An explicit deny wins.

1. On the receiving device, choose **Downloads** or another destination and enable receiving. Each file needs approval by default. To accept automatically, trust specific sender fingerprints on that server or choose all senders with access.
2. On Windows, choose files in **Data Drop** or right-click them in Explorer and use **Send to**. On Android, use **Share → BijouShare Data Drop** or open **Data Drop & sharing** in the app. Sending works with receiving turned off.
3. Select an online recipient. The server relays the file over two encrypted connections and checks both devices’ access throughout the transfer. The server can read the contents. There is no offline mailbox. Keep both clients online until delivery finishes. When sending multiple files, a declined or unreadable item does not cancel the remaining files. Check the summary before retrying.

### Share from a client

- In [Windows **Shared by me**](docs/windows-sharing.md), offer a local file, folder, drive, TCP or UDP service, or supported printer. [Android **Share from this device**](docs/android.md#share-files-from-android) offers the files and folder trees Android allows you to select, including accessible removable storage.
- In the server console, open **Shares**, add **From a device**, verify the publishing device’s fingerprint, and choose an offered item. Review group permissions, including **All (built-in)**, before enabling it. The server relays requests to the connected publisher. The publisher needs no inbound port.
- Client-hosted files are read-only for every group. Services use send and receive permissions, and printers use print permission. Publish only to a server you trust. Its administrator controls which devices can use the item. Withdraw it from the publishing client to stop serving it.

### Server applications

Use [**Administration → Applications**](docs/applications.md) to start local programs with the Windows server, monitor exits, configure restart arguments, and stop or restart a program. A stop can last indefinitely, until a timer expires, until server restart, or until another supervised program runs. The server reports duplicate instances and can stop eligible duplicates if you enable that option.

The server verifies the approved SHA3-256 hash before launch. Keep the executable, dependencies, and configuration outside writable shares. The hash covers the executable alone. Programs run under the server account and the installed service has no interactive desktop. Device connections cannot control applications.

### Windows drives and file operations

- **Share a file, folder, or entire drive.** Give each share a display name and enable or disable it from the server console.
- **Use fixed drive letters in Explorer and Windows apps.** Client setup starts with zero drives. Choose a letter and a name for each drive, then add its servers. Rename a drive in File Explorer or on its tab in the client console. Existing drives keep the name BijouShare until you rename them.
- **Browse files by host.** Each drive lists servers and devices sharing files side by side. Folders use `Name_First8FingerprintCharacters` on Windows and Android.
- **Manage files in place.** Browse and copy files, create folders, edit or resize files, rename items, and delete them according to the device’s permissions. Applications can also read and set supported attributes and timestamps.
- **Coordinate simultaneous access.** Multiple readers can open a file. The server allows one writable handle per file, honors Windows sharing flags, and supports byte-range locks.

### Network services

- **Share a TCP or UDP endpoint.** In the server console, open **Shares → Add share → Network service**. Enter a name, the destination host and port as seen from the server, and **TCP**, **UDP**, or **Both**. Network services appear in the client console, separate from File Explorer. Check the destination carefully. The relay connects from the server and can reach private services, including its own admin console, even if a hostname starts resolving to a local address later.
- **Use a client-published service on the server PC.** Under **Shares**, add a network service **From a device** or edit an existing one. In **Advanced settings**, turn on **Listen on this server**. Keep the device’s original port or choose a free one. Any user or app on the server PC can then connect to `127.0.0.1` on that port. See [server listener settings](docs/windows-sharing.md#use-a-published-service-on-the-server-pc).
- **Grant each direction separately.** In **Groups**, add a rule for the service. **Send** allows the client to send to the destination. **Receive** allows the destination to reply or send data to the client. Request-and-response services usually need both. Explicit denies take precedence across groups, including Administrator. A rule on the built-in **All** share can grant these directions for current and future services.
- **Choose a local port per service.** In the client console, open **Network services**, enter an unused local port, and select **Start listener**. Point your app at `127.0.0.1` on that port. For example, a TCP service exported on port 8080 can listen locally on 18080. With **Both**, the same local port must be available for both protocols. Choose **Stop listener** to release the port or change it.
- **Keep Windows client listeners private across sign-ins.** Enabled services and port choices are saved in your Windows profile. Before opening a port, the installed client service uses Windows Filtering Platform rules to restrict that port to your account’s security identifier (SID). Apps running as your account can use the listener. Windows blocks other accounts’ TCP connections and UDP traffic, including replies. If Windows cannot apply the rules, the port stays closed.
- **Stream an RTSP camera or NVR.** Share the camera's RTSP port over TCP with **Send** and **Receive**. Choose **RTSP over TCP** (interleaved RTP) in your player so control, audio and video travel on one connection. For a listener on 18554, use `rtsp://127.0.0.1:18554/` followed by the camera's usual stream path. A single shared port cannot forward dynamically negotiated RTP or RTCP ports. A server that only supports separate UDP media needs a different setup.
- **Monitor connections.** Click a running listener's address to copy it. Each listener shows its connections, reconnects in progress, successful resumes and any datagrams dropped by its local queue. Counts reset when the listener restarts. After an interruption, TCP resumes at the last complete delivery. UDP keeps its target-facing source port, but packets in flight can be lost.
- **Use UDP with local apps.** Each UDP app registers its local endpoint by sending a datagram to the listener. For receive-only access, its registration datagram stays on the client.

### VPN shares

1. In **Shares → Add share → VPN**, choose a name, a private IPv4 network address and its subnet mask. For example, `10.88.0.0` with `255.255.255.0` reserves `10.88.0.1` for the router and leases `10.88.0.2` through `10.88.0.254`. The form previews the range. Choose a different network for each VPN, avoiding networks already in use by members.
2. In **Groups**, add a rule for the VPN. Give it a name such as **Game server**, choose **TCP**, **UDP** or **Both**, and set **Source port** to **Any** and **Destination port** to **8088**. Leave **Enabled** checked. Select **UDP broadcasts** if the game uses LAN discovery on that port. Add a row for each additional game or discovery port. Save and assign the group to both the host and the players.
3. In the client console, open **VPNs**. Use **Connect a server** if needed, then select **Join**. The installed client service creates the adapter immediately without a confirmation dialog or Windows elevation prompt. No drive is required. Each VPN gets its own [Wintun](https://www.wintun.net/) adapter and server-assigned IP. Connect to the host’s displayed VPN IP in the game. Windows Firewall must allow that application on the host.
4. The installed client remembers successful joins for your Windows account. After sign-in, a reboot or a client update it checks your access again and recreates each approved adapter. You can close the browser. Choose **Leave** to remove the adapter and stop automatic joins, even while the server is offline. Other VPNs stay connected.

**Low-latency gaming.** With both endpoints on 2.10.0 or later, look for **Encrypted UDP active** beside each player's VPN in the client console. To make this available, allow UDP from your players on the server’s BijouShare listening port (default **7443**) alongside the required TCP port. If using port forwarding, map both protocols to the same server port. The installer leaves firewall settings alone. **Encrypted TCP** means the VPN is using its regular tunnel. Players can still join and play.

**One-click Join.** Each visible Join button gets a single-use token for that VPN and subnet. Scrolling the button out of view, leaving the VPN page or hiding the tab invalidates the token. Returning creates a new one. If the browser stops responding, the page expires after 15 seconds without a heartbeat. Closing the page leaves any VPN you already joined connected.

**Server overview.** Expand a VPN under **Overview → VPN status** to see its subnet, router, broadcast address, available DHCP addresses and connected devices. Each session shows the full fingerprint, IP address, connected duration, traffic in each direction and dropped packets.

**Find members and test connectivity.** After joining, choose **VPN status** next to your network or open `http://10.88.0.1/` for the example above. The router always uses the first host address. Its read-only page shows your IP, the network settings and each connected device’s name, full fingerprint, VPN IP and connection time. Every joined member can see this information. **Your active rules** shows your own enabled rules with protocols, source and destination ports and UDP broadcast access. Device names can repeat, so compare fingerprints to identify a device. Refresh the page to update the list.

Run `ping 10.88.0.1` to test the router or ping another member’s VPN address to test that device. The router answers for itself and forwards member pings to the actual device. Both endpoints need ping support and the destination firewall must allow ICMP echo. Broadcast pings are blocked. The page and pings travel inside the encrypted VPN without opening an HTTP port on the server’s LAN.

**TCP and UDP between members are blocked by default.** Both endpoints need an enabled rule matching the protocol and port pair. The server permits replies automatically while the original grants still apply. Uncheck **Enabled** and save to pause a rule without deleting it. Another group or the built-in **All** share may still grant access. Administrator has full access to enabled VPNs. Only UDP can broadcast, even when you select **Both**.

**VPN access is machine-wide.** Other local accounts can use a joined VPN under the joining device’s group permissions. Join only trusted networks. Windows checks the proposed subnet against local IP addresses, existing routes and other adapters. If it overlaps, change the network address or mask on the server. A new subnet requires a fresh Join. DHCP can change your address within the approved subnet. A confirmed loss of access or removal of the last connection to that server clears its affected memberships. Temporary outages keep them saved.

The server routes IPv4 TCP and UDP between members of the same VPN. It confines network-directed and limited UDP broadcasts to that VPN. It provides no internet gateway, physical LAN forwarding, DNS override, IPv6, multicast or IP fragmentation. Games that require Ethernet discovery or multicast may need direct IP connections. Use unfragmented packets within the 1,400-byte MTU.

### Shared printers

1. On the server, open **Shares → Add share → Printer**, choose an installed printer, and name the share. The Windows account running BijouShare Server needs permission to print to that queue. The picker lists device queues that can print unattended.
2. In **Groups**, grant **Print** on that printer or the built-in **All** share. A matching explicit deny takes precedence. File and network-service permissions are independent of printing.
3. On the client, open **Printers → Add printer** and approve Windows setup. Select the new queue in any application's **Print** dialog. It stays configured across sign-ins. The client requires the installed BijouShare service, the Windows Print Spooler, and the **Microsoft Print to PDF** driver.

4. In the client’s **Printers** tab, choose a resolution for each printer. The list shows the DPI settings the server verifies with that printer’s Windows driver. Your choice is saved for your Windows account and applies to new jobs. **Automatic** uses the local Windows job’s resolution when available and supported, then falls back to the server queue’s default. The Windows Print dialog still shows the local Microsoft Print to PDF driver’s settings. Use the BijouShare dropdown for the full list of verified server options.

**Printing requires 2.6.0 or later on both ends.** The client renders pages as top-down 32-bit BGRX pixels at the selected horizontal and vertical DPI. The encrypted print channel accepts only BijouShare raster version 2. The server validates the requested DPI pair, dimensions, byte counts, frames and commit marker. It checks the effective driver resolution again before submitting the job, without changing the printer’s defaults. If an explicit selection becomes unavailable, choose another resolution and resubmit. PDF, encoded images and raw printer commands never reach the server’s print handler.

The local input limit is 32 MiB and 100 pages. Rendered output is limited to 65,535 pixels per side and 256 million pixels per job. A US Letter page needs about 135 MB at 600 DPI or 539 MB at 1200 DPI before framing. Large jobs must fit one encrypted session. Print fewer pages at once or select a lower supported DPI if the job exceeds the available budget. BijouShare never silently reduces a selected resolution. Both computers need temporary disk space for the rendered job. If delivery is interrupted before submission, the client retries from its private queue. If the final confirmation is lost, check the physical printer before requesting another copy. The **Printers** tab shows jobs needing attention.

An **OK** print entry in server **Activity** means the Windows spooler accepted the job. If the page does not come out, check that printer's queue on the server for driver, paper, or device errors.

### Device enrollment and invites

- **Connect with a Web Attached Data (WAD) link.** Open a `wad://` link from a webpage and review it in the client console. Check the host, port, full fingerprint, target drive and whether an invite is included. Compare the fingerprint with one supplied by the administrator through a trusted channel. **Connect** saves the server and starts the connection. **Dismiss** discards the link. Pasting a link directly into the console still takes one **Connect** click. The client holds up to eight unconfirmed links in memory for ten minutes and drops the oldest when full. A confirmed link cannot change a saved fingerprint. Treat files on the drive as remote content. BijouShare does not add a Windows Mark of the Web to them.
- **Approve devices manually.** Review a pending device’s name, fingerprint, and first and last contact times. Choose its groups when approving it. To remove a blocked device or rejected request, expand its name in **Devices** and select **Forget device**. This clears the block and discards any previous group memberships. The device must enroll again under the current enrollment policy.
- **Manage the manual approval queue.** Under **Settings > Device enrollment**, set the lifetime in minutes (default 1,440) and pending requests per address (default 1). A request expires from its first submission, even if the device retries. A new request from a full address replaces its oldest pending request. Lowering either setting applies immediately. Explicit blocks stay in force. There is no global queue limit.
- **Issue several invites at once.** Assign groups to each invite, choose a use limit or unlimited uses, and set an expiration or let it run indefinitely. Copy the code when it is issued. In **Invites**, select **Remove** beside a **Used up** or **Revoked** invite to clear its record. To retire a code that still has uses remaining, select **Revoke** first. Devices already enrolled keep their groups.
- **Require an invite for new devices.** New servers start in invite-only mode. A new device needs a valid invite to enroll. The client explains a rejection in its console and sends a tray notification. Previously approved devices can reconnect with their existing identity.
- **Manage access after enrollment.** Change a device’s groups, disable it, or re-enable it. The server checks the current authorization on file requests, including requests on existing connections.

### Server federation

A parent server can introduce approved devices to multiple independent child servers. Each child has one parent and can also enroll its own devices. A child cannot have children of its own. The child receives names, public device keys and group memberships within the scope you choose. Private keys, administrator credentials, shares, rules and management rights stay on their original server.

- **Assign access on the child.** Inherited groups are read-only. Give them permissions on the child’s files, network services, printers or VPNs. The built-in **All** rule covers only that server. Parent administrators have no automatic privileges on the child. The child owner can explicitly grant them full control. The usual local deny rules still apply.
- **Keep access during outages.** The child stores the last confirmed directory on disk without an expiration time. Previously discovered clients can connect directly while the parent is down. If the parent blocks a device, removes a membership or narrows the exported groups, the next successful synchronization withdraws the affected inherited rights. Independent child-local groups remain. To stop all access immediately, block the device on the child itself.
- **Prefer a direct connection.** Each accessible child appears alongside the parent on the same drive under its own name and fingerprint. The client tries the configured child addresses first. If they are unreachable, it can relay through the parent using a separate encrypted session with the child. The parent can see endpoints, identities, traffic volume and timing. It forwards encrypted payloads. A relay needs both servers online. Relayed VPNs use the encrypted TCP path.
- **Control relay use.** The parent can turn off relaying or set an aggregate bandwidth limit per child. The client console shows which route is active. Disconnecting a child hides it on that drive. Use **Restore linked servers** on the parent card to discover it again.

### Groups and permissions

- **Assign access through groups.** A device can belong to several groups. Devices with no groups have no share access. Manage memberships from **Devices** and edit share permissions directly from **Groups**.
- **Set permissions for current and future shares.** In **Groups**, choose **All (built-in)** to cover every current and future share. Access applies only while a share is enabled. Select **Include files and folders below this path** to cover its contents as well. VPNs use an allowlist. For other shares, explicit denies take precedence. The built-in target adds no folder in Explorer. A physical share named **All** remains individually selectable and appears at its usual path.
- **Scope rules by path.** Apply a rule to a whole share, one file or folder, or a folder and its descendants. The server combines matching grants across groups, and explicit denies take precedence.
- **Separate editing from deletion.** Control listing, reading and writing data, creating files and folders, renaming, deleting, reading and changing attributes, and reading permissions. The **Read and write** preset lets devices create and edit while leaving rename and delete as separate choices.
- **Grant administrator access explicitly.** The permanent **Administrator** group grants full control on enabled shares, including newly added ones. For shares other than VPNs, matching denies from another group still apply. Membership requires manual assignment and is unavailable through invites.
- **Respect Windows storage permissions.** File operations run as the server’s Windows account. The server checks the actual Windows file behind each authorized path and rejects paths that leave the share. It excludes private BijouShare data, client profiles, junctions, symbolic links, reparse points, and files with multiple hard links. This includes hard links within one share. Use an ordinary copy if you need to share such a file. Hidden entries do not count toward listing offsets. Requests for unknown and unauthorized shares receive the same denial.

### Identity and encryption

- **Separate profiles for each Windows user.** Each signed-in user has their own device name, keys, saved servers, and drive configuration under `%USERPROFILE%\.bijoushare`. The Windows Data Protection API protects the private keys for that user.
- **Keep identities across renames.** Device and server fingerprints are derived from their persistent ECDH and ML-KEM public keys using SHA3-256. Changing a display name preserves the fingerprint and device enrollment.
- **Verify both peers.** The client checks the full server fingerprint before sending an invite. The handshake proves possession of both peers’ identity keys, and the client flags a fingerprint mismatch.
- **Encrypt file traffic in both directions.** Each connection combines ECDH P-256 and ML-KEM-768 secrets to derive separate AES-256-GCM keys for sending and receiving. The receiver rejects altered or replayed encrypted frames.

### Performance and recovery

- **Browse large folders in pages.** The server filters filename patterns and sends compact entries with basic attributes, sizes, and timestamps. Explorer can still request file contents separately for previews or thumbnails.
- **Speed up repeat game launches.** With the Windows disk cache enabled and both endpoints on 3.0.5 or later, BijouShare can reuse executable files, DLLs, mapped pages and prefetched data. The first launch warms the cache. Choose a limit large enough for the data the game reads at startup and keep the client running between launches. The server checks permissions and confirms the current contents before reuse. This saves bandwidth. On a very fast network, the round trip and local disk work can cost as much time as downloading the data.
- **Cache frequent reads on disk.** In the Windows client, open **Device settings → File performance**, choose an existing local folder and set a limit of 16 to 65,536 MiB (default 1,024). New blocks enter the cache on the first read. Reused blocks have priority for up to 75% of capacity, so a large download is less likely to displace them. The cache is encrypted and clears when you exit the client, disable caching, or change its location or size. Changing prefetch alone keeps cached data. The client shows cache usage and hits.
- **Share a RAM cache across readers.** In **Server → Settings → File read cache**, set a limit of 16 to 8,192 MiB (default 256). Three requests from one device or a request from a second device qualify a block. Each read still requires permission. Only blocks protected by a live Windows file lock can be reused. The server evicts the least recently used blocks first.
- **Read ahead on selected shares.** Edit a file share under **Shares → Advanced settings** and allow adaptive prefetching. Also enable it in the Windows client's **Device settings → File performance**. Reopen the file. Small sequential reads, including ZIP extraction, can fetch up to 256 KiB at once. Seeking resets the prediction. Extra bytes can arrive before an app requests them.
- **Compress individual shares.** Expand **Advanced settings** when creating or editing a file share, network service, printer or VPN. Compatible Windows and Android clients use Brotli before AES-GCM for blocks that shrink enough. Reopen files or start a new connection or print job after changing this setting. Compression costs CPU and packet lengths can reveal patterns. Leave it off for sensitive traffic and latency-sensitive games.
- **Overlap file requests.** The binary transfer protocol supports up to 16 requests in flight per connection and file payloads up to 1 MiB per request. Independent reads can overlap while the server preserves the order of changes.
- **Reconnect without losing drive layout.** The client keeps a previously connected server’s folder visible briefly while Wi-Fi returns. If the outage continues, it hides that folder and keeps retrying. Other servers on the drive stay available.
- **Keep open files across sleep.** With client and server 2.0.20 or later, the client can reconnect to the original open files and byte-range locks. If a write loses its reply, the client checks what the server recorded before continuing. An operation reports an error if recovery exceeds its timeout or the server can no longer confirm the outcome.
- **Resume a disconnected file session.** The server can retain open files and their locks for up to 24 hours after a disconnect. If the server restarts, Windows unmounts the drive, or the session expires or is evicted, applications must reopen their files. The client restores a lost mount on its configured letter.

### Administration and deployment

- **Manage both services from a browser.** System tray icons open the client and server consoles. Each client drive has its own tab showing mount status, connected servers, fingerprints, and connection errors, with a manual refresh option.
- **Control access to management.** The client console listens on loopback and requires the signed-in user’s access token for management requests. The server console listens only on `127.0.0.1`. Only the Windows account recorded at installation and local Windows administrators can open it, including during first setup. The BijouShare administrator password and sign-in rate limit still apply.
- **Review activity and diagnose failures.** **Activity** shows the latest 200 events. Choose a UTC date for older records in pages of 200. Events are grouped by the full authenticated device fingerprint, including across name changes. Clear **Group by fingerprint** for a timeline. Legacy records, administrators and unverified sign-ins have no device fingerprint. The log includes file transfer summaries, changes, relay byte counts, print outcomes and access failures.
- **Set activity retention.** Under **Settings > Activity retention**, choose a number of calendar months or days. The default is one calendar month. The server keeps daily JSONL files under `%ProgramData%\BijouShare\Server\audit` by default. It removes complete UTC days older than the cutoff at startup, daily and when you save a shorter period. Archive any older logs you need before upgrading or shortening retention. Cumulative transfer totals are independent of this setting.
- **Monitor file transfers.** Open **Transfers** on the client for activity across this Windows user’s drives. The server **Overview** shows all devices combined, then each enrolled device. Each graph plots one minute of read, write, and combined speeds in one-second intervals. The separate byte counters persist across restarts. Reads measure file data sent to a client and writes measure file data received from it. Folder listings, protocol overhead, and reads served entirely from a local cache are excluded.
- **Change listening ports at runtime.** Administrators can change the file-service port and, on a directly managed web endpoint, the console port. The browser waits for the new web address and then redirects. Existing file connections can finish on the old file port.
- **Install interactively or unattended.** Separate x64 installers register each role as an automatic Windows service. They support silent setup, unattended setup with progress, repair, and uninstall. Client Setup installs the bundled Dokan driver and runtime offline when needed.
- **Check connectivity from the command line.** The client’s `--probe` command reports enrollment status and lists authorized shares without mounting a drive.

## Prerequisites

- **Windows.** The x64 installers require administrator privileges. Both computers need a Windows build with native support for ML-KEM-768 and SHA3-256. [Microsoft's Windows cryptography support](https://learn.microsoft.com/windows/win32/seccng/cng-algorithm-identifiers)
- **Dokan on each client.** The x64 client installer includes the official [Dokan 2.3.1.1000 release](https://github.com/dokan-dev/dokany/releases/tag/v2.3.1.1000). Setup installs the driver and runtime automatically, retaining a compatible 2.x installation from 2.3 onward. No separate download is needed on x64 Windows. Server-only installations do not require Dokan.
- **LAN access.** Clients must be able to reach the server's LAN hostname or IP address on TCP **7443** by default. Allow inbound traffic on that port from your LAN in the server's firewall.

## Technical overview

Building another client? The [client protocol and security guide](docs/client-protocol.md) covers trust and enrollment, the v7 handshake, byte-level test vectors, file recovery, network relays, VPNs and raster printing.

```mermaid
flowchart LR
    E["File Explorer"] <--> D["Dokan drive"]
    D <--> C["Client for this Windows user"]
    A["Local app"] <-->|Loopback TCP or UDP| C
    P["Windows Print dialog"] -->|Private print queue| C
    C <-->|Encrypted LAN connection| S["BijouShare Server"]
    S <-->|Group permissions and NTFS access| F["Shared files and folders"]
    S <-->|Send and receive permissions| N["Configured network service"]
    C <-->|Wintun per VPN| V["Windows applications"]
    S <-->|VPN port rules and DHCP leases| M["Other joined clients"]
    S -->|Print permission| Q["Server printer and driver"]
```

**Version 3.1.6** tracks multi-file Data Drops in the Windows console and keeps unconfirmed files selected for review. The server refreshes published share status automatically. Android clears stale approval notifications and keeps your settings if you cancel the trusted device picker. If upgrading from before 3.1.3, update saved paths and shortcuts to use the eight-character fingerprint suffix. The server installer carries both Windows and Android client updates. The offline x64 client installer includes Dokan, and signed client updates delivered by connected servers leave the installed driver alone.

**Use 2.9.0 or later on both endpoints for live stream recovery.** Earlier versions can still connect, but both ends must negotiate relay resumption to keep streams open during key rotation. Saved VPN joins from 2.8.3 and 2.8.4 carry over. When upgrading from an earlier version, join each VPN once to save it for future restarts and updates. The existing v7 file and network protocol remains compatible. Back up server state before upgrading. Servers with VPNs or VPN rules use schema 11, which earlier releases cannot load. Upgrading from 2.8.0 clears the old VPN port rules and keeps the shares. VPNs covered by a previous deny are switched off for review. Recreate the desired VPN rules in Groups before re-enabling those shares. Printer discovery requires support for the new raster protocol. There is no legacy print fallback. Existing device keys, server fingerprints, links and enrollments stay valid. Plan for a server restart and reopen active files after upgrading.

**Connection limits.** Under `Server` in the server's `appsettings.json`, `MaxConnections` defaults to 128 authenticated connections, plus one temporary slot for a proven generation handover. Handshakes have a separate pool (`MaxPendingHandshakes`, 32), a per-source limit (`MaxPendingHandshakesPerAddress`, 4), and a limit on concurrent cryptographic work (`MaxConcurrentHandshakes`, 8). The first complete message is due in 3 seconds and the whole handshake in 10 seconds. `MaxDeviceRelays` defaults to 16 combined network and print transports per device. Printing also retains its stricter job limits. Restart the service after editing these settings.

Both handshake and manual enrollment limits count the observed IPv4 address or IPv6 /64. Devices behind the same NAT share a quota. Many distinct sources can still saturate handshakes or grow the manual queue and its on-disk state. Leave invite-only enrollment on when manual approval is unnecessary. Active request addresses and times survive restarts. A replaced request may receive a temporary refusal on retry from the same address until its original expiry. This recent replacement history is bounded per address, clears on restart and does not prevent using a valid invite.

**Short-lived connections.** Each connection has independent keys. By default the server retires them after 60 seconds, 1 GiB of encoded data in either direction, or 1,048,576 frames in either direction, whichever comes first. The client renews file connections before these limits and resumes the existing lease when possible. A generation change retires the encrypted connection. Compatible network relays then authenticate a new connection and resume the same TCP stream or UDP association. Check the printer before resubmitting a job whose final confirmation was lost. See the [v7 protocol, configuration, tests and performance report](docs/crypto-sessions.md).

**Identity and encryption.** Each server and each Windows user's client profile keeps an ECDH P-256 key pair and an ML-KEM-768 key pair. Their full SHA3-256 public-key fingerprint stays the same across display-name changes. The client checks the server against the full fingerprint in its connection link, and both peers prove possession of their private keys. Each connection combines fresh ECDH and ML-KEM contributions to derive separate AES-256-GCM keys for sending and receiving file traffic.

**Access and concurrent use.** Devices inherit access through their groups. The server checks the applicable share and path rules for each operation. On non-VPN shares an explicit deny overrides an allow, including a grant from the permanent **Administrator** group. The server service also needs the Windows permissions required for the operation. Multiple readers can open a file, and the server allows one writable handle at a time, subject to Windows sharing flags.

**Drive layout and reconnection.** Windows Explorer, the Android app and the Android file picker show a folder for each server and each device with visible file shares. For example, `N:\North-Archive_838cff90\Projects` and `N:\Work PC_a52c299e\Photos` sit on the same drive. The suffix is the first eight characters of the host’s fingerprint. When two servers expose the same device, a `(via ServerName_id)` suffix distinguishes their routes. The server still relays access and applies its own permissions.

After wake, the client keeps the folder visible briefly while it reconnects. If the server stays offline, the client hides its folder and keeps the drive mounted. The folder returns automatically when the server reconnects. Open files remain usable when the original file session resumes.

**Network service transport.** Each client TCP connection or UDP peer gets a dedicated authenticated connection to the same BijouShare server port. The client selects a share by ID. The server looks up the configured destination, checks the device’s permissions, and opens a socket to that endpoint for server-hosted services. For a client-published service, the publishing device opens the destination socket. A server app can also reach that device through an optional IPv4 loopback listener. UDP datagrams keep their message boundaries across the encrypted TCP connection. Encryption on the final hop to the destination depends on the service’s own protocol. Removing access closes the affected connections. During key changes or brief outages, the client has nine seconds to reauthenticate and resume. The server holds the original target socket for up to twelve seconds while detached. A long outage, server restart, expired ticket or closed target requires the application to reconnect. Profiles with zero drives can connect using **Network services → Connect a server**.

**VPN transport.** Each joined VPN uses an authenticated v7 TCP connection for DHCP, router services, broadcasts, pings and regular traffic. Eligible unicast UDP packets up to 1,280 bytes including the inner IP header can travel independently over encrypted UDP, so a lost game update need not delay the next one. The server decrypts each packet, applies the same lease and port rules, and re-encrypts it for the recipient. Each client proves UDP reachability separately. If those checks lapse for 1.25 seconds, new traffic falls back to encrypted TCP while checks continue. Packets in flight can be lost. The adapter stays up across brief outages and key renewals when the lease stays the same.

**Browsing media folders on a slow connection.** Directory listings contain names, sizes, attributes, and timestamps. Explorer may then read parts of photos or videos to generate thumbnails or preview a selected file. On the client, open **File Explorer → … → Options → View**, select **Always show icons, never thumbnails**, and click **Apply**. This affects Explorer for that Windows user across all drives. Turn off the **Preview pane** under **View → Show** (or press **Alt+P** if it is open). For video or music folders, use **Details** view with basic columns such as **Name**, **Size**, and **Date modified**. Media-specific columns such as **Length** can trigger additional file reads. BijouShare presents its mounts as fixed drives, so a Windows policy scoped only to network folders may miss them. [Windows thumbnail policies](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-thumbnails)

**Services and storage.** The server service hosts the shares and web console even when everyone signs out. Its tray helper opens the console in the signed-in session. The client service starts a worker for each signed-in Windows user. Client keys and drive settings live under `%USERPROFILE%\.bijoushare`. The server stores its identity, approved devices, groups, and access rules under `%ProgramData%\BijouShare\Server` by default.

**Using a drive with elevated apps.** Open the installed client from the tray, select the drive, and click **Allow elevated apps**. Approve the Windows prompt as the account that mounted the drive. Apps running as administrator in that account's linked session can then use the same drive letter and server permissions as Explorer. The client remembers this approval for the drive. After a reboot, sign-in, or remount, its Windows service restores the mapping for the same account. Sleep, Wi-Fi loss, and an offline server leave the approval in place. Choose **Turn off elevated access** to revoke it. If a previously approved server blocks the device or removes its enrollment, the client revokes elevated access for that drive when it receives the authenticated rejection. Other drives keep their own approvals.

This option requires a Windows administrator account with UAC's paired normal and elevated sessions. If the letter is taken in the elevated session, the client reports the conflict. A Windows policy that requires entering fresh credentials can create a separate logon session outside that pair. [Microsoft's explanation of UAC and drive letters](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/mapped-drives-not-available-from-elevated-command)

**Launching from Explorer.** With elevated access enabled, right-click a shared executable and choose **Run as administrator**, or open it normally if the app requests elevation itself. On a local NTFS profile, BijouShare registers the volume at a private folder so Windows can resolve the executable during the UAC prompt. The drive letter stays in your sign-in session and its approved elevated session. If the client reports that your profile cannot support Explorer elevation, launch the executable from an already elevated terminal in its own folder.

## Automatic client updates

### Android

Install server and Android version 3.0.7 or later. Open **Device → App updates** to control automatic downloads, enabled by default on Wi-Fi and mobile data. Connected servers can supply a newer signed APK through the existing encrypted connection. Tap **Review changes** on Overview to read the release notes, then **Install now** to open Android’s confirmation screen. Keep the existing app installed to preserve your identity and connections. See [Android updates](docs/android.md#app-updates) for more details.

### Windows

Install 2.11.0 or later manually once on the client and server. **Device settings → Automatic client updates** is on by default. The setting applies to every Windows user on the PC and requires administrator approval to change. Automatic updating requires the installed Windows service and ML-DSA support.

When a connected server offers a newer version, the client downloads the matching x64 client package over its authenticated BijouShare connection. The server installer already includes it. No additional share, port, update URL or Internet download is needed. With multiple servers the client prefers the newest trusted release. Older servers cannot trigger a downgrade.

**Review an update.** Starting with the Windows client in version 3.0.3, a **Review changes** notice appears when an update is ready. You can also open **Device settings → Automatic client updates**. Read the latest changes above **Install now** and expand earlier versions to see anything you skipped. The notes come with the signed package and remain available offline. Clients on older versions gain this screen after upgrading, so their first chance to use it is the following update.

The service verifies the release signature and package digest before staging and again before installation. The update applies at the next Windows restart. Restarting just the service, signing out or waking from sleep leaves it queued. **Install now** requests an earlier upgrade with administrator approval and disconnects active sessions on this PC. Save open files first. If a newer update replaces the one you reviewed during approval, review the new version and click **Install now** again. Turning updates off pauses downloads and prevents installation of a pending update. A package signed by a different publisher requires a manual installation.

## Setup

1. **Install the server.** On the host PC, run `BijouShare.Server-3.1.6-win-x64-Setup.exe` and approve elevation. Enter a server name, a hostname or IP address clients can reach, a console administrator name and a password of at least 14 characters. Omit the scheme, port and path from the address. Choose the Windows service account separately. After installation, open **BijouShare Server** from the system tray and sign in with the console credentials.
2. **Publish a share.** Choose **Shares → Add share**, name the share, and enter its local path. Give the server's Windows account (by default, **LOCAL SERVICE**) the NTFS access it needs there. Under **Groups**, add a group and set its permissions for that share. [Changing the server service account](#changing-the-server-service-account)
3. **Invite the client.** Under **Invites → Create invite**, select the group and set the use limit and expiration. Check the address in the generated link. You can change it for this invite alone. Send the complete link privately. It contains the server fingerprint and a code that approves the device.
4. **Install the client.** Run `BijouShare.Client-3.1.6-win-x64-Setup.exe` and approve elevation. Open **BijouShare Client** from the system tray or Start menu and choose a device name. Select **Add drive**, choose an unused letter, and enter a drive name.
5. **Open the share.** Select that drive in the client sidebar, paste the invite under **Connect a server**, and click **Connect**. Once the status reads **Connected**, open the drive in File Explorer and open the folder for the server or device that hosts the share.

For manual approval, open **Settings → Device enrollment**, turn off **Invite only**, and save. In step 3, send the connection link from **Overview → Connect a client → Copy link**. After the client connects, open **Devices**, choose its groups, and approve it. Turning **Invite only** back on pauses manual approval, including requests already waiting. Upgrades preserve your existing enrollment setting.

**Upgrades** reuse your server configuration, including its identity, console login, shares and permissions. The installer still lets you keep or change the Windows service account. Servers without a saved link address use the Windows computer name. Change it under **Settings → Client links** to set the default for new invites and connection links. This leaves existing links and connections unchanged.

To change ports, open **Settings → Listening ports** on the server. The file service defaults to TCP **7443** and the local web UI to **5080**. After a web UI port change, the console reopens on the new port and the tray icon uses that address. Keep the web port private. Remote and proxied management are unsupported.

### Link a child server

1. Install 3.1.6 on the parent, child and clients. Finish setup on each server with its own identity. Back up server data before upgrading. Saving federation settings moves server state to schema 12.
2. On the parent, open **Federation → Invite a child server**. Enter the parent hostname reachable from the child, select the groups to export, then enter the child’s LAN and/or public address as reachable from clients. Both addresses are optional if you enable the relay. Use each server’s file service port.
3. Create a single-use invitation and deliver it privately to the child operator. On the child, paste it under **Federation → Connect to a parent**. Confirm the full parent fingerprint with its owner. Leave Administrator trust off unless you intend to delegate full control.
4. If approval is required, verify the child fingerprint on the parent before clicking **Approve**. On the child, open **Groups**, expand a group marked **Parent**, and add a rule for a child share. Alternatively, add an adopted device to a local group under **Devices**.
5. Clients already connected to the parent discover eligible children automatically. No additional device invitation is needed. Local ports, printers and VPNs still require their usual client actions. When the parent is offline, new clients cannot discover a child through it.

Suspending a link stops discovery and relaying. Revoking it requires a new invitation to pair again. An offline child cannot learn of a change until it contacts the parent. Disconnecting a parent on the child withdraws inherited access locally.

### Dokan installation and maintenance

Use the full client setup executable for new installations and repairs. The same prerequisite checks apply to interactive setup, `/quiet` and `/passive`. Setup verifies the embedded x64 package and runs it silently before installing the client. It never forces a restart. A return code of `3010` means a Windows restart is needed. If Dokan could not become available before restarting, run Client Setup again afterward.

If an older installation prevents setup, check other applications that use Dokan before repairing or updating the driver. Removing BijouShare Client leaves Dokan installed. On Windows on Arm, the x64 setup cannot install a native Arm64 driver.

The client uses the dynamically linked Dokan library under the GNU LGPL v3 or later. The matching source, copyright notices, GPL and LGPL texts, and MIT licenses are in `%ProgramFiles%\BijouShare\Client\ThirdParty\Dokan`. The [Dokan source archive](https://github.com/dokan-dev/dokany/archive/refs/tags/v2.3.1.1000.zip) is also available upstream.

### Who can open the server console

Open **BijouShare Server** from the tray or Start menu. The service checks the Windows identity of the caller and issues a single-use launch ticket valid for 60 seconds. The browser tab keeps access for up to four hours. A copied URL alone cannot authorize a new session. Reopen from the tray after a restart or when access expires. For a portable server started with `--no-browser`, run the `--open-management --server-pid` command printed at startup from the same account or a local administrator account.

Server Setup records the Windows account on the first installation or first upgrade that supports console ownership. If you use a different administrator account for elevation, Setup can authorize the signed-in desktop user instead. Unattended setup uses the installer’s account. A SYSTEM installation or missing or invalid owner record allows local administrators only. Upgrades, repairs, changes of the service account and reinstalls preserve an existing owner. Portable runs use the account that launched the server.

After a file service port change, existing connections can finish on the old port. Update your firewall rule and copy a fresh connection link from **Overview**. Once file transfers finish, clients can disconnect the old server entry from their drive and reconnect using the new link. Device approvals and group memberships carry over.

For unattended installation, run either installer from an elevated terminal with `/quiet /norestart`. Both services start automatically with Windows. On a new server, `/quiet` and `/passive` skip the interactive account and profile screens. Open the local server console from the tray or Start menu to finish setup before clients can connect. Portable servers also use console setup.

### Changing the server service account

Finish active transfers before upgrading. Setup restarts the service and Windows may ask for elevation. On an interactive upgrade, **Update** stays disabled until you choose how the service will sign in.

- **Keep current account and credentials** uses the displayed Windows account without requesting its password. This works for accounts configured in Windows Services too.
- **Use new credentials** lets you enter a different local administrator or update the current administrator’s password. Enter an existing Windows username and its password. Setup checks the credentials before installing and changes the service logon only after the update succeeds.
- **Switch to Local Service** uses the built-in account without a password. This option appears when the service uses another account. Check that Local Service has access to the shared files and printers.

Unattended upgrades and repairs keep the current account. A fresh unattended installation or a repair that recreates a missing service uses **Local Service**. Uninstalling removes the service registration. BijouShare saves no copy of the password.

To enter local administrator credentials without upgrading, finish active transfers and run this from the folder containing Server Setup.

```powershell
.\BijouShare.Server-3.1.6-win-x64-Setup.exe /serviceaccount
```

Approve elevation and enter the Windows username and password. Setup suggests the built-in Administrator when it is enabled, including when it has been renamed. You can enter another local administrator. Setup checks that Windows permits a service logon, changes the account, restarts the server, and reports when it is running. The web console has its own administrator login.

To use another Windows account or change back to Local Service, use the service’s **Log On** tab.

If a device can browse a share but cannot create a folder, check **Activity** in the server web UI for the failed operation. For an NTFS denial, you can grant the service account **Create folders / append data** on the affected directory. If you choose to run the service under an existing Windows administrator account, follow these steps on the server PC. This gives the entire server process local administrator privileges. BijouShare still enforces its device and group rules.

1. Open **Services** from Start using **Run as administrator**. Elevating the BijouShare tray shortcut only elevates the tray.
2. Open **BijouShare Server → Properties → Log On → This account**. Enter `.\YourAdminUser`, replacing `YourAdminUser` with the local administrator's username. Enter and confirm the account password. Windows Hello PINs cannot be used for service logon.
3. Click **Apply → OK**. Keep the startup type set to **Automatic**. Once active transfers finish, right-click **BijouShare Server** and select **Restart**.
4. Open **Shares** in the server web UI. Check that **Windows accesses these paths as** shows the selected account, then retry the operation from the client.

## Build from source

From the repository root on x64 Windows, run the following in 64-bit PowerShell 7.6 or later. The build needs the .NET 10 SDK, the Windows .NET Framework 4.x compiler, Windows support for SHA3-256 and ML-DSA-65, and the [Android toolchain](docs/android.md#build). With a prebuilt APK, Android SDK Build Tools and Java are still needed for verification.

```powershell
.\Installer\Build.ps1
```

The first build downloads the official Dokan x64 MSI, matching source archive and license files into the ignored build cache. The build verifies their SHA-256 hashes and checks the MSI signature. Only the standalone client setup contains the driver installer.

The client setup bundles the official signed Wintun 0.14.1 x64 DLL and its license. The build downloads the [official package](https://www.wintun.net/) on first use and verifies both archive and DLL SHA-256 values. To join a VPN, install the client and open the console from its tray icon. Only a worker started by the installed Windows service can request a Wintun adapter. A standalone build can run the VPN self-tests.

The script restores its dependencies, including WiX 5.0.2 and its Util extension, so the first build needs access to NuGet. It publishes the client and server, builds both setup executables, and verifies the files inside each package. The installers and checksums are written to `artifacts\bijoushare\installers\`.

**Build the Android update.** The server build uses the [Android build tools](docs/android.md#build) and packages an APK automatically. To supply an existing signed APK, pass `-AndroidApk <path>` to `Installer/Build.ps1`. The build checks the APK signature, version, ABI support, release verification key and changelog. Set `BIJOUSHARE_ANDROID_SIGNER_SHA256` to the expected signing certificate digest in hexadecimal to enforce a specific Android signer during packaging.

**Write both changelogs.** When bumping the version, increment `ApplicationVersion` in the Android project and prepend entries to [Installer/ClientChangelog.json](Installer/ClientChangelog.json) and [BijouShare.Android/AndroidChangelog.json](BijouShare.Android/AndroidChangelog.json). Describe what changed for users and any action they need to take. Keep previous releases in descending version order so clients can show changes across skipped updates.

**Keep the release signing profile.** On first build the script creates an ML-DSA-65 signing key protected with Windows DPAPI for the current account in `%LOCALAPPDATA%\BijouShare\ReleaseSigning\client-v1.dpapi`. Protect and back up the Windows profile including its DPAPI keys. Use the same build account and key for future releases and check the printed public-key fingerprint. A missing key creates a new publisher. Existing installations will reject those updates until manually reinstalled from a trusted package. Never distribute the private key. Only the public key goes into the packages. This signature is separate from Windows Authenticode.
