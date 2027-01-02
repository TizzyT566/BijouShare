# How BijouShare works

Building another client? The [client protocol and security guide](client-protocol.md) covers trust and enrollment, the v7 handshake, byte-level test vectors, file recovery, network relays, VPNs and raster printing.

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

## Identity and encryption

- **Separate profiles for each Windows user.** Each signed-in user has their own device name, keys, saved servers, and drive configuration under `%USERPROFILE%\.bijoushare`. The Windows Data Protection API protects the private keys for that user.
- **Keep identities across renames.** Device and server fingerprints are derived from their persistent ECDH and ML-KEM public keys using SHA3-256. Changing a display name preserves the fingerprint and device enrollment.
- **Verify both peers.** The client checks the full server fingerprint before sending an invite. The handshake proves possession of both peers’ identity keys, and the client flags a fingerprint mismatch.
- **Encrypt file traffic in both directions.** Each connection combines ECDH P-256 and ML-KEM-768 secrets to derive separate AES-256-GCM keys for sending and receiving. The receiver rejects altered or replayed encrypted frames.

**Identity and encryption.** Each server and each Windows user's client profile keeps an ECDH P-256 key pair and an ML-KEM-768 key pair. Their full SHA3-256 public-key fingerprint stays the same across display-name changes. The client checks the server against the full fingerprint in its connection link, and both peers prove possession of their private keys. Each connection combines fresh ECDH and ML-KEM contributions to derive separate AES-256-GCM keys for sending and receiving file traffic.

**Access and concurrent use.** Devices inherit access through their groups. The server checks the applicable share and path rules for each operation. On non-VPN shares an explicit deny overrides an allow, including a grant from the permanent **Administrator** group. The server service also needs the Windows permissions required for the operation. Multiple readers can open a file, and the server allows one writable handle at a time, subject to Windows sharing flags.

**Drive layout and reconnection.** Windows Explorer, the Android app and the Android file picker show a folder for each server and each device with visible file shares. For example, `N:\North-Archive_838cff90\Projects` and `N:\Work PC_a52c299e\Photos` sit on the same drive. The suffix is the first eight characters of the host’s fingerprint. When two servers expose the same device, a `(via ServerName_id)` suffix distinguishes their routes. The server still relays access and applies its own permissions.

After wake, the client keeps the folder visible briefly while it reconnects. If the server stays offline, the client hides its folder and keeps the drive mounted. The folder returns automatically when the server reconnects. Open files remain usable when the original file session resumes.

**Services and storage.** The server service hosts the shares and web console even when everyone signs out. Its tray helper opens the console in the signed-in session. The client service starts a worker for each signed-in Windows user. Client keys and drive settings live under `%USERPROFILE%\.bijoushare`. The server stores its identity, approved devices, groups, and access rules under `%ProgramData%\BijouShare\Server` by default.

## Network transport

**Network service transport.** Each client TCP connection or UDP peer gets a dedicated authenticated connection to the same BijouShare server port. The client selects a share by ID. The server looks up the configured destination, checks the device’s permissions, and opens a socket to that endpoint for server-hosted services. For a client-published service, the publishing device opens the destination socket. A server app can also reach that device through an optional IPv4 loopback listener. UDP datagrams keep their message boundaries across the encrypted TCP connection. Encryption on the final hop to the destination depends on the service’s own protocol. Removing access closes the affected connections. During key changes or brief outages, the client has nine seconds to reauthenticate and resume. The server holds the original target socket for up to twelve seconds while detached. A long outage, server restart, expired ticket or closed target requires the application to reconnect. Profiles with zero drives can connect using **Network services → Connect a server**.

**VPN transport.** Each joined VPN uses an authenticated v7 TCP connection for DHCP, router services, broadcasts, pings and regular traffic. Eligible unicast UDP packets up to 1,280 bytes including the inner IP header can travel independently over encrypted UDP, so a lost game update need not delay the next one. The server decrypts each packet, applies the same lease and port rules, and re-encrypts it for the recipient. Each client proves UDP reachability separately. If those checks lapse for 1.25 seconds, new traffic falls back to encrypted TCP while checks continue. Packets in flight can be lost. The adapter stays up across brief outages and key renewals when the lease stays the same.

## Connection limits and session lifetime

**Connection limits.** The server allows 128 simultaneous relays per device (`MaxDeviceRelays`) and 512 authenticated connections in total (`MaxConnections`), plus one temporary connection for a verified handover. A network service published by another device uses two connections, one for each endpoint. Each endpoint uses one relay slot. The publisher control connection counts only toward the server total. Printing retains its own job limits.

To tune these limits, edit `Server` in the server's `appsettings.json` and restart the service. Upgrades recognize unchanged settings from older installers and apply the new defaults without rewriting the file. Customized files keep their existing values. The Windows client supports up to 256 connections across its local listeners and Android supports 128. Allow room for other clients and file sessions when sizing the server.

Handshake limits are separate. By default `MaxPendingHandshakes` allows 32 pending connections, `MaxPendingHandshakesPerAddress` allows four per source, and `MaxConcurrentHandshakes` allows eight concurrent cryptographic operations. The first complete message is due in 3 seconds and the whole handshake in 10 seconds.

Both handshake and manual enrollment limits count the observed IPv4 address or IPv6 /64. Devices behind the same NAT share a quota. Many distinct sources can still saturate handshakes or grow the manual queue and its on-disk state. Leave invite-only enrollment on when manual approval is unnecessary. Active request addresses and times survive restarts. A replaced request may receive a temporary refusal on retry from the same address until its original expiry. This recent replacement history is bounded per address, clears on restart and does not prevent using a valid invite.

**Short-lived connections.** Each connection has independent keys. By default the server retires them after 60 seconds, 1 GiB of encoded data in either direction, or 1,048,576 frames in either direction, whichever comes first. The client renews file connections before these limits and resumes the existing lease when possible. A generation change retires the encrypted connection. Compatible network relays then authenticate a new connection and resume the same TCP stream or UDP association. Check the printer before resubmitting a job whose final confirmation was lost. See the [v7 protocol, configuration, tests and performance report](crypto-sessions.md).

## Performance and recovery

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

**Browsing media folders on a slow connection.** Directory listings contain names, sizes, attributes, and timestamps. Explorer may then read parts of photos or videos to generate thumbnails or preview a selected file. On the client, open **File Explorer → … → Options → View**, select **Always show icons, never thumbnails**, and click **Apply**. This affects Explorer for that Windows user across all drives. Turn off the **Preview pane** under **View → Show** (or press **Alt+P** if it is open). For video or music folders, use **Details** view with basic columns such as **Name**, **Size**, and **Date modified**. Media-specific columns such as **Length** can trigger additional file reads. BijouShare presents its mounts as fixed drives, so a Windows policy scoped only to network folders may miss them. [Windows thumbnail policies](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-thumbnails)

## Version notes

**Version 3.1.16** improves TCP throughput on longer links, releases acknowledged data from idle network services and keeps two-way transfers moving when an app pauses reading. The server rechecks published service permissions whenever configuration changes and verifies the active publisher on every message. Update the server first, then the publishing and receiving devices. The default remains 128 relays per device. The Windows server installer carries both Windows and Android client updates. The x64 Windows client installer includes Dokan, and signed client updates leave the driver alone. If upgrading from before 3.1.3, update saved paths and shortcuts to use the eight-character fingerprint suffix.

**Windows 10 testing.** Both editions passed connection and update tests on a Windows 11 host. Installer tests simulated Windows builds and processor architectures. Installation on Windows 10 hardware or a Windows 10 VM still needs verification.

**Use 2.9.0 or later on both endpoints for live stream recovery.** Earlier versions can still connect, but both ends must negotiate relay resumption to keep streams open during key rotation. Saved VPN joins from 2.8.3 and 2.8.4 carry over. When upgrading from an earlier version, join each VPN once to save it for future restarts and updates. The existing v7 file and network protocol remains compatible. Back up server state before upgrading. Servers with VPNs or VPN rules use schema 11, which earlier releases cannot load. Upgrading from 2.8.0 clears the old VPN port rules and keeps the shares. VPNs covered by a previous deny are switched off for review. Recreate the desired VPN rules in Groups before re-enabling those shares. Printer discovery requires support for the new raster protocol. There is no legacy print fallback. Existing device keys, server fingerprints, links and enrollments stay valid. Plan for a server restart and reopen active files after upgrading.
