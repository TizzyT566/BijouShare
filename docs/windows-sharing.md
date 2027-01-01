# Sharing from a Windows client

Open the BijouShare Client console from the tray icon. Connect to a server you trust and wait for approval. The server relays transfers and controls group access. Keep the client running and your Windows account signed in while others use your shares.

## Publish a resource

1. In **Shared by me**, select the server, choose a share type and enter a unique name.
2. Choose what to expose and click **Publish**.

   | Type | What to enter | What other devices can do |
   | --- | --- | --- |
   | File, folder or drive | A local path such as `C:\Projects` or `D:\` | Read files and browse folders. Folder and drive shares include descendants. Linked paths, BijouShare mounts and the BijouShare profile are excluded. |
   | Network service | A host reachable from this PC, a destination port and TCP, UDP or both | Reach that service through this PC. Check the destination carefully, especially for services that trust local connections. |
   | Printer | A supported hardware printer from the list | Print directly to that queue. |

3. In the server console, the administrator opens **Shares**, chooses **Add share → From a device**, verifies the publisher and selects the item. Review **Groups** before enabling access, including existing **All** rules.

Open the publishing device directly at the drive root. Separate device folders require server and client version 3.1.2 or later. For example, `W:\Work PC_a52c299e\Projects` holds the read-only **Projects** share. The suffix is the first eight characters of the device fingerprint. If the same device is available through multiple servers, choose the folder with the intended `(via ServerName_id)` suffix. Server-hosted shares stay in their usual server folder.

After upgrading to 3.1.3, update any saved paths or shortcuts to the shorter server and device folder names. Select **Refresh connections** to check for new device folders immediately.

Published items reconnect automatically. Select **Stop sharing** on the client to withdraw an item.

## Use a published service on the server PC

1. In the server console, open **Shares**. Edit a network service published by a device, or choose **Add share → From a device** and select the service.
2. Expand **Advanced settings** and turn on **Listen on this server**. It starts off.
3. Keep the original port from the publishing device or enter an unused **Server port**. Save the enabled share.
4. Point the app on the server PC at `127.0.0.1` and the selected port. For example, a device service on port 8080 can be reached at `127.0.0.1:18080` if you choose 18080. The destination on the device stays the same.

The listener uses the published protocols. For **Both**, the port must be free for TCP and UDP. The listener accepts IPv4 loopback traffic only. **Any user or app on the server PC can send and receive through it.** Remote devices still need group permissions.

The setting survives server restarts. If another app occupies the port at startup, BijouShare retries automatically. **Waiting for device** means the port is reserved and traffic cannot reach the publishing device yet. The **Shares** page checks for updates every five seconds while visible and pauses while you edit. Turn off **Listen on this server** to free the port while keeping the share available to other devices.

## Send and receive with Data Drop

The administrator creates a **Data Drop** in **Shares**, allows **Send and receive** in **Groups**, and assigns the participating devices to groups with access to the same drop.

- **Receive** is off initially. In **Data Drop → Receiving**, confirm the suggested Downloads folder or choose another existing writable local folder. Turn on **Receive files** and select **Save settings**. Incoming files prompt for **Accept** or **Decline** in the console by default. Existing files keep their names and new copies get a numbered suffix.
- **Trust** a sender under **Trusted devices** after checking the full fingerprint. This accepts pending and future files from that device on that server. Removing trust returns queued files to manual review unless you accept from everyone. **Automatically accept from every device** also covers future members across all your Data Drops.
- **Send** is available even when receiving is off. Select a recipient and one or more files, then click **Send files**. In File Explorer you can also right-click files and choose **Send to → BijouShare** followed by the device, server and drop name. On Windows 11, open **Show more options** first if needed.

Recipients appear only while online with receiving enabled. Allow a few seconds for the list to refresh. Explorer sends files in the background. A desktop notification confirms delivery after the recipient accepts the file. If you send from the web console, keep the sending tab open until delivery completes. Files must have Windows-compatible names and be at most 1 TiB each. Zip folders before sending.

### Sending several files

The client offers up to three files at a time from a selection. A declined or unreadable file does not stop the others. The console shows how many files are queued, pending and delivered. After a cancellation or partial failure, only files without confirmation remain selected. Check with the recipient before resending. A file may have been saved just before the connection dropped, and resending it creates another copy.

The receiver can review each file or accept a group from the same sender in the same Data Drop. For example, **Accept 3** approves only the three files shown. Later arrivals still need approval unless you have enabled automatic acceptance.
