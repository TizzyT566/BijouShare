# Server applications

Use **Administration → Applications** in the Windows server console to run and monitor local applications. The console shows the Windows account that runs them. The installed service runs outside your signed-in desktop, so choose applications that can run without a visible window or a Windows sign-in. A server process started manually uses its own Windows account.

## Add an application

1. Open the server console from its tray icon, sign in as the server administrator and select **Add application**.
2. Give it a unique name and enter the full path to a local executable, such as `D:\Apps\GameServer\Server.exe`. Use a fixed drive and a path without hard links, symbolic links or junctions. You can configure up to 32 distinct executables.
3. Click **Check SHA3-256**. Compare the displayed hash with a trusted copy before approving. The first check records the file you selected, so it cannot establish whether that original file was trustworthy.
4. Enter any launch arguments without the executable name. The working directory is the directory containing the executable. Avoid passwords and tokens in arguments. Local Windows tools and the server administrator can see the command line.
5. Under **After saving**, choose whether to start immediately, start when the server next launches, or keep the application stopped. Saving an edit stops the existing instance and applies this choice.
6. Select the exit behavior and confirm the executable hash. Click **Add application** or **Save changes**.

Use a trusted application directory. A device with write access to a nearby DLL, script, plugin or settings file could change what the application does. **BijouShare verifies the executable only.** Keep the program and those dependencies outside writable shares, including folders used to receive files. Give the server account only the Windows permissions the program needs.

## Exit and duplicate handling

| When it exits | Behavior |
| --- | --- |
| Wait for server restart | Start again when BijouShare Server next launches or when you click **Start now**. |
| Stay stopped | Keep it off, including through server restarts, until you start it or change the stop condition. |
| Relaunch on failure | Retry on a nonzero exit code. A successful exit waits for the next server launch. |
| Always relaunch | Retry after any exit unless an administrator stopped the application. |

Automatic retries use the original arguments unless you select **Use different arguments for automatic relaunches**. Leave the alternate field empty to relaunch without arguments. Retry delays increase from two seconds to two minutes during repeated failures. A manual restart uses the normal launch arguments.

BijouShare reports additional instances by default. **Stop other instances of this executable** is optional and can discard unsaved work. Before launching and while running, BijouShare checks for additional accessible instances at the same executable path. It can terminate matching desktop processes under the same Windows account after the executable hash matches. It leaves other accounts, critical processes and other services alone. This option is unsuitable for applications that intentionally run several processes from the same executable.

## Control a running application

- **Restart** stops the supervised instance and starts it using its saved settings.
- **Stop…** lets you keep the application off indefinitely, wait for the next server launch, pause for 1 to 525,600 minutes, or wait for another configured application to run. The last option is available when another application is stopped. Circular waits are rejected. Timers and dependencies survive a server restart.
- **Start now** clears a stop condition and launches the executable after checking its hash again.
- **Remove** stops the supervised instance and removes its configuration. Files remain on disk.

Stop and restart request a window close when possible, then terminate the supervised process if it does not exit promptly. Save work first. BijouShare stops the supervised processes when the server shuts down normally. Use the long-running program itself as the target. A launcher that starts a separate application and exits will be treated as an exit.

## Review changes and troubleshoot

The page shows current status, process ID, last exit, restart count, retry time and duplicate activity. The server activity log records configuration and control operations, starts, exits, blocked launches and duplicate stops. Arguments are excluded from these records.

A changed executable blocks launch. Check its source and installation, then use **Edit → Check SHA3-256** to compare the old and new hashes. Approve the replacement only when you trust it. A server or client connection cannot approve a replacement through the file-sharing protocol.

Configuration is stored in `applications.bin` in the server data directory, protected with Windows machine-scoped DPAPI and bound to the server fingerprint. If it cannot be read, no managed applications start. Restore the correct configuration on the original machine or, with BijouShare Server stopped, move the file to a safe backup location and configure the applications again.
