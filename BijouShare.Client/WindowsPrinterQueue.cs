using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using BijouShare.Shared;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Client;

// Each installed print queue owns one persistent TCP/IP port reservation. Only a
// privileged process can consume the reservation, even between logons and at boot.
internal static class WindowsPrinterQueue
{
    private const string Storage = @"SOFTWARE\BijouShare\Client\PrinterQueues";
    private const string LegacyPrefix = "BijouShare ";
    internal const byte ListenerRequest = 0x40;
    private const int MinPort = 49152;

    internal static string IdentityKey(SecurityIdentifier sid, string serverId, Guid share)
    {
        ServerIdentityNaming.ValidateId(serverId);
        if (share == Guid.Empty) throw new ArgumentException("Invalid printer share ID.");
        return Convert.ToHexStringLower(SHA3_256.HashData(Encoding.UTF8.GetBytes($"{sid.Value}/{serverId}/{share:N}")));
    }

    private static void ValidatePort(int port)
    {
        if (port is < MinPort or > 65535) throw new ArgumentException("The print capture port is outside the private port range.");
    }

    internal static string QueueName(string name, string key)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 100) throw new ArgumentException("Invalid printer share name.");
        var safe = new string(name.Select(c => char.IsLetterOrDigit(c) || c is ' ' or '-' or '_' or '.' ? c : '_').ToArray());
        return $"{safe.Trim()} ({key[..16]})";
    }

    internal static string DisplayName(PrinterSetting setting)
    {
        var key = IdentityKey(UserDriveSecurity.Owner, setting.ServerId, setting.ShareId);
        using var record = Registry.LocalMachine.OpenSubKey(Storage + @"\" + key);
        return RegisteredName(record) ?? QueueName(setting.Name, key);
    }

    private static string? RegisteredName(RegistryKey? record)
    {
        var legacy = record?.GetValue("Queue") as string;
        return record?.GetValue("QueueName") as string ?? legacy;
    }

    private static string UnprefixedName(string legacy, string key) =>
        legacy.StartsWith(LegacyPrefix, StringComparison.Ordinal) && legacy.EndsWith($" ({key[..16]})", StringComparison.Ordinal)
            ? legacy[LegacyPrefix.Length..] : throw new InvalidDataException("Invalid legacy Windows printer name.");

    internal static void MigrateQueueName(RegistryKey record, string key)
    {
        if (record.GetValue("Queue") is not string legacy) return;
        if (record.GetValue("QueueName") == null)
        {
            var name = UnprefixedName(legacy, key);
            PrinterSpoolerQueue.Rename(legacy, name, key);
            record.SetValue("QueueName", name);
        }
        record.DeleteValue("Queue", false);
    }

    internal static void MigrateQueueNames(ILogger logger) => Serialized(() =>
    {
        using var root = Registry.LocalMachine.OpenSubKey(Storage, writable: true);
        if (root == null) return;
        foreach (var key in root.GetSubKeyNames())
        {
            try
            {
                using var record = root.OpenSubKey(key, writable: true);
                if (record == null || record.GetValue("Queue") == null) continue;
                ServerIdentityNaming.ValidateId(key);
                MigrateQueueName(record, key);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or Win32Exception or UnauthorizedAccessException or ArgumentException)
            { logger.LogWarning(ex, "Could not update a Windows printer name. The client service will retry."); }
        }
    });

    internal static async Task ConfigureAsync(bool add, string serverId, Guid shareId, string name, int port, CancellationToken token)
    {
        var key = IdentityKey(UserDriveSecurity.Owner, serverId, shareId);
        ValidatePort(port);
        _ = QueueName(name, key);
        if (!MountAliasPipe.IsInstalledClient)
            throw new InvalidOperationException("Install the BijouShare Client Windows service to add Windows printers.");
        using var worker = Process.GetCurrentProcess();
        var start = new ProcessStartInfo(MountAliasPipe.InstalledClient)
        {
            UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = Path.GetDirectoryName(MountAliasPipe.InstalledClient)!
        };
        foreach (var arg in new[] { "--printer-queue", add ? "add" : "remove", serverId, shareId.ToString("N"),
            Convert.ToBase64String(Encoding.UTF8.GetBytes(name)), port.ToString(CultureInfo.InvariantCulture),
            worker.Id.ToString(CultureInfo.InvariantCulture), worker.StartTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture) })
            start.ArgumentList.Add(arg);
        token.ThrowIfCancellationRequested();
        // ShellExecute waits for UAC. Once launched, wait for the transaction to finish so
        // request cancellation cannot race a late queue install with cleanup.
        using var helper = await Task.Run(() => Process.Start(start) ?? throw new IOException("Windows could not start printer setup."));
        await helper.WaitForExitAsync();
        if (helper.ExitCode != 0)
        {
            var error = new Win32Exception(helper.ExitCode);
            throw new IOException(helper.ExitCode == 1797
                ? "Enable the Microsoft Print to PDF optional Windows feature and try again."
                : $"Windows printer setup failed ({helper.ExitCode}): {error.Message}", error);
        }
    }

    internal static int RunHelper(string[] args)
    {
        try
        {
            using var current = WindowsIdentity.GetCurrent();
            if (!MountAliasPipe.IsInstalledClient || !new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator) ||
                args.Length != 8 || args[1] is not ("add" or "remove") || !Guid.TryParseExact(args[3], "N", out var share) ||
                args[4].Length > 600 || !int.TryParse(args[5], out int port) || !int.TryParse(args[6], out int pid) ||
                !long.TryParse(args[7], out long started)) return 5;
            using var worker = Process.GetProcessById(pid);
            using var processPin = OpenProcess(0x1000, false, pid);
            using var self = Process.GetCurrentProcess();
            if (!ElevatedDriveRestoreService.IsInstalledWorker(processPin) || worker.StartTime.ToFileTimeUtc() != started ||
                worker.SessionId != self.SessionId || self.SessionId == 0 ||
                !OpenProcessToken(processPin, 8, out var workerToken)) return 5;
            using (workerToken)
            using (var identity = new WindowsIdentity(workerToken.DangerousGetHandle()))
            {
                if (identity.User == null || identity.IsSystem) return 5;
                Change(args[1] == "add", identity.User, args[2], share, Encoding.UTF8.GetString(Convert.FromBase64String(args[4])), port);
            }
            return 0;
        }
        catch (Win32Exception e) { return e.NativeErrorCode; }
        catch (UnauthorizedAccessException) { return 5; }
        catch (Exception e) when (e is ArgumentException or FormatException or IOException or InvalidOperationException or System.Security.SecurityException)
        { return 13; }
    }

    internal static bool IsProtected(string serverId, Guid shareId, int port)
    {
        var key = IdentityKey(UserDriveSecurity.Owner, serverId, shareId);
        using var record = Registry.LocalMachine.OpenSubKey(Storage + @"\" + key);
        if (record?.GetValue("Port") is not int saved || saved != port || record.GetValue("Ready") is not 1) return false;
        // A running listener must survive the interval between the spooler rename and the registry update.
        var legacy = record.GetValue("Queue") as string;
        if (legacy != null && PrinterSpoolerQueue.Exists(legacy, key)) return true;
        var name = record.GetValue("QueueName") as string;
        if (name == null && legacy != null) name = UnprefixedName(legacy, key);
        return name != null && PrinterSpoolerQueue.Exists(name, key);
    }

    private static void Serialized(Action action)
    {
        // Only elevated setup and SYSTEM enter this section; an abandoned setup is recoverable.
        using var mutex = new Mutex(false, @"Global\BijouShare.Client.PrinterQueue.Setup.v1");
        try { if (!mutex.WaitOne(TimeSpan.FromSeconds(45))) throw new IOException("Another Windows printer setup is still running."); }
        catch (AbandonedMutexException) { }
        try { action(); } finally { mutex.ReleaseMutex(); }
    }

    internal static void Change(bool add, SecurityIdentifier owner, string serverId, Guid shareId, string name, int port)
    {
        ValidatePort(port);
        var key = IdentityKey(owner, serverId, shareId);
        var label = QueueName(name, key);
        Serialized(() =>
        {
            using var root = Registry.LocalMachine.CreateSubKey(Storage);
            using var existing = root.OpenSubKey(key, true);
            if (!add && existing == null) return;
            if (existing != null && (existing.GetValue("Owner") as string != owner.Value || existing.GetValue("Port") is not int prior || prior != port))
                throw new InvalidDataException("The printer setup record has a different owner or port.");
            if (!add)
            {
                Remove(root, key, existing!);
                return;
            }
            using var record = root.CreateSubKey(key);
            if (existing == null)
            {
                var security = new RegistrySecurity();
                security.SetSecurityDescriptorSddlForm($"D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;{owner.Value})", AccessControlSections.Access);
                record.SetAccessControl(security);
                record.SetValue("Owner", owner.Value);
                record.SetValue("QueueName", label);
                record.SetValue("Port", port);
            }
            try
            {
                MigrateQueueName(record, key);
                string queue = (string)record.GetValue("QueueName")!;
                if (record.GetValue("Reserved") is not 1)
                {
                    Check(CreatePersistentTcpPortReservation(NetworkPort(port), 1, out _));
                    record.SetValue("Reserved", 1);
                    record.Flush();
                }
                Check(LookupPersistentTcpPortReservation(NetworkPort(port), 1, out _));
                // A reservation excludes future binds. Also rule out a socket that predates it
                // before making a queue available to the Windows spooler.
                using var exclusive = record.GetValue("Ready") is 1 && PrinterSpoolerQueue.Exists(queue, key)
                    ? null : BindReserved(port);
                PrinterSpoolerQueue.Ensure(queue, key, port, owner);
                record.SetValue("Ready", 1);
            }
            catch
            {
                // A prior successful install still has active users. Failed first-time setups
                // retire their own objects; if Windows has a pending job, leave the reservation in place.
                if (existing == null) Remove(root, key, record);
                throw;
            }
        });
    }

    private static void Remove(RegistryKey root, string key, RegistryKey record)
    {
        if (record.GetValue("Reserved") is 1 && record.GetValue("Port") is int port && RegisteredName(record) is string queue)
        {
            ValidatePort(port);
            if (record.GetValue("QueueName") == null && !PrinterSpoolerQueue.Exists(queue, key))
                queue = UnprefixedName(queue, key); // Windows may have renamed it just before the broker stopped.
            record.DeleteValue("Ready", false);
            PrinterSpoolerQueue.Remove(queue, key, port);
            int error = DeletePersistentTcpPortReservation(NetworkPort(port), 1);
            if (error != 1168) Check(error); // ERROR_NOT_FOUND, e.g. a retry after a completed removal.
        }
        root.DeleteSubKey(key, false);
    }

    internal static void Purge() => Serialized(() =>
    {
        using var root = Registry.LocalMachine.OpenSubKey(Storage, true);
        if (root == null) return;
        foreach (var key in root.GetSubKeyNames())
        {
            ServerIdentityNaming.ValidateId(key);
            using var record = root.OpenSubKey(key, true)!;
            Remove(root, key, record);
        }
    });

    internal static async Task<Socket> OpenListenerAsync(string serverId, Guid shareId, int port, CancellationToken token)
    {
        ValidatePort(port);
        string key = IdentityKey(UserDriveSecurity.Owner, serverId, shareId);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        using var pipe = await ElevatedDriveRestoreService.OpenVerifiedPipeAsync(LocalListenerGuard.PipeName, deadline.Token);
        var request = new byte[35];
        BinaryPrimitives.WriteUInt16LittleEndian(request, (ushort)port);
        request[2] = ListenerRequest;
        Convert.FromHexString(key).CopyTo(request, 3);
        await pipe.WriteAsync(request, deadline.Token);
        var ready = new byte[1];
        await pipe.ReadExactlyAsync(ready, deadline.Token);
        if (ready[0] != LocalListenerGuard.Ready) throw new IOException("The client service could not open this printer's reserved port.");
        var header = new byte[8];
        await pipe.ReadExactlyAsync(header, deadline.Token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > 2048) throw new InvalidDataException("Invalid printer socket handoff.");
        var protocol = new byte[length];
        await pipe.ReadExactlyAsync(protocol, deadline.Token);
        var socket = new Socket(new SocketInformation { ProtocolInformation = protocol, Options = (SocketInformationOptions)BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4)) });
        if (socket.LocalEndPoint is IPEndPoint local && local.Port == port && local.Address.Equals(IPAddress.Loopback))
            return socket;
        socket.Dispose();
        throw new IOException("The client service returned an unexpected printer endpoint.");
    }

    internal static async Task SendListenerAsync(NamedPipeServerStream pipe, int port, SecurityIdentifier owner, Process worker, CancellationToken token)
    {
        ValidatePort(port);
        var hash = new byte[32];
        await pipe.ReadExactlyAsync(hash, token);
        var key = Convert.ToHexStringLower(hash);
        SocketInformation descriptor = default;
        Serialized(() =>
        {
            using var record = Registry.LocalMachine.OpenSubKey(Storage + @"\" + key);
            if (record?.GetValue("Ready") is not 1 || record.GetValue("Port") is not int saved || port != saved ||
                record.GetValue("Owner") as string != owner.Value || worker.HasExited)
                throw new UnauthorizedAccessException("No active printer belongs to this Windows account on that port.");
            using var socket = OpenReservedListener(port);
            descriptor = socket.DuplicateAndClose(worker.Id);
        });
        var protocol = descriptor.ProtocolInformation!;
        var response = new byte[9 + protocol.Length];
        response[0] = LocalListenerGuard.Ready;
        BinaryPrimitives.WriteInt32LittleEndian(response.AsSpan(1), protocol.Length);
        BinaryPrimitives.WriteInt32LittleEndian(response.AsSpan(5), (int)descriptor.Options);
        protocol.CopyTo(response, 9);
        await pipe.WriteAsync(response, token);
    }

    internal static Socket OpenReservedListener(int port)
    {
        var socket = BindReserved(port);
        try { socket.Listen(8); return socket; }
        catch { socket.Dispose(); throw; }
    }

    private static Socket BindReserved(int port)
    {
        ValidatePort(port);
        Check(LookupPersistentTcpPortReservation(NetworkPort(port), 1, out ulong reservation));
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
        try
        {
            socket.IOControl(unchecked((int)0x98000066), BitConverter.GetBytes(reservation), null); // SIO_ASSOCIATE_PORT_RESERVATION
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            if (((IPEndPoint)socket.LocalEndPoint!).Port != port) throw new IOException("Windows assigned a different port.");
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    // Verify the remote end of this *established* loopback flow against the
    // live service PID. A process name or the address 127.0.0.1 alone proves nothing.
    internal static bool IsSpoolerPeer(Socket socket)
    {
        if (socket.LocalEndPoint is not IPEndPoint local || socket.RemoteEndPoint is not IPEndPoint peer ||
            !peer.Address.Equals(IPAddress.Loopback) || !local.Address.Equals(IPAddress.Loopback)) return false;
        int spooler = ElevatedDriveRestoreService.ServiceProcessId("Spooler");
        int size = 0;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var data = new byte[size];
            int status = GetExtendedTcpTable(data.Length == 0 ? null : data, ref size, false, 2, 5, 0);
            if (size is < 4 or > 12 * 1024 * 1024) return false;
            if (status == 122) continue;
            if (status != 0 || size > data.Length) return false;
            int count = BinaryPrimitives.ReadInt32LittleEndian(data);
            if (count < 0 || count > (size - 4) / 24) return false;
            for (int i = 0; i < count; i++)
            {
                var row = data.AsSpan(4 + i * 24, 24);
                if (BinaryPrimitives.ReadInt32LittleEndian(row[20..]) == spooler &&
                    BinaryPrimitives.ReadUInt32BigEndian(row[4..]) == 0x7f000001 &&
                    BinaryPrimitives.ReadUInt32BigEndian(row[12..]) == 0x7f000001 &&
                    BinaryPrimitives.ReadUInt16BigEndian(row[8..]) == peer.Port &&
                    BinaryPrimitives.ReadUInt16BigEndian(row[16..]) == local.Port)
                    return ElevatedDriveRestoreService.ServiceProcessId("Spooler") == spooler;
            }
            return false;
        }
        return false;
    }

    private static void Check(int error) { if (error != 0) throw new Win32Exception(error); }
    private static ushort NetworkPort(int port) => BinaryPrimitives.ReverseEndianness((ushort)port);
    [DllImport("iphlpapi.dll")] private static extern int CreatePersistentTcpPortReservation(ushort port, ushort count, out ulong token);
    [DllImport("iphlpapi.dll")] private static extern int LookupPersistentTcpPortReservation(ushort port, ushort count, out ulong token);
    [DllImport("iphlpapi.dll")] private static extern int DeletePersistentTcpPortReservation(ushort port, ushort count);
    [DllImport("iphlpapi.dll")] private static extern int GetExtendedTcpTable([Out] byte[]? buffer, ref int size, bool order, int family, int tableClass, int reserved);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
}
