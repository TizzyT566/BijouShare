using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BijouShare.Shared;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Client;

// The client service owns each new adapter from creation through teardown.
// The worker never supplies a DLL path, an existing adapter name or an interface ID.
internal sealed class VpnAdapterNative : IDisposable
{
    private readonly Wintun api;
    private readonly VpnSubnet subnet;
    private readonly uint address;
    private readonly EventWaitHandle readable = new(false, EventResetMode.AutoReset);
    private nint adapter, session;
    internal ulong Luid { get; }

    internal VpnAdapterNative(VpnSubnet subnet, uint address, IPAddress server)
    {
        this.subnet = subnet;
        this.address = address;
        if (!subnet.IsHost(address) || VpnSubnet.Parse(subnet.ToString()) != subnet)
            throw new InvalidDataException("Invalid VPN lease.");
        api = Wintun.Module.Value;
        using var claim = new Mutex(false, @"Global\BijouShare.Vpn.AssignAddress.v1");
        try
        {
            if (!claim.WaitOne(TimeSpan.FromSeconds(20)))
                throw new IOException("Another VPN adapter is starting. Try joining again.");
        }
        catch (AbandonedMutexException) { /* Ownership transferred from a terminated service. */ }

        try
        {
            VpnAdapterNetwork.CheckConflict(subnet, server);
            var name = $"BijouShare {VpnSubnet.Format(address)}";
            adapter = api.Create(name, "BijouShare", 0);
            if (adapter == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            api.GetLuid(adapter, out var luid);
            Luid = luid;
            session = api.Start(adapter, 0x100000);
            if (session == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            var handle = api.WaitEvent(session);
            if (handle == 0) throw new IOException("Wintun did not supply a packet event.");
            readable.SafeWaitHandle = new SafeWaitHandle(handle, ownsHandle: false);
            VpnAdapterNetwork.CheckConflict(subnet, server, luid);
            VpnAdapterNetwork.Configure(luid, subnet, address);
        }
        catch { Dispose(); throw; }
        finally { claim.ReleaseMutex(); }
    }

    internal WaitHandle[] ReadWaits(CancellationToken token) => [readable, token.WaitHandle];

    internal int Read(byte[] frame, WaitHandle[] waits, CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var packet = api.Receive(session, out int count);
            if (packet == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error != 259 /* ERROR_NO_MORE_ITEMS */) throw new Win32Exception(error);
                WaitHandle.WaitAny(waits);
                continue;
            }
            try
            {
                if (count is < 28 or > VpnPacket.Mtu) continue;
                Marshal.Copy(packet, frame, 2, count);
                if (VpnPacket.AllowedAtAdapter(frame.AsSpan(2, count), subnet, address, inbound: false)) return count;
            }
            finally { api.Release(session, packet); }
        }
    }

    internal void Write(ArraySegment<byte> data)
    {
        // The pipe owner is not trusted to inject arbitrary packets into Windows.
        if (!VpnPacket.AllowedAtAdapter(data.AsSpan(), subnet, address, inbound: true))
            throw new InvalidDataException("Packet does not belong to the approved VPN lease.");
        var packet = api.Allocate(session, data.Count);
        if (packet == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == 111 /* ERROR_BUFFER_OVERFLOW */) return; // Normal IP packet loss under load.
            throw new Win32Exception(error);
        }
        Marshal.Copy(data.Array!, data.Offset, packet, data.Count);
        api.Send(session, packet);
    }

    // Pump tasks are drained before closing the session and its borrowed event.
    public void Dispose()
    {
        readable.Dispose();
        if (session != 0) { api.End(session); session = 0; }
        if (adapter != 0) { api.Close(adapter); adapter = 0; }
    }

    private sealed class Wintun
    {
        internal static readonly Lazy<Wintun> Module = new(() => new());
        private const string Hash = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern nint LoadLibraryExW(string path, nint file, uint flags);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
        internal delegate nint CreateFn(string name, string type, nint requestedGuid);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] internal delegate void CloseFn(nint handle);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] internal delegate void LuidFn(nint handle, out ulong luid);
        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] internal delegate nint BufferFn(nint handle, int size);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] internal delegate nint EventFn(nint session);
        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] internal delegate nint ReceiveFn(nint session, out int size);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)] internal delegate void PacketFn(nint session, nint packet);

        internal readonly CreateFn Create;
        internal readonly CloseFn Close, End;
        internal readonly LuidFn GetLuid;
        internal readonly BufferFn Start, Allocate;
        internal readonly EventFn WaitEvent;
        internal readonly ReceiveFn Receive;
        internal readonly PacketFn Release, Send;

        private Wintun()
        {
            // Only load the signed AMD64 Wintun 0.14.1 payload shipped by setup.
            // Hold a read-only share while hashing and mapping the image. Resolve
            // dependencies only from System32. Keep the module for the service lifetime.
            var path = Path.Combine(AppContext.BaseDirectory, "wintun.dll");
            using var file = File.OpenRead(path);
            if (file.Length != 427552 || !SHA256.HashData(file).AsSpan().SequenceEqual(Convert.FromHexString(Hash)))
                throw new InvalidDataException("Wintun verification failed. Repair the BijouShare Client installation.");
            var library = LoadLibraryExW(path, 0, 0x800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
            if (library == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            T Export<T>(string name) where T : Delegate =>
                Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, "Wintun" + name));
            Create = Export<CreateFn>("CreateAdapter");
            Close = Export<CloseFn>("CloseAdapter");
            GetLuid = Export<LuidFn>("GetAdapterLUID");
            Start = Export<BufferFn>("StartSession");
            End = Export<CloseFn>("EndSession");
            WaitEvent = Export<EventFn>("GetReadWaitEvent");
            Receive = Export<ReceiveFn>("ReceivePacket");
            Release = Export<PacketFn>("ReleaseReceivePacket");
            Allocate = Export<BufferFn>("AllocateSendPacket");
            Send = Export<PacketFn>("SendPacket");
        }
    }
}
