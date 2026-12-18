using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

// Bind only while a VPN session has opted in. Port changes can leave existing
// tunnels on the old address until they renew. Never bind an alternate port.
internal sealed class VpnDatagramHub
{
    private readonly Lock gate = new();
    private readonly Dictionary<IPEndPoint, Listener> listeners = [];

    internal sealed class Registration(Guid id, VpnGamePath path, Action<ReadOnlySpan<byte>> deliver, Action<Guid> remove) : IDisposable
    {
        internal Guid Id => id;
        internal VpnGamePath Path => path;
        internal void Deliver(ReadOnlySpan<byte> packet) => deliver(packet);
        public void Dispose() { remove(id); path.Dispose(); }
    }

    internal Registration? Register(IPEndPoint local, IPAddress remote, SecureTransport transport, Guid share, Action<ReadOnlySpan<byte>> deliver)
    {
        if (local.Address.IsIPv4MappedToIPv6) local = new(local.Address.MapToIPv4(), local.Port);
        if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
        lock (gate)
        {
            if (!listeners.TryGetValue(local, out var listener))
            {
                try { listener = new Listener(local); }
                catch (SocketException) { return null; } // Encrypted TCP remains available.
                listeners.Add(local, listener);
            }
            var id = Guid.NewGuid();
            try
            {
                var path = new VpnGamePath(transport, share, id, listener.Socket, remote, true);
                var registration = new Registration(id, path, deliver, Remove);
                if (!listener.Routes.TryAdd(id, registration))
                {
                    path.Dispose();
                    throw new InvalidOperationException("Duplicate VPN datagram route.");
                }
                return registration;
            }
            catch { Remove(Guid.Empty); throw; }

            void Remove(Guid route)
            {
                lock (gate)
                {
                    listener.Routes.TryRemove(route, out _);
                    if (listener.Routes.IsEmpty && listeners.GetValueOrDefault(local) == listener)
                    {
                        listeners.Remove(local);
                        listener.Socket.Dispose();
                    }
                }
            }
        }
    }

    private sealed class Listener
    {
        internal readonly Socket Socket;
        internal readonly ConcurrentDictionary<Guid, Registration> Routes = new();

        internal Listener(IPEndPoint local)
        {
            Socket = new(local.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                Socket.ExclusiveAddressUse = true;
                Socket.Blocking = false;
                Socket.Bind(local);
                _ = RunAsync(local);
            }
            catch { Socket.Dispose(); throw; }
        }

        private async Task RunAsync(IPEndPoint local)
        {
            var wire = new byte[VpnDatagramCipher.WireSize + 1];
            var data = new byte[VpnDatagramCipher.Maximum];
            try
            {
                while (true)
                {
                    SocketReceiveFromResult result;
                    try { result = await Socket.ReceiveFromAsync(wire.AsMemory(), SocketFlags.None, local); }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.MessageSize)
                    { continue; }
                    var count = result.ReceivedBytes;
                    if (count is < VpnDatagramCipher.Overhead + 28 or > VpnDatagramCipher.WireSize ||
                        !Routes.TryGetValue(new Guid(wire.AsSpan(0, 16)), out var peer)) continue;
                    try
                    {
                        var length = count - VpnDatagramCipher.Overhead;
                        if (peer.Path.Receive((IPEndPoint)result.RemoteEndPoint, wire.AsSpan(0, count), data.AsSpan(0, length)))
                            peer.Deliver(data.AsSpan(0, length));
                    }
                    catch (Exception ex) when (ex is SessionExpiredException or ObjectDisposedException) { }
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
                Socket.Dispose();
            }
        }
    }
}
