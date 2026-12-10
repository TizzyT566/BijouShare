using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net;
using System.Security.Principal;
using BijouShare.Shared;

namespace BijouShare.Client;

// Closing the authenticated service pipe tears down just this adapter.
internal sealed class VpnAdapter : IAsyncDisposable
{
    private readonly PipeStream pipe;
    private Task<byte[]>? pendingRead;
    private readonly CancellationTokenSource lifetime = new();

    private VpnAdapter(PipeStream pipe) => this.pipe = pipe;

    internal static Task RevokeAsync(string serverId, Guid shareId, VpnSubnet subnet, Guid grant, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var identity = WindowsIdentity.GetCurrent();
        VpnConsent.Revoke(identity.User!, serverId, shareId, subnet, grant);
        return Task.CompletedTask;
    }

    internal static async Task<VpnAdapter> OpenAsync(string serverId, Guid shareId, VpnSubnet subnet, uint address,
        IPAddress remoteServer, Guid grant, bool restore, CancellationToken token)
    {
        var operation = restore ? VpnAdapterOperation.Restore : VpnAdapterOperation.Join;
        var request = new VpnAdapterRequest(shareId, subnet, address, remoteServer, serverId, grant, operation);
        VpnAdapterNetwork.CheckConflict(subnet, remoteServer);
        return new VpnAdapter(await VpnAdapterService.ConnectAsync(request, token));
    }

    // A transport renewal may cancel the reader between a packet header and its
    // payload. Keep the pipe read alive until the next reader or adapter disposal.
    internal async Task<byte[]> ReadAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        pendingRead ??= VpnBroker.ReadPacketAsync(pipe, lifetime.Token);
        var packet = await pendingRead.WaitAsync(token);
        pendingRead = null;
        return packet;
    }

    internal async Task WriteAsync(byte[] packet, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        // Never resume a partial frame after renewal. A stalled pipe is fatal.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try { await VpnBroker.WritePacketAsync(pipe, packet, timeout.Token); }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    public ValueTask DisposeAsync()
    {
        lifetime.Cancel();
        pipe.Dispose();
        lifetime.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal enum VpnAdapterOperation : byte { Restore = 1, Join = 2 }

internal sealed record VpnAdapterRequest(Guid ShareId, VpnSubnet Subnet, uint Address, IPAddress Server,
    string ServerId, Guid Grant, VpnAdapterOperation Operation)
{
    internal const int Size = 16 + 4 + 1 + 4 + 16 + 32 + 16 + 1;

    internal byte[] Encode()
    {
        if (Operation is not (VpnAdapterOperation.Join or VpnAdapterOperation.Restore) ||
            Grant == Guid.Empty || ShareId == Guid.Empty || !Subnet.IsHost(Address) || VpnSubnet.Parse(Subnet.ToString()) != Subnet)
            throw new InvalidDataException("The VPN lease is invalid.");
        var data = new byte[Size];
        ShareId.TryWriteBytes(data);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(16), Subnet.Network);
        data[20] = (byte)Subnet.Prefix;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(21), Address);
        Server.MapToIPv6().GetAddressBytes().CopyTo(data, 25);
        Convert.FromHexString(ServerIdentityNaming.ValidateId(ServerId)).CopyTo(data, 41);
        Grant.TryWriteBytes(data.AsSpan(73));
        data[89] = (byte)Operation;
        return data;
    }

    internal static VpnAdapterRequest Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length != Size) throw new InvalidDataException("Invalid VPN request.");
        var network = BinaryPrimitives.ReadUInt32BigEndian(data[16..]);
        var subnet = VpnSubnet.Parse(FormattableString.Invariant($"{VpnSubnet.Format(network)}/{data[20]}"));
        var server = new IPAddress(data.Slice(25, 16));
        var request = new VpnAdapterRequest(new Guid(data[..16]), subnet, BinaryPrimitives.ReadUInt32BigEndian(data[21..]),
            server.IsIPv4MappedToIPv6 ? server.MapToIPv4() : server, Convert.ToHexStringLower(data.Slice(41, 32)),
            new Guid(data.Slice(73, 16)), (VpnAdapterOperation)data[89]);
        if (!request.Encode().AsSpan().SequenceEqual(data)) throw new InvalidDataException("Invalid VPN request.");
        return request;
    }
}
