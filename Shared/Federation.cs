using System.Net;
using System.Net.Sockets;

namespace BijouShare.Shared;

public sealed record FederationAddress(string Host, int Port)
{
    internal void Validate()
    {
        if (Host is not { Length: > 0 and <= 253 } || Port is < 1 or > 65535 ||
            Uri.CheckHostName(Host) == UriHostNameType.Unknown || Host.Contains('%') ||
            Host.Contains('[') || Host.Contains(']') || Host.Any(char.IsWhiteSpace))
            throw new ArgumentException("Use a hostname or IP address and a port between 1 and 65535.");
    }
}

public sealed record FederatedServer(string Id, string Name, FederationAddress[] Addresses, bool Relay);

/// <summary>One inner hybrid connection over one pair of authenticated parent connections.</summary>
internal sealed class FederationStream(SecureTransport outer) : Stream
{
    private ReadOnlyMemory<byte> current;
    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
    {
        if (buffer.IsEmpty) return 0;
        if (current.IsEmpty)
        {
            var packet = await outer.ReceiveAsync<RelayFrame>(token);
            if (packet.End) return 0;
            if (packet.Data.Length == 0) throw new InvalidDataException("Empty federation frame.");
            current = packet.Data;
        }
        int length = Math.Min(current.Length, buffer.Length);
        current[..length].CopyTo(buffer);
        current = current[length..];
        return length;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
    {
        while (!buffer.IsEmpty)
        {
            int length = Math.Min(buffer.Length, RelayFrame.MaxStreamPayload);
            await outer.SendAsync(new RelayFrame(buffer[..length].ToArray()), token);
            buffer = buffer[length..];
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) outer.Dispose();
        base.Dispose(disposing);
    }

    internal static async Task<SecureTransport> ConnectAsync(TcpClient socket, string parentHost, int parentPort,
        string parentId, string childId, string deviceId, string? name, byte[] privateKey, HybridKem kem, CancellationToken token)
    {
        SecureTransport parent;
        try { parent = await AuthenticatedClient.ConnectAsync(socket, parentHost, parentPort, deviceId, privateKey, kem, parentId, token); }
        catch (RemoteException ex) when (ex.Code != "GenerationChanged")
        {
            // The parent's decision must never be recorded as a kick by the child.
            throw new RemoteException("RelayUnavailable");
        }
        try
        {
            await parent.SendAsync(new RpcRequest { Operation = "OpenFederation", RequestId = 1, Path = childId }, token);
            var reply = await parent.ReceiveAsync<RpcResponse>(token);
            if (reply.Error is not null) throw new RemoteException("RelayUnavailable");
            if (reply.RequestId != 1) throw new InvalidDataException("Invalid federation response.");
            return await AuthenticatedClient.ConnectCoreAsync(socket, parentHost, parentPort, deviceId, name, privateKey,
                kem, token, childId, null, true, new FederationStream(parent));
        }
        catch { parent.Dispose(); throw; }
    }
}
