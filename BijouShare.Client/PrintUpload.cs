using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

internal static class PrintUpload
{
    internal static async Task SendRasterAsync(SecureTransport remote, RpcRequest request, Stream pixels,
        Action beginCommit, CancellationToken token)
    {
        async Task Expect(long stage)
        {
            var reply = await remote.ReceiveAsync<RpcResponse>(token);
            if (reply.RequestId != stage) throw new InvalidDataException("Invalid print acknowledgement.");
            if (reply.Error != null) throw new RemoteException(reply.Error);
            if (stage == 1) remote.CompressRelay = remote.SupportsCompression && reply.Compression;
        }
        await remote.SendAsync(request with { AcceptCompression = remote.SupportsCompression }, token);
        await Expect(1);
        // Each binary chunk and the commit marker have two framing bytes.
        var frames = (request.Length + PrinterProtocol.ChunkSize - 1) / PrinterProtocol.ChunkSize + 1;
        if (remote.FramesEncrypted + frames >= remote.Offer.Policy.MaxFrames ||
            remote.BytesEncrypted + request.Length + frames * 2 >= remote.Offer.Policy.MaxBytes)
            throw new RemoteException("PrintBudgetExceeded");
        var buffer = new byte[PrinterProtocol.ChunkSize];
        try
        {
            for (long remaining = request.Length; remaining > 0; remaining -= buffer.Length)
            {
                if (remaining < buffer.Length)
                {
                    CryptographicOperations.ZeroMemory(buffer);
                    buffer = new byte[(int)remaining];
                }
                await pixels.ReadExactlyAsync(buffer, token);
                await remote.SendAsync(new RelayFrame(buffer), token);
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
        await Expect(2);
        // Persist this transition before sending the frame that can produce paper.
        remote.DemandActive();
        beginCommit();
        await remote.SendAsync(new RelayFrame([], true), token);
        await Expect(3);
    }
}
