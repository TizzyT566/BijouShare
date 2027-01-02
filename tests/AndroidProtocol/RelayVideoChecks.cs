using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using BijouShare.Client;
using BijouShare.Shared;

internal sealed partial class PeerChecks
{
    // dotnet AndroidProtocol.dll <path-to-BijouShare.Server.exe> --relay-video [--publisher-renewal=6]
    // Exercise the remote consumer path. A server-local listener skips the second encrypted hop.
    internal async Task CheckStreamAsync(DirectoryClient phone, Guid id, DirectoryClient peer, WadUri server,
        int renewalAge, Process? benchmark, int delay, Action<bool, string> check, CancellationToken stop)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var token = lifetime.Token;
        var drive = Guid.NewGuid();
        peer.SaveDrive(drive, "Publishing drive");
        var other = peer.Connect(drive, server);
        var source = peer.For(other);
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.Start();
        var local = AvailableEndpoint(serverListener.Port, ((IPEndPoint)target.LocalEndpoint).Port);
        int connections = 0, publications = 0;

        async Task<Socket> ConnectTarget(Guid share, NetworkServiceProtocol protocol, CancellationToken cancel)
        {
            if (share != network.Id || protocol != NetworkServiceProtocol.Tcp)
                throw new IOException("Unexpected camera attachment.");
            Interlocked.Increment(ref connections);
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(target.LocalEndpoint, cancel);
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        // The camera is usually published independently of the viewer's session.
        // Stagger expiry so either leg can force the other to reattach during playback.
        await Task.Delay(650, token);
        await source.Rpc.CallAsync(new() { Operation = "Ping" }, token: token);
        var publisher = PeerClient.PublishAsync(source.AuxiliaryAsync, [network],
            (_, _, _) => throw new IOException("Unexpected file request."), token, ConnectTarget,
            ready: () => { Interlocked.Increment(ref publications); ready.TrySetResult(); });
        try
        {
            lifetime.CancelAfter(TimeSpan.FromSeconds(15));
            if (await Task.WhenAny(ready.Task, publisher).WaitAsync(token) == publisher)
            {
                await publisher;
                throw new IOException("The camera publisher stopped before becoming ready.");
            }
            await phone.RefreshAsync(id, token);
            using var relay = new PortRelay(phone, new(id, networkId, network.Name, NetworkServiceProtocol.Tcp, local.Port),
                status => { if (status != local.ToString()) Console.WriteLine($"TCP relay: {status}"); });
            relay.Start();
            using var player = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            await player.ConnectAsync(local, token);
            using var camera = await target.AcceptTcpClientAsync(token);
            camera.NoDelay = true;
            if (benchmark != null)
            {
                lifetime.CancelAfter(Timeout.InfiniteTimeSpan);
                await BenchmarkRelayAsync(camera.GetStream(), player.GetStream(), benchmark, delay, token);
                check(connections == 1 && !target.Pending(), "One target connection handled all benchmark traffic");
                return;
            }
            var seconds = Math.Max(30, renewalAge * 2 + 3);
            lifetime.CancelAfter(TimeSpan.FromSeconds(seconds + 5));
            await StreamVideoAsync(camera.GetStream(), player.GetStream(), seconds, token);
            check(Volatile.Read(ref publications) >= 3 && !publisher.IsCompleted,
                $"Live interleaved TCP playback spanned {publications - 1} publisher renewals");
            check(connections == 1 && !target.Pending(), "The original camera connection remained open throughout playback");
        }
        finally
        {
            await lifetime.CancelAsync();
            await publisher.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            peer.Disconnect(other);
            phone.Disconnect(id);
        }
    }

    private static async Task StreamVideoAsync(NetworkStream camera, NetworkStream player, int seconds, CancellationToken token)
    {
        // 25 fps at 13.36 Mbit/s. The smaller packets exercise the same buffer
        // size as a publisher's catalog during handover. Key frames use bigger packets.
        // The source follows a clock, never waiting for a per-packet echo.
        const int fps = 25, maxPacket = 1200;
        static int Packets(int frame) => frame % fps == 0 ? 240 : 80;
        static int Size(int frame) => frame % fps == 0 ? maxPacket : 720;
        static void Fill(Span<byte> block, int frame, int index, int sequence, Random data)
        {
            block[0] = (byte)'$';
            block[1] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(block[2..], (ushort)(block.Length - 4));
            block[4] = 0x80;
            block[5] = (byte)(index == Packets(frame) - 1 ? 0xe0 : 0x60);
            BinaryPrimitives.WriteUInt16BigEndian(block[6..], (ushort)sequence);
            BinaryPrimitives.WriteInt32BigEndian(block[8..], frame * (90000 / fps));
            BinaryPrimitives.WriteInt32BigEndian(block[12..], 42);
            data.NextBytes(block[16..]);
        }

        static byte[] Request(int i) => Encoding.ASCII.GetBytes($"OPTIONS * RTSP/1.0\r\nCSeq: {i}\r\n\r\n");
        static byte[] Reply(int i) => Encoding.ASCII.GetBytes($"RTSP/1.0 200 OK\r\nCSeq: {i}\r\n\r\n");
        async Task ExpectAsync(NetworkStream stream, byte[] expected)
        {
            var actual = new byte[expected.Length];
            await stream.ReadExactlyAsync(actual, token);
            if (!actual.AsSpan().SequenceEqual(expected)) throw new IOException("Corrupted RTSP control message.");
        }

        var clock = Stopwatch.StartNew();
        async Task SendAsync()
        {
            var packet = new byte[maxPacket];
            var data = new Random(200);
            int sequence = 0;
            for (int frame = 0; frame < seconds * fps; frame++)
            {
                var wait = TimeSpan.FromSeconds((double)frame / fps) - clock.Elapsed;
                if (wait > TimeSpan.Zero) await Task.Delay(wait, token);
                if (frame % fps == 0)
                {
                    var cseq = frame / fps + 1;
                    await ExpectAsync(camera, Request(cseq));
                    await camera.WriteAsync(Reply(cseq), token);
                }
                var block = packet.AsMemory(0, Size(frame));
                for (int i = 0; i < Packets(frame); i++)
                {
                    Fill(block.Span, frame, i, sequence++, data);
                    await camera.WriteAsync(block, token);
                }
            }
        }

        async Task ReceiveAsync()
        {
            var packet = new byte[maxPacket];
            var expected = new byte[maxPacket];
            var data = new Random(200);
            var last = clock.Elapsed;
            var worst = TimeSpan.Zero;
            int sequence = 0;
            await player.WriteAsync(Request(1), token);
            for (int frame = 0; frame < seconds * fps; frame++)
            {
                // Send the next request halfway through the preceding second to
                // let control traffic cross a busy connection while frames arrive.
                if (frame % fps == fps / 2 && frame / fps + 1 < seconds)
                    await player.WriteAsync(Request(frame / fps + 2), token);
                if (frame % fps == 0) await ExpectAsync(player, Reply(frame / fps + 1));
                var block = packet.AsMemory(0, Size(frame));
                for (int i = 0; i < Packets(frame); i++)
                {
                    var sample = expected.AsMemory(0, block.Length);
                    Fill(sample.Span, frame, i, sequence++, data);
                    await player.ReadExactlyAsync(block, token);
                    if (!block.Span.SequenceEqual(sample.Span)) throw new IOException($"Corrupted RTP packet {sequence}.");
                }
                var now = clock.Elapsed;
                if (now - last > worst) worst = now - last;
                last = now;
            }
            Console.WriteLine($"Received {sequence} intact packets in {last.TotalSeconds:F2}s. Worst frame gap {worst.TotalMilliseconds:F1} ms.");
            if (worst.TotalSeconds > 2 || last.TotalSeconds > seconds + 2) throw new IOException("Playback stalled.");
        }

        var send = SendAsync();
        var receive = ReceiveAsync();
        var first = await Task.WhenAny(send, receive);
        await first;
        await Task.WhenAll(send, receive);
    }
}
