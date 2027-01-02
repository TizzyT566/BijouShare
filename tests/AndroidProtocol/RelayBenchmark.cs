using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

internal sealed partial class PeerChecks
{
    // dotnet AndroidProtocol.dll <server> --relay-benchmark[=one-way delay per link in ms]
    // Both endpoint clients run in this process. The server runs separately.
    private static async Task BenchmarkRelayAsync(NetworkStream target, NetworkStream client, Process server,
        int delay, CancellationToken token)
    {
        using var endpoints = Process.GetCurrentProcess();
        var request = new byte[128];
        var reply = new byte[128];
        var samples = new double[4000];
        async Task RoundTrips(int count)
        {
            for (int i = 0; i < count; i++)
            {
                BinaryPrimitives.WriteInt32LittleEndian(request, i);
                var start = Stopwatch.GetTimestamp();
                await client.WriteAsync(request, token);
                await target.ReadExactlyAsync(reply, token);
                await target.WriteAsync(reply, token);
                await client.ReadExactlyAsync(reply, token);
                samples[i] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
                if (!request.AsSpan().SequenceEqual(reply)) throw new IOException("Relay echo mismatch.");
            }
        }

        var blocks = new[] { new byte[65536], new byte[65536] };
        var copies = new[] { new byte[65536], new byte[65536] };
        foreach (var block in blocks) Random.Shared.NextBytes(block);
        async Task Stream(int direction, int mib)
        {
            var from = direction == 0 ? target : client;
            var to = direction == 0 ? client : target;
            var data = blocks[direction];
            var copy = copies[direction];
            async Task Send()
            {
                for (int i = 0; i < mib * 16; i++)
                {
                    BinaryPrimitives.WriteInt32LittleEndian(data, i);
                    await from.WriteAsync(data, token);
                }
            }
            var sending = Send();
            for (int i = 0; i < mib * 16; i++)
            {
                await to.ReadExactlyAsync(copy, token);
                if (BinaryPrimitives.ReadInt32LittleEndian(copy) != i || !copy.AsSpan(4).SequenceEqual(data.AsSpan(4)))
                    throw new IOException("Relay block out of order or corrupted.");
            }
            await sending;
        }

        if (delay != 0)
        {
            await RoundTrips(5);
            await Stream(0, 8);
            Console.WriteLine($"Added {delay} ms per hop. Measured round trip {samples[4] / 1000:F1} ms.");
            for (int run = 1; run <= 3; run++)
            {
                var timer = Stopwatch.StartNew();
                await Stream(0, 128);
                Console.WriteLine($"Run {run}: 128 MiB verified at {128 / timer.Elapsed.TotalSeconds:F2} MiB/s");
            }
            return;
        }
        await RoundTrips(1000);
        await Task.WhenAll(Stream(0, 32), Stream(1, 32));
        for (int run = 1; run <= 3; run++)
        {
            var cpu = server.TotalProcessorTime;
            var local = endpoints.TotalProcessorTime;
            var allocated = GC.GetTotalAllocatedBytes();
            await RoundTrips(samples.Length);
            Array.Sort(samples);
            var clock = Stopwatch.StartNew();
            await Stream(0, 192);
            var bulk = clock.Elapsed.TotalSeconds;
            clock.Restart();
            await Task.WhenAll(Stream(0, 96), Stream(1, 96));
            var duplex = clock.Elapsed.TotalSeconds;
            var cpuMs = (server.TotalProcessorTime - cpu).TotalMilliseconds;
            var localMs = (endpoints.TotalProcessorTime - local).TotalMilliseconds;
            var allocatedMiB = (GC.GetTotalAllocatedBytes() - allocated) / 1048576d;
            Console.WriteLine($"Run {run}: p50={samples[2000]:F1} p95={samples[3800]:F1} us " +
                $"bulk={192 / bulk:F1} duplex={192 / duplex:F1} MiB/s " +
                $"serverCPU={cpuMs:F0} endpointCPU={localMs:F0} ms allocated={allocatedMiB:F2} MiB");
        }
    }
}

// Only connects the benchmark clients to their temporary loopback server.
// Timestamp each read independently so concurrent packets experience the
// configured propagation delay without adding one full delay per packet.
internal sealed class DelayedLoopback : IAsyncDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource lifetime = new();
    private readonly Task accepting;
    internal int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    internal DelayedLoopback(int destination, int delay)
    {
        listener.Start();
        accepting = RunAsync(destination, delay, lifetime.Token);
    }

    private async Task RunAsync(int port, int delay, CancellationToken token)
    {
        var connections = new List<Task>();
        try
        {
            while (true)
                connections.Add(ForwardAsync(await listener.AcceptTcpClientAsync(token), port, delay, token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally { await Task.WhenAll(connections); }
    }

    private static async Task ForwardAsync(TcpClient client, int port, int delay, CancellationToken token)
    {
        using var source = client;
        using var server = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        using var done = CancellationTokenSource.CreateLinkedTokenSource(token);
        try
        {
            client.NoDelay = true;
            await server.ConnectAsync(IPAddress.Loopback, port, token);
            var up = CopyAsync(client.GetStream(), server.GetStream(), delay, done.Token);
            var down = CopyAsync(server.GetStream(), client.GetStream(), delay, done.Token);
            await Task.WhenAny(up, down);
            await done.CancelAsync();
            await Task.WhenAll(up, down);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException) { }
    }

    private static async Task CopyAsync(NetworkStream input, NetworkStream output, int delay, CancellationToken token)
    {
        var queue = Channel.CreateBounded<(long Due, byte[] Payload)>(128);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        async Task ReadAsync()
        {
            try
            {
                var bytes = new byte[65536];
                int count;
                while ((count = await input.ReadAsync(bytes, stop.Token)) != 0)
                    await queue.Writer.WriteAsync((Environment.TickCount64 + delay, bytes[..count]), stop.Token);
            }
            finally { queue.Writer.TryComplete(); }
        }
        var reading = ReadAsync();
        try
        {
            await foreach (var packet in queue.Reader.ReadAllAsync(token))
            {
                var wait = packet.Due - Environment.TickCount64;
                if (wait > 0) await Task.Delay((int)wait, token);
                await output.WriteAsync(packet.Payload, token);
            }
        }
        finally { await stop.CancelAsync(); await reading; }
    }

    public async ValueTask DisposeAsync()
    {
        await lifetime.CancelAsync();
        try { await accepting; }
        finally { listener.Stop(); lifetime.Dispose(); }
    }
}
