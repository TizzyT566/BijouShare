using System.Collections.Concurrent;
using System.Threading.Channels;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed record AuditRetention(int Count, string Unit)
{
    internal static void Validate(AuditRetention? value)
    {
        if (value is not ({ Unit: "days", Count: >= 1 and <= 36500 } or { Unit: "months", Count: >= 1 and <= 1200 }))
            throw new ArgumentException("Keep activity for 1 to 36,500 days or 1 to 1,200 months.");
    }

    internal DateTime Cutoff(DateTime utc) =>
        Unit == "months" ? utc.Date.AddMonths(-Count) : utc.Date.AddDays(-Count);
}

public sealed record AuditEvent(
    [property: System.Text.Json.Serialization.JsonPropertyOrder(-3)] DateTime Time,
    [property: System.Text.Json.Serialization.JsonPropertyOrder(-2)] string Actor,
    string Action, string Target, string Result)
{
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Detail { get; init; }
    public string ActorType { get; init; } = "Legacy";
    [System.Text.Json.Serialization.JsonPropertyOrder(-1)]
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Fingerprint { get; init; }
}
public sealed partial class AuditLog : IDisposable
{
    private readonly StateStore store;
    private readonly ILogger<AuditLog> logger;
    private readonly ConcurrentQueue<AuditEvent> recent = new();
    private readonly object gate = new();
    private readonly object lifecycle = new();
    private readonly TimeProvider clock;
    private readonly Channel<AuditEvent> pending = Channel.CreateBounded<AuditEvent>(new BoundedChannelOptions(8192)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait
    });
    private readonly Task writerTask;
    private StreamWriter? writer;
    private string? currentFile;
    private int disposed;
    public AuditLog(StateStore store, ILogger<AuditLog> logger) : this(store, logger, TimeProvider.System)
    {
    }
    internal AuditLog(StateStore store, ILogger<AuditLog> logger, TimeProvider clock)
    {
        this.store = store;
        this.logger = logger;
        this.clock = clock;
        retention = store.Read(s => s.AuditRetention);
        directory = Path.Combine(store.DataDirectory, "audit");
        Directory.CreateDirectory(directory);
        PruneHistory();
        LoadRecent();
        writerTask = Task.Run(DrainAsync);
    }
    public AuditEvent[] Recent(int limit = 200)
    {
        var cutoff = Cutoff;
        return recent.Reverse().Where(entry => entry.Time >= cutoff).Take(Math.Min(limit, 200)).ToArray();
    }

    public void WriteAdmin(string actor, string action, string target, string result = "OK", string? detail = null) =>
        Record("Administrator", actor, null, action, target, result, detail, false);
    public void WriteUnverified(string actor, string action, string target, string result, string? detail = null) =>
        Record("Unverified", actor, null, action, target, result, detail, false);
    public void Write(string actor, string action, string target, string result = "OK", string? detail = null) =>
        Record("Server", actor, null, action, target, result, detail, false);
    public void WriteFrequent(string actor, string action, string target, string result = "OK", string? detail = null) =>
        Record("Server", actor, null, action, target, result, detail, true);

    public void Write(Device device, string action, string target, string result = "OK", string? detail = null) =>
        WriteProven(device.Name, device.PublicIdentity, action, target, result, detail);
    public void WriteFrequent(Device device, string action, string target, string result = "OK", string? detail = null) =>
        Record("Device", device.Name, device.PublicIdentity, action, target, result, detail, true);
    // Pending peers have proved possession of the key pair but have no Device row yet.
    internal void WriteProven(string name, string fingerprint, string action, string target, string result = "OK", string? detail = null) =>
        Record("Device", name, fingerprint, action, target, result, detail, false);

    private void Record(string type, string actor, string? fingerprint, string action, string target, string result,
        string? detail, bool frequent)
    {
        lock (lifecycle)
        {
            ObjectDisposedException.ThrowIf(disposed != 0, this);
            var entry = new AuditEvent(clock.GetUtcNow().UtcDateTime, Limit(actor, 200), Limit(action, 80), Limit(target, 2048), Limit(result, 200))
            {
                ActorType = type,
                Fingerprint = fingerprint,
                Detail = detail is null ? null : Limit(detail, 512)
            };
            recent.Enqueue(entry);
            while (recent.Count > 200)
                recent.TryDequeue(out _);
            if (!frequent || !pending.Writer.TryWrite(entry))
                Persist(entry, flush: true); // Bounded backpressure, never drop audit evidence.
        }
    }
    private void Persist(AuditEvent entry, bool flush)
    {
        lock (gate)
        {
            try
            {
                if (entry.Time < Cutoff) return; // A queued write cannot resurrect a purged file.
                var file = DailyFile(DateOnly.FromDateTime(entry.Time));
                if (writer is null || currentFile != file)
                {
                    CloseWriter();
                    writer = new StreamWriter(new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 64 * 1024), new System.Text.UTF8Encoding(false), 64 * 1024);
                    currentFile = file;
                }
                writer.WriteLine(System.Text.Encoding.UTF8.GetString(Wire.Encode(entry)));
                if (flush)
                    writer.Flush();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                CloseWriter();
                logger.LogError(ex, "Cannot persist audit record");
            }
        }
    }
    // Detach before disposing: failed rollover/flush must not leave a disposed writer cached.
    private void CloseWriter()
    {
        var previous = writer;
        writer = null;
        currentFile = null;
        try
        {
            previous?.Dispose();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { logger.LogError(ex, "Cannot close audit file"); }
    }
    private void FlushWriter()
    {
        lock (gate)
        {
            try
            {
                writer?.Flush();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                CloseWriter();
                logger.LogError(ex, "Cannot flush audit records");
            }
        }
    }
    private async Task DrainAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        while (await timer.WaitForNextTickAsync())
        {
            // Bound each pass so a continuously busy producer cannot postpone the flush forever.
            for (var drained = 0; drained < 8192 && pending.Reader.TryRead(out var entry); drained++)
                Persist(entry, flush: false);
            FlushWriter();
            if (clock.GetUtcNow().UtcDateTime >= nextSweepUtc)
                PruneHistory();
            if (pending.Reader.Completion.IsCompleted)
                return;
        }
    }
    public void Dispose()
    {
        lock (lifecycle)
        {
            if (disposed != 0)
                return;
            disposed = 1;
            pending.Writer.TryComplete();
        }
        writerTask.GetAwaiter().GetResult();
        lock (gate)
            CloseWriter();
    }
    private static string Limit(string? value, int length)
    {
        if (string.IsNullOrEmpty(value))
            return "unknown";
        return value.Length <= length ? value : value[..(length - 1)] + "…";
    }
    private void LoadRecent()
    {
        try
        {
            if (!Directory.Exists(directory))
                return;
            var entries = new List<AuditEvent>();
            foreach (var file in DailyFiles().Where(f => f.Day >= DateOnly.FromDateTime(Cutoff))
                .OrderByDescending(f => f.Day).Take(3).Select(f => f.Path))
            {
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                var offset = Math.Max(0, stream.Length - 1024 * 1024);
                stream.Seek(offset, SeekOrigin.Begin);
                using var reader = new StreamReader(stream);
                if (offset > 0)
                    reader.ReadLine(); // Discard a partial line at the tail boundary.
                while (reader.ReadLine() is { } line)
                {
                    if (line.Length > 32768)
                        continue;
                    try
                    {
                        var entry = Wire.Decode<AuditEvent>(System.Text.Encoding.UTF8.GetBytes(line));
                        entries.Add(entry);
                    }
                    catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidDataException) { }
                }
                if (entries.Count >= 200)
                    break;
            }
            foreach (var entry in entries.OrderBy(x => x.Time).TakeLast(200))
                recent.Enqueue(entry);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Cannot reload recent audit records");
        }
    }
}
