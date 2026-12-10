using System.Globalization;
using System.Text.Json;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed partial class AuditLog
{
    private readonly string directory;
    private readonly object policyGate = new();
    private volatile AuditRetention retention;
    private DateTime nextSweepUtc;
    private DateTime Cutoff => retention.Cutoff(clock.GetUtcNow().UtcDateTime);
    private string DailyFile(DateOnly day) => Path.Combine(directory, day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ".jsonl");

    internal AuditRetention SetRetention(AuditRetention value)
    {
        AuditRetention.Validate(value);
        lock (policyGate)
        {
            store.Update(s => s.AuditRetention = value);
            retention = value;
            PruneHistory();
            return value;
        }
    }

    private IEnumerable<(string Path, DateOnly Day)> DailyFiles()
    {
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("The audit directory cannot be a reparse point.");
        foreach (var file in Directory.EnumerateFiles(directory, "????-??-??.jsonl"))
        {
            if (DateOnly.TryParseExact(Path.GetFileNameWithoutExtension(file), "yyyy-MM-dd",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var day) &&
                (File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0)
                yield return (file, day);
        }
    }

    // Rotate by whole UTC dates. Only BijouShare's strictly dated daily files are eligible.
    internal void PruneHistory()
    {
        lock (policyGate)
        {
            var now = clock.GetUtcNow().UtcDateTime;
            nextSweepUtc = now.Date.AddDays(1);
            var cutoff = retention.Cutoff(now);
            lock (lifecycle)
            {
                var count = recent.Count;
                while (count-- > 0 && recent.TryDequeue(out var item))
                    if (item.Time >= cutoff) recent.Enqueue(item);
            }

            try
            {
                foreach (var (path, day) in DailyFiles())
                {
                    if (day >= DateOnly.FromDateTime(cutoff)) continue;
                    try
                    {
                        lock (gate)
                        {
                            if (path.Equals(currentFile, StringComparison.OrdinalIgnoreCase)) CloseWriter();
                            File.Delete(path);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        logger.LogWarning(ex, "Cannot remove expired activity for {Day}", day);
                        nextSweepUtc = now.AddMinutes(30);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logger.LogWarning(ex, "Cannot enumerate expired activity");
                nextSweepUtc = now.AddMinutes(30);
            }
        }
    }

    internal sealed record Page(List<AuditEvent> Events, long? Before);

    // A bounded backwards scan keeps older records accessible without loading an entire busy day.
    internal Page ReadDay(DateOnly day, long? before)
    {
        if (day < DateOnly.FromDateTime(Cutoff) || day > DateOnly.FromDateTime(clock.GetUtcNow().UtcDateTime) || before < 0)
            throw new ArgumentException("Choose a date within the activity retention period.");
        var file = DailyFile(day);
        if (!File.Exists(file)) return new([], null);
        if (((File.GetAttributes(directory) | File.GetAttributes(file)) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Expected a regular activity file.");
        FlushWriter();
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var end = Math.Min(before ?? stream.Length, stream.Length);
        var bytes = new byte[(int)Math.Min(1024 * 1024, end)];
        long start = end - bytes.Length;
        stream.Position = start;
        stream.ReadExactly(bytes);
        var events = new List<AuditEvent>();
        var remaining = bytes.Length;
        while (remaining > 0)
        {
            int line = Array.LastIndexOf(bytes, (byte)'\n', remaining - 1) + 1;
            if (line == 0 && start > 0)
            {
                // Retry the partial oldest line on the next page. Skip malformed overlong lines.
                if (remaining == bytes.Length) remaining = 0;
                break;
            }
            int length = remaining - line;
            if (length is > 0 and <= 32768)
            {
                try
                {
                    var entry = Wire.Decode<AuditEvent>(bytes.AsSpan(line, length).ToArray());
                    if (DateOnly.FromDateTime(entry.Time) == day) events.Add(entry);
                }
                catch (Exception ex) when (ex is JsonException or InvalidDataException) { }
            }
            remaining = Math.Max(0, line - 1);
            if (events.Count == 200) break;
        }
        long next = start + remaining;
        return new([.. events.OrderByDescending(e => e.Time)], next > 0 ? next : null);
    }
}
