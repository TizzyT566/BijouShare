using System.ComponentModel;
using System.Security.Cryptography;
using System.Text.Json;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed record ApplicationPlan(Guid Id, Guid Revision, ApplicationSettings Settings, string Mode,
    DateTimeOffset? Until = null, Guid? WaitFor = null);
internal sealed record ApplicationCommand(Guid Revision, string Action, int? Minutes = null, Guid? WaitFor = null);
internal sealed record ApplicationStatus(ApplicationPlan Plan, int? ProcessId, DateTimeOffset? Started,
    int? ExitCode, DateTimeOffset? Exited, DateTimeOffset? RetryAt, int Restarts, int Duplicates,
    int DuplicatesStopped, string? Error);

// One owner for process handles and configuration. Control requests and monitoring
// share a lock so a concurrent exit can never undo a stop or create a second child.
internal sealed class ApplicationSupervisor : BackgroundService
{
    private sealed record Catalog(string ServerId, ApplicationPlan[] Plans);
    private sealed class Entry(ApplicationPlan plan)
    {
        internal ApplicationPlan Plan = plan;
        internal IManagedProcess? Child;
        internal int? ExitCode;
        internal DateTimeOffset? Started, Exited, RetryAt;
        internal int Failures, Restarts, Duplicates, DuplicatesStopped;
        internal bool Relaunch;
        internal string? Error;
        internal DateTimeOffset NextScan;
        internal ApplicationStatus Snapshot() => new(Plan, Child?.Id, Started, ExitCode, Exited, RetryAt,
            Restarts, Duplicates, DuplicatesStopped, Error);
    }

    private readonly Dictionary<Guid, Entry> entries = [];
    private readonly Lock gate = new();
    private readonly string path, serverId;
    private readonly TimeProvider clock;
    private readonly AuditLog audit;
    private readonly ILogger<ApplicationSupervisor> logger;
    private readonly Func<ApplicationSettings, string, IManagedProcess> launch;
    private readonly Func<ApplicationSettings, int?, bool, DuplicateStatus> scan;
    private readonly bool unreadable;
    private bool closing;

    public ApplicationSupervisor(StateStore store, AuditLog audit, ILogger<ApplicationSupervisor> logger)
        : this(store.DataDirectory, store.ServerId, audit, logger, TimeProvider.System, ManagedProcess.Launch, ManagedProcess.Scan) { }

    internal ApplicationSupervisor(string directory, string serverId, AuditLog audit, ILogger<ApplicationSupervisor> logger, TimeProvider clock,
        Func<ApplicationSettings, string, IManagedProcess> launch, Func<ApplicationSettings, int?, bool, DuplicateStatus> scan)
    {
        this.audit = audit;
        this.serverId = serverId;
        this.logger = logger;
        this.clock = clock;
        this.launch = launch;
        this.scan = scan;
        path = Path.Combine(directory, "applications.bin");
        try
        {
            if (!File.Exists(path)) return;
            // Resetting the server identity must not silently adopt privileged
            // startup applications from a different installation.
            var catalog = Wire.Decode<Catalog>(PrivateStorage.Unprotect(File.ReadAllBytes(path)));
            var plans = catalog.Plans;
            if (catalog.ServerId != serverId || plans is not { Length: <= 32 }) throw new InvalidDataException();
            foreach (var plan in plans)
            {
                if (plan?.Settings == null || plan.Id == Guid.Empty || plan.Revision == Guid.Empty ||
                    plan.Mode is not ("run" or "stopped" or "startup" or "timed" or "dependency") ||
                    (plan.Mode == "timed") != (plan.Until != null) ||
                    (plan.Mode == "dependency") != (plan.WaitFor != null) ||
                    entries.Values.Any(e => SamePath(e.Plan.Settings, plan.Settings)))
                    throw new InvalidDataException();
                entries.Add(plan.Id, new(plan.Mode == "startup" ? plan with { Mode = "run" } : plan));
            }
            foreach (var entry in entries.Values) CheckDependency(entry.Plan.Id, entry.Plan.WaitFor);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or
            InvalidDataException or CryptographicException or JsonException)
        {
            unreadable = true;
            entries.Clear();
            logger.LogError("Cannot load the application configuration. No managed applications will start.");
        }
    }

    private void CheckDependency(Guid id, Guid? waitFor)
    {
        var seen = new HashSet<Guid> { id };
        while (waitFor is Guid next)
        {
            if (!entries.TryGetValue(next, out var match) || !seen.Add(next))
                throw new ArgumentException("Select another configured application without creating a waiting cycle.");
            waitFor = match.Plan.WaitFor;
        }
    }

    private void RequireAvailable()
    {
        if (unreadable) throw new ArgumentException("Cannot read applications.bin. Restore the server’s application configuration and restart the service.");
        if (closing) throw new ArgumentException("The server is stopping.");
    }

    internal ApplicationStatus[] Snapshot()
    {
        lock (gate)
        {
            RequireAvailable();
            return entries.Values.Select(e => e.Snapshot()).ToArray();
        }
    }

    private static bool SamePath(ApplicationSettings a, ApplicationSettings b) =>
        string.Equals(a.Executable, b.Executable, StringComparison.OrdinalIgnoreCase);

    private Entry Get(Guid id, Guid revision) =>
        entries.TryGetValue(id, out var entry) && entry.Plan.Revision == revision ? entry :
            throw new ArgumentException("This application changed. Refresh and try again.");

    private void Write(Guid id, ApplicationPlan? replacement)
    {
        var plans = entries.Values.Where(e => e.Plan.Id != id).Select(e => e.Plan).ToList();
        if (replacement != null) plans.Add(replacement);
        PrivateStorage.AtomicWrite(path, PrivateStorage.Protect(Wire.Encode(new Catalog(serverId, [.. plans]))));
    }

    internal Guid Save(Guid id, Guid revision, ApplicationSettings settings, string mode)
    {
        if (settings == null) throw new ArgumentException("An application is required.");
        settings = settings.Validate();
        if (mode is not ("run" or "stopped" or "startup")) throw new ArgumentException("Choose when to start this application.");
        using var image = new ApplicationImage(settings.Executable);
        try { image.Verify(settings); }
        catch (InvalidDataException ex) { throw new ArgumentException(ex.Message); }
        lock (gate)
        {
            RequireAvailable();
            if (entries.Values.Any(e => e.Plan.Id != id && (SamePath(e.Plan.Settings, settings) ||
                string.Equals(e.Plan.Settings.Name, settings.Name, StringComparison.OrdinalIgnoreCase))))
                throw new ArgumentException("Each application needs a unique name and executable path.");
            if (id == Guid.Empty)
            {
                if (revision != Guid.Empty || entries.Count >= 32) throw new ArgumentException("Cannot add another managed application.");
                id = Guid.NewGuid();
            }
            else StopChild(Get(id, revision));
            var plan = new ApplicationPlan(id, Guid.NewGuid(), settings, mode);
            Write(id, plan);
            entries[id] = new(plan);
            return id;
        }
    }

    internal Guid Control(Guid id, ApplicationCommand command)
    {
        lock (gate)
        {
            RequireAvailable();
            var entry = Get(id, command.Revision);
            if ((command.Action == "timed") != (command.Minutes != null) ||
                (command.Action == "dependency") != (command.WaitFor != null))
                throw new ArgumentException("Select a valid stop condition.");
            var mode = command.Action switch
            {
                "start" when entry.Child != null => throw new ArgumentException("The application is already running."),
                "start" or "restart" => "run",
                "timed" when command.Minutes is < 1 or > 525600 => throw new ArgumentException("Choose a pause from 1 to 525,600 minutes."),
                "stop" => "stopped",
                "startup" or "timed" or "dependency" or "remove" => command.Action,
                _ => throw new ArgumentException("Unknown application action.")
            };
            CheckDependency(id, command.WaitFor);
            if (mode == "dependency" && entries[command.WaitFor!.Value].Child is { ExitCode: null })
                throw new ArgumentException("That application is already running.");
            if (mode == "remove" && entries.Values.Any(e => e.Plan.WaitFor == id))
                throw new ArgumentException("Another application is waiting for this one. Change that stop condition first.");
            var next = entry.Plan with
            {
                Revision = Guid.NewGuid(),
                Mode = mode,
                WaitFor = command.WaitFor,
                Until = command.Minutes is int minutes ? clock.GetUtcNow().AddMinutes(minutes) : null
            };
            StopChild(entry);
            Write(id, mode == "remove" ? null : next);
            if (mode == "remove") entries.Remove(id);
            else
            {
                entry.Plan = next;
                entry.Error = null;
                entry.RetryAt = null;
                entry.Failures = 0;
                entry.Relaunch = false;
                entry.Duplicates = 0;
            }
            return id;
        }
    }

    private void StopChild(Entry entry)
    {
        if (entry.Child is not { } process) return;
        try
        {
            process.Stop();
            RecordExit(entry, process.ExitCode);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or IOException)
        {
            throw new ArgumentException("Windows could not stop this application. Check the process and try again.", ex);
        }
    }

    private void RecordExit(Entry entry, int? code)
    {
        entry.Child?.Dispose();
        entry.Child = null;
        entry.ExitCode = code;
        entry.Exited = clock.GetUtcNow();
        audit.Write("Applications", "ApplicationExited", entry.Plan.Settings.Name, detail: $"Exit code {code}");
    }

    private void ChangeMode(Entry entry, string mode)
    {
        var next = entry.Plan with { Mode = mode, Revision = Guid.NewGuid(), Until = null, WaitFor = null };
        Write(next.Id, next);
        entry.Plan = next;
    }

    private void Duplicates(Entry entry, DateTimeOffset now, bool verified)
    {
        var result = scan(entry.Plan.Settings, entry.Child?.Id, verified);
        entry.NextScan = now.AddSeconds(5);
        entry.Duplicates = result.Found;
        if (result.Stopped == 0) return;
        entry.DuplicatesStopped += result.Stopped;
        audit.Write("Applications", "ApplicationDuplicatesStopped", entry.Plan.Settings.Name, detail: $"{result.Stopped} instance(s)");
    }

    private static void Delay(Entry entry, DateTimeOffset now)
    {
        // A crash loop cannot monopolize CPU, the server log or process slots.
        entry.RetryAt = now.AddSeconds(Math.Min(120, 1 << Math.Min(7, ++entry.Failures)));
    }

    private void Monitor(Entry entry, DateTimeOffset now)
    {
        var plan = entry.Plan;
        var settings = plan.Settings;
        if (entry.Child != null)
        {
            if (entry.Child.ExitCode is not int code)
            {
                if (now >= entry.NextScan) Duplicates(entry, now, false);
                return;
            }
            RecordExit(entry, code);
            if (!settings.Retry(code))
            {
                ChangeMode(entry, settings.ExitPolicy == "stop" ? "stopped" : "startup");
                return;
            }
            if (entry.Started <= now.AddMinutes(-1)) entry.Failures = 0;
            entry.Relaunch = true;
            Delay(entry, now);
            return;
        }
        if (entry.RetryAt > now || entry.Error != null && entry.RetryAt == null) return;
        if (plan.Mode == "timed" && plan.Until <= now ||
            plan.WaitFor is Guid dependency && entries[dependency].Child is { ExitCode: null })
            ChangeMode(entry, "run");
        if (entry.Plan.Mode != "run") return;

        settings = settings.Validate();
        using var image = new ApplicationImage(settings.Executable);
        image.Verify(settings);
        Duplicates(entry, now, true);
        entry.Child = launch(settings, entry.Relaunch ? settings.RelaunchArguments ?? settings.Arguments : settings.Arguments);
        if (entry.Relaunch) entry.Restarts++;
        entry.Started = clock.GetUtcNow();
        entry.RetryAt = null;
        entry.Error = null;
        entry.Relaunch = false;
        audit.Write("Applications", "ApplicationStarted", settings.Name, detail: $"PID {entry.Child.Id}");
    }

    internal void Tick()
    {
        lock (gate)
        {
            if (closing || unreadable) return;
            foreach (var entry in entries.Values)
            {
                try { Monitor(entry, clock.GetUtcNow()); }
                catch (Exception ex) when (ex is InvalidDataException or ArgumentException or IOException or Win32Exception or
                    UnauthorizedAccessException or CryptographicException or InvalidOperationException or NotSupportedException)
                {
                    string message = ex is InvalidDataException or ArgumentException ? ex.Message :
                        "Cannot verify or run the application. Check its path and Windows permissions.";
                    if (entry.Error != message)
                    {
                        audit.Write("Applications", "ApplicationMonitor", entry.Plan.Settings.Name, "Blocked", message);
                        logger.LogWarning("Managed application {Id} blocked. {Reason}", entry.Plan.Id, message);
                    }
                    entry.Error = message;
                    entry.RetryAt = null;
                    if (entry.Child == null && ex is Win32Exception && entry.Plan.Settings.ExitPolicy is "always" or "failure")
                        Delay(entry, clock.GetUtcNow());
                }
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            do { Tick(); } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        finally
        {
            lock (gate)
            {
                closing = true;
                foreach (var entry in entries.Values)
                {
                    try { StopChild(entry); }
                    catch (ArgumentException)
                    {
                        logger.LogWarning("Could not stop managed application {Id} during server shutdown.", entry.Plan.Id);
                        entry.Child?.Dispose();
                    }
                }
            }
        }
    }
}
