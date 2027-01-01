using System.Text;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Server;

internal static class ApplicationSupervisorTests
{
    // The ordinary server self-test must never start or terminate a desktop process.
    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Child(int id, string arguments) : IManagedProcess
    {
        public int Id { get; } = id;
        public string Arguments { get; } = arguments;
        public int? ExitCode { get; set; }
        public void Stop() => ExitCode ??= 0;
        public void Dispose() { }
    }

    internal static void Run(string root, AuditLog audit, Action<bool, string> check)
    {
        string directory = Path.Combine(root, "managed-applications");
        Directory.CreateDirectory(directory);
        var clock = new Clock();
        var children = new List<Child>();
        bool enforce = false;
        int scans = 0;
        ApplicationSupervisor Open(string serverId = "test") => new(directory, serverId, audit, NullLogger<ApplicationSupervisor>.Instance, clock,
            (_, args) =>
            {
                var fake = new Child(children.Count + 1, args);
                children.Add(fake);
                return fake;
            },
            (settings, _, _) =>
            {
                scans++;
                enforce = settings.EnforceSingle;
                return new(enforce ? 0 : 1, enforce ? 1 : 0);
            });
        ApplicationSettings Application(string name)
        {
            var path = Path.Combine(directory, name + ".exe");
            File.WriteAllText(path, "test fixture. never executed.");
            using var image = new ApplicationImage(path);
            return new(name, path, image.Hash, "--first", "--recovery", "failure", false);
        }
        static bool Rejects(Action action)
        {
            try { action(); return false; }
            catch (ArgumentException) { return true; }
        }
        var app = Application("First");
        var extra = Application("Second") with { EnforceSingle = true, ExitPolicy = "stop" };
        using var owner = Open();
        var id = owner.Save(Guid.Empty, Guid.Empty, app, "run");
        var other = owner.Save(Guid.Empty, Guid.Empty, extra, "stopped");
        ApplicationStatus Status(Guid key) => owner.Snapshot().Single(s => s.Plan.Id == key);
        void Control(Guid key, string action, int? minutes = null, Guid? dependency = null) =>
            owner.Control(key, new(Status(key).Plan.Revision, action, minutes, dependency));
        check(Rejects(() => owner.Save(Guid.Empty, Guid.Empty, app with { Name = "Alias" }, "run")) &&
              Rejects(() => owner.Save(id, Status(id).Plan.Revision, app with { Hash = new string('0', 64) }, "run")) &&
              Rejects(() => ApplicationSettings.Normalize(@"\\example\share\remote.exe")) &&
              Rejects(() => ApplicationSettings.Normalize(@"C:\path\any.cmd")) &&
              Rejects(() => ApplicationSettings.Normalize(@"C:\path\file:stream.exe")),
            "Application registration rejects duplicate paths, unexpected hashes and nonlocal or non-EXE paths");
        owner.Tick();
        check(children is [{ Arguments: "--first" }] && !enforce && Status(id).Duplicates == 1,
            "Applications start with the approved arguments and only report duplicates by default");
        children[0].ExitCode = 4;
        owner.Tick();
        owner.Tick();
        check(children.Count == 1 && Status(id).RetryAt > clock.Now, "A failed application is subject to relaunch backoff");
        clock.Now = clock.Now.AddSeconds(3);
        owner.Tick();
        check(children is [_, { Arguments: "--recovery" }] && Status(id).Restarts == 1, "Automatic relaunch can use alternate arguments");
        children[^1].ExitCode = 0;
        owner.Tick();
        check(Status(id).Plan.Mode == "startup" && Status(id).ProcessId == null, "A successful exit respects the failure-only policy");
        Control(id, "start");
        owner.Tick();
        var stale = Status(id).Plan.Revision;
        Control(id, "restart");
        owner.Tick();
        check(children is [_, _, { ExitCode: 0 }, { Arguments: "--first" }] &&
            Rejects(() => owner.Control(id, new(stale, "stop"))), "Restart stops the owned instance and rejects stale actions");
        Control(id, "timed", 2);
        clock.Now = clock.Now.AddMinutes(1);
        owner.Tick();
        var next = children.Count;
        clock.Now = clock.Now.AddMinutes(1);
        owner.Tick();
        check(next == 4 && children.Count == 5 && Rejects(() => Control(id, "timed", 0)),
            "Timed stops wait for their deadline and enforce a positive duration");
        Control(id, "dependency", dependency: other);
        check(Rejects(() => Control(other, "dependency", dependency: id)) &&
            Rejects(() => Control(other, "remove")), "Application stop conditions reject cycles and dangling references");
        Control(other, "start");
        owner.Tick();
        check(Status(other).DuplicatesStopped == 1 && enforce, "Duplicate enforcement requires explicit opt-in");
        owner.Tick();
        check(Status(id).ProcessId.HasValue, "A waiting application resumes when its dependency runs");
        Control(id, "stop");
        Control(other, "startup");
        check(!Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(directory, "applications.bin"))).Contains("--first", StringComparison.Ordinal),
            "Saved application arguments are protected on disk");
        int previousChildren = children.Count;
        using var foreign = Open("unrelated");
        foreign.Tick();
        check(Rejects(() => foreign.Snapshot()) && children.Count == previousChildren, "A new server cannot adopt another server’s startup applications");
        using var restored = Open();
        restored.Tick();
        check(restored.Snapshot().Single(s => s.Plan.Id == id).ProcessId == null &&
            restored.Snapshot().Single(s => s.Plan.Id == other).ProcessId.HasValue, "A server restart honors indefinite and startup-only stops");
        var revision = restored.Snapshot().Single(s => s.Plan.Id == other).Plan.Revision;
        restored.Control(other, new(revision, "restart"));
        File.AppendAllText(extra.Executable, "modified");
        var count = children.Count;
        var scansBefore = scans;
        restored.Tick();
        restored.Tick();
        check(children.Count == count && scans == scansBefore && restored.Snapshot().Single(s => s.Plan.Id == other).Error != null,
            "Executable changes block both restart and duplicate termination until reviewed");
        File.WriteAllBytes(Path.Combine(directory, "applications.bin"), [1, 2, 3]);
        using var broken = Open();
        broken.Tick();
        check(Rejects(() => broken.Snapshot()) && children.Count == count, "Damaged application settings fail closed without launching anything");
    }
}
