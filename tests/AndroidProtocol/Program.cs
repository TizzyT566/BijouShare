using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using BijouShare.Client;
using BijouShare.Shared;

static int Port()
{
    using var socket = new TcpListener(IPAddress.Loopback, 0);
    socket.Start();
    return ((IPEndPoint)socket.LocalEndpoint).Port;
}

static void Check(bool ok, string message)
{
    if (!ok) throw new InvalidOperationException(message);
    Console.WriteLine("PASS " + message);
}

static Process Start(string exe, params string[] args)
{
    var start = new ProcessStartInfo(exe) { CreateNoWindow = true, UseShellExecute = false };
    foreach (var arg in args) start.ArgumentList.Add(arg);
    return Process.Start(start) ?? throw new InvalidOperationException("Cannot launch server.");
}

var dir = Path.GetFullPath(Path.Combine("artifacts", "android-tests", Guid.NewGuid().ToString("N")));
var renewal = args.SingleOrDefault(a => a == "--publisher-renewal" || a.StartsWith("--publisher-renewal=", StringComparison.Ordinal));
int renewalAge = 6;
if (renewal?.Split('=') is [_, var age] && (!int.TryParse(age, out renewalAge) || renewalAge is < 5 or > 60))
    throw new ArgumentException("Use --publisher-renewal or --publisher-renewal=5 through 60.");
var capacity = args.SingleOrDefault(a => a == "--relay-capacity" || a.StartsWith("--relay-capacity=", StringComparison.Ordinal));
int relayCount = 0;
if (capacity != null && (capacity.Split('=') is not [_, var count] ||
    !int.TryParse(count, out relayCount) || relayCount is < 1 or > RelaySockets.DefaultPerDevice))
    throw new ArgumentException($"Use --relay-capacity=1 through {RelaySockets.DefaultPerDevice}.");
var video = args.Contains("--relay-video");
var benchmarkArg = args.SingleOrDefault(a => a == "--relay-benchmark" || a.StartsWith("--relay-benchmark=", StringComparison.Ordinal));
var benchmark = benchmarkArg != null;
int delay = 0;
if (benchmarkArg?.Split('=') is [_, var ms] && (!int.TryParse(ms, out delay) || delay is < 0 or > 75))
    throw new ArgumentException("Use --relay-benchmark or --relay-benchmark=0 through 75 ms per hop.");
if (video && capacity != null || benchmark && (video || capacity != null || renewal != null))
    throw new ArgumentException("Run video, capacity and benchmark tests separately.");
string exe = Path.GetFullPath(args.FirstOrDefault(arg => arg != renewal && arg != capacity && arg != benchmarkArg && arg != "--relay-video") ??
    "BijouShare.Server/bin/Release/net10.0-windows/BijouShare.Server.exe");
using (var maker = Start(exe, "--create-test-fixture", dir))
{
    await maker.WaitForExitAsync();
    if (maker.ExitCode != 0) throw new IOException("Fixture failed.");
}
static (FixtureStore Store, string Pin) LoadFixture(string dir)
{
    using var fixture = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "client", "client.json")));
    var json = fixture.RootElement;
    byte[] Unseal(string field) => ProtectedData.Unprotect(json.GetProperty(field).GetBytesFromBase64(),
        "BijouShare.Client.UserProfile.v1"u8.ToArray(), DataProtectionScope.CurrentUser);
    var store = new FixtureStore();
    byte[] bundle = [..Unseal("protectedMlKemPrivateSeed"), ..Unseal("protectedPrivateKey")];
    try { store.Save(new("AndroidTest", json.GetProperty("deviceId").GetString()!, store.Wrap(bundle))); }
    finally { CryptographicOperations.ZeroMemory(bundle); }
    return (store, json.GetProperty("servers")[0].GetProperty("trustedServerId").GetString()!);
}
var (store, pin) = LoadFixture(dir);
var second = Path.Combine(dir, "publisher");
using (var maker = Start(exe, "--create-test-fixture", second))
{
    await maker.WaitForExitAsync();
    if (maker.ExitCode != 0) throw new IOException("Publisher fixture failed.");
}
var peer = new DirectoryClient(LoadFixture(second).Store);
var phone = new DirectoryClient(store);
var drive = Guid.NewGuid();
phone.SaveDrive(drive, "Lab");
var port = Port();
int web;
do { web = Port(); } while (web == port);
await using var link = delay == 0 ? null : new DelayedLoopback(port, delay);
var connection = WadUri.Parse($"wad://127.0.0.1:{link?.Port ?? port}/{pin}");
var id = phone.Connect(drive, connection);
var files = new RemoteFiles(phone);
var statePath = Path.Combine(dir, "state", "state.json");
var fixtureState = JsonNode.Parse(File.ReadAllBytes(statePath))!;
var team = fixtureState["shares"]!.AsArray().Single(x => (string?)x?["name"] == "Team")!;
Check((bool?)team["compression"] != true, "New shares default to uncompressed");
team["compression"] = true;
var sharedFile = Path.Combine(dir, "sample.bin");
File.WriteAllBytes(sharedFile, [7, 8, 9]);
var fileShareId = Guid.NewGuid();
fixtureState["shares"]!.AsArray().Add(new JsonObject
{
    ["id"] = fileShareId, ["name"] = "sample.bin", ["localPath"] = sharedFile, ["enabled"] = true
});
var fileRule = fixtureState["rules"]![0]!.DeepClone();
fileRule["id"] = Guid.NewGuid();
fileRule["shareId"] = fileShareId;
fileRule["allow"] = "ReadAttributes, ReadData";
fixtureState["rules"]!.AsArray().Add(fileRule);
using var network = new NetworkChecks(fixtureState);
var peers = new PeerChecks(fixtureState, second, port, web);
File.WriteAllText(statePath, fixtureState.ToJsonString());
string[] serverArgs = ["--no-browser", "--data-dir", Path.Combine(dir, "state"),
    "--Server:ListenAddress", "127.0.0.1", "--Server:Port", port.ToString(), "--urls", $"http://127.0.0.1:{web}"];
if (renewal != null || video) serverArgs = [.. serverArgs, "--Server:Crypto:MaxAgeSeconds", renewalAge.ToString()];
using var service = Start(exe, serverArgs);
try
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(capacity != null || video || benchmark ? 180 : renewal != null ? 135 : 75));
    while (true)
    {
        if (service.HasExited) throw new IOException("Fixture server stopped.");
        try { using var check = new TcpClient(); await check.ConnectAsync(IPAddress.Loopback, port, deadline.Token); break; }
        catch (SocketException) { await Task.Delay(100, deadline.Token); }
    }
    await phone.RefreshAsync(deadline.Token);
    var state = phone.Catalogs[id];
    Check(state.Failure == null, state.Failure ?? "Android ML-KEM, P-256, SHA3 and AES-GCM interoperate with the Windows server");
    if (video || benchmark)
    {
        await peers.CheckStreamAsync(phone, id, peer, connection, renewalAge,
            benchmark ? service : null, delay, Check, deadline.Token);
        return;
    }
    if (capacity != null)
    {
        await peers.CheckRelayCapacityAsync(phone, id, peer, WadUri.Parse($"wad://127.0.0.1:{port}/{pin}"),
            relayCount, renewal != null, Check, deadline.Token);
        return;
    }
    if (renewal != null)
    {
        await peers.CheckRenewalAsync(phone, id, peer, WadUri.Parse($"wad://127.0.0.1:{port}/{pin}"), renewalAge, Check, deadline.Token);
        return;
    }
    await UpdateChecks.RunAsync(Path.Combine(dir, "updates"), exe, phone, Check, deadline.Token);
    await peers.CheckAsync(phone, id, peer, WadUri.Parse($"wad://127.0.0.1:{port}/{pin}"), Check, deadline.Token);
    var beforeFiles = phone.Meter.Totals();
    var server = (await files.List(new(drive))).Single(item => item.Doc.Site == id && item.Doc.Publisher == null);
    var roots = await files.List(server.Doc);
    var share = roots.Single(i => i.Name == "Team").Doc;
    var media = roots.Single(i => i.Name == "sample.bin");
    Check(media.CanCopy && !media.CanRename && !media.CanDelete, "Single-file shares support copies without share management");
    await using (var stream = await files.OpenDocument(media.Doc, "r"))
    {
        var sample = new byte[4096];
        Check(await stream.Read(1, sample) == 2 && sample[0] == 8 && sample[1] == 9,
            "Player seek stops at EOF for a single-file share");
    }
    try
    {
        await using var unexpected = await files.OpenDocument(media.Doc, "wt");
        throw new InvalidOperationException("Read-only file truncated");
    }
    catch (RemoteException ex) when (ex.Code == "AccessDenied")
    {
        Check(new FileInfo(sharedFile).Length == 3, "Denied truncate preserves a read-only file share");
    }
    var folder = share.Child("App");
    await files.Create(folder, true);
    var doc = folder.Child("café.txt");
    Check(Document.Parse(doc.ToString()) == doc && folder.Contains(doc) && !doc.Contains(folder), "Document grants remain scoped");
    var input = RandomNumberGenerator.GetBytes(2 * Wire.MaxChunk + 1027);
    input.AsSpan(480_000, 250_000).Fill(0x5a);
    await using (var upload = await files.Open(doc, false, true, FileMode.CreateNew))
    {
        using var fragments = new FragmentedStream(input);
        await upload.CopyFrom(fragments, deadline.Token);
    }
    await using (var download = await files.Open(doc, true, false, FileMode.Open))
    {
        Check(await download.Size() == input.Length, "Complete upload");
        var dest = new byte[8192];
        var len = await download.Read(514202, dest);
        Check(len == dest.Length && input.AsSpan(514202, len).SequenceEqual(dest), "Seek and read a compressed range");
        Check(await download.Read(input.Length, dest) == 0, "EOF");
    }
    await using (var download = await files.Open(doc, true, false, FileMode.Open, share: FileShare.Read | FileShare.Delete))
    {
        try
        {
            await using var unexpected = await files.OpenDocument(doc, "wt");
            throw new InvalidOperationException("Picker allowed copy over its own source");
        }
        catch (RemoteException ex) when (ex.Code == "SharingViolation")
        {
            Check(await download.Size() == input.Length, "Save a copy prevents truncating the source through another URI");
        }
        using var copy = new MemoryStream();
        await download.CopyTo(copy, deadline.Token);
        Check(copy.ToArray().AsSpan().SequenceEqual(input), "Fragmented upload and pipelined copy preserve every byte");
    }
    await using (var truncate = await files.OpenDocument(doc, "rwt"))
        Check(await truncate.Size() == 0, "Android write mode truncates the existing file");
    var fresh = folder.Child("empty.txt");
    await files.Create(fresh, false);
    await using (var rw = await files.Open(fresh, true, true, FileMode.Open))
    {
        await rw.Write(0, input, 64);
        var bytes = new byte[64];
        Check(await rw.Read(0, bytes) == 64 && bytes.AsSpan().SequenceEqual(input.AsSpan(0, 64)), "Create document and edit in place");
    }
    await using (var append = await files.OpenDocument(fresh, "wa"))
    {
        await append.Write(0, input, 12);
        Check(await append.Size() == 76, "Android append extends the file even at proxy offset zero");
    }
    await files.Remove(fresh, false);
    var renamed = folder.Child("photo.png");
    await files.Move(doc, renamed);
    await files.Remove(renamed, false);
    await files.Remove(folder, true);
    Check(!Directory.Exists(Path.Combine(dir, "share", "App")), "Rename, delete file and delete directory");
    Check(phone.Meter.Totals() == new TransferSample(beforeFiles.ReadBytes + 2 + 8192 + input.Length + 64,
        beforeFiles.WriteBytes + input.Length + 64 + 12), "Read/write totals");
    phone.Checkpoint();
    var next = new DirectoryClient(store);
    Check(next.Current.Fingerprint == phone.Current.Fingerprint && next.Find(id).Pin == pin &&
        next.Meter.Totals() == phone.Meter.Totals(), "Profile, counters and server pin persist");
    try
    {
        phone.Connect(drive, new("127.0.0.1", port, new string('a', 64)));
        throw new InvalidOperationException("Allowed replacing a server pin");
    }
    catch (ServerIdentityMismatchException) { Check(phone.Find(id).Pin == pin, "Different server key rejected"); }
    await network.CheckAsync(phone, id, deadline.Token);
    await using (var open = await files.OpenDocument(media.Doc, "r"))
    {
        phone.PrepareAfterWake();
        var block = new byte[3];
        Check(await open.Read(0, block) == 3 && block.SequenceEqual(new byte[] { 7, 8, 9 }),
            "Idle file descriptor survives an Android network change");
    }
    var original = phone.For(id);
    await original.Discovery.WaitAsync(deadline.Token);
    var pending = phone.RefreshAsync(id, deadline.Token);
    phone.Disconnect(id);
    original.Discovery.Release();
    await pending;
    Check(!phone.Catalogs.ContainsKey(id), "A pending refresh cannot resurrect a disconnected server");
    var vpn = new VpnSetting(id, Guid.NewGuid(), "Games", "10.214.33.0/24");
    store.Save(next.Current with { Networks = [vpn] });
    var upgraded = new DirectoryClient(store).Current.Networks.Single();
    Check(upgraded.HandoverId != Guid.Empty && upgraded == new DirectoryClient(store).Current.Networks.Single() &&
        Wire.Decode<VpnSetting>(Wire.Encode(upgraded)) == upgraded &&
        upgraded.HandoverId != vpn.WithHandoverId().HandoverId, "VPN handover IDs survive updates and change on a new join");
}
finally
{
    if (!service.HasExited) service.Kill();
    await service.WaitForExitAsync();
}

sealed class FragmentedStream(byte[] data) : MemoryStream(data)
{
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        base.ReadAsync(buffer[..Math.Min(8192, buffer.Length)], cancellationToken);
}

sealed class FixtureStore : IProfileStore
{
    private Profile? saved;
    public Profile? Load() => saved;
    public void Save(Profile profile) => saved = profile;
    public byte[] Wrap(byte[] data) => ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
    public byte[] Unwrap(byte[] data) => ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
}
