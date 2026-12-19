using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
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
string exe = Path.GetFullPath(args.FirstOrDefault() ?? "BijouShare.Server/bin/Release/net10.0-windows/BijouShare.Server.exe");
using (var maker = Start(exe, "--create-test-fixture", dir))
{
    await maker.WaitForExitAsync();
    if (maker.ExitCode != 0) throw new IOException("Fixture failed.");
}
using var fixture = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "client", "client.json")));
var json = fixture.RootElement;
byte[] Unseal(string field) => ProtectedData.Unprotect(json.GetProperty(field).GetBytesFromBase64(),
    "BijouShare.Client.UserProfile.v1"u8.ToArray(), DataProtectionScope.CurrentUser);
var store = new FixtureStore();
byte[] bundle = [..Unseal("protectedMlKemPrivateSeed"), ..Unseal("protectedPrivateKey")];
store.Save(new("AndroidTest", json.GetProperty("deviceId").GetString()!, store.Wrap(bundle)));
CryptographicOperations.ZeroMemory(bundle);
var phone = new DirectoryClient(store);
var drive = Guid.NewGuid();
phone.SaveDrive(drive, "Lab");
var port = Port();
int web;
do { web = Port(); } while (web == port);
var pin = json.GetProperty("servers")[0].GetProperty("trustedServerId").GetString();
var id = phone.Connect(drive, WadUri.Parse($"wad://127.0.0.1:{port}/{pin}"));
var files = new RemoteFiles(phone);
using var service = Start(exe, "--no-browser", "--data-dir", Path.Combine(dir, "state"),
    "--Server:ListenAddress", "127.0.0.1", "--Server:Port", port.ToString(), "--urls", $"http://127.0.0.1:{web}");
try
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
    while (true)
    {
        if (service.HasExited) throw new IOException("Fixture server stopped.");
        try { using var check = new TcpClient(); await check.ConnectAsync(IPAddress.Loopback, port, deadline.Token); break; }
        catch (SocketException) { await Task.Delay(100, deadline.Token); }
    }
    await phone.RefreshAsync(deadline.Token);
    var state = phone.Catalogs[id];
    Check(state.Failure == null, state.Failure ?? "Android ML-KEM, P-256, SHA3 and AES-GCM interoperate with the Windows server");
    var server = (await files.List(new(drive))).Single();
    var share = (await files.List(server.Doc)).Single(i => i.Name == "Team").Doc;
    var folder = share.Child("App");
    await files.Create(folder, true);
    var doc = folder.Child("café.txt");
    Check(Document.Parse(doc.ToString()) == doc && folder.Contains(doc) && !doc.Contains(folder), "Document grants remain scoped");
    var input = RandomNumberGenerator.GetBytes(1_100_000);
    await using (var upload = await files.Open(doc, false, true, FileMode.CreateNew))
    {
        await upload.Write(0, input, input.Length);
        await upload.Command(new() { Operation = "Flush" });
    }
    await using (var download = await files.Open(doc, true, false, FileMode.Open))
    {
        Check(await download.Size() == input.Length, "Complete upload");
        var dest = new byte[8192];
        var len = await download.Read(514202, dest);
        Check(len == dest.Length && input.AsSpan(514202, len).SequenceEqual(dest), "Seek and read");
        Check(await download.Read(input.Length, dest) == 0, "EOF");
    }
    await using (var truncate = await files.Open(doc, false, true, FileMode.Truncate))
        Check(await truncate.Size() == 0, "Android write mode truncates the existing file");
    var fresh = folder.Child("empty.txt");
    await files.Create(fresh, false);
    await using (var rw = await files.Open(fresh, true, true, FileMode.Open))
    {
        await rw.Write(0, input, 64);
        var bytes = new byte[64];
        Check(await rw.Read(0, bytes) == 64 && bytes.AsSpan().SequenceEqual(input.AsSpan(0, 64)), "Create document and edit in place");
    }
    await files.Remove(fresh, false);
    var renamed = folder.Child("photo.png");
    await files.Move(doc, renamed);
    await files.Remove(renamed, false);
    await files.Remove(folder, true);
    Check(!Directory.Exists(Path.Combine(dir, "share", "App")), "Rename, delete file and delete directory");
    Check(phone.Meter.Totals() == new TransferSample(8192 + 64, input.Length + 64), "Read/write totals");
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
    phone.Disconnect(id);
}
finally
{
    if (!service.HasExited) service.Kill();
    await service.WaitForExitAsync();
}

sealed class FixtureStore : IProfileStore
{
    private Profile? saved;
    public Profile? Load() => saved;
    public void Save(Profile profile) => saved = profile;
    public byte[] Wrap(byte[] data) => ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
    public byte[] Unwrap(byte[] data) => ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
}
