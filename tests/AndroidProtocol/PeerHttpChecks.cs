using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

internal sealed partial class PeerChecks
{
    // A camera UI can fetch dozens of assets on short-lived TCP connections.
    // Six at a time should not consume the quota for detached, resumable relays.
    private static async Task CheckHttpAsync(IPEndPoint endpoint, string route, TcpListener target,
        Action<bool, string> check, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        var stop = timeout.Token;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        // Schannel needs a temporary Windows key container. Trust only this exact
        // certificate on the test client, without changing any system trust store.
        using var certificate = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pkcs12), null,
            X509KeyStorageFlags.UserKeySet);
        using var browser = new HttpClient(new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (message, peer, _, _) =>
                message.RequestUri?.IsLoopback == true && peer != null && peer.RawDataMemory.Span.SequenceEqual(certificate.RawDataMemory.Span)
        })
        {
            MaxResponseContentBufferSize = 512 * 1024
        };
        browser.DefaultRequestHeaders.ConnectionClose = true;
        const int parallel = 6, perScheme = 18;
        var script = new string('x', 200 * 1024);
        var assets = Enumerable.Range(0, perScheme).ToDictionary(
            i => i % parallel == 0 ? $"/app-{i}.js" : $"/theme-{i}.css",
            i => Encoding.ASCII.GetBytes(i % parallel == 0 ? $"window.asset{i}='{script}';" : $".icon-{i} {{width:{i}px}}"));
        foreach (var scheme in new[] { "http", "https" })
        {
            foreach (var batch in assets.Keys.Chunk(parallel))
            {
                var responses = batch.Select(_ => RespondAsync(scheme == "https")).ToArray();
                await Task.WhenAll(responses.Concat(batch.Select(path => FetchAsync(scheme, path))));
            }
            check(true, $"All {perScheme} {scheme.ToUpperInvariant()} assets arrived intact in parallel through the {route} and device publisher");
        }

        async Task FetchAsync(string scheme, string path)
        {
            var body = await browser.GetByteArrayAsync($"{scheme}://{endpoint}{path}", stop);
            if (!body.AsSpan().SequenceEqual(assets[path]))
                throw new IOException($"Incorrect response body for {path} through the {route}.");
        }

        async Task RespondAsync(bool secure)
        {
            using var connection = await target.AcceptTcpClientAsync(stop);
            using var tls = secure ? new SslStream(connection.GetStream(), leaveInnerStreamOpen: true) : null;
            if (tls != null)
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, stop);
            Stream stream = tls == null ? connection.GetStream() : tls;
            using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            if ((await reader.ReadLineAsync(stop))?.Split(' ') is not ["GET", var path, "HTTP/1.1"] ||
                !assets.TryGetValue(path, out var body))
                throw new IOException($"Unexpected HTTP request through the {route}.");
            while (await reader.ReadLineAsync(stop) is { Length: > 0 }) { }
            var type = path.EndsWith(".js", StringComparison.Ordinal) ? "text/javascript" : "text/css";
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {type}\r\n" +
                $"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n"), stop);
            await stream.WriteAsync(body, stop);
            if (tls != null) await tls.ShutdownAsync().WaitAsync(stop);
            connection.Client.Shutdown(SocketShutdown.Send);
        }
    }
}
