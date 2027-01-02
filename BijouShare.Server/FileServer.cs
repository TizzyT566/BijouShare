using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed class FileServer(ServerOptions options, StateStore store, FileService files,
    AuditLog audit, ILogger<FileServer> logger, ServerTransfers? transfers = null) : BackgroundService
{
    private readonly ConcurrentDictionary<Guid, Task> connections = new();
    private readonly FileSessionLeases leases = new(store, files, TimeProvider.System);
    internal FederationHub Federation { get; } = new(store, audit, logger);
    private readonly NetworkRelayServer networkRelays = new(store, audit);
    private readonly DataDrops drops = new(store, audit);
    private readonly VpnRouter vpnRouter = new(store, audit);
    internal Lazy<ClientUpdateSource?> Updates { get; init; } = new(() => ClientUpdateSource.Load(AppContext.BaseDirectory, logger, UpdateTarget.Windows11));
    internal Lazy<ClientUpdateSource?> Win10Updates { get; init; } = new(() => ClientUpdateSource.Load(AppContext.BaseDirectory, logger, UpdateTarget.Windows10));
    internal Lazy<ClientUpdateSource?> AndroidUpdates { get; init; } = new(() => ClientUpdateSource.Load(AppContext.BaseDirectory, logger, UpdateTarget.Android));
    internal VpnRouter.AdminNetwork[] VpnOverview() => vpnRouter.Overview();
    private readonly PrinterJobServer printJobs = new(store, audit, WindowsPrinters.PrintRasterAsync);
    internal ConnectionAdmission Admission { get; private set; } = null!;
    private readonly object listenerGate = new();
    private TcpListener? listener;
    private TaskCompletionSource portChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool stopped;
    private readonly AuditLimiter authFailures = new(), admissionFailures = new(), queueEvictions = new(), pendingChanges = new();
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        options.Crypto.Validate();
        Admission = new(options);
        if (options.Port is < 1 or > 65535 ||
            !IPAddress.TryParse(options.ListenAddress, out _))
            throw new ArgumentException("Invalid file server configuration.");
        await base.StartAsync(cancellationToken);
    }
    internal sealed class PortChange(FileServer server, TcpListener candidate, int port) : IDisposable
    {
        private TcpListener? pending = candidate;

        internal void Commit()
        {
            var replacement = Interlocked.Exchange(ref pending, null);
            if (replacement is not null)
                server.Activate(replacement, port);
        }

        public void Dispose() => Interlocked.Exchange(ref pending, null)?.Stop();
    }

    internal PortChange PreparePort(int port)
    {
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "Ports must be between 1 and 65535.");
        return new(this, Bind(port), port);
    }

    private TcpListener Bind(int port)
    {
        var candidate = new TcpListener(IPAddress.Parse(options.ListenAddress), port) { ExclusiveAddressUse = true };
        try
        {
            candidate.Start();
            return candidate;
        }
        catch
        {
            candidate.Stop();
            throw;
        }
    }

    private void Activate(TcpListener replacement, int port)
    {
        lock (listenerGate)
        {
            options.Port = port;
            if (stopped)
            {
                replacement.Stop();
                return;
            }
            var previous = listener;
            listener = replacement;
            previous?.Stop();
            portChanged.SetResult();
            portChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        logger.LogInformation("Encrypted file server listening on {Address}:{Port}", options.ListenAddress, port);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var sessions = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var sweep = leases.RunAsync(sessions.Token);
        var relaySweep = networkRelays.RunAsync(sessions.Token);
        var dropSweep = drops.RunAsync(sessions.Token);
        var publisherSweep = store.Publishers.RunAsync(store, sessions.Token);
        var federation = Federation.RunAsync(ServeTunnelAsync, sessions.Token);
        // Verify the bundled packages once while the listener starts. A client
        // arriving early still waits for the same validation before an offer.
        var verifyUpdates = Task.Run(() =>
        {
            foreach (var source in new[] { Updates, Win10Updates, AndroidUpdates })
            {
                if (sessions.IsCancellationRequested) break;
                _ = source.Value;
            }
        });
        try
        {
            while (!store.IsInitialized)
                await Task.Delay(TimeSpan.FromMilliseconds(250), stoppingToken);
            var retryDelay = TimeSpan.FromSeconds(2);
            while (!stoppingToken.IsCancellationRequested)
            {
                TcpListener? accepting = null;
                TcpClient client;
                try
                {
                    ValueTask<TcpClient> pending;
                    lock (listenerGate)
                    {
                        if (listener is null)
                        {
                            listener = Bind(options.Port);
                            logger.LogInformation("Encrypted file server listening on {Address}:{Port}", options.ListenAddress, options.Port);
                        }
                        accepting = listener;
                        pending = accepting.AcceptTcpClientAsync(stoppingToken);
                    }
                    client = await pending;
                }
                catch (Exception ex) when (accepting is not null && ex is SocketException or OperationCanceledException or ObjectDisposedException
                    && !ReferenceEquals(accepting, Volatile.Read(ref listener))) { continue; }
                // Windows can report a peer that disappeared before accept completed.
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted) { continue; }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressNotAvailable
                    or SocketError.AddressAlreadyInUse or SocketError.AccessDenied or SocketError.NetworkDown or SocketError.NetworkReset)
                {
                    Task changed;
                    lock (listenerGate)
                    {
                        if (!ReferenceEquals(listener, accepting))
                            continue;
                        listener?.Stop();
                        listener = null;
                        changed = portChanged.Task;
                    }
                    logger.LogWarning("File listener {Address}:{Port} is unavailable ({Reason}). Retrying in {Seconds} seconds.",
                        options.ListenAddress, options.Port, ex.SocketErrorCode, retryDelay.TotalSeconds);
                    try { await changed.WaitAsync(retryDelay, stoppingToken); }
                    catch (TimeoutException) { }
                    retryDelay = TimeSpan.FromSeconds(Math.Min(30, retryDelay.TotalSeconds * 2));
                    continue;
                }
                retryDelay = TimeSpan.FromSeconds(2);
                IPEndPoint? endpoint;
                try { endpoint = client.Client.RemoteEndPoint as IPEndPoint; }
                catch (SocketException) { client.Dispose(); continue; }
                if (endpoint is null) { client.Dispose(); continue; }
                var source = SourceAddress.Key(endpoint.Address);
                var ticket = Admission.TryAccept(source, out var rejection);
                if (ticket is null)
                {
                    client.Dispose();
                    AuditAdmissionFailure(source, rejection!);
                    continue;
                }
                var session = Guid.NewGuid();
                var task = ServeAsync(client, endpoint, ticket, session, sessions.Token);
                connections[session] = task;
                _ = task.ContinueWith(_ => { connections.TryRemove(session, out var ignored); },
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        catch when (!stoppingToken.IsCancellationRequested) { Environment.ExitCode = 1; throw; }
        finally
        {
            lock (listenerGate)
            {
                stopped = true;
                listener?.Stop();
                listener = null;
            }
            store.Sessions.Shutdown();
            await sessions.CancelAsync();
            try { await Task.WhenAll(connections.Values.Append(sweep).Append(relaySweep).Append(dropSweep)
                .Append(publisherSweep).Append(federation).Append(verifyUpdates)); }
            finally
            {
                networkRelays.Sweep(shutdown: true);
                leases.Sweep(shutdown: true);
            }
        }
    }
    private async Task ServeTunnelAsync(TcpClient socket, SecureTransport outer, string expected, CancellationToken token)
    {
        var remote = (IPEndPoint)socket.Client.RemoteEndPoint!;
        var ticket = Admission.TryAccept(remote.Address.ToString(), out _);
        if (ticket is null) return;
        await ServeAsync(socket, remote, ticket, Guid.NewGuid(), token, new FederationStream(outer), expected);
    }

    private async Task ServeAsync(TcpClient client, IPEndPoint remoteEndpoint, ConnectionAdmission.Ticket ticket,
        Guid session, CancellationToken stoppingToken, Stream? tunnel = null, string? expected = null)
    {
        using (ticket)
        using (client)
        {
            Device? provenDevice = null;
            var authenticated = false;
            SecureTransport? observed = null;
            var pipelineOwnsSession = false;
            try
            {
                client.NoDelay = true;
                var stream = tunnel ?? client.GetStream();
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeout.CancelAfter(ticket.Remaining());
                ClientHello hello;
                using (var first = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token))
                {
                    first.CancelAfter(ticket.Remaining(firstFrame: true));
                    // Never run synchronous key agreement inline on the accept loop.
                    await Task.Yield();
                    hello = await SecureTransport.ReadPlainAsync<ClientHello>(stream, first.Token);
                    ticket.Remaining(firstFrame: true);
                }
                if (hello.Version != Wire.Version || hello.CryptoSuite != Wire.CryptoSuite ||
                    hello.MlKemPublicKey is not { Length: HybridKem.PublicKeySize } ||
                    hello.IdentityMlKemPublicKey is not { Length: HybridKem.PublicKeySize } ||
                    hello.Nonce is not { Length: 32 } || hello.EphemeralPublicKey is not { Length: >= 64 and <= 160 } ||
                    hello.ClientPublicKey is not { Length: > 0 and <= 256 } || hello.DeviceId is not { Length: 64 } ||
                    hello.MlKemPublicKey.AsSpan().SequenceEqual(hello.IdentityMlKemPublicKey))
                    throw new UnauthorizedAccessException();
                var registration = hello.DeviceName is not null;
                if (hello.InviteEnrollment && !registration)
                    throw new UnauthorizedAccessException();
                if (hello.DeviceName is { } name && (string.IsNullOrWhiteSpace(name) || name.Length > 100 ||
                    name != name.Trim() || name.Any(char.IsControl)))
                    throw new UnauthorizedAccessException();
                var clientPublic = Convert.FromBase64String(hello.ClientPublicKey);
                string publicIdentity;
                using (await Admission.AcquireCryptoAsync(timeout.Token))
                    publicIdentity = DeviceIdentity.Id(clientPublic, hello.IdentityMlKemPublicKey);
                if (!string.Equals(hello.DeviceId, publicIdentity, StringComparison.Ordinal) ||
                    Convert.ToBase64String(clientPublic) != hello.ClientPublicKey || clientPublic.AsSpan().SequenceEqual(hello.EphemeralPublicKey))
                    throw new UnauthorizedAccessException("The device ID does not match its public keys.");
                var kemPublicText = Convert.ToBase64String(hello.IdentityMlKemPublicKey);
                if (hello.ServerLink && (!registration || hello.InviteEnrollment || !hello.BinaryPayloads || tunnel != null))
                    throw new UnauthorizedAccessException();
                var registered = hello.ServerLink ? null : store.FindRegisteredDevice(publicIdentity);
                if (tunnel != null && (publicIdentity != expected || registered is not { Enabled: true } ||
                    hello.InviteEnrollment || !hello.BinaryPayloads))
                    throw new UnauthorizedAccessException();
                var pending = registered is null;
                if ((!registration && pending) || (registered is not null &&
                    (registered.ClientPublicKey != hello.ClientPublicKey || registered.ClientMlKemPublicKey != kemPublicText)))
                    throw new UnauthorizedAccessException();
                var offer = store.Sessions.Propose(registered, registration && hello.AllowGenerationRenewal, options.Crypto);
                string fingerprint;
                byte[] material;
                byte[] vpnRoot;
                using (var secrets = new HandshakeSecrets())
                {
                    var metadata = store.Read(state => (state.ServerId, state.ServerName, state.ServerPublicKey, state.ServerMlKemPublicKey,
                        state.ProtectedServerPrivateKey, state.ProtectedServerMlKemSeed));
                    byte[] ephemeralEc, ephemeralKem, clientKem;
                    ServerHello response;
                    using (await Admission.AcquireCryptoAsync(timeout.Token))
                    using (var ephemeral = KeyAgreement.NewKey())
                    {
                        ephemeralEc = secrets.Keep(KeyAgreement.Agree(ephemeral, hello.EphemeralPublicKey));
                        var ephemeralChallenge = HybridKem.Encapsulate(hello.MlKemPublicKey);
                        ephemeralKem = secrets.Keep(ephemeralChallenge.Secret);
                        var clientChallenge = HybridKem.Encapsulate(hello.IdentityMlKemPublicKey);
                        clientKem = secrets.Keep(clientChallenge.Secret);
                        response = new ServerHello(RandomNumberGenerator.GetBytes(32), ephemeral.ExportSubjectPublicKeyInfo())
                        {
                            Generation = offer,
                            Version = Wire.Version,
                            CryptoSuite = Wire.CryptoSuite,
                            ServerId = metadata.ServerId,
                            ServerName = metadata.ServerName,
                            GlobalIdentityPublicKey = Convert.FromBase64String(metadata.ServerPublicKey),
                            ServerMlKemPublicKey = Convert.FromBase64String(metadata.ServerMlKemPublicKey),
                            MlKemCiphertext = ephemeralChallenge.Ciphertext,
                            IdentityMlKemCiphertext = clientChallenge.Ciphertext,
                            PendingApproval = pending && !hello.ServerLink,
                            InviteEnrollment = hello.InviteEnrollment
                        };
                    }
                    await SecureTransport.WritePlainAsync(stream, response, timeout.Token);
                    var exchange = await SecureTransport.ReadPlainAsync<ClientKeyExchange>(stream, timeout.Token);
                    if (exchange.MlKemCiphertext is not { Length: HybridKem.CiphertextSize })
                        throw new UnauthorizedAccessException();
                    byte[] secret, transcript;
                    ServerProof serverProof;
                    using (await Admission.AcquireCryptoAsync(timeout.Token))
                    {
                        byte[] serverKem;
                        var kemSeed = PrivateStorage.Unprotect(metadata.ProtectedServerMlKemSeed);
                        try
                        {
                            using var identityKem = HybridKem.ImportPrivateSeed(kemSeed);
                            serverKem = secrets.Keep(identityKem.Decapsulate(exchange.MlKemCiphertext));
                        }
                        finally { CryptographicOperations.ZeroMemory(kemSeed); }
                        byte[] staticEc;
                        var ecPrivate = PrivateStorage.Unprotect(metadata.ProtectedServerPrivateKey);
                        try
                        {
                            using var identity = KeyAgreement.ImportPrivate(ecPrivate);
                            staticEc = secrets.Keep(KeyAgreement.Agree(identity, clientPublic));
                        }
                        finally { CryptographicOperations.ZeroMemory(ecPrivate); }
                        secret = secrets.Keep(KeyAgreement.SessionSecret(staticEc, ephemeralEc, clientKem, serverKem, ephemeralKem));
                        transcript = KeyAgreement.Transcript(hello, response, exchange);
                        serverProof = new(KeyAgreement.Proof(secret, transcript, "server"));
                    }
                    await SecureTransport.WritePlainAsync(stream, serverProof, timeout.Token);
                    var proof = await SecureTransport.ReadPlainAsync<ClientProof>(stream, timeout.Token);
                    using var proofWork = await Admission.AcquireCryptoAsync(timeout.Token);
                    if (!KeyAgreement.Equals(KeyAgreement.Proof(secret, transcript, "client"), proof.Proof))
                        throw new UnauthorizedAccessException();
                    fingerprint = KeyAgreement.SessionFingerprint(secret, transcript);
                    material = KeyAgreement.SessionMaterial(secret, transcript);
                    vpnRoot = KeyAgreement.VpnRoot(secret, transcript);
                }
                SecureTransport secure;
                try
                {
                    secure = new SecureTransport(stream, material, true, hello.BinaryPayloads, offer, fingerprint, publicIdentity, options.CryptoClock, vpnRoot: vpnRoot);
                }
                catch { CryptographicOperations.ZeroMemory(vpnRoot); throw; }
                finally { CryptographicOperations.ZeroMemory(material); }
                using var transport = observed = secure;
                ticket.Remaining();
                timeout.Token.ThrowIfCancellationRequested();
                provenDevice = registered;
                if (hello.ServerLink)
                {
                    StateStore.ValidateServerName(hello.DeviceName);
                    await Federation.ServeLinkAsync(transport, publicIdentity, hello.DeviceName!, ticket, timeout.Token, stoppingToken);
                    return;
                }
                if (hello.InviteEnrollment)
                {
                    // The bearer code is sent only inside the mutually authenticated AES session.
                    var enrollment = await transport.ReceiveAsync<RpcRequest>(timeout.Token);
                    try
                    {
                        if (enrollment.Operation != "Enroll" || enrollment.InviteCode is not { Length: 32 } || enrollment.Data is not null)
                            throw new RemoteException("InvalidInvite");
                        if (pending)
                        {
                            registered = store.RedeemInvite(new EnrollmentRequest(publicIdentity, hello.DeviceName!, hello.ClientPublicKey, kemPublicText), enrollment.InviteCode);
                            provenDevice = registered;
                            audit.Write(registered, "DeviceInviteApproved", ticket.Source, detail: $"Groups assigned {registered.GroupIds.Length}");
                        }
                    }
                    catch (RemoteException ex)
                    {
                        var error = ex.Code == "InvalidInvite" && store.Read(s => s.InviteOnly) ? "InviteRequired" : ex.Code;
                        if (pendingChanges.TryWrite(out var detail))
                            audit.WriteProven(hello.DeviceName!, publicIdentity, "InviteEnrollment", ticket.Source, error, detail);
                        await transport.SendAsync(RpcResponse.Fail(error), timeout.Token);
                        return;
                    }
                    finally { enrollment.ReleasePayload(); }
                }
                if (registered is null)
                {
                    var result = "PendingApproval";
                    var prior = store.FindPendingDevice(publicIdentity);
                    try
                    {
                        // Only proven possession can add a request to the administrator's queue.
                        if (store.QueueRegistration(new EnrollmentRequest(publicIdentity, hello.DeviceName!, hello.ClientPublicKey, kemPublicText),
                            ticket.Source, count => AuditQueueEviction(ticket.Source, count)))
                            result = "Disconnected"; // Approved during this pending handshake. Retry with a new challenge.
                        else if (prior?.Name != hello.DeviceName && pendingChanges.TryWrite(out var detail))
                            audit.WriteProven(hello.DeviceName!, publicIdentity, prior is null ? "DeviceRequested" : "DeviceRenamed", ticket.Source, detail: detail);
                    }
                    catch (RemoteException ex) { result = ex.Code; }
                    catch (UnauthorizedAccessException)
                    {
                        result = store.FindPendingDevice(publicIdentity)?.Rejected == true ? "DeviceRejected" : "ConfigurationError";
                    }
                    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException) { result = "ConfigurationError"; }
                    if (result != "PendingApproval" && pendingChanges.TryWrite(out var failureDetail))
                        audit.WriteProven(hello.DeviceName!, publicIdentity, "Enrollment", ticket.Source, result, failureDetail);
                    await transport.SendAsync(RpcResponse.Fail(result), timeout.Token);
                    return;
                }
                var device = registered!;
                var deviceId = device.Id;
                if (!device.Enabled)
                {
                    if (pendingChanges.TryWrite(out var detail))
                        audit.Write(device, "Authenticate", ticket.Source, "DeviceBlocked", detail);
                    await transport.SendAsync(RpcResponse.Fail("DeviceBlocked"), timeout.Token);
                    return;
                }
                if (registration && device.Name != hello.DeviceName)
                    store.UpdateAuthenticatedDeviceName(device, hello.DeviceName!);
                // Attach counters under the enrollment lock so a concurrent forget cannot recreate an old record.
                Device readyIdentity;
                ServerTransfers.Counters? counters;
                IDisposable membership;
                try
                {
                    (readyIdentity, counters, membership) = store.Read(_ =>
                    {
                        var current = store.Identity(deviceId);
                        if (!current.HasSameIdentity(device))
                            throw new UnauthorizedAccessException();
                        timeout.Token.ThrowIfCancellationRequested();
                        return (current, transfers?.ForDevice(current), store.Sessions.Commit(current, transport, ticket));
                    });
                }
                catch (RemoteException ex) when (ex.Code is "GenerationChanged" or "ServerBusy")
                {
                    if (ex.Code == "ServerBusy") AuditAdmissionFailure(ticket.Source, "EstablishedLimit", device);
                    await transport.SendAsync(RpcResponse.Fail(ex.Code), timeout.Token);
                    return;
                }
                using var authorized = membership;
                transport.DemandActive();
                if (readyIdentity.Name != device.Name)
                    audit.Write(readyIdentity, "DeviceRenamed", ticket.Source, detail: $"Previous name {device.Name}");
                transport.SupportsCompression = hello.BinaryPayloads;
                await transport.SendAsync(new RpcResponse
                {
                    SupportsCompression = transport.SupportsCompression,
                    SupportsReadOptions = hello.BinaryPayloads,
                    SupportsExtendedReadHash = hello.BinaryPayloads,
                    SupportsSessionResume = hello.BinaryPayloads,
                    SupportsNetworkServices = hello.BinaryPayloads,
                    SupportsFileRoots = true,
                    SupportsRelayResume = hello.BinaryPayloads,
                    SupportsVpnDatagrams = hello.BinaryPayloads && tunnel == null,
                    ClientUpdateVersion = hello.BinaryPayloads ? Updates.Value?.Version.ToString() : null,
                    Win10ClientUpdateVersion = hello.BinaryPayloads ? Win10Updates.Value?.Version.ToString() : null,
                    AndroidUpdateBuild = hello.BinaryPayloads ? AndroidUpdates.Value?.AndroidBuild : null,
                    DeviceName = readyIdentity.Name,
                    UserName = registration ? null : readyIdentity.Name
                }, timeout.Token);
                provenDevice = readyIdentity;
                authenticated = true;
                audit.WriteFrequent(readyIdentity, offer.Intent switch
                {
                    GenerationIntent.Create => "CryptoGenerationCreated",
                    GenerationIntent.Replace => "CryptoGenerationReplaced",
                    _ => "CryptoTransportAttached"
                }, $"{offer.Id:N}/{fingerprint[..16]}", detail: $"Peer {remoteEndpoint}" + (offer.Intent == GenerationIntent.Replace ? " · CryptoRenewalSucceeded" : ""));
                if (hello.BinaryPayloads)
                {
                    pipelineOwnsSession = true;
                    await ServePipelinedAsync(transport, session, deviceId, readyIdentity, counters, ticket, stoppingToken,
                        (IPEndPoint)client.Client.LocalEndPoint!, remoteEndpoint.Address, tunnel != null);
                    return;
                }
                while (!stoppingToken.IsCancellationRequested)
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(90));
                    var request = await transport.ReceiveAsync<RpcRequest>(timeout.Token);
                    var result = ExecuteFileRequest(transport, session, readyIdentity, request, counters);
                    await transport.SendAsync(result, timeout.Token);
                    counters?.ReadSent(result);
                    try
                    {
                        var current = store.Identity(deviceId);
                        if (!current.HasSameIdentity(device))
                            break;
                    }
                    catch (UnauthorizedAccessException) { break; }
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException or
                CryptographicException or UnauthorizedAccessException or System.Text.Json.JsonException or ArgumentException or FormatException)
            {
                logger.LogDebug("File session ended: {Reason}", ex.GetType().Name);
                if (!authenticated && !stoppingToken.IsCancellationRequested)
                    AuditAuthenticationFailure(remoteEndpoint);
            }
            catch (PlatformNotSupportedException ex) { logger.LogError("Hybrid key establishment is unavailable: {Reason}", ex.Message); }
            catch (Exception ex) { logger.LogError(ex, "File session failed"); }
            finally
            {
                if (!pipelineOwnsSession) files.ReleaseSession(session);
                if (authenticated && observed is not null)
                {
                    var cause = observed.RetirementReason;
                    audit.WriteFrequent(provenDevice!, cause switch
                    {
                        "Expired" => "CryptoTransportExpired",
                        "Closed" => "Disconnect",
                        _ => "CryptoTransportRevoked"
                    }, $"{observed.Offer.Id:N}/{observed.Fingerprint[..16]}", detail: cause);
                }
                else if (provenDevice is not null && observed?.Offer.Intent == GenerationIntent.Replace)
                    audit.Write(provenDevice, "CryptoRenewalFailed", observed.Offer.Id.ToString("N"), "Failed");
            }
        }
    }
    private RpcResponse ExecuteFileRequest(SecureTransport transport, Guid session, Device device, RpcRequest request,
        ServerTransfers.Counters? counters, OperationReceipts? receipts = null)
    {
        try
        {
            transport.DemandActive();
            request.Validate();
            if (request.Operation.StartsWith("Drop", StringComparison.Ordinal))
            {
                if (!transport.BinaryPayloads) throw new RemoteException("Unsupported");
                var result = drops.Execute(device, request);
                if (request.Operation == "DropPut" && !result.More && !result.Existed) counters?.AddWrite(request.DataCount);
                return result;
            }
            if (request.BrotliLength != 0 && !transport.SupportsCompression)
                throw new ArgumentException("File compression was not negotiated.");
            if (request.Update is { } update)
            {
                if (!transport.BinaryPayloads || !store.Identity(device.Id).HasSameIdentity(device))
                    throw new UnauthorizedAccessException();
                var (bundle, activity) = update.Target switch
                {
                    UpdateTarget.Windows11 => (Updates, "ClientUpdate"),
                    UpdateTarget.Windows10 => (Win10Updates, "Win10ClientUpdate"),
                    UpdateTarget.Android => (AndroidUpdates, "AndroidUpdate"),
                    _ => throw new RemoteException("Unsupported")
                };
                var source = bundle.Value ?? throw new RemoteException("Unsupported");
                if (!update.Read) audit.WriteFrequent(device, activity, source.Version.ToString());
                return source.Read(request);
            }
            if (request.Operation == "ListNetworkServices")
                return new RpcResponse
                {
                    NetworkServices = store.ListNetworkServices(device),
                    PublishedRoots = store.PublishedFileRoots(device),
                    Children = Federation.Discover(device),
                    VpnVersion = request.VpnVersion == VpnDhcp.Version ? VpnDhcp.Version : 0,
                    Vpns = request.VpnVersion == VpnDhcp.Version ? store.VisibleVpns(device) : null,
                    RasterPrintVersion = PrinterProtocol.Version,
                    Printers = request.RasterPrintVersion == PrinterProtocol.Version ? printJobs.ListPrinters(device) : null
                };
            var response = files.Execute(session, device.Id, request, device, receipts, counters, transport);
            if (request.Operation == "List" && request.BasicDirectoryInfo && response.Entries is { } entries)
                return response with { Entries = null, Items = entries.ConvertAll(DirectoryItem.FromEntry) };
            return response;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            var code = FileService.ErrorCode(ex);
            var detail = ex switch
            {
                FileAccessDenial or FileSharingConflict => ex.Message,
                RemoteException { Code: "Unsupported" } when request.Operation is "Open" or "Attributes" =>
                    $"Requested file attributes: {request.Attributes} (0x{(uint)request.Attributes:X8}).",
                IOException when code == "SharingViolation" => "Windows reported a sharing or lock conflict on the backing storage.",
                _ => null
            };
            audit.Write(device, request.Operation, request.Path, code, detail);
            return RpcResponse.Fail(code);
        }
    }

    private async Task ServePipelinedAsync(SecureTransport transport, Guid session, Guid deviceId, Device device,
        ServerTransfers.Counters? counters, ConnectionAdmission.Ticket admission, CancellationToken stoppingToken,
        IPEndPoint local, IPAddress remoteAddress, bool relayed)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, transport.Retired);
        var owner = new FileSessionLeases.Owner(lifetime, transport);
        FileSessionLeases.Lease? lease = null;
        using var window = new SemaphoreSlim(16, 16);
        var work = new List<Task>();
        var reads = new List<Task>();
        Task barrier = Task.CompletedTask;
        long previousId = 0;
        try
        {
            while (!lifetime.IsCancellationRequested)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                idle.CancelAfter(TimeSpan.FromSeconds(90));
                var request = await transport.ReceiveAsync<RpcRequest>(idle.Token);
                var dispatch = false;
                try
                {
                    transport.DemandActive();
                    if (request.RequestId <= previousId)
                        throw new InvalidDataException("Invalid RPC request sequence.");
                    var first = previousId == 0;
                    previousId = request.RequestId;
                    if (first && request.Operation is "OpenPublisher" or "AttachPublisher")
                    {
                        transport.Kind = "Publisher";
                        await store.Publishers.ServeAsync(store, device, transport, request, lifetime.Token, admission);
                        return;
                    }
                    if (first && request.Operation == "OpenFederation")
                    {
                        if (relayed || request.Data != null || !admission.TryStartRelay(deviceId))
                            await transport.SendAsync(new RpcResponse { RequestId = request.RequestId, Error = "RelayUnavailable" }, lifetime.Token);
                        else await Federation.RelayAsync(transport, device, request, lifetime.Token);
                        return;
                    }
                    if (first && request.Operation == "OpenVpn")
                    {
                        if (relayed) request = request with { AcceptVpnDatagrams = false };
                        transport.Kind = "VPN";
                        await vpnRouter.ServeAsync(transport, request, device, lifetime.Token, local, remoteAddress);
                        return;
                    }
                    if (first && request.Operation is PrinterProtocol.Operation or "OpenNetworkService")
                    {
                        var print = request.Operation == PrinterProtocol.Operation;
                        transport.Kind = print ? "Printer" : "Relay";
                        // Resumption can only attach to an existing, already charged target socket.
                        var resume = !print && request.RelayVersion == RelayChannel.Version && request.RelayTicket != Guid.Empty;
                        if (!resume && !admission.TryStartRelay(deviceId))
                        {
                            AuditAdmissionFailure(admission.Source, "DeviceRelayLimit", device);
                            await transport.SendAsync(RpcResponse.Fail(print ? "PrinterBusy" : "NetworkServiceBusy")
                                with { RequestId = request.RequestId }, idle.Token);
                        }
                        else if (print) await printJobs.ServeAsync(transport, request, device, lifetime.Token);
                        else if (store.Read(s => s.PeerShares.Any(x => x.Id == request.Handle)))
                            await store.Publishers.RelayAsync(store, device, request, transport, admission, audit, lifetime.Token);
                        else await networkRelays.ServeAsync(transport, request, device, admission, lifetime.Token);
                        return;
                    }
                    if (first && request.Operation == "ResumeSession")
                    {
                        if (request.Data is not null || request.InviteCode is not null)
                            throw new InvalidDataException("Invalid session negotiation.");
                        lease = await leases.AttachAsync(device, request.Handle, owner, idle.Token);
                        session = lease.FileSession;
                        await transport.SendAsync(new RpcResponse { RequestId = request.RequestId, Handle = lease.Ticket }, idle.Token);
                        continue;
                    }
                    if (lease is not null && request.Operation == "EndSession")
                    {
                        if (request.Data is not null || request.InviteCode is not null ||
                            request.Handle != Guid.Empty && request.Handle != lease.Ticket)
                            throw new InvalidDataException("Invalid session close.");
                        await Task.WhenAll(work).WaitAsync(idle.Token);
                        transport.DemandActive();
                        leases.Detach(lease, owner, end: true);
                        await transport.SendAsync(new RpcResponse { RequestId = request.RequestId }, idle.Token);
                        return;
                    }
                    await window.WaitAsync(lifetime.Token);
                    dispatch = true;
                }
                finally
                {
                    // One owner per pooled frame, including a publisher catalog
                    // interrupted during renewal. Dispatched work releases its own.
                    if (!dispatch) request.ReleasePayload();
                }
                var parallel = request.Operation is "Read" or "Stat" or "Security" or "Space" or "Ping";
                var dependencies = parallel || reads.Count == 0 ? barrier : Task.WhenAll(reads.Append(barrier));
                var task = Task.Run(async () =>
                {
                    RpcResponse? response = null;
                    try
                    {
                        await dependencies;
                        lifetime.Token.ThrowIfCancellationRequested();
                        var operation = request.Operation == "Read" ? request with { BorrowReadBuffer = true } : request;
                        response = ExecuteFileRequest(transport, session, device, operation, counters, lease?.Receipts);
                        var compressed = response.Compression && request.FileCompression && request.Operation == "Read" &&
                            response.Data != null ? FilePayload.Compress(response.Data.AsSpan(0, response.DataCount)) : null;
                        try
                        {
                            var reply = compressed == null ? response : response with
                            {
                                BrotliLength = response.DataCount, Data = compressed, BorrowedCount = -1, OwnsData = false
                            };
                            await transport.SendAsync(reply with { RequestId = request.RequestId }, lifetime.Token);
                        }
                        finally { if (compressed != null) CryptographicOperations.ZeroMemory(compressed); }
                        // Update downloads are service traffic, not shared file reads.
                        if (request.Operation is "Read" or "DropRead") counters?.ReadSent(response);
                        var current = store.Identity(deviceId);
                        if (!current.HasSameIdentity(device))
                            lifetime.Cancel();
                    }
                    catch { lifetime.Cancel(); throw; }
                    finally
                    {
                        if (request.Operation == "DropRead" && response?.Data is { } block)
                            CryptographicOperations.ZeroMemory(block);
                        response?.ReleasePayload();
                        request.ReleasePayload();
                        window.Release();
                    }
                });
                work.RemoveAll(item => item.IsCompletedSuccessfully);
                work.Add(task);
                if (parallel)
                {
                    reads.RemoveAll(item => item.IsCompletedSuccessfully);
                    reads.Add(task);
                }
                else
                {
                    barrier = task;
                    reads.Clear();
                }
            }
        }
        finally
        {
            await lifetime.CancelAsync();
            try
            {
                await Task.WhenAll(work);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or UnauthorizedAccessException or ObjectDisposedException)
            {
                logger.LogDebug("Pipelined file session ended: {Reason}", ex.GetType().Name);
            }
            finally
            {
                if (lease is null) files.ReleaseSession(session);
                else leases.Detach(lease, owner, end: stoppingToken.IsCancellationRequested);
            }
        }
    }
    private void AuditAuthenticationFailure(EndPoint endpoint)
    {
        if (authFailures.TryWrite(out var detail))
            audit.WriteUnverified("unverified", "Authenticate", endpoint.ToString() ?? "unknown", "Denied", detail);
    }

    private void AuditAdmissionFailure(string source, string reason, Device? device = null)
    {
        if (!admissionFailures.TryWrite(out var detail)) return;
        if (device is null) audit.WriteFrequent("server", "ConnectionRejected", source, reason, detail);
        else audit.WriteFrequent(device, "ConnectionRejected", source, reason, detail);
    }

    private void AuditQueueEviction(string source, int count)
    {
        if (queueEvictions.TryWrite(out var detail))
            audit.WriteFrequent("server", "EnrollmentReplaced", source, $"Removed {count}", detail);
    }

    // Fixed-size, independent throttles. Never allocate a log bucket per peer.
    private sealed class AuditLimiter
    {
        private long last = Environment.TickCount64 - 1000;
        private int suppressed;

        internal bool TryWrite(out string? detail)
        {
            detail = null;
            var now = Environment.TickCount64;
            var previous = Interlocked.Read(ref last);
            if (now - previous < 1000 || Interlocked.CompareExchange(ref last, now, previous) != previous)
            {
                Interlocked.Increment(ref suppressed);
                return false;
            }
            var count = Interlocked.Exchange(ref suppressed, 0);
            if (count > 0) detail = $"{count} similar events suppressed";
            return true;
        }
    }
}
