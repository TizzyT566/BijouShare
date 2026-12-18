# BijouShare v7 implementation record

For a client implementation, start with the [client protocol and security guide](client-protocol.md). This record covers the design decisions, verification and benchmarks behind v7.

## Analysis and plan (phases 1–2)

Baseline 6d94276. Shared/AuthenticatedClient and Server/FileServer exchange ClientHello, ServerHello and ClientKeyExchange. Shared/Security authenticates the encoded transcript with distinct server and client proofs. The five inputs are persistent and ephemeral P-256 agreements, encapsulations to both persistent ML-KEM keys and an encapsulation to the client's ephemeral ML-KEM key. The public identity remains SHA3-256 of the two persistent public encodings. The old transport had independent 64-bit sequences and four-byte nonce prefixes, but neither age/volume budgets nor a device-wide fence. The 12-byte nonce is also GCM associated data.

Dependency map and work order

1. Shared/Models → Security → Transport → AuthenticatedClient. Bind renewal capability and server offer into both proofs. Use a separate diagnostic KDF purpose. Enforce independent directional budgets and an idle timer before enabling renewal.
2. StateStore → CryptoSessionRegistry ← FileServer. Only publish after possession proofs, enrollment and a fresh enabled-identity check. Serialize state → registry, publish one atomic retirement fence, never call state or application code under the registry lock. Use per-direction crypto locks independent of socket waits.
3. RemoteConnection → RpcClientSession → FileSessionLeases → FileService → OperationReceipts. Renew under the existing connect gate. Keep logical tickets, handle epochs and receipts separate. Recheck authorization after queues. Drain admitted work before resumption.
4. NetworkServiceListener / PrinterListener → independently authenticated sockets → NetworkRelayServer / PrinterJobServer. Resume negotiated TCP streams from acknowledged deliveries. Stop ambiguous legacy streams and never replay an uncertain print commit.
5. Exercise vectors, boundaries, races and application recovery. Compare packaged baseline and updated binaries. Review protocol, ownership, concurrency and side effects, then record measurements and limitations here.

Invariants throughout: no unauthenticated revocation, no downgrade, no old-key grace, no credential derived from a diagnostic ID, no reliance on cancellation alone, no rollback promise for committed external actions.

## Protocol and ownership (phases 3–6)

**Upgrade both endpoints when moving from v6.** Versions 2.3.x through 2.11.1 use v7 for files and network services. There is no v6 fallback. Profiles, device approvals, WAD links and persistent private keys stay valid. Version 2.4.0 adds optional enrollment policy and pending source fields to server state. Server restart discards all generations and in-memory file leases.

### Authenticated negotiation

1. The client checks its key pair against its full persistent ID. ClientHello includes AllowGenerationRenewal. Only named device connections offer renewal. Dedicated relay and printer handshakes do not.
2. ServerHello includes Generation with Intent, Previous, Id, RemainingMs and Policy. Create uses an empty predecessor and a fresh GUID. Attach repeats the active ID and advertises only the remaining lifetime. Replace names the old and fresh IDs. Only a renewal-capable hello inside the server's renewal window can receive Replace. Any approved role can start a generation if none remains live. Proposals are read-only. This lets independent processes discover the same generation without sharing secrets. An observer with public device information could learn that a generation exists.
3. Transcript T is SHA3-256 over Wire.Encode of the ordered object containing protocol = BijouShare-v7, client, server and exchange. The hybrid secret remains SHA3-256(SHA3-256(staticEC || ephemeralEC) || SHA3-256(clientStaticKEM || serverStaticKEM || ephemeralKEM)). Each input is 32 bytes. Both peers verify fresh, role-specific proofs.
4. Each KDF output is SHA3-256(BE32(1) || secret || ASCII("BijouShare-v7/key-schedule/") || purpose || T). Purposes are "client proof", "server proof", "client traffic key", "server traffic key", "nonce prefixes" and "session fingerprint". The first eight bytes of the nonce output give two four-byte prefixes. Each side derives the 256-bit diagnostic ID as lowercase hex. It has no authority and requires no wire field. Temporary secret and traffic buffers are cleared, and ephemeral keys and retired AES objects are disposed. The runtime, native provider, paging and crash dumps preclude guaranteed erasure of every copy.
5. After client proof verification and any encrypted invite exchange, the server rechecks enabled enrollment and identity, including EnrollmentId, under the state lock. It commits the exact proposal, then sends encrypted Ready. Pending, blocked or failed attempts cannot replace an active generation. A stale proposal gets an encrypted GenerationChanged rejection if still writable. The client can repeat the entire handshake on a fresh socket twice with jitter before issuing an application request. A missing or modified offer fails validation or confirmation.

The deterministic vector in Shared/HybridSelfTests.cs splits byte values 00 through bf into six consecutive 32-byte inputs in the above secret order, followed by T. The expected session fingerprint is 7d0427529054e53bed4a708d08766474b6f98aad859267cba4dca932352264c5. The test also fixes the combiner, server proof, traffic keys and prefixes, checks both role proofs and tests transcript mutations.

### Authorization and concurrency

The registry indexes one generation per enrolled device GUID and verifies the full identity and enrollment incarnation. A generation has a deadline, an atomic fence and references to its current transports. No blacklist or extra secret store exists. An expired entry is invisible to diagnostics and ineligible for admission. It is replaced on creation or removed on enrollment invalidation. The map is bounded by enrollments and sockets are subject to MaxConnections. Random GUIDs avoid counter wrap and reuse across restarts.

- Registration linearizes at insertion under the registry lock. Replacement compares the predecessor and atomically fences it before publishing the successor under that same lock. Concurrent losers must authenticate again. Late cleanup only removes a member from its original set. State updates reconcile enrollment after durable validation and before publishing new state. Shutdown prohibits further commits.
- The registry lock is absent from the data path. Admission requires all monotonic checks to pass after queued dependencies and file/state locks, at lease takeover, at each forwarded segment or datagram and before print commitment. An operation already admitted when revocation occurs may finish. Fencing precedes asynchronous cancellation and socket teardown.
- Send and receive gates serialize each direction independently. Short locks protect AES against concurrent disposal. No socket wait is inside a crypto lock. State → registry locking never calls into the lease manager. Lease ownership is checked again after waiting for the predecessor to drain. Crypto cancellation detaches the lease. EndSession, enrollment invalidation and server shutdown have separate termination paths.
- RemoteConnection stops new callers on the retiring connection, drains active requests, and serializes fresh authentication and ResumeSession under its connect gate. Idle connections schedule a renewal probe. Retries retain caller deadlines and bounded backoff. The logical handle epoch changes only when the lease changes. A ticket requires independent device authentication. A lost mutation reply prompts a receipt query on the original lease. Existing late-execution restrictions remain in force. Missing evidence can produce OutcomeUnknown. Detached leases keep their time and capacity limits, including eight detached leases per device.

### Policy and diagnostics

Set Server.Crypto in the server's appsettings.json or use environment variables such as Server__Crypto__MaxAgeSeconds, then restart the service. Startup and peer validation reject out-of-range limits.

| Setting | Default | Accepted | Scope |
| --- | ---: | ---: | --- |
| MaxAgeSeconds | 60 | 5–3600 | Generation and each transport |
| MaxBytes | 1073741824 | 4194304–1073741824 | Encoded plaintext bytes per direction, including RPC metadata |
| MaxFrames | 1048576 | 64–1048576 | AEAD invocations per direction |
| RenewalPercent | 70 | 50–90 | Proactive age threshold for file connections |

The client's age budget starts before sending the hello. The server separately enforces its clock and clamps attachments to the generation deadline. An idle timer closes sockets. Admission checks elapsed time even if timer dispatch is late. Byte and frame renewal starts at 80% or earlier to leave space for a maximum frame and 16 RPCs respectively. Under high concurrency or tight budgets the hard stop can still win. A usage-triggered handshake before the age window replaces the file transport through lease takeover without retiring unrelated connections. Generation replacement fences every member. Renewal failure never adds grace.

For TCP records the 96-bit GCM nonce consists of the directional prefix and a big-endian 64-bit sequence starting at zero. It is also 12 bytes of associated data. Each record has a 128-bit tag and is bounded by 2 MiB including that tag. Length checks use subtraction before invoking AES. No key can approach counter wrap. Reaching the exact ceiling seals admission even if the final write blocks. The final authenticated record can finish, but the server cannot start a new application operation once sealed. One failed tag retires the transport.

At most 2^26 plaintext blocks plus at most 2^20 partial-block rounding costs, 2^20 AAD blocks and 2^20 length blocks give an upper bound of 70,254,592 GHASH blocks per directional TCP key. These are conservative engineering ceilings, not a formal security bound. Aggregate risk accumulates across keys, records and failed attempts. See [NIST SP 800-38D, sections 5 and 8 and Appendix B](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) for GCM inputs, IV uniqueness and authentication considerations.

Authenticated administrators can GET /api/crypto-sessions to see public device identity, generation, remaining milliseconds and current file, relay, VPN or printer transports, with 16 hex digits of the session fingerprint, age, directional counters and renewal status. Activity records generation creation, attachment, replacement with a renewal success detail, expiration, revocation, disconnects and failed authenticated replacement attempts. Earlier failures use rate-limited authentication auditing. Routine events use the bounded audit writer.

### Optional VPN datagrams

Starting with 2.10.0, an authenticated VPN attachment can negotiate [encrypted UDP for unicast game packets](client-protocol.md#optional-vpn-game-datagrams). Separate directional AES-256-GCM keys bind the hybrid handshake to the VPN share and a fresh route ID. Each direction uses an independent counter, a 24-byte authenticated header and a 128-packet replay window. The server checks the source address, validates return reachability and applies the same lease and access rules on both paths.

Each encrypted or authenticated datagram consumes the parent connection's byte and frame allowance, including reachability probes. A failed verification never advances the window or counts as delivered traffic. The receiver stops verifying that UDP key after 32 failed tags. The TCP connection remains available. UDP keys and route IDs expire with the parent transport, and reattachment negotiates a new path. The server can read the inner packets while routing them.

### Continuity limits and threat model

An attacker with a live directional key and the required transport state can read or forge that direction until the cutoff. Recorded ciphertext under stolen keys can remain readable. Fresh five-secret authentication restores confidentiality for subsequent traffic if endpoint access has ended, persistent identity keys remain safe and randomness is sound. Server admission stops immediately on revocation. A separate client process cannot instantly learn of a server fence if an attacker suppresses disconnects and forges responses. Its independent local deadline still applies. Continuous endpoint compromise, compromised persistent keys, denial of service and malicious state written before revocation are outside this recovery guarantee. Revoke and replace compromised persistent identities. No formal post-compromise security claim is made.

Starting with 2.9.0, both peers can negotiate relay resumption. Each generation change still fences every old encrypted transport. The local application socket and the server's target socket survive a brief detach. A fresh handshake proves the same identity, then an opaque ticket and cumulative delivery counters bind the new transport to the original relay. The server enforces one owner, the original endpoint, current access, a 12-second detached timeout and the existing resource limits. The client retries for up to nine seconds. A server restart loses these in-memory leases.

TCP retains at most 64 unacknowledged records per direction and only retransmits records above the peer's committed count. The receiver advances that count after a complete socket write or half-close. UDP associations keep their address and port without retransmitting uncertain datagrams. A legacy relay still terminates when its generation changes. See the [relay protocol](client-protocol.md#tcp-and-udp) for wire details.

From 2.6.0, printer discovery requires both sides to advertise raster version 2. Authorized printers include a verified default and up to 128 supported horizontal and vertical DPI pairs. The first print RPC is `OpenRasterPrintJobV2`. The manifest starts with `BSBGRX02`, followed by the page count, job DPI X and Y, and each page’s width and height as little-endian 32-bit integers. The server validates the DPI pair against the queue, checks the declared byte total against the bounded dimensions, and checks the effective Windows driver DPI again before starting the document. Only top-down BGRX32 bytes in 64 KiB frames (with a final short frame if necessary) and an empty commit marker are accepted. The server constructs all GDI metadata itself. Version 1 raster uploads and old PDF upload operations fail.

Print uploads can retry before commitment. Jobs that cannot fit the byte/frame limits fail explicitly. A write-through committing marker precedes the only message permitting submission. Lost final acknowledgements leave an unknown result for manual inspection, never an automatic reprint. Cancellation after the driver starts cannot guarantee that no paper was produced. Very slow uploads can repeatedly hit the time limit.

## Verification and review (phases 7–9)

Release build on Windows x64 succeeded with zero warnings and zero errors. Both self-contained installer payloads ran with --self-test. The client emitted 381 PASS lines and the server 588. The shared protocol (55) and hybrid (49) checks run in both suites, so these are per-executable counts and overlap. The package verifier checked 381 client files and 387 server files, service and tray configuration, completion messages, upgrade families and unattended options. Both output EXEs matched independent SHA3-256 checks of the generated manifest. No installation or production account change was performed.

Security regressions cover peer agreement, changed KDF domains, downgrade and changed offers, invalid possession proofs, previous-key ciphertext, bad tags and replay. Clock and concurrency tests cover exact time, bounded usage, blocked final writes, idle timer teardown, racing replacements, stale attachment and cleanup, queued mutation rejection, removal and shutdown. Loopback tests cover primary and subordinate coexistence, live generation replacement, lease/handle and receipt continuity, independent server expiration and relay teardown. The client peer fixture forces proactive renewal on a live connection. Printer tests use a test sink and cancel before and after submission. Existing enrollment, access-control, setup, wake, file, relay and printer suites ran as well.

The independent protocol/lifecycle and application/concurrency reviews led to sealing admission before a stalled final write, counting handshake time on clients, bounding retries for competing proposals, draining active calls before planned takeover, rejecting oversized print jobs, and requesting TCP resets on abnormal termination. Re-enrollment and revocation tests now require immediate loss of the old transport. A preliminary suite failed because it expected an AccessDenied response over a socket that had already been revoked. All final suites passed.

### Performance results

Windows Release builds on the same host, encrypted loopback TCP, generated files, warm OS cache. The comparison used an isolated archive of 6d94276 (v6) with equivalent timing and relay instrumentation and v7 development builds. The measurements preceded the last audit formatting, timer cleanup and low-budget headroom adjustments. No installed service or private share was used. Run the server executable with --benchmark --benchmark-output artifacts/benchmarks/report.json to reproduce v7. The measurements below use medians of three runs per version, using the final three extended runs for v7. The initial three v7 runs had a lower median sequential read rate of 192.52 MiB/s and a higher parallel rate of 303.34 MiB/s. Treat differences as observations on this host.

| Measurement | v6 | v7 |
| --- | ---: | ---: |
| First handshake including cold runtime work | 139.99 ms | 148.25 ms |
| Eight concurrent handshakes and pings, batch | 81.35 ms | 75.32 ms |
| Sequential 64 MiB write | 301.73 MiB/s | 263.93 MiB/s |
| Sequential 64 MiB read | 200.06 MiB/s | 219.89 MiB/s |
| 64 MiB read, 16 outstanding | 250.82 MiB/s | 270.62 MiB/s |
| 1,000 random 4 KiB reads | 349.44 ms | 352.18 ms |
| 2,048 entries with 60 ms delay per listing RPC | 81.38 ms | 84.51 ms |
| 128 MiB one-way TCP relay with byte checks | 222.13 MiB/s | 217.59 MiB/s |
| Process CPU time / wall time over common timed workloads | 1.64 cores | 1.77 cores |
| Process working set after parallel read | 341.33 MiB | 368.21 MiB |

Both peers run in the benchmark process. Memory includes the fixture buffers and runtime. CPU uses process time summed over the common timed operations, excluding the initial handshake. Sequential writes were about 12.5% slower in this sample, with ranges of 263–303 versus 254–281 MiB/s. These short runs do not isolate a cause. Retest writes and memory on representative storage before drawing production capacity conclusions.

The renewal test advanced the isolated server's monotonic clock to each threshold. The cryptography, TCP, resumption and ping used real elapsed time. Each row reports the median of three 12-attempt means. Interruption is measured from starting a new handshake through the first successful resumed ping, without waiting on a busy application drain.

| Threshold | Handshake | Through ping |
| --- | ---: | ---: |
| 50% | 30.26 ms | 31.56 ms |
| 70% | 28.26 ms | 29.30 ms |
| 90% | 28.14 ms | 28.80 ms |

70% leaves 18 seconds for draining, jitter and retries with a 60-second lifetime. The later threshold leaves only six seconds with little measured difference in handshake latency. The bound admission microbenchmark used a million checks per run and measured 59–139 ns per check across the three threshold medians. An uncontended registry lookup plus attachment proposal took 197–261 ns. These microbenchmarks include runtime warmup variation. A separate 256 MiB transfer read a 64 MiB fixture four times, compared every byte, and kept one open handle across 20 authenticated transports with a 16 MiB directional limit. Median throughput was 177.43 MiB/s.

### 2.10.0 VPN game latency

The server's `--benchmark` runs two authenticated VPN members through the real router on Windows loopback. Each round trip sends a 128-byte IPv4 game packet and a 128-byte reply. The same sessions run TCP first, then UDP after return-path confirmation. Each row gives the median of three runs of 1,000 timed round trips after warmup.

| Transport | Median | 95th percentile | 99th percentile |
| --- | ---: | ---: | ---: |
| Encrypted TCP | 0.359 ms | 0.546 ms | 0.647 ms |
| Encrypted UDP | 0.364 ms | 0.540 ms | 0.610 ms |

The median difference was smaller than run-to-run variation. UDP permits delivery of newer updates while an older packet is missing. This test excludes Wintun, WAN transit and induced packet loss. It measures the encrypted router path on one machine and cannot predict in-game ping.

### 2.9.1 file transfer checks

The binary RPC session hands authenticated read payloads to their matching callers. Each caller copies its slice into the drive buffer and clears the pooled frame before releasing the request slot. The shared receive loop can decrypt the next response during that work. Archive read-ahead still owns its cached bytes.

Three alternating runs of each published Windows x64 build used the same PC, warm file cache and encrypted loopback TCP. Each run checked file contents. Values are medians. Allocations include both endpoints in the benchmark process and exclude the preallocated destination for the 64 MiB tests.

| Read workload | 2.9.0 MiB/s | 2.9.1 MiB/s | 2.9.0 allocated MiB | 2.9.1 allocated MiB |
| --- | ---: | ---: | ---: | ---: |
| 64 MiB sequential | 217.6 | 249.6 | 67.4 | 3.4 |
| 64 MiB with 16 requests outstanding | 310.0 | 417.1 | 96.7 | 38.8 |
| 256 MiB across renewals with a 16 MiB budget | 174.7 | 183.6 | 261.8 | 4.9 |

Parallel read rates varied from 256 to 380 MiB/s on 2.9.0 and 270 to 430 MiB/s on 2.9.1. Small random reads were essentially flat. These measurements exclude Dokan, physical network latency and storage cache misses.

### 2.9.0 streaming checks

On the same Windows PC, the 2.8.4 relay reset a synthetic interleaved RTSP stream on the first forced generation replacement. With 2.9.0 a 130-second stream kept the original application and target sockets across three replacements at the default policy. The test compared TCP payloads byte for byte and checked the UDP source port. A separate 512 MiB transfer with a 64 MiB directional budget survived eight encrypted transport expirations.

With the normal byte budget, three 512 MiB loopback transfers per build gave median throughput of 1.94 Gbit/s on 2.8.4 and 2.30 Gbit/s on 2.9.0. Managed allocations in the client and test application process during the transfer fell from about 515 MiB to 2.5 MiB. The server ran in a separate process. Measurements exclude setup and are specific to this host. They do not predict the bitrate of a camera, Wi-Fi performance or the delay of a new handshake across the internet.

Physical cameras, real WAN loss during renewal, sleep and wake on a mounted Dokan drive, live installer upgrades, physical printers and an external cryptographic audit remain outside these tests.

### Change inventory

- Shared adds CryptoSessionPolicy.cs and TransportLimitSelfTests.cs. Models, Security, Transport, AuthenticatedClient, RpcClientSession, HybridSelfTests and ProtocolSelfTests implement and exercise the wire and lifecycle changes.
- BijouShare.Server adds CryptoSessionRegistry.cs and CryptoSessionSelfTests.cs. State, appsettings.json, AdminApi, AuditLog, FileServer, FileService, FileSessionLeases, NetworkRelayServer, PrinterJobServer, PerformanceBenchmarks and the hybrid network, invite, network relay, printer transport and server self-tests integrate them.
- BijouShare.Client updates RemoteConnection, NetworkServiceListener, PrinterListener and ClientSelfTests. Directory.Build.props synchronizes both versions. README.md links here.

## 2.3.1 write performance follow-up

No renewal occurred during the short write workload that showed a 12.5% drop. To check sustained writes, a separate harness used a fresh TCP connection and lease per trial, increasing mutation IDs, one handle, ordered acknowledgements and byte verification against the backing file after every pass. Each build ran three times in rotating order on the same Windows host. Each run wrote 64 MiB to warm up, overwrote the file eight times in 1 MiB requests, then used 64 KiB requests for a final pass. Validation time is excluded. The table shows medians across the three runs, using the median of the eight warm passes in each run.

| Throughput in MiB/s | 2.2.1 (v6) | 2.3.0 (v7) | Optimized v7 |
| --- | ---: | ---: | ---: |
| First 64 MiB with receipts | 302.7 | 299.4 | 339.5 |
| Repeated 1 MiB writes | 317.4 | 302.0 | 358.0 |
| Repeated 64 KiB writes | 120.0 | 120.3 | 123.9 |

The optimized build ran about 18.6% faster than 2.3.0 for warmed 1 MiB writes. Its three run medians were 358.0, 336.7 and 360.7 MiB/s. The smaller request difference was about 3%. The longer test found a smaller gap between v6 and unoptimized v7 than the original short sample. It does not establish that the generation checks caused the original difference.

The transport encrypts the private binary staging buffer in place and decrypts into the receive buffer. The tag and length prefix remain outside the body. No caller-owned file array is overwritten. Successful encryption replaces plaintext with ciphertext. On failure and on release of authenticated requests, the entire used plaintext span including metadata is wiped before returning the buffer to the pool. Previously a 1 MiB write plus metadata used a 2 MiB pool bucket and cleared the unused tail on both sides. Windows supports equal input/output addresses for [encryption](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptencrypt) and [decryption](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptdecrypt). The protocol tests independently decrypt the records into separate buffers. The server skips unnecessary task joins and request copies while preserving ordering, permission checks, receipts, explicit flushes and all cryptographic budgets.

From 2.4.0, the isolated benchmark allows eight simultaneous handshakes from loopback to preserve its eight-way measurement. The production default remains four per address.

The built-in --benchmark now includes write-warmup, write-steady-1 through write-steady-8 and write-64KiB-chunks. This integrated version changes a byte in each chunk for each pass to detect skipped overwrites. These timings cover encrypted RPC and the backing filesystem. They exclude Dokan, Explorer, a physical network and forced disk flushes. Faster local throughput does not predict the same percentage improvement over a bandwidth-limited or high-latency link.

The final 2.3.1 Release build passed the integrated benchmark, including the 256 MiB read over 20 authenticated transports. A single integrated run recorded 297.4 MiB/s in the original short sequential write test and 334.1 MiB/s across the eight steady passes (median). The published executables emitted 384 client and 591 server PASS lines, including shared checks. Both MSI payloads and installer SHA3-256 checksums verified. No live installation was performed.
