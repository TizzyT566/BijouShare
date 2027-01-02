# BijouShare client protocol and security guide

**Target: BijouShare 3.1.18 · wire version 7 · raster print version 2 · VPN version 1.** This guide describes how to implement a client against the server in this repository. The protocol runs over TCP with optional encrypted UDP for VPN game traffic. File access, network services, printing, VPNs, Data Drop and publishing use the same device identity, server pin, handshake and encrypted record layer.

For the smallest useful client, implement these steps in order.

1. [Import a trusted link](#onboarding-and-local-state) and create a persistent identity for the local user.
2. [Authenticate both sides](#hybrid-authentication-and-encrypted-records). Reproduce the [test vectors](#interoperability-checks) before troubleshooting a live server.
3. [Complete enrollment and check readiness](#enrollment-and-session-lifecycle). A valid proof alone grants no access.
4. [Encode binary RPCs](#rpc-plaintext-and-dispatch) and run the [minimal file read](#minimal-file-read) one request at a time.
5. Implement [renewal](#renewal-and-reconnection), [lost reply recovery](#lost-replies-and-mutations) and [file authorization](#file-namespace-authorization-and-operations) before enabling writes.
6. Add [network services and printing](#network-services-and-shared-printers) or [VPNs](#vpn-shares) only if the client can enforce their local security requirements. Run the [conformance checks](#conformance-checks) for every feature exposed.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as BijouShare file service
    C->>S: ClientHello
    S->>C: ServerHello with generation offer
    Note over C: Validate keys and full server pin
    C->>S: ClientKeyExchange
    S->>C: ServerProof
    Note over C: Verify transcript and server proof
    C->>S: ClientProof
    Note over C,S: All subsequent records use AES-256-GCM
    opt ClientHello requested invite enrollment
        C->>S: Enroll with invite code
    end
    S->>C: Ready or error
    Note over C,S: Stop on error. Choose one role per successful socket.
    alt Resumable files
        C->>S: ResumeSession, then file RPCs
    else Catalog only
        C->>S: ListNetworkServices
    else Dedicated network socket
        C->>S: OpenNetworkService, then relay after acceptance
    else Dedicated VPN socket
        C->>S: OpenVpn, then RequestVpnLease, then IP packets after ACK
    else Dedicated print socket
        C->>S: OpenRasterPrintJobV2, then staged upload and commit
    end
```

“Ready” is the name used here for the first encrypted response. There is no `Ready` operation. Use UTF-8 without a BOM, camelCase JSON properties, a maximum JSON depth of 32 and the exact enum names shown below. Each JSON Lines example shows independent objects. Newlines in the documentation never delimit packets. Multibyte lengths in the **outer** framing are big-endian. Lengths in the **inner** binary RPC and print manifest are little-endian.

## Onboarding and local state

WAD stands for **Web Attached Data**. Accept these two forms from a trusted administrator.

```text
wad://host:port/full-server-fingerprint
wad://host:port/full-server-fingerprint#invite-code
```

- Match the scheme case-insensitively. Require a valid DNS name, IPv4 address or bracketed IPv6 literal. Normalize internationalized DNS names for connection. Require an explicit decimal port of 1–5 digits in 1–65535. Limit the full input to 2,048 UTF-16 code units. Reject user info, query parameters, whitespace, backslashes, extra path segments and trailing slashes.
- Require exactly 64 lowercase hexadecimal fingerprint characters. The optional fragment is exactly 32 characters matching `[A-Za-z0-9_-]{32}`, the unpadded Base64url encoding of 24 random bytes. Send the original case-sensitive text without `#` only in the encrypted enrollment request. Never include it in logs, telemetry or a displayed endpoint.
- Treat external links as untrusted input. Before DNS resolution or connection, show the host, port, complete fingerprint, target drive if applicable and whether an invite is present. Require explicit confirmation of that exact link. A changed invite invalidates earlier confirmation even if every visible field matches. The Windows client holds at most eight such links in memory for ten minutes, discarding the oldest when full. Pasting a link and pressing **Connect** is an explicit action.
- Verify the fingerprint through a trusted channel. Anyone who can replace the entire link can substitute another server and pin. Store the expected full fingerprint before connecting. Check it on **every** connection, even after a DNS, address, port or server name change. Never let a new link silently replace an existing pin. A mismatched identity requires a deliberate new trust decision.
- Keep keys, pins, per-user grants, queued jobs and any pending invite private to the local account. The Windows client uses `%USERPROFILE%\.bijoushare`, restricted file access and current-user DPAPI for secrets, including the P-256 PKCS#8 private key and ML-KEM seed. Use equivalent OS protections elsewhere. After authenticated success, save the verified identity keys and discard the matching pending invite. Protect concurrent updates so an old connection cannot clear a newer invitation.
- Windows and Android display `ServerName_` followed by the first eight hex digits of `serverId`. Use the full fingerprint for security, storage and cache isolation. Changing a name preserves the identity. For a new device identity generate **both** keys again. The server rejects reuse of either public key under a conflicting identity. An internal device GUID cannot replace the full fingerprint.

## Hybrid authentication and encrypted records

These rules apply to **every TCP connection**, including additional sockets for files, relays and printing. A generation ID or a file lease never replaces mutual authentication. Use the file-service endpoint, normally TCP 7443. There is no HTTP, TLS, cipher negotiation or plaintext application fallback on this socket. The handshake and control messages stay uncompressed. After authentication, supported data payloads can use per-share compression before encryption.

### Identities and encodings

Generate and protect one persistent P-256 ECDH key pair and one persistent **ML-KEM-768** key pair per client identity. The Windows client uses a separate identity for each Windows user. Retain both across reconnects, reboots, device renames and server changes. The server also has a persistent pair of each type. Replacing either public key changes the identity. Use a cryptographic random generator and a vetted provider that implements the final ML-KEM standard and validates imported keys. Older Kyber encodings are incompatible.

In the formulas, `||` concatenates raw bytes, `H` is SHA3-256, `hex` is lowercase hexadecimal and slices exclude the end index. `H` always produces 32 bytes. Preserve leading zero bytes.

- A P-256 public key is canonical DER SubjectPublicKeyInfo, exactly 91 bytes. Use the hex prefix `3059301306072a8648ce3d020106082a8648ce3d03010703420004` followed by affine X and Y, each 32 unsigned big-endian bytes. Validate the curve, point, entire DER input and canonical re-encoding.
- An ML-KEM-768 public key is the raw 1,184-byte encapsulation key. Each ciphertext is 1,088 bytes. Each shared secret is 32 bytes. Private keys and private seeds never go on the wire.
- Both `deviceId` and `serverId` use `hex(H(persistentP256Spki || persistentMlKemPublic))`. Use all 64 characters. Display names, shortened folder suffixes, GUIDs, hostnames and IP addresses have no role in this calculation.
- For each TCP socket generate fresh ephemeral P-256 and ML-KEM key pairs and a fresh random 32-byte client nonce. The server generates its own fresh P-256 key pair, 32-byte nonce and two encapsulations. Ephemeral public keys must differ from their corresponding identity keys.

### Plain handshake messages

Each of the following five messages has a four-byte **signed big-endian** length followed by exactly that many bytes of UTF-8 JSON, no BOM or terminator. Reject lengths outside 2 through 16,384 before allocating. Read exactly the requested number of bytes even when TCP splits or coalesces writes. The server allows 3 seconds from acceptance for the complete first frame and 10 seconds total for authentication, including an invite if applicable. Start the client's monotonic lifetime clock just before sending ClientHello.

1. Client sends `ClientHello`.
2. Server sends `ServerHello`. Verify the expected fingerprint and every field before proceeding.
3. Client sends `ClientKeyExchange` with a new encapsulation to the server's persistent ML-KEM key.
4. Server sends `ServerProof`. Verify its 32 decoded bytes in constant time before sending the client proof.
5. Client sends `ClientProof`. Switch immediately to encrypted records. An invite, if used, goes inside the encrypted `Enroll` request. Otherwise wait for the encrypted ready response. Neither proof is an enrollment or authorization decision.

The type comes from the message position. No type field wraps the JSON. All five messages are **visible to passive observers**, including device and server names, fingerprints, public keys, generation offers and the fact that an invite is being used. Never put the invite code, a private key, file data or an administrator credential in this exchange.

The tables give the exact **serialization order** used in the proof transcript. Bytes use standard padded Base64 (`+` and `/` alphabet). JSON strings and byte arrays differ in escaping as detailed below.

| ClientHello property | Value |
|---|---|
| `version` | Number `7` |
| `deviceId` | Client fingerprint string |
| `nonce` | 32 random bytes |
| `ephemeralPublicKey` | Client ephemeral P-256 SPKI bytes |
| `allowGenerationRenewal` | `true` for the named primary connection. Use `false` for unnamed auxiliary connections. |
| `cryptoSuite` | Exact string `P256-MLKEM768-SHA3-256-AES256GCM` |
| `mlKemPublicKey` | Client ephemeral ML-KEM public bytes |
| `identityMlKemPublicKey` | Client persistent ML-KEM public bytes |
| `clientPublicKey` | **String** containing canonical, padded Base64 of client persistent P-256 SPKI |
| `deviceName` | Name on the primary connection, including reconnects. Nonblank, trimmed, at most 100 UTF-16 code units, without control characters. Use JSON `null` for an already enrolled auxiliary connection. |
| `inviteEnrollment` | `true` only when a named connection will present an invite |
| `binaryPayloads` | Use `true` for the full protocol, including session resume, relays and printing |

| ServerHello property | Required validation or use |
|---|---|
| `nonce` | 32 bytes |
| `ephemeralPublicKey` | Valid server ephemeral P-256 SPKI, distinct from its identity SPKI |
| `version` | Exactly `7` |
| `cryptoSuite` | Exactly the ClientHello suite |
| `serverId` | Equal to the full expected fingerprint from the trusted link or saved pin |
| `serverName` | 1 to 100 ASCII letters, digits or hyphens |
| `globalIdentityPublicKey` | Server persistent P-256 SPKI bytes |
| `serverMlKemPublicKey` | Server persistent ML-KEM public bytes. Recompute the server fingerprint from these two persistent keys and require equality with the pin as well. |
| `mlKemCiphertext` | Server encapsulation to client **ephemeral** ML-KEM key |
| `identityMlKemCiphertext` | Server encapsulation to client **persistent** ML-KEM key |
| `inviteEnrollment` | Exact echo of the client's flag |
| `generation` | Required object below |
| `pendingApproval` | Boolean. Reject `true` on an unnamed connection. A pending device can become approved via the encrypted invite exchange. |

`generation` has properties `intent`, `previous`, `id`, `remainingMs`, `policy`, in that order. GUIDs are lowercase hyphenated strings in `8-4-4-4-12` form. The zero GUID is `00000000-0000-0000-0000-000000000000`. Reject a zero `id`. Require integer `remainingMs` in `1..policy.maxAgeSeconds * 1000`.

| Intent string | Required relationship |
|---|---|
| `Create` | `previous` is the zero GUID |
| `Attach` | `previous == id`. This socket shares the remaining lifetime of the generation and derives independent traffic keys. |
| `Replace` | Client authorized renewal on a named connection, `previous` is nonzero and `previous != id` |

`policy` must contain these JSON numbers in this order. Validate the ranges even if your implementation usually connects to a default installation.

| Field | Default | Inclusive range |
|---|---:|---:|
| `maxAgeSeconds` | 60 | 5–3,600 |
| `maxBytes` | 1,073,741,824 | 4,194,304–1,073,741,824 |
| `maxFrames` | 1,048,576 | 64–1,048,576 |
| `renewalPercent` | 70 | 50–90 |

`ClientKeyExchange` is `{"mlKemCiphertext":"<base64>"}`. Both proof messages are `{"proof":"<base64>"}`, with the appropriate role's proof. Do not wrap these fields in additional objects or Base64-encode an already encoded string.

### Transcript and key schedule

The reference implementation hashes a **fresh serialization of the typed objects**. Build the following UTF-8 bytes by replacing the three placeholders with the JSON objects themselves. Do not include frame lengths, a trailing newline, proof messages or any spaces outside strings.

```text
{"protocol":"BijouShare-v7","client":CLIENT_HELLO,"server":SERVER_HELLO,"exchange":CLIENT_KEY_EXCHANGE}
```

Match `Shared/Models.cs` and `KeyAgreement.Transcript` in `Shared/Security.cs`. Emit the keys in the listed order, including `false` and `null` fields. Use lowercase JSON booleans, ordinary decimal integers, the exact enum spelling above and the original Unicode code points without normalization. Reject duplicate fields and ambiguous encodings. A serializer that sorts keys will fail proof verification.

**Escaping affects authentication.** .NET 10 writes Base64 byte arrays directly, including literal `+`. In an ordinary string, including `clientPublicKey`, it writes `+` as `\u002B`. To reproduce the .NET default encoder for these strings, emit printable ASCII unchanged except for double quote, ampersand, apostrophe, plus, less-than, greater-than and grave accent, which use `\uXXXX` with uppercase hex digits. Emit a backslash as `\\`. Escape non-ASCII as `\uXXXX` per UTF-16 code unit, including both units for a supplementary character. The name validators exclude control characters. No escaping of `/` is needed.

Use raw ECDH agreements, each the 32-byte big-endian X coordinate. Avoid APIs that implicitly run a KDF on ECDH output. The client computes the following, where `encapsulate` returns a ciphertext and a shared secret.

```text
staticEc       = ECDH(clientPersistentPrivate, server.globalIdentityPublicKey)
ephemeralEc    = ECDH(clientEphemeralPrivate,  server.ephemeralPublicKey)
clientKem      = decapsulate(clientPersistentKemPrivate, server.identityMlKemCiphertext)
(ct, serverKem)= encapsulate(server.serverMlKemPublicKey)
ephemeralKem   = decapsulate(clientEphemeralKemPrivate, server.mlKemCiphertext)
exchange.mlKemCiphertext = ct

T = H(transcriptBytes)
Z = H(H(staticEc || ephemeralEc) || H(clientKem || serverKem || ephemeralKem))
D(label) = H(00 00 00 01 || Z || ASCII("BijouShare-v7/key-schedule/") || ASCII(label) || T)
```

The counter is four literal bytes, big-endian one, for **each** output. No separators, lengths, NULs or extra time value enter `D`. Use the following purpose strings verbatim, including spaces and case.

| Output | Derivation |
|---|---|
| Expected ServerProof | `D("server proof")` |
| ClientProof | `D("client proof")` |
| Client → server AES-256 key | `D("client traffic key")` |
| Server → client AES-256 key | `D("server traffic key")` |
| Client → server nonce prefix | `D("nonce prefixes")[0:4]` |
| Server → client nonce prefix | `D("nonce prefixes")[4:8]` |
| Diagnostic session fingerprint | `hex(D("session fingerprint"))`. This identifies a transport only. |

ML-KEM decapsulation can return an unrelated secret for a malformed ciphertext. Always verify the proof. Close the socket on malformed input, failed validation, fingerprint mismatch, proof failure or an incomplete exchange. Never repin automatically, downgrade cryptography or interpret an unauthenticated disconnect as approval or rejection. Erase ephemeral private keys, shared secrets and temporary key material on success and failure. Dispose of traffic keys on retirement.

### AES-256-GCM record layer

Maintain distinct send and receive keys, prefixes, counters and byte totals. Both sequence numbers start at **zero on each new TCP socket**. Serialize sends in wire order and consume incoming frames in wire order. One send and one receive can run concurrently. For each record use the following construction.

```text
P = encoded application message
N = directionPrefix[4] || uint64_big_endian(directionSequence)
(C, tag) = AES_256_GCM_encrypt(directionKey, nonce=N, plaintext=P, associatedData=N)
wire = int32_big_endian(len(C) + 16) || C || tag[16]
```

The nonce is exactly 12 bytes and doubles as the entire associated data. The length prefix is outside the ciphertext. No nonce, direction byte, sequence number or generation ID travels in the clear record. Verify the tag before parsing or acting on any plaintext. Increment the appropriate sequence once per record. Never reuse a sequence with the same key, including after a canceled write, partial I/O, failed authentication or reconnect. Discard the whole transport on any such error.

Reject a declared encrypted body size outside `16..2,097,152` before allocation. When receiving relay or raster data frames, enforce a ceiling of `65,554` bytes for kind 3 and `65,562` for kind 4, including the tag. Track `len(P)`, including the application envelope and excluding the four-byte length and tag. Count encrypted enrollment and ready messages too. With no invite the server's ready is its record 0 and the first client RPC is client record 0. With an invite, `Enroll` consumes client record 0 and the first application RPC uses client record 1.

Before each operation check elapsed monotonic time against `remainingMs` from the start of negotiation and enforce both frame and byte budgets **per direction**. Receiving a frame must not extend the deadline. Never process a record that exceeds a budget. Reaching either hard count exactly exhausts that transport in both directions. Renew early so a reply and subsequent work can complete. A server generation change or authorization change may close the connection earlier.

### Interoperability checks

For a fingerprint-only check, use the 91-byte SPKI below with 1,184 zero bytes as the synthetic ML-KEM input. The expected fingerprint is `709c897923c6641ab9fc76a96723b4515e884c41a8a563d24391d08030a50140`. Never use these inputs as a real identity.

```text
3059301306072a8648ce3d020106082a8648ce3d03010703420004
6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
```

These vectors intentionally isolate serializer and primitive mistakes. The shortened fields below form a **serialization-only** fixture and cannot authenticate. Place each of the following three lines, in order, into the transcript wrapper above. Exclude line breaks. In `deviceName` the original text contains `A+B` followed by less-than, ampersand, é and a double quote. A byte array `FB FF` encodes as `+/8=`, while the string with the same value escapes its plus sign.

```jsonl
{"version":7,"deviceId":"dev","nonce":"+/8=","ephemeralPublicKey":"+/8=","allowGenerationRenewal":true,"cryptoSuite":"P256-MLKEM768-SHA3-256-AES256GCM","mlKemPublicKey":"+/8=","identityMlKemPublicKey":"+/8=","clientPublicKey":"\u002B/8=","deviceName":"A\u002BB\u003C\u0026\u00E9\u0022","inviteEnrollment":false,"binaryPayloads":true}
{"nonce":"+/8=","ephemeralPublicKey":"+/8=","version":7,"cryptoSuite":"P256-MLKEM768-SHA3-256-AES256GCM","serverId":"srv","serverName":"Box","globalIdentityPublicKey":"+/8=","serverMlKemPublicKey":"+/8=","mlKemCiphertext":"+/8=","identityMlKemCiphertext":"+/8=","inviteEnrollment":false,"generation":{"intent":"Create","previous":"00000000-0000-0000-0000-000000000000","id":"01234567-89ab-cdef-0123-456789abcdef","remainingMs":60000,"policy":{"maxAgeSeconds":60,"maxBytes":1073741824,"maxFrames":1048576,"renewalPercent":70}},"pendingApproval":false}
{"mlKemCiphertext":"+/8="}
```

Expected transcript digest `496abe91fc07f7ce85b1e96fb869c206dfaadc3ea9168085adb58bf14479a565`.

For a separate KDF check, let `V` be the 192 consecutive bytes `00 01 … BE BF`. Assign its six consecutive 32-byte blocks to `staticEc`, `ephemeralEc`, `clientKem`, `serverKem`, `ephemeralKem` and `T`, respectively. Here `T` is already a digest. These values correspond to `Shared/HybridSelfTests.cs`.

```text
Z                   872c95f69e4e254ee0d0580c20693063903f42e0c9cd3d14f8e397a937b28757
server proof        b0fc73835f741f0a27e8a8f819e10057e8d328e65d4929d2a74e64e9a099d6e3
client proof        50f36a5728d4ada479a907d871a95e6f7b5395bf506e5d9419480ec48bf159e3
client traffic key  9ea12841d0cc6bd462d3324c899cef6f6c61a87dd6949ea0a45b1ad444ddc062
server traffic key  e3a1d1ae0ff8aa36f5bf8e3fd0f56ba424ded8b5942ed347b060028f6b53a769
client nonce prefix d74bb5d7
server nonce prefix 6c2c3bd0
session fingerprint 7d0427529054e53bed4a708d08766474b6f98aad859267cba4dca932352264c5
```

### Encrypted frame examples

Use the traffic keys and nonce prefixes in the preceding KDF fixture. These are complete records including their four-byte lengths and 16-byte tags. Each example gives the exact JSON metadata followed by the full wire bytes in hex. Use the [binary RPC header](#rpc-plaintext-and-dispatch) with absent payload. These minimal objects are valid decoder inputs. A writer that serializes extra default properties will produce different bytes.

Assume no invite and a connection without a file lease. The first client request starts with plaintext `01 22 00 00 00 ff ff ff ff` followed by the JSON. Its nonce and associated data both equal `d74bb5d70000000000000000`. The next client nonce ends in `01`. The opposite direction uses its own prefix and sequence.

```text
Server record 0 (kind 02)
{"deviceName":"Desk","supportsSessionResume":true,"supportsNetworkServices":true}
0000006a3227a675915d24b43e5cb9554075a10aa4ba6c939bfe0dc43284c9ba4993bb9c65fb741eb0faa3d6c1e3fda3baba7c44cb0c275d5b1d31fd6acbcc66afa4ce6a443ddb1689d6ee7ce2c294c64ba088611a74a27808402ab2fe66197804ab810b290fc5ae84beea352a57

Client record 0 (kind 01)
{"requestId":1,"operation":"Ping"}
0000003b3ebe796ba6b5f04b8d1f2f878f1394386494b82ae58230f95cddbfd8295134df69b66fab4fe46d27b0480030560bea86301a20cbe019cdf1ed7e87

Client record 1 (kind 01)
{"requestId":2,"operation":"List","path":"/","searchPattern":"*"}
0000005a80cf743a993719e9ed099cf6850dcdc76374a056a0b7e5a9b7ef030441a3bb90c1bec6103a7fe34613bd59306adf81852c9a31575a9548deb4c7fd65002fdbd6155b077bb58cca43d0053126874a05be4ba7aa00f21a3ed472d3
```

## Enrollment and session lifecycle

After `ClientProof`, if `inviteEnrollment` was true, immediately send a binary [request](#rpc-plaintext-and-dispatch) with absent data (`D = -1`) and no request ID. Do this even if `pendingApproval` was false. Here is a synthetic example.

```json
{"operation":"Enroll","inviteCode":"0123456789abcdef0123456789abcdef"}
```

Without an invite, send nothing yet. In both cases read an encrypted kind-2 response with no ordinary request ID. Check `error` **first**. This is a success excerpt.

```json
{"supportsNetworkServices":true,"supportsSessionResume":true,"error":null,"userName":null,"deviceName":"Desk"}
```

Reject success when the server indicated `pendingApproval:true` and no invite was presented. Require a nonblank `deviceName` of at most 100 UTF-16 code units, falling back to `userName` if the former is null. The latter is a compatibility field. BijouShare authorizes devices through groups. The primary connection sends the current device name on each handshake and can update that label after authentication. An unnamed auxiliary connection requires an existing enrollment. Use a feature only when its capability is true and the required encoding is active.

New installations default to invite-only enrollment. An invite assigns the administrator-selected groups and cannot grant the built-in Administrator group. The server looks up the SHA3-256 digest of the ASCII code, checks revocation, UTC expiry and use count, then persists enrollment and consumption together. An enrolled device does not consume another use or change groups by presenting a code again. If the reply is lost, reconnect using the **same identity**. An invite cannot override a rejection or block.

| Authenticated pre-Ready `error` | Client action |
|---|---|
| `PendingApproval` | The request is queued. Show pending status and reconnect later with the same keys. Approval takes effect on a new connection. |
| `InviteRequired` | Explain that the server is invite-only. Request a valid link. This also covers unusable invites in this mode. |
| `InvalidInvite` | Stop retrying that code. Ask for a fresh invitation. |
| `EnrollmentReplaced` | Another request displaced this one. Stop automatic resubmission and let the user initiate a new attempt later. |
| `DeviceRejected`, `DeviceBlocked` | Stop automatic access, remove active exposure and require administrator action. A forgotten device starts fresh under the current policy. |
| `Disconnected` | Approval may have raced the handshake. Retry with a fresh challenge. |
| `GenerationChanged` | A concurrent handshake won. Discard the offer and socket. Retry at most twice with fresh handshakes. The reference delays each by a random 25–99 ms multiplied by the retry number. |
| `ServerBusy` | Use bounded exponential backoff with jitter. Avoid parallel reconnect storms. |
| `ConfigurationError` or unknown error | Fail closed, retain non-secret diagnostic context and surface the failure. |

A close or timeout before an authenticated response conveys no reliable policy decision. Distinguish a transient outage from authenticated revocation. Keep trusted configuration through outages, suspend unavailable access and retry within bounded deadlines. Never downgrade authentication to work around a failure.

### Admission and pending requests

The defaults allow 32 pending handshakes overall, four per source, eight concurrent cryptographic workers and 512 established transports. One extra slot is reserved for handover when replacing a live generation at capacity. The server may drop a connection before it can send an authenticated error. These limits are configurable and separate from the approval queue.

When manual enrollment is enabled, only a proven identity can enter the queue. It has no global count limit. By default **one pending request per source** survives, for **1,440 minutes from first contact**. Both settings are configurable. A new request at capacity displaces the oldest pending request from that source. Repeated contact does not extend the original lifetime. Recently displaced identities can be temporarily suppressed. A rejected record stays blocked until administrator action. IPv4 and IPv4-mapped IPv6 share a bucket. Native IPv6 uses the /64 prefix. Clients behind a common NAT may compete for a slot.

### Renewal and reconnection

Keep three separate pieces of state.

| Scope | What survives a new socket |
|---|---|
| Device generation on a particular server | An `Attach` shares the remaining lifetime. `Replace` retires **all** members of the previous generation for that device, including other drives, relays and print uploads. `Create` starts a generation when none is live. |
| Transport | Nothing cryptographic is reused. Run the complete handshake with fresh randomness, keys, proofs and counters on every TCP socket. A negotiated VPN datagram path is bound to that handshake and has its own keys and counters. |
| Logical file lease | A successful resume of the **same ticket** can preserve handles, locks and receipts. A new ticket loses that continuity. |

The server commits a proposed generation only after verifying possession, enrollment, current device status, generation consistency and capacity. A proposal alone does not invalidate the previous generation. Coordinate renewal per server and device. Request time-based replacement through the named primary connection. Auxiliary sockets may attach or create but cannot replace. Reconnecting early due to traffic limits can yield `Attach` with new byte and frame budgets and the old generation deadline.

The reference implementation starts renewal as soon as **any** of these conditions holds. Use integer division rounded down. Bytes and frames refer to a single transport.

```text
remainingMilliseconds <= maxAgeSeconds * (100 - renewalPercent) * 10
max(sentBytes, receivedBytes) >= min(floor(maxBytes * 4 / 5), maxBytes - 2097152)
max(sentFrames, receivedFrames) >= min(floor(maxFrames * 4 / 5), maxFrames - 16)
```

At default settings a full generation becomes eligible after 42 seconds. An attachment can have much less time. Stop new work on the old socket, drain if possible, authenticate a replacement and wait for its encrypted success. Resume each affected file lease before dispatching more work. After sleep, recheck elapsed time and connection health before serving queued operations. Keep retries finite for callers even when background reconnection continues. Expiry, revocation or socket loss cannot undo an already executed write, forwarded datagram or submitted print job.

## RPC plaintext and dispatch

Negotiate `binaryPayloads: true`. After the plaintext handshake, the following structures are the **entire plaintext inside one authenticated record**, including an optional `Enroll` request and the server’s ready/error response. Wait for successful readiness before sending an ordinary operation. The key confirmation packets do not use this encoding.

| Offset | Width | Meaning |
|---|---:|---|
| 0 | 1 | `01` request or `02` response |
| 1 | 4 | Signed little-endian UTF-8 JSON byte count `J`, at least 2 |
| 5 | 4 | Signed little-endian payload byte count `D`, `-1` for absent, `0` for present but empty, otherwise 1 to 1,048,576 |
| 9 | J | One JSON metadata object with `data` omitted or null |
| 9 + J | max(0, D) | Raw bytes with no extra length or padding |

Reject unexpected kinds, inline non-null `data`, invalid lengths, trailing bytes and integer overflow before allocating. Require exactly `9 + J + max(0, D)` plaintext bytes, at most 2,097,136 including the header. Legacy relay streams and print jobs switch to `03 || end:u8 || bytes`. Here `end` is 0 for data or 1 with no data for end, and at most 65,536 bytes may follow the two-byte header. The negotiated service can impose tighter bounds. Resumable network services use [kind 4](#tcp-and-udp).

Minimal binary test vectors, before encryption. Concatenate each hex header, the following ASCII JSON without a line break, and the optional hex payload.

```text
01 2b 00 00 00 ff ff ff ff
{"requestId":1,"operation":"ResumeSession"}

01 6c 00 00 00 03 00 00 00
{"requestId":5,"outcomeId":2,"operation":"Write","handle":"22222222-2222-2222-2222-222222222222","offset":0}
61 62 63
```

With `binaryPayloads: false`, only serial file RPCs are available. Their record plaintext is the JSON object itself, with `data` encoded as standard Base64 or null. The reference client uses 256 KiB chunks in this mode. Leave request IDs and outcome tracking unset. There is no file lease resumption, dedicated relay or printer session in this mode. Never switch encodings midstream.

### Ordering and session ownership

1. The optional `Enroll` and the ready response have no ordinary RPC ID. After readiness, assign strictly increasing positive signed 64-bit `requestId` values **in send order**, starting at 1 for each binary transport. Keep at most 16 outstanding. Serialize record writes. Match replies by ID and discard the connection on an unexpected or duplicate ID. Reads, stats, security queries, space queries and pings can finish out of order. Other file operations form barriers. An application error is a correlated reply. A broken record stream invalidates the transport.
2. On a file transport with `supportsSessionResume`, send `ResumeSession` **first**. Omit `handle` for a new lease or pass the previous ticket as `handle`. The response’s nonzero GUID `handle` is the ticket. A later `ResumeSession` is invalid. Without this first request a binary file session ends when the connection closes. Service and printer streams start with their own open operations instead.
3. Keep the ticket scoped to the exact server fingerprint, authenticated device enrollment and logical connection. It is neither an authentication credential nor a file handle. Before renewing, stop admitting requests to the old transport, drain pending work when possible, authenticate afresh, then resume using the ticket. A matching lease fences and drains its previous owner. A returned **different ticket** means a new lease. Invalidate all old handles, locks, cached content, directory continuations and pending outcome lookups. Never translate an old file handle to a pathname and perform the operation on a replacement.
4. Unexpected disconnects can leave an in-memory lease detached for up to 24 hours. The server retains at most eight detached leases per device and 128 overall, evicting older ones. Restart, revocation, expiry and eviction can discard state sooner. On deliberate teardown, drain work, send `EndSession` with the lease ticket, await the reply and close. The server also accepts an omitted ticket on the currently attached lease. Keep application timeouts bounded. A 90-second server RPC idle timeout never extends the negotiated cryptographic lifetime.

### Lost replies and mutations

Use a second positive signed 64-bit `outcomeId` sequence per lease. Keep increasing it across transport changes. Assign a unique ID to each `Open`, `Write`, `Flush`, `Resize`, `Allocate`, `Attributes`, `Times`, `Move`, `Lock`, `Unlock`, `Cleanup` and `Close`. Leave it zero or absent for ordinary reads and queries. Keep each original request, including exact payload bytes, until resolved.

- If a tracked reply is lost, first resume the **same** lease. Send `{"operation":"GetOutcome","requestId":2,"outcomeId":42}` with no handle or data. A stored result carries the lookup's current request ID and the original success fields or error.
- Only `OutcomeNotExecuted` permits a recovery attempt. Resend the exact original operation with the same `outcomeId`, fresh `requestId` and `recoveryAttempt:true`. The server atomically rechecks the receipt. A repeated normal dispatch with a retained ID is invalid. The server can refuse late operations that would reorder mutations or address a potentially replaced path, including moves, timestamps, attributes, destructive creates/truncates and delete-on-close.
- The cache holds the last 128 tracked attempts with their state revision. `OutcomeUnknown`, an unresolvable disconnect or loss of the lease means completion is uncertain. Surface the uncertainty and reconcile independently. Never replay blindly, especially appends and deletes. An open whose result will never be delivered can be released on the same lease using `AbandonOpen` with its original `outcomeId` and no handle or data. This releases a handle without undoing any file creation or truncation.
- A read-only retry still requires the same lease for handles and in-progress pagination. Restart a fresh directory scan at offset zero after a lease change.

## Optional client updates

The encrypted Ready message can advertise the following independent Windows client updates. The fields contain canonical three-part versions. Ignore missing, malformed, equal or older offers. Choose the row for the installed edition and never substitute another row when a field is absent.

| Edition | Ready field | Manifest RPC | Package RPC | Signed header |
| --- | --- | --- | --- | --- |
| Windows 11 (original Windows channel since 2.11.0) | `clientUpdateVersion` | `GetClientUpdate` | `ReadClientUpdate` | `BSCU0001` |
| Windows 10 (since 3.1.7) | `win10ClientUpdateVersion` | `GetWin10ClientUpdate` | `ReadWin10ClientUpdate` | `BSCU0010` |

Both server editions can supply all updates. The server’s OS has no bearing on which client update to request. Windows 10 and Windows 11 use identical wire formats for authentication and data transfer.

Use an authenticated binary connection. Send the manifest RPC with only the operation and request ID. The response data contains exactly 3,359 bytes. For the package send the package RPC with the request ID, byte `offset` and `count` from 1 through 1,048,576. Each response contains exactly the requested bytes. Never request past the signed end. Both RPCs require an active enrolled device. The server chooses one fixed file and rejects paths, handles, payloads or additional options. Normal connection renewal and authentication apply.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 8 | ASCII `BSCU0001` for Windows 11 or `BSCU0010` for Windows 10. Reject a different header even if the signature is valid. |
| 8 | 6 | Major, minor and build, three unsigned 16-bit big-endian numbers |
| 14 | 4 | Positive big-endian byte length up to 128 MiB |
| 18 | 32 | SHA3-256 of the complete MSI |
| 50 | 3,309 | ML-DSA-65 signature over bytes 0–49 with empty context |

Verify with the **local installation's** 1,952-byte release verification key. Never accept a replacement key over the connection. The signed version must match Ready and exceed both installed and already staged versions. Verify the digest before handing off a package. The Windows service independently verifies the signature and bytes, stages under its protected installation directory and verifies again before running a fixed silent Windows Installer command. It accepts no executable path, URL or command line from a peer. An authenticated server can relay a genuine signed package but cannot authorize its own release.

Starting with 3.0.3, the Windows installer carries a UTF-8 JSON changelog in the MSI `Binary` table under `BijouShareChangelog`. The existing signature covers the entire package, including the changelog. No extra RPC or network request is needed. After verifying the signature, version and digest, open the package read-only and read at most 256 KiB from this entry. Each array element has a three-part `version` and a nonempty `changes` list of plain-text `title` and `description` pairs. Require the first version to match the signed target and subsequent versions to descend strictly. Show only versions newer than the local installation. Older packages can omit the stream. Bind manual installation to the version displayed and recheck it after elevation.

### Android APK updates

Starting with 3.0.7, the encrypted Ready message may also include a positive integer `androidUpdateBuild`. It is a discovery hint. Ignore it unless it exceeds the installed Android version code. An enrolled binary client can request `GetAndroidUpdate` and `ReadAndroidUpdate` with the same request fields and range restrictions as the Windows operations. The reply to `GetAndroidUpdate` is exactly 3,363 bytes.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 8 | ASCII `BSAU0001` |
| 8 | 6 | Three unsigned 16-bit big-endian display version components |
| 14 | 4 | Positive big-endian APK length up to 128 MiB |
| 18 | 32 | SHA3-256 of the entire signed APK |
| 50 | 4 | Positive big-endian signed 32-bit Android version code |
| 54 | 3,309 | ML-DSA-65 signature over bytes 0–53 with empty context |

Verify the manifest with the **installed APK’s** `assets/ClientUpdate.pub` before downloading. Require the signed build to match the advertised build, a higher version code and a display version at least as new as the installed version. Prefer the newest verified build. Resume only for identical signed metadata, including the digest. Store the partial APK and manifest in app-private storage. Require exact byte counts and the complete digest before inspecting the package.

Check package name, version, version code, supported Android version and current signing certificates against the installed application. Require the same embedded release public key. Read `assets/AndroidChangelog.json` as bounded UTF-8 JSON (128 KiB maximum), with the target version first and descending earlier entries. Each entry has a three-part `version` and a `changes` array of plain strings. Show the verified changes before offering installation. Bind consent to the reviewed release and recheck the signed metadata, digest and Android package before transferring the APK to the system installer for user confirmation. No URL, intent, package name, command or path comes from an RPC.

## File namespace, authorization and operations

Use paths relative to the selected host, such as `/Team/Project/a.txt`. Strip the local drive and host folder. The server accepts slash or backslash separators. Each root `/` lists exports and is read-only. Either a directory, drive or individual file may be an export. The built-in All permission target never produces an extra folder. A real share named All is independent.

### Server and device folders

1. Check `supportsFileRoots` in the encrypted Ready response on each connection. Keep the authenticated server and its full pin as the route. Device-hosted files still travel through that server.
2. Send `Ping` or `ListNetworkServices` without a file root. Each response includes a complete `publishedRoots` array of `{name,fingerprint}` objects. Each represents one active publisher with at least one visible filesystem share. Replace the previous list after a successful refresh. An empty list withdraws all device folders on that route. Invalidate handles and cached listings for withdrawn publishers.
3. At the drive root, put each device alongside the server. Starting with 3.1.3, render `Name_first8hex` for both. The display change leaves document IDs, network requests and existing trust pins unchanged. Follow [the shared device naming rules](../Shared/PeerProtocol.cs) for path separators, control characters, bidirectional overrides and reserved Windows names. Use the current enrolled name and retain the full identity through renames. Reserve server names and qualify duplicate device folders with ` (via ServerName_first8hex)`. Keep separate grants and routes even when two servers advertise the same device.
4. For file operations including `List`, send `fileRoot` with the full 64-character lowercase fingerprint of the server for its own exports or of the device for its read-only exports. For example, to list `Work PC_a52c299e` send `operation: "List"`, `path: "/"` and the complete publishing fingerprint as `fileRoot`. Retain it on handle operations, deferred closes, recovery, `AbandonOpen` and `GetOutcome`. Never move across roots. Keep the server and publisher fingerprints in cache and document keys. The server enforces access for each request and keeps the backing path private.
5. Without `supportsFileRoots`, omit `fileRoot` for the server and use the legacy combined listing. Reject operations on saved device paths and handles until the server supports separate roots again. Never retry a failed device lookup in the server namespace.

Limit paths and destinations to 2,048 UTF-16 code units, components to 255. Reject traversal, interior empty components, UNC and device paths, drive prefixes, alternate streams, Windows reserved names, invalid characters and trailing spaces or periods. Treat names received from the server as untrusted components, including before joining them to a local extraction destination.

### Authorization and non-disclosure

- Device names are labels. The verified identity and current enrollment determine group membership. Permissions apply to exact paths or inherited descendants, case-insensitively, with matching group and All rules combined as `allow & ~deny`. Administrator supplies full allow on enabled shares. Explicit denies still win. Filesystem ACLs under the server’s Windows account can independently deny operations.
- The `Permission` bits are `ListDirectory=1`, `ReadData=2`, `WriteData=4`, `CreateFiles=8`, `CreateDirectories=16`, `Delete=32`, `Rename=64`, `ReadAttributes=128`, `WriteAttributes=256`, `ReadPermissions=512`, `FullControl=1023` and `None=0`. Service and printer grants are separate. Treat returned masks as hints. Permissions can change on open handles.
- Version 2.7 checks actual Windows objects along the path, including file identity and normalized long names. It blocks reparse points, junctions, symbolic links, short aliases that change the authorized spelling, files with multiple hard links (even inside a share), protected server storage and private client profiles. External moves and replacements can invalidate live operations. Never retry a denied path via another spelling, raw device path or parent handle.
- Unknown and inaccessible shares return `AccessDenied`. Fully denied subtrees do not disclose whether a child exists. Hidden entries do not advance directory offsets. Do not interpret a denial as proof of existence or absence. `NotFound` remains meaningful for authorized lookups. Invalidate stale metadata after a denial, disconnect or change of identity. Never display a cached listing as evidence of current access.

### Request and response reference

Use the exact operation names below. Omitted request fields default to zero, false or null, except `operation` defaults to `Ping`, `path` to one backslash and `mode` to `Open`. GUIDs are hyphenated strings, with all zeros meaning no handle. Use signed 64-bit integers for `offset`, `length` and IDs, signed 32-bit `count`, and unsigned 32-bit `access`. Preserve integer precision. Use JSON strings for .NET enum names and comma-space separated flags such as `"ReadWrite, Delete"`. Numeric enum values are also accepted. Send timestamps as ISO 8601 UTC with `Z`. Omit unused fields, particularly `inviteCode` and `networkProtocol`. On success `error` is null or absent. Response fields unrelated to the operation may be present at default values.

| `operation` | Inputs and behavior | Successful response |
|---|---|---|
| `Ping`, `Space` | Ping has no arguments. Space counts distinct visible volumes once per server. | `publishedRoots` on Ping when supported. Space returns `freeBytes` and `totalBytes`, signed 64-bit |
| `Stat`, `Security` | `path` or file `handle`. Require ReadAttributes or ReadPermissions respectively. | `entry` or `permissions` |
| `List` | Directory `path` or `handle`, `offset`, `count`, optional `searchPattern` and `basicDirectoryInfo`. Requires ListDirectory. | `entries` or `items`, `length` as next offset, `more` |
| `Open` | `path`, `access`, `share`, `mode`, `directory`, `attributes`, `writeThrough`, optional `archiveReadAhead` and `deleteOnClose`. Create folders with `directory:true` and `mode:"CreateNew"`. | `handle`, `entry`, `existed`, optional `archiveReadAhead`. Virtual root has an empty handle. Use `Stat` for authoritative size and timestamps. |
| `Read` | `handle`, byte `offset`, `count` up to 1 MiB, optional `pagingIo`, `bypassReadCache`, `ifReadHash` and `archiveReadAhead`. | Raw payload, possibly short or empty at EOF. Use payload size unless `readUnchanged` confirms a conditional read. |
| `Write` | `handle`, byte `offset` and non-null raw payload up to 1 MiB. `append:true` or append-only access writes at EOF. `writeThrough:true` flushes. Paging writes never extend EOF. | `length` is bytes written. Check it against the submitted size. |
| `Flush`, `Resize`, `Allocate` | `handle`. Resize sets byte `length`. Allocate shrinks when smaller and does not guarantee physical reservation when larger. | Empty success |
| `Attributes`, `Times` | `path` or `handle`. Supply `attributes` or any of `creationTime`, `lastAccessTime`, `lastWriteTime`. Writable flags are ReadOnly, Hidden, System, Archive, Temporary and NotContentIndexed. Zero leaves flags unchanged. Use Normal (128) to clear mutable flags. | Empty success |
| `Move` | Source `path` or `handle`, full virtual `destination` and optional `replace`. Same share only. Checks source, descendants, destination parent, overwrite rights and overlapping export policies. | Empty success. Update local paths and invalidate both parent listings. |
| `Lock`, `Unlock` | `handle`, `offset` and positive `length`. Use an exact matching range for unlock. | Empty success |
| `CanDelete` | `path` or `handle`. Checks permissions, sharing, read-only state and directory contents. | Empty success. No deletion yet. |
| `Cleanup`, `Close` | `handle`. Set `deleteOnClose:true` at cleanup to commit a pending deletion, or on final close if skipping cleanup. Cleanup releases range locks and ordinary sharing reservations. Only late paging I/O and limited queries remain valid. Send Close once even after cleanup. | Empty success. Close releases the handle. |

`access` uses Windows desired-access flags, distinct from the permission mask. Read data/list is `0x1`, write data/add file `0x2`, append/add directory `0x4`, read/write extended attributes `0x8/0x10`, execute `0x20`, delete child `0x40`, read/write attributes `0x80/0x100`, delete `0x10000`, read control `0x20000`. Generic read/write/execute/all are `0x80000000/0x40000000/0x20000000/0x10000000`. Generic rights can request several grants at once. Prefer the narrowest access. Setting owner or ACL is forbidden. A DELETE open can be admitted for rename alone, with the final operation checked separately.

`share` uses `None=0`, `Read=1`, `Write=2`, `ReadWrite=3` and `Delete=4`. Compatibility works both ways. There is at most one data writer per physical file, even if sharing flags allow more. A separate handle with WriteAttributes can update metadata during a write. `mode` accepts `CreateNew`, `Create`, `Open`, `OpenOrCreate`, `Truncate` and `Append`. Creating requires the appropriate parent grant in addition to requested handle access. Never create unchecked intermediate directories.

Send `deleteOnClose:true` at open if deletion is already requested. This requires both DELETE access and the Delete permission before creation or truncation. For a later delete request, call `CanDelete`. In either case send the final disposition at `Cleanup`. If the application cancels deletion, omit the flag or send false.

A full `entry` contains `name`, `attributes`, `length`, `creationTime`, `lastAccessTime`, `lastWriteTime`, `permissions` and `isDirectory`. For `List` start at offset 0, keep the pattern stable, use `count` 1–256 or 0 for defaults, and continue with the returned `length` while `more` is true. Reject non-advancing continuations. The root can yield empty filtered pages with more results. The Win32 case-insensitive pattern is limited to 255 UTF-16 units. A supplied `"*"` and zero count allow up to 4,096 entries per non-root page, subject to the frame budget. With `basicDirectoryInfo:true` parse `items` instead of `entries`. Compact keys are `n` name, `a` integer Windows attributes (directory bit 16), `m` last-written UTC ticks, `s` size (default 0), `c` created and `r` accessed (both default to `m`). Ticks are 100 ns since 0001-01-01 UTC.

### Optional file reads and compression since 3.0.1

These opt-in extensions use the existing v7 binary framing. A missing capability, false flag or absent length means ordinary uncompressed operation. They leave the handshake transcript unchanged. Check the authenticated Ready response on every connection. Never infer capabilities from a server name or a cached version string.

- **Direct reads** (3.0.4) use `bypassReadCache: true` on `Read` when the server advertises `supportsReadOptions`. Set it for executable images, unbuffered reads and Windows paging requests. Keep `pagingIo` for actual paging requests only, including late reads after Cleanup until Close. Omit `archiveReadAhead`, `prefetchBytes` and `fileCompression`. The server reads from the original handle without its RAM cache, prefetch or compression. It enforces the usual permissions and byte-range locks. Only add `ifReadHash` when `supportsExtendedReadHash` is also true.
- **Conditional reads** require `supportsReadOptions`. Cache only previously authorized file data, indexed by the pinned server identity, path, offset and requested range size within a single user profile. Send `ifReadHash` as base64 of the 32-byte SHA3-256 digest of the exact cached bytes on an ordinary non-paging `Read`. The server checks the handle, permissions, locks and current data. A successful `readUnchanged` response has no payload and a `length` equal to the cached byte count. Require a positive length within the requested range and no compression. Only then may the caller use the authenticated local copy. If the confirmed entry is unavailable, retry once without a digest on the same handle and lease within the original deadline. On a miss, use the returned data. Never fall back to cached data on an error or disconnection. Keep transfer counters in logical file bytes, excluding cache hits.
- **Extended conditional reads** (3.0.5) require both `supportsReadOptions` and `supportsExtendedReadHash` on the current authenticated transport. Only then may `ifReadHash` accompany `pagingIo`, `bypassReadCache` or `archiveReadAhead`. Strip the digest if a replacement transport lacks support. With prefetch, index the entry by the requested window size and hash all actual bytes in that window, including a short final window. A `readUnchanged` response must echo the requested `archiveReadAhead` flag. If the server cannot grant the window, it returns the ordinary requested bytes and no confirmation. Never treat a matching prefix as a grant for the rest of the window.
- **Adaptive prefetch** also requires `supportsReadOptions`. For existing read-only files, request `archiveReadAhead` on Open only with local consent. The server replies true only when the share allows it. On nearby sequential reads request `archiveReadAhead` and a `prefetchBytes` total greater than `count` and at most 262,144. Omission of the size uses the upper bound. Never combine prefetch with paging or unbuffered I/O. Accept surplus bytes only when the reply also grants read-ahead. Return only the requested slice. Reuse surplus without further validation only on the exact live open for at most 400 ms from request start, including round-trip time. Drop it on cleanup, close, disconnection, invalidation or expiry. Skip further speculation after slow or refused grants.
- **File compression** requires Ready's `supportsCompression` and `compression` in the file Open response. A client may send `fileCompression` on a Read to accept a compressed reply. To compress writes or eligible read replies, encode just the payload as one Brotli stream. Set `brotliLength` to the **uncompressed** byte count. The binary header carries the encoded byte count. Never send compressed writes without positive negotiation. Use the original uncompressed data for retries and account for writes by their uncompressed length.
- **Network, print and VPN compression** requires `supportsCompression`. Send `acceptCompression` in the initial network service open (including reattachment), raster job open or VPN discovery. Wait for `compression` in the successful relay setup, first printer acknowledgement or DHCP ACK respectively. For this attachment only, a compressed record contains byte `FF`, a four-byte little-endian uncompressed size and one Brotli stream of the complete kind-3 or kind-4 record. For direct VPN datagrams use the same envelope around the IPv4 packet. Keep probes, setup and control RPCs in their original formats. Ordinary records remain valid on a compressed connection.
- **Limits** apply before and after decoding. Compress before AES-GCM. Authenticate before attempting decompression. Count encoded bytes against the transport's byte budget. Never share compression state across records. Send a compressed block only if its encoded length including the optional five-byte envelope is at most `raw - floor(raw / 16)`. The reference sender skips file blocks below 4,096 bytes and relay records or IP packets below 512 bytes. Reject decoded sizes below 512 or above the negotiated read bound, 1 MiB for a write, 65,538 for kind 3, 65,546 for kind 4 or 1,280 for direct VPN datagrams. Require exact input consumption and output length. Validate the original frame, permissions and packet rules as usual. Compression is disabled on new shares because lengths may reveal patterns even when contents are encrypted.

### Minimal file read

Each line is a separate request metadata object. Wait for each response. Replace the sample file GUID with the one returned by `Open`. The sample path assumes the server actually listed that share and file.

```jsonl
{"requestId":1,"operation":"ResumeSession"}
{"requestId":2,"operation":"List","path":"/"}
{"requestId":3,"operation":"List","path":"/Team","searchPattern":"*"}
{"requestId":4,"operation":"Open","outcomeId":1,"path":"/Team/example.txt","access":1,"share":"ReadWrite, Delete","mode":"Open"}
{"requestId":5,"operation":"Read","handle":"11111111-1111-1111-1111-111111111111","offset":0,"count":4096}
{"requestId":6,"operation":"Cleanup","outcomeId":2,"handle":"11111111-1111-1111-1111-111111111111"}
{"requestId":7,"operation":"Close","outcomeId":3,"handle":"11111111-1111-1111-1111-111111111111"}
{"requestId":8,"operation":"EndSession"}
```

Handle `AccessDenied`, `NotFound`, `PathNotFound`, `Exists`, `NotADirectory`, `IsDirectory`, `NotEmpty`, `SharingViolation`, `LockViolation`, `RangeNotLocked`, `InvalidHandle`, `TooManyOpenFiles`, `DiskFull`, `InvalidParameter`, `Unsupported` and `IOError` as operation failures. `PathNotFound` means a parent directory is missing or a path component is a regular file. `RangeNotLocked` means the requested unlock did not match a lock on this handle. Do not convert unknown errors into success. An invalid handle requires a new authorized open. Receipt recovery has its own rules above.

### Worked example of a write across renewal

Start a fresh lease on a disposable, writable share. Save the ticket from response 1 and the file handle from response 2. Replace the example GUIDs below with those returned values. Send each request after checking the previous reply. For request 3 only, set `D = 3` and append the three bytes `61 62 63` after the JSON. Require `length:3` in its reply.

```jsonl
{"requestId":1,"operation":"ResumeSession"}
{"requestId":2,"operation":"Open","outcomeId":1,"path":"/Team/probe.txt","access":3,"share":"Read","mode":"CreateNew"}
{"requestId":3,"operation":"Write","outcomeId":2,"handle":"22222222-2222-2222-2222-222222222222","offset":0}
{"requestId":4,"operation":"Flush","outcomeId":3,"handle":"22222222-2222-2222-2222-222222222222"}
```

Now reconnect with fresh keys. The first request ID resets to 1. The lease ticket below starts with `aaaa`. Continue past response 1 only if it returns the same ticket. Response 2 should return the stored write result with `length:3`. Response 3 should contain the three original bytes. The next mutation ID is 4 because the earlier flush used 3.

```jsonl
{"requestId":1,"operation":"ResumeSession","handle":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}
{"requestId":2,"operation":"GetOutcome","outcomeId":2}
{"requestId":3,"operation":"Read","handle":"22222222-2222-2222-2222-222222222222","offset":0,"count":3}
{"requestId":4,"operation":"Cleanup","outcomeId":4,"handle":"22222222-2222-2222-2222-222222222222"}
{"requestId":5,"operation":"Close","outcomeId":5,"handle":"22222222-2222-2222-2222-222222222222"}
{"requestId":6,"operation":"EndSession"}
```

This example intentionally looks up a known completed write. If the original write reply is lost, stop before sending the flush, resume and resolve the write as described under [lost replies](#lost-replies-and-mutations). Only then proceed to flush. Closing the handle leaves the new file in the test share.

## Federation in 3.0.0

The normal v7 transcript is unchanged. Omit `serverLink` from a device's ClientHello. The separate server-to-server role sets `serverLink: true` as the first extension after the positional fields. Both peers bind it in the existing transcript. A server invitation has the form `wad://host:port/<parent fingerprint>#server.<32-character secret>` and is for the server console only. Never submit this secret through device enrollment.

### Client discovery and routing

1. On the authenticated parent file connection, poll `ListNetworkServices`. The optional `children` array contains `{id,name,addresses:[{host,port}],relay}`. The parent filters by its current export scope and the child's reported share visibility. Treat names as display data. The parent is trusted to introduce child fingerprints and endpoints. Store the full 64-character child fingerprint and parent association per drive. Do not replace pins on previously configured servers, follow grandchildren, or discard a saved route when a catalog is missing an entry.
2. Try up to two direct TCP endpoints in order, using a fresh socket and a bounded connection timeout per address. Authenticate with the child's pin and the client's existing device key pair using the ordinary v7 handshake. The reference client permits literal loopback destinations only for a locally configured loopback parent. Never retry an identity mismatch, failed proof or permission denial through another route.
3. If all TCP attempts fail and `relay` is true, open a **new binary auxiliary connection** authenticated against the parent. Send `{"operation":"OpenFederation","requestId":1,"path":"<child fingerprint>"}` as its first encrypted RPC. Require a matching request ID and success. `RelayUnavailable` describes the parent route and is not a child enrollment decision.
4. Switch the outer channel to binary `RelayFrame` records (kind 3, one end flag byte, then payload). Carry an ordered byte stream in chunks of 1–65,536 bytes. An empty end record or a closed outer socket terminates the stream. Reads can span records. Start a complete inner v7 connection on this stream including length prefixes, both hybrid proofs, independent keys, counters, deadlines and the child's own generation. Verify the pinned child exactly as on a direct route. Never send a device invitation through this channel.
5. File RPC, network, printer and VPN sessions each use their ordinary protocols inside their own child connections. A relayed VPN uses TCP only. Renew via a new connection, trying direct first. Resume file leases and service tickets only against the same authenticated child. Never blindly repeat an uncertain write.

### Link and revocation behavior

The child initiates a dedicated authenticated control connection to the pinned parent. After both identity proofs it sends `Link` with an optional single-use invitation. The parent can return a pending or suspended status without exporting any directory. `Sync` exchanges a revision and the fingerprints of currently eligible devices for a complete scoped directory and pending relay offers. An approved child opens an outbound `Attach` channel for each one-use relay handle. The parent checks the current device enrollment, scope, child identity, pairing and relay policy. The child accepts only the expected device fingerprint in the inner handshake. Control and attach channels have no file or administration RPC surface.

The child maps each source group by parent fingerprint and group GUID to a separate local ID. A complete authenticated snapshot atomically replaces inherited memberships and preserves local groups, rules and blocks. A confirmed revocation or suspension withdraws inherited rights. Failed connections and incomplete snapshots have no expiry effect. Child-local rights survive parent-side removal. The parent stops discovery and relay access for blocked or out-of-scope devices. Discovery, pairing and relay code lives in `FederationHub.cs`, `FederationWorker.cs`, `FederationState.cs`, `FederatedConnections.cs` and `Shared/Federation.cs`.

## Network services and shared printers

### Discover shares on an authenticated RPC channel

Send a normal binary request with `dataLength = -1`. Use the next increasing request ID on that channel. This example assumes discovery is its first request.

```json
{"requestId":1,"operation":"ListNetworkServices","rasterPrintVersion":2}
```

Require a successful response with the matching ID. The following is an excerpt showing the two independent catalogs.

```json
{
  "requestId": 1,
  "networkServices": [
    {"id":"257ade0a-fdeb-420a-b710-483db6839d90","name":"Lab","protocol":"Both","port":7788,"access":"Both"}
  ],
  "rasterPrintVersion": 2,
  "printers": [
    {"id":"5ca7e65c-322a-414a-b527-12fc20bc579e","name":"Office",
     "defaultResolution":{"x":600,"y":600},
     "resolutions":[{"x":600,"y":600},{"x":300,"y":300},{"x":600,"y":1200}]}
  ]
}
```

- `networkServices` contains authorized, enabled services. `protocol` is `Tcp`, `Udp` or `Both`. `access` is `Send` (client to service), `Receive` (service to client) or `Both`. Treat a missing catalog as unsupported. Use `port` as the default for a new local listener. For a service published by another device, this is the server listener port if configured. Otherwise it is the original service port. Preserve the user's chosen local port when this suggestion changes. Relay requests identify the share by ID. The target host stays private.
- Require version 2 on **both** sides for print discovery. Only a matching request gets `printers`. A matching reply version alone does not guarantee a compatible catalog. An empty list means no authorized entries. A missing printer list disables printing. Do not fall back to raster v1 or PDF upload.
- Validate nonzero GUIDs unique within each catalog, nonblank display names of at most 100 UTF-16 code units without control characters, valid enums and ports in 1–65535. Treat names as untrusted display text. Key local preferences by Windows user, full server fingerprint and share GUID. A drive mount is unnecessary.
- File permissions, network directions and `Print` are independent. Grants come from the authenticated device's groups, including applicable built-in All rules. An explicit deny wins even for Administrator. Discovery is a snapshot. The server authorizes again on open and can terminate active work when the device, share, target or rights change.

### Switch a new connection to relay mode

For **each TCP connection, UDP peer association or print job**, open a separate TCP connection, repeat the full authenticated handshake and wait for encrypted success. Use the enrolled identity with `binaryPayloads = true`, `deviceName = null`, `allowGenerationRenewal = false` and `inviteEnrollment = false`. Check `supportsNetworkServices` for network relays. Send the relevant open as **the first application RPC**, `requestId = 1`. Never precede it with `ResumeSession`, a ping or discovery. The server dispatches the first request specially and closes the connection when that operation finishes. No file-session ticket or mutation receipt applies.

This transport has independent keys and counters but may attach to a nearly expired device generation. Respect the remaining lifetime and negotiated budgets. Generation replacement and expiry interrupt the encrypted transport even while data is flowing. Network services can negotiate a fresh transport for the existing application socket. Printers and legacy network streams have no midstream resume. The default per-device cap is 128 combined relay and print associations across generations, including detached network leases. A client-published network stream uses one relay slot on each device. The publisher control socket uses only a global connection slot. Pace new and resumed handshakes across listeners for the same server, and start the individual attempt timeout after taking a handshake slot.

Every legacy network, VPN or raster relay frame is an authenticated encrypted record whose **plaintext** is exactly one of the following byte sequences. The ordinary nine-byte binary RPC header is absent inside this frame kind.

| Hex plaintext | Meaning |
|---|---|
| `03 00` followed by payload | Data, up to 65,536 payload bytes. The operation may impose tighter bounds. |
| `03 01` exactly | End marker. Any payload is invalid. |

Reject an unexpected kind, flag, oversized frame or data after an end marker in the same direction. The enclosing record provides the length, counter and GCM tag. An unverified socket EOF cannot substitute for an authenticated end marker or print acknowledgement.

### TCP and UDP

Use the selected service ID as the `handle`. For the original protocol without resumption, omit `relayVersion`, `relayTicket` and `relayReceived`. Specify one advertised protocol per connection, even for `Both`. Keep all other fields at their defaults, including `path` equal to a single backslash and `dataLength = -1`. Only the server chooses and resolves the destination.

```json
{"requestId":1,"operation":"OpenNetworkService","handle":"257ade0a-fdeb-420a-b710-483db6839d90","networkProtocol":"Tcp"}
```

Wait for a kind-2 RPC reply with ID 1. Check `error` first. Possible setup failures include `InvalidParameter`, `AccessDenied`, `NetworkServiceUnavailable` and `NetworkServiceBusy`. On success interpret `networkAccess` as the latest grant. Intersect it with the cached directions, reject an empty or unknown grant, and forward only permitted directions. After a legacy open the channel carries only kind-3 frames. An access change may close the socket without a final RPC.

| Mode | Data and shutdown |
|---|---|
| `Tcp` | Stream ordered chunks of 1–65,536 bytes. Handle partial writes. Send `03 01` on local send EOF. On a received end marker, half-close the local socket's send direction and continue the other direction. With no receive grant the server immediately ends its direction. Reset the local stream on truncation or authentication failure. Never replay bytes on another connection. |
| `Udp` | Carry exactly one datagram per frame, including zero-length datagrams, up to 65,507 bytes. The frame contains no source or destination address. Keep one association per local source IP and port and return replies only to that peer. An end marker terminates the association as a unit. The server connects one UDP socket to its configured target. |

#### Resumable network services

If the authenticated ready response advertises `supportsRelayResume: true`, use `relayVersion: 1` on the first open. Keep `relayTicket` empty and `relayReceived` zero. On success require version 1, a fresh nonempty server-issued GUID ticket, a zero delivery count and a valid grant. Missing default-valued fields mean zero. A peer without this capability uses the legacy flow above. Never downgrade a negotiated connection or silently open the target again after an ambiguous failure.

For example, to resume an existing stream after delivering 32 server records, send this as the first RPC on a **fresh authenticated transport**.

```json
{"requestId":1,"operation":"OpenNetworkService","handle":"257ade0a-fdeb-420a-b710-483db6839d90","networkProtocol":"Tcp","relayVersion":1,"relayTicket":"3fea9512-b921-4488-84da-90bcd57a0c55","relayReceived":32}
```

Each successful attachment switches that transport to kind 4. Inside the encrypted record, send `04 || type:u8 || number:i64le || payload`. The header is ten bytes. Use nonnegative signed 64-bit numbers. These are application delivery counters, independent of each transport's GCM sequences.

| Type | Permitted contents |
|---|---|
| 0 | TCP data of 1 to 65,536 bytes with the next consecutive number starting at 1. For UDP use number 0 and one complete 0 to 65,507-byte datagram. |
| 1 | TCP FIN, no payload. Consume the next number and half-close the receiving socket's send direction. Never accept later data in this direction. |
| 2 | TCP cumulative acknowledgement, no payload. The number is the highest consecutive delivery, including FIN. It must be positive, nondecreasing and no higher than the sender's last issued record. Acknowledgements consume no delivery number. |

- Keep independent counters in each direction. Commit only after the entire socket write or half-close succeeds. Queue a cumulative acknowledgement every eight records and immediately on FIN. Serialize sends, but keep reading while a send waits for space. A newer acknowledgement may replace an unsent lower count. After a FIN, keep the opposite direction open and drain the last acknowledgement before teardown. Once both FINs and their acknowledgements have been delivered, the server releases the relay slot immediately. Interrupted connections retain their normal recovery window.
- Allow at most 1,024 unacknowledged records and 16 MiB of unacknowledged payload per TCP direction. The reference sender starts with 4 MiB of buffer space and can grow after the first acknowledgement with [limits based on current memory use](crypto-sessions.md). Return acknowledged buffers promptly, even during idle periods, once the sender is finished using them. Smaller send windows are interoperable if they can always reach the next acknowledgement.
- Process incoming acknowledgements even while a local socket write is waiting. A sequential echo server, for example, can stop reading until its reply drains. Keep one bounded, ordered delivery queue per connection large enough for the peer's send window. Check sequence numbers at enqueue, deliver FIN after all preceding data and report only completed writes when reattaching. Discard undelivered queued copies on detach so the peer can replay them. An indeterminate partial delivery ends the association.
- Reauthenticate after transport loss with the same device and pinned server. Preserve the original sockets. Send the same ticket, share ID and protocol plus your cumulative delivery count. Check the ticket, version, directions and the peer's delivery count in its reply before sending data. Only retransmit retained records above that count, in order, with fresh encryption. UDP keeps its existing target socket with both counts at zero. Never retransmit an uncertain datagram.
- The server requires the same enrollment and original target, checks current authorization, and allows one attached transport. It retains a detached association for at most 12 seconds. Retry a short overlap (`NetworkServiceBusy`) or transient handshake failure with bounded backoff. The reference client allows nine seconds total. Each retry allows up to three seconds for the handshake after local admission and up to six seconds for the relay reply, within that same deadline. When the viewer reconnects first, the server waits up to 4.5 seconds for the publishing device within the existing detach deadline. A missing or expired ticket (`NetworkServiceExpired`), revoked access, invalid counters, failed authentication or lost target is terminal. Reset a truncated TCP stream. A server restart discards tickets.
- The reference client buffers up to 512 outgoing UDP datagrams or 1 MiB per local peer, whichever comes first. For RTSP applications, interleaved RTP over TCP carries media and control through the one shared port. The relay does not interpret RTSP or open negotiated ports.

The service uses a 10-second target-connect timeout and idle limits of two hours for TCP and two minutes for UDP. Only application traffic and FINs refresh the idle clock. Reauthentication retains both the deadline and each endpoint's reserved relay slot. A failed connection must signal an error to the application if it has not already received an orderly FIN. The UDP hop between client and server still uses the encrypted TCP transport. The server-to-target hop uses the target's native protocol, so an application that needs end-to-end security must supply it.

**Local listener security.** Require explicit opt-in per service, persist the chosen port, validate it and acquire per-user protection **before** binding. Bind exclusively on `127.0.0.1`, reserve the same port for both protocols when advertised together, and roll back all reservations on failure. Loopback alone is shared by local accounts. The Windows client uses Windows Filtering Platform rules scoped to the user's SID and holds protection through listener shutdown. If equivalent isolation is unavailable, keep the listener closed. Bound simultaneous peers and buffered datagrams. Disable forwarding when a confirmed catalog removes access. A transient discovery failure alone does not revoke a live independent connection. On startup, wait for a confirmed grant before forwarding.

### Raster print protocol v2

**Choose the mode before rasterizing.** A usable printer has 1–128 unique `{x,y}` pairs, each axis an integer in 1–32,767 DPI, and a default pair in that list. A missing default and missing or empty list mean unavailable driver capabilities. Wait for refreshed capabilities. Treat inconsistent catalogs as invalid. Offer only the reported pairs, preserving asymmetric modes. Never combine independently chosen axes. The server verifies the effective driver settings and may cache discovery for 60 seconds, or 10 seconds when unavailable.

Snapshot the user's preference when capturing a job. An explicit pair must still be available when delivering it. Otherwise require a new selection. In Automatic mode use an identifiable supported local job DPI, then fall back to the server queue default. The Windows client uses its own Printers tab for the remote choices, a private Windows queue and a verified spooler peer. It accepts a local PDF up to 32 MiB, renders it locally and keeps staging files private. Other clients can use a different local renderer. No PDF, image container, driver settings blob, print language or raw spooler command belongs on the wire.

Render each page to tightly packed, top-down, left-to-right **BGRX32** pixels. The reference client composites onto white and writes bytes `B G R FF`. Convert physical dimensions independently on each axis using `round(inches × dpi)` with positive half values rounded up. A Windows device-independent pixel is 1/96 inch. Keep one DPI pair for the entire job. Reject out-of-budget jobs before allocating large buffers. Render in strips if needed. Avoid spending the short transport lifetime on rendering by staging before connecting.

The first kind-1 request uses the following metadata. Put the manifest alone in the binary data tail. Omit `data` from JSON or set it to null. Omit unrelated fields. The server checks all parsed RPC options against the expected defaults.

```json
{"requestId":1,"operation":"OpenRasterPrintJobV2","rasterPrintVersion":2,"handle":"5ca7e65c-322a-414a-b527-12fc20bc579e","length":65560}
```

| Manifest byte offset | Encoding | Field |
|---|---|---|
| 0 | 8 ASCII bytes | `BSBGRX02`, no terminator |
| 8 | signed int32 LE | Page count `N` from 1 to 100 |
| 12, 16 | two signed int32 LE | Horizontal and vertical DPI |
| `20 + 8i`, `24 + 8i` | two signed int32 LE | Pixel width and height for page `i`, zero-based, each 1–65,535 |

Require exactly `20 + 8N` manifest bytes. Use checked 64-bit arithmetic for `P = sum(width × height)`, with `P ≤ 256,000,000`. Metadata `length = 4P` counts only the complete document's pixel bytes. For the example above, the two pages are 3 × 2 and 128 × 128 at 600 × 1200 DPI. The manifest has 36 bytes.

```text
42 53 42 47 52 58 30 32  02 00 00 00  58 02 00 00  B0 04 00 00
03 00 00 00  02 00 00 00  80 00 00 00  80 00 00 00
```

**Use this three-stage exchange.** Each acknowledgement is an ordinary kind-2 RPC response. Require the expected `requestId` and no `error` before advancing.

1. Wait for acknowledgement **1** after the manifest. The server checks authorization, availability, DPI and budget. For `L = length` and `F = ceil(L / 65536) + 1`, the client’s outgoing counters **after sending the manifest** must satisfy `framesSent + F < maxFrames` and `bytesSent + L + 2F < maxBytes`. The extra frame is the commit. The byte counts are encoded plaintext bytes.
2. Concatenate the page rasters in manifest order, with no separators. Send kind-3 data frames of exactly `min(65536, remaining)` payload bytes, crossing page boundaries when necessary. In this example the two payload lengths are 65,536 and 24. Wait for acknowledgement **2**. No job has been committed yet.
3. Recheck transport validity. Durably mark the job as committing **before** emitting exactly one `03 01` record. Wait for acknowledgement **3**. Success means submission to the Windows spooler, with no guarantee of physical output. Close this dedicated transport.

One device may submit one print job at a time, with four concurrent jobs across the server. A five-minute server deadline also applies, subject to earlier transport expiry. Before commit, transient failures such as `PrinterBusy`, `PrinterUnavailable` or an interrupted upload can be retried from the beginning on a fresh authenticated connection with backoff. Refresh stale capabilities. Surface `ResolutionUnavailable`, `PrintBudgetExceeded`, `InvalidPrintDocument`, `AccessDenied` and `Unsupported` for corrective action. After a commit may have been sent, a lost final acknowledgement or process restart means **outcome unknown**. Never automatically replay this job. A `PrintFailed` result can follow partial output. Ask the user to check the queue and printer.

## Data Drop

Version 3.1.0 adds optional binary RPCs to the authenticated file connection. Use ordinary request IDs, defaults for unused fields and no outcome IDs. The server terminates each encrypted connection and is trusted with file contents. Each transfer sends a single file. There is no offline delivery, filesystem mount or automatic execution. See [message types and validation](../Shared/PeerProtocol.cs), [client](../BijouShare.Client/PeerClient.cs) and [server](../BijouShare.Server/DataDrops.cs).

| Operation | Request | Successful reply |
|---|---|---|
| `DropPoll` | Set `directory` true only when receiving is configured and enabled. Start at `offset=0`. | Binary data contains UTF-8 JSON `{peers, incoming}`. When `more` is true advance by the number of peers, up to 256 per page. Offers repeat across pages. |
| `DropCreate` | `handle` is the drop ID. `destination` is the full recipient fingerprint, `path` a single safe filename, `length` between 0 and 1 TiB. | `handle` is the transfer ID for all subsequent operations. |
| `DropWait` | Sender checks the transfer ID. | `more` means waiting for acceptance. `existed` means the receiver finished. This last status consumes the transfer. |
| `DropAccept` | The recipient accepts one transfer. | Verify that `length` agrees with the offer before writing. |
| `DropPut` | Sender supplies a sequential `offset` and binary data of exactly min(262144, bytes left) after acceptance. | If `more` is true the buffer was full. Retry that exact block later. Otherwise advance. |
| `DropRead` | Receiver supplies the next sequential `offset`. | If `more` is true no bytes are ready. Poll later at the same offset. Otherwise verify and write the full block. |
| `DropFinish` | Receiver confirms it saved all bytes, including a zero-length file, after flushing and committing the destination. | Sender can now collect the final status with `DropWait`. |
| `DropCancel` | Either party cancels or declines. | The server discards an unfinished offer and its buffered blocks. Once `DropFinish` succeeds, a late cancellation leaves the final status available to the sender. |

A peer contains `dropId`, `dropName`, `fingerprint` and `name`. An incoming offer contains `id`, `sender` (a peer), `fileName` and `size`. Deduplicate by transfer ID. Show names for convenience and use the server pin and full sender fingerprint for trust decisions. Receiving defaults off. Confirm each offer unless the user explicitly opted into automatic acceptance. Reject path components, alternate streams, Windows device names and invalid sizes. Create a new file without overwriting existing content, clean up incomplete files and never infer success from a disconnect.

Renew presence more frequently than 25 seconds. Poll with receiving disabled to withdraw immediately and cancel unfinished inbound transfers. Lack of progress for two minutes expires a transfer. File blocks wait in RAM, up to four per transfer and 32 MiB across the server. Each participant needs access to the same enabled drop. Explicit denies take precedence and the server rechecks both enrollments as the transfer advances. Treat a lost reply as ambiguous. A recipient may already have saved the file.

### Recovering Data Drop requests since 3.1.1

When the peer descriptor includes `retrySupported: true`, give each logical create, accept, put, read, wait and finish request a fresh nonempty GUID in `dropCommand`. If the connection breaks before the reply arrives, authenticate again and retry the same operation, fields and bytes with the original GUID and `recoveryAttempt: true`. Transport request IDs still follow the new socket's sequence. A normal response asking the caller to wait completes the command. Use a fresh command ID for the next poll.

The server checks enrollment and permissions again on recovery. It can return a previously created offer, confirm an accepted write or return the last read block without advancing the offset twice. The next read offset or finish acknowledges the prior block. Final receipts are bounded to 512 and expire after 60 seconds. If a receipt is unavailable, do not create a replacement offer automatically. A file may already have been saved. A batch consists of independent offers and each result should be reported separately.

Keep the local save result separate from the sender's receipt. If the recipient committed a file and lost the final reply, keep the file and report its actual saved name. On the sending side, exclude confirmed deliveries from any retry selection. Ask the user to check unconfirmed files with the recipient first.

## Publishing resources from a client

A publisher opens an extra authenticated binary connection to the selected server. Only the device resolves its local path, queue or destination address. The server administrator chooses individual offers, which are tied to the original enrollment and opaque source ID. The consuming device uses ordinary file, network and printer operations against the server-assigned share ID. Relay connections are encrypted separately on each hop.

Starting in 3.1.4, a server administrator can also enable an IPv4 loopback listener on a published network service. A local app on the server PC uses the configured port. For each TCP connection or UDP sender, the server requests a bidirectional `ConnectNetwork` attachment over the existing authenticated publisher connection. The same ticket and renewal rules apply. Only the server administrator can configure the listener. The publisher advertises its original port and protocols as usual. Remote clients still use their own device identity and the access granted by their groups.

1. Send `OpenPublisher` as request 1 with a binary UTF-8 JSON array of 1–64 [PublishedShare](../Shared/PeerProtocol.cs) descriptors. Each carries a stable, nonempty GUID `id`, a `name` and a `kind`. A `File` sets `directory` for a tree. A `Network` specifies `protocol` and `port`. A `Printer` includes a printer descriptor with the same ID and name and valid resolution options. A new control connection replaces the previous publication for this enrollment.
2. After acknowledgement, receive commands as RPC responses with a binary UTF-8 JSON `{id, request}` payload. Reply with an RPC response echoing the nested request ID. Commands are serial. Answer `Ping` with an empty success. Reject unknown sources and operations. The publication owns all file handles. Release them on withdrawal or when resumption fails.
3. For a file source the only operations are `Stat`, `List`, `Open`, `Read` and `Close`. An empty path refers to the exported root. Resolve forward-slash-separated names underneath that root and reject links, traversal and aliases. Return normal entries, directory pages, private handle IDs or binary read data. Clients enforce read-only access locally even when the server grants wider rights.
4. For `ConnectNetwork` and `ConnectPrinter`, acknowledge the command and start an outbound auxiliary connection authenticated as the same device. Limit simultaneous opening handshakes to leave room for other connections from the same address. Retry transient connection failures with backoff only before sending `AttachPublisher`. Send `AttachPublisher` as request 1 with the command’s one-use ticket in `handle`. Check the reply's `handle` against the chosen source ID before touching that resource. A service connects to the locally configured endpoint, sends a ready response with request ID 1, then runs the server side of the relay protocol with the granted access. Version 3.1.1 supports resuming the same service socket after a short interruption, as described below.
5. A printer receives a raster v2 request for its source ID, exact-length uncompressed relay frames and a final end frame. Revalidate the manifest, DPI and complete job before submission to the selected local queue. Reply with request ID 1 on success. Never accept remote spooler commands or arbitrary document formats.

See [publisher hub](../BijouShare.Server/PublisherHub.cs), [file proxy](../BijouShare.Server/PublishedFiles.cs) and the [two-device checks](../tests/AndroidProtocol/PeerChecks.cs). Server application supervision belongs exclusively to the local administrator console. There is no device RPC to launch, inspect or stop an executable.

### Publisher recovery in 3.1.1

Send `publisherVersion: 1` on `OpenPublisher`. A nonempty response `handle` is the publication ticket. Hold it in memory. After a transport interruption, use a fresh authenticated connection and submit the same catalog bytes, version and ticket in `handle`. The server allows a 12-second reattachment interval for the same enrollment and catalog. It never grants additional time or operations to the retired cryptographic generation. A successful response must echo the ticket. Stop on revocation or identity mismatch. On a failed resume, discard handles and create a new publication only while the user still wants to share.

Keep the last control command and its reply through a reattachment. If the outstanding command is repeated, check its entire contents and replay the reply without opening the resource twice. The next command acknowledges the previous one. While waiting for a command, a deliberate withdrawal can send a response with request ID zero, the publication ticket in `handle` and error `PublisherClosed`. A broken transport eventually expires even if that message is lost.

For `ConnectNetwork` with `relayVersion: 1`, preserve the local socket and relay counters through reconnection. The consumer resumes with its own relay ticket as usual. The publisher sends `AttachPublisher` on a new authenticated connection with request ID 1, the original network command handle, relay version 1 and `relayReceived`. The server pairs the two authenticated endpoints, checks current permissions, and returns the source ID in `handle`, the original network command handle in `relayTicket` and the other endpoint's delivery count in `relayReceived`. Apply that acknowledgement before replaying outstanding TCP records. UDP counts stay zero and datagrams are never replayed. Print jobs do not use this mechanism. See the [forced renewal test](../tests/AndroidProtocol/PublisherRenewalChecks.cs).

## VPN shares

VPN version 1 is an optional extension of wire v7. It uses a separate, mutually authenticated connection for each membership. Neither side needs a mounted drive. The server terminates encryption, routes packets between members, and encrypts each outgoing copy with the target transport's keys. There is no direct route to the host LAN, the internet, other VPNs, or the server's own interfaces.

### Discovery and joining

1. Add `"vpnVersion":1` to `ListNetworkServices`. It can coexist with `rasterPrintVersion`. A compatible response includes `vpnVersion:1` and `vpns`, an array of authorized `{id,name,subnet,gatewayStatus}` records. The optional boolean `gatewayStatus` advertises HTTP status and ICMP echo support. Treat its absence as false. Treat missing or unsupported capability as unavailable. A share's ID is a GUID. Key memberships by the full server fingerprint plus share ID. Display the name as untrusted text.
2. Require canonical private IPv4 CIDR in `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16` with prefix 16–30 and all host bits zero. Reject duplicate IDs, overlapping ranges, any intersection with local assignments or non-default routes, and a route that would capture the server connection. Recheck immediately before installing an address. Require user consent for each exact subnet and for any change. Windows Wintun adapters are machine-wide.
3. Open a fresh unnamed binary transport using the enrolled identity. After Ready, send these two kind-1 RPCs in order, waiting for each kind-2 response and checking its request ID and error. No file lease or receipt applies. Put a **300-byte DHCPv4 message** in each RPC's raw data tail. Do not encapsulate the DHCP messages in IP, UDP or Ethernet. DHCP requires no physical UDP listener. If the server advertises `gatewayStatus` and the client supports echo, include `"acceptVpnEcho":true` on `OpenVpn` only. Omit it otherwise. The router sends no ICMP to clients that omit this flag.

```jsonl
{"requestId":1,"operation":"OpenVpn","vpnVersion":1,"acceptVpnEcho":true,"handle":"257ade0a-fdeb-420a-b710-483db6839d90"}
{"requestId":2,"operation":"RequestVpnLease","vpnVersion":1,"handle":"257ade0a-fdeb-420a-b710-483db6839d90"}
```

The first exchange is DISCOVER → OFFER. The second is REQUEST → ACK. Both replies must echo `vpnVersion:1` and include exactly 300 payload bytes. The server allows 10 seconds to finish negotiation after the first request. A failure uses an ordinary correlated RPC error, including `AccessDenied`, `InvalidParameter`, `VpnFull` or `VpnAlreadyJoined`. Stop on a bad response. A user who selects Leave, declines the adapter or encounters a conflict after receiving the ACK should release the lease where possible.

**Optional mobile handover (3.0.6).** On Join, generate a fresh nonzero GUID from 16 random bytes and store it in the encrypted profile for this server, enrollment, VPN and subnet. Send it as `vpnHandoverId` on the encrypted `OpenVpn` request only, including on the initial join. Keep it out of logs and links. Reuse it across network changes and app restarts. Discard it on Leave or disconnect. A new join gets a new value.

Each reconnect needs fresh authentication, current permissions and a complete DHCP exchange. At REQUEST, a matching nonzero ID on the same authenticated device lease lets the router atomically replace a stale peer. The old tunnel loses forwarding rights and the new transport negotiates its own datagram path. Without a matching ID, a second attempt to take over an active lease returns `VpnAlreadyJoined`. Older servers may ignore the extension and require waiting for the prior socket to close.

### DHCP profile

Use the exact bytes below. Fill all unspecified bytes with zeros. Multibyte DHCP numbers and IPv4 addresses use network byte order. Choose a new random 32-bit transaction ID for each negotiation. Use the same value throughout all four messages. The server uses the authenticated enrollment as the lease identity. The synthetic hardware address is only a consistency check.

| Offset | Contents |
|---|---|
| 0–2 | `01 01 06` on requests, `02 01 06` on replies |
| 4–7 | Transaction ID |
| 16–19 | Leased address on OFFER and ACK only, zero on requests |
| 28–33 | First six decoded bytes of the device fingerprint. Set the first byte to `(byte & 0xFC) + 2` |
| 236–239 | Cookie `63 82 53 63` |
| 240 onward | Exact options in the order below, then `FF`, then zeros to 300 bytes |

Each option is a one-byte tag, a one-byte length and its value. Option 53 has length 1. All others have length 4. Tags and type values in the following table are decimal. The server identifier is the network address plus one. Valid leases run from the network address plus two through the broadcast address minus one.

| Message | Ordered options |
|---|---|
| DISCOVER | 53 = 1 |
| OFFER | 53 = 2, 54 = server identifier, 1 = mask, 28 = directed broadcast, 51 = 3600 seconds |
| REQUEST | 53 = 3, 54 = server identifier, 50 = offered address |
| ACK | 53 = 5, 54 = server identifier, 1 = mask, 28 = directed broadcast, 51 = 3600 seconds |

Validate every field and option, including agreement with the reviewed subnet and exact IP from the OFFER. Configure only the leased address and prefix on a new layer-3 interface with MTU 1400. Never install DNS settings, forwarding or a default route. The first host (network address plus one) is the DHCP server identifier and virtual router.

### Optional VPN game datagrams

Version 2.10.0 permits one UDP path alongside each authenticated VPN TCP connection. The two client-to-router hops negotiate independently. TCP alone remains sufficient. Never send a game packet directly to another player's public address.

1. Only if the encrypted Ready advertises `supportsVpnDatagrams:true`, a client may add `"acceptVpnDatagrams":true` to **OpenVpn**. Omit this field on **RequestVpnLease**. Only a negotiated ACK may contain a nonzero `vpnDatagramId` GUID. An absent or zero value means TCP only.
2. Use the IP address and port of the connected TCP peer for UDP. The server requires the source IP to match the authenticated TCP connection and pins the UDP source port on the first authenticated full-size probe. Discard the path on transport retirement. A new handshake requires fresh negotiation, keys, route ID and counters.
3. Derive `root = D("vpn datagram root")` using the same hybrid secret and transcript as the TCP handshake. Let `binding = guidBytes(shareId) || guidBytes(vpnDatagramId)`. Each GUID occupies 16 bytes in .NET `Guid.TryWriteBytes` order (first three fields little-endian, last eight bytes unchanged). Derive each UDP key as follows, then erase the root.

```text
K(label) = H(00 00 00 01 || root || ASCII("BijouShare-v7/key-schedule/") || ASCII(label) || binding)
client to server = K("vpn client datagrams")
server to client = K("vpn server datagrams")
```

Each UDP payload contains `guidBytes(vpnDatagramId) || uint64be(sequence) || ciphertext || tag[16]`. Use AES-256-GCM with the first 24 bytes as associated data and `00 00 00 00 || uint64be(sequence)` as the nonce. Increment the independent per-direction sequence from 1 for **every** encryption, including probes and failed sends. No TCP frame header or relay kind byte is present. Reject packets outside 68–1,320 wire bytes, unknown routes, zero or out-of-budget sequences, duplicates and sequences at least 128 behind the highest accepted sequence. Only commit replay-window changes after authentication. The reference receiver stops checking this UDP key after 32 failed tags. Ignore invalid traffic without answering. Count encrypted and authenticated packets, including probes, against the parent transport's directional frame and plaintext byte budgets.

**Return-path checks.** A probe is a type byte, a 16-byte client challenge and a 16-byte server cookie. Use fresh cryptographic randomness for challenges and new cookies. The client sends type 0 with the latest cookie (initially zeros), padded with zeros to 1,280 plaintext bytes while establishing or restoring reachability. Use 33 bytes while active. The server echoes the challenge and length with a new cookie. It returns type 2 if the previous cookie matched within 1,250 ms, otherwise type 1. The client accepts a reply only for its most recent unanswered challenge within that interval. On type 1, immediately send a new challenge with the returned cookie. Type 2 confirms the path. Each end needs a fresh confirmation to use UDP. Probe every 250 ms while active or 750 ms while inactive. Android pauses probes after 30 seconds without eligible traffic. The first eligible packet in either direction wakes probing. Continue using the encrypted TCP tunnel until UDP reachability is confirmed again.

**Data.** The plaintext starts with `45` hex and holds one validated IPv4 unicast UDP packet to another leased member, up to 1,280 bytes including the IPv4 header. Apply all packet, lease and permission checks below. Keep broadcasts, TCP, ICMP, gateway and larger packets on the encrypted TCP stream. If a send fails or confirmation expires, use TCP for new packets while probing again. Keep receiving TCP data even when UDP is active. Never replay game packets on timeout.

### Router status and ping

- On a network with `gatewayStatus`, allow TCP to the router on destination port 80 and return traffic from its port 80 addressed to this lease. Construct the status URL from the validated router IP. A connected user can request `GET /` or `HEAD /` over HTTP/1.1 with the literal IPv4 address in `Host`, optionally followed by `:80`. HTTP runs entirely inside the encrypted tunnel. There is no administrative access on this port. Do not proxy this page through an external service.
- The page lists only live authorized members of this VPN. Its active rules table is specific to the requesting lease. It displays enabled grants from matching groups and All, or the implicit Administrator grant, without revealing other members’ permissions. Before joining, tell the user that their device name, full public fingerprint, VPN address and current session duration will be visible to other members. A name is a label, not an authentication credential.
- With echo negotiated, validate ICMPv4 protocol 1, type 8 (request) or 0 (reply), code 0, minimum ICMP length 8 bytes and a valid checksum over the full ICMP message. Apply the same IPv4 header, MTU and source checks as for TCP and UDP. Send only requests to the router and accept only replies from it. Preserve the identifier, sequence and payload in replies. Between distinct active members of the same VPN, the server forwards both types unchanged. Never synthesize replies on behalf of a peer. Drop broadcast, multicast and off-subnet echo. The router limits each sending member to 64 echo packets per second.
- Router status and echo are available to active members independently of the TCP/UDP port grants. These exceptions do not grant TCP port 80 access to another member or enable any other ICMP types.

### Forwarding, renewal and leaving

- After ACK, use the optional datagram path only for eligible packets. For all other traffic send one complete IPv4 packet per encrypted `03 00` relay frame. No Ethernet header, extra length, batching or fragmentation. Accept IPv4 with a 20-byte header, valid checksum, exact total length up to 1,400 bytes, positive TTL and TCP, UDP or negotiated ICMP echo. Reject IP options, fragments, malformed transport headers, incorrect checksums, port zero and UDP ports 67/68. IPv4 UDP checksum zero is allowed.
- The source must be the sender's assigned address. Unicast goes to an active peer on the same VPN or the virtual router services above. Only UDP may use the directed broadcast address or `255.255.255.255`. The server never forwards to the sender or to a different VPN. Broadcast fan-out is limited to 64 packets per second per sender. Queues are bounded and packets may be dropped.
- Peer TCP and UDP are denied by default. Both devices need an enabled group grant for the packet's protocol (TCP, UDP or Both) and original source and destination ports. Any matches ports 1–65535. UDP broadcasts require a matching broadcast grant at both ends. That grant also covers unicast. Names are administrative labels. Enabled grants combine across groups and the built-in All share. Administrator has unrestricted access to enabled VPNs within the packet restrictions above. A permitted delivery allows a matching reverse flow for that pair of leases, protocol and reversed ports for 60 seconds for UDP or 600 seconds for TCP. Each lease tracks up to 4,096 return flows. Return traffic requires the original protocol, ports and any necessary broadcast permission to remain authorized at both endpoints. Disabling the last matching rule blocks existing replies as well as new traffic. A client cannot confer access by choosing its own local routing rules.
- For a deliberate Leave, send an empty `03 01` end marker, close that transport and remove only that adapter. On an unexpected disconnect or generation replacement, authenticate again and repeat DHCP. The server keeps in-memory leases for up to one hour after ACK. A restart discards them. Keep the adapter only for the same approved share, subnet and address. Do not replay buffered IP traffic. When DHCP assigns a different host address on the same approved subnet, dispose of the previous adapter and create a new one after repeating conflict checks. A changed subnet or revoked access requires a fresh Join.
- For a manual Join, the local Windows console opens one authenticated, antiforgery-protected POST stream at `/api/vpns/view` per visible VPN page. The first NDJSON line carries a random 256-bit `viewId`. While visible, the page posts a heartbeat every five seconds. The worker rejects a view when the stream disconnects, the page explicitly closes it, or 15 seconds elapse without a heartbeat. The stream never renews itself.
- Each eligible, visible Join button requests a fresh random 256-bit token with `POST /api/vpns/token`. Bind it in memory to the authenticated console session, view, pinned server, VPN ID and exact advertised subnet. Replace the previous token on a new render. Revoke it when the button leaves the viewport. Close the entire view when the page is hidden or the user navigates away. For `POST /api/vpns` with `join: true`, require the view ID and token, consume the token once and recheck current authorization and network conflicts before reserving the network. Keep these local secrets out of URLs, persistent settings and the remote VPN protocol. Leave and restoration never use a button token.
- The page lifecycle limits stale requests and replay. A compromised console or malware controlling the user session could request its own tokens. The tokens cannot prove a human clicked. The installed LocalSystem service accepts adapter requests only from its own verified, signed-in client worker. It checks the process, installed image, Windows session and SID over a local named pipe and validates the requested private subnet, lease and route conflicts. It creates a new grant for an explicit Join and requires an existing grant for restoration. No additional UAC prompt is shown. The adapter is machine-wide and other local users may use it.
- Only after successful setup, persist the join in the user profile with the pinned server fingerprint, VPN ID, exact canonical subnet, display name and a random grant ID. The protected Windows grant binds the approval to the signed-in SID, server fingerprint, VPN ID and subnet. A profile entry alone cannot authorize restoration. The installed service checks the grant and worker identity, checks for conflicting routes, and owns the restored Wintun adapter until the worker disconnects or the approval is revoked.
- On startup, refresh catalogs for saved memberships even with no mounted drive or web console. Require current authorization, matching identifiers and the same subnet before opening a new encrypted session and obtaining a new lease. Never trigger elevation from background restoration. Retry outages without forgetting the join. Forget the join and revoke the grant on Leave, a confirmed removal of access, a changed subnet or removal of the last pinned endpoint. Keep Leave available offline.

See [wire and packet validation](../Shared/VpnProtocol.cs), [policy](../BijouShare.Server/VpnPolicy.cs), [router](../BijouShare.Server/VpnRouter.cs), [datagram protection](../Shared/VpnDatagrams.cs), [status endpoint](../BijouShare.Server/VpnGateway.cs), [encrypted router tests](../BijouShare.Server/VpnRouterSelfTests.cs) and [client lifecycle](../BijouShare.Client/ClientVpns.cs).

## Local security and recent changes

The file and network protocol remains v7. Do not infer optional features from the application version or from a successful handshake. The following changes since 2.3.1 affect what a compatible client should expect.

| Area | Behavior in 3.1.18 |
|---|---|
| Link handling and connection limits | Opening a WAD link prompts for review. The server limits incomplete handshakes, cryptographic work and established sockets independently. The manual queue expires requests per source. |
| Identity and accounting | Names can collide or change. Authenticated activity records carry the full device fingerprint alongside the label. Administrator actions and unverified attempts do not establish a device identity. The server retains daily UTC logs for one calendar month by default, configurable in days or months. A client should assume accessed paths, times, failures and transfer summaries can be logged. |
| Printer compatibility | The client renders documents locally. Raster v2 carries a validated page manifest, one advertised DPI pair and bounded pixel data. Older print protocols and arbitrary spool formats are refused. A missing compatible catalog means printing is unavailable. |
| File confinement | Version 2.7 enforces object and path checks on the server, including existing handles and both sides of moves. Treat denied and hidden paths as opaque. A privileged service account can widen Windows access but does not give a client permission to bypass share policy. |
| Server administration | Version 2.7 restricts the management site to `127.0.0.1` (default port 5080). Remote clients use the WAD port exclusively. They never need a management password, browser session or Windows administrator credential. |

On Windows the installed server records the console owner's SID at first installation or the first upgrade supporting ownership. A different elevation account can designate the signed-in desktop user during setup. The owner and local administrators may open the console. A SYSTEM install without an owner, or a missing or invalid owner record, allows only local administrators. Ordinary upgrades preserve the existing owner. A portable run uses the launching account.

The tray authenticates the local caller over a named pipe. An authorized caller receives a single-use, port-bound launch ticket valid for 60 seconds, passed in a URL fragment. The browser exchanges it for a per-tab secret and a browser cookie bound to the session for up to four hours. Protected requests need both. Interactive Windows installs create the initial server profile in the installer. The Windows check protects console access, including first-run setup for unattended and portable installations, alongside application login and anti-forgery checks. A port change uses a fresh handoff. Reopen from the tray after a restart. Never implement enrollment by automating this interface.

**Local exposure is a separate security decision.** Scope mounts, handles, listeners, print queues, caches and settings to the local user who enabled them. Windows drive visibility in a user's elevated session requires explicit consent. A network interruption alone must not broaden visibility or revoke the user's saved preferences. Stop exposing resources on confirmed revocation. Do not treat a local-looking drive as trusted content. BijouShare does not automatically mark remote files with Windows Mark of the Web. Never automatically execute a file or interpret a remote path as a command.

**Limits of the security model.** The handshake exposes persistent identifiers and permits traffic correlation. Encryption protects the client-to-server hop. It cannot protect data after delivery to a compromised endpoint, a printer or an unencrypted destination service. A trusted pin must come from outside the connection. Resource limits reduce exposure to overload but do not guarantee availability. This guide specifies interoperability with the implementation and makes no independent cryptographic certification claim.

## Conformance checks

Use isolated identities and disposable shares. Test malformed input against your own decoder. Use a controlled test server for failure injection.

- [ ] Reproduce the fingerprint, transcript, key schedule, binary headers and encrypted records exactly. Include Base64 plus signs, a non-ASCII device name, null auxiliary name, fragmented reads and several records in one TCP read.
- [ ] Change a pin, ciphertext, proof, generation field and authentication tag separately. Reject tampering, replayed or reordered records, impossible lengths and truncated frames. Never release an invite before validating the server proof.
- [ ] Test invite-only rejection, one-use enrollment, reconnect with the same identity, manual approval, block and forget. Verify that renames preserve both pins and that a new identity inherits no permissions.
- [ ] Exercise `Create`, `Attach`, `Replace` and a losing concurrent proposal. Check time, byte and frame retirement in both directions. Simulate power loss, resume a detached lease, then repeat after server restart with a different ticket.
- [ ] Compare the bytes from a known file. Test paging through filtered directories, explicit deny with Administrator, removal of access on an open handle, invalid paths and link escapes. Query a lost mutation result and verify an append occurs at most once.
- [ ] For network relays, verify both one-way grants, TCP half-close, empty UDP datagrams, revocation and rejection of a second local account. For printing, check asymmetric DPI, invalid manifests, exact chunk boundaries and lost acknowledgement after commit. Verify no duplicate submission.
- [ ] Check UDP probe confirmation, reordered packets, duplicate rejection, tag corruption, permission changes, key retirement and TCP fallback on a blocked UDP port.
- [ ] Join two disjoint VPNs, reject overlapping routes, verify a permitted game port and its reverse traffic, then check broadcasts never cross VPNs. Test stale and replayed Join tokens, navigating away, tab closure, spoofed addresses, changed group permissions, lease reuse and releasing one adapter while the other continues. Restart the client with no open console and verify saved joins, offline Leave, a changed DHCP address and refusal to restore a modified subnet.
- [ ] Check that diagnostics never contain invitation secrets, private keys, session keys, browser tickets or raw file and print payloads.

### Reference code and tests

| Concern | Repository sources |
|---|---|
| Link and per-user trust | [WadUri](../BijouShare.Client/WadUri.cs), [PendingServerLinks](../BijouShare.Client/PendingServerLinks.cs), [ClientSettings](../BijouShare.Client/ClientSettings.cs) |
| Message schemas and proofs | [Models](../Shared/Models.cs), [AuthenticatedClient](../Shared/AuthenticatedClient.cs), [Security](../Shared/Security.cs), [HybridSelfTests](../Shared/HybridSelfTests.cs) |
| Framing and renewal | [Transport](../Shared/Transport.cs), [CryptoSessionPolicy](../Shared/CryptoSessionPolicy.cs), [CryptoSessionRegistry](../BijouShare.Server/CryptoSessionRegistry.cs), [v7 implementation record](crypto-sessions.md) |
| Enrollment and dispatch | [FileServer](../BijouShare.Server/FileServer.cs), [Invites](../BijouShare.Server/Invites.cs), [ConnectionAdmission](../BijouShare.Server/ConnectionAdmission.cs), [State](../BijouShare.Server/State.cs) |
| Files and recovery | [RpcEncoding](../Shared/RpcEncoding.cs), [RemoteConnection](../BijouShare.Client/RemoteConnection.cs), [FileSessionLeases](../BijouShare.Server/FileSessionLeases.cs), [OperationReceipts](../BijouShare.Server/OperationReceipts.cs), [FileService](../BijouShare.Server/FileService.cs), [ExportPathGuard](../BijouShare.Server/ExportPathGuard.cs) |
| Services and printing | [NetworkRelayServer](../BijouShare.Server/NetworkRelayServer.cs), [PrinterProtocol](../Shared/PrinterProtocol.cs), [PrinterProtocolSelfTests](../Shared/PrinterProtocolSelfTests.cs), [PrinterJobServer](../BijouShare.Server/PrinterJobServer.cs), [PrinterListener](../BijouShare.Client/PrinterListener.cs) |
| Local administration and activity | [ServerConsoleAccess](../BijouShare.Server/ServerConsoleAccess.cs), [ServerTrayEndpoint](../BijouShare.Server/ServerTrayEndpoint.cs), [AuditLog](../BijouShare.Server/AuditLog.cs) |

To run the reference checks from the repository root on Windows with the [build prerequisites](build.md), use PowerShell.

```powershell
dotnet build BijouShare.slnx -c Release
.\BijouShare.Server\bin\Release\net10.0-windows\BijouShare.Server.exe --self-test
.\BijouShare.Client\bin\Release\net10.0-windows10.0.17763.0\BijouShare.Client.exe --self-test
```
