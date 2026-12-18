# Peer authentication

**Status: released opt-in implementation since 0.5.0 (Stage B Phase 2 maintenance items closed in 0.5.1; external P-256 signer, flood fairness, and order-free policy added in 0.5.2); project-owner Stage B audit completed, independent external cryptographic audit planned for a later release.**
Peer authentication is compiled by default on OpenSSL and Windows BCrypt builds
(see [build option](#build-option)), while the runtime socket policy
(`SRTO_ROBOTWEAX_PEERAUTH_POLICY`) remains `OFF` by default so wire output is
unchanged unless explicitly opted in. The Stage B security review for 0.5.0 was
conducted by the project owner rather than an independent third party; an
independent external audit is planned for a later release. Items marked *open*
need a decision. Items marked *assumption* could not be verified in this
repository.

The current private implementation provides the record codec, transcript hashing,
two-stage key schedule, secret cleanup and a complete three-message proof
exchange using pinned P-256 identities. The OpenSSL and Windows BCrypt providers
implement P-256 key generation/import, public-point validation, ECDH and ECDSA;
Mbed TLS currently returns `Error::unsupported` for those operations. The
`P256Key` interface exposes public keys and cryptographic operations and keeps
private scalars internal to the provider.

The native runtime can now import a completed exchange into a fresh
`CryptoSession`: key 4 authenticates KM and FEC using the peer-authentication
label, and keys 5/6 wrap the caller/listener transmit material without further
PBKDF2 work. Keys 7/8 authenticate the two directions of ACP1 runtime controls
when ACP1 is active. Both directions generate fresh AES-GCM material and wait
for KM confirmation. Legacy handshake proofs, optional-encryption fallback and shared
group schedules are rejected for imported sessions. The runtime erases its
passphrase copy on import; the exchange owner still owns its cached flights
and must destroy the exchange on completion or failure.

The datagram codec recognizes and validates PEERAUTH records and retains the
exact received handshake payload, including unknown extensions and their order.
Setup inbox forwarding and the retry encoder preserve those bytes while allowing
the outer packet timestamp and destination to change. The legacy handshake
machine refuses PEERAUTH records rather than accepting them without proof checks.

The experimental POLICY, KEY and TRUSTED socket settings are implemented.
Scalar and point validation happen before replacement; private scalars are
write-only and erased on replacement, close and destruction. The options layer
holds the raw scalar because each admission imports it into a provider handle.
A provisional child copies its listener's credentials so that a listen callback
can replace them; the scalar is erased from the child once its admission has
taken it, and from a caller once connect completes or fails, so only listening
and unconnected sockets retain it. Policy and the pinned set stay readable. REQUIRED rejects incompatible
configuration in both setting orders, including group option templates.

A private admission coordinator now owns the proof-to-runtime transition. It
keeps crypto private until both runtime KM directions are confirmed, preserves
public retry payloads while erasing duplicate key schedules and passphrases,
and cancels pending admission on timeout or close. A packet adapter now combines
it with the existing HSv5 transport validator: discovery/cookie checks precede
public-key work, all three proof flights retain their exact payloads, and runtime
KM envelopes must authenticate before installing keys. Transport negotiation and
crypto remain inaccessible to the embedding owner until confirmation completes.
The adapter accepts the existing stateless-listener admission result and routes
its response from the admitted child's socket ID. Retry, reordering, lost-KMRSP,
downgrade, routing and deadline tests cover this packet-level path.

The production listener now runs the adapter on the bounded work executor after
stateless cookie admission, callback policy selection and crypto-budget checks.
It publishes an accepted child only after both authenticated runtime KM directions
complete. Up to 64 early DATA datagrams are retained for the runtime to authenticate
and process after handoff. Invalid tags cannot consume valid receive sequence state.
The native-UDP/public-listener tests cover delayed final key acknowledgement,
early DATA, bidirectional encrypted traffic, wrong passwords and untrusted keys.

A listen callback can read OFFERED and OFFERED_FLAGS from a provisional child
after cookie admission. They expose the claimed key identifier and proposed
mode flags, respectively, and are available only during that callback.
PEER returns the authenticated public key only on a connected, nonterminal
runtime. Close clears it. REQUIRED listeners
need complete credentials and cannot be downgraded by a callback.

The production caller now uses the same bounded work executor for public-key
and password work. Blocking and nonblocking connects share the authenticated
admission path. CONNECTED, epoll writability, PEER and application
DATA remain unavailable until both runtime key directions are confirmed.
The caller retains up to 64 early DATA datagrams and passes them to the runtime
for authentication after handoff. Timeouts include time spent waiting for a
worker; cancellation and failed setup erase the actor's credential and proof
state. Missing credentials fail connect or listen with `SRT_ESECFAIL`; a
failed peer proof cannot fall back to a legacy handshake.

Public socket tests cover blocking/nonblocking setup, authenticated identity after
connection, encrypted traffic in both directions, wrong passwords,
untrusted peers, an OFF listener, timeout, and close during discovery and key
confirmation. A UDP relay drops a proof response and both initial key
acknowledgements, duplicates M3, and delivers KMREQ before M3. Another relay
withholds the listener's final key acknowledgement to verify that caller
publication and application sends remain blocked.

This implementation has completed Stage A-1/A-2 design sign-offs and M1/M2/M3
qualification, while the Stage B external implementation audit remains in
progress. The feature is compiled by default on OpenSSL and Windows BCrypt
(`OFF` by default on Mbed TLS), with runtime `SRTO_ROBOTWEAX_PEERAUTH_POLICY`
remaining `OFF` by default. It is available for unicast and public Broadcast
and Backup groups; Rendezvous remains unsupported.
Caller/listener PEERAUTH authenticates runtime controls with ACP1 by default.
`Exchange::ready_for_key_exchange()`
alone is never permission to publish a connection or release DATA.

Build and exercise the peer-authentication components (enabled by default on
OpenSSL and Windows BCrypt) with:

```sh
cmake -S . -B build-peerauth -DCMAKE_BUILD_TYPE=Debug
cmake --build build-peerauth --target robotweax_srt_tests --parallel
build-peerauth/robotweax_srt_tests --include peer_auth_
./tools/python tests/peer_authentication_vectors.py
```

The vector generator independently computes synthetic transcript and key-schedule
fixtures using Python's standard library; these are not ECDH/signature vectors
or evidence of cryptographic review. Separate P-256 tests use the public vectors
from RFC 6979 section A.2.5 and RFC 5903 section 8.1. Exchange tests cover
mutual authentication, pin rotation, transcript tampering, replay, wrong
passphrases, bounded invalid signatures, byte-identical retries and provider
failures. Runtime handoff tests cover all AES key lengths, directional KM
confirmation, fresh salts without PBKDF2, FEC replay rejection and failed
initialization. SHA-256 is implemented for each backend; platform qualification still
applies. The protocol components use bounded
storage and are not compiled into builds with the option off.

Caller/listener PEERAUTH authenticates the handshake and key establishment.
AES-GCM authenticates source DATA in every mode. [ACP1](experimental-acp1.md)
authenticates post-proof runtime controls in the default `HYBRID_PSK` mode and
in `PASSWORDLESS`. Ordinary runtime controls remain unauthenticated when
`HYBRID_PSK` explicitly selects 0.4.0 compatibility, and in the separate
experimental AG1 group profile.

Peer authentication adds two properties that
[session authentication](session-authentication.md) and
[ACP1](experimental-acp1.md) state they lack: each peer proves possession of
its own private key, and traffic keys are protected by an ephemeral key
agreement so that a later leak of long-term secrets does not expose recorded
sessions. RIST Main Profile offers per-peer identity and forward secrecy
through DTLS; this format is independently designed for the SRT handshake and
is not interoperable with RIST.

## Goals and non-goals

Goals, against an attacker who controls the network and may hold the shared
passphrase:

- **Per-peer identity.** Each side verifies a signature made with a private key
  whose public key the application pinned. `HYBRID_PSK` requires proof of both
  the private key and the shared passphrase. `PASSWORDLESS` relies on the
  pinned identity key and ephemeral key agreement.
- **No passphrase guessing by strangers.** In `HYBRID_PSK`, nothing an endpoint
  sends depends on the passphrase until the other side has proven a pinned
  identity. The [residual exposure](#what-each-proof-establishes) is limited
  to holders of a stolen identity key.
- **Forward secrecy per connection.** Compromise of the passphrase and of both
  identity private keys after a connection has closed does not reveal that
  connection's traffic keys.
- **Authenticated handshake transcript.** Stream ID, transport settings and
  every extension record in both CONCLUSION messages are covered by both
  signatures. The later AGREEMENT message is covered by the caller signature.
- **Authenticated DATA.** REQUIRED needs AES-GCM, so identity is not followed
  by a payload that can be altered in transit.
- **Unchanged default.** With the option off, or in a build without the build
  option, handshake, key material and DATA bytes are identical to the current
  release.

Non-goals and limits that remain:

- In explicit 0.4.0 compatibility mode, ordinary runtime controls are
  unauthenticated. Key-material controls and FEC parity keep their
  PEERAUTH-derived authentication.
- AES-CTR is not available with peer authentication. AES-GCM keeps its
  documented limits: the retransmission bit is outside its authenticated header
  ([AES-GCM contract](aes-gcm-contract.md)).
- INDUCTION messages and the 16-byte SRT packet header of every handshake
  datagram are outside the transcript. IP addresses and ports are not bound.
- Identity privacy. Key identifiers travel in clear text.
- No certificates, expiry, names or revocation lists. Trust is the pinned set.
  Removing a key affects new connections only.
- No protection once an endpoint is compromised during a connection, and no
  recovery of secrecy after such a compromise.
- No post-quantum key agreement. Denial of service by an on-path attacker
  remains possible.
- Authorization stays an application decision. A valid identity is not
  permission to use a stream.

## Build option

Peer authentication is compiled when
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON` (provisional option name). It
defaults to `ON` on OpenSSL and Windows BCrypt builds (when
`ENABLE_AEAD_API_PREVIEW` and `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1` are
enabled) and `OFF` on Mbed TLS builds. Runtime activation remains opt-in
(`SRTO_ROBOTWEAX_PEERAUTH_POLICY` defaults to `OFF`).

- In a build configured with `-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=OFF`
  (or `-DENABLE_AEAD_API_PREVIEW=OFF`), every socket option in this document
  returns `SRT_EINVOP`, as the ACP1 options do without their gate. The `0x7f16`
  record is skipped like any unknown record, and no new provider operation or
  dependency requirement exists. Default Mbed TLS builds keep their symmetric
  module list unchanged.
- Enabling it requires `ENABLE_AEAD_API_PREVIEW=ON` (AES-GCM) and
  `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON` (default `0x7f05` runtime-control
  authentication under `REQUIRED`). Explicit conflicting combinations fail at
  configure time.
- The elliptic-curve requirements listed under [Why P-256](#why-p-256) are
  checked at configure time only when the option is on.
- It is propagated through the installed CMake target and pkg-config `Cflags`,
  as the ACP1 and AES-GCM options are. Both peers must be built with it.

## Compatibility boundary

The option takes `ROBOTWEAX_SRT_EXTENSION_OFF` or `_REQUIRED`, the policy
values introduced for [path identifiers](group-path-identifiers.md).
`ROBOTWEAX_SRT_EXTENSION_IF_OFFERED` is rejected with `SRT_EINVPARAM` in
version 1: a listener that silently serves unauthenticated callers on the same
policy is the fallback this feature must not have.

| Caller | Listener child | Result |
| --- | --- | --- |
| OFF or stock | OFF or stock | Unchanged handshake, key material and DATA bytes |
| OFF or stock | REQUIRED | Listener rejects setup |
| OFF in a build with the option, peer sends a `0x7f16` record | OFF | Setup fails; the record is recognised and never ignored |
| Session authentication v2 only | REQUIRED | Listener rejects setup; a `0x7f10` offer never substitutes |
| REQUIRED | REQUIRED | Peer authentication active in both directions |
| REQUIRED | OFF | Setup fails; the caller receives no response record |
| REQUIRED | Session authentication v2 only | Setup fails; the caller sends no `0x7f10` offer |
| REQUIRED | Stock | Setup fails; interoperability is not claimed |

There is no fallback, no Prefer mode and no version negotiation. A REQUIRED
endpoint that does not complete the full exchange with a pinned peer fails
setup and exposes no application I/O. A stock listener that receives an offer
may ignore it, reject it or time out; the caller fails in every case.

A listener serves mixed populations the way it does for session authentication:
the listen callback selects REQUIRED or OFF on each provisional child, for
example by Stream ID, and the caller's offer must match that final value in
both directions. The callback's choice is explicit application policy, not
negotiation.

Both peers must configure enforced encryption and explicitly select
`SRTO_CRYPTOMODE=2` (AES-GCM). The default `HYBRID_PSK` mode also requires a
nonempty passphrase and `SRTO_ROBOTWEAX_SESSIONAUTH=true` on both peers.
Explicit `PASSWORDLESS` requires an empty passphrase and allows the standalone
SESSIONAUTH setting to stay off. PEERAUTH itself still authenticates key
material and FEC parity. Missing prerequisites fail connect or listen with
`SRT_ESECFAIL`; AUTO and AES-CTR are not accepted.

AES-GCM is required because proving who the peer is has little value if the
payload can then be modified in transit. It has been a released
extension since 0.2.0 ([AES-GCM contract](aes-gcm-contract.md)), so this adds
no unreleased dependency. Peer authentication is consequently limited to the
transport bundles that contract allows; for example File/Stream with FEC stays
invalid.

## A new record, not a new `0x7f10` version

Peer authentication uses a new CONFIG record, `0x7f16`. When it is active the
`0x7f10` record is not emitted. The reasons:

- Every `0x7f10` version (2 to 6) has the same fixed 100-byte content, and the
  parser rejects other sizes. This exchange needs three different layouts of
  136, 232 and 104 bytes.
- Versions 3 to 6 already encode ACP1 crossed with Caller/Listener,
  Rendezvous and groups. Identity is an independent axis; a shared number space
  would double that matrix.
- The proofs differ in kind. `0x7f10` carries one HMAC under a
  passphrase-derived root. This record carries key shares, a signature and a
  key-confirmation tag under an ephemeral secret.
- Both choices fail closed against older peers. A separate record keeps the
  version-2 parser and its known-answer vectors untouched.

The runtime half of session authentication version 2 is kept: authenticated
KMREQ/KMRSP subtypes `0x7f03`/`0x7f04` and authenticated FEC parity retain
their layouts, counters and replay windows, keyed as described under
[Key schedule](#key-schedule). The cost is one more private identifier.

## Cryptographic building blocks

No new primitive is defined. The exchange is the three-message sign-and-MAC
pattern analysed as
[SIGMA](https://doi.org/10.1007/978-3-540-45146-4_24) and used by
[IKEv2](https://www.rfc-editor.org/rfc/rfc7296) and
[TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446), with raw public keys pinned
out of band as in [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250). The
[key schedule](#key-schedule) is built from HKDF only, but the order in which
it mixes the passphrase departs from TLS 1.3; that departure is stated there
and is a named review item.

| Purpose | Suite 1 |
| --- | --- |
| Key agreement | ECDH on NIST P-256 with fresh ephemeral keys, [SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final) section 5.7.1.2; shared secret `Z` is the 32-byte big-endian x-coordinate |
| Signature | ECDSA on P-256 with SHA-256, [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final); nonce generation as recommended under [Signatures and confirmation](#signatures-and-confirmation) |
| Key derivation | HKDF-SHA256, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) |
| Tags | HMAC-SHA256, [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) |
| Transcript hash | SHA-256, [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| Passphrase stretching | PBKDF2-HMAC-SHA1, 2048 iterations, [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018), the existing provider primitive |
| Key wrap | AES Key Wrap, [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394), the existing provider primitive |

Public keys are 64 bytes: the affine coordinates `X || Y`, each 32 bytes
big-endian, without the SEC 1 `04` prefix. Signatures are 64 bytes: `r || s`,
each 32 bytes big-endian, in the [canonical form](#signatures-and-confirmation)
with `s` at most half the group order. A *key identifier* is SHA-256 over the 64-byte
identity public key. Every received public key is validated as in SP 800-56A
section 5.6.2.3.3 before use: coordinates in range, on the curve, not the
point at infinity.

### Why P-256

What the repository establishes:

- Behind the peer-authentication gate, `CryptoProvider` exposes SHA-256,
  private-key generation/import, public-key validation and signature
  verification. `P256Key` owns a private key and exposes only its public key,
  ECDH and signing. The OpenSSL implementation is in
  `src/crypto_openssl_p256.hpp` and the Windows BCrypt implementation is in
  `src/crypto_bcrypt_p256.hpp` (using `src/p256_math.hpp` for constant-time
  scalar/point validation and public-key derivation); Mbed TLS remains
  symmetric-only and returns `Error::unsupported`.
  HKDF is built from the existing HMAC-SHA256 primitive.
- OpenSSL 3.0 or later is required by `CMakeLists.txt`.
- The Mbed TLS backend accepts 3.6.7 and later 3.6.x, links only `mbedcrypto`,
  and rejects `MBEDTLS_USE_PSA_CRYPTO`
  ([Cryptographic backends](crypto-backends.md)). Its required-module list has
  no elliptic-curve module.
- The [BCrypt backend](windows-bcrypt.md) links the system `bcrypt` library.

P-256 is implemented and cross-verified between OpenSSL and Windows BCrypt
through known-answer tests, differential provider checks (`compare_providers`),
CNG fault-injection/handle-leak tests (`provider_failures`), and a live `2x2`
public-API interoperability matrix (`interop/run_peer_authentication_compat.py`):

- OpenSSL uses `EVP_PKEY` for ECDH and ECDSA. Scalar import validates the range
  and uses OpenSSL's constant-time point multiplication to derive the public
  point. Imported public keys undergo a full provider public-key check.
- Windows CNG provides `BCRYPT_ECDH_P256_ALGORITHM` and
  `BCRYPT_ECDSA_P256_ALGORITHM`, with native fixed-width 64-byte `r || s`
  signatures. Scalar import derives `(X, Y) = d * G` in constant time via
  `src/p256_math.hpp` to supply complete `BCRYPT_ECCPRIVATE_BLOB` inputs to
  `BCryptImportKeyPair`, and `agree()` reverses `BCRYPT_KDF_RAW_SECRET`'s
  little-endian output to SEC 1 / RFC 5903 big-endian `Z`. When creating an
  ephemeral key, BCrypt temporarily exports the generated ECDH private scalar
  and public coordinates into a private key blob in process memory to import
  the same key into the ECDSA handle. The provider erases the entire blob with
  `SecureZeroMemory` on success and failure. Each `P256Key` owns its algorithm
  and key handles and destroys the keys before the algorithms.
- Mbed TLS 3.6 remains symmetric-only (`Error::unsupported` for P-256) and
  keeps its existing required-module list.
- OpenSSL needs no newer version than the 3.0 already required, but it can be
  built without elliptic curves, so the build option adds a configure-time
  probe. BCrypt needs no additional library and verifies CNG P-256 headers at
  configure time.
- Ed25519 signatures are absent from the Mbed TLS 3.6 legacy interface and
  from CNG. That is why X25519 with Ed25519 was not chosen: only P-256 offers
  both key agreement and signatures across the platform crypto libraries with one curve.

The new provider operations are optional and default to `Error::unsupported`,
as `hmac_sha256` does, so existing custom providers fail closed. A provider
that supplies a private-key handle must implement its public-key export, ECDH
and signing operations. Failed output-producing operations erase their output.
HKDF needs no provider change; it is built from `hmac_sha256`.

## Handshake flow

INDUCTION is unchanged. The exchange maps onto the three messages that session
authentication already uses, with no added round trip:

| Message | Direction | Carries |
| --- | --- | --- |
| M1, CONCLUSION offer | Caller to listener | Offer record; no key-material record |
| M2, CONCLUSION response | Listener to caller | Response record |
| M3, AGREEMENT | Caller to listener | Confirmation record |

All integers are network byte order. The record requires the CONFIG bit, is
emitted after the existing private records in canonical order, and is rejected
if duplicated. Every layout starts with the same 8-byte prefix:

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 1 | Format version, 1 |
| 1 | 1 | Message: 1 offer, 2 response, 3 confirmation |
| 2 | 1 | Suite, 1 |
| 3 | 1 | Flags: allowlist `{0x00, 0x01, 0x03, 0x05, 0x07}` (`0x01` = `ACP1_CONTROLS` default, `0x03` = `ACP1_CONTROLS \| PASSWORDLESS`, `0x00` = explicit `0.4.0` compat without `0x7f05` controls, `0x05` = `GROUP_BOUND \| ACP1_CONTROLS`, `0x07` = `GROUP_BOUND \| PASSWORDLESS \| ACP1_CONTROLS`); `0x02`, `0x04`, `0x06`, and `0x08..0xFF` fail decoding; `M1 == M2 == M3` exact match required |
| 4 | 1 | Cipher mode: 2, AES-GCM; every other value fails decoding in version 1 |
| 5 | 1 | Traffic key length in bytes: 16, 24 or 32; an offer may carry 0 for no preference |
| 6 | 2 | Reserved, zero |

**Offer**, 136 bytes (34 words):

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 8 | Prefix |
| 8 | 32 | Caller nonce |
| 40 | 64 | Caller ephemeral public key |
| 104 | 32 | Caller key identifier |

**Response**, 232 bytes (58 words):

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 8 | Prefix, carrying the selected cipher mode and key length |
| 8 | 32 | Listener nonce |
| 40 | 64 | Listener ephemeral public key |
| 104 | 32 | Listener key identifier |
| 136 | 64 | Listener signature |
| 200 | 32 | Listener confirmation tag |

**Confirmation**, 104 bytes (26 words):

| Offset | Bytes | Value |
| --- | --- | --- |
| 0 | 8 | Prefix, repeating the selected cipher mode and key length |
| 8 | 64 | Caller signature |
| 72 | 32 | Caller confirmation tag |

Nonces and ephemeral keys are fresh for every connection attempt and come from
the provider's random generator. Nonces are carried in addition to the key
shares so that a later version could reuse a listener key share without losing
freshness; version 1 never reuses one.

Cipher and key-length negotiation moves into the prefix, because M1 carries no
key material. Both peers have set AES-GCM explicitly, as Rendezvous GCM already
requires, so the cipher mode is 2 in every message. The response key length is
the caller's nonzero value, otherwise the listener's configured
`SRTO_PBKEYLEN`, otherwise 16. The key length advertised in INDUCTION is not used, so an
attacker who rewrites INDUCTION cannot steer it. The handshake encryption field
keeps its meaning and is covered by the transcript; a value that contradicts
the prefix fails setup.

Under REQUIRED, a wrong size for the message type, an unknown version, suite or
message value, any `Flags` value outside `{0x00, 0x01, 0x03, 0x05, 0x07}`, nonzero reserved
bytes, an all-zero nonce, an invalid public key, a duplicate record or a missing
CONFIG bit fail decoding. `M1`, `M2`, and `M3` must carry identical `Flags`
matching the socket's configured mode, group-bound state, and `ACP1_CONTROLS` setting.

A build with the option parses the record whatever the socket's policy is, so
policy OFF there is not the same as a build without the option:

- A malformed `0x7f16` record makes the whole handshake datagram undecodable,
  and it is dropped.
- A well-formed record fails setup on an OFF socket. An OFF listener rejects
  the caller with UNSECURE, and the ordinary handshake machine of an OFF caller
  fails instead of treating a proof record as optional metadata.

Only a build without the option skips the record like any unknown record.

### Transcript

For a handshake message `M`, `T(M)` is its 48-byte handshake control
information field followed by every extension byte to the end of the datagram,
exactly as carried, with the signature and confirmation-tag fields of the
`0x7f16` record replaced by zeros. `M2*` is the same byte range of M2 without
that replacement. The 16-byte SRT packet header is excluded because its
timestamp changes on a retry.

```text
label = ASCII "RWSRT-PEERAUTH-1"                       (16 bytes)
th_L  = SHA-256(label || len(T(M1)) || T(M1) || len(T(M2)) || T(M2))
th_C  = SHA-256(label || len(T(M1)) || T(M1) || len(M2*)   || M2*
                      || len(T(M3)) || T(M3))
```

Each `len` is a uint32 byte count. The hash therefore covers, for M1 to M3:
handshake version, encryption field, extension flags, initial sequence number,
MSS, flow window, handshake type, socket IDs, cookie and address field; HSREQ
and HSRSP; Stream ID; congestion and packet-filter configuration; group
membership; and every private record, including records the receiver does not
understand. It also covers both nonces, both key shares, both key identifiers
and the negotiated cipher.

This closes the unauthenticated-transcript gap stated in the session
authentication and ACP1 documents for the CONCLUSION and AGREEMENT messages.
It does not cover INDUCTION or packet headers, as listed under non-goals. Any
value that INDUCTION influences must reappear in M1 or M2 to be authenticated.

A message that is retransmitted must repeat the same `T(M)` bytes. The
peer-authentication adapter retains the exact encoded payload of all three
flights, including unknown extensions and their order. Retries reuse those
payloads; only the outer packet timestamp and destination may change. The
ordinary handshake machine still uses its existing action encoder for OFF
connections.

### Key schedule

The schedule has two stages. The first depends only on the ephemeral secret.
The second mixes in the passphrase in `HYBRID_PSK` or uses a zero input in
`PASSWORDLESS`. Each side computes it only after verifying the peer's pinned
identity.

```text
hs      = HKDF-Extract(salt = 32 zero bytes, IKM = Z)
hkey(n) = HKDF-Expand(hs, info = label || uint8(n) || th_L, 32 bytes)

if (Flags & 0x02):   # explicit PASSWORDLESS (0x03 or 0x07; PBKDF2 skipped)
    ikm = 32 zero bytes
else:                # HYBRID_PSK (0x01 default, 0x05 group, 0x00 compat)
    ikm = PBKDF2-HMAC-SHA1(passphrase,
              salt = label || caller nonce || listener nonce, 2048, 32 bytes)

master  = HKDF-Extract(salt = hkey(2), IKM = ikm)
key(n)  = HKDF-Expand(master, info = label || uint8(n) || th_C, length)
```

| Key | Depends on | Length | Use |
| --- | --- | --- | --- |
| `hkey(1)` | Ephemeral secret | 32 | Listener confirmation key |
| `hkey(2)` | Ephemeral secret | 32 | Salt that chains the first stage into the second |
| `key(3)` | Ephemeral secret (and passphrase in `HYBRID_PSK`) | 32 | Caller confirmation key |
| `key(4)` | Ephemeral secret (and passphrase in `HYBRID_PSK`) | 32 | Session-authentication key for `0x7f03`/`0x7f04` KM and FEC parity tags |
| `key(5)` | Ephemeral secret (and passphrase in `HYBRID_PSK`) | Traffic key length | Key-encrypting key for key material sent by the caller |
| `key(6)` | Ephemeral secret (and passphrase in `HYBRID_PSK`) | Traffic key length | Key-encrypting key for key material sent by the listener |
| `key(7)` | Derived iff `Flags & 0x01` (`ACP1_CONTROLS`) | 32 | Caller-to-listener `0x7f05` runtime-control MAC key |
| `key(8)` | Derived iff `Flags & 0x01` (`ACP1_CONTROLS`) | 32 | Listener-to-caller `0x7f05` runtime-control MAC key |

In explicit `PASSWORDLESS` mode (`0x03` or `0x07`), feeding 32 zero bytes to
`HKDF-Extract(salt = hkey(2), IKM = 0^32)` adds zero entropy (following the
RFC 8446 section 7.1 zero-input state-chaining convention); security rests
solely on the authenticated ephemeral P-256 ECDHE shared secret `Z` bound to
both pinned ECDSA identities and `Flags`. `key(7)` and `key(8)` are always full
32-byte HMAC keys regardless of the negotiated AES traffic key length.

Every expansion is at most 32 bytes, a single HMAC block. Chaining two
extractions through a derived salt is the pattern of the TLS 1.3 key schedule
(RFC 8446 section 7.1).

**Departure from the cited schedule.** TLS 1.3 extracts the pre-shared key
first and the ECDHE secret second, so its first authenticated flight already
depends on the pre-shared key. This draft reverses the order: the ephemeral
secret first, the passphrase second. The purpose is that M2, which a listener
sends to a caller it has not yet authenticated, contains nothing derived from
the passphrase. Mixing a pre-shared key late in an exchange has precedent in
the `psk` modifiers of the
[Noise framework](https://noiseprotocol.org/noise.html), but this schedule is
not a Noise pattern and has no published analysis. It must be reviewed as a
construction in its own right, including the use of a PBKDF2 output as the
input keying material of the second extraction.

The PBKDF2 salt includes both nonces, as the salt of session authentication
version 2 does. Each side performs one derivation per handshake, and only
after the other side has authenticated, so an unauthenticated flood cannot
reach it.

### Signatures and confirmation

The signed message follows the framing of RFC 8446 section 4.4.3, which exists
to stop a signature from being reused in another protocol or role:

```text
signed_L  = 64 bytes of 0x20 || "Robotweax SRT peer authentication 1, listener"
            || 0x00 || th_L
signed_C  = 64 bytes of 0x20 || "Robotweax SRT peer authentication 1, caller"
            || 0x00 || th_C
sig_L     = low-S(ECDSA-P256-SHA256(listener identity key, signed_L))
sig_C     = low-S(ECDSA-P256-SHA256(caller identity key, signed_C))
confirm_L = HMAC-SHA256(hkey(1), th_L || sig_L)
confirm_C = HMAC-SHA256(key(3),  th_C || sig_C)
```

**Profile domain separation (experimental AG1):** the experimental AG1 group
profile shares no domain-separation string with ordinary peer authentication.
Every transcript, key derivation, signature context, and runtime MAC header
replaces the ordinary label with its AG1 counterpart:

| Surface | Ordinary peer authentication | Experimental AG1 profile |
| --- | --- | --- |
| Transcript hash `label` | `RWSRT-PEERAUTH-1` (16 bytes) | `RWSRT-AG1-PEERAUTH-1` (20 bytes) |
| `HKDF-Expand` info prefix | `RWSRT-PEERAUTH-1` (16 bytes) | `RWSRT-AG1-PEERAUTH-1` (20 bytes) |
| PBKDF2 salt prefix | `RWSRT-PEERAUTH-1` (16 bytes) | `RWSRT-AG1-PEERAUTH-1` (20 bytes) |
| Listener signing context | `Robotweax SRT peer authentication 1, listener` | `Robotweax SRT AG1 peer authentication 1, listener` |
| Caller signing context | `Robotweax SRT peer authentication 1, caller` | `Robotweax SRT AG1 peer authentication 1, caller` |
| KM and FEC MAC header prefix | `RWSRT-PEERAUTH-1` (16 bytes) | `RWSRT-AG1-PEERAUTH-1` (20 bytes) |

Wire signing contexts and `RWSRT-*` protocol labels retain the historical
`Robotweax SRT` naming for wire compatibility with released `0.4.0` binaries.

### Signing-context registry and long-term key usage

The long-term P-256 identity key (`SRTO_ROBOTWEAX_PEERAUTH_KEY` or
`SRTO_ROBOTWEAX_PEERAUTH_SIGNER`) is used **exclusively for ECDSA
P-256/SHA-256 signing** (and deriving its 32-byte `SHA-256(public_key)` key
identifier). It is **never** used for ECDH or key agreement: ECDH is performed
solely with freshly generated per-attempt ephemeral P-256 keys (`ephemeral_`),
which are erased immediately after computing the shared secret `Z`. No ECDH
callback is therefore required for hardware-backed identity keys.

Every message that Robotweax Transport signs with the long-term P-256 identity
key uses the RFC 8446 section 4.4.3 framing:

```text
64 bytes of 0x20 || context_ascii || 0x00 || 32-byte SHA-256 transcript hash
```

The complete registry of signing contexts signed with the long-term P-256 key
is:

| Context string (exact ASCII) | Context length | Total signed bytes | Profile and flight |
| --- | --- | --- | --- |
| `Robotweax SRT peer authentication 1, listener` | 45 | 142 | Ordinary unicast (`0x00`, `0x01`, `0x03`) and public `GROUP_BOUND` Broadcast/Backup (`0x05`, `0x07`), listener M2 |
| `Robotweax SRT peer authentication 1, caller` | 43 | 140 | Ordinary unicast (`0x00`, `0x01`, `0x03`) and public `GROUP_BOUND` Broadcast/Backup (`0x05`, `0x07`), caller M3 |
| `Robotweax SRT AG1 peer authentication 1, listener` | 49 | 146 | Private experimental AG1 profile only, listener M2 |
| `Robotweax SRT AG1 peer authentication 1, caller` | 47 | 144 | Private experimental AG1 profile only, caller M3 |

**Non-collision guarantee:** every Robotweax Transport long-term-key signing
context begins with `"Robotweax SRT "` after the 64-byte `0x20` prefix.
Robotweax Transport commits that **no current or future signing context or
signed message prefix will ever start with or collide with
`"Robotweax platform"` or `"rwx."`** (neither at byte 0 nor after the 64-byte
`0x20` prefix). Applications that share the same hardware P-256 key for
platform proofs or control-plane requests under `"Robotweax platform"` or
`"rwx."` labels are guaranteed domain separation from Transport signatures.

**Canonical signatures.** For every ECDSA signature `(r, s)`, `(r, n - s)`
verifies as well, where `n` is the P-256 group order. The wire carries only the
form with `s <= floor(n / 2)`: `low-S` replaces a larger `s` with `n - s` after
signing, and a verifier treats a larger `s` as an invalid signature before it
runs the verification. Each signature therefore has exactly one encoding. The
rule is applied in the protocol code, not in the provider, so it holds for
every backend and for deterministic and randomized nonces alike. Without it,
anyone who sees a signature could produce the second encoding without the
private key; because `confirm_L` and `confirm_C` cover the signature bytes,
that copy would carry a valid signature and a wrong tag.

Processing, with failure ending setup without fallback except for the bounded
invalid-M3-signature allowance described below:

1. **Listener, on M1.** After the cookie check, the listen callback and the
   admission charge described below: look up the caller key identifier in the
   child's pinned set, validate the caller key share, generate its own key
   share, compute `Z`, `hs`, `hkey(1)` and `hkey(2)`, sign, and send M2. It
   keeps `hkey(2)` and the transcript for the pending child and erases its
   ephemeral private key, `Z` and `hs`. It does not use the passphrase.
2. **Caller, on M2.** Look up the listener key identifier in its pinned set,
   validate the key share, compute `Z` and the first stage, check `confirm_L`,
   then verify `sig_L`. Only after both succeed does it compute `psk`, `master`
   and the second-stage keys, sign, and send M3. It erases its ephemeral
   private key, `Z` and `hs`.
3. **Listener, on M3.** Verify `sig_C` with the pinned key selected in step 1.
   Only if the signature is valid does it compute `psk` and `master` and check
   `confirm_C`. Only then is the connection published to `accept`.

On both peers, `hkey(2)` and `psk` must be erased immediately after deriving
`master`. The listener retains `hkey(2)` only while waiting for M3; retries
use cached handshake messages and do not require retaining it after derivation.
A retained `hkey(2)`, together with a later passphrase compromise and a recorded
transcript, would allow reconstruction of `master` and the traffic wrapping
keys.

The order in step 3 is deliberate. A sender without the pinned caller key
fails at the signature, so the passphrase-dependent comparison is never
evaluated for it and its outcome cannot leak through timing or through the
rejection reason. Every unauthenticated or signature failure returns
`SRT_REJ_UNSECURE` (`11`, wire `1011`). Only after `sig_C` verifies against a
pinned caller key in `HYBRID_PSK` mode does a confirmation-tag mismatch
return `SRT_REJ_BADSECRET` (`10`, wire `1010`), so an authenticated peer can
distinguish a wrong passphrase from a policy or identity refusal without
giving unauthenticated senders a passphrase oracle.

The Stream ID a listen callback reads at step 1 is not yet authenticated. It
is authenticated, together with the rest of M1, when step 3 succeeds, which is
before the application can accept the connection.

The listener retries M2 until M3 arrives, and a connected caller resends its
cached M3 for a matching M2, as session authentication does today. A repeated
identical M1 gets the cached M2 without new public-key work. An M1 that changes
any byte of an exchange in progress is ignored.

**What ends a pending attempt.** The two roles differ on purpose:

- A listener child that has answered M1 ends only through its proof wait or
  deadline (see [Listener cost](#listener-cost-and-denial-of-service)), four
  M3 messages that cannot be verified, or a valid caller signature with a wrong
  confirmation tag. Everything else that reaches it unauthenticated is dropped
  and leaves it pending: a handshake without the record or with a legacy
  record, and an M3 whose handshake field differs from M1, cost no public-key
  work and are not counted. A structurally valid M3 with a wrong key length or
  an invalid signature is counted against the four.
- A caller ends on the first matched reply that is not a valid proof, including
  a reply without the record and an explicit rejection. Rejections are
  unauthenticated, as in the legacy handshake, and honouring them is what lets a
  caller fail promptly against an OFF or stock listener; tolerating forged M2
  messages while honouring forged rejections would add nothing.

A caller reports a listener-side non-security rejection the way the legacy
handshake does: `SRT_ECONNREJ` with the listener's reason (for example
`SRT_REJ_BACKLOG`, a refused Stream ID, or an application code from the listen
callback), so operational refusals are not mistaken for a failed proof.
`SRT_REJ_BADSECRET` (`10`, wrong passphrase in `HYBRID_PSK`), `SRT_REJ_UNSECURE`
(`11`), a reply without the record that is not a rejection, and every local
proof failure are reported as `SRT_ESECFAIL` with `SRT_REJ_BADSECRET` or
`SRT_REJ_UNSECURE`. The reason is unauthenticated in every case.

### Stable reject-code mapping (caller and listener)

The table below is the stable mapping of peer-authentication and listener
admission failures to `SRT_REJECT_REASON` values (wire code `1000 + reason` for
predefined reasons, or `reason` directly for application codes `>= 2000`):

| Failure condition | Caller `srt_getlasterror` | Caller `srt_getrejectreason` | Listener wire code & warning log reason | Retry / operator meaning |
| --- | --- | --- | --- | --- |
| Wrong passphrase (`HYBRID_PSK` default `0x01`, `HYBRID_PSK` + `COMPAT_NO_ACP1` `0x00`, standalone `SESSIONAUTH`/`ACP1`, or legacy AES-CTR/AES-GCM) | `SRT_ESECFAIL` (peer-auth / local crypto) or `SRT_ECONNREJ` (legacy wire reject) | `SRT_REJ_BADSECRET` (`10`) | `1010` (`SRT_REJ_BADSECRET` = `10`) | Wrong passphrase; do not retry blindly with the same secret |
| Wrong listener pin (caller rejects listener key in M2) | `SRT_ESECFAIL` | `SRT_REJ_UNSECURE` (`11`) | `1011` (`SRT_REJ_UNSECURE` = `11`, emitted when listener proof wait expires) | Listener identity did not match caller's pinned set |
| Untrusted caller key (M1 key identifier not in listener's pinned set) | `SRT_ESECFAIL` | `SRT_REJ_UNSECURE` (`11`) | `1011` (`SRT_REJ_UNSECURE` = `11`) | Caller identity is not pinned on the listener |
| Policy or mode mismatch (PEERAUTH vs OFF in either direction, `HYBRID_PSK` vs `PASSWORDLESS`, ACP1 vs `COMPAT_NO_ACP1`, or unsupported profile) | `SRT_ESECFAIL` (PEERAUTH caller) or `SRT_ECONNREJ` (OFF caller) | `SRT_REJ_UNSECURE` (`11`) | `1011` (`SRT_REJ_UNSECURE` = `11`) | Incompatible peer-authentication policy or mode |
| Proof timeout (caller does not deliver M3 within listener proof wait) | `SRT_ESECFAIL` (`1004`) if `1011` arrives, else `SRT_ENOSERVER` (`1001`) at `SRTO_CONNTIMEO` | `SRT_REJ_UNSECURE` (`11`) or `SRT_REJ_TIMEOUT` (`16`) | `1011` (`SRT_REJ_UNSECURE` = `11`, subject to `3x` pre-proof byte budget) | Transient loss/latency or caller aborted before M3 |
| Forged M3 / invalid caller signature (after 4 failed M3 attempts) | `SRT_ESECFAIL` | `SRT_REJ_UNSECURE` (`11`) | `1011` (`SRT_REJ_UNSECURE` = `11`) | Invalid caller proof signature |
| Listener accept queue full (peer-auth after verified M3, or non-peer-auth CONCLUSION) | `SRT_ECONNREJ` | `SRT_REJ_BACKLOG` (`5`) | `1005` (`SRT_REJ_BACKLOG` = `5`, bounded by outbound rejection budget) | **Retry with backoff using the same credentials**; never means authentication failed |
| Local external signer failure or invalid/non-verifying signature | `ROBOTWEAX_SRT_ESIGNER` (`1064`) | `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (`64`) | `1011` (`SRT_REJ_UNSECURE` = `11`, listener proof wait expires when caller never sends M3) | Local hardware/KMS signer failed or produced an invalid signature; never falls back |
| Local external signer timeout (callback returned `ROBOTWEAX_SRT_SIGNER_TIMEOUT` or exceeded handshake timeout) | `ROBOTWEAX_SRT_ESIGNER` (`1064`) | `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT` (`65`) | `1011` (`SRT_REJ_UNSECURE` = `11`, listener proof wait expires when caller never sends M3) | Local signer timed out (for example hardware prompt expired); never falls back |
| Remote listener external signer failure or timeout | `SRT_ECONNREJ` (`1002`) | `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (`64`) or `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT` (`65`) | `1064` (`SIGNER_FAILED` = `64`) or `1065` (`SIGNER_TIMEOUT` = `65`) | Listener's external signer failed or timed out before emitting M2; never falls back |
| Application `srt_listen_callback` refusal | `SRT_ECONNREJ` | `SRT_REJ_PEER` (`2`) or application code (`>= 2000`) | `1002` (`2`) or application code (`>= 2000`) | Application-level refusal |

A valid caller signature with a wrong tag therefore needs the caller's
identity key. An M3 altered in transit, including one whose `s` was replaced by
`n - s`, has an invalid signature and only consumes the allowance. An attacker
on the path can still drop messages; see the non-goals.

**Signature nonces.** The listener signs on demand for callers it has not
authenticated, so a biased or repeated ECDSA nonce would expose its identity
key. Implementations should use deterministic nonces
([RFC 6979](https://www.rfc-editor.org/rfc/rfc6979)), or hedged nonces that
mix the private key and the message with fresh randomness, wherever the
backend offers them, and must never use a nonce source weaker than the
provider's random generator. Deterministic and randomized signatures verify
identically, so the choice is local to each endpoint. The OpenSSL implementation
requests RFC 6979 when its signature provider advertises the nonce-type
parameter; otherwise it uses the provider's default nonce generation. It does
not implement its own nonce generator. Its P-256 operations remove the entries
they add to the calling thread's OpenSSL error queue and leave earlier entries
in place. Remaining backend *assumptions* from
library documentation: Mbed TLS 3.6 offers RFC 6979 through
`MBEDTLS_ECDSA_DETERMINISTIC`; OpenSSL offers it as a signature parameter from
3.2, later than the 3.0 minimum, and otherwise mixes the private key and digest
into its random nonces; CNG exposes no nonce control and draws from the system
generator.

### What each proof establishes

| Proof | Establishes | Passphrase involved |
| --- | --- | --- |
| `sig_L` | The listener holds a pinned identity key and signed M1 and M2 | No |
| `confirm_L` | That signer derived `Z`, which binds its identity to this key agreement | No |
| `sig_C` | The caller holds a pinned identity key and signed M1, M2 as received and M3 | No |
| `confirm_C` | The caller derived `Z` and, in `HYBRID_PSK`, holds the passphrase | `HYBRID_PSK` only |
| First authenticated KMREQ or KMRSP from the listener | The listener derived the runtime authentication key and, in `HYBRID_PSK`, holds the passphrase | `HYBRID_PSK` only |

Both key identifiers are inside the transcript, so a third pinned peer cannot
re-sign another peer's exchange as its own.

In `HYBRID_PSK`, the caller obtains the listener's passphrase proof from the
first key-material control, whose tag needs `key(4)`. Both modes require
authenticated key exchange in both directions before releasing DATA. Setup
fails if key exchange is incomplete at the connect timeout.

Residual passphrase-guessing exposure in `HYBRID_PSK`:

- **No identity key.** None. M1 and M2 are independent of the passphrase, a
  caller sends M3 only to a listener whose signature it verified, and a
  listener evaluates `confirm_C` only after a valid caller signature.
- **A stolen caller identity key that a listener pins.** Online guessing only:
  one guess per handshake, each a fresh exchange charged to the admission
  budget. The listener can observe it as valid signatures followed by failed
  confirmation.
- **A stolen listener identity key, used to impersonate that listener to a
  genuine caller.** Offline guessing. The impostor receives the caller's M3,
  knows `Z`, and can test guesses against `confirm_C`. A high-entropy
  passphrase is the only defence, as for any pre-shared key
  ([RFC 9257](https://www.rfc-editor.org/rfc/rfc9257)).
- **A pinned peer** holds the passphrase by configuration.

### Datagram budget

The SRT handshake is one datagram and is never fragmented or truncated; a
handshake that does not fit fails encoding. Sizes below include each record's
4-byte header. The budget is the MSS less 48 bytes, the IPv6 and UDP allowance
the other private records already reserve.

| Component | M1 | M2 | M3 |
| --- | --- | --- | --- |
| SRT header and handshake field | 64 | 64 | 64 |
| HSREQ or HSRSP | 16 | 16 | 0 |
| Peer-authentication record | 140 | 236 | 108 |
| **Minimum total** | **220** | **316** | **172** |
| Stream ID, at most | 516 | 0 | 0 |
| Congestion (`control-v1`), at most | 16 | 16 | 0 |
| Packet filter, at most | 516 | 516 | 0 |
| Null packet deletion, if that draft is adopted | 12 | 12 | 12 |
| **Maximum total, version 1 scope** | **1,280** | **860** | **184** |

At the default MSS of 1,500 the budget is 1,452 bytes, so the largest version 1
handshake fits with 172 bytes to spare. The implementation-identity record is
added only when it fits and is otherwise omitted, as today. For comparison,
session authentication version 2 spends up to 180 bytes in M1 on its record and
an AES-256 key-material record; this draft spends 140.

Two entries in the table were checked in `src/handshake.cpp`. Only caller
messages set a Stream ID, so the response carries none. AGREEMENT carries no
HSREQ: it is built with the CONFIG flag alone and attaches the
session-authentication record, plus the path-identifier and standby-RTT
records when those are required.

`SRTO_MSS` accepts values down to 76, which cannot hold even M1. *Proposed:* a
REQUIRED policy needs an MSS of at least 512, enforced in either setting order
as ACP1 enforces 256, and negotiation cannot lower a connection below it. At
512 the budget is 464 bytes, leaving 148 bytes for optional records in M2. At
the IPv6 minimum MTU of 1,280 the budget is 1,232 bytes, so a maximum-length
Stream ID and a maximum-length filter configuration cannot both be sent.

## Traffic keys, forward secrecy and rotation

The key-material message keeps its existing byte layout. What changes is the
key that wraps the traffic keys inside it.

- No key-material record is sent in CONCLUSION. The caller cannot wrap a key
  under the ephemeral secret before it has the listener's key share, and a key
  wrapped under the passphrase alone would defeat the purpose.
- After the handshake each endpoint generates its own random transmit key and
  salt and announces them with the runtime key exchange that Robotweax peers
  already run before sending DATA ([Encryption](encryption.md)).
  `SRTO_SNDKMSTATE` reports SECURING until the peer confirms. Both public
  socket actors now start this exchange without handshake key material and
  withhold application publication until both directions are confirmed.
- The traffic keys in every KMREQ are wrapped with RFC 3394 under `key(5)` or
  `key(6)`, by sender role. The passphrase-derived key-encrypting key is never
  used. The salt field keeps its role in IV derivation only, so a receiver
  performs no PBKDF2 for a runtime KMREQ.
- KMREQ and KMRSP use subtypes `0x7f03` and `0x7f04` with the version-2 layout:
  uint64 counter, key-material body, 32-byte tag. The tag key is `key(4)` and
  the MAC label is the 16-byte `label` above; domain bytes, role byte, counter
  rules and retry rules are those of version 2. Bare KMREQ and KMRSP are
  ignored.
- Rotation follows `SRTO_KMREFRESHRATE` and `SRTO_KMPREANNOUNCE` with a
  mandatory unicast `PEERAUTH` refresh floor of `65,536` (`2^16`) packets enforced at
  setup (`srt_connect`, `srt_listen`, and end of `srt_listen_callback` on
  provisional children) across `HYBRID_PSK`, `PASSWORDLESS`, and
  `COMPAT_NO_ACP1` in either option-setting order (`SRT_ESECFAIL` below
  `65,536`; `SRTO_KMREFRESHRATE = 0` resolves to the `2^24` default, and
  `SRTO_KMPREANNOUNCE <= (refresh - 1) / 2` remains enforced in `PASSWORDLESS`
  mode despite the empty passphrase). Public groups require `2^20..2^24` packets.
  Each directional KEK (`key(5)` / `key(6)`)
  enforces an inclusive policy cap of `2^24` (`16,777,216`) wraps/unwraps per
  direction: the initial setup wrap is generation `1`, rotations are generations
  `2..2^24`, and wrap/unwrap attempt `#(2^24 + 1)` fails closed with
  `Error::cryptographic_failure` before invoking AES Key Wrap/Unwrap and
  terminates the connection cleanly. The sender prepares a successor key
  before the refresh boundary. With timely acknowledgements and contiguous
  DATA, a sending direction at the `2^16` refresh floor reaches its first
  refused wrap after `2^40` sequence positions minus the effective
  preannouncement interval. This models exhaustion of the wrap budget.
  Connection duration depends on packet rate, and converting a bit rate to a
  packet rate requires the packet size. Idempotent cached KMREQ retries consume
  zero wrap/unwrap budget at both peers. Every inbound `KMREQ` must pass the
  outer `0x7f05` gate (when `ACP1_CONTROLS` is active) and the inner `0x7f03`
  `key(4)` gate before unwrap; any `unwrap_key()` or post-unwrap validation
  failure on an authenticated `KMREQ` terminates the connection immediately.
- When `ACP1_CONTROLS` (`0x01`, `0x03`, `0x05` or `0x07`) is active, all post-proof
  runtime control packets — including initial and rotated `0x7f03`/`0x7f04`
  `KMREQ`/`KMRSP`, `ACK`, `NAK`, `DROPREQ`, `KEEPALIVE`, `SHUTDOWN`, and peer
  error controls — are wrapped in `0x7f05` envelopes authenticated under
  `key(7)` (caller to listener) and `key(8)` (listener to caller). Bare runtime
  controls and bare subtype-`3`/`4` `KMREQ`/`KMRSP` are dropped unconditionally,
  including in `PASSWORDLESS` mode when `SRTO_ROBOTWEAX_SESSIONAUTH` is left
  `false`.
- In `HYBRID_PSK`, the first exchange in each direction also completes the
  passphrase proof described under
  [What each proof establishes](#what-each-proof-establishes).
- On setup failure, timeout, cancellation, broken runtime (`break_locked()`), or
  close, both peers immediately erase all remaining per-connection secrets: the
  ephemeral private key, `Z`, `hs`, every `hkey(n)`, `psk`, `master`, every
  `key(n)` and all traffic keys, including temporary copies and cached wrapping
  keys.

Forward secrecy is therefore per connection. A recorded connection stays
confidential if the passphrase and both identity keys leak after it closed and
the endpoints erased their state. An endpoint compromised while the connection
is open exposes that connection's key-encrypting keys and with them every
traffic key of that connection, past and future.

## Listener cost and denial of service

Public-key work is placed after every cheaper check:

1. INDUCTION stays stateless and does no peer-authentication work.
2. A CONCLUSION must carry a valid cookie, which the listener binds to the
   caller endpoint, socket ID, MSS and flow window
   ([Protocol edge cases](protocol-edge-cases.md)). This is the proof of
   reachability.
3. The record is parsed and the caller key identifier is checked against the
   child's pinned set after the listen callback. Pinned keys are validated and
   hashed once, when `SRTO_ROBOTWEAX_PEERAUTH_TRUSTED` is set, so this is a
   comparison of hashes: an unknown identifier is rejected before the identity
   key is imported and with no public-key operation. Identifiers are public, so
   this stops scanners, not a determined attacker.
4. Pre-budget table-cap and fairness checks run before charging the
   `ListenerAdmissionBudget` so flood sources already at their cap cannot drain
   global crypto tokens. Eligible cookie-valid conclusions then charge
   `ListenerAdmissionBudget` before callback/crypto setup: 32 tokens per source
   address refilled at 16 per second, and 128 tokens overall refilled at 64 per
   second (with 32 global tokens reserved against recently-failed-proof sources).
   Peer-authentication setups do not reserve an accept-queue slot until M3 has
   verified.
5. Only then does the listener import its identity key into a provider handle,
   validate the caller key share, generate one key pair, run one ECDH and
   produce one signature. The OpenSSL provider repeats the point check inside
   ECDH and signature verification; pinned keys are not revalidated.
6. M3 is matched to a pending child by endpoint, socket IDs and cookie. The
   signature is verified before the confirmation tag, for the reason given
   under [Signatures and confirmation](#signatures-and-confirmation), so each
   M3 that reaches a pending child with the handshake field of M1 costs at most
   one verification. The private exchange fails after four M3 messages that
   cannot be verified; this limit remains subject to review. A valid signature with an invalid confirmation
   ends the attempt immediately. Identical accepted M3 retries do no new crypto
   work.
7. PBKDF2 runs only after a valid caller signature, so no unauthenticated
   sender can cause one.

A caller performs its public-key work only for a response that matches its own
pending attempt. A matched response that fails proof checks fails setup.
Invalid authenticated-KM envelopes do not advance admission; an incomplete
attempt ends at its connect timeout.

The response record is 96 bytes larger than the offer record, and M2 is sent
only to an address that returned a cookie, so the exchange adds no useful
amplification.

*Limit and mitigation:* peer-authentication listeners use a bounded parallel
pending-setup table ([issue #476](https://github.com/Robotweax/transport/issues/476))
rather than a single serial setup slot, while ordinary (non-peer-authentication)
setups and builds without the option remain unchanged:

- **Concurrent pending table.** A listener admits up to **64** concurrent
  pending peer-authentication setups at a time (at most **48** unverified
  pre-proof setups), keyed by `(peer endpoint, caller socket ID)`, and never
  pauses stateless listener inbox intake for concurrent peer-authentication
  setups (excess arrivals at a cap are dropped cleanly so intake keeps
  processing cookies, completions, and expired-slot evictions). Setup inbox and
  early-data buffers allocate lazily so 64 pending setups stay within a 16 MiB
  RSS budget. Each pending entry pins its validated cookie, caps all pre-proof
  outbound bytes (M2 responses, M2 retries, and pre-proof terminal rejection
  packets) at `3x` verified inbound offer bytes (replenished by up to **3**
  byte-identical duplicate M1 retransmissions, reserving **64** bytes of budget
  before M2 retries for a terminal rejection datagram, and silently dropping
  excess outbound retries or rejections once the budget is exhausted), and runs
  its own handshake state, timer, and terminal cleanup path across success,
  rejection, timeout, cancellation, and listener close.
- **Proof-wait-protected eviction and configurable stale age.**
  `SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP` (PRE `int32_t`, default **2**,
  range **1..64**) caps concurrent pending peer-authentication setups per
  normalized source address (`/32` IPv4, `/64` IPv6, normalizing IPv4-mapped
  IPv6 and ignoring port). A setup that has sent M2 and is still within its
  effective proof wait (`clamp(SRTO_CONNTIMEO / 2, 1000 ms, 3000 ms)`, default
  **1.5 s**) is **never evicted** because of other sources' traffic (or its own
  source's traffic). Outbound M2 retransmission ticks, duplicate M1s, and
  unverified packets do **not** extend the proof-wait/stale anchor. Optional PRE
  option `SRTO_ROBOTWEAX_PEERAUTH_STALE_MS` (`0x0100002d`, `int32_t`, default
  `0` = automatic equal to the listener's effective proof wait, or
  `1000..60000` ms with minimum equal to the listener's effective proof wait
  enforced at `srt_listen`) raises the minimum stale age before an unverified
  setup is eligible for eviction. Eviction under load only takes entries that
  are past their own effective stale/proof-wait age (oldest expired entry first,
  preferring penalized and multi-slot sources); entries that have already
  verified M3 (`peer_proof_verified`) are exempt from pre-proof stale eviction
  and are governed instead by the post-proof key-exchange wait cap (`1..3` s).
- **Global table fairness under multi-source floods (including >32 sources).**
  To prevent a set of sources at their cap from holding every pending slot:
  - *Single-slot headroom reserve:* once `24` of the `48` unverified slots are
    occupied, sources that already hold an unverified slot cannot open
    additional unverified slots, leaving headroom for fresh single-slot sources.
  - *Recently-failed-proof sub-quota:* normalized sources whose unverified
    setups expire or are evicted without verifying M3 are tracked in a bounded
    table for a 10-second cooldown (cleared immediately when the source verifies
    M3). While penalized, each such source is capped to at most `1` unverified
    slot, all penalized sources collectively share at most `24` of the `48`
    unverified slots, and they cannot consume the final `32` global tokens of
    `ListenerAdmissionBudget`. Even under floods from more than 32 distinct
    sources, 24 unverified slots remain reserved for clean sources once the
    initial wave expires past its proof wait.
  - *What an honest caller sees when the pending table is full and retry
    guidance:* if all 48 unverified slots are occupied by unexpired M2-sent
    setups (for example during the initial wave of a >32-source flood), excess
    M1 claims are **silently dropped without a rejection** (counted in
    `drops_table_full`) so unauthenticated floods gain zero amplification. The
    caller's built-in 250 ms M1 retry continues automatically until
    `SRTO_CONNTIMEO` (default 3 s). If a connect attempt still times out
    (`SRT_ENOSERVER` / `SRT_REJ_TIMEOUT`), wait at least one listener proof wait
    (`1.5 s` at default `SRTO_CONNTIMEO`, or `clamp(SRTO_CONNTIMEO / 2, 1 s,
    3 s)`) with jittered backoff before retrying so expired flood slots clear.
- **Explicit accept-backlog rejection (`SRT_REJ_BACKLOG`).** When the listener's
  accept queue is full (with or without peer authentication), callers that
  cannot be admitted receive an explicit, retryable **`SRT_REJ_BACKLOG`**
  (`5`, wire `1005`) promptly instead of a silent drop (for peer authentication,
  after M3 verifies and before emitting listener KMREQ so unauthenticated peers
  cannot probe queue occupancy; for non-peer-authentication listeners, at
  CONCLUSION admission). Outbound `SRT_REJ_BACKLOG` datagrams (64 bytes, smaller
  than inbound CONCLUSION) are bounded by a dedicated pre-commit outbound
  rejection budget (32 burst / 16/s per source, 128 burst / 64/s global), so
  floods gain zero amplification; budget-suppressed rejections fall back to a
  silent drop (`drops_backlog_full`). **`SRT_REJ_BACKLOG` always means "retry
  with backoff using the same credentials" — never "authentication failed".**
- **Listener admission counters (`SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS`).**
  Read-only `getsockopt` option `SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS`
  (`0x0100002c`, available with and without peer authentication; `SRT_EINVOP` on
  writes and group handles) fills `ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1`
  (`abi_version = 1`, `struct_size = sizeof(V1)`, cumulative, no clear-on-read):
  - `pending_setups_current`, `pending_setups_high_water`
  - Evictions by reason: `evictions_stale`, `evictions_source_cap`,
    `evictions_table_full`
  - Silent drops by reason: `drops_source_cap`, `drops_table_full`,
    `drops_admission_budget`, `drops_backlog_full`, `drops_duplicate`
  - Explicit backlog rejections sent: `backlog_rejections_sent`
- **Proof wait.** After it has sent M2, each pending setup waits for M3 for
  half the connection timeout, at least 1 second and at most 3 seconds, and
  never beyond the connection deadline (1.5 seconds with the default
  `SRTO_CONNTIMEO`), checked on its 250 millisecond retry tick. After a
  verified M3 the connection deadline applies again (bounded by the post-proof
  key-exchange wait cap), so the key exchange that follows is not shortened by
  the pre-proof wait.
- **Why half the timeout.** A complete exchange needs about three round trips
  before the connection deadline, and M3 needs one of them after M2. Half the
  timeout therefore admits every round trip the connection deadline itself
  admits. Measured through a relay that adds delay and loss, an honest caller
  connected at round trips up to 900 milliseconds with the default timeout and
  up to 1,900 milliseconds with a timeout of 6 seconds, equally often with and
  without this wait, at up to 15 percent loss. A listener on a slower path
  gets a longer wait by raising `SRTO_CONNTIMEO`, up to the limit of 3
  seconds.
- **A late proof.** Because M2 retries keep 64 bytes of the `3x` pre-proof
  budget in reserve (suppressing M2 retries on a single minimal 220-byte M1
  until a duplicate M1 arrives, while allowing one M2 retry on a 240-byte M1),
  a caller whose proof wait expires receives the same 64-byte rejection as any
  failed exchange (`SRT_REJ_UNSECURE`) instead of running into its own timeout;
  if the initial M2 left fewer than 64 bytes in the `3x` budget, the rejection
  is suppressed so the `3x` bound still holds. In either case the listener
  keeps nothing from the attempt, and the caller's next connect is handled like
  a first one.
- **Mixed and policy-rejected admissions.** Policy-rejected attempts and
  callback-selected non-peer-authentication connections on mixed listeners run
  alongside existing pending peer-authentication entries by pausing new
  listener inbox admissions only until that single serial setup or rejection
  completes, then resuming parallel intake while slots remain below **64**.

*Open:* whether public-key admissions should draw from their own budget
instance or cost more than one token. At 64 admissions per second the work is
small with an optimized P-256 implementation, but a portable one may need
several milliseconds per operation. No measurement exists yet; this is an
*assumption* to replace with numbers on each backend.

## Interaction with other features

- **Session authentication version 2.** Required alongside `HYBRID_PSK`; implied
  by `PEERAUTH` in explicit `PASSWORDLESS` mode (all runtime `0x7f03`/`0x7f04`
  KM, FEC parity MAC, bare subtype-`3`/`4` rejection, and receive-only setup KM
  gates are keyed on `SESSIONAUTH || PEERAUTH` active). The `0x7f10` record and
  its PBKDF2 session root are not used.
- **ACP1.** Composed by default under `PEERAUTH` (`0x01`, `0x03`, `0x05` or `0x07`),
  protecting all post-proof runtime controls inside `0x7f05` envelopes keyed by
  `key(7)` and `key(8)` and reporting `SRTO_ROBOTWEAX_ACP1_ACTIVE = true`.
  Standalone `SRTO_ROBOTWEAX_ACP1_REQUIRED` remains incompatible with `REQUIRED`
  in either setting order. Opt-out to `0.4.0` wire compatibility (`Flags = 0x00`)
  requires explicit `SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1 = true` in
  `HYBRID_PSK` mode only.
- **AES-GCM.** Required. The DATA format, IV derivation and tag are those of
  the [AES-GCM contract](aes-gcm-contract.md), unchanged. The key length is
  authenticated by the transcript.
- **AES-CTR.** Not available with REQUIRED. With policy OFF it is unchanged.
- **FEC parity authentication.** The version-2 envelope, counter and 64-packet
  replay window are kept, keyed by `key(4)` with the `label` above. The 40-byte
  envelope is reserved when a packet filter is enabled.
- **Rendezvous.** Out of scope for version 1. REQUIRED with `SRTO_RENDEZVOUS`
  fails in either order, as session authentication alone does.
- **Connection groups.** Broadcast and Backup use
  [GROUP_BOUND](#public-authenticated-connection-groups-group_bound).
  The listener checks the verified identity on every JOIN.
- **Multicast dispatch groups.** Out of scope for version 1. One traffic key is
  shared by all receivers there, so neither sender identity among receivers nor
  secrecy across membership changes would follow from this exchange.
- **Other private records.** Path identifiers, standby RTT and implementation
  identity are group or diagnostic features. Where they appear they are covered
  by the transcript as bytes.
- **Null packet deletion.** That
  [draft](https://github.com/Robotweax/transport/pull/384) notes that a forged echo
  goes undetected. Under peer authentication its record is inside the
  transcript, so removal or forgery fails setup.

## Socket options and key handling

Proposed private options, all provisional. Each returns `SRT_EINVOP` in a build
without the [build option](#build-option), whatever the socket's state:

| Option | Contract |
| --- | --- |
| `SRTO_ROBOTWEAX_PEERAUTH_POLICY` (`0x0100001d`) | PRE `int32_t`, default OFF: OFF or REQUIRED; inherited by accepted sockets; a listen callback may override it on the provisional child |
| `SRTO_ROBOTWEAX_PEERAUTH_KEY` (`0x0100001e`) | PRE, write-only: the local identity private key, a 32-byte big-endian P-256 scalar; setting replaces any previously configured `SRTO_ROBOTWEAX_PEERAUTH_SIGNER`; erased on close |
| `SRTO_ROBOTWEAX_PEERAUTH_SIGNER` (`0x0100002e`) | PRE, write-only: `ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1` external ECDSA P-256/SHA-256 signer callback plus 64-byte raw `X \|\| Y` public key; no private scalar is required, copied, or stored; setting replaces any prior `SRTO_ROBOTWEAX_PEERAUTH_KEY`; supported on callers, listeners, group handles, and provisional children in `srt_listen_callback` |
| `SRTO_ROBOTWEAX_PEERAUTH_TRUSTED` (`0x0100001f`) | PRE: one to sixteen pinned peer public keys, 64 bytes each, concatenated; setting replaces the set; a listen callback may replace it on the provisional child; on a listener provisional child in `PASSWORDLESS` or `COMPAT_NO_ACP1`, must contain strictly `1` key (`pin_count == 1`), while callers keep `1..16` pins in all modes |
| `SRTO_ROBOTWEAX_PEERAUTH_OFFERED` (`0x01000020`) | Read-only in a listen callback: the 32-byte key identifier the caller claims, not yet authenticated |
| `SRTO_ROBOTWEAX_PEERAUTH_PEER` (`0x01000021`) | Read-only on a connected/accepted socket or listener group mirror: the 64-byte public key the peer authenticated with; remains readable for the socket's life (`SRTS_CONNECTED`, `SRTS_BROKEN`, `SRTS_CLOSING`) until `SRTS_CLOSED` (`SRT_EINVSOCK`). On a caller group handle, query per member socket (group-level query returns the key only when connected members unanimously share one key, or `SRT_EINVOP` while distinct pinned keys coexist during hitless relay key rollover) |
| `SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP` (`0x01000023`) | PRE `int32_t` (`1..64`, default `2`): per-source concurrent pending peer-authentication setup cap |
| `SRTO_ROBOTWEAX_PEERAUTH_MODE` (`0x01000026`) | PRE `int32_t`: fixed default `ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK` (`0`) or explicit `ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS` (`1`); validated atomically at connect/listen/end-of-callback in either setting order; `PASSWORDLESS` requires an empty passphrase, `COMPAT_NO_ACP1 == false`, and `pin_count == 1` on listener provisional children; stays readable on accepted sockets and listener group mirrors for the socket's life until `SRTS_CLOSED` |
| `SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS` (`0x01000027`) | Read-only `uint32_t` in a listen callback: the caller's unauthenticated `0x7f16` `Flags` claim |
| `SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1` (`0x01000028`) | PRE boolean (default `false`): opt-out to `0.4.0` wire compatibility (`Flags = 0x00`) in `HYBRID_PSK` mode only; rejected at `srt_listen()` and never inherited by provisional children (settable only on provisional children with `pin_count == 1`, or on callers before `srt_connect()`) |
| `SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT` (`0x01000029`) | PRE `int32_t`, 1,000–30,000 ms (default 30,000). Caller deadline for a valid authenticated Full ACK after initial group key exchange. |
| `SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS` (`0x0100002a`) | Read-only `ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1` on `SRT_GTYPE_BACKUP` group handles (`SRT_EINVOP` elsewhere): reports `zero_loss_failover_covered`, `last_discard_reason` (`NONE`, `RING_EVICTION`, `SOLE_SURVIVOR_AHEAD`, `STORAGE_FAILURE`), `replay_confirmed_position`, `replay_abandoned_position`, and discarded packet/range counters. |
| `SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS` (`0x0100002c`) | Read-only cumulative `ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1` on listener sockets (`SRT_EINVOP` on writes and group handles); no clear-on-read. Available with and without peer authentication. |
| `SRTO_ROBOTWEAX_PEERAUTH_STALE_MS` (`0x0100002d`) | PRE `int32_t`, `0` (automatic, equal to the listener's effective proof wait) or `1000..60000` ms (`>=` effective proof wait at `srt_listen()`). Minimum stale age before an unverified peer-auth setup becomes eligible for eviction. |
| `SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS` (`0x0100002f`) | **Test-only** PRE write-only `int32_t` (`-1` clears, `0..255` overrides the caller's wire M1 `0x7f16` `Flags` byte, including values outside `{0x00, 0x01, 0x03}`). Compiled **only** with `-DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON`; returns `SRT_EINVOP` in all default and release builds. |
| `SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY` (`0x01000030`) | **Test-only** PRE write-only 32-byte P-256 scalar (or 0 bytes to clear) that overrides the signing key for caller M3 while keeping the M1 offered identity (key A) unchanged, so tests can offer key A and prove with key B. Compiled **only** with `-DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON`; returns `SRT_EINVOP` in all default and release builds. |

REQUIRED without a private key, with an empty pinned set, with
`SRTO_ENFORCEDENCRYPTION=0`, or without `SRTO_CRYPTOMODE=2` (AES-GCM) fails
`srt_connect()` or `srt_listen()` with `SRT_ESECFAIL` (or rejects the incoming
caller with `SRT_REJ_UNSECURE` at the end of `srt_listen_callback()`). A
malformed key or a public key that is not on the curve fails the setter with
`SRT_EINVPARAM`. Connected sockets reject changes.

```c
int policy = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
/* Check every return value. Options may be set in any order relative to
   SRTO_ENFORCEDENCRYPTION, SRTO_CRYPTOMODE, SRTO_PBKEYLEN, SRTO_PASSPHRASE,
   SRTO_ROBOTWEAX_SESSIONAUTH, SRTO_ROBOTWEAX_PEERAUTH_MODE, and credentials;
   prerequisites are validated atomically at srt_connect(), srt_listen(), or
   the end of srt_listen_callback(). */
srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &policy, sizeof(policy));
srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_KEY, private_key, 32);
srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, peer_public_key, 64);
```

`SRTO_ROBOTWEAX_PEERAUTH_POLICY` is order-free with `SRTO_ENFORCEDENCRYPTION`,
`SRTO_CRYPTOMODE`, `SRTO_PBKEYLEN`, `SRTO_PASSPHRASE`,
`SRTO_ROBOTWEAX_SESSIONAUTH`, `SRTO_ROBOTWEAX_PEERAUTH_MODE`, and credentials.
With `REQUIRED` selected, you can configure session authentication and
enforced encryption in either order. The complete bundle is validated at
`srt_connect()`, `srt_listen()`, `srt_connect_group()`, or the end of
`srt_listen_callback()`. To switch the policy back to `OFF` while session
authentication is enabled, restore enforced encryption first. Standalone
session authentication requires enforced encryption at option-setting time.

Multicast and peer authentication are mutually exclusive. Whichever option
you set second fails immediately with `SRT_EINVPARAM`. This applies to
multicast group and source addresses, independent mode, and coordinated
emission.

### Test-only fault-injection build option (`ROBOTWEAX_SRT_ENABLE_TEST_HOOKS`)

Release and default builds never compile fault-injection hooks into
`librobotweax-srt` (`ROBOTWEAX_SRT_ENABLE_TEST_HOOKS=OFF`, verified by CI
archive symbol checks). For downstream relay and negative-matrix test suites,
configuring CMake with `-DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON` enables three
public C API test paths without adding any new exported C symbols:

- **Invalid/unusual M1 `Flags`:** `SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS`
  (`0x0100002f`, `int32_t`, `0..255` or `-1` to clear) patches the wire M1
  `0x7f16` `Flags` byte sent by a caller (including retransmissions), allowing
  tests to send values outside `{0x00, 0x01, 0x03}` (such as `0x02`, `0x04`,
  `0x06`, `0x08`, `0xff`).
- **Offer key A, prove with key B:** `SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY`
  (`0x01000030`, 32-byte raw P-256 scalar or 0 bytes to clear) keeps M1's
  offered `key_identifier` from `SRTO_ROBOTWEAX_PEERAUTH_KEY` /
  `SRTO_ROBOTWEAX_PEERAUTH_SIGNER` (key A) while signing caller M3 with the
  override scalar (key B).
- **Library reject codes in `srt_setrejectreason()`:** in addition to
  application codes `>= SRT_REJC_PREDEFINED` (`1000`), `srt_setrejectreason()`
  accepts defined library reject codes (`0 <= code < SRT_REJ_E_SIZE`,
  `ROBOTWEAX_SRT_REJ_SIGNER_FAILED = 64`,
  `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT = 65`) so test listeners can emit wire
  rejections `1000 + code` (for example `SRT_REJ_BACKLOG` -> `1005`).

In all default and release builds (`ROBOTWEAX_SRT_ENABLE_TEST_HOOKS=OFF`),
`0x0100002f` and `0x01000030` return `SRT_EINVOP` in every socket state and
`srt_setrejectreason()` rejects every value below `SRT_REJC_PREDEFINED` with
`SRT_EINVPARAM`.

Pinning is the whole trust model. The application obtains each peer's public
key out of band and decides which keys may connect. A caller normally pins one
listener key, or two while the listener changes its key. A listener with a
large population reads `SRTO_ROBOTWEAX_PEERAUTH_OFFERED` in its listen
callback, looks the identifier up in its own store, and pins that single key on
the child; the exchange then proves or refutes the claim. After `accept`, the
application reads `SRTO_ROBOTWEAX_PEERAUTH_PEER` and applies its authorization
rules to the authenticated key and the authenticated Stream ID.

A key is rotated by pinning the old and new keys together for a transition
period. A key is revoked by removing it from the set, which does not close
existing connections. Private keys must come from a cryptographic random
generator and be stored like any other long-term secret.

### External signer for hardware-backed P-256 keys

Deployments whose long-term P-256 key lives in hardware or an OS keystore
(Secure Enclave, StrongBox/Android Keystore, Windows CNG, PKCS#11, or HSM) can
register an external signer via `SRTO_ROBOTWEAX_PEERAUTH_SIGNER` (`0x0100002e`)
instead of `SRTO_ROBOTWEAX_PEERAUTH_KEY`:

```c
ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 signer = {0};
signer.abi_version = ROBOTWEAX_SRT_PEERAUTH_SIGNER_VERSION;
signer.struct_size = sizeof(signer);
signer.flags = 0;
memcpy(signer.public_key, own_public_key_64, 64);
signer.sign = my_hardware_sign_callback;
signer.release = my_optional_release_callback; /* may be NULL */
signer.user_data = my_context;
srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_SIGNER, &signer, sizeof(signer));
```

Contract guarantees:

- **No private scalar in Transport memory:** Transport validates `public_key`
  on P-256 and computes its 32-byte `SHA-256(public_key)` identifier during
  `srt_setsockflag`. No scalar is required, copied, or stored. Setting
  `SRTO_ROBOTWEAX_PEERAUTH_SIGNER` erases any prior scalar set by
  `SRTO_ROBOTWEAX_PEERAUTH_KEY`, and setting `SRTO_ROBOTWEAX_PEERAUTH_KEY`
  releases any prior external signer.
- **Exact wire parity:** Transport passes the exact RFC 8446 section 4.4.3
  message bytes (142 bytes for listener M2, 140 bytes for caller M3; see
  [Signing-context registry and long-term key usage](#signing-context-registry-and-long-term-key-usage))
  to `sign`, canonicalizes the returned 64-byte raw big-endian `r || s`
  signature to low-S, and self-verifies it against `public_key` before
  transmitting. Connections using an external signer interoperate transparently
  both ways with scalar-key peers and released `0.5.1` peers.
- **Blocking callbacks off internal locks and off the protocol worker pool:**
  Transport invokes `sign` outside internal locks on a dedicated pool of up
  to 64 workers, separate from the 4-worker `RuntimeWorkExecutor`. Concurrent
  handshakes can invoke `sign(user_data, ...)` on multiple threads, so
  **`sign` and `user_data` must be thread-safe**.
  Each listener can occupy at most 16 slots. All listeners together can
  occupy at most 48, reserving 16 for outgoing callers. Three listeners at
  their individual limits can therefore block new signing requests from any
  listener. Outgoing callers can use all 64 slots when available.
  Cookie-valid peers naming a trusted cleartext key ID can occupy a listener's
  quota while its signer is slow. Cancelling a handshake aborts the socket
  operation immediately. A running callback retains its slot until the worker
  finishes. `timeout_ms` carries the remaining handshake budget. The socket
  retains the registration through connection setup and asynchronous linger.
  Once the registration is replaced or the socket is closed,
  `release(user_data)` runs once outside internal locks after the last
  derived socket, handshake, and in-flight `sign` call has finished.
  Failed registrations never call `release`. Final
  `srt_cleanup()` waits for its generation's signer callbacks to return.
  Callbacks should honor `timeout_ms` and must be able to finish independently
  of cleanup.
- **Fail-closed error and reject codes:** A non-zero callback return, an
  invalid or non-verifying signature, or a signer timeout never falls back to
  compat mode, unauthenticated SRT, or passphrase-only mode. On the signing
  caller, `srt_getlasterror()` returns `ROBOTWEAX_SRT_ESIGNER` (`1064`) and
  `srt_getrejectreason()` returns `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (`64`) or
  `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT` (`65`). On a listener whose external
  signer fails or times out, the listener emits wire rejection `1064` or `1065`
  (logged as `SIGNER_FAILED` / `SIGNER_TIMEOUT`), which the caller sees as
  `SRT_ECONNREJ` with `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (`64`) or
  `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT` (`65`).
- **Group errors:** If all endpoints of a blocking `srt_connect_group()`
  fail with the same signer error and reason, the group reports that error
  and `srt_getrejectreason(group)` reports the common reason. Mixed failures
  return `SRT_ECONNSETUP` and `SRT_REJ_UNKNOWN` on the group. Inspect each
  failed signer's endpoint `errorcode` and `srt_getrejectreason(endpoint.id)`
  for details. For asynchronous connections use the member callback error
  and the member socket's reject reason.
- **Role coverage:** Supported on callers, listeners, group handles, and
  provisional accepted children configured inside `srt_listen_callback()`. On a
  listener, `sign` is invoked only after `SRTO_ROBOTWEAX_PEERAUTH_TRUSTED`
  accepts the caller's claimed key identifier, so untrusted floods cannot
  trigger hardware signing.

### Accepted socket reporting and listener own-key cardinality

- **Peer key and mode lifetime:** After every successful peer-authenticated
  `srt_accept()`, the accepted socket has `SRTO_ROBOTWEAX_PEERAUTH_PEER`
  (`0x01000021`, 64-byte raw `X || Y` public key) and
  `SRTO_ROBOTWEAX_PEERAUTH_MODE` (`0x01000026`, `HYBRID_PSK` = `0` or
  `PASSWORDLESS` = `1`) set to the authenticated peer key and negotiated mode
  (including overrides applied on the provisional child in
  `srt_listen_callback()`). Both options remain readable for the entire life of
  the socket — across `SRTS_CONNECTED`, `SRTS_BROKEN` (after peer disconnect or
  idle timeout), and `SRTS_CLOSING` (asynchronous linger) — until the socket
  reaches `SRTS_CLOSED`, where `srt_getsockflag()` returns `SRT_EINVSOCK`. On
  accepted listener group mirrors (`GROUP_BOUND`), `SRTO_ROBOTWEAX_PEERAUTH_PEER`,
  `SRTO_ROBOTWEAX_PEERAUTH_MODE`, and `SRTO_ROBOTWEAX_PEERAUTH_POLICY` likewise
  reflect the negotiated child's authenticated peer key, mode, and policy until
  the group handle is closed.
- **Single own key per listener socket:** A listener socket holds at most
  **one** own identity key at a time (either one scalar set by
  `SRTO_ROBOTWEAX_PEERAUTH_KEY` or one external signer set by
  `SRTO_ROBOTWEAX_PEERAUTH_SIGNER`; setting either replaces the previous key
  and is immutable once listening). When an application needs a single listener
  to serve multiple own identities (for example during listener key rotation or
  per-tenant identity selection), it selects the own key or external signer on
  the provisional child socket inside `srt_listen_callback()`, so every
  accepted connection is always authenticated with either the single key set on
  the listener socket or the specific key the callback configured on that child.

## Alternatives considered

- **X.509 certificate chains.** Not chosen. The handshake is one datagram of at
  most 1,452 bytes shared with up to 1,032 bytes of Stream ID and filter
  configuration, and has no fragmentation. A leaf certificate with one
  intermediate does not fit reliably. The Mbed TLS backend links no X.509
  library, and chain validation would add trust stores, wall-clock time and
  revocation to a transport library.
- **SRP** ([RFC 2945](https://www.rfc-editor.org/rfc/rfc2945),
  [RFC 5054](https://www.rfc-editor.org/rfc/rfc5054)). Not chosen. Its message
  order needs a fourth handshake message for mutual confirmation, which the
  CONCLUSION, CONCLUSION, AGREEMENT exchange does not have. It also proves
  knowledge of a password verifier, not possession of a per-peer key, and needs
  big-number arithmetic that the provider interface does not expose.
- **A static Diffie-Hellman pattern without signatures**, as in the Noise
  framework. Not chosen. It would need only ECDH, but Noise defines its
  patterns for Curve25519 and Curve448; using them with P-256 would be a
  nonstandard combination.
- **Running DTLS around SRT.** Not a handshake extension. An application can
  already place SRT inside another secured tunnel; this draft is for
  deployments that cannot.

## Authenticated runtime controls

The transcript-bound flags in the `0x7f16` record select how caller/listener
PEERAUTH uses [ACP1](experimental-acp1.md). Both endpoints must select the same
flags across M1, M2 and M3.

| Mode | Flags | Runtime controls |
| --- | --- | --- |
| Default `HYBRID_PSK` | `0x01` | ACP1 authenticates post-proof runtime controls, including SHUTDOWN, ACK, NAK and DROPREQ. |
| Explicit `PASSWORDLESS` | `0x03` | ACP1 provides the same runtime-control protection. The listener's provisional child must have exactly one pinned key. |
| Explicit 0.4.0 compatibility in `HYBRID_PSK` | `0x00` | Both endpoints set `SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1`. The listener sets it in the callback on a provisional child with exactly one pinned key. Key-material controls and FEC parity stay authenticated. Ordinary runtime controls have no ACP1 envelope. |
| Public group `HYBRID_PSK` (`GROUP_BOUND`) | `0x05` | Broadcast and Backup groups with mandatory ACP1 runtime-control authentication (`0x04` without ACP1 is forbidden). |
| Public group `PASSWORDLESS` (`GROUP_BOUND`) | `0x07` | Broadcast and Backup groups without a passphrase and with mandatory ACP1 runtime-control authentication (`0x06` without ACP1 is forbidden). The listener's provisional child must have exactly one pinned key. |

With ACP1 active, PEERAUTH derives both `0x7f05` control MAC keys from
`master` as `key(7)` and `key(8)`. The ACP1 envelope, counters and replay
window are unchanged.

## Public authenticated connection groups (`GROUP_BOUND`)

Broadcast (`SRT_GTYPE_BROADCAST`) and Backup (`SRT_GTYPE_BACKUP`) connection
groups support `PEERAUTH + ACP1` via `Flags = 0x05` (`group_hybrid_psk`) and
`Flags = 0x07` (`group_passwordless`). `COMPAT_NO_ACP1` is forbidden on group
handles. Flags `0x04` and `0x06` are invalid. M1 and M2 carry the standard SRT
Group extension (`0x0008`). Both transcripts cover those bytes. M3 carries
PEERAUTH alone.

- **Configuration and mixed listeners:** `SRTO_ROBOTWEAX_PEERAUTH_POLICY`,
  `KEY`, `TRUSTED`, and `MODE` can be configured directly on group handles (and
  inherited by members created via `srt_connect_group()`). A listener configured
  with `SRTO_GROUPCONNECT=1` accepts authenticated `GROUP_BOUND` group members
  alongside unicast connections according to the listener callback's policy.
- **Same-principal JOIN enforcement (listener side):** When the first
  authenticated member commits to a listener group mirror (after M3
  cryptographic verification), the mirror binds that member's verified 32-byte
  `verified_key_id`. Unverified M1 claims never bind or poison a listener
  mirror before M3 commit. Every subsequent joining member on that listener
  group must authenticate with the identical `verified_key_id`; otherwise join
  admission fails closed before publication. On the caller side, groups permit
  members connected to distinct pinned relay keys (supporting hitless multi-pin
  relay key rollover) and expose each member's authenticated key via per-member
  `SRTO_ROBOTWEAX_PEERAUTH_PEER`.
- **Crypto and Backup replay bounds (Gate 1):**
  - The effective `SRTO_KMREFRESHRATE` R must be in `[2^20, 2^24]` packets.
    Zero selects `2^24`. The separate directional KEK limit remains `2^24`
    wraps or unwraps, including initial setup.
  - Before the first valid commit ACK, the ceiling is `C = min(2 * R, 2^25)`.
    From the initial sequence position, count every skipped position once,
    including skips before the first DATA, and each newly sealed packet.
    Cached retransmissions cost zero. Check the entire proposed advance before
    changing state. Reaching or exceeding C fails the member closed, so the
    last permitted total is `C - 1`. After commit, normal post-ACK rotation
    rules resume: an unacknowledged key rotation keeps the bounded overrun
    window `[R, min(2 * R, 2^25))` and pauses sequential DATA at
    `min(2 * R, 2^25)` until `KMRSP` arrives. At this ceiling the sender
    switches to the acknowledged successor before sealing the first resumed
    packet. A sequence skip reaching the ceiling while the rotation remains
    unacknowledged terminates the member fail-closed.
  - Restoring a receive key preserves its GCM authentication-failure count.
    The session retains up to 1,024 exhausted-key tombstones and fails closed
    on exhaustion.
  - A member's authenticated Full ACK advances confirmed Backup replay only
    through a contiguous prefix with clean delivery evidence and no outstanding
    need for those copies on the active or probing member. A local DROPREQ
    alone cannot retire shared replay or establish group loss. Three authorized
    triggers may discard unconfirmed replay copies fail-closed: ring-capacity
    eviction (`RING_EVICTION`), sole-survivor ahead-joiner fallback
    (`SOLE_SURVIVOR_AHEAD`), and replay storage failure (`STORAGE_FAILURE`).
    Each abandonment emits a `LOG_WARNING` status event (`"replay copies
    discarded, delivery unknown"`) through `srt_setloghandler` (outside group
    send locks) and updates `SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS`
    (`ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1`), clearing
    `zero_loss_failover_covered` until subsequent clean delivery confirms past
    the abandoned frontier. Only the receiver group reader determines loss.
- **Deferred listener admission and authenticated commit-ACK:** Listeners may
  defer committing an authenticated `GROUP_BOUND` member through the versioned
  public C API (`robotweax_srt_group_admission_*_v1` in `include/srt/srt.h`,
  returning `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication
  is compiled out). A held `Prepared` member emits authenticated `KEEPALIVE`
  controls and sends no ACK or NAK. It drops DATA before decryption. Commit
  triggers a numbered Full ACK under `key(8)`. The listener retries every
  100 ms with a fresh number and outer counter until peer expiry or an
  authenticated `key(7)` ACKACK echoes an eligible post-commit number.
  Incoming DATA cannot stop retries. The caller validates and applies the
  floor before sending ACKACK.
- **Caller deadline.** Set `SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT` before
  connecting. The timer starts after M1–M3 and initial directional KM complete.
  `SRTO_CONNTIMEO` covers connection setup. At a peak rate of P packets/s,
  provision the commit timeout in milliseconds no higher than the relay ticket
  lifetime or `floor(500 * C / P)`, whichever is smaller. Reject configurations
  without a feasible timeout in the supported range. Expiry or ceiling
  exhaustion closes that member while healthy siblings continue.

## Implemented version 1 decisions

- REQUIRED and OFF are the only policies. REQUIRED uses the configured mode
  and its prerequisites, with no fallback if the peer's flags differ.
- M1 exposes the caller's claimed key identifier and flags for callback policy
  selection and early pin rejection. Identity is established by the proofs.
- The minimum MSS is 512 and the pinned set holds at most sixteen public keys.
- Signatures are canonical low-S in both directions; a non-canonical signature
  is an invalid signature.
- Four unverifiable M3 messages terminate a pending listener attempt; other
  unauthenticated flights are dropped. A caller ends on the first matched reply
  that is not a valid proof. Matched proof failures use UNSECURE; a wrong
  password cannot publish a connection.
- Both authenticated runtime key directions must finish within the connect
  timeout. Caller queueing time counts toward that deadline. Close cancels
  pending setup and clears its secrets.
- KEKI remains zero. Directional wrapping keys stay fixed for the connection;
  AES traffic keys continue rotating through authenticated KMREQ/KMRSP.
- The backend-dependent `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH` option gates
  the protocol, socket integration and provider interface additions.
- Exact M1/M2/M3 payloads are retained for transcripts and retries.

Deferred work includes IF_OFFERED policy, key-management helpers,
connection-lifetime wrapping-key renewal, additional crypto backends, and
rendezvous/multicast. Admission weighting,
precomputed shares and portable cost measurements still need evaluation;
bounded-queue tests are not a throughput benchmark. These are not prerequisites
for the current experimental caller/listener and Broadcast/Backup group scope.

## Qualification and provenance ([issue #190](https://github.com/Robotweax/transport/issues/190))

Rather than blocking indefinitely on an external third-party human audit,
qualification of this profile, its public `GROUP_BOUND` Broadcast/Backup
extension, and its AG1 Backup-group extension relies on
reproducible, CI-enforced formal and implementation evidence paired with
explicit provenance disclosure:

1. **Machine-checked symbolic verification (ProVerif 2.05)**: Checksum-pinned CI
   runs (`tools/build_proverif.py`, `tools/run_proverif.py`) over
   `formal/peer_authentication_ag1.pv`, `formal/peer_authentication_m1_flags.pv`,
   `formal/peer_authentication_acp1.pv`,
   `formal/peer_authentication_passwordless.pv`,
   `formal/peer_authentication_pfs.pv`,
   `formal/peer_authentication_passwordless_pfs.pv`,
   `formal/peer_authentication_weaksecret.pv`,
   `formal/peer_authentication_m2_group_join.pv`,
   `formal/peer_authentication_m2_group_bound.pv`,
   `formal/peer_authentication_m2_group_passwordless.pv`, and
   `formal/peer_authentication_m2_group_pfs.pv` (paired with negative
   non-vacuity mutants `formal/mutants/ag1_join_missing_key_id_mutant.pv`,
   `formal/mutants/m1_flag_strip_mutant.pv`,
   `formal/mutants/m1_flag_02_admission_mutant.pv`,
   `formal/mutants/m1_shared_control_key_mutant.pv`,
   `formal/mutants/m2_group_join_missing_key_id_mutant.pv`,
   `formal/mutants/m2_group_flag_04_admission_mutant.pv`,
   `formal/mutants/m2_premature_ackack_mutant.pv`, and
   `formal/mutants/m2_unauthenticated_commit_ack_mutant.pv`) verify under an active
   Dolev-Yao adversary:
   - soundness of the reversed two-stage `ECDHE -> PSK` key schedule and
     explicit zero-IKM `PASSWORDLESS` mode;
   - `weaksecret` observational equivalence showing that nothing sent before peer
     ECDSA authentication exposes an offline passphrase-guessing oracle;
   - deferred listener passphrase confirmation through the initial authenticated
     `0x7f03`/`0x7f04` key exchange before caller publication;
   - exact `Flags` agreement across `M1..M3` (flag/mode downgrade immunity),
     rejection of disallowed `Flags` (`0x02`, `0x04`, `0x06`), and bidirectional
     `0x7f05` runtime control authenticity with directional separation between
     `key(7)` and `key(8)`;
   - `phase 1` Perfect Forward Secrecy of directional `AES-GCM` keys under
     simultaneous compromise of both long-term ECDSA scalars and the passphrase
     in `HYBRID_PSK`, `PASSWORDLESS`, `GROUP_BOUND` (`0x05`/`0x07`), and `AG1`;
   - full domain separation between ordinary `PEERAUTH` (`0x7f16`) and `AG1`
     (`0x7f17`) across transcripts, ECDSA contexts, `HKDF`/`PBKDF2` labels, and
     runtime KM/FEC MACs;
   - same-principal `verified_key_id` enforcement on both AG1 `JOIN` and public
     `GROUP_BOUND` `JOIN`; and
   - caller commit after a `key(8)`-authenticated Full ACK and listener
     confirmation after a `key(7)`-authenticated ACKACK. The models use one
     issued ACK number. Runtime tests cover retry timing and floor handling.
2. **C++20 implementation and mutation qualification**: Verified via NIST /
   RFC 6979 / RFC 5869 / `PV-1` known-answer vectors, `KeyLifetimeMutant`
   negative mutation suites, `LibFuzzer` (`fuzz_peer_authentication`),
   `ASan`/`UBSan`, pinned `legacy-wire.sha256` and Haivision reference
   compatibility, and maintainer + AI-assisted cryptographic source audit
   ([issue #190](https://github.com/Robotweax/transport/issues/190)).
3. **Provenance disclosure**: Neither `PEERAUTH` nor `AG1` has undergone a
   third-party human cryptographic audit; release notes and support statements
   must keep this provenance explicit, and legacy unauthenticated sessions
   remain subject to [issue #112](https://github.com/Robotweax/transport/issues/112)
   (this profile was added after the
   [2026-11-04 source review](security-review-2026-11-04.md)).

Reproducible black-box qualification checks, as required by
[Contributing](../CONTRIBUTING.md), also include:

- Byte comparison showing that OFF/OFF connections, with and without session
  authentication version 2, are unchanged from the current release.
- Explicit failure of REQUIRED against each pinned reference build in both
  roles, recording whether the reference ignores, rejects or times out.
- Explicit failure for every mismatched row of the compatibility table, and
  for a missing key, an unpinned key, a wrong passphrase, a wrong suite and a
  cipher mode other than AES-GCM.
- A build without the build option: every option returns `SRT_EINVOP`, the
  dependency requirements are unchanged, and the wire bytes match the current
  release.
- With fixed randomness, M2 is byte-identical for two listeners that differ
  only in passphrase.
- A pinned caller with a wrong passphrase and an unpinned caller are both
  rejected, with the same reason, and the unpinned caller's rejection time
  does not depend on its confirmation tag.
- A listener without the passphrase cannot complete the first key exchange,
  and the caller releases no DATA to it.
- Known-answer tests on all three backends: ECDH and ECDSA vectors from the
  NIST validation program and RFC 6979, HKDF vectors from RFC 5869, and a
  complete handshake vector computed by an independent implementation.
- When additional P-256 backends are implemented, cross-backend peers in both
  roles with AES-GCM, all key lengths, FEC and repeated rotation. AES-CTR is
  a negative configuration case, not a supported peer-authentication mode.
- Tampering with every byte of M1, M2 and M3 on the wire, including Stream ID,
  filter configuration, MSS and unknown records; each must fail setup.
- Reflection, replay of recorded handshakes, role swap, substitution of another
  pinned peer's signature, the non-canonical encoding of a valid signature, and
  invalid curve points.
- Loss and retry of each message, including a lost AGREEMENT, without new
  public-key work for identical retries.
- A recorded connection that cannot be decrypted with the passphrase and both
  identity private keys.
- Listener load tests under cookie-valid floods on each backend, showing that
  the admission budget bounds CPU and that established connections continue.
- Fuzzing of the record parser and of the three-message state machine.
- Datagram-size tests at the minimum MSS and at the IPv6 minimum MTU.

## Branch qualification evidence (2026-11-06)

The following are implementation/regression checks, not independent
cryptographic review:

- Public sockets exchange 96 messages in each direction at each AES-GCM key
  length (16/24/32 bytes), with and without FEC. A refresh interval of sixteen
  packets exercises repeated selector transitions. With FEC, twelve deliberately
  dropped source packets per direction are recovered with ARQ disabled.
  An injected forged parity packet is rejected without poisoning recovery.
- Eight simultaneous callers use distinct pinned identities and Stream IDs;
  accepted identities and payloads remain associated with the correct caller.
- Filling the shared worker pool and its queue causes bounded setup rejection
  with ENOBUF and no published crypto/runtime. After draining, a fresh
  authenticated connection succeeds. A queued attempt cannot extend its connect
  deadline; queue expiry or close produces no discovery traffic or published
  runtime.
- A fixed-input encoder probe produces 36 byte-identical legacy handshake
  fixtures across pre-feature main
  `e45d0edd346e5c427d85e4c3b1ac605c81a23397`, this feature-enabled build
  with policy OFF, and the build with peer authentication disabled. Cases cover both directions,
  CONCLUSION/AGREEMENT, SESSIONAUTH v2 on/off, CTR/GCM key-material encoding and
  all three key lengths. This is an encoder comparison with fixed public
  inputs, not a claim that randomized live captures are byte-identical.
- Black-box public C API fixtures pass legacy AES-GCM connections against
  pinned upstream SRT 1.5.7
  `899348d8318eb9a3c5a5b6ec43c4a1114288773a` in both roles.
  REQUIRED/legacy combinations reject without accept publication in either
  role. Against the pre-feature Robotweax main snapshot, OFF/OFF connections
  also succeed with SESSIONAUTH v2 on and off. REQUIRED/REQUIRED is a positive
  control. The upstream implementation source was built, not inspected;
  the fixture is independently authored against the public C API. Successful
  connections exchange encrypted application data in both directions before
  closing; REQUIRED connections also verify the published peer identity.
- Installed shared-library packages with the feature enabled and disabled expose
  exactly the C ABI symbols listed in `cmake/public-symbols.txt`. The disabled package rejects get/set
  operations for all five PEERAUTH options. Seven public API compatibility
  scenarios cover legacy and SESSIONAUTH success, REQUIRED rejection against
  disabled peers, and authenticated success.
- The deterministic corpus contains 120 synthetic inputs, including group
  datagrams with correct and incorrect membership placement. The exchange
  harness covers ordinary, AG1 join and create, hybrid ACP1, passwordless,
  and both public group profiles. For each input the caller
  receives the input as M2, the listener receives it as M3, or the input is
  laid over a genuine M1, M2 or M3. For the genuine flights the target aborts
  unless the unchanged flight is accepted and a flight with any changed byte is
  refused, and unless a changed M1 that the listener accepted makes the caller
  refuse M2. This bounded smoke test does not establish exhaustive coverage or
  replace cryptographic review.

Continuous integration in `.github/workflows/ci.yml` compiles and runs the
peer-authentication and AG1 P1 unit/transport partitions under ASan and fatal
UBSan on every C++ pull request (`sanitizers`), exercises
`fuzz_peer_authentication` in `fuzz_smoke`, verifies the ProVerif models in
`formal_verification` when `formal/**` or `tools/*proverif*.py` changes, and
runs `experimental_qualification` (PeerAuth/AG1 CTest suites, fixed-input legacy
wire SHA-256 check, and pinned upstream compatibility via
`run_peer_authentication_compat.py`) when peer-authentication/AG1 files change
or on full runs. Actual workflow results must be checked for the candidate
commit.

To reproduce installed-library compatibility, build
`tests/peer_authentication_peer` with `CMAKE_PREFIX_PATH` pointing to the
installation. For the upstream fixture instead pass `HAIVISION_SOURCE` pointing
to the pinned checkout. Run:

```sh
./tools/python interop/run_peer_authentication_compat.py \
  --enabled-peer enabled/peer_authentication_peer \
  --legacy-peer reference/peer_authentication_peer \
  --legacy-revision 899348d8318eb9a3c5a5b6ec43c4a1114288773a \
  --output evidence/reference-compatibility.json
```

For another Robotweax build supporting SESSIONAUTH, also pass
`--legacy-session-auth`. To build the internal fixed-input wire probe, pass
`ROBOTWEAX_NATIVE_SOURCE` pointing to the exact source tree used for that
installed library. Compare `peer_authentication_wire` stdout byte-for-byte,
or check it against `tests/peer_authentication_peer/legacy-wire.sha256`.
The recorded digest comes from the pre-feature main snapshot above.

## P-256 key generation and key-ID helper

When built with `ROBOTWEAX_SRT_BUILD_TOOLS=ON` and
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON` (on OpenSSL or Windows BCrypt),
the `robotweax_srt_peer_auth_keygen` CLI helper generates P-256 key pairs,
derives public keys, and computes `SHA-256(public_key)` key identifiers
(`SRTO_ROBOTWEAX_PEERAUTH_OFFERED`):

```sh
# Generate 32-byte raw private key (mode 0600 on POSIX, protected
# current-user-only DACL on Windows) and 64-byte public key.
# Private key bytes are omitted from stdout when --key-out is supplied.
./build-peerauth/robotweax_srt_peer_auth_keygen generate \
  --key-out caller.key --pub-out caller.pub --json

# Derive public key and 32-byte SHA-256 key_id from an existing key file or env var:
./build-peerauth/robotweax_srt_peer_auth_keygen derive \
  --key-file caller.key --json

# Validate a 64-byte raw or 128-hex P-256 public key and compute its key_id:
./build-peerauth/robotweax_srt_peer_auth_keygen key-id \
  --pub-file caller.pub --json
```

Pass `--format hex` with `--key-out`/`--pub-out` to write lowercase hex files
instead of raw bytes, and `--force` to atomically replace an existing regular
output file via a flushed temporary file in the target directory. Output paths
refuse symbolic links and Windows reparse points, never reuse a pre-existing
inode or ACL on `--force`, and leave neither partial temporary files nor an
orphaned private key if writing fails. The public output must be a different
file from the private input or output, even with `--force`.

When `generate --force` replaces an existing public file as part of a pair,
it first preserves the original with a temporary hard link. If the filesystem
cannot create that link, both outputs remain unchanged. If publishing the
private file fails, the tool restores the original public file or removes
a newly created one. If restoration fails, the error reports the recovery
path. Each replacement is atomic individually. A crash between replacements
can still leave a mismatched pair.

Operational notes for output files:

- `--force` publishes a fresh file rather than editing in place, so the target
  receives a new inode on POSIX; the previous file's owner, mode, ACLs, and
  security labels are not preserved.
- Output targets must be regular files (or not yet exist). FIFOs, device nodes
  such as `/dev/stdout`, symbolic links, and Windows reparse points (including
  NTFS directory junctions) are refused.
- On Windows, command-line paths are read in UTF-16 (`CommandLineToArgvW`) and
  `--key-out` applies a protected DACL granting `FILE_ALL_ACCESS` only to the
  invoking user account. When provisioning a key for a separate service
  account, re-ACL the published key file for that service account before
  starting the service.
- On POSIX filesystems with inherited non-POSIX ACLs (such as macOS or NFSv4
  ACLs), the `0600` mode verification does not detect inherited extended ACL
  entries; write private keys into a directory whose inherited ACLs are
  already restricted to the key owner.

These files work directly with `robotweax_srt_udp_bridge --peer-auth`; see
[UDP/SRT bridge](udp-srt-bridge.md#optional-experimental-p-256-peer-authentication).
