# PEERAUTH v2-KEM (hybrid post-quantum peer authentication)

**Status: stable in 1.0.0, runtime opt-in (`SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE`
defaults to `OFF`), controlled at build time by `ROBOTWEAX_SRT_ENABLE_PQC=AUTO|ON|OFF`
(default `AUTO`).** Covered by the [stability policy](stability-policy.md)
wire-compatibility promise across 1.x releases.
When building with OpenSSL 3.5 or newer (which provides FIPS 203 ML-KEM-768 and
ML-KEM-1024 alongside X25519, P-384, SHA-384, HMAC-SHA384, HKDF-SHA384,
AES-256-KW, and AES-256-GCM), `ROBOTWEAX_SRT_ENABLE_PQC=AUTO` compiles PEERAUTH
v2-KEM in automatically and exports `ROBOTWEAX_SRT_PQC` (plus the compatibility
define `ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2`). On OpenSSL 3.0–3.4 and Windows
BCrypt builds, `AUTO` disables PQC without changing the public C export
manifest.

PEERAUTH v2-KEM is an independent hybrid post-quantum replacement for the
classical P-256 [peer authentication](peer-authentication.md) protocol (`0x7f16`).
It replaces signature-based authentication with an ephemeral-plus-static hybrid
KEM handshake (`0x7f1a`) that provides both classical and post-quantum
confidentiality, mutual pinned-key authentication, hybrid perfect forward secrecy
(PFS), authenticated `ACP1 v2` (`0x7f05` version 2) runtime controls,
`KMREQ_V2`/`KMRSP_V2` (`0x7f18`/`0x7f19`) key rotation, and a session key exporter.

## Build option and zero-drift default

On platforms with OpenSSL >= 3.5, default configuration enables PQC
automatically. Pass `-DROBOTWEAX_SRT_ENABLE_PQC=ON` to require it or `=OFF` to
disable it. Every packaging recipe and Windows SDK build pins `ON` or `OFF`
instead of using `AUTO`. Homebrew, vcpkg, Fedora/Enterprise Linux, Debian/Raspbian
13+, Ubuntu 26.04+, FreeBSD 15+, and the Windows OpenSSL SDK build with `ON`,
while older OpenSSL 3.0 targets (Ubuntu 24.04 and FreeBSD 14) and the Windows
BCrypt SDK build with `OFF` (see the
[package contract](https://github.com/Robotweax/transport/blob/main/packaging/README.md#package-contract)):

```sh
cmake -S . -B build-v2 \
  -DCMAKE_BUILD_TYPE=Release \
  -DROBOTWEAX_SRT_ENABLE_PQC=ON \
  -DROBOTWEAX_SRT_BUILD_TOOLS=ON \
  -DROBOTWEAX_SRT_BUILD_EXAMPLES=ON \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=ON
cmake --build build-v2 --parallel
```

- When PQC is disabled (`ROBOTWEAX_SRT_ENABLE_PQC=OFF`, or `AUTO` on OpenSSL <
  3.5 or Windows BCrypt), no PEERAUTH v2 translation units are compiled into
  `librobotweax-srt`, the public C export manifest (`cmake/public-symbols.txt`)
  is unchanged, and every `SRTO_ROBOTWEAX_PEERAUTH_V2_*` and
  `SRTO_ROBOTWEAX_EXPORTER` socket option returns `SRT_EINVOP`.
- On Windows BCrypt builds, setting `ROBOTWEAX_SRT_ENABLE_PQC=ON`
  fails at CMake configure time because BCrypt does not supply ML-KEM.
- The deprecated option name `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH_V2` is
  still accepted as a compatibility alias with a CMake deprecation notice.

## Supported cryptographic suites

| Suite name | Constant | Wire ID | Classical KEM | PQ KEM | KDF / MAC |
| --- | --- | --- | --- | --- | --- |
| `x25519-mlkem768` | `ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384` | `0x0002` | X25519 | ML-KEM-768 | HKDF-SHA384 / HMAC-SHA384 |
| `p384-mlkem1024` | `ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384` | `0x0003` | P-384 | ML-KEM-1024 | HKDF-SHA384 / HMAC-SHA384 |

Both suites derive 256-bit traffic keys (`AES-256-GCM`) wrapped with `AES-256-KW`
and authenticate every runtime control packet under directional 384-bit
`ACP1 v2` (`0x7f05`, `envelope_version = 2`) HMAC-SHA384-256 keys.

## Protocol summary

1. **Multi-slice `0x7f1a` handshake framing:**
   Because ML-KEM encapsulation keys and ciphertexts exceed a single 1500-byte
   UDP datagram, `M1` and `M2` are fragmented across bounded slices (up to 8
   slices, 16-byte slice header, `M3` fits in a single datagram). Slice 0 carries
   the 102-byte `M1` prefix so the listener performs zero-asymmetric-operation
   admission (suite, `mode_flags`, pinned `key_id_C`, local `key_id_L`, bounded
   64-slot setup pool, per-IP and configurable IPv6 prefix quotas, and anti-loopback
   outbound nonce checks) before any KEM computation or multi-slice buffering.
   A listener opens a setup slot only for an `M1` slice 0 that is addressed to
   its discovery socket ID and carries the SYN cookie it issued to that source
   address and caller socket ID during induction. Any other datagram can only
   continue a setup that already exists, so a source that cannot receive
   replies cannot occupy or evict a slot. A listener that cannot draw a random
   cookie secret does not start.
2. **3-flight hybrid KEM exchange and key schedule:**
   - `M1` (Caller to Listener): ephemeral classical public key, ephemeral ML-KEM
     encapsulation key, and static hybrid KEM ciphertext to the listener's pinned
     identity (`z_stat_L`).
   - `M2` (Listener to Caller): ephemeral classical public key, ephemeral ML-KEM
     ciphertext (`z_eph`), static hybrid KEM ciphertext to the caller's pinned
     identity (`z_stat_C`), and `M2_confirm` bound to the full `T_2` transcript
     (including `mode_flags`, HSv5 envelope extensions, and optional `GROUP_PROFILE`
     context hash).
   - `M3` (Caller to Listener): `M3_confirm` proving possession of both the
     ephemeral and static caller secrets plus any configured 32–64 byte PSK.
   - All shared secrets combine via a two-step SP 800-56C / SP 800-227
     HKDF-SHA384 PQ/T combiner and single-purpose PRKs into directional KEKs
     (`K_kek_C`, `K_kek_L`), directional `ACP1 v2` keys (`K_acp1_C`, `K_acp1_L`),
     and `K_exporter`.
3. **Publication gate and runtime security:**
   Neither peer transitions to `SRTS_CONNECTED`, releases application `DATA`, nor
   permits `SRTO_ROBOTWEAX_EXPORTER` until `M1..M3` AND the initial bidirectional
   (or enabled-direction) `KMREQ_V2`/`KMRSP_V2` (`0x7f18`/`0x7f19`) exchange over
   `ACP1 v2` complete.

## Public C socket options

Declared in `<srt/srt.h>` (values `0x01000033` through `0x0100003a`):

| Option | Value | Stage | Description |
| --- | --- | --- | --- |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE` | `0x01000033` | PRE (`int32_t`) | `0` (off), `0x0002`, or `0x0003`. Mutually exclusive with Rendezvous, `SESSIONAUTH`, and v1 `PEERAUTH`. |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS` | `0x01000034` | PRE (write-only) | `ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1` (in-memory seeds or label-scoped hardware/PKCS#11 decapsulation callback with optional release callback), or 0 bytes to clear. |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED` | `0x01000035` | PRE (write-only) | `ROBOTWEAX_SRT_PEERAUTH_V2_PIN_V1`, an active, unexpired canonical `sim-binding-set-2` binary blob (`state == 1`, `now < not_after_unix_sec`), or 0 bytes to clear. Callers with multiple matching pins run one handshake attempt per pin within `SRTO_CONNTIMEO`, started 500 ms apart, each with its own caller socket ID, nonce and ephemeral keys, to support key rollover. |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION` | `0x01000036` | PRE (`int32_t`) | Non-zero subset of `CALLER_TX` (`0x10`) and `LISTENER_TX` (`0x20`); default `FULL_DUPLEX` (`0x30`). |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS` | `0x01000037` | PRE (`int32_t`) | Listener IPv6 per-source setup quota prefix length (`32..128`, default `64`). |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_ALLOW_SELF_KEY` | `0x01000038` | PRE (`bool`) | Explicit test opt-in allowing `key_id_C == local_key_id` (self-reflection loopback remains blocked). |
| `SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID` | `0x01000039` | POST (read-only) | Verified 32-byte peer `key_id` on an `SRTS_CONNECTED` PEERAUTH v2 socket. |
| `SRTO_ROBOTWEAX_EXPORTER` | `0x0100003a` | POST (read-only) | `ROBOTWEAX_SRT_EXPORTER_V1` session key exporter bound to `T_fin` (16..256 byte output). |

## CLI tools and example bridge

### Generating keys and computing key IDs (`robotweax_srt_peer_auth_keygen`)

```sh
# Generate separate caller and listener identities using the same suite.
./build-v2/robotweax_srt_peer_auth_keygen generate \
  --suite x25519-mlkem768 \
  --key-out caller.key --pub-out caller.pub

./build-v2/robotweax_srt_peer_auth_keygen generate \
  --suite x25519-mlkem768 \
  --key-out listener.key --pub-out listener.pub

# Derive public key from an existing v2 private key file, or compute its 32-byte key_id
./build-v2/robotweax_srt_peer_auth_keygen derive --suite x25519-mlkem768 --key-file caller.key
./build-v2/robotweax_srt_peer_auth_keygen key-id --suite x25519-mlkem768 --pub-file caller.pub
```

Private key files contain `classical_sk || mlkem_seed_64` (`96` bytes raw / `192`
hex characters for `x25519-mlkem768`; `112` bytes raw / `224` hex characters for
`p384-mlkem1024`). Public key files contain `static_pk_t || static_ek_pq`
(`1216` bytes raw for `x25519-mlkem768`; `1665` bytes raw for `p384-mlkem1024`).

### Live UDP/SRT bridge (`robotweax_srt_udp_bridge`)

Run the listener and caller below in separate terminals after generating the
two identities above. For P-384, use `p384-mlkem1024` for both identities and
`v2-p384-mlkem1024` for both bridge processes. To add a PSK, pass
`--passphrase-env VAR` on both ends with the same 32–64 byte value.

The v2 bridge rejects `--arq-first` and `--packet-filter` because its live
transport does not generate FEC parity. See [Live UDP/SRT bridge](udp-srt-bridge.md)
for general options.

```sh
# Listener (receive over SRT, forward to UDP)
./build-v2/robotweax_srt_udp_bridge receive \
  --srt-host 127.0.0.1 --srt-port 9000 --udp-host 127.0.0.1 --udp-port 5000 \
  --peer-auth v2-x25519-mlkem768 \
  --peer-auth-key-file listener.key \
  --peer-auth-trusted-file caller.pub

# Caller (receive from UDP, send over SRT)
./build-v2/robotweax_srt_udp_bridge send \
  --srt-host 127.0.0.1 --srt-port 9000 --udp-host 127.0.0.1 --udp-port 5001 \
  --peer-auth v2-x25519-mlkem768 \
  --peer-auth-key-file caller.key \
  --peer-auth-trusted-file listener.pub
```

`--peer-auth-trusted-file` accepts one `static_pk_t || static_ek_pq` pin
as raw bytes or a single hex string, or a canonical `sim-binding-set-2` binary
file. The bridge reports verification status without printing the peer ID.
For new sensitive links, use the [strict bridge configuration](udp-srt-bridge.md#require-a-hybrid-peer-and-a-stream-grant)
with an explicit suite and `--peer-auth-grant-file` at both endpoints. It
checks the peer's operation and stream before forwarding and omits the key ID.
See [rotation and revocation](udp-srt-bridge.md#rotate-and-revoke-access) for
the difference between transport pin admission and live application grants.

## Verification, formal models, fuzzing, and benchmarks

- **Unit, KAT, allocation, runtime, and live socket tests:**
  Run `ctest --test-dir build-v2 -R "peer_auth_(v2|keygen)" --output-on-failure`.
- **Formal Dolev-Yao verification (ProVerif 2.05):**
  `formal/peer_authentication_v2_kem.pv`, `formal/peer_authentication_v2_pfs.pv`
  (hybrid PFS under both classical-DH compromise and PQ-KEM compromise), and
  `formal/peer_authentication_v2_group_bound.pv`, plus three minimal-diff
  non-vacuity mutants under `formal/mutants/`, verified by
  `python3 tools/run_proverif.py --manifest formal/manifest.json --proverif /path/to/proverif --all`.
- **LibFuzzer + ASan/UBSan targets:**
  `fuzz_peerauth_v2` (wire codecs, `sim-binding-set-2`, `ACP1 v2`, `KMREQ_V2`/
  `KMRSP_V2`, and two-sided handshake state machine) and `fuzz_flight_assembler`
  (slice headers, multi-slice `FlightAssemblerV2` reassembly, and
  `SetupContextPoolV2` quota/eviction/zero-work drops), enabled with
  `-DROBOTWEAX_SRT_BUILD_FUZZERS=ON`.
- **Admission CPU benchmark:**
  `./build-v2/robotweax_srt_peer_auth_v2_kem_benchmark --iterations 200` (and
  `--json`) measures in-process caller and listener work through both initial
  KMREQ/KMRSP exchanges. Each sample requires both peers to reach the connected
  state. The reported CPU percentages estimate single-core utilization from
  elapsed processing time at the rates in `ListenerAdmissionBudget`. They
  exclude network delays and socket setup.

### Transport 1.1 publication and loss checks (T05)

The [T05 gate](https://github.com/Robotweax/transport/issues/729) records
public API behavior separately from release qualification. Keep the
[strict bridge profile](udp-srt-bridge.md#require-a-hybrid-peer-and-a-stream-grant)
unchanged until the prerequisite evidence and release candidate are accepted.
The socket tests use fresh synthetic identities, explicit suites, mutual pins
and per-leg observations. The separate bridge grant tests check application
authorization.

| Topology | Behavior under test | Strict qualification |
| --- | --- | --- |
| Live Caller → Listener | Supported. Only Caller sends. Reverse send must fail. | Pending |
| Live Listener → Caller | Supported. Only Listener sends. Reverse send must fail. | Pending |
| Live duplex | Supported. Both send before either reads. | Pending |
| File/Stream duplex | Stream reads may split or coalesce writes. Compare the ordered bytes. | Unqualified |
| File/Stream one-way and File message API | Outside this loss matrix | Unqualified |
| Broadcast group | Public group handle refuses v2 suite access with `SRT_EINVOP`. | Refused |
| Backup group | Same refusal, checked independently of the internal group handshake fixture. | Refused |
| Rendezvous | The v2 suite and Rendezvous options conflict in either order. | Refused |
| Live UDP bridge with FEC | The bridge rejects `--arq-first` and `--packet-filter` for v2. | Refused |
| Runtime FEC parity | Authenticate a synthetic parity packet across rotation, suppress duplicates and keep parity out of application DATA. | Live repair unqualified |

For both suites, the IPv4 loopback relay drops the first KMREQ and KMRSP
in each enabled direction and duplicates the first request retry. Each
endpoint requires a response for its own transmit direction and a request
for its receive direction. A receive-only Listener can therefore publish an
accepted socket while the Caller is still waiting for its lost reply.
The test checks the Caller state, send and exporter refusal while blocked,
checks that no Listener child is available prematurely, and rejects DATA on
the relay during setup.

After connection, both sockets must report the requested suite and direction,
a verified peer and active ACP1. Exporters must agree and change on reconnect
to the same Listener. The relay drops the first DATA packet per sender.
Each receiver checks the ordered SHA-256 digest of three synthetic 188-byte
frames. Traces identify roles and outcomes without recording identities,
addresses, payloads or exporter bytes.

A separate duplex runtime test advances the transmit packet count to the
rotation threshold. It holds a generation 2 request and response, completes
rotation by retry, advances to generation 3 and then delivers the delayed
controls. Neither endpoint may roll back, abort or send another response.
Fresh DATA must still arrive. This accelerated test leaves full-interval
network rotation and live FEC recovery unqualified.

From a clean checkout with OpenSSL 3.5 or later, retain the revision, build
profile, platform, test results and lines beginning with `T05 ` for each run.
Keep raw test logs local.

```sh
git rev-parse HEAD
cmake -S . -B build-v2 -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  -DROBOTWEAX_SRT_ENABLE_PQC=ON -DROBOTWEAX_SRT_BUILD_TESTS=ON \
  -DROBOTWEAX_SRT_BUILD_EXAMPLES=ON -DROBOTWEAX_SRT_BUILD_TOOLS=ON
cmake --build build-v2 --config Release --parallel
ctest --test-dir build-v2 -C Release -R '^robotweax_srt_peer_auth_v2_' --output-on-failure
grep '^T05 ' build-v2/Testing/Temporary/LastTest.log
```

## Scope and limitations

- PEERAUTH v2-KEM is part of the stable 1.0 interface (covered by the
  [stability policy](stability-policy.md) wire-compatibility promise) and
  remains runtime opt-in only. An independent third-party external cryptographic
  audit remains planned for a later release.
- PEERAUTH v2-KEM supports Caller/Listener only. Rendezvous mode is rejected
  with `SRT_EINVOP`.
- PEERAUTH v2-KEM requires OpenSSL 3.5 or newer. Windows BCrypt is unsupported.
- Key identifiers (`key_id_C`, `key_id_L`) travel in clear text in `M1` Slice 0
  so the listener can enforce zero-crypto pre-admission before KEM work.
