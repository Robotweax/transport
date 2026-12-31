# Transport 1.1 migration notes (unreleased)

## Classical peer authentication

Transport 1.1 deprecates classical P-256 PEERAUTH v1 for new sensitive links.
This includes both `HYBRID_PSK` (P-256 with a passphrase) and `PASSWORDLESS`.
The v1 options, external signer and wire protocol remain supported in 1.x.
The [stability policy](stability-policy.md) reserves removal for a major
release. Existing applications need no changes to keep using v1.

Upgrading the library leaves peer authentication off on new sockets. It does
not convert existing keys or change standard SRT passphrase handling.

## Move a Caller/Listener link to v2

1. Check both installations for PQC support. Require OpenSSL 3.5 or later
   and configure with `-DROBOTWEAX_SRT_ENABLE_PQC=ON` for a required build.
   Windows BCrypt and Rendezvous do not support v2 in this profile.
2. Select the same [PEERAUTH v2-KEM suite](experimental-peerauth-v2.md) at
   both ends. Prefer `0x0003` (P-384 + ML-KEM-1024) for new sensitive
   deployments. Suite `0x0002` (X25519 + ML-KEM-768) remains supported.
   Generate fresh suite-specific credentials and exchange authenticated
   public pins before cutover. A v1 P-256 pin cannot serve as a v2 pin.
3. Configure `SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE`,
   `SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS` and
   `SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED` on new sockets before connecting
   or listening. Keep v1 policy off on those sockets. Verify the connected
   peer with `SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID` and check its rights
   for the requested stream before forwarding.
4. Test reconnect and rejection of an untrusted pin on a staged route.
   If v2 is required, stop on a configuration or authentication failure.
   Never retry that route with weaker settings. Preserve a separately
   qualified standby that meets the same policy.

The [strict UDP bridge example](udp-srt-bridge.md#require-a-hybrid-peer-and-a-stream-grant)
shows the two endpoint configurations and the T02 refusal tests.

## Handshake and media under loss

The [T05 test matrix](experimental-peerauth-v2.md#transport-11-publication-and-loss-checks-t05)
covers both hybrid suites, one-way and duplex live traffic, File/Stream
duplex, reconnects and delayed key updates. It distinguishes public API
refusals from combinations still awaiting release qualification. The strict
bridge profile and wire format are unchanged.

## Active grant revocation

The UDP bridge now rechecks `--peer-auth-grant-file` on active sessions.
Keep the grant available throughout the connection. Withdrawal or a failed
read stops forwarding and exits without retry. See
[rotation and revocation](udp-srt-bridge.md#rotate-and-revoke-access) before
replacing a pin or grant file. Pin-only mode is unchanged.

## Session reporting changes

The UDP bridge and RTP gateway no longer print peer public keys, fingerprints
or key IDs. Update consumers to use `peer_verified` for verification status.
Use [per-leg session reports](udp-srt-bridge.md#per-leg-session-reports) to
distinguish the requested profile from the connected suite. Missing readings
are distinct from disabled protection. The public socket API is unchanged.

## Reproduce the T01 baseline check

Use a checkout containing the [1.0.1 commit](https://github.com/Robotweax/transport/commit/87144bd010f2f678ea4d9b5254e816c0e9e7f133)
on Linux or macOS with a C11 compiler, CMake and loopback UDP available.

```sh
cmake -S . -B build-t01 -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF -DROBOTWEAX_SRT_BUILD_TOOLS=OFF \
  -DROBOTWEAX_SRT_BUILD_EXAMPLES=OFF -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF
cmake --build build-t01 --parallel 4
cmake --install build-t01 --prefix "$PWD/build-t01/stage"
python3 tests/verify_v050_abi_dropin.py --t01 --repo-root . \
  --pr-install-dir build-t01/stage --output-json build-t01/t01.json
```

The check compares preprocessed C declarations and macros in the six installed
headers for the host, ignoring changes to the implementation minor, patch and
version string. It also checks the optional MAXREXMITBW declaration, export
manifest, AES-GCM fixtures, legacy wire digest and v2 vectors. This conservative
freeze flags even additive declaration changes for explicit review.

The verifier compiles a C client against 1.0.1, then runs the identical binary
with each library. It checks the loaded library, authentication defaults,
encrypted reconnects and group lifecycle. CI retains the original 1.0.0 check.
The JSON records the actual candidate version. A development run must be
repeated on the versioned 1.1 candidate before [T01](https://github.com/Robotweax/transport/issues/725)
can close. Mixed-version network interoperability is tracked separately in
[T06](https://github.com/Robotweax/transport/issues/730).

## Reproduce the T06 peer matrix

The Linux experimental interoperability job runs the following checks on
IPv4 loopback and saves `t06.json` with its experimental evidence. Each row
names a Caller and Listener. Resolve those names in `peers` for the actual
project versions and Git revisions. The development build can still report
1.0.1. Use the revision to distinguish it from the frozen release.

| Pair | Coverage | Expected result |
| --- | --- | --- |
| 1.0.1 ↔ development | X25519 + ML-KEM-768 and P-384 + ML-KEM-1024, each in both roles | Ten exact UDP datagrams per case, verified peer, ACP1 and a stream grant on the development side |
| 1.0.1 ↔ development | v1 hybrid PSK and passwordless, each in both roles | Ten exact datagrams per case and verified ACP1 sessions |
| 1.0.1 ↔ development | Compatible AES-128 CTR and GCM | Both directions match the expected digest |
| Haivision 1.5.7 ↔ development | Compatible AES-128 CTR | Both directions match the expected digest |
| Haivision AEAD preview ↔ development | Explicit AES-128 GCM | Both directions match the expected digest |
| Strict development Caller → standard 1.0.1 Listener | Each v2 suite, peer authentication off on the Listener | Caller refuses setup without publishing a connection. No output datagrams. |

Use Linux or macOS with Git, tar, Python 3.10+, CMake, C++20 and OpenSSL
3.5+ available to CMake and pkg-config. Run from a checkout containing
the T01 baseline. The runner builds archived `HEAD` and the pinned peers
as static Release builds. Commit transport changes before collecting release
evidence. The two upstream pins below come from the CI workflow.

```sh
ref=$(mktemp -d)
git init -q "$ref"
git -C "$ref" fetch --no-tags --depth=1 https://github.com/Haivision/srt.git \
  899348d8318eb9a3c5a5b6ec43c4a1114288773a d99d2e1a3b1a213b03c7dfbea5133898935fdeea
python3 interop/run_t06_interop.py --haivision "$ref" --output build-t06/t06.json
```

The runner compares T01 fixtures and compiles the frozen legacy encoder
probe against each Transport library. Compatible transfers use 191 packets
of 1,200 bytes before key preannouncement. The standard peers exercise
the existing passphrase derivation and packet encoding. Keep the native
key derivation and packet layout tests in the qualification evidence.
The matrix adds no protocol modes. Repeat it against the versioned 1.1
candidate after T02 and T05 evidence is accepted.

## Verify installed packages (T07)

A PQC-capable library still starts with peer authentication off. Applications
must explicitly request the suite and verify the peer before forwarding.
The [T07 gate](https://github.com/Robotweax/transport/issues/731) builds and
installs shared Release packages in isolated prefixes. A separate CMake
project uses `find_package(RobotweaxTransport)` and the installed target to
compile the UDP bridge. Each process checks the loaded library against the
expected installed file before using it.

| Provider | Build request | Expected behavior |
| --- | --- | --- |
| OpenSSL 3.5+ on Linux, macOS and Windows | ON | Default suite off. Explicitly select each v2 suite, verify the peer, ACP1 and stream grant, and compare the delivered datagram. |
| Same OpenSSL | OFF | Compatible traffic works. Both v2 suite reads and writes return `SRT_EINVOP`. |
| OpenSSL 3.0–3.4 | AUTO and ON | AUTO installs a compatibility library. ON must fail configuration. |
| Windows BCrypt | AUTO and ON | AUTO installs a compatibility library. ON must fail configuration. |

The same executable built against the ON package also runs with the OFF
library and, on Windows, the BCrypt library. For both suites it must refuse
configuration before connecting and deliver zero media. The test uses public
T01 identities only on IPv4 loopback. Never deploy those identities.

Run from the checkout with Python 3.10+, CMake, a C++20 compiler and a
dynamic OpenSSL installation visible to both CMake and the platform loader.
Use the second command in an environment with the older OpenSSL provider.
Pass `-DOPENSSL_ROOT_DIR=/path/to/openssl` to select a nondefault prefix.

```sh
python3 tests/package_consumer/t07/run.py --output build-t07/installed.json
python3 tests/package_consumer/t07/run.py --older --output build-t07/older.json
```

The JSON records revision, provider version, build request, resolved support,
binary SHA-256 digests and per-suite outcomes. Compare the consumer digest
across the successful and wrong-library cases. Release qualification still
requires the versioned 1.1 candidate and accepted T01 and T02 evidence.
