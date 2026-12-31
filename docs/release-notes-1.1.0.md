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
