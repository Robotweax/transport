# Robotweax Transport 1.0.0 — SRT, Peer Authentication, and Post-Quantum Cryptography

Robotweax Transport independently implements the Secure Reliable Transport (SRT)
protocol under the MIT license. SRT is a trademark of Haivision.

Version **1.0.0** is the first stable major release of Robotweax Transport. It
establishes shared-library ABI line **1** (`SOVERSION=1`, CMake
`SameMajorVersion` compatibility, 97 exported C symbols frozen in
`cmake/abi/robotweax-srt-1.0.0.txt`, and `srt_getversion()` reporting SRT API
`1.5.7`), activates the [stability policy](stability-policy.md), and brings
together three pillars in one default build:

- **SRT 1.5.7 wire and C API compatibility** (HSv5 Caller/Listener/Rendezvous,
  Live/Message and File/Stream, AES-CTR and unconditional opt-in AES-GCM,
  Broadcast and Backup groups, packet-filter FEC, and MPEG-TS Service Filter);
- **Pinned-key peer authentication** (unconditional P-256 peer authentication,
  external HSM/KMS signer callbacks, and authenticated `GROUP_BOUND` groups);
- **Post-quantum cryptography** (stable opt-in hybrid **PEERAUTH v2-KEM** with
  `X25519+ML-KEM-768` and `P-384+ML-KEM-1024`, authenticated `ACP1 v2` runtime
  controls, `KMREQ_V2`/`KMRSP_V2` key rotation, and `SRTO_ROBOTWEAX_EXPORTER`,
  built automatically when OpenSSL 3.5 or newer is available, alongside offline
  `ML-DSA-87` and `SLH-DSA-SHA2-256f` release manifest signatures).

To upgrade from `0.5.x` or earlier, rebuild applications and dependencies
against ABI line `1` (`find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)`).
Future `1.x` releases will preserve binary drop-in compatibility on ABI line
`1` as defined in the [stability policy](stability-policy.md). On Windows, run
the `1.0.0` SDK installer for each installed crypto backend; it reuses the
registered installation directory and backend-specific SDK environment variable.
The [changelog](../CHANGELOG.md) lists every change in detail.

## Security audit and release scope

The project owner conducted the Stage B security review of P-256 peer
authentication, ACP1, and authenticated connection groups, and performed formal
ProVerif verification and fuzzing of PEERAUTH v2-KEM. An independent external
third-party cryptographic audit remains planned for a later release. See the
[security policy](../SECURITY.md) for details.

## Highlights and migration checks

| Area | What changed and what to check |
| --- | --- |
| Shared-library ABI `1` & active stability policy | Switches `SOVERSION` from `0.5` to `1` (`librobotweax-srt.so.1` / `librobotweax-srt.1.dylib`) and CMake package version compatibility from `SameMinorVersion` to `SameMajorVersion`. Preserves all 97 exported C symbols (frozen in `cmake/abi/robotweax-srt-1.0.0.txt`) and frozen public struct layouts (`SRT_TRACEBSTATS=496`, `SRT_MSGCTRL=48`, `SRT_EPOLL_EVENT=8`, `SRT_SOCKGROUPDATA=160`, `SRT_SOCKGROUPCONFIG=288`). Applications linked against `0.5.x` must rebuild against ABI `1`. |
| Post-quantum PEERAUTH v2-KEM, `ACP1 v2`, and key exporter | Adds stable, runtime opt-in hybrid post-quantum peer authentication (`0x7f1a`, suites `0x0002` `X25519+ML-KEM-768+SHA-384` and `0x0003` `P-384+ML-KEM-1024+SHA-384`), `ACP1 v2` runtime controls (`0x7f05` version 2), `KMREQ_V2`/`KMRSP_V2` (`0x7f18`/`0x7f19`), and `SRTO_ROBOTWEAX_EXPORTER`, exposed via 8 installed socket options (`0x01000033`–`0x0100003a`). Controlled by `ROBOTWEAX_SRT_ENABLE_PQC=AUTO|ON|OFF` (requires OpenSSL `>= 3.5`; off by default on new sockets; returns `SRT_EINVOP` when built without PQC). Includes SYN-cookie pre-admission, staggered multi-pin rollover attempts, and `sim-binding-set-2` state/expiry enforcement. |
| Unconditional AES-GCM, ACP1, and P-256 PeerAuth | Removes the `ENABLE_AEAD_API_PREVIEW=OFF`, `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1`, and `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH` build-time toggles across both OpenSSL and Windows BCrypt. All three remain runtime opt-in and off on new sockets. Passing `=OFF` for any removed toggle fails fast at CMake configure time. |
| Mbed TLS removal & test-hook header cleanup | Removes the deprecated `ROBOTWEAX_SRT_CRYPTO_BACKEND=mbedtls` backend ahead of Mbed TLS 3.6 LTS end-of-life (`ROBOTWEAX_SRT_CRYPTO_BACKEND_MBEDTLS = 3` remains reserved). Moves test-only `SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS` (`0x0100002f`) and `SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY` (`0x01000030`) out of installed `srt/srt.h` (both remain reserved and return `SRT_EINVOP` in normal builds). |
| Dual-path RTP-over-SRT gateway example | Adds `robotweax_srt_rtp_gateway` (`examples/srt_rtp_gateway.cpp`, `examples/rtp_merge_engine.hpp`) for redundant RFC 2250 §2 RTP/MPEG-TS carriage with 90 kHz playout timing, P-256 PeerAuth + ACP1, and `--reanchor confirm` sequence-restart recovery in both `merge` and `failover` modes. |
| Core transport, C API & group hardening | Fixes AES-CTR key-rotation recovery after replayed `KMREQ`, `DROPREQ` over rejected-then-good message pairs, Backup group failover & replay-eviction log rate limiting, multicast cross-host receiver `interface_hint` handling, 30-bit handle wraparound allocation, async connect teardown race, 4-byte `KMRSP` state filtering, `SRTO_STATE` live refresh, `srt_rejectreason_msg[]` coverage for codes `64`/`65`, `srt_send(0)`, `srt_connect()` on `BROKEN`/`CLOSING`, and null `poll_fd` in `robotweax_srt_group_admission_watch_open_v1`. |
| Packaging, CI & release signing hardening | Explicitly pins `ROBOTWEAX_SRT_ENABLE_PQC` across all packaging recipes and Windows SDK builds, asserts built package PQC state in qualify scripts and consumers, adds `ROBOTWEAX_SRT_ALLOW_UNSAFE_INSTALL` install guard, pins release-asset workflow permissions to `refs/heads/main`, prevents non-PR CI runs from cancelling one another, and verifies draft release asset digests against protected CI runs in `tools/sign_github_release.py`. |

## Behavioral and breaking changes from 0.5.x

- **Major shared-library ABI bump (`0.5` → `1`):**
  `librobotweax-srt` now carries `SOVERSION=1` (`librobotweax-srt.so.1` on
  Linux/FreeBSD, `librobotweax-srt.1.dylib` on macOS). Update CMake consumers to
  `find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)` and rebuild applications
  linked against `0.5.x`.
- **Removed build toggles and crypto backend:**
  Configuring with `-DENABLE_AEAD_API_PREVIEW=OFF`,
  `-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=OFF`,
  `-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=OFF`, or
  `-DROBOTWEAX_SRT_CRYPTO_BACKEND=mbedtls` now fails at CMake configure time.
  Stale cached defaults in pre-existing build trees are dropped automatically.
- **Test-only options removed from installed headers:**
  `SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS` (`0x0100002f`) and
  `SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY` (`0x01000030`) are no longer declared
  in installed `srt/srt.h`; source code referencing either constant no longer
  compiles against an installed package.
- **Unsafe-install guard:**
  `cmake --install` now refuses builds configured with test hooks or private AG1
  options (`ROBOTWEAX_SRT_ENABLE_TEST_HOOKS`, `ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_*`,
  `ROBOTWEAX_SRT_ENABLE_AG1_*`) unless `-DROBOTWEAX_SRT_ALLOW_UNSAFE_INSTALL=ON`
  is explicitly passed.
- **Haivision SRT 1.5.7 C API alignment:**
  `SRTO_STATE` now refreshes socket state via the same live check as
  `srt_getsockstate()`; zero-length `srt_send()` / `srt_sendmsg()` /
  `srt_sendmsg2()` checks connection state first and returns `0` on a connected
  socket; `srt_connect()` on a `SRTS_BROKEN` or `SRTS_CLOSING` socket now
  reports `SRT_ECONNSOCK`; and `srt_rejectreason_msg[]` has 66 entries covering
  `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (`64`) and `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT`
  (`65`).
- **Multicast dispatch receivers:**
  When `SRTO_ROBOTWEAX_MCAST_IFACE` is unset on a receiver, the receiver now
  uses the OS default route rather than adopting the sender's wire
  `interface_hint` from extension `0x7f14`.

## Post-quantum peer authentication (`PEERAUTH v2-KEM`)

PEERAUTH v2-KEM graduates into the stable 1.0 interface for builds with PQC
enabled (`ROBOTWEAX_SRT_ENABLE_PQC=ON`, or `AUTO` when OpenSSL 3.5 or newer
provides ML-KEM-768/1024, X25519, P-384, and HKDF-SHA384). Builds without PQC
(OpenSSL 3.0–3.4, Windows BCrypt, or `-DROBOTWEAX_SRT_ENABLE_PQC=OFF`) retain
the exact same 97-symbol C ABI and answer `SRTO_ROBOTWEAX_PEERAUTH_V2_*` and
`SRTO_ROBOTWEAX_EXPORTER` with `SRT_EINVOP`.

Key capabilities included in `1.0.0`:

- **Suites:** `x25519-mlkem768` (`0x0002`, X25519 + ML-KEM-768 + HKDF/HMAC-SHA384)
  and `p384-mlkem1024` (`0x0003`, P-384 + ML-KEM-1024 + HKDF/HMAC-SHA384),
  deriving 256-bit `AES-256-GCM` traffic keys and 384-bit directional `ACP1 v2`
  control-authentication keys.
- **Multi-pin key rollover & binding sets:** Callers configured with multiple
  trusted pins or an active, unexpired `sim-binding-set-2` bundle skip their own
  key (unless `SRTO_ROBOTWEAX_PEERAUTH_V2_ALLOW_SELF_KEY` is set) and run
  staggered per-pin handshake attempts within `SRTO_CONNTIMEO`. Inactive
  (`state != 1`) or expired (`now >= not_after_unix_sec`) binding-set entries
  are rejected fail-closed.
- **DoS resistance:** Listeners require a valid SYN cookie before allocating a
  64-slot setup context, enforce per-IP and IPv6-prefix quotas, and ignore
  unwrapped `0x7f1a` packets on established runtimes without refreshing the peer
  idle timer.
- **Session key exporter:** `SRTO_ROBOTWEAX_EXPORTER` (`0x0100003a`) derives
  transcript-bound application key material once the handshake and initial
  `KMREQ_V2`/`KMRSP_V2` exchange complete.

See [PEERAUTH v2-KEM](experimental-peerauth-v2.md) for protocol details, socket
options, CLI key generation (`robotweax_srt_peer_auth_keygen`), and bridge
examples.

## Packaging and qualification

- **Deterministic PQC pins:** Every packaging recipe pins
  `ROBOTWEAX_SRT_ENABLE_PQC` explicitly (`ON` on Homebrew, vcpkg,
  Fedora/Enterprise Linux RPMs, Debian/Raspbian 13+, Ubuntu 26.04+, FreeBSD 15+,
  and Windows OpenSSL SDK; `OFF` on OpenSSL 3.0 targets Ubuntu 24.04 and
  FreeBSD 14, and on Windows BCrypt SDK).
- **Qualification:** Run full CI (Release, Debug, ASan/UBSan, TSan, OpenSSL 3.0
  floor, Windows BCrypt, ProVerif, fuzz smoke, reference interoperability,
  `REG-ABI-01`, Windows SDK installers, and Linux/FreeBSD/Homebrew/vcpkg
  packaging) on the frozen `1.0.0` release commit. Verify draft assets against
  protected CI run digests and sign offline with `tools/sign_github_release.py`
  (`ML-DSA-87` and `SLH-DSA-SHA2-256f`) before publishing. See
  [Building and installing](building.md), [Stability policy](stability-policy.md),
  and [SECURITY.md](../SECURITY.md).
