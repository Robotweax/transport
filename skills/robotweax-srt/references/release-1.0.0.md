# Robotweax Transport 1.0.0 integration profile

This baseline describes the unpublished v1.0.0 tag at `6cc3dd43f30c9076369b4d84f6a411a3c05c638d`. Use the [published v1.0.1 profile](release-1.0.1.md) for released packages and qualification.

Robotweax Transport **1.0.0** starts shared-library ABI line **1** (`SOVERSION=1`,
CMake `SameMajorVersion` compatibility) and activates the
[stability policy][stability]. The compatible SRT API remains **1.5.7**
(`srt_getversion()` returns `0x010507`). All 97 exported C symbols and frozen
public struct layouts are preserved from `0.5.x`, while applications linked
against pre-1.0 ABI line `0.5` must rebuild against ABI line `1`. Future `1.x`
releases maintain binary drop-in compatibility on ABI line `1`. The namespaced
library and headers install under `librobotweax-srt` and
`include/robotweax-srt`. Verify the installed artifact and the provider loaded
by the executable or plugin. [Release notes][notes] · [Stability policy][stability] · [Provider verification](integration.md#provider-verification)

```cmake
find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE RobotweaxSRT::srt)
```

## Authentication, cryptography, and compatibility

| Requirement | 1.0.0 decision |
| --- | --- |
| Standard mixed-vendor SRT | Start with the documented common profile for the exact peers. AES-GCM, ACP1, and pinned-key P-256 peer authentication are unconditionally compiled into every build (OpenSSL and Windows BCrypt); the legacy build-time opt-out flags (`ENABLE_AEAD_API_PREVIEW=OFF`, `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=OFF`, `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=OFF`) and the Mbed TLS backend were removed. New sockets default to `SRTO_CRYPTOMODE=0` (AUTO), `SRTO_ROBOTWEAX_ACP1_REQUIRED=false`, `SRTO_ROBOTWEAX_PEERAUTH_POLICY=OFF`, and `SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE=0`. Select and verify each required option explicitly. [Release notes][notes] |
| Pinned-key P-256 peer authentication | Supported opt-in Caller/Listener and `GROUP_BOUND` Broadcast/Backup protocol on OpenSSL and Windows x64 BCrypt, including external HSM/KMS signer callbacks (`SRTO_ROBOTWEAX_PEERAUTH_SIGNER`), order-free configuration, and listener admission statistics. Covered by the 1.0 wire-compatibility promise. PEERAUTH Rendezvous is unsupported. [Peer authentication][peerauth] · [Windows BCrypt][bcrypt] |
| Post-quantum peer authentication (`PEERAUTH v2-KEM`) | Stable 1.0 opt-in Caller/Listener protocol (`0x7f1a`, suites `0x0002` `X25519+ML-KEM-768+SHA-384` and `0x0003` `P-384+ML-KEM-1024+SHA-384`), `ACP1 v2` runtime controls (`0x7f05` v2), `KMREQ_V2`/`KMRSP_V2`, and `SRTO_ROBOTWEAX_EXPORTER` (`0x01000033`–`0x0100003a`). Built when OpenSSL 3.5+ is available (`ROBOTWEAX_SRT_ENABLE_PQC=AUTO`, or pinned `ON`/`OFF`). Official packages pin `ON` on Homebrew, vcpkg, Fedora/EL RPMs, Debian/Raspbian 13+, Ubuntu 26.04+, FreeBSD 15+, and Windows OpenSSL SDK, and `OFF` on OpenSSL 3.0 targets (Ubuntu 24.04, FreeBSD 14) and Windows BCrypt SDK. Builds without PQC keep the identical 97-symbol ABI and answer `0x01000033`–`0x0100003a` with `SRT_EINVOP`. Supports staggered multi-pin rollover and fail-closed `sim-binding-set-2` expiry enforcement. Covered by the 1.0 wire-compatibility promise; independent external cryptographic audit remains planned. [PEERAUTH v2-KEM][peerauth-v2] |
| Standalone ACP1 | Compiled into every build (off by default); remains experimental and requires AES-GCM. Distinct from the stable `0x7f05` control authentication integrated into P-256 and v2-KEM peer authentication. [ACP1 contract][acp1] |
| Dual-path RTP-over-SRT | Reference public-API example (`robotweax_srt_rtp_gateway`) for RFC 2250 §2 RTP/MPEG-TS carriage with 90 kHz playout timing, P-256 PeerAuth, and `--reanchor confirm` sequence-restart recovery in `merge` and `failover` modes. [RTP over SRT][rtp] |

## Release artifact verification

Windows SDK installers are Authenticode-signed by Robotweax GmbH with trusted
timestamps. Release manifests carry offline post-quantum signatures
(`ML-DSA-87` and `SLH-DSA-SHA2-256f`) verifiable with
`tools/sign_release_manifest.py` and the public keys under `keys/`. Always
verify the downloaded package checksum and loaded shared library or static
archive before calling an integration qualified. [Security policy][security] · [Compatibility][compat]

[notes]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/release-notes-1.0.0.md
[stability]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/stability-policy.md
[peerauth]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/peer-authentication.md
[peerauth-v2]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/experimental-peerauth-v2.md
[bcrypt]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/windows-bcrypt.md
[acp1]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/experimental-acp1.md
[rtp]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/rtp-over-srt.md
[security]: https://github.com/Robotweax/transport/blob/v1.0.0/SECURITY.md
[compat]: https://github.com/Robotweax/transport/blob/v1.0.0/docs/compatibility.md
