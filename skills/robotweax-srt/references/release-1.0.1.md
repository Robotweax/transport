# Robotweax Transport v1.0.1 integration profile

The published v1.0.1 tag points to `87144bd010f2f678ea4d9b5254e816c0e9e7f133`. This is the first published release on shared-library ABI **1**. The Linux SONAME is `librobotweax-srt.so.1`, the macOS library is `librobotweax-srt.1.dylib`, and `srt_getversion()` reports Haivision SRT API **1.5.7**. Rebuild applications and dependencies linked against pre-1.0 ABI 0.5. v1.0.1 preserves the 97 exported C symbols and public layouts of the unpublished v1.0.0 tag. The stability policy defines compatibility across the 1.x line. [Release and artifacts][release] · [Migration notes][notes] · [Stability policy][stability]

Use the namespaced SDK and check which provider the application or plugin loads. Use `find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)` when the application accepts the compatible 1.x line. Use an exact request when qualifying the published 1.0.1 build. [Provider verification](integration.md#provider-verification)

```cmake
find_package(RobotweaxSRT 1.0.1 EXACT CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE RobotweaxSRT::srt)
```

## Authentication and compatibility

| Requirement | v1.0.1 decision |
| --- | --- |
| Standard mixed-vendor SRT | Select the documented common profile for the actual peers. AES-GCM, standalone ACP1 and pinned-key P-256 peer authentication are compiled in on OpenSSL and Windows BCrypt builds. They require explicit runtime selection. The old build-time opt-out flags and Mbed TLS backend were removed in the 1.0 line. [1.0 baseline notes][baseline] |
| Pinned-key P-256 peer authentication | Use the matching Caller/Listener or authenticated `GROUP_BOUND` Broadcast/Backup profile on compatible Robotweax peers. Windows x64 BCrypt and OpenSSL support P-256. Test trust configuration and required-policy rejection, including the signer callback if used. PEERAUTH Rendezvous is unsupported. [Peer authentication][peerauth] |
| Hybrid PEERAUTH v2-KEM | Use the documented opt-in suite on both peers. `ROBOTWEAX_SRT_ENABLE_PQC=AUTO` enables support when the OpenSSL 3.5+ capability probe passes. `ON` requires support, and `OFF` disables it. Check the installed package's feature pin. For example, the Ubuntu 26.04 and Windows OpenSSL packages enable PQC, while Ubuntu 24.04 and the Windows BCrypt SDK omit it. Those builds still use ABI 1 and return `SRT_EINVOP` for the v2 and exporter options. v1.0.1 fixes Windows DLL discovery for the OpenSSL capability probe. [Release package pins][release] · [Tagged peer contract][peerauth-v2] |
| Standalone ACP1 | Remains experimental, defaults off, and requires AES-GCM. The integrated P-256 and v2-KEM peer authentication profiles have their own control-authentication contracts. [ACP1 guide][acp1] · [1.0 baseline notes][baseline] |
| RTP gateway | Use the reference public-API example and options at v1.0.1. The gateway changes after the tag are tracked in [development snapshots](development.md#post-v101-main-snapshot). [Tagged RTP guide][rtp] |

The project owner conducted the security review described in the release notes. An independent external cryptographic audit is planned for a later release. Select and qualify each required extension with the exact peer builds. [Release security scope][release]

## Evidence and artifacts

The final-tag CI gate and all eight FFmpeg, GStreamer, VLC and OBS ecosystem jobs passed, as did the tagged gosrt job. The [compatibility matrix](compatibility-matrix.csv) links the job-scoped results. Linux VLC covered video. Verify the actual installed application build and provider for each deployment. [Final-tag CI][ci] · [Tagged compatibility boundaries][compat]

The package qualification workflow ran from the [packaging commit's source manifest][manifest], which pins the v1.0.1 source commit. The Windows SDK and published release-signature verification runs also passed. Use the release instructions to verify the downloaded artifact and signed manifest, then confirm the loaded provider. [Packaging qualification][packaging] · [Windows SDK][windows] · [Published signature verification][signatures] · [Security policy][security]

A fresh offline Ubuntu 26.04.1 arm64 container verified the published runtime and development DEBs against `SHA256SUMS-packages`, installed them, and built and ran an external C consumer using the exact CMake request above. The consumer checked SRT API 1.5.7 and passed startup and cleanup. `pkg-config` reported 1.0.1 and the loader selected `/usr/lib/aarch64-linux-gnu/librobotweax-srt.so.1`. Use the [recorded Ubuntu image](validation-linux-final-tags.md) for reproduction. Compare both exact asset hashes below with the downloaded files before installing the pair in the container. In an external CMake project, link the target shown above and verify `srt_getversion() == 0x010507`, `srt_startup()` and `srt_cleanup()`. Check the executable with `ldd`. The tag provenance manifest matched the annotated object `38260f8ce49061a8066bcd131d04f8d2d9694513` and the peeled commit above. The local test covers the package consumer. The linked tag jobs provide the application interoperability evidence.

| Published Ubuntu 26.04 arm64 asset | SHA-256 |
| --- | --- |
| `librobotweax-srt1_1.0.1-1.ubuntu26.04_arm64.deb` | `547eb28159bbeb76342c6c97e2f651752a20d84cee894c55a35a462e37e4c9ed` |
| `librobotweax-srt-dev_1.0.1-1.ubuntu26.04_arm64.deb` | `df2b39fe5b3e9d893b0020dfa61228e9defb1d3638c44acb744c3bbcb8de8c8f` |

[release]: https://github.com/Robotweax/transport/releases/tag/v1.0.1
[notes]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/release-notes-1.0.1.md
[baseline]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/release-notes-1.0.0.md
[stability]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/stability-policy.md
[peerauth]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/peer-authentication.md
[peerauth-v2]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/experimental-peerauth-v2.md
[acp1]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/experimental-acp1.md
[rtp]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/rtp-over-srt.md
[compat]: https://github.com/Robotweax/transport/blob/v1.0.1/docs/compatibility.md
[security]: https://github.com/Robotweax/transport/blob/v1.0.1/SECURITY.md
[manifest]: https://github.com/Robotweax/transport/blob/203fe015bdcf308af1ce00cf3ac80c299bde5f1c/packaging/source-1.0.1.json
[ci]: https://github.com/Robotweax/transport/actions/runs/50793915741/job/156764060517
[packaging]: https://github.com/Robotweax/transport/actions/runs/50824656742
[windows]: https://github.com/Robotweax/transport/actions/runs/50793915726
[signatures]: https://github.com/Robotweax/transport/actions/runs/50835412391/job/156893456541
