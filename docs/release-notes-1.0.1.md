# Robotweax Transport 1.0.1 — Maintenance Release on ABI Line 1

Robotweax Transport **1.0.1** is the first public maintenance release on shared-library ABI line **1** (`SOVERSION=1`, `librobotweax-srt.so.1` / `librobotweax-srt.1.dylib`), maintaining full binary drop-in compatibility with `1.0.0` (identical 97 exported C symbols in `cmake/abi/robotweax-srt-1.0.1.txt`, `srt_getversion()` reporting `1.5.7`).

For the full 1.0 feature set — including post-quantum **PEERAUTH v2-KEM**, unconditional AES-GCM/ACP1/P-256 peer authentication, the active 1.0 stability policy, the dual-path RTP-over-SRT gateway, and the security review scope — see the [1.0.0 release notes](release-notes-1.0.0.md).

## Version axes

| Axis | Value |
| --- | --- |
| Project release | `1.0.1` |
| Shared-library ABI | `1` (`SOVERSION=1`, drop-in compatible with `1.0.0`) |
| Default compatible public API | Haivision SRT `1.5.7` (`srt_getversion()` = `0x00010507`) |
| Supported handshake generation | HSv5 |
| Default encryption | AES-CTR (opt-in AES-GCM, ACP1, P-256 PeerAuth, and OpenSSL 3.5+ PEERAUTH v2-KEM) |

## What changed since 1.0.0

### Fixed

- **MSVC Debug OOM safety in PEERAUTH v2-KEM paths:** Under MSVC Debug (`_ITERATOR_DEBUG_LEVEL > 0`), default-constructing empty `std::vector`/`std::string` members allocates debug iterator proxies (`std::_Container_proxy`). Added out-parameter `SetupContextPoolV2::dispatch` and `PeerAuthenticationV2Runtime::seal_data_packet` overloads so zero-work drops and caller-owned sealing buffers avoid constructing containers inside `noexcept` boundaries, replaced `= T {}` resets with non-allocating `.clear()` helpers in `TrustedPinV2::create` and `parse_and_validate_sim_binding_set_2`, and moved remaining local container declarations in `seal_data_packet`, `maybe_initiate_tx_rotation`, `handle_initial_retry`, and `SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED` option parsing inside `try`/`catch` guards.
- **Windows dynamic OpenSSL DLL discovery during CMake's PQC runtime probe:** Temporarily prepends the resolved OpenSSL `bin/` directory to `PATH` while running `check_cxx_source_runs` for `ROBOTWEAX_SRT_OPENSSL_PQC_SUPPORTED` on Windows, preventing `STATUS_DLL_NOT_FOUND` (`0xc0000135`) when building against dynamic OpenSSL distributions (such as vcpkg `x64-windows` or custom `OPENSSL_ROOT_DIR` prefixes) whose `bin/` directory is not already on `PATH`.
- **FFmpeg integration ABI-line check for major-only ABI `1`:** Updated the FFmpeg linkage verification guard in `.github/workflows/ci.yml` and `interop/tests/test_ffmpeg_linkage.py` to accept both pre-1.0 `0.x` and 1.x major-only `robotweax_abi` identifiers (`^[0-9]+(\.[0-9]+)?$`).
- **OBS qualification peer teardown stability:** Disabled automatic output reconnect on the qualification output in `tests/obs/peer.c` (`obs_output_set_reconnect_settings(output, 0, 0)`) so `libobs` does not schedule a reconnect timer concurrently with output release and `obs_shutdown()`.

## Upgrade guidance

- **From `1.0.0`:** Binary drop-in upgrade on ABI line `1` (`SameMajorVersion` CMake compatibility, identical 97 exported C symbols).
- **From `0.5.x` or earlier:** Rebuild applications against ABI line `1` (`find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)`). See the [1.0.0 release notes](release-notes-1.0.0.md#upgrade-and-migration-from-05x) and [stability policy](stability-policy.md).
