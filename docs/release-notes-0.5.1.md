# Robotweax Transport 0.5.1 — MPEG-TS Service Filter, Stage B hardening, PQC manifest signer, and Mbed TLS deprecation

Robotweax Transport independently implements the Secure Reliable Transport (SRT)
protocol. SRT is a trademark of Haivision.

Version **0.5.1** is an ABI-compatible patch release on shared-library ABI line
**0.5** (the same 97 exported C symbols as `0.5.0`; `srt_getversion()` still
reports SRT API `1.5.7`). Applications built against `0.5.0` stay on ABI line
`0.5` (`find_package(RobotweaxSRT 0.5 CONFIG REQUIRED)`). To upgrade from
`0.4.0` or earlier, rebuild applications and dependencies against ABI line `0.5`.
On Windows, run the `0.5.1` SDK installer for each installed crypto backend; it
reuses the registered installation directory and backend-specific SDK
environment variable. OpenSSL remains the default crypto backend. The
[changelog](../CHANGELOG.md) lists every change with its pull request.

## Security audit and release scope

- **All Stage B Phase 2 maintenance items closed:** All deferred Stage B Phase 2
  Low, Candidate, and Informational items (`P2-L4`, `P2-L6`–`P2-L8`,
  `P2-L10`–`P2-L15`, `P2-I1`, `P2-I4`, `P2-I5`, `P2-I8`, and `P3-L1`–`P3-L5`,
  `P3-C3`, `P3-C4`) are resolved in `0.5.1` ([#659](https://github.com/Robotweax/transport/pull/659),
  [#662](https://github.com/Robotweax/transport/pull/662),
  [#664](https://github.com/Robotweax/transport/pull/664)).
- **PR `#654` reviewed, hardened, and included:** The `SRT_OPT_SECDIST` and
  flow/reliability interoperability remediations deferred from `0.5.0` are now
  hardened and included in `0.5.1` ([#654](https://github.com/Robotweax/transport/pull/654),
  [#660](https://github.com/Robotweax/transport/pull/660)).
- **Audit disclosure:** As in `0.5.0`, the Stage B security review of peer
  authentication, ACP1, and authenticated connection groups was a project-owner
  security review rather than an independent third-party audit; an independent
  external security audit remains planned for a later release.

## Highlights and migration checks

| Area | What changed and what to check |
| --- | --- |
| Shared-library ABI 0.5 preserved | `0.5.1` keeps shared-library ABI line `0.5` and the exact 97 exported C symbols of `0.5.0`. `include/srt/srt.h` adds the local read-only `SRTO_ROBOTWEAX_SERVICE_STATS` option (`0x0100002b`) and `ROBOTWEAX_SRT_SERVICE_STATS` / `ROBOTWEAX_SRT_SERVICE_COUNTERS` structs for the MPEG-TS Service Filter. |
| Optional MPEG-TS Service Filter ([#665](https://github.com/Robotweax/transport/pull/665)) | Standard builds now include the sender-side [MPEG-TS Service Filter](packet-filter.md) (`ROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER=ON`, off per socket unless explicitly configured via `SRTO_PACKETFILTER` with `pid,`). Supports PID and service selection, PAT/PMT regeneration, CBR stuffing, live service switching, and per-service statistics without receiver negotiation. Pass `-DROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER=OFF` to omit it. |
| Mbed TLS 3.6.x backend deprecated ([#666](https://github.com/Robotweax/transport/pull/666)) | Configuring `ROBOTWEAX_SRT_CRYPTO_BACKEND=mbedtls` now emits a CMake deprecation notice; removal is planned for `0.6.0` ahead of Mbed TLS 3.6 LTS end-of-life in March 2027. Migrate to the default `openssl` backend or Windows x64 `bcrypt`. See [Cryptographic backends](crypto-backends.md). |
| Offline post-quantum manifest signing ([#667](https://github.com/Robotweax/transport/pull/667)) | Adds `tools/sign_release_manifest.py` (Python stdlib + OpenSSL >= 3.5) for offline `FIPS 204 ML-DSA-87` and optional `FIPS 205 SLH-DSA-SHA2-256f` release manifest signing and verification over domain-separated `SHA384SUMS`; private signing keys stay offline and never enter CI. |

## Stage B Phase 2 hardening and transport fixes

- **Runtime, Backup groups, listener, rendezvous, and crypto hardening ([#659](https://github.com/Robotweax/transport/pull/659), [#662](https://github.com/Robotweax/transport/pull/662)):**
  - Defers break-callback retirement for internal close paths (`close_failed` and
    `SocketRegistry::clear`), runs `after_complete` before signalling completion
    in `ConnectCallbackExecutor`, and documents close/callback lock ordering in
    [Connection modes and variants](connect-variants.md).
  - Enforces Backup failover tiering across probe selection, send loop
    `would_block` handling, epoll output readiness, and unconditional
    covering-before-ahead partitioning, and stops Backup send fan-out when an
    active probe fails.
  - Flushes `ReplayAbandonmentEmitter` before blocking sends, rate-limits
    repeated `STORAGE_FAILURE` warnings, uses saturating discard counters, and
    requires `caller_committed` plus an authenticated peer ACK before
    `GROUP_BOUND` sole-survivor ahead abandonment.
  - Recovers `ReliabilitySession` ACK-interval overflow once sibling-driven
    pruning reaches the overflow high-water mark (`P3-L5`), completes terminal
    key-material erase guards (`P3-L1`–`P3-L3`), and enforces post-commit
    overrun bounds directly inside `CryptoSession::seal()` and
    `note_sequences_consumed()`.
  - Moves listeners to `SRTS_BROKEN` (returning `SRT_ESCLOSED`) on internal
    accept/result consumer failure instead of stalling in `SRTS_LISTENING`.
  - Routes unauthenticated ACP1 Rendezvous rejections (`request >= 1000`)
    through bounded authentication-failure tolerance so one spoofed rejection
    cannot abort setup.
  - Validates FEC geometry against `flow_window` when receive capacity is
    omitted, pre-reserves group send member vectors before dispatch, and wipes
    copied listener secrets immediately on policy-rejected PEERAUTH children.
- **Keygen, fuzzing, and CI hardening ([#659](https://github.com/Robotweax/transport/pull/659), [#664](https://github.com/Robotweax/transport/pull/664)):**
  - Rejects empty option values (including `--key-out ""`) and duplicate options
    in `robotweax_srt_peer_auth_keygen`, writes stdout output from a pre-sized
    wiped buffer via checked raw OS I/O, pins POSIX parent directory handles
    (`openat`/`fstatat`/`renameat`/`linkat`/`unlinkat`/`fsync`), uses atomic
    no-overwrite `renameatx_np(RENAME_EXCL)` / `renameat2(RENAME_NOREPLACE)`,
    blocks termination signals across stage-to-publish-to-cleanup, supports
    write/search-only target directories, and decodes Windows CLI paths via
    `CommandLineToArgvW`.
  - Hardens `tools/test_peerauth_keygen.py` to remain active under `python -O`,
    asserts `FILE_ALL_ACCESS` on Windows owner-only DACLs, fails closed on
    symlink skips, adds NTFS junction, POSIX FIFO, broken stdout pipe, and
    non-ASCII path checks, and explicitly runs the keygen CLI suite in Unix
    experimental and Windows BCrypt CI.
  - Expands `fuzz_group_floor_commit` (pre-commit DATA sealing and exact
    pre-ACK ceiling / `C - 1` oracle) and `fuzz_group_ack_intervals` (640-step
    overflow and recovery oracle), adds compat-layer fuzzer
    `fuzz_group_backup_control`, commits deterministic seed corpora for all
    four targets, hardens `tools/run_proverif.py` manifest matching, and closes
    `interop/ci_changes.py` fuzz and ProVerif classification gaps.
- **Interoperability, packaging, and documentation ([#654](https://github.com/Robotweax/transport/pull/654), [#658](https://github.com/Robotweax/transport/pull/658), [#660](https://github.com/Robotweax/transport/pull/660), [#661](https://github.com/Robotweax/transport/pull/661), [#663](https://github.com/Robotweax/transport/pull/663)):**
  - Integrates and hardens `SRT_OPT_SECDIST` and related flow/reliability
    remediations (including default-OFF build compatibility).
  - Updates Packaging workflow dynamic version detection, qualifies the
    integration skill for `0.4.0` and `0.5.0`, and updates the
    [RTP over SRT guide](rtp-over-srt.md).

## Qualification

Run full CI (including sanitizers, Windows BCrypt, ProVerif, fuzz smoke, and
ecosystem build checks) and qualify the unsigned Windows SDK installers on the
frozen `0.5.1` commit. Pin `packaging/source-0.5.1.json` and the `0.5.1`
packaging recipes on `main` to that frozen commit, qualify them with the
Packaging workflow, and push the annotated `v0.5.1` tag only after all gates
pass. See the [building guide](building.md) and
[release process notes](release-process-0.3.5.md#5-subsequent-workflow-and-minor-version-packaging-notes-037--040).
