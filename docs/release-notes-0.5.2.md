# Robotweax Transport 0.5.2 — Broadcast Platform extensions, transport hardening, and ABI 0.5 drop-in gates

Robotweax Transport independently implements the Secure Reliable Transport (SRT)
protocol. SRT is a trademark of Haivision.

Version **0.5.2** is an ABI-compatible patch release on shared-library ABI line
**0.5** (the same 97 exported C symbols and frozen public C struct layouts as
`0.5.0` and `0.5.1`; `srt_getversion()` still reports SRT API `1.5.7`).
Applications compiled and linked against `0.5.0` or `0.5.1` can drop in the
`0.5.2` shared library without recompiling (`find_package(RobotweaxSRT 0.5
CONFIG REQUIRED)`). On Linux and macOS, the `REG-ABI-01` CI gate runs an
unchanged C11 binary built against `0.5.0` with the `0.5.2` shared library.
The gate does not run a separate `0.5.1` binary.

To upgrade from `0.4.0` or earlier, rebuild applications and dependencies against
ABI line `0.5`. On Windows, run the `0.5.2` SDK installer for each installed
crypto backend; it reuses the registered installation directory and
backend-specific SDK environment variable. OpenSSL remains the default crypto
backend. The [changelog](../CHANGELOG.md) lists every change with its pull
request.

## Security audit and release scope

The project owner conducted the Stage B security review of peer authentication,
ACP1, and authenticated connection groups for `0.5.0`. An independent external
security audit remains planned for a later release. See the
[security policy](../SECURITY.md) for details.

## Highlights and migration checks

| Area | What changed and what to check |
| --- | --- |
| Shared-library ABI 0.5 preserved (`REG-ABI-01`) | `0.5.2` preserves ABI line `0.5`, SONAME `0.5`, frozen public C struct layouts (`SRT_TRACEBSTATS=496`, `SRT_MSGCTRL=48`, `SRT_EPOLL_EVENT=8`, `SRT_SOCKGROUPDATA=160`, `SRT_SOCKGROUPCONFIG=288`), and the exact 97 exported C symbols of `0.5.0` (frozen in `cmake/abi/robotweax-srt-0.5.2.txt`). All new socket options, structs, error codes, and reject codes are strictly additive; peer authentication remains opt-in and OFF by default. |
| External P-256 signer & PeerAuth extensions ([#674](https://github.com/Robotweax/transport/pull/674), [#675](https://github.com/Robotweax/transport/pull/675), [#676](https://github.com/Robotweax/transport/pull/676), [#681](https://github.com/Robotweax/transport/pull/681)) | Adds hardware/HSM/KMS external P-256 ECDSA signer support (`SRTO_ROBOTWEAX_PEERAUTH_SIGNER` `0x0100002e`, `ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1`, `ROBOTWEAX_SRT_ESIGNER` `1064`, reject codes `64`/`65`) with bounded listener/caller pool isolation (64 total, 48 listener aggregate, 16 per listener, 16 reserved for callers), listener admission observability (`SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS` `0x0100002c`, `SRTO_ROBOTWEAX_PEERAUTH_STALE_MS` `0x0100002d`), post-connect/`SRTS_BROKEN` peer-auth metadata reporting, order-free PeerAuth option configuration, and compile-time opt-in test hooks (`-DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON`). |
| Monotonic waits & relative install RPATH ([#672](https://github.com/Robotweax/transport/pull/672)) | Replaces wall-clock-sensitive timed waits across `src/` with monotonic primitives (`MonotonicConditionVariable` / `MonotonicTimedMutex`), preventing stalls across NTP/RTC clock jumps. Adds opt-in `ROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH` (`$ORIGIN` / `@loader_path`) for custom-prefix shared installs. |
| Interop, flow-control & MPEG-TS ServiceFilter hardening ([#677](https://github.com/Robotweax/transport/pull/677), [#678](https://github.com/Robotweax/transport/pull/678), [#681](https://github.com/Robotweax/transport/pull/681)) | Caps pre-RTT directional KMREQ retry intervals for high-RTT/loss listener-sender startup, fixes LiveCC/FileCC flow-control edge cases (`min(local, peer)` FileCC window ceiling, `TLPKTDROP=0` first full ACK retry, abandonment probe deadline & directional-key guard), preserves PCR adaptation fields when `PCR_PID == PMT_PID` and across `> 250 B` multi-packet PMTs in `ServiceFilter`, and fixes single-step PAT continuity counters when multiple PAT sections share one TS packet. |
| AES-GCM wire stats alignment, transport telemetry & IP/UDP pacing ([#679](https://github.com/Robotweax/transport/pull/679)) | Aligns AES-GCM DATA wire-byte accounting to include the 16-byte authentication tag across `SRT_TRACEBSTATS`, `PacketPacer`, and `SRTO_MAXREXMITBW`. Adds cumulative read-only `SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY` (`0x01000031`, `ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1`) and opt-in `SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP` (`0x01000032`, default `false`). |
| Permanent CI regression gates ([#680](https://github.com/Robotweax/transport/pull/680)) | Promotes `REG-J-03` (`SECDIST` wire isolation & policy-before-KM rejection), `REG-K-01` (12-wrap TSBPD verifier), `REG-M-02` (`< 1 s` H.264 Multi-PPS CI gate over direct SRT and `ServiceFilter`), and `REG-ABI-01` (unmodified `v0.5.0` C11 binary drop-in verification against PR-built shared libraries on Linux & macOS) into PR CI. |
| Post-quantum release signing automation ([#671](https://github.com/Robotweax/transport/pull/671), [#681](https://github.com/Robotweax/transport/pull/681)) | Publishes offline `ML-DSA-87` and `SLH-DSA-SHA2-256f` release public keys under `keys/`, adds `tools/sign_github_release.py` and `.github/workflows/verify-release-signatures.yml` (checking out `main` on release events), and guards against post-signing asset backfills. |

## Behavioral changes to note

- **AES-GCM byte statistics now include the 16-byte authentication tag ([#679](https://github.com/Robotweax/transport/pull/679)):**
  When `SRTO_CRYPTOMODE=2` (`AES-GCM`) is active, `byteSent*`, `byteRecv*`, and
  `byteRecvUnique*` in `SRT_TRACEBSTATS` include the 16-byte wire authentication
  tag. Total overhead per DATA packet is 60 bytes on IPv4 and 80 bytes on IPv6.
  `PacketPacer` and `SRTO_MAXREXMITBW` also count the tag but exclude IP and UDP
  headers by default. Set `SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP=true` before
  connecting to include those headers in both bandwidth limits. See
  [Statistics](statistics.md#packet-and-byte-accounting).
- **Explicit `SRT_REJ_BACKLOG` on full accept queue ([#674](https://github.com/Robotweax/transport/pull/674)):**
  When the accept queue is full, the listener sends `SRT_REJ_BACKLOG` (wire
  code `1005`) while its per-source and global rejection budgets allow.
  If either budget runs out, the listener silently drops the request and
  increments `drops_backlog_full`. Callers should handle both an explicit
  rejection and a connection timeout.
- **Peer-authentication caller error on `SRT_REJ_BADSECRET` ([#674](https://github.com/Robotweax/transport/pull/674)):**
  When a peer-authenticated listener rejects a caller with `SRT_REJ_BADSECRET`,
  `srt_connect()` now reports `SRT_ESECFAIL` (with `srt_getrejectreason()`
  returning `SRT_REJ_BADSECRET`) rather than `SRT_ECONNREJ`.
- **New CMake options and offline release tooling ([#671](https://github.com/Robotweax/transport/pull/671), [#672](https://github.com/Robotweax/transport/pull/672), [#676](https://github.com/Robotweax/transport/pull/676)):**
  Adds `ROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH` (default `OFF`) and
  `ROBOTWEAX_SRT_ENABLE_TEST_HOOKS` (default `OFF`; emits a configure-time
  warning and is never enabled in default or release builds), plus the committed
  `keys/` public-key directory and `tools/sign_github_release.py`.

## Broadcast Platform & Peer Authentication additions

- **Monotonic waits and custom-prefix RUNPATH ([#672](https://github.com/Robotweax/transport/pull/672)):**
  Replaces `std::condition_variable` and `std::timed_mutex` under `src/` with
  `MonotonicConditionVariable` and `MonotonicTimedMutex` enforced by
  `interop/tests/test_monotonic_clock_contract.py`, and adds opt-in relative
  install RPATH (`$ORIGIN` on ELF, `@loader_path` on Mach-O) when installing to
  custom non-system prefixes.
- **Flood fairness, backlog rejects, and admission stats ([#674](https://github.com/Robotweax/transport/pull/674), [#681](https://github.com/Robotweax/transport/pull/681)):**
  Adds per-IP setup caps, stale-setup eviction (`SRTO_ROBOTWEAX_PEERAUTH_STALE_MS`,
  `0x0100002d`), read-only cumulative listener admission counters
  (`SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS`, `0x0100002c`,
  `ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1`), explicit `SRT_REJ_BACKLOG`
  (`1005`), and one-shot `evictions_stale` accounting per setup context.
- **External P-256 ECDSA signer and accepted-socket reporting ([#675](https://github.com/Robotweax/transport/pull/675), [#681](https://github.com/Robotweax/transport/pull/681)):**
  Adds `SRTO_ROBOTWEAX_PEERAUTH_SIGNER` (`0x0100002e`) and
  `ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1` so private keys can remain inside HSMs,
  KMSs, or platform enclaves. Signatures run off `RuntimeWorkExecutor` on a
  bounded 64-thread pool partitioned into at most 48 listener slots (16 per
  listener) with 16 slots reserved for outgoing callers; `sign` callbacks are
  invoked concurrently and must be thread-safe. `release(user_data)` runs once
  outside internal locks inside `RuntimeCallbackScope` after all derived sockets
  and in-flight callbacks finish, and `SRTS_BROKEN` sockets reject signer option
  mutation. Documents the formal signing-context registry in
  [Peer authentication](peer-authentication.md) and keeps peer-auth metadata
  readable on accepted sockets and mirror groups including after `SRTS_BROKEN`.
- **Order-free PeerAuth configuration and opt-in test hooks ([#676](https://github.com/Robotweax/transport/pull/676)):**
  Defers cross-option PeerAuth policy validation until `srt_connect()`,
  `srt_listen()`, or listen-callback exit so applications can set PeerAuth
  options in any order. Adds compile-time opt-in `ROBOTWEAX_SRT_ENABLE_TEST_HOOKS`
  exposing `SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS` (`0x0100002f`) and
  `SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY` (`0x01000030`) for negative protocol
  testing; default and release builds reject both with `SRT_EINVOP` and contain
  zero test-hook symbols.

## Transport core, MPEG-TS ServiceFilter, and CI hardening

- **KMREQ retry & LiveCC/FileCC flow control ([#677](https://github.com/Robotweax/transport/pull/677), [#681](https://github.com/Robotweax/transport/pull/681)):**
  Caps pre-RTT directional KMREQ retries to prevent listener-sender stalls on
  lossy high-RTT links (`REG-J-02`), enforces `min(local, peer)` FileCC flow
  window ceiling, fixes out-of-order and dropped-tombstone advertised window
  accounting, retries lost initial full ACKs under `SRTO_TLPKTDROP=0`, bounds
  total-abandonment probe waits, and mirrors `!crypto_blocked` across
  `poll_locked()` and `quiet_receive_wait()` (`REG-F-04`).
- **MPEG-TS ServiceFilter PCR and PAT continuity ([#678](https://github.com/Robotweax/transport/pull/678), [#681](https://github.com/Robotweax/transport/pull/681)):**
  Preserves PCR adaptation fields without leaking unselected PMT sections when
  `PCR_PID == PMT_PID` (including across `> 250 B` multi-packet PMTs, clock-only
  unselected PMT PIDs, and live service switches; `REG-M-01`) and advances the
  output PAT continuity counter once per emitted PID 0 packet when multiple
  complete PAT sections share an input TS packet.
- **Bandwidth accounting & telemetry ([#679](https://github.com/Robotweax/transport/pull/679)):**
  Counts the 16-byte AES-GCM tag consistently across stats, pacer, and
  retransmission budgets, prevents pacer schedule credit overflow, adds
  `SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY` (`0x01000031`) and
  `SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP` (`0x01000032`), and covers CTR/GCM Mbps
  parity and post-stall reopen behavior (`REG-L-01`).
- **Permanent CI regression gates ([#680](https://github.com/Robotweax/transport/pull/680)):**
  Adds `REG-J-03` (`SECDIST` wire isolation across 10 modes + policy-before-KM
  wire rejection proof), `REG-K-01` (12-wrap TSBPD verifier), `REG-M-02`
  (`tests/fixtures/multi_pps_ci_minimal_4s.ts` bit-exact H.264 Multi-PPS gate
  for direct SRT and `ServiceFilter` compact/CBR), and `REG-ABI-01` (CI drop-in
  verification of an unmodified `v0.5.0` C11 binary against PR-built shared
  libraries on Linux and macOS).

## Qualification

Run full CI (Release, Debug, ASan/UBSan, TSan, Windows BCrypt, Mbed TLS,
ProVerif, fuzz smoke, reference interoperability, `REG-ABI-01` drop-in checks,
and ecosystem builds) on the frozen `0.5.2` release commit. Attach all qualified
Windows, Linux, and FreeBSD assets while the release is a Draft, run
`tools/sign_github_release.py sign --tag v0.5.2 --commit <sha> --keys-dir <dir> --upload`
offline before publishing (do not backfill assets after signing), and confirm
the "Release signature verification" workflow is green after publication. See
the [building guide](building.md), [SECURITY.md](../SECURITY.md) (and
`keys/README.md` in the source repository), and
[release process notes](release-process-0.3.5.md#5-subsequent-workflow-and-minor-version-packaging-notes-037--040).
