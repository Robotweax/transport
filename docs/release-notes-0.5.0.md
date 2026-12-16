# Robotweax Transport 0.5.0 — Peer authentication, authenticated groups, and transport fixes

Robotweax Transport independently implements the Secure Reliable Transport (SRT)
protocol. SRT is a trademark of Haivision.

To upgrade from 0.4.0, keep the same package identifier (including the
`robotweax-srt` Homebrew formula). On Windows, run the 0.5.0 SDK installer for
each installed crypto backend; it reuses the registered installation directory
and backend-specific SDK environment variable.

The shared-library ABI moves to **0.5** and `srt_getversion()` still reports
SRT API 1.5.7. The exported C surface grows from 86 to 97 symbols with the
11 additive `robotweax_srt_group_admission_*_v1` entry points; existing 0.4 C
exports and layouts are preserved, and applications and dependencies must be
rebuilt against the 0.5 package. OpenSSL remains the default crypto backend.
The [changelog](../CHANGELOG.md) lists every change with its pull request.

## Security audit and release scope disclosures

- **Project-owner Stage B audit:** The Stage B security audit of peer
  authentication, ACP1, and authenticated connection groups was conducted as a
  project-owner security review, not an independent third-party audit.
- **Planned external audit:** An independent external security audit is planned
  for a later release.
- **PR `#654` excluded from 0.5.0:** PR `#654` (`SRT_OPT_SECDIST` and related
  flow/reliability changes on `main`) is not included in 0.5.0 and is deferred
  to 0.5.1 pending review.

## Build-time defaults and migration checks

| Area | What changed and what to check |
| --- | --- |
| Build-time feature defaults ([#644](https://github.com/Robotweax/transport/pull/644)) | `ENABLE_AEAD_API_PREVIEW=ON`, `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON`, and (on OpenSSL and Windows BCrypt builds) `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON` are now compiled in by default. **All remain runtime opt-in and off by default on new sockets** (GCM-capable sockets default to `AUTO`, `SRTO_ROBOTWEAX_ACP1_REQUIRED` defaults to false, and `SRTO_ROBOTWEAX_PEERAUTH_POLICY` defaults to `OFF`), so default wire output is unchanged unless explicitly enabled. Pass `-DENABLE_AEAD_API_PREVIEW=OFF` to build the minimal SRT 1.5.7 profile. |
| Shared-library ABI 0.5 | The shared-library ABI moves from `0.4` to `0.5` and adds the 11 `robotweax_srt_group_admission_*_v1` C functions (97 exported C symbols total). Rebuild applications and update `find_package(RobotweaxSRT 0.5 CONFIG REQUIRED)`. |
| ACP1 mandatory AES-GCM | Authenticated runtime controls (`ACP1`) require `AES-GCM` (`SRTO_CRYPTOMODE=2`) in 0.5.0; `AES-CTR` is rejected when ACP1 is active. |
| Windows `srt_cleanup()` at process exit ([#634](https://github.com/Robotweax/transport/pull/634)) | `srt_cleanup()` reconciles executor workers already terminated by `ExitProcess` during DLL process detach instead of waiting indefinitely. |

## Peer authentication, ACP1, and authenticated groups

- **Pinned-key P-256 peer authentication ([#615](https://github.com/Robotweax/transport/pull/615), [#617](https://github.com/Robotweax/transport/pull/617), [#638](https://github.com/Robotweax/transport/pull/638)):**
  Adds opt-in passwordless Caller/Listener peer authentication with pinned P-256
  keys, authenticated ACP1 runtime controls over AES-GCM, directional key
  derivation, refresh-floor enforcement, the `robotweax_srt_peerauth_keygen`
  key-generation tool (with owner-only permissions and Windows ACL custody in
  [#647](https://github.com/Robotweax/transport/pull/647)), and `--peerauth-*`
  options in the [UDP/SRT bridge](udp-srt-bridge.md).
- **Authenticated `GROUP_BOUND` connection groups ([#626](https://github.com/Robotweax/transport/pull/626), [#630](https://github.com/Robotweax/transport/pull/630), [#631](https://github.com/Robotweax/transport/pull/631), [#633](https://github.com/Robotweax/transport/pull/633), [#646](https://github.com/Robotweax/transport/pull/646), [#649](https://github.com/Robotweax/transport/pull/649), [#652](https://github.com/Robotweax/transport/pull/652), [#653](https://github.com/Robotweax/transport/pull/653)):**
  Adds authenticated Broadcast and Backup `GROUP_BOUND` handshakes, deferred
  listener admission (`robotweax_srt_group_admission_*_v1`), same-principal
  `JOIN` binding, bounded replay-window tracking, group key-refresh overrun
  bounds, mirror-rollback and worker-pool teardown hardening, and ProVerif and
  libFuzzer verification targets ([#631](https://github.com/Robotweax/transport/pull/631),
  [#648](https://github.com/Robotweax/transport/pull/648)).
- **Windows x64 BCrypt P-256 parity ([#622](https://github.com/Robotweax/transport/pull/622), [#632](https://github.com/Robotweax/transport/pull/632), [#639](https://github.com/Robotweax/transport/pull/639)):**
  Implements P-256 key generation/import, public-point validation, ECDH, ECDSA,
  and authenticated groups on the [Windows BCrypt backend](windows-bcrypt.md)
  with parity to OpenSSL 3.x. Mbed TLS continues to return unsupported for P-256
  peer authentication.
- **Flood and saturation hardening ([#632](https://github.com/Robotweax/transport/pull/632), [#635](https://github.com/Robotweax/transport/pull/635)):**
  Hardens listener peer-authentication admission under flood and executor
  saturation and adds a P-256 performance benchmark.

See [peer authentication](peer-authentication.md),
[ACP1](experimental-acp1.md), [AES-GCM](aes-gcm-contract.md), and
[connection groups](connection-groups.md) for wire contracts, option ordering,
and deployment limits.

## Transport, groups, and platform fixes

- **Backup group replay and floor-commit reliability ([#610](https://github.com/Robotweax/transport/pull/610), [#624](https://github.com/Robotweax/transport/pull/624), [#637](https://github.com/Robotweax/transport/pull/637), [#641](https://github.com/Robotweax/transport/pull/641), [#655](https://github.com/Robotweax/transport/pull/655)):**
  Keeps idle Backup standby sequence and key state synchronized, anchors Backup
  replay to confirmed ACKs, closes a Backup recheck-delay TOCTOU race, preserves
  sender-dropped ranges on unconfirmed group-floor commits with bounded
  rate-limited confirmation-solicitation NAK retries for lost `DROPREQ`
  recovery, and handles coalesced ACK intervals cleanly.
- **Unicast send-path concurrency ([#611](https://github.com/Robotweax/transport/pull/611)):**
  Moves unicast DATA sends off the contended runtime lock.
- **Rendezvous and linger ([#614](https://github.com/Robotweax/transport/pull/614)):**
  Fixes mode-symmetry Rendezvous handling and close-linger behavior.
- **Live timing ([#618](https://github.com/Robotweax/transport/pull/618)):**
  Prevents the TSBPD drift tracer from shifting the delivery clock on compressed
  backlog windows after long receiver stalls.
- **Close and interop ([#643](https://github.com/Robotweax/transport/pull/643)):**
  Fixes `SHUTDOWN` payload parsing and break-callback ordering on close.
- **Packaging and distribution ([#625](https://github.com/Robotweax/transport/pull/625), [#627](https://github.com/Robotweax/transport/pull/627), [#628](https://github.com/Robotweax/transport/pull/628), [#629](https://github.com/Robotweax/transport/pull/629), [#651](https://github.com/Robotweax/transport/pull/651)):**
  Adds Linux target coverage, FreeBSD port qualification, Windows portable SDK
  ZIPs, WinGet manifest generation, and published-release package backfill
  tooling.

## Qualification

Run full CI (including FFmpeg, GStreamer, VLC, OBS, sanitizers, Windows BCrypt,
ProVerif, and fuzz smoke) and qualify the unsigned Windows SDK installers on the
frozen `release/0.5.0` commit. Pin `packaging/source-0.5.0.json` and the 0.5.0
packaging recipes on `main` to that frozen commit, qualify them with the
Packaging workflow, and push the annotated `v0.5.0` tag only after all gates
pass. See the
[minor-version packaging checklist](release-process-0.3.5.md#5-subsequent-workflow-and-minor-version-packaging-notes-037--040)
and [building guide](building.md).
