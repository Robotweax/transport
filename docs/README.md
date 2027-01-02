# Robotweax Transport documentation

This directory contains the public documentation for building, integrating,
operating, and evaluating Robotweax Transport 1.1.0.
It is written for application
developers and transport integrators using the installed public API.

## Start here

- [Transport 1.1 migration notes](release-notes-1.1.0.md) (unreleased)
  cover the classical PEERAUTH v1 deprecation and the 1.0.1 baseline.

- [Experimental compiled controllers](experimental-controllers.md): default-off
  controller providers, strict selection and runtime qualification boundary.

- [Experimental compiled packet filters](experimental-filters.md): default-off
  bilateral member binding, provider lifecycle, wire format and resource limits.

- [Packet-filter extension contracts](packet-filter-extensions.md): private,
  group-independent ownership, lifecycle and resource boundaries.

- [Null packet deletion draft](null-packet-deletion.md): optional MPEG-TS null
  packet deletion contract and experimental opt-in implementation.

- [Experimental ACP1](experimental-acp1.md): experimental runtime-control
  authentication, strict bilateral opt-in and provisional wire/API contract.

- [Peer authentication](peer-authentication.md): opt-in, default-off
  pinned-key P-256 protocol with Caller/Listener and authenticated `GROUP_BOUND`
  group support; project-owner Stage B audit completed for 0.5.0, independent
  external cryptographic audit planned for a later release.

- [Post-quantum peer authentication (PEERAUTH v2-KEM)](experimental-peerauth-v2.md):
  stable opt-in hybrid post-quantum peer authentication (`X25519+ML-KEM-768` and
  `P-384+ML-KEM-1024`) with multi-slice `0x7f1a` framing, `ACP1 v2` runtime
  controls, and session key exporter; built when OpenSSL 3.5 or newer is
  available (`ROBOTWEAX_SRT_ENABLE_PQC=AUTO` by default; `ON` or `OFF` to pin).

- [Experimental hybrid control](experimental-hybrid-control.md): staged,
  default-off capability codecs and session-bound control admission, without
  socket activation.

- [Remote implementation identity](implementation-identity.md): supported opt-in
  peer labels for Robotweax-to-Robotweax HSv5 Caller/Listener and Rendezvous
  connections since v0.3.7. Advertising defaults to off.

- [Getting started](getting-started.md): prerequisites, first build, and the
  basic socket lifecycle.
- [Building and installing](building.md): build profiles, CMake options,
  installation, package discovery, and platform notes.
- [Experimental mobile builds](mobile-building.md): Android and iOS cross-build
  instructions, local verification evidence, and qualification boundaries.
- [Cryptographic backends](crypto-backends.md): OpenSSL, Windows x64 BCrypt,
  profile support, and the retirement of Mbed TLS 3.6.
- [Windows BCrypt backend](windows-bcrypt.md): supported x64 opt-in, qualification and architecture limits.
- [Integration guide](integration.md): public headers, endpoint roles, I/O,
  readiness, encryption, errors, and shutdown.
- [FFmpeg integration](ffmpeg-integration.md): opt-in package discovery,
  reproducible builds, runtime verification, and the qualified media profile.
- [srt-live-transmit with Robotweax Transport](srt-live-transmit.md): optional pinned
  application recipe against an installed SDK, with ARQ-first and local tests.
- [GStreamer integration](gstreamer-integration.md): `srtsrc`/`srtsink` builds,
  provider selection, interoperability tests, and controlled shutdown.
- [VLC integration](vlc-integration.md): headless SRT module builds, decoded
  media checks, provider selection, and lifecycle qualification.
- [OBS integration](obs-integration.md): native SRT output and FFmpeg media
  sources using one provider, with headless audio/video qualification.
- [OBS Linux desktop](obs-desktop.md): isolated Qt frontend build, desktop
  streaming smoke tests and interactive acceptance criteria.
- [OBS Windows integration](obs-windows.md): x64 native-output and FFmpeg-input
  builds using one Robotweax compatibility DLL.
- [OBS Windows desktop](obs-windows-desktop.md): isolated Qt frontend build,
  encrypted GUI output and automatic reconnect qualification.
- [OBS macOS integration](obs-macos.md): Apple Silicon source build and
  encrypted native-output/FFmpeg-input qualification without packaging.
- [OBS macOS desktop](obs-macos-desktop.md): isolated Qt application build,
  encrypted GUI streaming, reconnect and duplex media qualification.
- [OBS Windows portable preview](obs-windows-preview.md): isolated ZIP assembly,
  integrity checks, physical-Windows acceptance and distribution boundary.
- [Testing](testing.md): local verification and focused test selection.
- [Early FEC NAK diagnostics](fec-nak-diagnostics.md): reproduction and
  evidence for intermittent encrypted Rendezvous recovery failures.
- [Multicast audio/video sample](multicast-media.md): live MPEG-TS from one
  Listener sender to multiple Caller receivers, with encoder and player commands
- [Live UDP/SRT bridge](udp-srt-bridge.md): continuous MPEG-TS UDP to SRT to UDP
  forwarding with the public API.
- [RTP over SRT](rtp-over-srt.md): RFC 2250 §2 Live Message carriage profile,
  MTU/size accounting, pinned Haivision `v1.5.7` boundaries, and external
  dual-path merge guidance.
- [Public API examples](../examples/README.md): runnable Caller, Listener,
  Rendezvous, and Connection Group demonstrations for Message, File/Stream,
  Broadcast, and weighted Backup APIs.
- [Known limitations](limitations.md): compatibility, protocol, platform, and
  production boundaries.

## Public API and configuration

- [Public SRT API compatibility](api-compatibility.md)
- [Socket options](socket-options.md)
- [Connect variants](connect-variants.md)
- [Statistics](statistics.md)
- [Logging](logging.md)

The preferred installed include is `<srt/srt.h>`. The exported CMake target is
`RobotweaxSRT::srt`. Source-tree C++ implementation headers are not installed
and are not a source- or binary-compatibility contract.

## Transport features

- [Encryption and key rotation](encryption.md)
- [DATA send-buffer initialization](data-buffer-initialization.md)
- [AES-GCM extension contract](aes-gcm-contract.md)
- [File/Stream mode](file-mode.md)
- [Reliable control-message profile](control-profile.md)
- [Rendezvous](rendezvous.md)
- [Connection groups and bonding](connection-groups.md)
- [Standby RTT monitoring](standby-rtt-foundation.md): supported since 0.3.7 for
  opt-in Robotweax-to-Robotweax Backup Live Message Caller/Listener groups with
  TSBPD in both directions.
- [Optional group path identifiers](group-path-identifiers.md): development-branch
  bilateral labels, versioned metadata and reconnect scope.
- [ARQ-first FEC and tail loss probes](arq-first-fec.md)
- [Runtime construction during handshake handoff](setup-runtime-handoff.md):
  bounded setup-inbox overflow diagnosis and routing-lock correction.
- [MPEG-TS PID filtering and FEC](packet-filter.md)
- [MPEG-TS service filter qualification](service-filter-qualification.md)
- [Live timing](live-timing.md)

These feature documents describe their own option ordering, mode combinations,
and evidence boundaries. Check [Known limitations](limitations.md) before
combining features.

## Protocol and implementation reference

- [Architecture](architecture.md)
- [ACK and ACKACK semantics](acknowledgements.md)
- [Sender-drop semantics under kernel shaping](sender-drop-semantics.md)
- [Protocol edge-case policy](protocol-edge-cases.md)
- [Bounded payload storage](payload-storage.md): resident memory, capacity and ownership.
- [Performance and scalability measurement](performance.md)
- [Scheduler shards and staged scaling](scheduler-shards.md)
- [Same-host UDP group throughput diagnostic](group-throughput.md)
- [UDP send backpressure](udp-backpressure.md)
- [UDP I/O backends draft](udp-io-backends.md): draft contract for batched
  system calls and segmentation offload (experimental, default off, Linux),
  and for the unimplemented `io_uring` and Registered I/O backends.
- [Shared-channel scheduling fairness](channel-fairness.md)
- [Idle channel readiness](idle-readiness.md)
- [Incremental SRT epoll readiness](epoll-readiness.md)
- [Loss-list prefix compaction](loss-list-compaction.md)
- [Throughput profiling and empty-receive-buffer experiment](throughput-profiling.md)
- [K43 many-connection host qualification](k43-host-qualification.md):
  native 64/256-connection CPU evidence and separate idle/dispatch timer metrics.
- [CR-12 sub-millisecond pacing qualification](cr12-pacer-qualification.md):
  native timer measurements, throughput, CPU, latency, and recovery evidence.

These pages document stable protocol behavior, resource contracts, and
reproducible measurement methods. Internal implementation details that are not
named as public contracts may change. The active
[stability policy](stability-policy.md) defines what is promised across 1.x
releases.

## Releases and migration

- [Interoperability evidence review](interop-evidence-review.md) explains how to track retries and report results by review scope.
- [Robotweax Transport 1.0.2 release notes](release-notes-1.0.2.md) cover bonded listener isolation and upgrade guidance.
- [Robotweax Transport 1.0.1 release notes](release-notes-1.0.1.md): ABI line 1 maintenance release fixing MSVC Debug PEERAUTH v2-KEM `noexcept` container-proxy OOM safety, Windows dynamic OpenSSL PQC probe `PATH` discovery, FFmpeg major-only ABI validation, and OBS peer teardown stability.
- [Robotweax Transport 1.0.0 release notes](release-notes-1.0.0.md): ABI line 1, active stability policy, post-quantum PEERAUTH v2-KEM, unconditional AES-GCM/ACP1/P-256 PeerAuth, RTP-over-SRT gateway, and pre-1.0 hardening.
- [Robotweax Transport 0.5.2 release notes](release-notes-0.5.2.md): external P-256 signer, flood fairness, monotonic waits, transport telemetry, ServiceFilter PCR fixes, and ABI 0.5 drop-in gates.
- [Robotweax Transport 0.5.1 release notes](release-notes-0.5.1.md): MPEG-TS Service Filter, Stage B Phase 2 hardening, PQC manifest signer, and Mbed TLS deprecation.
- [Robotweax Transport 0.5.0 release notes](release-notes-0.5.0.md): peer authentication, authenticated groups, ABI line 0.5, and transport fixes.
- [Robotweax Transport 0.4.0 release notes](release-notes-0.4.0.md): Haivision 1.5.7 alignment, ABI line 0.4, path MTU and transport fixes.
- [Robotweax Transport 0.3.7 release notes](release-notes-0.3.7.md): supported opt-ins, group reliability and encryption interoperability.
- [Robotweax Transport 0.3.6 release notes](release-notes-0.3.6.md): sparse Live pacing, group behavior and listener setup.
- [0.3.5 security-sensitive delta review](security-delta-0.3.5.md): reviewed changes and open dispositions.
- [Robotweax Transport 0.3.5 release notes](release-notes-0.3.5.md): mobile timer pacing, timing and reliability changes.
- [Release process for 0.3.5](release-process-0.3.5.md): scope, qualification, signing and publication checklist.

- [0.3.4 security-sensitive delta disposition](security-delta-0.3.4.md): focused review of the changes since 0.3.3 and retained limits.
- [Robotweax Transport 0.3.4 release notes](release-notes-0.3.4.md): epoll wake, setup hardening, idle polling and experimental profiles.
- [Release contract for 0.3.4](release-process-0.3.4.md): frozen-source qualification, single protected rebuild and publication gates.

- [0.3.3 security-sensitive delta disposition](security-delta-0.3.3.md): focused review, provenance fix and retained limits.
- [Robotweax Transport 0.3.3 release notes](release-notes-0.3.3.md): hybrid multicast, repair budgets and receive-key hardening.
- [Release contract for 0.3.3](release-process-0.3.3.md): frozen-source qualification and publication gates.

- [Robotweax Transport 0.3.2 release notes](release-notes-0.3.2.md): multicast, optional ARQ-first, timing and admission changes.
- [Release contract for 0.3.2](release-process-0.3.2.md): source freeze, qualification, upgrade and publication requirements.
- [Security source review, 2026-11-04](security-review-2026-11-04.md): completed scan scope and finding disposition.
- [Robotweax Transport 0.3.1 release notes](release-notes-0.3.1.md): integrated changes, upgrade requirements and retained limits.
- [Release contract for 0.3.1](release-process-0.3.1.md): immutable source, documentation, qualification and signing requirements.

- [Robotweax Transport 0.3.0 release notes](release-notes-0.3.0.md): published scope, downloads and ABI migration.
- [Release process for 0.3.0](release-process-0.3.0.md): publication evidence, historical gates and retained limits.

- [Robotweax Transport 0.2.9 release notes](release-notes-0.2.9.md): published changes, downloads and remaining limits.
- [Release process for 0.2.9](release-process-0.2.9.md): completed source/package/signing and publication acceptance.
- [Robotweax Transport 0.2.8 release notes](release-notes-0.2.8.md): published scope, downloads and remaining limits.
- [Release process for 0.2.8](release-process-0.2.8.md): completed acceptance record.
- [Robotweax Transport 0.2.7 release notes](release-notes-0.2.7.md): published scope and release boundaries.
- [Release process for 0.2.7](release-process-0.2.7.md): source freeze, qualification and publication gates.
- [Robotweax Transport 0.2.6 release notes](release-notes-0.2.6.md)
- [Robotweax Transport 0.2.5 release notes](release-notes-0.2.5.md)
- [Robotweax Transport 0.2.4 release notes](release-notes-0.2.4.md)
- [Robotweax Transport 0.2.3 release notes](release-notes-0.2.3.md)
- [Robotweax Transport 0.2.2 release notes](release-notes-0.2.2.md)
- [Robotweax Transport 0.2.1 release notes](release-notes-0.2.1.md)
- [Robotweax Transport 0.2.0 release notes](release-notes-0.2.0.md)
- [Compatibility matrix](compatibility.md)
- [Interoperability matrix](interoperability-matrix.md): verified wire and
  ecosystem interoperability across protocol peers, media servers, applications,
  and language bindings for 0.4.0.
- [Migrating from 0.1 to 0.2](migration-0.2.md)
- [Project changelog](../CHANGELOG.md)

Robotweax release numbers, the shared-library ABI, the compatible SRT API
value, and the wire handshake generation are independent. For 1.1.0, the ABI
line is 1, the default public API and `srt_getversion()` value are 1.5.7,
and supported connection establishment uses HSv5.

## Project policies

- [Contributing](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)
- [Third-party notices](../THIRD_PARTY.md)
- [License](../LICENSE)

When documentation and behavior appear to disagree, treat the installed public
headers and the versioned release artifacts as the integration boundary and
open an issue with a minimal reproducer.

- [Paced-poll continuation: fixed 24-case experiment](pacer-continuation-experiment.md)

See [Optional session authentication](session-authentication.md) for the default-off
`SRTO_ROBOTWEAX_SESSIONAUTH` option and its private wire contract.

## Experimental ACP1 prototype

Standard builds include [ACP1](experimental-acp1.md) by default. It remains
off on new sockets (`SRTO_ROBOTWEAX_ACP1_REQUIRED` defaults to `false`).
Since `0.4.0`, ACP1 requires `AES-GCM` (`SRTO_CRYPTOMODE=2`). Experimental
ACP1 builds through `0.3.7` also permitted `AES-CTR`.

ACP1 authenticates runtime controls and uses strict session authentication
version 3 for Caller/Listener, version 4 for Rendezvous, version 5 for
Broadcast/Backup Caller/Listener group members, and version 6 for Group
Rendezvous members. ACP1 remains experimental and outside the supported
security and Haivision interoperability boundary. SESSIONAUTH alone continues
to use version 2. Ordinary connections retain their existing behavior.
