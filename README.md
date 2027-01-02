# Robotweax Transport

Robotweax Transport is an independent C++20 live media transport library under the MIT license.

It is backward compatible with the SRT 1.5.7 wire protocol (HSv5) and public C API (`<srt/srt.h>`), and the [compatibility matrix](docs/compatibility.md) documents the extent. It interoperates with existing SRT endpoints such as FFmpeg, GStreamer, VLC, OBS Studio, and TSDuck.

## Why Robotweax Transport?

- **MIT license.** Commercial broadcast appliances, SDKs, and cross-platform applications can embed the library without copyleft obligations.
- **Clean-room C++20 code.** Robotweax Transport is written from scratch and is not a fork of `libsrt`. It has bounded protocol state, explicit compatibility boundaries, and reproducible automated tests.
- **Backward compatible with SRT 1.5.7.** It has the public C API (`<srt/srt.h>`), IPv4/IPv6 Caller/Listener/Rendezvous over HSv5, LiveCC/FileCC, and packet-filter FEC. Broadcast and Backup connection groups are built in. Only listener admission is disabled by default.
- **More encryption and authentication options.** AES-CTR is the default, and AES-GCM authenticated payloads are opt-in. The crypto backend is OpenSSL 3.x or native Windows x64 BCrypt. The library reports path MTU and Don't-Fragment status. It supports pinned-key P-256 peer and group authentication, hybrid post-quantum peer authentication (`PEERAUTH v2-KEM` with ML-KEM-768/1024 on OpenSSL 3.5+), and offline post-quantum release manifest signatures (`ML-DSA-87` / `SLH-DSA-SHA2-256f`).
- **Use in other projects.** TSDuck (`v3.45-4798+`) uses Robotweax Transport as its default Windows transport backend. CI build profiles for FFmpeg, GStreamer, VLC, and OBS Studio are documented.

The library is for developers who want to embed SRT-compatible transport,
build live media tools, or evaluate an independent implementation without
depending on implementation-specific C++ internals.

## Release status

This checkout builds **1.1.0 for development**. RC1 preparation is
[in progress](https://github.com/Robotweax/transport/issues/747).
The [1.1 migration notes](docs/release-notes-1.1.0.md) describe the
proposed scope and outstanding qualification. For published packages,
use [1.0.1](https://github.com/Robotweax/transport/releases/tag/v1.0.1).

Version **1.0.1** continues shared-library ABI line `1` (`SOVERSION=1`,
`SameMajorVersion` CMake package compatibility, drop-in binary compatible with
`1.0.0`) under the active [stability policy](docs/stability-policy.md). It
preserves all 97 exported C symbols and frozen public struct layouts, and
includes:

- stable, runtime opt-in hybrid post-quantum peer authentication
  ([PEERAUTH v2-KEM](docs/experimental-peerauth-v2.md) with
  `X25519+ML-KEM-768` and `P-384+ML-KEM-1024`, authenticated `ACP1 v2` runtime
  controls, `KMREQ_V2`/`KMRSP_V2` key rotation, and `SRTO_ROBOTWEAX_EXPORTER`),
  built automatically with OpenSSL 3.5+;
- unconditional compilation of AES-GCM, ACP1, and pinned-key P-256 peer
  authentication across both OpenSSL and Windows BCrypt (all runtime opt-in and
  off on new sockets);
- removal of the deprecated Mbed TLS 3.6 backend and test-only header options;
- the public-API dual-path [RTP-over-SRT gateway](docs/rtp-over-srt.md) example;
- transport, group, C API, and release-signing hardening fixes.

Connection group admission remains disabled by default on listeners. See the
[1.0.1 release notes](docs/release-notes-1.0.1.md) and
[1.0.0 release notes](docs/release-notes-1.0.0.md) for details, including the
[scope of the security review](docs/release-notes-1.0.0.md#security-audit-and-release-scope).

| Axis | Robotweax Transport development build |
| --- | --- |
| Project release | `1.1.0` |
| Shared-library ABI | `1` |
| Default public API target | SRT `1.5.7` |
| `srt_getversion()` | `1.5.7` |
| Supported handshake generation | HSv5 |
| Default encryption | AES-CTR |
| Optional security extensions | AES-GCM, ACP1, P-256 peer authentication (all builds), and post-quantum PEERAUTH v2-KEM (OpenSSL 3.5+); runtime opt-in, off by default on new sockets |

The project version, shared-library ABI, compatible API version, wire
handshake, and encryption profile are separate version axes.
`srt_getversion()` reports the compatible SRT API target, not the Robotweax
release number.

Rebuild applications and dependencies when upgrading from pre-1.0 ABI line `0.5`
to ABI line `1`. From `1.0.0`, every `1.x` release maintains binary drop-in
compatibility on ABI line `1` under the
[stability policy](docs/stability-policy.md). See the
[1.0.1 release notes](docs/release-notes-1.0.1.md),
[1.0.0 release notes](docs/release-notes-1.0.0.md), and
[0.1-to-0.2 migration guide](docs/migration-0.2.md).

See the [ecosystem support matrix](docs/compatibility.md#ecosystem-build-profiles)
for qualified VLC, GStreamer and OBS build profiles and platform limits.

## Highlights

- IPv4 and IPv6 Caller/Listener and Rendezvous connections over HSv5;
- Message and Stream I/O through `<srt/srt.h>`;
- blocking, nonblocking, timeout, callback, and epoll-style operation;
- LiveCC and FileCC congestion control;
- AES-CTR with 128-, 192-, or 256-bit keys and runtime key rotation;
- released, opt-in AES-GCM extension with authenticated payloads;
- sender-side MPEG-TS service and PID filtering with PAT/PMT regeneration,
  live service switching, optional CBR stuffing and per-service statistics;
- Row, Column, and Matrix packet-filter FEC;
- Broadcast and Backup connection groups for supported Live use cases;
- Stream ID, socket-option, statistics, logging, and file-helper APIs;
- static and shared libraries on Linux, macOS, and Windows;
- CMake package and pkg-config metadata for installed consumers.

Robotweax implements much of the SRT 1.5.7 API and protocol, but it is not a
drop-in replacement for every `libsrt` deployment.
Unsupported features and combinations fail explicitly. Review
[known limitations](docs/limitations.md) before deployment.

The current reference profile is the immutable official Haivision SRT v1.5.7
tag at commit `899348d8318eb9a3c5a5b6ec43c4a1114288773a`. Compatibility claims
remain feature- and topology-specific; older 1.5.5 and 1.5.6 references are
retained as focused backward/security lanes.

## Quick start

Requirements:

- CMake 3.20 or newer;
- a C++20 compiler;
- OpenSSL 3.x development files (or native Windows x64 [BCrypt](docs/windows-bcrypt.md));
- Python 3.10 or newer when building the test suite.

Configure, build, and test an out-of-source Release tree:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

For multi-config generators such as Visual Studio, omit
`CMAKE_BUILD_TYPE` and select the configuration when building and testing:

```sh
cmake -S . -B build
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

The default static development build includes tests, protocol tools, and
microbenchmarks. For a lean installable build:

```sh
cmake -S . -B build-install \
  -DCMAKE_BUILD_TYPE=Release \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build build-install --parallel
cmake --install build-install --prefix "$PWD/stage"
```

See [Building and installing](docs/building.md) for shared libraries, build
options, platform notes, and troubleshooting.

### Install the Windows SDK with WinGet

WinGet can lag behind [GitHub releases](https://github.com/Robotweax/transport/releases/latest).
For the [bonded listener security fix](https://github.com/Robotweax/transport/security/advisories/GHSA-rhm6-gfrj-9xp2),
use SDK 1.0.2 or later. If WinGet offers an older version, download the
signed installer from GitHub instead. Choose the command for your backend.

```powershell
winget install --id Robotweax.TransportSDK.OpenSSL --exact --source winget
winget install --id Robotweax.TransportSDK.BCrypt --exact --source winget
```

You can install both side by side. Each contains headers, static libraries for
Win32, x64 and Arm64, and MSBuild properties for Visual Studio projects. Only
the OpenSSL package includes post-quantum peer authentication. See the
[Windows SDK guide](https://github.com/Robotweax/transport/blob/main/packaging/windows/README.md#installing-the-sdk)
for project setup.

### Optional MPEG-TS Service Filter

Standard builds include the [MPEG-TS Service Filter](docs/packet-filter.md).
Activate it on a sending socket with `SRTO_PACKETFILTER`, for example
`pid,service:101`. Filtering is off by default. To omit the plugin entirely,
pass `-DROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER=OFF` when configuring CMake.
FEC remains available.

## Use from CMake

For new projects using an installation built from this tree, select the SRT component.

```cmake
find_package(RobotweaxTransport CONFIG REQUIRED COMPONENTS srt)

add_executable(my_srt_app main.cpp)
target_link_libraries(my_srt_app PRIVATE RobotweaxTransport::srt)
```

Projects supporting earlier releases can keep `find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)`
and `RobotweaxSRT::srt`. Both names refer to the same SRT library.

If Robotweax Transport is installed under a custom prefix, add that prefix to
`CMAKE_PREFIX_PATH`. POSIX consumers may alternatively use:

```sh
pkg-config --cflags --libs robotweax-srt
```

The default library name is `robotweax-srt` (`librobotweax-srt` on Unix-like
systems, `robotweax-srt.dll` for Windows shared builds). Headers live below
`include/robotweax-srt`. Package metadata supplies that include root, so
`#include <srt/srt.h>` keeps working. See [installation layouts](docs/building.md#installation-layouts)
for the optional legacy layout and migration guidance.

## Public API

Prefer the installed compatibility header:

```c
#include <srt/srt.h>
```

The flat `<srt.h>` include is also installed for source compatibility. Start
the process runtime before creating sockets and release it after all sockets
have closed:

```c
if (srt_startup() == SRT_ERROR) {
    /* inspect srt_getlasterror_str() */
}

SRTSOCKET socket = srt_create_socket();
/* Configure, bind/connect, and transfer data. */

(void)srt_close(socket);
(void)srt_cleanup();
```

Configure connection-stage options before `srt_bind`, `srt_listen`, or
`srt_connect`. Choose Message or Stream semantics, and use
`srt_sendmsg2`/`srt_recvmsg2` when you need message-control metadata.

Read the [Integration guide](docs/integration.md),
[public API compatibility](docs/api-compatibility.md), and
[socket-option reference](docs/socket-options.md) before porting an existing
application.

For a continuous MPEG-TS relay from UDP to SRT and back to UDP, start with the
[live UDP/SRT bridge demo](docs/udp-srt-bridge.md).

For runnable public-API examples, build the opt-in
[`srt_message_demo`, `srt_file_demo`, and `srt_group_demo`](examples/README.md),
or copy the
[standalone installed-package consumer](examples/installed-consumer/README.md)
to validate a downstream CMake integration.
The three networked demos use no private implementation headers. They show:

- Caller, Listener, and Rendezvous operation;
- Message and Stream I/O;
- Stream ID;
- nonblocking epoll usage;
- `srt_sendfile`/`srt_recvfile`;
- Broadcast and weighted Backup groups with a controlled member failover;
- AES-CTR or opt-in AES-GCM;
- packet-filter configuration;
- `srt_bistats`.

## Encryption and peer authentication

Every build includes compatible AES-CTR (default when encryption is configured),
authenticated AES-GCM (`SRTO_CRYPTOMODE`), ACP1, and pinned-key P-256 peer
authentication. Builds against OpenSSL 3.5 or newer also enable hybrid
post-quantum [PEERAUTH v2-KEM](docs/experimental-peerauth-v2.md) automatically
(`ROBOTWEAX_SRT_ENABLE_PQC=AUTO`).

New sockets default to `SRTO_CRYPTOMODE=0` (AUTO) with peer authentication off:
two default encrypted peers negotiate AES-CTR, and an AUTO listener can accept
an explicit AES-GCM caller. Configure `SRTO_PASSPHRASE`, `SRTO_PBKEYLEN`,
`SRTO_CRYPTOMODE`, or peer-authentication options before connecting or listening.
The installed header, CMake target, and `pkg-config` metadata define
`ENABLE_AEAD_API_PREVIEW` unconditionally for Haivision SRT source
compatibility. Do not mix headers or binaries from a 0.5.2 or earlier
minimal-profile build with this library.

See [Encryption and key rotation](docs/encryption.md),
[Peer authentication](docs/peer-authentication.md), and
[PEERAUTH v2-KEM](docs/experimental-peerauth-v2.md) for configuration,
negotiation, payload budgets, and supported combinations.

## Documentation

Start with the [documentation index](docs/README.md):

- [Getting started](docs/getting-started.md)
- [Building and installing](docs/building.md)
- [Integration guide](docs/integration.md)
- [Robotweax Transport integration skill](https://github.com/Robotweax/transport/blob/main/skills/robotweax-srt/SKILL.md) for coding agents
- [FFmpeg integration](docs/ffmpeg-integration.md)
- [GStreamer integration](docs/gstreamer-integration.md)
- [VLC integration](docs/vlc-integration.md)
- [OBS integration](docs/obs-integration.md)
- [OBS Windows integration](docs/obs-windows.md)
- [Testing](docs/testing.md)
- [Known limitations](docs/limitations.md)
- [File/Stream mode](docs/file-mode.md)
- [Reliable control-message profile](docs/control-profile.md)
- [Rendezvous](docs/rendezvous.md)
- [Connection groups](docs/connection-groups.md)
- [MPEG-TS PID filtering and FEC](docs/packet-filter.md)
- [Live timing](docs/live-timing.md)
- [Statistics](docs/statistics.md)
- [Logging](docs/logging.md)

## Platform scope

The supported build matrix covers current Linux, macOS, and Windows toolchains.
Network behavior is designed to be portable, but some native socket options
are platform-specific. For example, interface binding is Linux-only and
explicit IPv6 traffic-class setting is unavailable through Winsock. The
library returns a defined unsupported-operation error rather than reporting a
setting that was not applied.

Application owners remain responsible for topology, reconnection policy,
credential handling, operating-system tuning, and production qualification on
their own networks and workloads.

## Contributing and security

Bug reports and focused changes are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report
security issues through the process in [SECURITY.md](SECURITY.md), not a public
issue.

Third-party attributions are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
Robotweax Transport is distributed under the terms in [LICENSE](LICENSE).

Development builds include the
[experimental ACP1 prototype](docs/experimental-acp1.md) for authenticated
runtime controls by default. It requires socket opt-in on both peers
and is outside the supported security and interoperability profiles.

Haivision created, open-sourced, and maintains the SRT protocol. SRT is a registered trademark of Haivision Systems Inc. [SRT Alliance trademark terms](https://srtalliance.org/membership-terms/).
