# Stability policy

**Status: active from Robotweax Transport 1.0.0.**
Earlier pre-1.0 releases (`0.1` through `0.5`) did not promise binary
compatibility across minor ABI lines.

This page says what an application can rely on across releases, what it
cannot, and how each promise is enforced.

## Version axes

Three numbers serve different purposes:

| Axis | Meaning |
| --- | --- |
| Project release | `MAJOR.MINOR.PATCH` of Robotweax Transport |
| Shared-library ABI version | the `SOVERSION` of `librobotweax-srt` |
| Compatible public API | the Haivision SRT release the C API follows, reported by `srt_getversion()` |

From 1.0.0 the shared-library ABI version is the project major version. Every
1.x release therefore loads in place of any earlier 1.x release. The compatible
public API remains independent of both.

## What is stable

The stable interface is what an installed package gives a C or C++ application:

- **The installed C headers:** `srt/srt.h`, `srt/access_control.h`,
  `srt/logging_api.h`, `srt/version.h`, `robotweax_srt.h`, and the `srt.h`
  forwarding header.
- **The exported C symbols** listed in `cmake/public-symbols.txt`.
- **Names and numeric values** of every enumerator, macro, socket option,
  error code and reject reason those headers declare.
- **Layout of every structure** those headers declare, including the
  versioned `ROBOTWEAX_SRT_*_V1` structures.
- **Package names:** the `RobotweaxSRT::srt` CMake target, `robotweax-srt.pc`,
  and the namespaced install layout.
- **Wire behavior with SRT 1.5.7 peers** for the handshake, data, control and
  key-material formats listed in [Compatibility](compatibility.md).
- **Wire behavior between Robotweax releases** for the extensions listed under
  [Wire compatibility between releases](#wire-compatibility-between-releases).
- **Documented contracts.** Behavior a page under `docs/` states as a
  contract, such as the [AES-GCM contract](aes-gcm-contract.md).

## What each release may change

| Release | May | May not |
| --- | --- | --- |
| Patch (`1.2.3` to `1.2.4`) | fix defects; change behavior only where the old behavior contradicted a documented contract | add, remove or change anything in the stable interface |
| Minor (`1.2` to `1.3`) | add functions, socket options, constants and new versioned structures; deprecate | remove or rename anything; change a value or a structure layout; change the meaning of an existing option |
| Major (`1` to `2`) | remove what was deprecated; change layouts; change the shared-library ABI version | |

An application built against 1.x runs unchanged against any later 1.y. An
application built against 1.y may use additions that an earlier 1.x lacks.

Two exceptions apply to every release:

- **Security fixes.** A fix for a vulnerability may change behavior in a patch
  release, including behavior a contract described. The change is listed in
  `CHANGELOG.md` and, where it affects integrators, in
  [the security policy](../SECURITY.md).
- **Experimental features**, described below.

## Wire compatibility between releases

Some wire formats are Robotweax's own, so compatibility with SRT 1.5.7 says
nothing about them. For the extensions in this table, any two 1.x releases
interoperate when both ends are configured the same way:

| Extension | Wire record | Format |
| --- | --- | --- |
| [Peer authentication](peer-authentication.md), P-256 | handshake record `0x7f16`, ACP1 control subtype `0x7f05` (default `Flags & 0x01`), authenticated key messages `0x7f03` and `0x7f04` | format version 1, suite 1 |
| [Peer authentication, v2-KEM (PQC)](experimental-peerauth-v2.md) | handshake record `0x7f1a`, ACP1 v2 control subtype `0x7f05`, authenticated key messages `0x7f18` and `0x7f19` | suites `0x0002` (X25519 + ML-KEM-768) and `0x0003` (P-384 + ML-KEM-1024), envelope version 2 |
| [Session authentication](session-authentication.md) | handshake record `0x7f10`, authenticated key messages `0x7f03` and `0x7f04` | version 2 |
| [Group path identifiers](group-path-identifiers.md) | handshake record `0x7f11` | version 1 |
| [Standby RTT](standby-rtt-foundation.md) | handshake record `0x7f12`, control subtype `0x7f12` | version 1 |
| [Implementation identity](implementation-identity.md) | handshake record `0x7f13` | format version 1 |
| [Reliable control profile](control-profile.md) | HSv5 congestion extension (type 6) via `SRTT_CONTROL` | `control-v1` |
| [Sensor FEC profile](packet-filter.md#authenticated-sensor-samples) | HSv5 packet filter extension (type 7) via `SRTT_SENSOR` | `fec-sensor-v1` |

PEERAUTH v2-KEM (including ACP1 v2 and the `SRTO_ROBOTWEAX_EXPORTER` session
key exporter) is part of the stable 1.x interface from 1.0.0 for builds with
PQC enabled (`ROBOTWEAX_SRT_ENABLE_PQC=ON`, or `AUTO` on OpenSSL 3.5 or
later). Builds without PQC (`OFF`, OpenSSL 3.0–3.4, or Windows BCrypt) keep
the identical C ABI and answer `SRTO_ROBOTWEAX_PEERAUTH_V2_*` and
`SRTO_ROBOTWEAX_EXPORTER` with `SRT_EINVOP`.

AES-GCM is not in the table because it is not a Robotweax format. It follows
the Haivision wire profile pinned in the [AES-GCM contract](aes-gcm-contract.md),
and that contract is the promise. The pinned profile does not change within
1.x.

These rules keep this promise:

- **A listed format is frozen.** No 1.x release changes the bytes, the
  transcript or the key derivation of a listed format, or stops accepting it.
- **A change is a new format beside the old one.** It gets a new version
  number or a new record type, and the application selects it with a new
  option or option value. The 1.0 format stays available, and stays the
  default, until the next major release.
- **There is no silent fallback.** These extensions do not negotiate between
  versions. An endpoint that receives a version it was not configured for
  fails setup. That does not change. Running a newer format needs both ends
  configured for it.
- **Record types are never reused,** as [Reserved values](#reserved-values)
  says for every other value.

The promise covers two endpoints with matching configuration. It does not
make a feature work with a release that predates it, and it does not cover
[experimental features](#experimental-features), including standalone ACP1
(`SRTO_ROBOTWEAX_ACP1_REQUIRED`, versions 3 to 6 of the `0x7f10` session
authentication record) and private `GROUP_BOUND` peer-authentication flags
(`0x05`, `0x07`).

The security exception applies here too. A fix for a vulnerability in a listed
format may end interoperability with releases that have the vulnerability. The
release notes then name the last compatible release.

The `0x7f..` record types above are private-use values that Robotweax selected.
They are not a registered allocation. If a later Haivision SRT release assigns
one of them a different meaning, Robotweax keeps its own meaning for 1.x peers
and documents the conflict.

## What is not stable

- **C++ interfaces.** The headers under `include/robotweax/srt` are not
  installed. Source-tree C++ symbols are not a binary interface, even where a
  static library exposes them.
- **Test hooks.** Anything compiled only with
  `-DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON`.
- **Private test builds.** Anything enabled by
  `ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1` or
  `ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE` (including
  `include/robotweax/srt/private/ag1_live_member_v1.h` and `GROUP_BOUND`
  peer-authentication flags `0x05` and `0x07`).
- **Tools, examples and benchmarks,** including their command lines and
  output.
- **Log text.** Log levels and functional areas are part of the C API; the
  wording of messages is not.
- **Performance.** Measurements in these pages describe a release, not a
  guarantee.
- **Build internals.** CMake variables that [Building](building.md) does not
  list as options.

Build options that [Building](building.md) lists keep their names and meaning
within a major version. An option that is removed fails at configure time
when set to a value the build can no longer honor, rather than being silently
ignored.

## Experimental features

A feature is experimental when its page says so. For 1.0 these are:

- standalone [ACP1](experimental-acp1.md) (`SRTO_ROBOTWEAX_ACP1_REQUIRED`,
  versions 3 to 6 of `0x7f10`; not the `0x7f05` control protection built into
  P-256 and v2-KEM peer authentication)
- [compiled controllers](experimental-controllers.md)
- [compiled packet filters](experimental-filters.md)
- [hybrid control](experimental-hybrid-control.md)
- [null packet deletion](null-packet-deletion.md)
- [multicast groups](connection-groups.md), `ROBOTWEAX_SRT_GTYPE_MULTICAST`
- [UDP I/O batching and segmentation](udp-io-backends.md) (default-off Linux
  build options)
- [Win32 and ARM64 Windows BCrypt builds](windows-bcrypt.md) (Windows x64
  BCrypt is supported)
- [mobile builds](mobile-building.md) and experimental timer-pacing coalescing
  (`ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS`)

Experimental features are outside the promises above:

- **They may change in a minor release.** This includes wire formats, socket
  option semantics, structure contents and defaults. Two releases that both
  contain an experimental feature are not promised to interoperate with it.
- **Being compiled in does not make a feature stable.** Standalone ACP1
  (`SRTO_ROBOTWEAX_ACP1_REQUIRED`) is compiled into every standard build and
  remains experimental.
- **They stay off until the application asks.** An experimental feature never
  changes the behavior of a socket that did not set its option.
- **Their names and values are still reserved.** A socket option, constant or
  wire extension type used by an experimental feature is never given a
  different meaning, even after the feature is removed.
- **Every change is listed** in `CHANGELOG.md` under the release that makes
  it.

A feature stops being experimental when a release note says so. From that
release the promises above cover it.

## Reserved values

- **Socket options.** Values from `0x01000000` are Robotweax extensions and
  carry the `SRTO_ROBOTWEAX_` prefix. Values below follow Haivision SRT.
  Values `0x0100002f` and `0x01000030` are reserved for internal test hooks
  (`ROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON`), are absent from installed headers,
  are never reassigned, and return `SRT_EINVOP` in installed builds.
- **Reject reasons.** Values below `SRT_REJ_E_SIZE` follow Haivision SRT.
  Values from `SRT_REJ_E_SIZE` up to 999 are reserved for Robotweax library
  reasons. Today these are `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (64) and
  `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT` (65). Values from `SRT_REJC_PREDEFINED`
  (1000) keep their SRT meaning. `srt_getrejectreason()` can return a value in
  the reserved range. `srt_rejectreason_str()` and `srt_rejectreason_msg[]`
  both have text for every such value.
- **Error codes.** `ROBOTWEAX_SRT_E*` codes are Robotweax extensions to
  `SRT_ERRNO`.

A reserved value that is no longer used is never reassigned.

## Deprecation

Something in the stable interface is removed only in a major release, and only
after at least one minor release has marked it deprecated in its header
comment, in `CHANGELOG.md`, and in the release notes. A deprecated function
keeps working until it is removed.

## Compatible public API

The 1.x line follows the Haivision SRT 1.5.7 public C API, and
`srt_getversion()` reports 1.5.7. A minor release may follow a later Haivision
release only where that is additive for applications built against 1.5.7.
[`compat/srt-1.5.7-api.json`](../compat/srt-1.5.7-api.json) records the exact
scope and is authoritative where it differs from prose.

## How this is enforced

| Promise | Check |
| --- | --- |
| Exported symbols do not change within an ABI version | `cmake/abi/robotweax-srt-<version>.txt` and `tests/verify_shared_library_exports.py` |
| A newer library loads in place of an older one | `tests/verify_v050_abi_dropin.py` against 1.0.0 plus [T01 against 1.0.1](release-notes-1.1.0.md#reproduce-the-t01-baseline-check) |
| Values and layouts in the installed headers | `tests/test_srt_header.c` and the static assertions in `tests/test_srt_compat.cpp` |
| Scope of the compatible API | `compat/srt-1.5.7-api.json` |
| The pinned AES-GCM wire profile | `compat/robotweax-0.2-aead.json` and `compat/robotweax-0.2-aead-fixtures.json` |
| Listed Robotweax wire formats do not change | known-answer vectors in the test suite where a format has them (such as `tests/vectors/peerauth_v2_test_vectors.json` / `tests/test_peerauth_v2_kat.cpp`); no test yet runs two releases against each other |

A promise on this page without a check in this table depends on review alone.
