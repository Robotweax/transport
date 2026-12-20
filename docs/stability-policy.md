# Stability policy

**Status: draft. This policy takes effect with Robotweax Transport 1.0.0.**
Until then the pre-1.0 rule in [Limitations](limitations.md#version-and-abi-boundaries)
applies: do not assume binary compatibility across minor ABI lines.

This page says what an application can rely on across releases, what it
cannot, and how each promise is enforced.

## Version axes

Three numbers are independent and are never derived from one another:

| Axis | Meaning |
| --- | --- |
| Project release | `MAJOR.MINOR.PATCH` of Robotweax Transport |
| Shared-library ABI version | the `SOVERSION` of `librobotweax-srt` |
| Compatible public API | the Haivision SRT release the C API follows, reported by `srt_getversion()` |

From 1.0.0 the shared-library ABI version is the project major version. Every
1.x release therefore loads in place of any earlier 1.x release.

## What is stable

The stable surface is what an installed package gives a C or C++ application:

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
| Patch (`1.2.3` to `1.2.4`) | fix defects; change behavior only where the old behavior contradicted a documented contract | add, remove or change anything in the stable surface |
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
| [Peer authentication](peer-authentication.md), P-256 | handshake record `0x7f16`, authenticated key messages `0x7f03` and `0x7f04` | format version 1, suite 1 |
| [Session authentication](session-authentication.md) | handshake record `0x7f10` | version 2 |
| [Group path identifiers](group-path-identifiers.md) | handshake record `0x7f11` | the only format |
| [Standby RTT](standby-rtt-foundation.md) | handshake record `0x7f12`, control subtype `0x7f12` | version 1 |
| [Implementation identity](implementation-identity.md) | handshake record `0x7f13` | format version 1 |
| [Reliable control profile](control-profile.md) | `SRTT_CONTROL` transport type | the only format |

AES-GCM is not in the table because it is not a Robotweax format. It follows
the Haivision wire profile pinned in the [AES-GCM contract](aes-gcm-contract.md),
and that contract is the promise: the pinned profile does not change within
1.x.

The rules that keep this promise:

- **A listed format is frozen.** No 1.x release changes the bytes, the
  transcript or the key derivation of a listed format, or stops accepting it.
- **A change is a new format beside the old one.** It gets a new version
  number or a new record type, and the application selects it with a new
  option or option value. The 1.0 format stays available, and stays the
  default, until the next major release.
- **There is no silent fallback.** These extensions do not negotiate between
  versions: an endpoint that receives a version it was not configured for
  fails setup. That does not change. Running a newer format needs both ends
  configured for it.
- **Record types are never reused,** as [Reserved values](#reserved-values)
  says for every other value.

The promise covers two endpoints with matching configuration. It does not
make a feature work with a release that predates it, and it does not cover
[experimental features](#experimental-features), including the ACP1 versions
3 to 6 of the session authentication record.

The security exception applies here too. A fix for a vulnerability in a listed
format may end interoperability with releases that have the vulnerability; the
release notes then name the last compatible release.

The record types above are private-use values that Robotweax selected. They
are not a registered allocation. If a later Haivision SRT release assigns one
of them a different meaning, Robotweax keeps its own meaning for 1.x peers and
documents the conflict.

## What is not stable

- **C++ interfaces.** The headers under `include/robotweax/srt` are not
  installed. Source-tree C++ symbols are not a binary interface, even where a
  static library exposes them.
- **Test hooks.** Anything compiled only with
  `-DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON`.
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
when set to its former non-default value, rather than being ignored.

## Experimental features

A feature is experimental when its page says so. Today these are:

- [PEERAUTH v2-KEM](experimental-peerauth-v2.md), with ACP1 v2 and the session
  key exporter
- [ACP1](experimental-acp1.md)
- [compiled controllers](experimental-controllers.md)
- [compiled packet filters](experimental-filters.md)
- [hybrid control](experimental-hybrid-control.md)
- [null packet deletion](null-packet-deletion.md)
- [multicast groups](connection-groups.md), `ROBOTWEAX_SRT_GTYPE_MULTICAST`
- [mobile builds](mobile-building.md)

Experimental features are outside the promises above:

- **They may change in a minor release.** This includes wire formats, socket
  option semantics, structure contents and defaults. Two releases that both
  contain an experimental feature are not promised to interoperate with it.
- **Being compiled in does not make a feature stable.** PEERAUTH v2-KEM is
  built by default when OpenSSL 3.5 or later is found, and remains
  experimental.
- **They stay off until the application asks.** An experimental feature never
  changes the behavior of a socket that did not set its option.
- **Their names and values are still reserved.** A socket option, constant or
  wire extension type used by an experimental feature is never given a
  different meaning, even after the feature is removed.
- **Every change is listed** in `CHANGELOG.md` under the release that makes
  it.

A feature stops being experimental when a release note says so. From that
release it is covered by the promises above.

## Reserved values

- **Socket options.** Values from `0x01000000` are Robotweax extensions and
  carry the `SRTO_ROBOTWEAX_` prefix. Values below follow Haivision SRT.
- **Reject reasons.** Values below `SRT_REJ_E_SIZE` follow Haivision SRT.
  Values from `SRT_REJ_E_SIZE` up to 999 are reserved for Robotweax library
  reasons; today these are `ROBOTWEAX_SRT_REJ_SIGNER_FAILED` (64) and
  `ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT` (65). Values from `SRT_REJC_PREDEFINED`
  (1000) keep their SRT meaning. `srt_getrejectreason()` can return a value in
  the reserved range; `srt_rejectreason_str()` and `srt_rejectreason_msg[]`
  both have text for every such value.
- **Error codes.** `ROBOTWEAX_SRT_E*` codes are Robotweax extensions to
  `SRT_ERRNO`.

A reserved value that is no longer used is never reassigned.

## Deprecation

Something in the stable surface is removed only in a major release, and only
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
| A newer library loads in place of an older one | `tests/verify_v050_abi_dropin.py` |
| Values and layouts in the installed headers | `tests/test_srt_header.c` and the static assertions in `tests/test_srt_compat.cpp` |
| Scope of the compatible API | `compat/srt-1.5.7-api.json` |
| The pinned AES-GCM wire profile | `compat/robotweax-0.2-aead.json` and `compat/robotweax-0.2-aead-fixtures.json` |
| Listed Robotweax wire formats do not change | known-answer vectors in the test suite where a format has them; no test yet runs two releases against each other |

A promise on this page without a check in this table rests on review alone.
