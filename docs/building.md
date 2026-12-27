# Building and installing

Robotweax Transport uses CMake and builds as a C++20 library. This guide covers
development builds, lean installation builds, static and shared linkage, and
package consumption.

## Installation layouts

The default `ROBOTWEAX_SRT_INSTALL_LAYOUT=namespaced` installs public headers
under `include/robotweax-srt` and names the library `robotweax-srt`. CMake's
`RobotweaxSRT::srt` and `robotweax-srt.pc` supply the correct include root and
library. Application includes such as `<srt/srt.h>` remain unchanged.

For old integrations that require the original paths, configure
`-DROBOTWEAX_SRT_INSTALL_LAYOUT=legacy`. In that layout, headers use `include`,
and the library is named `srt`. Use a separate prefix if Haivision is
installed. Invalid layout values are rejected. Both layouts support static and shared builds.

The optional `ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT=ON` still provides
`srt.pc`, referencing the selected library name. It conflicts with Haivision's
`srt.pc` and is therefore OFF by default even with the namespaced layout.
No `libsrt` alias or symlink is created in the default layout.

To migrate, rebuild applications using the package metadata. Update hard-coded
`-lsrt` to `-lrobotweax-srt` and include paths to the new root, or select legacy.
Changing layout does not remove files from an earlier installation. Use a clean
prefix or remove only files owned by that prior installation. Existing binaries
requiring the old library name must retain that library or be rebuilt.

This permits separate applications to use separate providers on one system.
It does not guarantee both providers can safely coexist in one process. Their
public `srt_*` symbols remain identical. No symbol renaming is introduced.

## Requirements

| Dependency | Requirement |
| --- | --- |
| CMake | 3.20 or newer |
| C++ compiler | C++20 support |
| OpenSSL | 3.0 or newer, Crypto component |
| Threads | Platform thread library |
| Python | 3.10 or newer when tests are enabled |

Linux, macOS, and Windows are covered by the project build matrix. Install the
OpenSSL development package for your platform and ensure its architecture
matches the compiler and generator.

On Windows the library links `winmm` in addition to `ws2_32` and holds the
timer period at one millisecond (`timeBeginPeriod(1)`) while its runtime
scheduler exists, from the first socket to `srt_cleanup`. At the default
period of 15.6 ms every sleep and timed wait is rounded up to it, which
limits a paced sender to about 65 to 85 packets per second. Since Windows 10
version 2004 the request affects only the calling process. Earlier versions
apply the finest period any process requested to the whole system, with
higher power use. MSVC static builds record the `winmm` dependency in the
library. Other static consumers add `-lwinmm` (the pkg-config file lists it).
Configure with `-DROBOTWEAX_SRT_WINDOWS_TIMER_PERIOD=OFF` to leave the timer
period to the application. The library then neither requests it nor links
`winmm`, and its pacing follows whatever period is in effect.

## Important CMake options

For unqualified mobile cross-build experiments, see
[Experimental Android and iOS builds](mobile-building.md).

| Option | Default | Purpose |
| --- | --- | --- |
| `BUILD_SHARED_LIBS` | `OFF` | Build a shared rather than static library |
| `ROBOTWEAX_SRT_BUILD_TESTS` | `ON` | Build and register tests |
| `ROBOTWEAX_SRT_BUILD_BENCHMARKS` | Static: `ON`; shared: `OFF` | Build native microbenchmarks |
| `ROBOTWEAX_SRT_BUILD_FUZZERS` | `OFF` | Build libFuzzer targets |
| `ROBOTWEAX_SRT_BUILD_TOOLS` | Static: `ON`; shared: `OFF` | Build protocol development tools |
| `ROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER` | `ON` | Include the [MPEG-TS Service Filter](packet-filter.md#build-and-activation). Each socket starts with filtering disabled. |
| `ROBOTWEAX_SRT_BUILD_EXAMPLES` | `OFF` | Build public API demonstration applications |
| `ROBOTWEAX_SRT_WARNINGS_AS_ERRORS` | `ON` | Treat library warnings as errors |
| `ROBOTWEAX_SRT_INSTALL_DOCS` | `ON` | Install guides, examples and compatibility manifests under `share/doc/robotweax_srt`. With `OFF`, only `LICENSE`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` and `THIRD_PARTY.md` remain there. |
| `ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT` | `OFF` | Install opt-in `srt.pc` metadata for shared-library consumers such as FFmpeg |
| `ROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH` | `AUTO` | `AUTO` adds a relative library search path for custom prefixes. `ON` includes system prefixes. `OFF` disables the addition. Explicit `CMAKE_INSTALL_RPATH` values and CMake skip flags take precedence. |
| `ROBOTWEAX_SRT_WINDOWS_TIMER_PERIOD` | `ON` | Windows only: hold a one millisecond timer period while sockets exist |
| `ROBOTWEAX_SRT_ENABLE_PQC` | `AUTO` | Build [post-quantum PEERAUTH v2-KEM, ACP1 v2, and session key exporter](experimental-peerauth-v2.md) (`AUTO` enables when OpenSSL >= 3.5 with ML-KEM/HKDF-SHA384 is available, `ON` requires it, `OFF` disables it; runtime opt-in via `SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE`, default `OFF`) |
| `ROBOTWEAX_SRT_ENABLE_TEST_HOOKS` | `OFF` | Compile test-only fault-injection hooks into `librobotweax-srt` (`SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS` and `SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY` in the internal `src/compat/test_hook_options.hpp`, plus library reject codes `< 1000` in `srt_setrejectreason`). **Must remain `OFF` in all release and packaged builds.** |

Native benchmarks and protocol tools use source-level C++ implementation
interfaces. A shared-library build therefore requires those two options to be
off. Build them in a separate static development tree when needed.

AES-GCM (`SRTO_CRYPTOMODE` / `SRT_REJ_CRYPTO`), [ACP1 authenticated runtime
controls](experimental-acp1.md), and [pinned-key P-256 peer
authentication](peer-authentication.md) are compiled into every
build (both `openssl` and Windows `bcrypt`). They remain runtime opt-in and
off by default on new sockets, so default wire output is unchanged.
`ENABLE_AEAD_API_PREVIEW` remains unconditionally exported by `<srt/srt.h>`,
CMake, and `pkg-config` for Haivision SRT source compatibility. Passing `=OFF`
for the removed `ENABLE_AEAD_API_PREVIEW`,
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1`, or
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH` options fails at configure time.

Public examples are independently opt-in, use only the installed C API, and
can link to static or shared builds. They are not installed by default. See
the [examples guide](../examples/README.md).

## Development build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Use `Release` for representative timing or throughput measurements. Debug and
sanitizer builds intentionally change scheduling and performance.

## Lean static build

```sh
cmake -S . -B build-static \
  -DCMAKE_BUILD_TYPE=Release \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build build-static --parallel
```

Static consumers must resolve Robotweax Transport's transitive platform and OpenSSL
requirements. Prefer the exported CMake package or `pkg-config --static`
instead of assembling linker flags manually. A static C application also
needs the C++ runtime. Compile C sources with the C compiler, then link the
objects with the matching C++ compiler driver as shown below.

## Shared-library build

```sh
cmake -S . -B build-shared \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_BUILD_TESTS=ON \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build build-shared --parallel
ctest --test-dir build-shared --output-on-failure
```

Robotweax Transport 1.0.1 uses shared-library ABI line 1 (`SOVERSION=1`).
Rebuild applications and dependencies when upgrading from pre-1.0 ABI line 0.5
to ABI line 1. Future 1.x releases maintain binary drop-in compatibility on ABI
line 1 under the [stability policy](stability-policy.md). The shared artifact
exports the supported public C ABI. Source-tree C++ implementation symbols are
not a stable binary interface.

### Runtime library search path (RUNPATH / RPATH)

When `BUILD_SHARED_LIBS=ON` on Unix platforms, `ROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH=AUTO`
(the default) embeds a relative search path into the installed shared library
for non-system install prefixes:

- **Linux / ELF:** `DT_RUNPATH` set to `$ORIGIN`, so sibling shared dependencies
  placed in the same `lib/` directory as `librobotweax-srt.so.1` resolve
  without setting `LD_LIBRARY_PATH`.
- **macOS:** `LC_RPATH` set to `@loader_path` alongside the `@rpath` install name.
- **System and distribution packages:** installing to `/usr` (Debian, Ubuntu,
  Fedora, AlmaLinux, RHEL) or `/usr/local` on FreeBSD, setting
  `-DCMAKE_SKIP_RPATH=ON` / `-DCMAKE_SKIP_INSTALL_RPATH=ON`, or passing an
  explicit `-DCMAKE_INSTALL_RPATH=...` (including an empty value) leaves the library's
  RPATH untouched so distribution linters (`lintian`, `check-rpaths`, `stage-qa`)
  remain satisfied. Pass `-DROBOTWEAX_SRT_INSTALL_RELATIVE_RPATH=ON` or `OFF` to
  override `AUTO`.

Consumers that link an executable via `pkg-config --libs robotweax-srt` against
a non-system install prefix should pass `-Wl,-rpath,<prefix>/lib` (or
`-Wl,-rpath,'$ORIGIN/../lib'` for relocatable bundles) if they want the
executable itself to locate `librobotweax-srt` without `LD_LIBRARY_PATH`.

### Clock behavior

All live connection timers, schedulers, handshakes, TSBPD clocks, and internal
wait primitives use the operating system's monotonic clock (`CLOCK_MONOTONIC`
on Linux/FreeBSD, relative Darwin waits on macOS/iOS, relative native waits on
Windows). Wall-clock jumps (`CLOCK_REALTIME` / `std::chrono::system_clock`)
affect only log timestamp prefixes (disable with `SRT_LOGF_DISABLE_TIME`) and
do not break established connections.

## AES-GCM build

New sockets use AUTO (`SRTO_CRYPTOMODE=0`). With encryption configured,
two AUTO peers use CTR. An AUTO listener can negotiate GCM with a caller
that selects mode `2`. AES-GCM is compiled into every build, so no build
option is needed.

```sh
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

`ENABLE_AEAD_API_PREVIEW` is the historical macro name retained for source
compatibility with Haivision SRT. The public header defines it
unconditionally, the installed CMake target propagates the compile
definition, and the generated pkg-config metadata publishes it in `Cflags`.

Use matching headers, compile definitions, and libraries across the entire
consumer graph. Do not mix headers or binaries from a 0.5.2 or earlier
minimal-profile (`ENABLE_AEAD_API_PREVIEW=OFF`) build with this binary
interface.

## Install

```sh
cmake --install build-static --prefix "$PWD/stage"
```

The installation contains:

- the `robotweax-srt` library artifact (or `srt` when configured with
  `ROBOTWEAX_SRT_INSTALL_LAYOUT=legacy`);
- public headers under the selected include directory;
- `RobotweaxTransportConfig.cmake` for the `srt` component;
- `RobotweaxSRTConfig.cmake` and the shared export `RobotweaxSRTTargets.cmake`;
- `robotweax-srt.pc`;
- opt-in `srt.pc` compatibility metadata when enabled;
- release documentation and the ABI manifest.

Keep `LICENSE` (including the copyright and full MIT terms) and
`THIRD_PARTY.md` with redistributed packages. The downloadable CI bundle
`robotweax-interop-tools` also includes both files at the archive root. It
contains selected Robotweax test programs, not a supported SDK installation.
Haivision reference libraries and programs are excluded.

Use `DESTDIR` with the normal CMake install command when packaging for a system
root. Avoid moving only the library without its matching headers and package
metadata.

## Consume with CMake

```cmake
cmake_minimum_required(VERSION 3.20)
project(example LANGUAGES C CXX)

find_package(RobotweaxTransport CONFIG REQUIRED COMPONENTS srt)

add_executable(example main.cpp)
target_link_libraries(example PRIVATE RobotweaxTransport::srt)
```

The `RobotweaxTransport` package defaults to `srt`, currently its only component.
The new name requires an installation built with this change. For installations
such as 1.0.0 and 1.0.1, the original package and target remain supported.

```cmake
find_package(RobotweaxSRT 1.0 CONFIG REQUIRED)
target_link_libraries(example PRIVATE RobotweaxSRT::srt)
```

With `add_subdirectory`, either name aliases the same build target.
With installed packages, either lookup provides both names through one SRT
import. Link just one name. The library filename, headers, pkg-config metadata
and runtime dependencies are unchanged.

Configure the consumer with a custom prefix:

```sh
cmake -S consumer -B consumer-build \
  -DCMAKE_PREFIX_PATH="$PWD/stage"
cmake --build consumer-build --parallel
```

The complete, CI-tested version of this pattern is the
[installed package consumer](../examples/installed-consumer/README.md). It is
also shipped below the installed documentation directory so an integrator can
build it without access to the Robotweax Transport source tree.

The package version policy is `SameMajorVersion` compatibility from 1.0.0: any
later 1.x release satisfies a `1.0` requirement and maintains binary drop-in
compatibility on ABI line 1. See the [stability policy](stability-policy.md).

## Consume with pkg-config

On POSIX systems, select the installed package's actual pkg-config directory.
For a **shared-library installation**, a C application can compile and link
with the C compiler:

```sh
export PKG_CONFIG_PATH="$PWD/stage/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
cc -std=c11 app.c $(pkg-config --cflags --libs robotweax-srt) -o app
```

For a **static-library installation**, use the C driver with the full
static dependency list:

```sh
cc -std=c11 $(pkg-config --cflags robotweax-srt) -c app.c -o app.o
cc app.o $(pkg-config --static --libs robotweax-srt) -o app
```

`--static` supplies private dependencies, including the C++ runtime for
GCC- and Clang-compatible toolchains. Use a static-only installation to
select the archive. The C and C++ drivers must target the same architecture.
Custom toolchains can set `ROBOTWEAX_SRT_PKGCONFIG_CXX_LIBS` to the exact
runtime linker flags, including any needed runtime library search paths.

Both recipes require the installed library's runtime dependencies to be
discoverable when executing `app`. Shared installations also require the
Robotweax library itself on the platform's loader search path.

Installation library directories can be `lib`, `lib64`, or a platform-specific
value. Derive `PKG_CONFIG_PATH` from the actual install tree rather than
assuming `lib`.

## Multi-config generators

Visual Studio, Xcode, and Ninja Multi-Config select their configuration at
build and test time:

```sh
cmake -S . -B build
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
cmake --install build --config Release --prefix "$PWD/stage"
```

Do not rely on `CMAKE_BUILD_TYPE` with a multi-config generator.

## OpenSSL discovery

If CMake finds the wrong OpenSSL installation, start from a fresh build tree
and provide the normal CMake discovery hints for your environment, such as
`OPENSSL_ROOT_DIR` or `CMAKE_PREFIX_PATH`. Mixing headers and libraries from
different OpenSSL installations can produce configure, link, or runtime
failures.

## Avoid stale build caches

CMake caches compilers, dependency locations, feature flags, and linkage mode.
Do not reuse one directory after changing any of these dimensions:

- generator or compiler toolchain;
- target architecture;
- static versus shared linkage;
- minimal versus GCM-enabled interface and new-socket defaults;
- OpenSSL installation;
- source checkout with incompatible generated state.

Create descriptive directories such as `build-debug`, `build-shared`, and
`build-gcm`. If a cached tree is suspect, remove that build directory and
configure a new one. Never delete source files to repair a CMake cache.

## Troubleshooting checklist

1. Confirm the compiler supports C++20.
2. Confirm CMake reports OpenSSL 3.x for the intended architecture.
3. Confirm Python 3.10 or newer is selected when tests are on.
4. Check that shared builds disable benchmarks and protocol tools.
5. Check that the consumer and library agree on the AES-GCM build flag.
6. Reconfigure in a clean build directory after changing toolchains or flags.
7. Run package-consumer tests before shipping an installation.

See [Testing](testing.md) and [Integration](integration.md) for the next steps.
See [FFmpeg integration](ffmpeg-integration.md) for the isolated shared-library
profile required by FFmpeg's conventional libsrt discovery.
See [OBS integration](obs-integration.md) to build OBS's native SRT output
and FFmpeg-backed media sources against the same isolated Robotweax provider.

## Removed Mbed TLS crypto backend

`-DROBOTWEAX_SRT_CRYPTO_BACKEND=mbedtls` was deprecated in `0.5.1` and removed
ahead of Mbed TLS 3.6 LTS end-of-life in March 2027. Passing `mbedtls` now fails
at CMake configure time with a migration diagnostic. Use the default `openssl`
backend or Windows x64 `bcrypt`. See [Cryptographic backends](crypto-backends.md)
for the removal rationale and supported backend matrix.
