# Package manager recipes

## Transport 1.1 RC archive preflight

The development library reports `1.1.0`. Keep the stable recipes pinned to
the published version while preparing RC1. For an offline rehearsal,
place a separately reviewed `candidate.json` in a metadata directory.
Set `version` to `1.1.0-rc.1`, `tag` to `v1.1.0-rc.1`, `abi` to `1`,
`commit` to the frozen product SHA and `url` to
`https://github.com/Robotweax/transport/archive/<commit>.tar.gz`.
Use the approved archive's lowercase SHA-256 for `sha256`. Obtain the
expected revision independently of this file.

```sh
python3 packaging/select_source.py --directory "$PINS" --json \
  --candidate-archive "$ARCHIVE" --tag v1.1.0-rc.1 --tagged-commit "$PRODUCT_SHA"
```

Only explicit candidate checks read this pin. Replace it for each new
candidate. Normal selection continues to use numeric `source-*.json`
manifests. The offline check verifies local bytes against the pin.

### Read-only annotated tag check

After a separately authorized tag cut, obtain the annotated tag object SHA
from the approved cut record. Keep it independent of the live ref being
checked. Use the GitHub CLI with read access to Robotweax/transport.

```sh
python3 packaging/verify_candidate_tag.py --directory "$PINS" --archive "$ARCHIVE" \
  --tag v1.1.0-rc.1 --commit "$PRODUCT_SHA" --tag-object "$TAG_OBJECT_SHA"
```

The command repeats the archive preflight and checks the live ref before
and after reading the annotation. It requires the exact tag name and a
direct reference to the frozen product commit. Retain the JSON output
with the candidate evidence. Repeat the check before each handoff and
discard prior evidence if the pin changes.

### Isolated RC1 rehearsal

The manual [RC workflow](../.github/workflows/rc-packaging.yml) requires
a reviewed `packaging/candidate.json` on current `main`. Leave it absent
until the product and archive are frozen. Dispatch from company main with
the full product commit. Leave signing off and the tag object empty for a
pre-tag rehearsal. Use a new dispatch for any retry. The stable Windows
and packaging tag triggers exclude RC tags.

The workflow checks the archive against the Git export, including file
contents and executable bits. It stages a PQC-enabled Linux shared build.
The protected Windows rebuild creates OpenSSL and BCrypt installers,
portable archives and native ARM64 probes. Approve only the intended
product and recipe revisions. Review the Linux source record and the
Windows unsigned evidence from the same successful run. Artifacts expire
after seven days. Treat all artifacts from failed or superseded runs as
ineligible. GitHub Actions artifacts in this public repository can be
downloaded by readers. Keep confidential inputs out of this workflow.

Signing requires separate authorization after the annotated tag cut.
Supply the approved tag object and enable signing on a fresh dispatch.
Only the signing job requests OIDC, after a protected rebuild and native
ARM64 tests. Check the rebuild artifact IDs and provenance before approving
the second deployment. Verify the signed installer hashes against
`SHA256SUMS` and retain `provenance.json` with the run record. Portable
archives remain unsigned. The SDK keeps the numeric 1.1.0 installation
identity, so use disposable Windows hosts. Never promote these binaries
to stable channels. The workflow makes no GitHub release or package
registry upload.

Distribution-specific RC recipes and final T09 verification remain under
[#747](https://github.com/Robotweax/transport/issues/747).

## Version 1.0.2 source recipes

The recipes build Robotweax Transport 1.0.2 from frozen product commit
`fdc6715eb6fd4dab72270f6f66959ffffe71c529`. The [source manifest](source-1.0.2.json)
records the archive checksums and the intended release tag.

Tagged packaging runs use the active recipes on the default branch. The active
source manifest must name the release tag and pin its product commit before
package builds start. Merge the recipe and manifest update before pushing the
product tag so the tag can trigger qualification of that archived commit.

## Historical 0.3.0 publication

The 0.3.0 recipes selected immutable product commit `607d0034b7977f1e5003c98c42cc934bbdf9d431`, not the
moving checkout. The downloaded GitHub archive contains 643 regular files.
All contents and executable bits match Git. The archive SHA-256 is
`6c6d19458838248a6c95153e8907334e6c16826c041d4e204f57b73a1750cb5c`.

The [0.3.0 qualification record](qualification-0.3.0.md) and
[publication record](../docs/release-process-0.3.0.md#publication-record) record
the October 14 release and final tag checks. Signed OpenSSL/BCrypt Windows SDK
installers, checksums and tag provenance are available from
[v0.3.0](https://github.com/Robotweax/transport/releases/tag/v0.3.0).
The separate [0.3.0 Homebrew bottle publication](https://github.com/Robotweax/homebrew-tap/blob/8490b0b7d6eda295207b180fb2704de1878d8908/README.md)
was completed on 22 October 2026 for `arm64_sequoia`. The [published 0.2.9 record](qualification-0.2.9.md) and
older release records remain unchanged. No vcpkg registry, PPA or COPR is published.

## Package contract

- Use the distinct package name `robotweax-srt` and namespaced install layout.
  Do not overwrite Haivision headers, libraries, `srt.pc` or package entries.
- Export `RobotweaxSRT::srt` and `robotweax-srt.pc`. Public headers are below
  `include/robotweax-srt`. Consumers obtain include paths from package metadata.
- Use OpenSSL from the package manager. Starting in 0.5.0, package builds use
  the default CMake feature set (AES-GCM, ACP1, and P-256 peer authentication
  compiled in, all runtime opt-in and off by default on new sockets). BCrypt
  remains a Windows SDK opt-in. Do not bundle third-party application binaries.
- State `ROBOTWEAX_SRT_ENABLE_PQC` in every recipe. Never leave it to the
  `AUTO` probe, which follows whatever OpenSSL happens to be installed.
  Homebrew, vcpkg (`openssl >= 3.5.0`), and the Fedora/Enterprise Linux RPM
  recipe (`openssl-devel >= 3.5`, covering Fedora 44 and AlmaLinux 9/10) pin
  `ON`. The Debian/Ubuntu recipe pins `ON` on Debian/Raspbian 13+ and Ubuntu
  26.04+ and `OFF` on older OpenSSL 3.0 releases such as Ubuntu 24.04. The
  FreeBSD port pins `ON` on FreeBSD 15+ and `OFF` on FreeBSD 14. Only those
  OpenSSL 3.0 releases omit
  [PEERAUTH v2-KEM](../docs/experimental-peerauth-v2.md). Qualification
  scripts and package consumers assert the built package's PQC state directly.
- Preserve project version 1.0.2, ABI line 1 (`SOVERSION=1`) and compatible API
  1.5.7 as separate version axes. Download only the exact source revision with
  verified hashes.
- Installing this package does not redirect installed FFmpeg, GStreamer, VLC or
  OBS applications. Rebuild consumers with the selected provider.
  Filesystem coexistence does not guarantee two SRT providers in one process.
- Keep source recipes in this repository. Distribution repositories may carry
  reviewed copies of these recipes, version indexes and build artifacts. They
  must not carry an independently modified protocol implementation.

## Linux package prototypes

The [Debian and RPM recipes](linux/README.md) build DEB and RPM packages
from the pinned 1.0.2 source archive. Separate runtime and development
packages retain Robotweax-specific filenames and metadata. The Packaging
workflow builds and installs them on Ubuntu 26.04 and 24.04, Debian 13,
Fedora 44, AlmaLinux 9 and AlmaLinux 10, each on amd64 and arm64, plus Ubuntu
26.04 riscv64 and Raspberry Pi OS 32-bit (Raspbian 13, armhf, Pi 2 and newer)
under QEMU. It executes
installed consumers, checks coexistence with Haivision, and tests removal.
No PPA, COPR or signed package repository has been published.

## FreeBSD port prototype

The [FreeBSD port](freebsd/README.md) `net/robotweax-srt` builds a pkg(8)
package from the release tag. CI compares the extracted source against the
pinned commit and tests installation, coexistence with `www/srt` and removal
with `DOCS` on and off on FreeBSD 14.5 and 15.1 amd64. Only the packages with
documentation enter the release bundle.

## Homebrew recipe

`homebrew/robotweax-srt.rb` is the canonical shared-library recipe using Homebrew
OpenSSL. Install the reviewed copy from the public tap:

```sh
brew install robotweax/tap/robotweax-srt
```

Homebrew may ask you to trust this external formula. The published 0.3.0 bottle is
qualified for Apple Silicon macOS 15 (`arm64_sequoia`). Its downloaded bytes
match the native CI artifact and the published formula's SHA-256.
To evaluate a proposed recipe change in
a development tap, copy the formula to its `Formula/` directory, then run:

```sh
brew install --build-from-source YOUR_USER/YOUR_TAP/robotweax-srt
brew install --only-dependencies --include-test YOUR_USER/YOUR_TAP/robotweax-srt
brew test YOUR_USER/YOUR_TAP/robotweax-srt
brew audit --strict YOUR_USER/YOUR_TAP/robotweax-srt
```

The formula includes a C consumer using Robotweax-specific symbols and checks
that generic Haivision paths were not installed. Native Homebrew test-bot
qualified the 0.3.0 bottle, including installation from the created bottle.
Other bottle platforms require their own native checks. Historical source
installation on macOS 26 does not qualify a new bottle for that platform.

## vcpkg overlay

The initial overlay targets Windows MSVC, Linux and macOS with OpenSSL. The
supports expression is a build scope, not a completed platform qualification.
From this repository, using an installed vcpkg:

```sh
vcpkg install robotweax-srt --overlay-ports=packaging/vcpkg/ports --triplet=arm64-osx
```

Select the triplet for your platform. For manifest consumers, configure the
same overlay directory and add `robotweax-srt` to dependencies. Link through
`find_package(RobotweaxSRT CONFIG REQUIRED)` and `RobotweaxSRT::srt`. Static C
consumers need the C++ linker. Windows consumers must also match the triplet's
MSVC runtime: `x64-windows-static` uses `/MT` (`/MTd` for Debug), whereas
`x64-windows` uses `/MD` (`/MDd` for Debug). For the static triplet, set
`CMAKE_MSVC_RUNTIME_LIBRARY` to `MultiThreaded$<$<CONFIG:Debug>:Debug>` before
creating consumer targets. Selecting a triplet alone does not configure the
consumer's runtime. This overlay intentionally does not shadow the
existing `libsrt` port or rewrite other ports' dependencies.

## Acceptance before publishing a package

Test the actual manager installation in a clean environment, both alone and
alongside its Haivision package. Compile and run installed C/C++ consumers.
Check provider identity, pkg-config/CMake paths, license and runtime dependency
metadata. Test relocation where required, update and removal without damaging
the other provider. Static and dynamic vcpkg profiles need separate checks.
Distinguish native execution evidence from cross-compilation.

Package recipe changes need package-focused CI. Full architecture, coexistence
and upgrade matrices belong to release qualification. Routine packaging edits
do not require all OBS desktop builds.

## Automated qualification

`Packaging` (`.github/workflows/packaging.yml`) runs on pull requests when Linux,
Homebrew, or vcpkg recipes, consumer fixtures, or `packaging.yml` change, on
`v*` version tags, and on manual dispatch. It builds the pinned release archive
recorded in `packaging/source-*.json`, **not the current protocol source
checkout**. The normal source CI remains responsible for changes to the protocol
itself.

Homebrew runs a source installation, formula test and strict audit on macOS,
then C/C++ consumers first without and then with Haivision installed. The vcpkg matrix uses a pinned
vcpkg revision on Windows x64, Linux x64 and macOS arm64, with static and dynamic
triplets. Each triplet executes Release and Debug consumers first standalone,
then alongside Haivision, then from a moved installation prefix with the original
path absent. Both providers execute in separate processes. After removing
Robotweax, the workflow runs the Haivision consumer again. Consumer sources are
shared with the existing installed-package tests and must remain compatible with the
pinned recipe version, or the recipe and fixtures must move together.

Passing this workflow does not qualify an upgrade from an older package, binary
bottles, all OS versions, or official distribution admission. See
[0.2.5 qualification evidence](qualification-0.2.5.md) for historical results.
These results do not qualify the [0.3.0 release](qualification-0.3.0.md).

The vcpkg qualification can also run locally using a bootstrapped checkout of
the pinned vcpkg revision (a new work directory is required):

```sh
TRIPLET=arm64-osx python3 packaging/tests/qualify_vcpkg.py \
  --vcpkg-root /path/to/vcpkg --work-root /tmp/srt-qualification
```

Set `MSVC_RUNTIME` as described above when using `x64-windows-static`. The
script isolates installed packages below its work directory. Relocation covers
the complete vcpkg installation including dependencies. It does not claim that
an individual library can be copied without its dependencies, or that Homebrew
bottles are relocatable.

## Offline post-quantum release manifest signing

Maintainers can sign release artifact directories offline with
`tools/sign_release_manifest.py` (or end-to-end against a GitHub Draft release
with `tools/sign_github_release.py`). The scripts wrap OpenSSL `>= 3.5` to
produce a canonical SHA-256 manifest (`SHA256SUMS-all` on GitHub releases so the Windows
2-line `SHA256SUMS` asset remains untouched, or `SHA256SUMS` by default),
`SHA384SUMS`, a primary FIPS 204 `ML-DSA-87` detached signature
(`SHA384SUMS.mldsa87.sig`), a backup FIPS 205 `SLH-DSA-SHA2-256f` detached
signature (`SHA384SUMS.slhdsa256f.sig`), and `RELEASE_SIGNATURE_MANIFEST.json`.
Signatures bind the explicit domain header
`Robotweax Release Manifest Signature v1\n` ahead of `SHA384SUMS`.

The published public keys live in `keys/release-mldsa87.pub.pem` and
`keys/release-slhdsa256f.pub.pem`, with their PEM and SPKI DER SHA-256
fingerprints recorded in [SECURITY.md](../SECURITY.md) and
[keys/README.md](../keys/README.md). Private signing keys must remain
offline and must never be stored in GitHub Actions secrets or uploaded to CI
runners. `.github/workflows/verify-release-signatures.yml` audits the committed
public keys, runs ephemeral-key contract tests, and verifies PQC signatures on
published releases automatically. Published releases after `v0.5.1` require
a signature manifest. Use `--require-signed` to enforce the same rule for
drafts and earlier releases.

To sign locally without uploading, replace `--upload` below with
`--out-dir /path/to/empty-directory`. The directory retains the downloaded
assets and all generated manifests and signatures.

```sh
# 1. Maintainer: download a Draft release, verify every asset against the
#    protected CI build runs (--ci-run-id, repeatable) or expected checksum
#    manifests (--expected-checksums), verify tag provenance, sign offline,
#    verify against keys/*.pub.pem, and upload PQC files. The CI artifacts
#    behind --ci-run-id are kept for 90 days; after that, use
#    --expected-checksums.
python3 tools/sign_github_release.py sign \
  --tag v1.0.2 \
  --keys-dir /offline/release-keys \
  --ci-run-id <windows-sdk-run-id> \
  --ci-run-id <packaging-run-id> \
  --upload

# 2. Verify a published release directly via gh (or a local downloaded directory)
python3 tools/sign_github_release.py verify --tag v1.0.2 --require-signed

python3 tools/sign_release_manifest.py verify \
  --release-dir /path/to/downloaded-release-assets \
  --mldsa-pub keys/release-mldsa87.pub.pem \
  --slhdsa-pub keys/release-slhdsa256f.pub.pem
```
