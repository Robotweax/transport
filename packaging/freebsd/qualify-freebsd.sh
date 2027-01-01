#!/bin/sh
# Build the net/robotweax-srt port into a pkg(8) package on a FreeBSD host, then
# install it, run the Robotweax consumers, check coexistence with www/srt and
# test removal. Runs as root in a disposable VM.
#
# Usage: qualify-freebsd.sh WORK_TREE SOURCE_ARCHIVE OUTPUT_DIRECTORY [ON|OFF]
set -eu

work=$1
source_archive=$2
out=$3
ports_branch=${PORTS_BRANCH:-2026Q4}
docs=${4:-ON}
case "$docs" in
  ON) export OPTIONS_SET=DOCS ;;
  OFF) export OPTIONS_UNSET=DOCS ;;
  *) echo "Expected DOCS to be ON or OFF" >&2; exit 1 ;;
esac

test "$(sha256 -q "$source_archive")" = 8d70797824bd81e1a2bbd4c6a6dbb3d848ec952107169993f44d20460939307a

export ASSUME_ALWAYS_YES=yes
pkg install -y git-lite cmake-core ninja pkgconf portlint

# The port only needs the ports framework; dependencies come from binary
# packages above. A sparse clone keeps the checkout small.
rm -rf /usr/ports
git clone --quiet --depth 1 --filter=blob:none --sparse --branch "$ports_branch" \
  https://github.com/freebsd/freebsd-ports.git /usr/ports
git -C /usr/ports sparse-checkout set Mk Keywords Templates
mkdir -p /usr/ports/net /usr/ports/distfiles
cp -R "$work/packaging/freebsd/net/robotweax-srt" /usr/ports/net/robotweax-srt
# portlint -C requires the port files to be tracked, as in a ports commit.
git -C /usr/ports add --sparse net/robotweax-srt

cd /usr/ports/net/robotweax-srt
# What ports reviewers run first; FATAL findings fail the job.
portlint -AC

# The port fetches the commit archive from GitHub itself (distinfo pins it).
# Compare file contents and Git executable modes with the pinned commit archive.
make BATCH=yes checksum extract
mkdir -p /tmp/pinned-source
tar -xf "$source_archive" -C /tmp/pinned-source
git -c core.fileMode=true diff --no-index --no-ext-diff -- "$(make -V WRKSRC)" /tmp/pinned-source/*
make BATCH=yes stage stage-qa check-plist package
cache="$(make -V BUILD_WRKSRC)/CMakeCache.txt"
case "$docs" in
  ON) grep -Ei '^ROBOTWEAX_SRT_INSTALL_DOCS:BOOL=(true|on|1)$' "$cache" ;;
  OFF) grep -Ei '^ROBOTWEAX_SRT_INSTALL_DOCS:BOOL=(false|off|0)$' "$cache" ;;
esac

# Without /usr/ports/packages, "make package" leaves the file in work/pkg.
package=$(make -V WRKDIR_PKGFILE)
if [ "$docs" = ON ]; then
  mkdir -p "$out"
  abi=$(pkg config ABI | tr ':' '\n' | sed -n '2p;3p' | paste -sd- -)
  cp "$package" "$out/robotweax-srt-1.0.2-freebsd$abi.pkg"
fi

pkg add "$package"
docdir=$(make -V DOCSDIR)
for file in CHANGELOG.md CONTRIBUTING.md LICENSE README.md SECURITY.md THIRD_PARTY.md; do
  test -s "$docdir/$file"
done
if [ "$docs" = ON ]; then
  test -s "$docdir/compat/srt-1.5.7-api.json"
  test -s "$docdir/docs/building.md"
  test -s "$docdir/examples/installed-consumer/main.cpp"
else
  for dir in compat docs examples; do
    test ! -e "$docdir/$dir"
  done
fi
echo "DOCS=$docs installed files under $docdir: $(find "$docdir" -type f | wc -l)"
pkg_version=$(pkg-config --modversion robotweax-srt)
test "$pkg_version" = 1.0.2
test "$(pkg-config --variable=libdir robotweax-srt)" -ef /usr/local/lib
osversion=$(uname -U)
expect_pqc=OFF
if [ "$osversion" -ge 1500000 ]; then
  expect_pqc=ON
fi
pkg_cflags=$(pkg-config --cflags robotweax-srt)
case "$pkg_version:$expect_pqc" in
  0.*:*|*:OFF)
    if printf '%s\n' "$pkg_cflags" | grep -Eq '(^|[[:space:]])-DROBOTWEAX_SRT_PQC([[:space:]]|$)'; then
      echo "Unexpected ROBOTWEAX_SRT_PQC in pkg-config flags for $pkg_version ($expect_pqc)" >&2
      exit 1
    fi
    ;;
  *:ON)
    printf '%s\n' "$pkg_cflags" | grep -Eq '(^|[[:space:]])-DROBOTWEAX_SRT_PQC([[:space:]]|$)'
    ;;
esac
cmake -S "$work/packaging/tests" -B /tmp/standalone -DTEST_HAIVISION=OFF -DTEST_PQC="$expect_pqc" -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/standalone
ctest --test-dir /tmp/standalone --output-on-failure

pkg install -y srt
test -n "$(pkg-config --modversion srt)"
ctest --test-dir /tmp/standalone --output-on-failure
c++ "$work/packaging/tests/haivision.cpp" -o /tmp/haivision $(pkg-config --cflags --libs srt) -lssl -lcrypto -pthread
/tmp/haivision

pkg delete -y robotweax-srt
/tmp/haivision
test -n "$(pkg-config --modversion srt)"
test ! -e /usr/local/libdata/pkgconfig/robotweax-srt.pc
test ! -e "$docdir"
