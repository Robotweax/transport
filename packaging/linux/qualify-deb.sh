#!/usr/bin/env bash
# Build, install and qualify the Debian-format packages inside a Debian or
# Ubuntu container. SOURCE_PACKAGE=1 also builds and lints the unsigned source
# upload; CI does that once, on the primary Ubuntu target.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "0e10a8bf479ef1c7b9ea64491f61262035f89cab01ba127783ed42dca61d49f1  /source.tar.gz" | sha256sum --check -

# Distribution mirrors (Raspbian in particular) drop connections now and then.
echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80robotweax-retries
apt-get update
apt-get install -y --no-install-recommends build-essential cmake debhelper dpkg-dev lintian libssl-dev pkgconf
mkdir -p /build /out
cd /build
cp /source.tar.gz robotweax-srt_0.5.2.orig.tar.gz
tar -xf /source.tar.gz
mv transport-0b8b60e12790be13a0065166e0e1c3eb26e15a38 robotweax-srt-0.5.2
cp -R /work/packaging/debian robotweax-srt-0.5.2/debian
cd robotweax-srt-0.5.2

if [[ "${SOURCE_PACKAGE:-0}" == 1 ]]; then
  dpkg-buildpackage -S -us -uc
  cd /build
  dpkg-source -x robotweax-srt_0.5.2-1.dsc /build/source-reextract
  cmp robotweax-srt_0.5.2.orig.tar.gz /source.tar.gz
  lintian --tag-display-limit 0 robotweax-srt_0.5.2-1.dsc
  cp /build/*.dsc /build/*_source.changes /build/*_source.buildinfo /build/*.debian.tar.xz /build/*.orig.tar.gz /out/
  cd robotweax-srt-0.5.2
fi

# Each distribution release gets its own binary version, so packages built for
# different releases never share a version string. "~" sorts before the
# unsuffixed upload revision, which stays reserved for the source package.
. /etc/os-release
if [[ "$ID" == raspbian ]]; then
  # Raspbian defaults to ARMv6, where std::atomic_bool is not always lock-free;
  # the library requires it (src/compat/process_state.cpp). Build for ARMv7, so
  # these packages support Raspberry Pi 2 and newer, not Pi 1 or Pi Zero (v1).
  export DEB_CFLAGS_APPEND="-march=armv7-a+fp" DEB_CXXFLAGS_APPEND="-march=armv7-a+fp"
fi
binary_version="0.5.2-1~${ID}${VERSION_ID}"
maintainer=$(sed -n 's/^ -- \(.*>\)  .*/\1/p' debian/changelog | head -n 1)
{
  printf 'robotweax-srt (%s) %s; urgency=medium\n\n' "$binary_version" "${VERSION_CODENAME:-unstable}"
  printf '  * Binary build for %s.\n\n' "$PRETTY_NAME"
  printf ' -- %s  %s\n\n' "$maintainer" "$(date -R)"
  cat debian/changelog
} > debian/changelog.new
mv debian/changelog.new debian/changelog
dpkg-buildpackage -b -us -uc
cp /build/*.deb /out/

runtime_deb=(/build/librobotweax-srt0.5_"${binary_version}"_*.deb)
dev_deb=(/build/librobotweax-srt-dev_"${binary_version}"_*.deb)
dpkg-deb --ctrl-tarfile "${runtime_deb[0]}" | tar -xOf - ./shlibs > /build/robotweax-shlibs
grep -Eq '^librobotweax-srt 0[.]5 librobotweax-srt0[.]5([[:space:]]|$)' /build/robotweax-shlibs

apt-get install -y "${runtime_deb[0]}" "${dev_deb[0]}"
pkg_version=$(pkg-config --modversion robotweax-srt)
test "$pkg_version" = 0.5.2
expect_pqc=OFF
if [[ "$ID" == ubuntu ]]; then
  if dpkg --compare-versions "${VERSION_ID:-0}" ge 26.04; then expect_pqc=ON; fi
elif [[ "$ID" == debian || "$ID" == raspbian ]]; then
  if [[ -z "${VERSION_ID:-}" ]] || dpkg --compare-versions "$VERSION_ID" ge 13; then expect_pqc=ON; fi
fi
pkg_cflags=$(pkg-config --cflags robotweax-srt)
if dpkg --compare-versions "$pkg_version" ge 1.0.0 && [[ "$expect_pqc" == ON ]]; then
  grep -Eq '(^|[[:space:]])-DROBOTWEAX_SRT_PQC([[:space:]]|$)' <<< "$pkg_cflags"
else
  ! grep -Eq '(^|[[:space:]])-DROBOTWEAX_SRT_PQC([[:space:]]|$)' <<< "$pkg_cflags"
fi
cmake -S /work/packaging/tests -B /build/standalone -DTEST_HAIVISION=OFF -DTEST_PQC="$expect_pqc" -DCMAKE_BUILD_TYPE=Release
cmake --build /build/standalone
ctest --test-dir /build/standalone --output-on-failure

apt-get install -y --no-install-recommends libsrt-openssl-dev
test -n "$(pkg-config --modversion srt)"
ctest --test-dir /build/standalone --output-on-failure
c++ /work/packaging/tests/haivision.cpp -o /build/haivision $(pkg-config --cflags --libs srt) -lssl -lcrypto
/build/haivision

dpkg -r librobotweax-srt-dev librobotweax-srt0.5
/build/haivision
test -n "$(pkg-config --modversion srt)"
