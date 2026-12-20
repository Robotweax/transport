#!/usr/bin/env bash
# Build, install and qualify the RPM packages inside a Fedora or Enterprise
# Linux (AlmaLinux, Rocky, RHEL) container. The %{?dist} tag keeps binary
# versions distinct per distribution release.
set -euo pipefail
echo "0e10a8bf479ef1c7b9ea64491f61262035f89cab01ba127783ed42dca61d49f1  /source.tar.gz" | sha256sum --check -

. /etc/os-release
if [[ "$ID" != fedora ]]; then
  # Haivision's srt-devel, used for the coexistence check, comes from EPEL.
  dnf install -y epel-release
fi
dnf install -y rpm-build cmake gcc-c++ openssl-devel pkgconf-pkg-config cpio
mkdir -p /build/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} /out
cp /source.tar.gz /build/rpmbuild/SOURCES/0b8b60e12790be13a0065166e0e1c3eb26e15a38.tar.gz
rpmbuild --define '_topdir /build/rpmbuild' -bs /work/packaging/fedora/robotweax-srt.spec
test "$(rpm -qp --qf '%{LICENSE}' /build/rpmbuild/SRPMS/*.src.rpm)" = MIT
mkdir -p /build/source-reextract
cd /build/source-reextract
rpm2cpio /build/rpmbuild/SRPMS/*.src.rpm | cpio -id
cmp 0b8b60e12790be13a0065166e0e1c3eb26e15a38.tar.gz /source.tar.gz
cp /build/rpmbuild/SRPMS/*.src.rpm /out/
rpmbuild --define '_topdir /build/rpmbuild' -bb /work/packaging/fedora/robotweax-srt.spec
cp /build/rpmbuild/RPMS/*/*.rpm /out/

# Install from RPMS/, which never contains the source RPM.
dnf install -y /build/rpmbuild/RPMS/*/robotweax-srt-0.5.2-1*.rpm /build/rpmbuild/RPMS/*/robotweax-srt-devel-0.5.2-1*.rpm
pkg_version=$(pkg-config --modversion robotweax-srt)
test "$pkg_version" = 0.5.2
pkg_cflags=$(pkg-config --cflags robotweax-srt)
if [[ "$pkg_version" != 0.* ]]; then
  grep -Eq '(^|[[:space:]])-DROBOTWEAX_SRT_PQC([[:space:]]|$)' <<< "$pkg_cflags"
else
  ! grep -Eq '(^|[[:space:]])-DROBOTWEAX_SRT_PQC([[:space:]]|$)' <<< "$pkg_cflags"
fi
cmake -S /work/packaging/tests -B /build/standalone -DTEST_HAIVISION=OFF -DTEST_PQC=ON -DCMAKE_BUILD_TYPE=Release
cmake --build /build/standalone
ctest --test-dir /build/standalone --output-on-failure

dnf install -y srt-devel
test -n "$(pkg-config --modversion srt)"
ctest --test-dir /build/standalone --output-on-failure
c++ /work/packaging/tests/haivision.cpp -o /build/haivision $(pkg-config --cflags --libs srt) -lssl -lcrypto
/build/haivision

dnf remove -y robotweax-srt-devel robotweax-srt
/build/haivision
test -n "$(pkg-config --modversion srt)"
