#!/usr/bin/env bash
# Build, install and qualify the RPM packages inside a Fedora or Enterprise
# Linux (AlmaLinux, Rocky, RHEL) container. The %{?dist} tag keeps binary
# versions distinct per distribution release.
set -euo pipefail
echo "8d70797824bd81e1a2bbd4c6a6dbb3d848ec952107169993f44d20460939307a  /source.tar.gz" | sha256sum --check -

. /etc/os-release
if [[ "$ID" != fedora ]]; then
  # Haivision's srt-devel, used for the coexistence check, comes from EPEL.
  dnf install -y epel-release
fi
dnf install -y rpm-build cmake gcc-c++ openssl-devel pkgconf-pkg-config cpio
mkdir -p /build/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} /out
cp /source.tar.gz /build/rpmbuild/SOURCES/fdc6715eb6fd4dab72270f6f66959ffffe71c529.tar.gz
rpmbuild --define '_topdir /build/rpmbuild' -bs /work/packaging/fedora/robotweax-srt.spec
test "$(rpm -qp --qf '%{LICENSE}' /build/rpmbuild/SRPMS/*.src.rpm)" = MIT
mkdir -p /build/source-reextract
cd /build/source-reextract
rpm2cpio /build/rpmbuild/SRPMS/*.src.rpm | cpio -id
cmp fdc6715eb6fd4dab72270f6f66959ffffe71c529.tar.gz /source.tar.gz
cp /build/rpmbuild/SRPMS/*.src.rpm /out/
rpmbuild --define '_topdir /build/rpmbuild' -bb /work/packaging/fedora/robotweax-srt.spec
cp /build/rpmbuild/RPMS/*/*.rpm /out/

# Install from RPMS/, which never contains the source RPM.
dnf install -y /build/rpmbuild/RPMS/*/robotweax-srt-1.0.2-1*.rpm /build/rpmbuild/RPMS/*/robotweax-srt-devel-1.0.2-1*.rpm
pkg_version=$(pkg-config --modversion robotweax-srt)
test "$pkg_version" = 1.0.2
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
