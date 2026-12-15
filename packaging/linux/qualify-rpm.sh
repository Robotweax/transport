#!/usr/bin/env bash
# Build, install and qualify the RPM packages inside a Fedora or Enterprise
# Linux (AlmaLinux, Rocky, RHEL) container. The %{?dist} tag keeps binary
# versions distinct per distribution release.
set -euo pipefail
echo "3c0038a60e4d1369cc8de90b0376df5a21538885ab8abad9db341cc033550bd1  /source.tar.gz" | sha256sum --check -

. /etc/os-release
if [[ "$ID" != fedora ]]; then
  # Haivision's srt-devel, used for the coexistence check, comes from EPEL.
  dnf install -y epel-release
fi
dnf install -y rpm-build cmake gcc-c++ openssl-devel pkgconf-pkg-config cpio
mkdir -p /build/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} /out
cp /source.tar.gz /build/rpmbuild/SOURCES/7a28a3907029e8032f53400458412099c30da7e8.tar.gz
rpmbuild --define '_topdir /build/rpmbuild' -bs /work/packaging/fedora/robotweax-srt.spec
test "$(rpm -qp --qf '%{LICENSE}' /build/rpmbuild/SRPMS/*.src.rpm)" = MIT
mkdir -p /build/source-reextract
cd /build/source-reextract
rpm2cpio /build/rpmbuild/SRPMS/*.src.rpm | cpio -id
cmp 7a28a3907029e8032f53400458412099c30da7e8.tar.gz /source.tar.gz
cp /build/rpmbuild/SRPMS/*.src.rpm /out/
rpmbuild --define '_topdir /build/rpmbuild' -bb /work/packaging/fedora/robotweax-srt.spec
cp /build/rpmbuild/RPMS/*/*.rpm /out/

# Install from RPMS/, which never contains the source RPM.
dnf install -y /build/rpmbuild/RPMS/*/robotweax-srt-0.5.0-1*.rpm /build/rpmbuild/RPMS/*/robotweax-srt-devel-0.5.0-1*.rpm
test "$(pkg-config --modversion robotweax-srt)" = 0.5.0
cmake -S /work/packaging/tests -B /build/standalone -DTEST_HAIVISION=OFF -DCMAKE_BUILD_TYPE=Release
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
