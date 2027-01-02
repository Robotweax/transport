Name:           robotweax-srt
Version:        1.0.2
Release:        1%{?dist}
Summary:        Robotweax Transport library
License:        MIT
URL:            https://github.com/Robotweax/transport
Source0:        https://github.com/Robotweax/transport/archive/fdc6715eb6fd4dab72270f6f66959ffffe71c529.tar.gz
BuildRequires:  cmake
BuildRequires:  gcc-c++
BuildRequires:  openssl-devel >= 3.5
BuildRequires:  pkgconfig

%description
Robotweax Transport is an independent Secure Reliable Transport implementation.
Its library and metadata use names distinct from Haivision's SRT package.

%package devel
Summary:        Development files for Robotweax Transport
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       openssl-devel

%description devel
Headers, CMake target and pkg-config metadata for Robotweax Transport.
Consumers explicitly select this provider at build time.

%prep
%autosetup -n transport-fdc6715eb6fd4dab72270f6f66959ffffe71c529

%build
%cmake \
  -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_INSTALL_LAYOUT=namespaced \
  -DROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT=OFF \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF \
  -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF \
  -DROBOTWEAX_SRT_BUILD_EXAMPLES=OFF \
  -DROBOTWEAX_SRT_WARNINGS_AS_ERRORS=OFF \
  -DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl \
  -DROBOTWEAX_SRT_ENABLE_PQC=ON
%cmake_build

%install
%cmake_install

%files
%license LICENSE
%{_libdir}/librobotweax-srt.so.1*

%files devel
%{_includedir}/robotweax-srt/
%{_libdir}/librobotweax-srt.so
%{_libdir}/cmake/RobotweaxSRT/
%{_libdir}/pkgconfig/robotweax-srt.pc
%{_datadir}/doc/robotweax_srt/
%{_datadir}/robotweax_srt/abi/

%changelog
* Fri Jan 01 2027 Robotweax GmbH <srtpioneer@proton.me> - 1.0.2-1
- Update to 1.0.2 with bonded listener isolation

* Mon Dec 21 2026 Robotweax GmbH <srtpioneer@proton.me> - 1.0.1-1
- Package Robotweax Transport 1.0.1 from the frozen source commit preserving SONAME 1 and PQC enabled

* Sun Dec 20 2026 Robotweax GmbH <srtpioneer@proton.me> - 1.0.0-1
- Package Robotweax Transport 1.0.0 from the frozen source commit with SONAME 1 and PQC enabled

* Fri Dec 18 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.5.2-1
- Package Robotweax Transport 0.5.2 from the frozen source commit preserving SONAME 0.5

* Thu Dec 17 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.5.1-1
- Package Robotweax Transport 0.5.1 from the frozen source commit preserving SONAME 0.5

* Tue Dec 15 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.5.0-1
- Package Robotweax Transport 0.5.0 from the frozen source commit with SONAME 0.5 and default-ON security extensions

* Wed Dec 09 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.4.0-1
- Package Robotweax SRT 0.4.0 from the frozen source commit with SONAME 0.4

* Thu Dec 03 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.7-1
- Package Robotweax SRT 0.3.7 from the tagged commit

* Sun Nov 29 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.6-1
- Package sparse Live and listener fixes from the v0.3.6 commit

* Mon Nov 23 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.5-1
- Package mobile timer pacing and transport reliability changes from immutable source

* Fri Nov 20 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.4-1
- Package epoll wake, setup hardening and experimental profiles from immutable source

* Wed Nov 11 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.3-1
- Package hybrid multicast and transport hardening from immutable source

* Wed Nov 04 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.2-1
- Package multicast and recovery stabilization; preserve SONAME 0.3

* Fri Oct 23 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.1-1
- Package integrated 0.3.1 runtime/resource hardening with SONAME 0.3

* Wed Oct 14 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.3.0-1
- Package immutable 0.3.0 provider/admission candidate with SONAME 0.3

* Mon Oct 12 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.2.9-1
- Package immutable 0.2.9 Group recovery and observability candidate

* Thu Oct 08 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.2.8-1
- Package immutable 0.2.8 runtime, recovery and security candidate

* Fri Oct 02 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.2.7-1
- Package immutable 0.2.7 recovery and runtime hardening source

* Sat Sep 26 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.2.6-1
- Package immutable 0.2.6 performance optimization source

* Thu Sep 24 2026 Robotweax GmbH <srtpioneer@proton.me> - 0.2.5-1
- Package immutable 0.2.5 source with namespaced install layout
