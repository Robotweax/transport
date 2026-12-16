# Linux validation for the published v0.4.0 and v0.5.0 tags

Validated each tag in a fresh Ubuntu 26.04.1 arm64 container with external networking disabled. Both source builds used the toolchain recorded in the [v0.4.0 preparation run](validation-linux-0.4.0.md#input-and-artifact-identities). The local image was `sha256:0c42a67fa274af212e36b679dd8e2f8cdde99270913ab7f42153f86c7a93228d`, with glibc 2.43, GCC 15.2.0, CMake 4.2.3, Ninja 1.13.2, Python 3.14.4, and OpenSSL 3.5.5 (`3.5.5-1ubuntu3.7`). The released source and the published runtime and development DEBs were tested in separate containers. The [compatibility matrix](compatibility-matrix.csv) lists the observed peer sessions.

| Release | Annotated tag object | Source commit | ELF SONAME |
| --- | --- | --- | --- |
| v0.4.0 | `75ee75e46a04f77bc96a4a7e2329629305468d3e` | `31c0293bb99a0a25e6ff5ee3a71ed259913b56ab` | `librobotweax-srt.so.0.4` |
| v0.5.0 | `db5946ae0b240d0d3af7718c72e70fef6ac8b7e0` | `7a28a3907029e8032f53400458412099c30da7e8` | `librobotweax-srt.so.0.5` |

## Results

- Each tag passed 24 clear Live A/V smoke sessions. Stock Haivision v1.5.7, packaged GStreamer 1.28.2, and the pinned FFmpeg raw-data adapter each passed eight sessions. The peer builds and their hashes are listed in the [preparation validation](validation-linux-0.4.0.md#input-and-artifact-identities). Each peer exercised all four role/direction combinations twice, with endpoint shutdown and port reuse between sessions. The helper verified both processes' loaded providers and matched 75 decoded video frames and 125 audio frames per session.
- Both tagged bridges passed the RTP loopback check at 1328 B with Don't-Fragment and at 1140 B, and rejected all four malformed fixture cases. Real-path PMTU and third-party linger tail delivery were outside this run.
- For each tag, an external CMake C consumer passed with both the source-built installation and the separate installed Ubuntu DEBs. Exact package-version selection, loaded SONAME, API 1.5.7, startup, and cleanup all passed. The Ubuntu packages also reported the expected product version through pkg-config.
- The OpenSSL source configure reported AEAD preview, ACP1, and PEERAUTH build flags OFF for v0.4.0 and ON for v0.5.0. These local runs exercised clear media. Use the tag's relevant job and documented peer profile for authentication evidence.
- For each release, the two DEBs matched its published `SHA256SUMS-packages`, and the published `tag-provenance.json` matched both the Git tag object and peeled commit.

| Artifact | v0.4.0 SHA-256 | v0.5.0 SHA-256 |
| --- | --- | --- |
| Source-built shared library | `8dde15e04eabac0099550b3c5d842f4aa2a17889005955c2d82bdfd480d7b2f3` | `ec49b6d1ae45a8b12799e2d0251b770afbdb009959da9e83ef53ee5a0fd07fb6` |
| Source-built UDP bridge | `6b450a34429737c43fdc690bffd156952f597c4e9a465954b49ccfd3665807e5` | `f6de799b5949b9e621ea9d5a015b5d936ba3da110feacdb982702273ffa57ac9` |
| Published Ubuntu 26.04 arm64 runtime DEB | `e596151d5971e4a302d376a58b9d35bfb7cf5a821fb201a4639caf202678277f` | `67744174d89ea4fb64c69c75aac766cf4ad38c6013aab38eca78e00e09c80bdc` |
| Published Ubuntu 26.04 arm64 development DEB | `5f1565c60b5019d9506970919015439c9af3b45889c0ab4c3785a64972eb35db` | `9bc8532dcae4041cf9ef02fde95f5e6184fb0959dfc42804889669b37c42ef54` |

Both tags shipped the same smoke helper SHA-256, `3933e0393876826bee23177a84fac9e1ea4e0affb9122ff08379486fa52abc4b`. [v0.4.0 downloads][release-040] · [v0.5.0 downloads][release-050]

## Reproduction

Archive each published tag into its own scratch `source/` directory and record its annotated object and peeled commit with `git rev-parse "v$version" "v$version^{}"`. Use the recorded Linux image with `--network none`. See the [toolchain rebuild instructions](validation-linux-0.4.0.md#reproduce-the-candidate-checks) for package drift when rebuilding the image.

From the scratch directory in the container, set `version` to `0.4.0` or `0.5.0` and `commit` to that tag's peeled commit.

```bash
export LC_ALL=C
abi=${version%.*}
cmake -S source -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PWD/install" -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl -DROBOTWEAX_SRT_BUILD_EXAMPLES=ON \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF \
  -DROBOTWEAX_SRT_BUILD_TOOLS=OFF
cmake --build build --parallel 7 --target robotweax_srt_udp_bridge
cmake --install build
lib="$PWD/build/librobotweax-srt.so.$abi"
readelf -d "$lib" | grep -F "Library soname: [librobotweax-srt.so.$abi]"
smoke() {
  local lane=$1 program=$2 peer_library=$3 peer_build=$4
  python3 source/skills/robotweax-srt/scripts/smoke_live.py \
    --bridge "$PWD/build/robotweax_srt_udp_bridge" --robotweax-library "$lib" \
    --robotweax-build "v$version:$commit:OpenSSL-3.5.5:shared" \
    --peer "$lane" --peer-bin "$program" --peer-library "$peer_library" \
    --peer-build "$peer_build" --decoder /usr/bin/ffmpeg --output "evidence/$lane"
}
hv=/lab/hv-install/lib/libsrt.so.1.5
smoke haivision /lab/hv-build/srt-live-transmit "$hv" 'Haivision v1.5.7 899348d8318eb9a3c5a5b6ec43c4a1114288773a OpenSSL'
smoke gstreamer /usr/bin/gst-launch-1.0 /usr/lib/aarch64-linux-gnu/libsrt-gnutls.so.1.5 'Ubuntu GStreamer 1.28.2; libsrt1.5-gnutls 1.5.4-3'
smoke ffmpeg /lab/ffmpeg-stock/ffmpeg "$hv" 'FFmpeg 3acec0a1af2dda0a0838689b8b8649e7deb080a0 raw data; Haivision v1.5.7 OpenSSL'
python3 source/examples/test_udp_bridge.py --demo build/robotweax_srt_udp_bridge --rtp-only
```

For the source-installed CMake check, use the release profile's exact `find_package` and imported target in a C project. From `<srt/srt.h>`, check `srt_getversion() == 0x010507`, then require success from `srt_startup()` and `srt_cleanup()`. Configure the consumer with `cmake -S consumer -B consumer-build -G Ninja -DCMAKE_PREFIX_PATH="$PWD/install"`. Build and run it, then use `ldd consumer-build/consumer` to verify the installed library path.

For the published-package check, download only the two matching Ubuntu 26.04 arm64 DEBs, `SHA256SUMS-packages`, and `tag-provenance.json` from the selected release. Compare the manifest tag object and commit with Git. In a separate fresh Ubuntu 26.04 arm64 container containing the build tools, run the following from the directory containing the verified release files, then build the same consumer with the system package.

```bash
grep 'ubuntu26\.04_arm64\.deb' SHA256SUMS-packages | sha256sum -c
dpkg -i ./*ubuntu26.04_arm64.deb
pkg-config --modversion robotweax-srt
```

Configure the external consumer with `cmake -S consumer -B deb-consumer -G Ninja`, build and run it, and verify that `ldd deb-consumer/consumer` resolves the expected SONAME under `/usr/lib/aarch64-linux-gnu/`.

[release-040]: https://github.com/Robotweax/transport/releases/tag/v0.4.0
[release-050]: https://github.com/Robotweax/transport/releases/tag/v0.5.0
