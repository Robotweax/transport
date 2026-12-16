# Robotweax Transport v0.5.0 integration profile

The published v0.5.0 tag points to `7a28a3907029e8032f53400458412099c30da7e8`. Rebuild applications and dependencies against ABI **0.5**. The compatible SRT API is **1.5.7**. The C ABI adds 11 deferred group admission entry points. The existing C exports and layouts are preserved. The namespaced library and headers still install under `librobotweax-srt` and `include/robotweax-srt`. Verify the installed artifact and the provider loaded by the executable or plugin. [Release and artifacts][release] · [Migration notes][notes] · [Provider verification](integration.md#provider-verification)

```cmake
find_package(RobotweaxSRT 0.5.0 EXACT CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE RobotweaxSRT::srt)
```

## Authentication and compatibility

| Requirement | v0.5.0 decision |
| --- | --- |
| Standard mixed-vendor SRT | Start with the documented common profile for the exact peers. GCM capability and ACP1 are compiled in by default. Pinned-key peer authentication is also compiled in by default for OpenSSL and Windows BCrypt. The new socket defaults are `SRTO_CRYPTOMODE=AUTO`, `SRTO_ROBOTWEAX_ACP1_REQUIRED=false`, and `SRTO_ROBOTWEAX_PEERAUTH_POLICY=OFF`. Select and verify each required option explicitly. A minimal SRT 1.5.7 build can disable the AEAD API preview. [Release build defaults][notes] |
| Pinned-key P-256 peer authentication | Use the tagged peer contract with compatible Robotweax Caller/Listener peers, verify their trust configuration, and test required-policy rejection. The passwordless profile uses mandatory AES-GCM ACP1 controls. The tested BCrypt provider boundary is Windows x64. Mbed TLS does not implement P-256 peer authentication, and PEERAUTH Rendezvous is unsupported. [Peer authentication][peerauth] · [Windows BCrypt][bcrypt] |
| Authenticated connection groups | Use the public `GROUP_BOUND` profile for Broadcast or Backup with both endpoints on the matching profile. Qualify joining, rejecting a mismatched principal, deferred listener admission if used, and failover under the deployed policy. The tagged group guide describes the separate experimental AG1 profile. [Connection groups][groups] |
| ACP1 | Authenticated runtime controls require AES-GCM. Qualify the exact compatible peers and selected profile. The release's security review was performed by the project owner. An independent external audit is planned for a later release. [ACP1 contract][acp1] · [Release audit disclosure][notes] |

The eight ecosystem jobs and gosrt passed in [final-tag CI][ci]. These are the pinned application builds and scenarios in the [compatibility matrix](compatibility-matrix.csv). Linux VLC qualification covers video. The application jobs and the local clear Linux smoke cover their documented media profiles. Authentication qualification uses its own peer contracts and checks. [Tagged compatibility boundaries][compat] · [Local Linux evidence](validation-linux-final-tags.md)

For downloads, use the published manifests and check the target package or installer hash. The [tag Packaging run][packaging] recorded a Homebrew job failure. The local package check used the published Ubuntu arm64 DEBs. Verify the tap and the installed build separately when deploying through Homebrew. [Release downloads][release]

For post-tag behavior, see the [development boundary](development.md#post-v050-main-snapshot). The released source and package pin comes from the tag.

[release]: https://github.com/Robotweax/transport/releases/tag/v0.5.0
[notes]: https://github.com/Robotweax/transport/blob/v0.5.0/docs/release-notes-0.5.0.md
[peerauth]: https://github.com/Robotweax/transport/blob/v0.5.0/docs/peer-authentication.md
[bcrypt]: https://github.com/Robotweax/transport/blob/v0.5.0/docs/windows-bcrypt.md
[groups]: https://github.com/Robotweax/transport/blob/v0.5.0/docs/connection-groups.md
[acp1]: https://github.com/Robotweax/transport/blob/v0.5.0/docs/experimental-acp1.md
[compat]: https://github.com/Robotweax/transport/blob/v0.5.0/docs/compatibility.md
[ci]: https://github.com/Robotweax/transport/actions/runs/49668809549
[packaging]: https://github.com/Robotweax/transport/actions/runs/49668809505/job/152987162816
