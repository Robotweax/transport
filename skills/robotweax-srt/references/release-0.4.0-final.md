# Robotweax Transport v0.4.0 integration profile

The published v0.4.0 tag points to `31c0293bb99a0a25e6ff5ee3a71ed259913b56ab`. The library uses ABI **0.4** and reports SRT API **1.5.7**. Rebuild applications and dependencies against the v0.4.0 SDK. The product is named Robotweax Transport. Published integration identifiers include `robotweax-srt`, `librobotweax-srt`, and the `RobotweaxSRT` CMake package. Verify the archive or installed artifact and the provider actually loaded by the application. [Release and artifacts][release] · [Migration notes][notes] · [Provider verification](integration.md#provider-verification)

```cmake
find_package(RobotweaxSRT 0.4.0 EXACT CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE RobotweaxSRT::srt)
```

- **Nonblocking connect and epoll.** Watch `SRT_EPOLL_OUT | SRT_EPOLL_ERR` and confirm `SRTS_CONNECTED`. OUT can also indicate a failure. The connect callback reports asynchronous setup failures and established breaks. Success and local-close cancellation have no callback. Use each output array's returned count for `srt_epoll_wait`. A subscribed closed socket can report its terminal error once. [Tagged migration notes][notes]
- **Finite Live and payload handling.** Check the configured payload limits and receive-buffer size. Linger-enabled Live TSBPD senders allow time for peer playout after the final ACK, within the linger deadline. Test the final media at the actual receiver. For RTP-over-SRT, account for RTP headers and qualify Don't-Fragment and path MTU for the deployed path separately from a loopback check. [Tagged migration notes][notes] · [RTP guide][rtp]
- **Encrypted gosrt 0.11.0.** The tagged one-way Live harness exercises both Caller/Listener assignments and media directions. In default AES-128-CTR key mode without rotation, a Robotweax receiver with `SRTO_SENDER=0` defers its directional KMREQ until it sends. Check the tagged encryption guide for cases where the Robotweax endpoint also sends. The explicit shared-key mode gives up directional key and IV separation. [Tagged harness][gosrt-source] · [Tagged encryption guide][crypto]

The eight ecosystem jobs and the gosrt job passed on the [final-tag CI run][ci]. The matching-commit [release integrations run][ecosystem] also passed its eight ecosystem jobs. The [compatibility matrix](compatibility-matrix.csv) links the final-tag jobs and confines their results to their recipes. Linux VLC covered video. Identify customer-installed binaries and their actual providers separately. [Tagged application boundaries][compat] · [Local Linux evidence](validation-linux-final-tags.md)

## Experimental options

AG1 authenticated Backup, pinned-key peer authentication, ACP1, hybrid control, and UDP segmentation remain experimental in this release. Use the exact build gates and compatible peers described in the tagged docs. The [v0.4.0 preparation profile](release-0.4.0.md) covers a separate earlier commit and includes its own Linux evidence. [Tagged release boundaries][notes]

[release]: https://github.com/Robotweax/transport/releases/tag/v0.4.0
[notes]: https://github.com/Robotweax/transport/blob/v0.4.0/docs/release-notes-0.4.0.md
[rtp]: https://github.com/Robotweax/transport/blob/v0.4.0/docs/rtp-over-srt.md
[gosrt-source]: https://github.com/Robotweax/transport/blob/v0.4.0/interop/run_gosrt_interop.py
[crypto]: https://github.com/Robotweax/transport/blob/v0.4.0/docs/encryption.md
[compat]: https://github.com/Robotweax/transport/blob/v0.4.0/docs/compatibility.md
[ci]: https://github.com/Robotweax/transport/actions/runs/48387468450
[ecosystem]: https://github.com/Robotweax/transport/actions/runs/48369646048
