# RTP over SRT (Live Message carriage and external dual-path merge)

This document defines the tested carriage profile for transporting RFC 2250 §2
RTP/MPEG-TS datagrams over Robotweax Transport's existing Live Message API without
SRT wire-protocol extensions. It summarizes verified interoperability boundaries
against pinned Haivision SRT `v1.5.7` and outlines the bounded external
dual-path merge pattern.

**Qualification baselines:**

- **Initial qualification (7 December 2026):** Robotweax Transport `v0.3.7`
  (`9b5d629dd3da6e08508aa8f2cbe460c5e1fc1e69`), development `main`
  (`fd404edfbd7b6ecd201d7575ed31259c938ad9db`), and unmodified Haivision SRT
  `v1.5.7` (`899348d8318eb9a3c5a5b6ec43c4a1114288773a`).
- **`v0.5.0` re-verification (16 December 2026):** Robotweax Transport `v0.5.0`
  (`7a28a3907029e8032f53400458412099c30da7e8`, ABI `0.5`, tested with
  `ENABLE_AEAD_API_PREVIEW=ON`, `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON`,
  and `ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON`) against
  unmodified Haivision SRT `v1.5.7` (`899348d8318eb9a3c5a5b6ec43c4a1114288773a`):
  `402` single-leg macOS loopback runs (`120/120` clean single-leg transfers
  with `40/40` FFmpeg H.264/AAC decodes, `24/24` reconnects, zero regressions),
  `72/72` Linux `aarch64` Docker dual-path runs (`7/7` FFmpeg decodes, `0`
  backward PCR, including bidirectional `v0.5.0 ↔ v1.5.7` interop), `3/3` live
  `PMTU=1350` `SRTO_ROBOTWEAX_DONTFRAG` probes, and `4/4` loopback
  `robotweax_srt_udp_bridge` RTP + P-256 Peer Authentication (AES-GCM + ACP1)
  + DF checks (`1,328 B` and `1,140 B`, `passwordless`, `hybrid-psk`, 16-bit
  sequence rollover, and untrusted-key rejection).

- **`v0.5.2` gateway integration (19 December 2026) and `1.0.0` updates:** Added
  the public-API `robotweax_srt_rtp_gateway` example (`examples/srt_rtp_gateway.cpp`,
  `examples/rtp_merge_engine.hpp`) with a default `90 kHz` RTP-timestamp
  playout/dejitter clock (`--playout-mode rtp-ts`), P-256 Peer Authentication
  (AES-GCM + ACP1), dual-stack IPv4/IPv6, per-leg option overrides, and
  `v0.5.2` wire-budget / transport telemetry (`SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP`,
  `SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY`). Initial `v0.5.2` verification covered
  merge/clock unit tests and loopback + IPv6 + PeerAuth/ACP1 + single-bad-leg
  resilience CTests on both default and (then-available) minimal `AEAD=OFF`
  builds, plus standalone compilation and bidirectional cleartext/AES-CTR
  loopback interop against unmodified Haivision SRT `v1.5.7`. In `1.0.0`,
  AES-GCM, ACP1, and P-256 PeerAuth are unconditionally compiled in,
  `--reanchor confirm` recovers from same-SSRC sequence-base restarts in both
  `merge` and `failover` modes, and post-quantum hybrid PEERAUTH v2-KEM
  (`v2-x25519-mlkem768`, `v2-p384-mlkem1024`) is supported on builds with
  `ROBOTWEAX_SRT_ENABLE_PQC=ON` (OpenSSL `>= 3.5`).

All single-leg and dual-path Gate A/B Docker tests to date used unencrypted,
non-FEC, constant-bitrate H.264/AAC MPEG-TS (`20 Mbit/s` CBR, `90 kHz` RTP
clock, `PT=33`) over single-host loopback (macOS) and single-host `1,500`-byte
MTU Docker routed bridges (Linux `aarch64`). Encrypted full-matrix Docker Gate
B and multi-host WAN qualification are tracked separately and are not claimed
below until executed.

This document does **not** claim:

- SMPTE ST 2022-7 compliance or third-party vendor gateway interoperability;
- physical WAN path diversity from single-host container tests;
- coverage for RTCP, SRTP, RTP header extensions/padding/CSRC, dynamic session
  signalling, FEC, jumbo `SRTO_MSS > 1500`, dynamic congestion-controlled load
  sharing, or encrypted full-matrix Docker Gate B / multi-host WAN runs
  (encryption and P-256 Peer Authentication coverage is currently loopback
  verification); or
- an independent third-party cryptographic audit of `1.0.x` Peer
  Authentication (P-256 or v2-KEM) or AES-GCM (security reviews to date were
  performed by the project owner; an independent external audit is planned).

## 1. Single-leg carriage contract

Carry one complete RTP datagram (RTP header plus payload, without outer
IP/UDP headers) in one SRT Live Message using `srt_sendmsg2` and
`srt_recvmsg2`. Do not rewrite RTP headers, strip padding, repacketize TS
packets, or split a single RTP datagram across multiple SRT messages.

Required socket configuration on **both** sender and receiver (order matters):

```c
int transtype = SRTT_LIVE;
bool msgapi = true;
int payload_size = 1328; /* 7 TS packets (1316 B) + 12 B RTP; or 1140 for 6 TS */
int mss = 1500;
int npd = ROBOTWEAX_SRT_EXTENSION_OFF;

srt_setsockflag(sock, SRTO_TRANSTYPE, &transtype, sizeof(transtype));
srt_setsockflag(sock, SRTO_MESSAGEAPI, &msgapi, sizeof(msgapi));
srt_setsockflag(sock, SRTO_MSS, &mss, sizeof(mss));
/* MUST be set AFTER SRTO_TRANSTYPE, which resets SRTO_PAYLOADSIZE to 1316. */
srt_setsockflag(sock, SRTO_PAYLOADSIZE, &payload_size, sizeof(payload_size));
/* Keep null-packet deletion OFF for RTP-encapsulated payloads. */
srt_setsockflag(sock, SRTO_ROBOTWEAX_NPD_POLICY, &npd, sizeof(npd));
```

Additional receiver requirement:

- Pass a receive buffer of at least `1,456` bytes (or the full configured
  maximum message size, for example `2,048` bytes) to `srt_recvmsg2`. Never
  pass a `1,316`-byte buffer when a peer might transmit `1,328`-byte RTP
  datagrams. See the Haivision silent-truncation boundary below.
- `SRTO_PAYLOADSIZE` is **not** negotiated during the SRT handshake. Both ends
  must be provisioned with explicit matching sizes. Never rely on
  `SRTO_PAYLOADSIZE=0`.
- Keep `SRTO_ROBOTWEAX_NPD_POLICY` set to `OFF` (its default). NPD targets
  raw aligned 188-byte MPEG-TS and reduces the `SRTO_PAYLOADSIZE` ceiling by
  one byte when enabled.
- Treat `SRT_MSGCTRL.srctime` as a process-local monotonic clock. It is not a
  wall-clock timestamp and must not be compared directly against packet capture
  timestamps or RTP media timestamps.
- If the sender runs in SRT Listener mode and interoperates with a
  Haivision `v1.5.7` Caller, allow a short post-`srt_accept()` settle delay
  (for example `25 ms`) before transmitting single-packet or non-continuous
  bursts. See §3.

## 2. Size trap and MTU / overhead accounting

Seven 188-byte MPEG-TS packets equal `1,316` bytes **before** RTP, exactly
the stock SRT Live default (`SRT_LIVE_DEF_PLSIZE`). Adding a minimal 12-byte
RTP header makes the SRT message `1,328` bytes, which exceeds the default by
12 bytes.

Header overheads for Live DATA packets (no AES-GCM tag, no FEC header):

- **IPv4:** `20 B` IPv4 + `8 B` UDP + `16 B` SRT DATA = `44 B`
- **IPv6:** `40 B` IPv6 + `8 B` UDP + `16 B` SRT DATA = `64 B`

| Profile | TS pkts | RTP payload (B) | IPv4 packet (B) | IPv6 packet (B) | Fits 1,500 B MTU | Fits 1,350 B tunnel | Fits 1,280 B IPv6 min |
| --- | :---: | ---: | ---: | ---: | :---: | :---: | :---: |
| 7 TS raw (control) | 7 | 1,316 | 1,360 | 1,380 | Yes | No | No |
| **7 TS + 12 B RTP** | **7** | **1,328** | **1,372** | **1,392** | **Yes** | **No** | **No** |
| **6 TS + 12 B RTP** | **6** | **1,140** | **1,184** | **1,204** | **Yes** | **Yes** | **Yes (+76 B)** |
| IPv4 Live max (`MSS=1500`) | — | 1,456 | 1,500 | — | Yes | No | — |
| IPv6 Live max (`MSS=1500`) | — | 1,436 | — | 1,500 | Yes | No | No |

If a path carries tunnel/PPPoE/IPsec overhead, traverses a `1,280`-byte IPv6
minimum MTU link, or uses RTP CSRC lists / header extensions, reduce
packetization (for example, `6 TS = 1,140 B` RTP) rather than assuming
`1,328 B` fits unfragmented.

`v0.5.0` builds the AEAD API preview and ACP1 by default. P-256 peer
authentication defaults to ON on OpenSSL and Windows BCrypt builds. These
features require runtime opt-in. The default
[peer authentication](peer-authentication.md) profile uses AES-GCM for DATA
and ACP1 for runtime controls. Explicit `HYBRID_PSK` compatibility with
`v0.4.0` omits ACP1 but still uses AES-GCM for DATA.

At `MSS=1500`, unencrypted Live payload ceilings remain `1,456 B` (IPv4)
and `1,436 B` (IPv6). AES-GCM adds a `16 B` authentication tag to each DATA
packet. With this tag, `7 TS + RTP` (`1,328 B`) expands to `1,388 B` IPv4 /
`1,408 B` IPv6 (still fits a `1,500 B` MTU), and `6 TS + RTP` (`1,140 B`)
expands to `1,200 B` IPv4 / `1,220 B` IPv6 (still fits the `1,280 B` IPv6
minimum MTU with `+60 B` margin).

### Path MTU and IPv4 fragmentation

By default on Linux, neither Robotweax Transport (with default
`SRTO_ROBOTWEAX_DONTFRAG = 0`) nor Haivision `v1.5.7` sets `IP_PMTUDISC_DO`
(`Don't Fragment` forced). Over a routed `1,350`-byte egress hop, sending
`1,328`-byte RTP (`1,372`-byte IPv4) triggered one ICMP Fragmentation Needed
(`MTU=1350`) message. After that, Linux's default `IP_PMTUDISC_WANT` silently
fragmented every subsequent SRT packet into two IPv4 fragments (`DF=0`) with
zero SRT API error (`1,500 → 3,000` frames in `v0.3.7`; `374/400` sender/receiver
fragments on a `200`-packet probe in `v0.5.0`). The `1,140`-byte (6-TS) profile
passed the same hop with zero fragmentation (`max_ip=1,184 B`, `DF=1`).

An accepted `SRTO_PAYLOADSIZE` socket option only enforces the local API limit.
It does not verify path MTU. To fail visibly instead of fragmenting silently,
verify the path with captures or enable the opt-in Don't-Fragment socket option
(`SRTO_ROBOTWEAX_DONTFRAG = 1`, `PRE_BIND`, default `0`) and monitor
`SRTO_ROBOTWEAX_PMTU_STATS` (`ROBOTWEAX_SRT_PMTU_STATS_V1`). That option counts
datagrams refused with `EMSGSIZE` / `WSAEMSGSIZE` (dropped as lost without
breaking the connection) alongside `dontfrag_active`, `last_refused_bytes`, and
`last_system_error`. On `v0.5.0` over the same `PMTU=1350` hop, enabling
`SRTO_ROBOTWEAX_DONTFRAG = 1` eliminated all IPv4 fragments on `1,328 B`
(`0/0` fragments, `dontfrag_active=1`, `oversize_send_drops=199`, session kept
connected) while `1,140 B` (6-TS) delivered `200/200` packets with `0` drops
and `0` fragments. See [Socket options](socket-options.md) and
[Statistics](statistics.md).

## 3. Verified interoperability boundaries (`v0.5.0` ↔ Haivision `v1.5.7`)

Single-leg transfers passed across all four provider pairings (`rw→rw`,
`rw→hv`, `hv→rw`, `hv→hv`) and both caller/listener orientations with explicit
equal `SRTO_PAYLOADSIZE`. Applications must account for the following boundary
behaviors, which were verified across `v0.3.7` and `v0.5.0` (noting where
`v0.5.0` aligned with Haivision `v1.5.7`):

| Boundary | Robotweax Transport | Haivision SRT `v1.5.7` | Operational guidance |
| --- | --- | --- | --- |
| `1,328 B` sent to default `1,316 B` RX with `1,316 B` buffer | **Truncates** to `1,316 B`, consumes packet, and returns `1316` with no API error (matching `v1.5.7` when buffer `>=` local `SRTO_PAYLOADSIZE`; Live socket and group buffers `<` the selected receiver's `SRTO_PAYLOADSIZE` fail unconsumed with `SRT_EINVALMSGAPI`) | **Silently truncates** to `1,316 B`, consumes packet, returns `1316` with no API error (logs `copied only 1316/1328 bytes`) | Always set explicit `SRTO_PAYLOADSIZE` on both peers and pass `>=1,456 B` RX buffers |
| `SRTO_PAYLOADSIZE = 0` (single IPv4 Live socket, `MSS=1500`, no encryption or FEC) | `0` pre-connect; `1,456 B` when connected (matches `v1.5.7`; `v0.3.7` returned `1,316 B`) | `0` pre-connect; `1,456 B` when connected | Never use `0`; always pass an explicit byte size |
| `SRTO_TRANSTYPE = SRTT_LIVE` after `SRTO_PAYLOADSIZE` | Resets `SRTO_PAYLOADSIZE` to `1,316 B` | Resets `SRTO_PAYLOADSIZE` to `1,316 B` | Always set `SRTO_TRANSTYPE` first |
| IPv6 `SRTO_PAYLOADSIZE = 1456` (`MSS=1500`) | Clamps to `1,436 B` (64 B overhead) | Leaves readback at `1,456 B`; `hv→hv` IPv6 self-dropped `1,456 B` in `6/6` probes | Cap IPv6 payload at `<= 1,436 B` |
| Negotiated reduced `MSS = 1280` vs `PAYLOADSIZE = 1328` | Clamps readback to `1,236 B`; rejects `1,237`/`1,328 B` with `SRT_EINVALMSGAPI` (`5009`) | Keeps readback at `1,328 B`; rejects `1,237`/`1,328 B` with `SRT_ELARGEMSG` (`5012`) | Neither splits Live messages |
| Listener sends immediately after `srt_accept()` to remote Caller | `0` packet-0 drops when Robotweax is caller | Haivision **as caller** drops immediate packet 0 (`rtx=1` in continuous streams; lost in single-packet probes) | Wait `~25 ms` after `srt_accept()` before sparse/single-packet sends |
| `0`-byte `srt_sendmsg2` | Returns `0` on a connected single socket (matches `v1.5.7`; `0.5.x` failed with `SRT_EINVPARAM`; authenticated `GROUP_BOUND` groups still reject `0`-byte messages with `SRT_EINVALMSGAPI`) | Returns `0` | Never transmit empty Live messages |
| `SRTO_MSS > 1500` | Rejected (fixed receive storage ceiling is `1,500 B`) | Accepted | Do not configure jumbo MSS with Robotweax Transport `0.5.x` or `1.0.x` |

## 4. Dual-path RTP merge pattern (external adapter)

Redundant RTP-over-SRT delivery duplicates packets **after** RTP packetization
so both independent SRT Live sessions carry identical SSRC, RTP sequence
numbers, timestamps, and payload bytes. De-duplication, reordering, conflict
detection, and deadline management belong in a bounded external gateway
adapter outside the SRT core:

- **Independent identity spaces:** Deduplicate by `(generation, extended_rtp_seq)`
  using RFC 3550 16-bit rollover extension (`34.50 s` per wrap at `1,899.70 pps`),
  **never** by SRT sequence number.
- **Separate time and packet bounds:** Size both explicitly for the measured
  packet rate. Do not inherit another vendor's constants blindly. At
  `20 Mbit/s` CBR TS (`7 TS = 1,328 B` RTP, `1,899.70 pps`), a `1,024`-packet
  window spans `539.03 ms` (observed cutoff: `1,023 pkts / 538.2–539.0 ms`
  across `v0.3.7` and `v0.5.0` runs), while `750 ms` of skew requires `1,425`
  packets (`~1.85 MB`).
- **Fail closed on ambiguous identity:** A sender restart (changed SSRC or
  discontinuous sequence jump) must not silently splice old and new epochs.
  Either reject unexpected SSRCs (`reject`) or require an explicit, logged
  confirmation sequence (`confirm-N`) before incrementing `generation`.
- **Exact-byte conflict detection:** Keep a bounded post-emission byte history
  ring (for example `4,096` packets) alongside the reorder buffer. If the second leg
  delivers differing bytes for the same `(generation, extended_rtp_seq)`, count
  and alarm on the conflict. Never report a conflicted stream as hitless or
  assume the earliest copy is authoritative.
- **Bandwidth budgeting and shared bottlenecks:** Dual-path doubles base wire
  rate (`20.85 → 41.71 Mbit/s` IPv4 at `20 Mbit/s` TS, before ARQ). On an
  oversubscribed shared `30 Mbit/s` bottleneck, single-leg SRT ran lossless
  while dual-path rose to `~52.3 Mbit/s` offered load with severe losses on
  both `failover` (`2,955–5,163` missed / `9,498` in `v0.3.7`) and `merge`
  (`1,429–1,656` missed / `9,498`, `+300 ms` delay across `v0.3.7` and
  `v0.5.0`).
- **`SRTO_MAXBW` vs latency stalls:** Unthrottled `SRTO_MAXBW=-1` can mask an
  `800 ms` single-leg outage with `0` SRT drops by bursting retransmissions at
  up to `1 Gbit/s`, which hides a `~707 ms` end-to-end delivery stall
  (`max ~848 ms` vs `~133 ms` merged). Under a realistic `1.25×` rate cap (`26 Mbit/s`), SRT
  drops late packets via `TLPKTDROP` and merge recovers `100%` of the gap from
  the healthy leg with `0 ms` steady-state delay.
- **Compare against single-leg and failover honestly:** For mild random loss
  (`2%`), single-leg SRT ARQ recovers without dual-path cost. For asymmetric
  links where the fast leg fails and returns, simple silence-triggered
  `failover` stays on the slow leg (`+200 ms`), whereas `merge` returns
  to the fast leg once the gap is filled. For simultaneous dual-leg outages,
  merge bounds queue age and reports the exact unrecoverable sequence range.

## 5. Dual-path gateway (`robotweax_srt_rtp_gateway`)

This repository ships a portable, public-API (`<srt/srt.h>`-only) dual-path
RTP-over-SRT gateway in `examples/srt_rtp_gateway.cpp` and
`examples/rtp_merge_engine.hpp` (tested by `examples/test_rtp_merge_engine.cpp`
and `examples/test_rtp_gateway.py`):

```sh
cmake -S . -B build-examples \
  -DCMAKE_BUILD_TYPE=Release \
  -DROBOTWEAX_SRT_BUILD_EXAMPLES=ON
cmake --build build-examples \
  --target robotweax_srt_rtp_gateway robotweax_srt_rtp_merge_engine_tests --parallel
```

The same source file also builds unmodified against stock Haivision SRT
`v1.5.7` (with Robotweax-specific options failing closed cleanly at CLI
validation):

```sh
c++ -std=c++20 -O2 -isystem /path/to/haivision-srt-1.5.7/include \
  examples/srt_rtp_gateway.cpp -L/path/to/haivision-srt-1.5.7/lib -lsrt \
  -o robotweax_srt_rtp_gateway_hv157
```

### Playout timing and why SRT `TSBPDMODE` remains enabled per leg

The receiver keeps `SRTO_TSBPDMODE=true` and `SRTO_TLPKTDROP=true` enabled on
each SRT leg rather than turning TSBPD off. Disabling `SRTO_TSBPDMODE` in SRT
also disables both sender and receiver `TLPKTDROP` while retaining per-leg
in-order delivery, so an unrecovered loss would head-of-line-block a leg
indefinitely rather than handing off cleanly to the other leg.

Instead, each leg's SRT latency (`--latency-a-ms`, `--latency-b-ms`) bounds
that leg's independent ARQ recovery window. The receiver's unified
`90 kHz` RTP-timestamp playout clock (`--playout-mode rtp-ts`, the default)
anchors to the lower envelope of arrivals across both legs and schedules
merged output at `t_base + (rtp_ts - rtp_ts_base) / 90000 + playout_delay_ms`.
Sizing `--playout-delay-ms` to cover `max(latency_a, latency_b) + skew_margin`
runs both legs' ARQ windows in parallel inside a single end-to-end playout
budget without double-buffering and prevents burst emission when a faster leg
recovers ahead of a slower leg. A two-window 1st-percentile lower-envelope
tracker bounds long-term clock-drift correction (windows of `1,000` packets,
at most `±5 ms` per correction and `±1,000 ppm` slew) without drifting during
single-leg outages.
`--playout-mode immediate` remains available as an explicit opt-in for `v0.5.0`
Gate B regression comparisons.

`--max-window-pkts` (default `2,048`) must cover the packet rate multiplied by
`--playout-delay-ms`. `2,048` packets at `300 ms` is about `6,800` packets/s.
A faster stream keeps a steady output, but the receiver releases the oldest
packet early for each one that overflows the window, which shortens the
effective playout delay. `playout_window_evictions` in the stats and
`rtp_srt_gw_rx_playout_window_evictions_total` count those early releases.

### Stream restarts and timestamp discontinuities

The receiver fails closed by default (`--reanchor reject`). It rejects packets
from a new SSRC, packets whose sequence number jumps beyond `max_seq_jump`, and
packets whose RTP timestamp is more than `--max-ts-jump-ms` (default `10,000`)
away from the playout clock, until the gateway is restarted. With
`--reanchor confirm`, `--reanchor-confirm-pkts` (default `8`) consecutive
sequence numbers on a new SSRC, on a new sequence base of the same SSRC, or on
a new timestamp base of the same SSRC start a new generation in both `merge`
and `failover` modes. The receiver flushes buffered packets, re-anchors the
playout clock, and logs an `ssrc_reanchor` event (with equal `old_ssrc` and
`new_ssrc` for a same-SSRC sequence or timestamp re-base). The run may be
assembled from both legs, so a loss on one leg during confirmation does not
delay it. A single packet with a wild sequence jump or timestamp is rejected
under either policy. After a same-SSRC sequence restart, packets that still
arrive on the old sequence base (for example from the slower leg) are rejected
for a short time instead of starting another generation.

### Exit status

The gateway exits `0` on a signal, or when every leg has finished with
`--reconnect off`; `1` on invalid options; `2` when a UDP socket or a listener
leg cannot be set up (for example a bind failure); and `3` on an
authentication rejection with `--fail-on-auth-reject`.

### Static weighted load sharing (`--tx-mode weighted-split` / `--strategy stripe`)

In addition to redundant duplication (`--tx-mode duplicate`, `--strategy merge`),
the gateway supports purely static, deterministic packet striping across two
independent SRT legs for bandwidth pooling without duplicating wire traffic:

- **Sender (`tx`):** `--tx-mode weighted-split --weight-a N --weight-b M`
  assigns each incoming RTP datagram to exactly one SRT leg using a smooth
  weighted round-robin schedule (for example `50/50` or `70/30`). There is no
  adaptive RTT/loss/congestion scheduler and no cross-link repair: if one leg
  drops or disconnects, that leg's assigned packets are lost rather than
  rescheduled onto the peer leg. Use `duplicate` + `merge` when path-outage
  resilience is required; use `weighted-split` + `stripe` when aggregate
  capacity across two bounded links is the goal.
- **Receiver (`rx`):** `--strategy stripe` uses the same `(generation,
  extended_rtp_seq)` reorder buffer, exact-byte conflict ring, and `90 kHz`
  `RtpPlayoutClock` (`--playout-mode rtp-ts`) to reassemble both legs into a
  single ordered, CBR-paced UDP output stream. Unlike `merge`, `stripe` keeps
  non-duplicated accounting (`merge_recovered_from_a/b` remains `0`) and allows
  `--reanchor confirm` to confirm a sender restart over bounded non-consecutive
  sequence steps (up to `16`) if one leg is unavailable during the restart.
- **Explicit `TSBPD` lab benchmark switch (`--tsbpd off --msgttl-ms N`):**
  Production deployments should keep the default `--tsbpd on`
  (`SRTO_TSBPDMODE=true`, `SRTO_TLPKTDROP=true`). For controlled Gate C
  experiments comparing per-leg SRT TSBPD against relying solely on the outer
  RTP playout clock, `--tsbpd off` disables both `SRTO_TSBPDMODE` and
  `SRTO_TLPKTDROP` on both ends, and `--msgttl-ms N` sets
  `SRT_MSGCTRL.msgttl` on TX `srt_sendmsg2` calls to bound sender retransmission
  lifetime. Because AES-GCM (and therefore P-256 and v2-KEM Peer Authentication)
  requires `SRTO_TSBPDMODE=true` in SRT Live mode, `--tsbpd off` fails closed
  when combined with `--crypto gcm` or `--peer-auth` and applies only to
  cleartext or `--crypto ctr` benchmark comparisons.

### Security, dual-stack, and operational controls

- **Encryption, P-256 Peer Authentication, and post-quantum v2-KEM:** The
  gateway supports cleartext, AES-CTR (`--crypto ctr --passphrase-env VAR`),
  AES-GCM (`--crypto gcm`), P-256 Peer Authentication
  (`--peer-auth hybrid-psk|passwordless`), and post-quantum hybrid PEERAUTH
  v2-KEM (`--peer-auth v2-x25519-mlkem768|v2-p384-mlkem1024`, optional
  `32..64`-byte `--passphrase-env`, raw/hex single pin or `sim-binding-set-2`
  trusted file on `ROBOTWEAX_SRT_ENABLE_PQC=ON` OpenSSL `>= 3.5` builds) with
  `--peer-auth-key-file` or `--peer-auth-key-env`, plus
  `--peer-auth-trusted-file` or per-leg `--peer-auth-trusted-a/b`. On
  connect, the gateway checks the public peer and ACP1 socket options and
  emits [per-leg session reports](udp-srt-bridge.md#per-leg-session-reports).
  JSON uses `peer_verified` in place of `peer_key_fp` and `peer_key_id`.
  Disconnected legs clear verification and ACP1 readings. Missing ACP1
  observations are JSON `null` and Prometheus `NaN` (`--prom-file`).
- **Auth-rejection resilience:** If one leg receives a hard authentication or
  policy rejection (`SRT_REJ_BADSECRET`, `SRT_REJ_UNSECURE`, `SRT_REJ_CRYPTO`,
  `SRT_REJ_FILTER`, `SRT_REJ_PEER`, or signer rejection), the gateway keeps
  running so the healthy leg continues delivering media, emits a structured
  `alarm_auth_rejected` JSON line on `stderr`, and retries the rejected leg
  with exponential backoff (`1..30 s`). Pass `--fail-on-auth-reject` in CI or
  provisioning checks to exit immediately with code `3` instead. For PEERAUTH
  v2-KEM, listeners silently discard invalid or untrusted callers before
  admission (DoS hardening), so an untrusted leg times out with `SRT_ENOSERVER`
  while the healthy leg continues delivering media.
- **Dual-stack IPv4/IPv6, multicast, and per-leg tuning:** Both UDP edges and
  SRT legs accept IPv4 and bracketed IPv6 (`[addr]:port`), UDP multicast
  (`--udp-iface`, `--udp-ttl`), and independent per-leg overrides
  (`--latency-a/b-ms`, `--peer-latency-a/b-ms`, `--maxbw-a/b`,
  `--maxrexmitbw-a/b`, `--bind-a/b`, `--bind-device-a/b`, `--stream-id-a/b`,
  `--passphrase-env-a/b`, `--peer-auth-trusted-a/b`).
- **`v0.5.2` wire pacing, DF, and telemetry:** `--maxbw-include-ipudp` enables
  `SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP`. `--dont-fragment` enables
  `SRTO_ROBOTWEAX_DONTFRAG` and monitors `SRTO_ROBOTWEAX_PMTU_STATS` with a
  rate-limited `alarm_pmtu_oversize_drop` event. Periodic stats and Prometheus
  output export `SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY` (`wire_bytes_sent`,
  `maxrexmitbw_throttled_packets`, `maxrexmitbw_deferred_bytes`,
  `pacer_late_wake_resets`).

Example dual-path P-256 passwordless run (AES-GCM-256 + ACP1 + `rtp-ts` playout):

```sh
./build-examples/robotweax_srt_rtp_gateway rx \
  --udp-out 127.0.0.1:5004 \
  --leg-a listener:0.0.0.0:19001 \
  --leg-b listener:0.0.0.0:19002 \
  --payload-size 1328 --latency-a-ms 120 --latency-b-ms 180 \
  --playout-mode rtp-ts --playout-delay-ms 300 --hold-ms 350 \
  --peer-auth passwordless \
  --peer-auth-key-file rx.key --peer-auth-trusted-file tx.pub \
  --dont-fragment --prom-file /tmp/rx_gateway.prom

./build-examples/robotweax_srt_rtp_gateway tx \
  --udp-in 127.0.0.1:5000 \
  --leg-a caller:198.51.100.10:19001 \
  --leg-b caller:203.0.113.10:19002 \
  --payload-size 1328 --latency-a-ms 120 --latency-b-ms 180 \
  --maxbw 3500000 --maxbw-include-ipudp \
  --peer-auth passwordless \
  --peer-auth-key-file tx.key --peer-auth-trusted-file rx.pub \
  --dont-fragment --prom-file /tmp/tx_gateway.prom
```

## 6. Related documents

- [Socket options](socket-options.md)
- [Known limitations](limitations.md)
- [Live UDP/SRT bridge](udp-srt-bridge.md)
- [Peer authentication](peer-authentication.md)
- [AES-GCM contract](aes-gcm-contract.md)
- [Statistics](statistics.md)
- [Null packet deletion draft](null-packet-deletion.md)
