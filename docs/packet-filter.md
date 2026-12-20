# SRT packet filters

## Build and activation

Robotweax Transport ships the MPEG-TS Service Filter as an optional
built-in plugin. Standard builds include it. Each socket starts with
filtering disabled. No external plugin loader, FFmpeg or TSDuck library
is required. Only the sending library needs this feature.

To omit the PID parser, service discovery, table regeneration, CBR stuffing
and filter statistics from a build, configure the library with

```sh
cmake -S . -B build-minimal -DROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER=OFF
cmake --build build-minimal --parallel
```

With the option off, setting a `pid,` filter on a new socket returns
`SRT_ERROR` with `SRT_EINVPARAM` and leaves the previous configuration
intact. The service statistics query returns `SRT_EINVOP`. FEC remains
available in both builds.

The `RobotweaxSRT::srt` CMake target and pkg-config compile flags define
`ROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER` as `1` or `0`. Use `#if` to check the
value. The public C headers declare the same options and structures in both
builds. Applications using headers directly or loading a different shared
library should check the result of `srt_setsockflag` before sending media.

## MPEG-TS PID filtering

Use the built-in `pid` filter on a sending Live/Message socket to select
packets from a multi-program transport stream (MPTS). Configure
`SRTO_PACKETFILTER` before binding, listening, or connecting. Select a service
by program number to extract a single-program transport stream (SPTS).

```c
const char filter[] = "pid,service:101";
if (srt_setsockflag(sender, SRTO_PACKETFILTER, filter,
                    (int)(sizeof(filter) - 1)) == SRT_ERROR) {
    return SRT_ERROR;
}
```

### Service selection

Use `pid,service:101,102` to retain two programs. Supply 1 to 8 distinct
service IDs from 1 through 65535 in decimal or hexadecimal. These are
the program numbers in the input Program Association Table (PAT).
For example, list the IDs and stream assignments of a captured multiplex
with `ffprobe -v error -show_programs input.ts`.

Each connection learns the selected PMT PIDs from a complete, current PAT.
It emits a new PAT containing only the selected programs present in that
table. The new PAT retains the transport stream ID and starting version. If
none are present the output PAT has no programs. The filter reassembles and
repacketizes each selected Program Map Table (PMT) with its program and
elementary stream descriptors, PCR PID, and stream entries intact. Both tables receive
new CRCs and output continuity counters. The filter follows PAT and PMT
changes, including service removal, and ignores incomplete or CRC-invalid
table updates.

Media starts after the filter reads a valid PMT. It forwards all listed
elementary streams and the PCR PID, including a separate clock stream.
Shared PIDs are forwarded once. Media packets retain their original
timestamps and continuity counters. Sections can span sends. A long PMT
uses spare output capacity or continues in later available packet slots.
When programs share a PMT PID, the filter packs complete sections together
when they fit. It preserves the PID's continuity counter and section assembly
while any retained service still uses that PID. Each PID finishes its
current section before another one starts on that PID.

A selected service can use a PMT PID as its PCR source, even if the PMT
belongs to an unselected service. While the input PAT lists that PID as a
PMT PID, the filter strips unselected sections and keeps the PCR in its
original slot. It combines the PCR with a pending selected PMT when space
permits. Otherwise it emits an adaptation-only packet with the previous
payload continuity counter. If an optional adaptation field is truncated,
the filter keeps the complete PCR and drops the malformed optional fields.
If a later complete PAT removes the PMT mapping, a retained standalone
clock stream resumes normal forwarding.

Use clear MPEG-TS programs with standard PAT/PMT sections up to 1024 bytes.
SRT transport encryption remains available. The filter does not regenerate
DVB service information, EPG or conditional-access tables, or retime PCRs.

### Explicit PID lists

For manual control, configure a keep or drop list instead.

```c
const char filter[] = "pid,keep:0,0x100,0x101,0x102";
if (srt_setsockflag(sender, SRTO_PACKETFILTER, filter,
                    (int)(sizeof(filter) - 1)) == SRT_ERROR) {
    return SRT_ERROR;
}
```

- `pid,keep:0,0x100,0x101,0x102` forwards only the listed PIDs.
- `pid,drop:0x1fff` removes null packets and forwards everything else.

Supply one or more distinct PIDs from 0 through 8191 in decimal or
`0x` hexadecimal, separated by commas without spaces. The 512-byte limit
includes the filter name. Omit the terminating NUL.

Choose the PAT, PMT, PCR and elementary stream PIDs needed by your
decoder. Explicit lists pass the original tables through unchanged.

### Preserve a constant bitrate

By default the sender removes discarded packets to save bandwidth. Append
`,mode:cbr` to a service, keep or drop list to preserve the input packet
count and message sizes. For example, `pid,service:101,mode:cbr` replaces
unused slots with MPEG-TS null packets (PID 8191). Selected media and PCR
packets keep their input positions. The application must supply a paced
CBR input. This option does not convert a variable-rate source to CBR or
guarantee constant spacing of UDP datagrams.

### Switch services while connected

Start the socket with a service selection. On the connected sender, call
the same setter to change the list or toggle CBR mode.

```c
const char next[] = "pid,service:102,mode:cbr";
if (srt_setsockflag(sender, SRTO_PACKETFILTER, next,
                    (int)(sizeof(next) - 1)) == SRT_ERROR) {
    return SRT_ERROR;
}
```

The change applies to subsequent sends. Already queued messages keep
their original contents. Retained services keep their learned stream PIDs.
Removed services stop immediately. New services wait for the next complete
PAT and valid PMT. The next output PAT advances its version and continues
the output continuity counter. Decoder startup can also depend on a video
keyframe. Invalid updates leave the prior selection intact. Switching to
or from an explicit PID list or FEC requires a new connection.

### Measure service bandwidth

Read the local sender counters with `SRTO_ROBOTWEAX_SERVICE_STATS`. The
query requires a connected service-filter socket. It leaves the counters
intact. They start at connection establishment and reset when a different
service configuration takes effect. Reapplying the identical string preserves
the counters.

```c
ROBOTWEAX_SRT_SERVICE_STATS stats = {0};
int size = (int)sizeof(stats);
if (srt_getsockflag(sender, SRTO_ROBOTWEAX_SERVICE_STATS,
                    &stats, &size) == 0 && stats.elapsed_us > 0) {
    for (uint32_t i = 0; i < stats.service_count; ++i) {
        const ROBOTWEAX_SRT_SERVICE_COUNTERS *s = &stats.services[i];
        double mbps = 8.0 * (s->media_bytes + s->pmt_bytes) / stats.elapsed_us;
        printf("Service %u, %.3f Mbps\n", (unsigned)s->service_id, mbps);
    }
}
```

`input_bytes` and `output_bytes` count accepted TS data before and after
selection. `null_bytes` counts generated stuffing. Per-service media includes
PCR packets. Each service counts shared media and shared PMT packets
independently. A combined packet counts as PMT bytes for each service whose
section it carries and as media bytes for other services using its PCR.
`output_bytes` counts each packet once. PAT bytes contribute
only to the aggregate. PMT PID zero indicates a service absent from the
current PAT or still awaiting discovery. These counters exclude SRT headers,
encryption and retransmissions.
For interval rates, use differences between snapshots of the same selection.

### Send behavior

Each send must fit the configured payload limit and contain complete,
188-byte TS packets, each starting with sync byte `0x47`. A 1,316-byte
message holds seven packets. Invalid framing fails the whole send with
`SRT_EINVALMSGAPI`. Retained media packets stay byte-for-byte intact and in
order. A successful send returns the original
input length. If nothing survives, no SRT message or sequence number is
allocated and `srt_sendmsg2` sets `msgno` to `SRT_MSGNO_NONE`.

Selection runs locally before queueing, encryption and retransmission.
It requires no peer extension and reserves no header bytes. A listener
passes its selection to accepted sockets for their outgoing messages.
The option selects one local filter at a time. Setting a new valid
configuration replaces the previous one. PID filtering requires an individual Live/Message socket. File, Stream,
Sensor, Control and connection groups are unsupported.

### Reproduce the impaired loopback test

With FFmpeg and Python 3.10+ installed, build the shared library and pass
its path to the test. On macOS use the equivalent `.dylib` path.

```sh
cmake -S . -B build-soak -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-soak --target robotweax_srt
python3 interop/run_service_filter_soak.py build-soak/librobotweax-srt.so --seconds 60
```

Pass `--receiver-library /path/to/libsrt.so` to use an independent SRT
receiver such as Haivision SRT 1.5.7. Only the sender needs the plugin.

The test generates two programs at a combined 4 Mbps, sends service 101
in CBR mode over encrypted loopback with 300 ms latency, and drops every
hundredth original SRT data packet. It checks retransmissions, message
sizes, TS packet positions, retained media and PCR bytes, and decoded
audio and video frame hashes. Increase the duration for longer runs.
The test writes temporary files and uses roughly 1 MB per second of input
duration for the two TS files together.

### Independent analysis and benchmarking

See [MPEG-TS service filter qualification](service-filter-qualification.md)
for TSDuck checks, timing limits and sender CPU measurements at 100 Mbps.

## Packet-filter FEC

Robotweax Transport provides a built-in, allocation-bounded Forward Error Correction
(FEC) packet filter for Live/Message transport. The peers negotiate the filter
during HSv5 establishment, and it remains separate from socket I/O,
encryption, and ARQ reliability policy.

### FEC configuration

Configure `SRTO_PACKETFILTER` before `srt_bind`, `srt_listen`, or
`srt_connect`. The supported grammar is:

For the fixed sensor profile, applications can instead set
`SRTO_TRANSTYPE=SRTT_SENSOR` on both endpoints before bind/connect. This
selects the same `fec-sensor-v1,cols:4,rows:1,arq:never` filter and its
low-latency Live/Message bundle in one call. An endpoint using the shorthand
can connect to one configured with the exact filter string. The sensor type
disables TSBPD, late-packet dropping, periodic NAK, and retransmission flags.
Its FEC recovery remains active. Switch back with `SRTT_LIVE` or `SRTT_FILE`
before binding if the sensor filter is no longer wanted.

```c
SRT_TRANSTYPE type = SRTT_SENSOR;
srt_setsockflag(socket, SRTO_TRANSTYPE, &type, sizeof(type));
```

For general FEC configurations, use:

```text
fec,cols:N[,rows:N][,layout:even|staircase][,arq:never|onreq|always]
```

| Parameter | Meaning |
| --- | --- |
| `cols` | Sources per row; Robotweax accepts 2 through 128 |
| `rows` | `1` for Row FEC, a positive value greater than 1 for Matrix FEC, or a value below `-1` for Column-only FEC |
| `layout` | Column placement: `even` or `staircase`; default `staircase` |
| `arq` | Interaction with retransmission: `never`, `onreq`, or `always`; default `onreq` |

Configuration strings are limited to 512 bytes. Invalid syntax, unsupported
filter names, incompatible peer parameters, over-capacity geometry, and option
changes after establishment fail explicitly.

A Caller request drives negotiation. A Listener validates compatible requested
parameters but does not force an unrequested filter. Rendezvous peers that both configure a filter require byte-identical
`SRTO_PACKETFILTER` strings, including key order and explicit defaults. Negotiation failure uses
`SRT_REJ_FILTER`.

The listener does not force a listener-only filter onto a caller that requests
none. The connection proceeds without that filter (the Sensor profile instead
requires its matching bundle). Configure FEC on the caller, or on both peers. Do not
assume another implementation's listener-only negotiation policy applies.

The partial form `fec` is also valid when the peer supplies the remaining
parameters. Partial parameter sets are merged for Caller/Listener. Unresolved
`cols < 2` fails setup. Explicitly expanded strings that mean the same thing
still differ for Rendezvous's exact-text check.

## Geometry and recovery

- **Row FEC** emits XOR parity for each `cols`-packet row and can directly
  recover one missing source per row.
- **Column FEC** maps sources into columns across the absolute row count and
  emits parity for each column.
- **Matrix FEC** emits both Row and Column parity. A packet recovered in one
  dimension is supplied to the other, which allows bounded iterative recovery
  of some multi-loss patterns.

Recovery is sequence-rollover safe. Source and parity may arrive in either
order. Duplicate source and control packets do not enlarge decoder state.
The filter sorts and coalesces irrecoverable losses before it hands them to
the normal reliability path.

The `arq` policy controls that handoff:

- `always` reports physical losses through ordinary NAK/ARQ processing;
- `never` suppresses retransmission requests for the filtered flow;
- `onreq` reports only losses finalized as unrecoverable by the active decoder.

Matrix `onreq` finalization follows Column expiry because a missing Row source
may still be reconstructed vertically. If the requested decoder cannot be
installed safely, `onreq` falls back to `always` rather than suppressing loss
recovery.

## Payload and encryption order

FEC reserves four bytes from the maximum application payload. Optional
session authentication v2 reserves an additional 40 bytes for authenticated
parity. This also constrains the application payload budget. GCM reserves its
16-byte tag separately. The sender
encrypts or authenticates DATA before generating parity, so FEC protects the
bytes carried on the wire. A control packet is not encrypted a second time.
For GCM, the receiver authenticates original source DATA before admitting
its protected wire bytes to FEC state. It reconstructs missing protected DATA
and authenticates each reconstruction before reliability or application delivery.

With AES-GCM, parity covers `ciphertext || 16-byte authentication tag`.
Authentication completes before reconstructed plaintext is visible to
reliability or the application. Corrupt parity therefore produces a bounded
authentication failure rather than unauthenticated plaintext.

The payload ceiling depends on MSS, address family, encryption mode, and FEC
overhead. A 1,316-byte application message is a common seven-times-188-byte
MPEG-TS profile, not a protocol limit.

`SRTO_PAYLOADSIZE` is not negotiated. The receiver sizes its recovery buffers
from its own option and clips peer source and control payloads to that size,
as the reference implementation does. A peer with a smaller payload size is
zero padded and recovers normally. A peer with a larger payload size still has
its groups tracked, but a missing packet longer than the local buffer cannot
be rebuilt. With `arq:onreq`, such losses are reported only when the group
expires. Column and Matrix expiry requires subsequent packets to advance the
sequence. If the stream stops first, losses in its final groups can remain
unreported and unrecovered. `arq:always` uses ordinary loss reporting rather
than waiting for FEC expiry, but does not provide an unconditional guarantee
of recovery at stream end. Configure the same `SRTO_PAYLOADSIZE` on both peers
for full FEC recovery. Use `arq:always` when retransmission should not depend on
FEC group expiry.

## Resource model

Decoder storage is determined at construction by the local receive-window
capacity `W`, maximum protected payload `P`, and accepted geometry. Remote DATA
or control packets cannot resize it.

For `C` columns and `R` absolute rows, the bounded group counts are:

```text
Row:     ceil(W / C) + 3
Column:  ceil(W / R) + 3 * C
Matrix:  Row + Column
```

Each group owns fixed metadata, a `P`-byte XOR area, and a source-presence
bitmap. Column and Matrix modes add bounded loss and reconstructed-packet
storage. Resource arithmetic is checked before allocation. Applications that
select large receive windows or custom matrices must account for the resulting
memory and recovery latency.

Haivision SRT v1.5.7 accepts a broader 16-bit row/column option range.
Robotweax does not adopt that range. The 128-column ceiling prevents
remote configuration from driving disproportionate decoder group, bitmap,
XOR-area, and reconstruction storage. This is a deliberate resource-protection
boundary and a documented limit on complete FEC option-range parity, not a
wire-format difference for the qualified common geometries.

## Statistics

The public statistics API provides packet counts for:

- sent parity packets (`pktSndFilterExtra*`);
- received FEC control packets (`pktRcvFilterExtra*`);
- reconstructed source packets (`pktRcvFilterSupply*`); and
- source packets declared irrecoverable (`pktRcvFilterLoss*`).

Each family has a cumulative `Total` field and an interval field without that
suffix. There are **no separate public filter-byte counters**.

Parity traffic contributes to the general sent/received packet and byte
counters, not to unique source traffic. A newly accepted reconstructed source
contributes to unique receive counters without another physical DATA receive.
See [Statistics](statistics.md#packet-filter-and-fec-counters) for byte
accounting, interpretation limits, and snapshot/clear behavior.

## Sender-local ARQ-first parity policy

With the default `SRTO_ROBOTWEAX_FECPOLICY=ALWAYS` every ready repair packet
is sent. `ARQFIRST` withholds a ready repair packet while two ARQ rounds still
fit the negotiated latency window and may add the sender tail loss probe
(`SRTO_ROBOTWEAX_TAILPROBE`). Both are sender-local. The filter string, the
HSv5 negotiation and the wire format above are unchanged. A receiver that
supports the negotiated matrix FEC filter needs no additional feature. See
[ARQ-first FEC and tail loss probes](arq-first-fec.md) for configuration,
recovery behavior and validation scope.

## Compatibility and limitations

Robotweax supports Row, Column, and Matrix FEC with `even` and `staircase`
placement for the documented Live/Message profiles, including clear,
AES-CTR, and supported Robotweax AES-GCM operation. Exact interoperability
depends on peer version, direction, geometry, encryption profile, and ARQ mode.

- File/Stream plus packet-filter FEC is rejected.
- Arbitrary packet-filter plugins are not supported.
- Row FEC alone cannot recover multiple missing sources in one row.
- FEC cannot recover every burst pattern. ARQ policy determines how finalized
  losses proceed to retransmission.
- Large geometries and sustained adversarial loss require deployment-specific
  memory, CPU, and timing qualification.

See [Compatibility status](compatibility.md),
[Encryption](encryption.md), and [Known limitations](limitations.md) before
combining FEC with other transport features.

## Recovery after an unobserved Sensor window

An expired Sensor prefix may occupy every source position while its DATA and
initial retirement controls were lost. The sender can detach only contiguous
expired tombstones from the payload ring into constant-size retirement state,
which admits fresh samples without retaining or replaying the old payloads.
Outstanding detached retirement spans stay below a quarter sequence epoch.
ACK progress trims that state. Local compaction is not peer acknowledgement.
Single-sequence DROPREQs remain the wire contract. Each retirement timer admits
at most 32 additional controls through the existing four-action and runtime
send budgets. Continued TTL expiry does not postpone an already armed repeat.
The receiver still limits every retirement to its observed physical DATA horizon.
When all in-flight Sensor samples have expired and a positive window is
exhausted, the sender can send one fresh sample per 10 ms retirement interval
to advance that horizon. This does not retransmit expired samples, grant
window credit, or override an explicitly closed window.

Live/reliable DATA beyond the bounded receive window now exposes the missing
prefix within that window to ordinary loss reporting. A sender that abandoned
those sources can repeat their DROPREQ instead of leaving the receive window
stuck. No out-of-window DATA is delivered or falsely acknowledged.

Deterministic recovery tests include wraparound, a lost complete source window,
continuous Sensor TTL expiry with real runtime/FEC handling and an injected
clock, backpressure for unexpired sources, and retirement before any physical
DATA observation. This addresses [issue #198](https://github.com/Robotweax/transport/issues/198).
Broadcast Link's separate netem qualification must also pass before integration.

## Authenticated Sensor samples

Explicit `SRTO_CRYPTOMODE=2` is permitted with
`SRTT_SENSOR` or the exact `fec-sensor-v1,cols:4,rows:1,arq:never` filter.
Selecting the transport and GCM in either order preserves the Sensor bundle:
Message API, no TSBPD, no late-packet dropping, no periodic NAK, and no new ARQ
obligation. A secret and enforced encryption are mandatory. Optional encryption
is an invalid combination. Missing credentials or mode/filter mismatch fails
before application delivery. See the [GCM negotiation contract](aes-gcm-contract.md).
After establishment require mode `2`. After exchanging DATA, both
`SRTO_SNDKMSTATE` and `SRTO_RCVKMSTATE` must be `SRT_KM_S_SECURED`.

A Sensor message is one complete sample fitting the effective `SRTO_PAYLOADSIZE`.
It is not fragmented. With MSS 1500, unfiltered overhead plus FEC and the GCM tag
leaves at most 1436 plaintext bytes for IPv4 or 1416 for IPv6. Selecting
`SRTT_SENSOR` defaults to 1316 bytes, so a 1316-byte carrier fits either family.
The direct filter string retains the previously requested payload size, clipped
to the same ceiling. At IPv6 MSS 1280 the ceiling is 1196 bytes. Oversized sends
fail with `SRT_EINVOP` under the existing Sensor Message API error mapping.
Set matching payload sizes on both peers for recovery.

Keep `inorder=0` for independent current samples. Finite `msgttl` is permitted.
Expired sources are retired rather than retransmitted. One lost source in a
four-source row can be reconstructed with parity. Larger loss or unavailable
parity can lose samples. The existing 20-ms receive-gap deadline and bounded
retirement remain active. A read returns a complete available sample or the
usual timeout/nonblocking error, not a fabricated replacement. Receive order
need not match source order after FEC recovery. Use sequence/sample identities
when the application needs the newest value. Send success reports local buffering.

Original and reconstructed DATA authenticate before publication. Corrupted
source bytes cannot populate GCM FEC state. Corrupt parity can prevent recovery
but cannot publish unauthenticated plaintext. `pktRcvUndecryptTotal` reports
rejected protected DATA/reconstruction. `pktRcvFilterSupplyTotal` counts unique
successfully admitted reconstructions. Filter extra/loss and receive-drop
counters describe recovery traffic and abandoned gaps. None promise loss-free
Sensor delivery. Duplicates do not generate another application receive. Rotation,
old receive slots and replay state remain bounded and connection-local.

The direct Message demo supports both directions without a consumer SDK:

```sh
# Supply the same SRT_SENSOR_SECRET in both shells.
robotweax_srt_message_demo listener --port 9001 --profile sensor \
  --crypto gcm --passphrase-env SRT_SENSOR_SECRET --nonblocking
robotweax_srt_message_demo caller --host 127.0.0.1 --port 9001 \
  --profile sensor --crypto gcm --passphrase-env SRT_SENSOR_SECRET \
  --message sample --nonblocking
```

The echo illustrates a healthy connection. Sensor does not guarantee command
acknowledgements. Transport ACK/NAK, key management, retirement and shutdown
controls are not all authenticated by DATA GCM. Unauthenticated parity and
transport controls retain denial-of-service limits. Fresh sockets have fresh
crypto/recovery state, without persistent replay or exactly-once execution history.
