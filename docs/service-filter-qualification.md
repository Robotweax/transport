# MPEG-TS Service Filter qualification

## Choosing an output mode

Use `pid,service:101,mode:cbr` when a decoder expects a fixed mux rate.
It preserved all PCR positions in the test stream. Use `pid,service:101`
when bandwidth matters and the downstream system accepts variable-rate
delivery. Compact output preserves PCR values but removes intervening packets.
Treating it as a new constant-rate multiplex causes large timing errors.
A downstream fixed-rate interface needs stuffing or remultiplexing.

## ARM64 CBR timing

On 16 December 2026 the [candidate at 4a9dde11a](https://github.com/Robotweax/transport/commit/4a9dde11a413e2efd6da848a0177fd1ce828d83b)
ran four simultaneous 100 Mbps inputs in one Linux ARM64 Docker VM on an
M1 Ultra. The workload combined two compact services, one PID selection
and one full-size CBR service on loopback with 120 ms SRT latency.

| CBR trial | Input Mbps | Delivery p99 ms | Maximum ms |
| --- | ---: | ---: | ---: |
| Five minutes | 100.00 | 288.02 | 575.37 |
| One-minute outlier | 98.41 | 1,407.15 | 1,525.54 |
| Five-minute repeat with queue sampling | 100.00 | 121.12 | 122.04 |

The one-minute outlier missed the 99 Mbps qualification threshold with zero
reported drops or retransmissions. The five-minute repeat delivered all
11,398,176 messages across four streams. Delivery delay includes the blocking
send call and excludes producer lateness before that call.

A separate overload test limited the entire process to 2.5 ms of CPU time
per 10 ms. The full-size stream accumulated about 8,190 unsent messages
with filtering both enabled and disabled. The original VM had no CPU quota.
The cause of the intermittent uncapped delay remains open. Validate sustained
CBR throughput and latency on the intended hardware before deployment.

## Independent transport checks

On 14 December 2026, FFmpeg 9.0.2 generated a three-second, 10 Mbps MPEG-TS
multiplex with two MPEG-2 video and MP2 audio programs. The test captured
receiver output after a single pass through the public SRT API on IPv4
loopback. TSDuck 3.45-4798 analyzed the original and four captures.

| Selection | TS packets | PAT sections | PMT sections | PCR samples | Fixed-rate checks over 13 ticks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Input | 19,984 | 38 | 76 | 309 | 0 / 307 |
| Compact 101 | 8,628 | 38 | 38 | 151 | 150 / 150 |
| Compact 102 | 8,636 | 38 | 38 | 158 | 157 / 157 |
| Compact 101 and 102 | 17,226 | 38 | 76 | 309 | 307 / 307 |
| CBR 101 | 19,984 | 38 | 38 | 151 | 0 / 150 |

- `tspsi` and `tsanalyze` found the requested service IDs, PMT PIDs
  4096 and 4097, video/PCR PIDs 256 and 258, and audio PIDs 257 and 259
  in their respective outputs. No unreferenced PIDs, continuity errors,
  invalid sync bytes or transport errors were reported.
- `tstables --only-invalid-sections` found no invalid PAT or PMT sections.

- `pcrextract` matched all selected PCR values in order. The largest
  interval between consecutive values on either PID was 20.1536 ms.
  CBR mode also matched each selected PCR's input packet index.
- `pcrverify` compared consecutive samples against 10 Mbps for the input
  and CBR output. The first PCR of each PID provides a reference and
  cannot be checked. The threshold was 13 ticks at 27 MHz (about 481 ns).
  For compact files TSDuck inferred a constant rate. Every interval
  exceeded the threshold under that assumption. This diagnostic measures
  spacing in a file, not live delivery jitter.

These checks cover this clear, two-program fixture. They do not certify
DVB compliance, WAN behavior, conditional access, or decoder interoperability.

## Encrypted interoperability

At 4 Mbps with 300 ms latency, the relay dropped every hundredth original
DATA packet. Robotweax Transport recovered all 228 deliberate drops in a
60-second run. An independent Haivision SRT 1.5.7 receiver recovered all
57 drops in a 15-second run. In both tests, CBR service 101 preserved
packet positions and decoded audio and video frame hashes.

## Sender profile on the v0.4.0 port

These results cover the optional filter added to tag v0.4.0 (31c0293bb).
The upstream tag alone does not include the filter. Tests used a static
Release build with counters on an Apple M1 Ultra running macOS 27.2.1.
Each trial fed a 100 Mbps two-program multiplex from memory for about
four seconds. The application sent up to seven TS packets per message in
1 ms batches. The input included substantial null padding. The receiver
ran in a separate process over unencrypted loopback with 120 ms latency.
PID 256 selects video alone. Service 101 also includes PAT, PMT and audio.

Each row reports medians of three trials. Parentheses show the CPU range.
Sender CPU counts user and system time during input, with 100% equal to
one logical core. It excludes setup, receiver CPU and final drain. The
receiver verified payload totals and message numbers in order after drain.
All 33 trials completed with zero retransmissions counted during input.
Delivery p99 measures time from just before send to receiver API return.

| MAXBW | Selection | Output Mbps | CPU % (range) | Channel passes/s | Wait returns/s | Fallback passes/s | Delivery p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| fixed | Unfiltered | 100.00 | 12.5 (12.4–43.3) | 4,878 | 4,790 | 0 | 120.39 |
| fixed | Service 101 | 8.40 | 2.6 (2.6–8.9) | 5,434 | 348 | 4,730 | 122.13 |
| fixed | Service 101 | 15.52 | 4.0 (3.9–7.4) | 11,633 | 425 | 10,440 | 122.12 |
| fixed | Service 101 | 25.62 | 5.4 (5.3–8.4) | 17,845 | 572 | 16,042 | 122.14 |
| fixed | PID 256 | 8.15 | 7.1 (2.8–8.9) | 1,397 | 299 | 1,010 | 122.20 |
| fixed | PID 256 | 15.27 | 5.8 (4.7–9.7) | 9,500 | 371 | 8,527 | 122.16 |
| fixed | PID 256 | 25.37 | 5.6 (5.5–13.0) | 19,797 | 544 | 17,994 | 122.15 |
| default | Service 101 | 25.62 | 6.2 (4.0–7.6) | 1,867 | 520 | 783 | 122.13 |
| default | Unfiltered | 100.00 | 10.9 (10.1–26.6) | 2,358 | 1,976 | 0 | 120.39 |
| relative | Service 101 | 25.62 | 10.9 (5.9–17.2) | 7,229 | 2,380 | 4,806 | 122.11 |
| relative | Unfiltered | 100.00 | 13.2 (13.0–37.1) | 4,533 | 4,518 | 0 | 120.48 |

Fixed uses SRTO_MAXBW of 50,000,000 bytes/s. Default uses -1 and relative
uses 0. Both endpoints used the same setting. In v0.4.0 positive values
select a fixed pacing rate. The earlier development build used a positive
value as a ceiling on the adaptive rate. A comparison using the same setting
therefore includes a change in pacing policy.

At 25.62 Mbps in fixed mode, channel passes fell from about 959,000/s
on the previous branch (a029ed086) to 17,845/s. The median sender CPU
fell from 83.2% to 5.4% of one core. About 99.5% of the remaining UDP
receive probes returned empty. The scheduler still uses its fallback
but performs far fewer passes per DATA packet. The earlier CPU harness
omitted per-message delivery timestamps. The difference in bandwidth
semantics also prevents isolating the scheduler's contribution.

Channel passes count calls to the channel worker. Wait returns count
scheduler condition-variable returns including timeouts. Fallback passes
count immediate resubmissions when the desktop scheduler detects coarse
timers. The process-wide interrupt wakeup counter in the CSV also covers
the application thread. These counts measure different events.

Isolated PID and service processing used less than 0.04% of a core at the
input rate in five repeated in-memory trials per fixture and mode. This
excludes socket calls and queueing. The results support keeping the v0.4.0
scheduler for this workload. CPU varied across short runs. Before tuning
the fallback, measure sustained multi-sender throughput, loss, burst
spacing and delivery tails on the deployment hardware.

The raw sender counters are in `benchmarks/results/service-filter-sender-v040.csv`.
The isolated estimates are in `benchmarks/results/service-filter-isolated-v040.csv`.

## Reproducing transport checks and optional throughput sweep

Use a Unix static build, Python 3.10+, FFmpeg and TSDuck on PATH. From
the source root, run:

```sh
cmake -S . -B build-filter -DCMAKE_BUILD_TYPE=Release \
  -DROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER=ON -DROBOTWEAX_SRT_BUILD_BENCHMARKS=ON
cmake --build build-filter --target robotweax_srt_service_filter_benchmark --parallel
python3 benchmarks/run_service_filter.py \
  build-filter/robotweax_srt_service_filter_benchmark build-filter/results
```

Use a fresh output directory. The script writes TS captures, extracted
PCRs, timing diagnostics and `trials.csv`. Add `--trials 0` for independent
transport checks alone. The reference input SHA-256 was
`3ec2c4d75f0eb1a8c7f8c01cbf81f87b245f828eefc25aad022561276f957a57`.
The optional 10–200 Mbps sweep measures combined process CPU for both
endpoints, including drain. Its timing and CPU scope differ from the
sender-only measurements above. See [encrypted loopback instructions](packet-filter.md#reproduce-the-impaired-loopback-test)
for the impairment test and independent receiver option.
