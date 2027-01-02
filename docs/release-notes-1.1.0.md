# Robotweax Transport 1.1.0 migration notes (unreleased)

This development build reports project version `1.1.0`, shared-library
ABI `1` and compatible SRT API `1.5.7`. The version alone cannot identify
a qualified binary. Keep the product commit, build profile and installed
library digest with every result. [RC1 preparation](https://github.com/Robotweax/transport/issues/747)
precedes [final qualification](https://github.com/Robotweax/transport/issues/724).
The [1.0.1 compatibility matrix](compatibility.md) remains the published baseline.

## Classical peer authentication

Transport 1.1 deprecates classical P-256 PEERAUTH v1 for new sensitive links.
This includes both `HYBRID_PSK` (P-256 with a passphrase) and `PASSWORDLESS`.
The v1 options, external signer and wire protocol remain supported in 1.x.
The [stability policy](stability-policy.md) reserves removal for a major
release. Existing applications need no changes to keep using v1.

Upgrading the library leaves peer authentication off on new sockets. It does
not convert existing keys or change standard SRT passphrase handling.

## Move a Caller/Listener link to v2

1. Check both installations for PQC support. Require OpenSSL 3.5 or later
   and configure with `-DROBOTWEAX_SRT_ENABLE_PQC=ON` for a required build.
   Windows BCrypt and Rendezvous do not support v2 in this profile.
2. Select the same [PEERAUTH v2-KEM suite](experimental-peerauth-v2.md) at
   both ends. Prefer `0x0003` (P-384 + ML-KEM-1024) for new sensitive
   deployments. Suite `0x0002` (X25519 + ML-KEM-768) remains supported.
   Generate fresh suite-specific credentials and exchange authenticated
   public pins before cutover. A v1 P-256 pin cannot serve as a v2 pin.
3. Configure `SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE`,
   `SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS` and
   `SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED` on new sockets before connecting
   or listening. Keep v1 policy off on those sockets. Verify the connected
   peer with `SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID` and check its rights
   for the requested stream before forwarding.
4. Test reconnect and rejection of an untrusted pin on a staged route.
   If v2 is required, stop on a configuration or authentication failure.
   Never retry that route with weaker settings. Preserve a separately
   qualified standby that meets the same policy.

The [strict UDP bridge example](udp-srt-bridge.md#require-a-hybrid-peer-and-a-stream-grant)
shows the two endpoint configurations and the T02 refusal tests.

## Handshake and media under loss

The [T05 test matrix](experimental-peerauth-v2.md#transport-11-publication-and-loss-checks-t05)
covers both hybrid suites, one-way and duplex live traffic, File/Stream
duplex, reconnects and delayed key updates. It distinguishes public API
refusals from combinations still awaiting release qualification. The strict
bridge profile and wire format are unchanged.

## Active grant revocation

The UDP bridge now rechecks `--peer-auth-grant-file` on active sessions.
Keep the grant available throughout the connection. Withdrawal or a failed
read stops forwarding and exits without retry. A Listener with
`--reconnect on` refuses a newly connected peer that its valid grant does not
name and keeps listening. See
[rotation and revocation](udp-srt-bridge.md#rotate-and-revoke-access) before
replacing a pin or grant file. Pin-only mode is unchanged.

## Session reporting changes

The UDP bridge and RTP gateway no longer print peer public keys, fingerprints
or key IDs. Update consumers to use `peer_verified` for verification status.
Use [per-leg session reports](udp-srt-bridge.md#per-leg-session-reports) to
distinguish the requested profile from the connected suite. Missing readings
are distinct from disabled protection. The public socket API is unchanged.

## Reproduce the T01 baseline check

Use a checkout containing the [1.0.1 commit](https://github.com/Robotweax/transport/commit/87144bd010f2f678ea4d9b5254e816c0e9e7f133)
on Linux or macOS with a C11 compiler, CMake and loopback UDP available.

```sh
cmake -S . -B build-t01 -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DROBOTWEAX_SRT_BUILD_TESTS=OFF -DROBOTWEAX_SRT_BUILD_TOOLS=OFF \
  -DROBOTWEAX_SRT_BUILD_EXAMPLES=OFF -DROBOTWEAX_SRT_BUILD_BENCHMARKS=OFF
cmake --build build-t01 --parallel 4
cmake --install build-t01 --prefix "$PWD/build-t01/stage"
python3 tests/verify_v050_abi_dropin.py --t01 --repo-root . \
  --pr-install-dir build-t01/stage --output-json build-t01/t01.json
```

The check compares preprocessed C declarations and macros in the six installed
headers for the host, ignoring changes to the implementation minor, patch and
version string. It also checks the optional MAXREXMITBW declaration, export
manifest, AES-GCM fixtures, legacy wire digest and v2 vectors. This conservative
freeze flags even additive declaration changes for explicit review.

The verifier compiles a C client against 1.0.1, then runs the identical binary
with each library. It checks the loaded library, authentication defaults,
encrypted reconnects and group lifecycle. CI retains the original 1.0.0 check.
The JSON records the actual candidate version. A development run must be
repeated on the versioned 1.1 candidate before [T01](https://github.com/Robotweax/transport/issues/725)
can close. Mixed-version network interoperability is tracked separately in
[T06](https://github.com/Robotweax/transport/issues/730).

## Reproduce the T06 peer matrix

The Linux experimental interoperability job runs the following checks on
IPv4 loopback and saves `t06.json` with its experimental evidence. Each row
names a Caller and Listener. Resolve those names in `peers` for the actual
project versions and Git revisions. Earlier development runs reported
1.0.1. Collect new evidence on the frozen 1.1.0 product revision.

| Pair | Coverage | Expected result |
| --- | --- | --- |
| 1.0.1 ↔ development | X25519 + ML-KEM-768 and P-384 + ML-KEM-1024, each in both roles | Ten exact UDP datagrams per case, verified peer, ACP1 and a stream grant on the development side |
| 1.0.1 ↔ development | v1 hybrid PSK and passwordless, each in both roles | Ten exact datagrams per case and verified ACP1 sessions |
| 1.0.1 ↔ development | Compatible AES-128 CTR and GCM | Both directions match the expected digest |
| Haivision 1.5.7 ↔ development | Compatible AES-128 CTR | Both directions match the expected digest |
| Haivision AEAD preview ↔ development | Explicit AES-128 GCM | Both directions match the expected digest |
| Strict development Caller → standard 1.0.1 Listener | Each v2 suite, peer authentication off on the Listener | Caller refuses setup without publishing a connection. No output datagrams. |

Use Linux or macOS with Git, tar, Python 3.10+, CMake, C++20 and OpenSSL
3.5+ available to CMake and pkg-config. Run from a checkout containing
the T01 baseline and the v1.0.2 commit. The runner builds archived `HEAD` and the pinned peers
as static Release builds. Commit transport changes before collecting release
evidence. The two upstream pins below come from the CI workflow.

```sh
ref=$(mktemp -d)
git init -q "$ref"
git -C "$ref" fetch --no-tags --depth=1 https://github.com/Haivision/srt.git \
  899348d8318eb9a3c5a5b6ec43c4a1114288773a d99d2e1a3b1a213b03c7dfbea5133898935fdeea
python3 interop/run_t06_interop.py --haivision "$ref" --compatible-recovery --output build-t06/t06.json
```

The runner compares T01 fixtures and compiles the frozen legacy encoder
probe against 1.0.1 and development. Baseline compatible transfers use 191 packets
of 1,200 bytes before key preannouncement. The standard peers exercise
the existing passphrase derivation and packet encoding. Keep the native
key derivation and packet layout tests in the qualification evidence.
The matrix adds no protocol modes. Repeat it against the versioned 1.1
candidate after T02 and T05 evidence is accepted.

### Compatible Live encryption and recovery (#750)

The additional `compatible_recovery` rows test each pair twice, exchanging
Caller and Listener roles. The Caller sends the payload. The stable revision
is the v1.0.2 product commit `fdc6715eb6fd4dab72270f6f66959ffffe71c529`.
Keep the 1.0.1 baseline above for historical compatibility.

| Pair in either role | AES-128 CTR | AES-128 GCM |
|---|---|---|
| Transport 1.0.2 and 1.1 development | Test | Test explicitly |
| Either Transport line and the pinned Haivision 1.5.7 build | Test | Excluded |
| Either Transport line and the pinned Haivision AEAD preview | Excluded | Test explicitly |

The runner rejects unlisted pairs before starting a peer. Select the profile
from known endpoint capabilities. Never infer GCM support from a successful
connection or silently retry with CTR. A peer with unknown capabilities
remains unqualified. This policy limits the test matrix and does not change
runtime negotiation or establish strict PeerAuth support.

Each of the 12 transfers sends 800 messages of 1,200 bytes with a refresh
interval of 256 and preannouncement of 64. The relay drops DATA packet
384. Require three key selector transitions, encrypted retransmission of
that packet using its original selector, a complete trace and an exact
payload digest. Record only the summary alongside the pinned peer metadata.
Run `ctest -R demo_crypto_mismatch --no-tests=error` on both Transport
lines to confirm mismatched CTR and GCM modes refuse media in both roles.

Keep the 1.0.2 compatibility scope unchanged. Require installed-candidate
results before approving 1.1. File, grouped and Rendezvous recovery need
separate evidence. A Live pass cannot qualify those topologies.

## Verify installed packages (T07)

A PQC-capable library still starts with peer authentication off. Applications
must explicitly request the suite and verify the peer before forwarding.
The [T07 gate](https://github.com/Robotweax/transport/issues/731) builds and
installs shared Release packages in isolated prefixes. A separate CMake
project uses `find_package(RobotweaxTransport)` and the installed target to
compile the UDP bridge. Each process checks the loaded library against the
expected installed file before using it.

| Provider | Build request | Expected behavior |
| --- | --- | --- |
| OpenSSL 3.5+ on Linux, macOS and Windows | ON | Default suite off. Explicitly select each v2 suite, verify the peer, ACP1 and stream grant, and compare the delivered datagram. |
| Same OpenSSL | OFF | Compatible traffic works. Both v2 suite reads and writes return `SRT_EINVOP`. |
| OpenSSL 3.0–3.4 | AUTO and ON | AUTO installs a compatibility library. ON must fail configuration. |
| Windows BCrypt | AUTO and ON | AUTO installs a compatibility library. ON must fail configuration. |

The same executable built against the ON package also runs with the OFF
library and, on Windows, the BCrypt library. For both suites it must refuse
configuration before connecting and deliver zero media. The test uses public
T01 identities only on IPv4 loopback. Never deploy those identities.

For each enabled suite, the installed bridge exercises six caller departures
during setup. The listener must serve the next authorized transfer. The
`installed_controls` report counts only refusals observed before connection
publication. A departure after publication can produce a normal disconnect,
so zero observed setup refusals leaves that timing path unconfirmed.

With a missing Stream ID, a missing, malformed or wrong-operation local grant
must stop the listener without media. A valid grant must allow the listener
to refuse the first attempt and admit an authorized second attempt. Each
suite records five outcomes alongside the consumer and library SHA-256
digests. The same recovered datagram counts once per successful case.

Run from the checkout with Python 3.10+, CMake, a C++20 compiler and a
dynamic OpenSSL installation visible to both CMake and the platform loader.
Use the second command in an environment with the older OpenSSL provider.
Pass `-DOPENSSL_ROOT_DIR=/path/to/openssl` to select a nondefault prefix.

```sh
python3 tests/package_consumer/t07/run.py --output build-t07/installed.json
python3 tests/package_consumer/t07/run.py --older --output build-t07/older.json
```

The JSON records revision, provider version, build request, resolved support,
binary SHA-256 digests and per-suite outcomes. Compare the consumer digest
across the successful and wrong-library cases. Release qualification still
requires the versioned 1.1 candidate and accepted T01 and T02 evidence.

## Plan and score T08 network trials

[T08](https://github.com/Robotweax/transport/issues/732) proposes limits
for approval before measurements. The offline tool prepares an attempt
schedule and scores recorded samples. It does not collect measurements or
approve a release.

Generate one plan per runner. Replace every null with a pinned value, including
the numeric peak RSS ceiling in bytes, setup limit, impairment seed, reordering
policy, admission workload and digests of the installed binaries. Use the same
hardware, process limits, provider, build flags, payload and bitrate for both
revisions. The candidate library digest must differ from the baseline's. One
consumer executable may run against both libraries. Keep hostnames, keys and
private paths out of the plan.

```sh
python3 tools/qualify_t08.py draft > plan.json
# Fill in the runner and artifact fields before computing the fingerprint.
python3 tools/qualify_t08.py fingerprint --plan plan.json
```

Record the plan and fingerprint in the approval record. Set `T08_APPROVED`
from that record. The digest check detects drift. Approval itself is external.
Each change requires a new review before collection.

```sh
python3 tools/qualify_t08.py schedule --plan plan.json \
  --approved-sha256 "$T08_APPROVED" > schedule.jsonl
# Collect raw observations for the scheduled attempts before scoring.
python3 tools/qualify_t08.py score --plan plan.json \
  --approved-sha256 "$T08_APPROVED" --samples samples.jsonl > summary.json
```

Both suites run on IPv4 and IPv6 at 1,280 and 1,500 byte MTUs. Each of the
24 combinations of suite, IP version, MTU and path has 1,000 paired attempts
per build. Each pair uses the same seed and alternates which revision goes
first. Keep all 48,000 rows, including failures.

| Path | RTT | Random loss | Candidate completions required |
| --- | --- | --- | --- |
| Clean loopback | Local | 0% | 1,000 |
| Loss | 50 ms | 1% | 990 |
| Loss with reordering | 100 ms | 3% | 950 |

Preserve each schedule row and append these fields from the collector.

| Fields | Meaning |
| --- | --- |
| `status`, `elapsed_us` | `completed`, `refused`, `timed_out` or `failed`. Measure from connect to first verified media or terminal outcome. Enforce a 10 s deadline. |
| `observed_suite`, `verified_media` | Actual connected suite or null before confirmation. True requires verified endpoints, authorization and matching media bytes. |
| `cpu_us`, `peak_rss_bytes`, `peak_setups` | Combined endpoint CPU, maximum per-process RSS and peak concurrent listener setups. Exclude the impairment proxy. |
| `setup_bytes` | Bidirectional wire bytes during the measured interval, including retries. The summary divides total bits by total measured seconds. |
| `early_publication`, `unauthorized_media`, `downgrade`, `stale_key_reinstalled` | Boolean observations. Any true value blocks the cell. Never substitute false for a missing observation. |

The network report includes Wilson 95% completion intervals, nearest-rank
p50/p95/p99 latency and CPU per completion including failed attempt costs.
Candidate p95 and CPU may each increase by at most 15% over the matching
1.0.1 cell. No cross-suite averaging or automatic baseline substitution is
permitted. Exit 1 identifies blocked cells. Exit 2 rejects invalid evidence.
Retain failed runs and collect a fresh matrix for retest.

Network results alone cannot satisfy T08. Admission measurements and a
24-hour soak per suite still require separate evidence of both directions,
at least 100 observed rotations and 20 reconnects, bounded setup state,
stable memory and no unsafe publication or stale-key reinstalls. Final
qualification requires accepted T03, T05 and T07 evidence.

## Verify a staged T09 candidate

[T09](https://github.com/Robotweax/transport/issues/733) requires accepted
T06, T07 and T08 evidence before sign-off. Stage only the qualified build.
Complete platform signing first. Follow the
[offline signing procedure](https://github.com/Robotweax/transport/blob/main/keys/README.md)
with both signatures and the additive `SHA256SUMS-all` format. Keep private
keys offline. Freeze the complete flat asset directory read-only.

On each of two clean machines use a trusted checkout, Python 3.10+ and
OpenSSL 3.5+. Provision the two public PEMs separately from the assets.
Obtain the current approved tag, commit, tag object, public build profile,
SHA-384 of the exact `SHA384SUMS` bytes and both SPKI DER SHA-256 pins
from an independently authenticated release record. Use lowercase hex.
Refuse stale or unavailable records. Never derive expected values from
the download. Revoke the previous record when replacing a candidate,
including rebuilds of the same revision.

```sh
python3 tools/qualify_t09.py --release-dir "$STAGE" --keys-dir "$PUBLIC_KEYS" \
  --tag "$TAG" --commit "$COMMIT" --tag-object "$TAG_OBJECT" --profile "$PROFILE" \
  --manifest-sha384 "$APPROVED_SHA384" --mldsa-spki "$ML_PIN" \
  --slhdsa-spki "$SLH_PIN" > staging.json
```

Save output outside the stage. Block installation on any nonzero exit.
The verifier checks ML-DSA-87 then SLH-DSA-SHA2-256f before hashing assets,
recomputes both inventories, checks the canonical metadata and compares
signed tag provenance. The profile is an operator label. Match it against
build evidence separately. Compare the two JSON reports and retain both
with signed checksums, verifier revisions and OpenSSL versions. Verify
native OS signatures and signer identities under platform policy before
installing from the same immutable snapshot.

Run `python3 -m unittest interop/tests/test_t09_release.py` for synthetic
acceptance and rejection cases. These tests use disposable keys. A separate
approved recovery exercise must document authorization, backup key custody,
offline signing of an isolated fixture, independent verification, rejection
of an unapproved key and restoration of normal custody. Record the policy
reference and sanitized results. A second signature alone cannot establish
recovery readiness. This verifier never permits backup-only installation.

## Rehearse rollback and prepare the T10 decision

[T10](https://github.com/Robotweax/transport/issues/734) depends directly
on T04 and T09. Review all nine gates for the same immutable candidate.
An earlier branch check or a successful staging command cannot establish
gate acceptance.

### Two-maintainer rehearsal

1. Use an isolated route and synthetic media. One maintainer operates the
   cutover and another independently observes both endpoints. Record their
   distinct aliases, UTC times, approved builds, policy and expected results.
   Verify a separately qualified standby against current release, peer,
   suite, revocation and stream-grant policy. If unavailable, keep the
   route stopped. Never reinstall a superseded release.
2. Follow the Caller/Listener migration above. Confirm authorized media,
   then withdraw the test grant. Observe forwarding stop. Stop the
   candidate and confirm no automatic retry or fallback. Record the
   interruption and compare it with the support runbook's recovery target.
3. Switch both ends to the standby using fresh sessions and current
   policy. Keep withdrawn access revoked. Confirm the expected peer and
   suite, rejection of the revoked grant and absence of unauthorized media.
   Exercise an authorized stream and reconnect. If any check fails, stop
   forwarding and escalate under the support runbook.
4. Record commands, observations, elapsed time, failures and both reviews
   in the rollback log. Retest corrections before publishing the tested
   migration guide. Keep private details and findings in restricted records.

### Prepare an unsigned record

With Python 3.10+, copy the agreed T09 report unchanged to
`review/staging.json` after independently checking both machine reports
against the current approval record. Work outside the signed asset tree.

```sh
python3 tools/qualify_t10.py draft review > review/review.json
# Complete the evidence review below before running the next command.
python3 tools/qualify_t10.py review review > decision.json
```

Use regular, nonempty files in a frozen review directory. Hash exact
file bytes with SHA-384 (lowercase hex, e.g. `openssl dgst -sha384 T01.md`).

- Supply `T01.md` through `T09.md`. Each acceptance note must identify the
  reviewed staging report digest, manifest digest, revision, profile,
  steps, results, underlying evidence and reviewer. Enter its hash as
  `evidence_sha384` and the independently reviewed staging report hash as
  `candidate_sha384`. Set `accepted` only after review. T09 includes OS
  signing, recovery and both independent verifications.
- For each key in `documents`, provide the corresponding `<key>.md` and
  enter its hash. Cover approved scope, exclusions, support runbook,
  dependency versions, external review, shipping findings summary,
  published migration guide, rollback log and decision notes.
- Enter two distinct lowercase maintainer aliases and actual Boolean
  observations. Record counts of unresolved shipping-path findings.
  Any high or critical finding blocks review. Use `cleared` only for
  completed external review of this scope. Pending review blocks signature
  preparation under this conservative procedure. Restrict claims to
  observed test results and withhold deployment.

Exit 2 means invalid or missing evidence, 1 means blocked and 0 means
ready for owner review. Hash checks cannot establish the truth of notes,
maintainer identities or reviewer authority. Security and release owners
must independently check the evidence and sign the same exact decision
file under approved policy, binding the manifest digest and scope hash.
Verify both signatures before sign-off. Reopen review after any change.
Deployment always needs separate authorization.
