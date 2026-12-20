# Encryption and key rotation

Since 0.2.0, Robotweax Transport provides two encryption profiles:

| Profile | Availability | Security property |
| --- | --- | --- |
| AES-CTR | Two AUTO peers with encryption configured, or forced CTR (`SRTO_CRYPTOMODE=1`) | Payload confidentiality |
| AES-GCM | Included in every build. Select with `SRTO_CRYPTOMODE=2` | Payload confidentiality and authentication |

Compiling GCM support does not enable encryption on its own. Configure
credentials before connecting. A new GCM-capable socket reports
`SRTO_CRYPTOMODE=0` (AUTO). An AUTO listener can negotiate GCM with an
explicit GCM caller. Rendezvous requires mode `2` on both peers for GCM.

Both profiles use HSv5 key-material exchange, even/odd traffic keys, runtime
KMREQ/KMRSP rotation, and independent transmit and receive state. The
[AES-GCM contract](aes-gcm-contract.md) defines the complete GCM wire and
negotiation rules.

## Building

AES-GCM, ACP1, and peer authentication are compiled into every build and stay
off on a socket until the application selects them. No build option is needed:

```sh
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The build options `ENABLE_AEAD_API_PREVIEW`,
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1`, and
`ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH` were removed after 0.5.2. Setting
any of them to `OFF` is a configure error, so the former minimal SRT 1.5.7
profile without these extensions can no longer be built.

The public header always defines `ENABLE_AEAD_API_PREVIEW`, and the CMake
package and the pkg-config `Cflags` also export it, for source compatibility
with Haivision SRT.

OpenSSL 3 is the default cryptographic provider. Windows x64 supports
`ROBOTWEAX_SRT_CRYPTO_BACKEND=bcrypt` as an opt-in. The loaded library
reports its backend through `SRTO_ROBOTWEAX_CRYPTO_BACKEND`.
See [Windows BCrypt](windows-bcrypt.md). The library prepares key schedules
and provider contexts when it installs a key, and packet processing reuses
them.

## Socket configuration

Configure encryption before `srt_connect` or `srt_listen`. Accepted sockets
inherit the Listener's policy and complete negotiation during HSv5 setup.

| Option | Type | Public contract |
| --- | --- | --- |
| `SRTO_PASSPHRASE` | byte string | Empty disables encryption; a non-empty value must be 10–80 bytes and remains write-only |
| `SRTO_PBKEYLEN` | `int32_t` | `0`, `16`, `24`, or `32`; selects default/negotiated, AES-128, AES-192, or AES-256 key length |
| `SRTO_ENFORCEDENCRYPTION` | Boolean | Defaults to true; rejects a peer that cannot satisfy the configured encryption policy |
| `SRTO_KMREFRESHRATE` | nonnegative `int32_t` | Traffic-key refresh interval in consumed DATA sequence numbers, effectively capped at `2^30`; zero selects compatible default behavior |
| `SRTO_KMPREANNOUNCE` | nonnegative `int32_t` | Minimum number of consumed sequence positions before refresh at which the next key is announced; the runtime may announce earlier; zero selects the default minimum |
| `SRTO_KMSTATE` | read-only | Legacy: `SRTO_SNDKMSTATE` on a socket with `SRTO_SENDER` set, otherwise `SRTO_RCVKMSTATE` |
| `SRTO_SNDKMSTATE` | read-only | Transmit key-material state |
| `SRTO_RCVKMSTATE` | read-only | Receive key-material state |
| `SRTO_CRYPTOMODE` | `int32_t` | `0` AUTO, `1` CTR, `2` GCM; compiled into every build; after connecting, the active suite or `0` without encryption |

The library rejects invalid passphrase lengths before it copies or derives
key material. It never truncates a value longer than 80 bytes into a
different shared secret.

Some reference peers leave the handshake encryption field at `0` when
`SRTO_PBKEYLEN` is unset. This means that the peer advertises no encryption
length. The key material carries the length. Callers and listeners accept
this form.
A nonzero advertisement must match the corresponding key material.

For HSv5 Caller/Listener connections, the caller keeps an explicit
`SRTO_PBKEYLEN`. A different nonzero length in the listener's INDUCTION
response fails establishment with `SRT_ESECFAIL` and `SRT_REJ_BADSECRET`. The
caller does not silently change its key length. An unset caller may adopt the
listener's advertised length, with AES-128 used when neither side selects one.
This policy is stricter than the reference's role-dependent conflict
resolution, which can override an explicit length. See the
[reference option contract](https://github.com/Haivision/srt/blob/v1.5.7/docs/API/API-socket-options.md#srto_pbkeylen).

A listener's `SRTO_PBKEYLEN` selects an advertised/default length, rather than
an allowlist of permitted incoming lengths. In particular, a value set in the
listen callback does not change the length of an already supplied, valid
KMREQ. The final CONCLUSION response reports the accepted key length, and
`SRTO_PBKEYLEN` on the connected socket reports that length. This option does not
provide a per-key-length admission allowlist. Wrong passphrases and inconsistent KMREQ
advertisements still fail under enforced encryption. These Caller/Listener
rules do not change Rendezvous role or key-length selection.

### AES-CTR example

```c
const char passphrase[] = "replace-with-a-high-entropy-secret";
int key_length = 32;

srt_setsockopt(sock, 0, SRTO_PASSPHRASE,
               passphrase, (int)(sizeof(passphrase) - 1));
srt_setsockopt(sock, 0, SRTO_PBKEYLEN,
               &key_length, (int)sizeof(key_length));
```

Use the same passphrase policy at both endpoints. The application can query
the selected key length and key-material state after establishment.

### AES-GCM example

AES-GCM is compiled into every build and selected per socket with `SRTO_CRYPTOMODE`:

```c
const char passphrase[] = "replace-with-a-high-entropy-secret";
int key_length = 32;
int crypto_mode = 2;

srt_setsockopt(sock, 0, SRTO_PASSPHRASE,
               passphrase, (int)(sizeof(passphrase) - 1));
srt_setsockopt(sock, 0, SRTO_PBKEYLEN,
               &key_length, (int)sizeof(key_length));
srt_setsockopt(sock, 0, SRTO_CRYPTOMODE,
               &crypto_mode, (int)sizeof(crypto_mode));
```

After connection, query `SRTO_CRYPTOMODE` and require effective value `2`.
This prevents an application from treating a CTR session as authenticated.
An unencrypted connection reports `0`, as does a connection whose peer holds no
usable key (see below), so the check also rejects both.

## Roles and transport modes

AES-CTR supports the normal Robotweax 0.2 encryption features across
Caller/Listener and Rendezvous, IPv4 and IPv6, Live/Message and File/Stream,
supported FEC, and Broadcast/Backup groups.

AES-GCM supports these exact transport bundles:

| Bundle | Settings | Roles |
| --- | --- | --- |
| Live/Message | LiveCC, TSBPD on, Message API | Caller/Listener and Rendezvous over IPv4/IPv6 |
| File/Stream | FileCC, TSBPD off, Stream API | Caller/Listener and Rendezvous over IPv4/IPv6 |
| Control/Message | FileCC (`control-v1`), TSBPD off, ordered Message API | Matching Robotweax profiles |
| Sensor/Message | LiveCC, TSBPD off, required `fec-sensor-v1` | Matching Robotweax profiles |

Control/GCM and Sensor/GCM, added in 0.2.8, require a passphrase and enforced
encryption. See the [complete bundle contract](aes-gcm-contract.md#valid-transport-bundles)
for setup errors and role restrictions. These private profiles do not extend
Haivision interoperability claims.

Set `SRTO_TRANSTYPE=SRTT_FILE` to select the File/Stream bundle atomically.
Incoherent partial mutations fail with `SRT_EINVPARAM` rather than leaving a
partly changed connection profile.

The ordinary `fec` filter combines with GCM in Live/Message. Sensor/GCM uses
its required `fec-sensor-v1` filter with TSBPD disabled. GCM plus File/Stream
plus FEC is invalid in either option-setting order. Control does not allow FEC.

For Rendezvous GCM, both peers must set explicit mode `2`. The library
rejects AUTO/GCM and CTR/GCM pairs instead of downgrading them. In
Caller/Listener, an explicit GCM Caller may negotiate GCM through an AUTO
Listener. All other CTR/GCM mismatches fail.

## AES-CTR wire profile

AES-CTR encrypts only the DATA payload. The SRT DATA header remains clear.
The header's key bits select no key, the current even key, or the current odd
key.

- Stream keys are 128, 192, or 256 bits.
- A 128-bit salt and traffic key are generated with the provider's secure
  random generator.
- The key-encrypting key is
  `PBKDF2-HMAC-SHA1(passphrase, last_8_bytes(salt), 2048, key_length)`.
- Stream keys are wrapped with RFC 3394 AES Key Wrap.
- The 128-bit CTR block uses the network-order packet sequence in bytes 10–13,
  XORed with the first 14 salt bytes; bytes 14–15 begin at zero for the AES
  block counter.
- Initial KMREQ/KMRSP records follow HSREQ/HSRSP during HSv5 establishment.
- Runtime rotation uses User-Defined control subtypes 3 (KMREQ) and 4 (KMRSP).

AES-CTR does not cryptographically detect DATA-payload modification. Use GCM
or an application-level integrity mechanism where authentication is required.

## AES-GCM wire profile

GCM uses the same passphrase, salt, wrapping, KMREQ/KMRSP, selector, and
rotation framework, but accepts only the `(cipher=4, authentication=1)` suite.
The default CTR suite is `(cipher=2, authentication=0)`. The library rejects
mixed pairs before key-state mutation.

For every DATA packet, GCM:

1. derives a 12-byte IV from the first 12 salt bytes and the network-order
   31-bit packet sequence;
2. authenticates the complete clear DATA header in network order, with only
   the retransmission bit normalized to zero;
3. encrypts the plaintext; and
4. appends a complete 16-byte tag.

The transmitted DATA body is `ciphertext || tag`. No shorter tag, alternate IV
size, host-order AAD, or surplus protected bytes is accepted.

The GCM tag is part of MSS and packet-filter resource accounting but not part
of application byte statistics. Validated unfiltered plaintext ceilings are
1440 bytes for IPv4/MSS 1500, 1420 bytes for IPv6/MSS 1500, and 1200 bytes for
IPv6/MSS 1280. FEC reserves its recovery header before the tag is subtracted.

## Key rotation

Transmit and receive directions own separate even/odd key pairs. The initiator
creates the initial key. The responder installs and acknowledges it during the
HSv5 exchange. Before sending DATA, each Robotweax endpoint generates an
independent transmit key and confirms it using the existing runtime
KMREQ/KMRSP exchange. Unless `SRTO_SENDER=1` is configured (or session
authentication, peer authentication, or a shared multicast transmit schedule is
active), a receive-only endpoint defers transmitting that initial directional
KMREQ until its first outbound DATA send. `SRTO_SENDER` set on a listening
socket is inherited by accepted sockets. This lets a receive-only connection use
the peer's handshake key without triggering a key change on a single-key-state
peer. The request uses the selector the handshake key leaves free (normally
odd) and keeps the handshake salt. In default mode, the handshake key is
retained for receiving DATA from a legacy peer. Later rotations proceed
independently in each direction.

After an encrypted connection is established, `SRTO_RCVKMSTATE` can report
`SECURED` while `SRTO_SNDKMSTATE` reports `SECURING`. With deferred key exchange,
`SRTO_SNDKMSTATE` stays `SECURING` until the application queues outbound DATA
and the peer confirms the initial directional key. Applications checking
encryption readiness before sending should require
`SRTO_RCVKMSTATE=SECURED` and accept either `SECURED` or `SECURING` for
`SRTO_SNDKMSTATE` (or set `SRTO_SENDER=1` on both endpoints). The library
holds queued DATA until the peer confirms the key, with no plaintext fallback.
It retries lost key messages without changing the pending key, and stale
handshake acknowledgements cannot release DATA. After the encrypted handshake
succeeds, a key-control error cannot downgrade this confirmation phase to
plaintext. Wire formats, public options, and the C ABI are unchanged. The
extra key exchange can add startup latency.
This initial direction-separation behavior is included in the 0.2.3 source
tree, not in previously released 0.2.2 binaries. See the
[0.2.3 release notes](release-notes-0.2.3.md) for qualification status.

### Shared handshake key for peers with one key state

Direction separation relies on the peer keeping independent transmit and
receive keys. Haivision SRT does. Black-box observation of two independent
implementations shows one key state per connection instead:

| Peer | Reaction to the directional KMREQ | Effect in the default mode |
| --- | --- | --- |
| gosrt 0.11.0 | Confirmed, then used for its own DATA under the same selector | One-way sending or receive-only operation works without rotation. If Robotweax announces a key, gosrt's subsequent DATA uses that key (see below). |
| zsiec/srtgo 0.4.0 | Confirmed. Its own DATA stays on the handshake key | Works in both directions |

Robotweax does not install its own transmit key for receiving. DATA that a
peer encrypts with that key is indistinguishable from a reflected copy of
what this end sent and is never delivered as the peer's payload. What happens
to it depends on the receive slot of the selector it names:

- While that slot is empty, the DATA is refused and counted as
  undecryptable. This is the case from setup until this end's first key
  rotation, because the directional key uses the selector the handshake key
  does not.
- After a rotation the transmit key can sit on a selector whose receive slot
  still holds the handshake key or a key the peer announced. AES-CTR has no
  integrity check, so such DATA is then decrypted with that other key and
  delivered as wrong bytes, without an error. AES-GCM rejects it.

With the default refresh rate the first rotation comes after about 16.7
million packets. An application that sends and receives with gosrt needs the
shared-key option below for AES-CTR transfers without rotation.

The default mode separates the directions only if the peer does. A peer with
one key state that adopts the announced key and also sends DATA puts the same
key, salt and sequence numbers on the wire in both directions, whether or not
this end delivers what it receives. An observer of both directions then
learns the XOR of the two payloads at equal sequence numbers, as described
for the option below. Sending to such a peer keeps direction separation only
while the peer sends no DATA of its own.

Releases through 0.3.6 announced the directional key under the handshake
key's selector with a fresh salt. gosrt ignored that request, so no DATA was
sent at all. zsiec applied the new salt to the handshake key it kept sending
with, and Robotweax delivered wrong bytes without an error.

`SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY` (`0x01000022`, pre-connect `int32_t`,
default 0) set to 1 makes a caller/listener connection use the handshake key
in both directions, as Haivision SRT itself does, and announce no separate
transmit key. DATA is released as soon as the handshake completes. An accepted
socket inherits the listener's value. Later rotations still proceed
independently in each direction. A refresh request from the peer may repeat
the shared handshake key next to its successor and is accepted.

The option is local policy and is not negotiated. It may be set on one end
only. A default Robotweax peer still announces its own transmit key, which the
shared end installs for reception.

The option gives up direction separation for that connection, and with it IV
uniqueness across the two directions. Both directions then use one key and
one salt, a listener starts its DATA at the caller's initial sequence number,
and the IV is formed from the salt and the sequence number alone. Two packets
with the same sequence number, one in each direction, are encrypted with the
same key and IV until that key is rotated. This is the wire behavior of a
Haivision SRT session and of every session with a peer that keeps one key
state, whichever end Robotweax is. With AES-CTR an observer of both
directions learns the XOR of the two payloads at equal sequence numbers, and
with it either payload once the other is known or guessable.

- AES-GCM refuses the option, because a repeated GCM nonce forfeits
  authenticity. `SRTO_CRYPTOMODE` 2 together with the option fails with
  `SRT_EINVPARAM` at connect or listen, and a shared end that leaves the mode
  open rejects a peer that selects AES-GCM with BADCRYPTOMODE.
- Groups, Rendezvous, session authentication and ACP1 refuse it with
  `SRT_EINVPARAM` at connect or listen.
- A listener checks the accepted socket again after the listen callback. A
  callback that completes the combination with session authentication, ACP1
  or AES-GCM gets the caller rejected with `SRT_REJ_UNSECURE`. A group join that the
  callback otherwise admits is rejected with `SRT_REJ_GROUP` if the callback
  enables the shared handshake key.

For gosrt, use the option when the connection must receive DATA after it has
announced its own transmit key, for example when exchanging DATA in both
directions or when `SRTO_SENDER=1` triggers the announcement. A receive-only
connection with the default `SRTO_SENDER=0` can receive from gosrt in default
mode without rotation. Use default mode between Robotweax peers.

Qualification ran on macOS arm64 loopback with AES-128-CTR. In default mode it
covered a 150-message echo in both roles against Haivision 1.5.7, a
0.3.6-level Robotweax build and itself, with and without key rotation. A
13-message echo against a zsiec/srtgo 0.4.0 listener was correct. With the
option it covered a 200-message echo in both roles against Haivision 1.5.7
and against default and shared Robotweax peers, with and without key
rotation, and against a gosrt 0.11.0 listener without rotation.
Key rotation against gosrt fails with this option exactly as it does for a
Haivision 1.5.7 caller. Both stall when the caller rotates and both receive
wrong bytes when gosrt rotates. Other key lengths and AES-GCM are not
qualified.

The `gosrt interoperability` CI job checks one-way encrypted live transfers
against the pinned gosrt 0.11.0 on Linux with AES-128-CTR and without rotation.
It verifies the received bytes in both handshake orientations and data
directions with both default and shared-key modes.
See [protocol edge cases](protocol-edge-cases.md).

After initial encrypted key material has been confirmed, a local failure while
preparing the independent direction rejects connection setup, even with
`SRTO_ENFORCEDENCRYPTION=false`. It must not remove encryption and release
plaintext DATA.

Under optional encryption a listener that cannot use the caller's key
material answers with a four-byte KMRSP carrying the failure state instead
of dropping the extension: NOSECRET without a passphrase, BADSECRET with a
different one. It then reports `SRTO_RCVKMSTATE` NOSECRET or BADSECRET and
`SRTO_SNDKMSTATE` UNSECURED when no local passphrase exists. With a local
passphrase, its sender retains encryption and reports the failure state as
described below. The state occupies the first byte of the four-byte value
(`03 00 00 00` for NOSECRET), the layout the reference implementation
produces. Both byte orders are accepted on input. An incompatible cipher or
invalid key-material format reports BADCRYPTOMODE, not BADSECRET. Repeated
unusable runtime KMREQs retain the appropriate failure status. A configured
but unusable secret is not relabeled as missing.

With `SRTO_ENFORCEDENCRYPTION=false`, a receiver that cannot decrypt a DATA
packet, because it has no passphrase (NOSECRET) or could not unwrap the peer's
key (BADSECRET), counts the packet as undecryptable, acknowledges its sequence
number and discards the payload. Such data is never delivered, but the
connection stays up and the sender neither retransmits it nor stalls on flow
control. This matches the reference implementation. With enforced encryption
the same undecipherable DATA is counted and dropped without acknowledging its
sequence or ending the established session. A later valid retransmission can
still fill the gap. Plaintext DATA on a secured CTR or GCM session follows the
same nonterminal drop policy. Under enforced encryption, encrypted DATA without
a usable local crypto session is also dropped without acknowledgement. An
unencrypted session without a local passphrase continues to accept plaintext.
AES-GCM packets that fail
authentication are never acknowledged, so a forged packet cannot suppress
genuine data.

In message mode, discarding one fragment rejects the entire message, including
fragments received later. Following complete messages remain readable. Missing
sequences still require normal loss recovery. Rejection does not acknowledge
packets that have not arrived. In stream mode only the undecipherable packet
is discarded.

A side with a passphrase never falls back to plaintext, not even with
`SRTO_ENFORCEDENCRYPTION=false`. When the peer has no passphrase, a different
one, or answers the key material with a failure state, the connection is
still established, but this side keeps encrypting its DATA with its own key,
as the reference implementation does. The peer cannot decrypt these packets
and discards them. The application data is not exposed. This applies to
caller, listener and rendezvous alike. The side then reports
`SRTO_SNDKMSTATE` NOSECRET (BADSECRET for a different passphrase) and
`SRTO_RCVKMSTATE` UNSECURED if no peer key was offered, or the receive
failure state if its key material was rejected. `SRTO_KMSTATE` shows the send state on a socket
with `SRTO_SENDER` set and the receive state otherwise. `SRTO_CRYPTOMODE`
reports `0`. Such a sender does not send further KMREQs. Key refresh still
switches to a freshly generated key on its own schedule, without
announcement. With AES-CTR it still delivers plaintext DATA from a peer
without a passphrase. With AES-GCM such unauthenticated DATA is counted as
undecryptable and never delivered.

Consequently, a passphrase alone with explicitly disabled enforced encryption
is not a requirement to receive only encrypted CTR DATA. Applications requiring
that policy must keep `SRTO_ENFORCEDENCRYPTION=true` (the default). Optional
CTR clear receive is intentional compatibility behavior, not an authenticated
fallback. Once a receive key is secured, or encryption is enforced, clear
source DATA is rejected before both FEC and reliability admission. Select GCM
for DATA integrity and the explicit session-authentication extension for
cross-session key-control and parity replay protection.

Repeated runtime KMREQs after an optional key failure can receive the current
failure status at most once per 100 ms without disconnecting the peer or
resetting the local sending key. Such failures do not refresh peer liveness.
Once local-only encryption has been selected, delayed KMRSPs (including
failure duplicates and late confirmations) do not restart negotiation or
reset the key's sequence budget. Already secured sessions retain their
existing protection against unauthenticated key-control packets.

The receiver caches a key-encryption key only after the corresponding KMREQ
has been unwrapped and accepted. Invalid fresh-salt requests therefore cannot
evict the key used by normal rotations. In an established runtime, uncached
(fresh-salt) KMREQs are admitted through a token bucket of four PBKDF2
derivations per connection, refilled at one per 100 ms. Rotations using the
validated cached salt bypass that budget. A request whose salt was recently
seen uses a separate lane limited to one derivation per 100 ms. A fixed-size
rotating Bloom filter remembers recent salts, including requests rejected by
the bucket. Three 100 ms windows of 32,768 bits (12 KiB of filter storage,
allocated lazily on first fresh-salt admission) retain a candidate for
200–300 ms after its latest observation. Packet-count churn
does not evict entries within that interval. Retries refresh it. An expired
candidate is classified against the current filter and can be first-seen again.
Filter lookup performs fixed work without further allocations. If initial
bookkeeping allocation fails, the request is not derived and can be retried.

This is a bounded, probabilistic mitigation, not a guarantee of timely key
exchange under attack. Hash collisions or filter saturation may classify a
new salt as a retry, so even a distinct-salt flood can compete for that lane.
Repeated attacker salts also compete for it, and either can delay a legitimate
request indefinitely. KMREQ has no independent authentication before its
wrapped keys are checked. Authenticated control packets are needed for a
stronger security contract.


### Directional-key compatibility evidence

The interoperability mechanism is the existing runtime key exchange, not a
new cipher suite or a modified IV. Local qualification of this change uses
unmodified Haivision SRT v1.5.7
(`899348d8318eb9a3c5a5b6ec43c4a1114288773a`) and the pinned AEAD-preview revision
`d99d2e1a3b1a213b03c7dfbea5133898935fdeea`. Reference binaries are built locally
for testing and are not distributed with Robotweax artifacts.

To resolve the meaning of initial key cloning, the public v1.5.7 implementation
was inspected only at `haicrypt/hcrypt.c` (`HaiCrypt_Clone`) and
`haicrypt/hcrypt_ctx_tx.c` (`hcryptCtx_Tx_CloneKey`). At that immutable revision,
the cloning operation retains key and salt and prepares key announcements.
This is a version-scoped implementation observation, not a protocol requirement
to reuse a DATA key in both directions, and not a finding about an upstream
public-API vulnerability. Robotweax's direction-separation implementation and
regressions are independently authored. No upstream code or tests are copied.

By `refresh_rate - preannouncement`, the sender creates the inactive key and
sends a wrapped KMREQ. The adaptive window below may bring this forward. The
sender retries the same request until the matching KMRSP is
received, then changes the DATA selector at the refresh boundary. If the
KMRSP has not arrived by then, new DATA continues on the active key for at
most one further refresh period (twice the effective refresh interval in
total, never beyond the 31-bit IV space) and switches immediately after the
acknowledgement. Only past that bound does new DATA pause. Runtime
retries wait `max(1.5 * SRTT, 10 ms)` after successful UDP submission once
an RTT observation is available. Before the first RTT sample, the default
retry interval is 100 ms. While the initial directional key is pending,
a Live sender using TSBPD with a nonzero negotiated peer receive delay
retries after one quarter of that delay, clamped to 20–100 ms. For example,
a 120 ms delay gives a 30 ms retry interval. File transfers, non-TSBPD
senders and subsequent rotations keep the default until the first RTT sample.

All retry intervals are capped at half the configured peer-idle timeout, with
a 10 ms minimum for that cap. The adaptive horizon is also capped at the
peer-idle timeout.
Unauthenticated peer RTT estimates therefore cannot postpone retries for
minutes on a connection configured with a short local timeout. High-RTT
profiles should configure a suitable peer-idle timeout. Retries reuse the
same pending material and do not change the key sequence budget. A matching
KMRSP clears this retry clock so the next rotation can be announced immediately.
The runtime may announce earlier using the highest observed consumption rate
from samples at least 1 ms apart. Samples include sequence positions skipped by
TTL, too-late packet drop or group skips, and exclude retransmissions. The
configured preannouncement remains a minimum. Its getter remains unchanged.
The adaptive window covers one SRTT, two retry intervals, four RTT-variation
estimates and 10 ms of scheduling margin. Before an RTT sample, it uses 100 ms
for the round trip and each retry. The observed peak is retained for the
connection, so a burst can keep later announcements early. Both the configured
and adaptive windows are capped below half the effective refresh interval.
This changes announcement timing only. Key switching and the bounded overrun
at an unconfirmed refresh boundary retain their sequence budget.

Size this window for the highest expected rate of consumed sequence positions,
including positions skipped by TTL or too-late packet drop. For a steady rate
`R` positions/second, round-trip time `T` seconds, and up to `L` consecutive
lost KMREQ attempts or their responses, a starting estimate is
`preannouncement >= ceil(R * (T + L * retry_interval))`. Allow additional
margin for bursts, scheduling delay and RTT variation. Use the initial
100-ms retry interval when no RTT sample is available. This is a configuration
estimate, not a delivery guarantee. Startup before a usable rate sample,
sudden faster bursts, prolonged RTT increases and sustained control loss can
exhaust the adaptive window. The effective half-refresh cap
below still applies, so increase the refresh interval within its supported
key budget when the required window does not fit.

The deterministic runtime tests cover both CTR and GCM across two rotations
and sequence wrap. Besides steady rates, they exercise a fast startup before
the first usable rate sample, a burst before the next rate sample, and an RTT
increase from 4 ms to 50 ms, with zero or two lost requests or responses.
These transition profiles check exact payload delivery, the bounded overrun,
safe DATA pauses at its limit and recovery after key confirmation.
A further profile drops key requests or responses for two seconds during each
rotation and changes the peer RTT from 4 ms to 50 ms and back while DATA is
paused. It checks unchanged retry material, the current RTT retry floor, exact
payload recovery and the key budget across both rotations and sequence wrap.
These tests qualify controlled profiles, not network throughput, complete
network outages or arbitrary loss recovery.

For example, at 40,000 positions/second and 40-ms SRTT, the retry interval is
60 ms. A window for two lost attempts and the successful exchange needs at
least 6,400 positions before adding margin. The default 4,096-position window
covers about 102 ms at that rate. Set `SRTO_KMPREANNOUNCE` before connecting.
Without confirmation, the active key continues for at most one further
refresh period before new DATA pauses safely.

The DATA IV is derived from the salt and the 31-bit sequence number, so the
key lifetime is measured in consumed sequence numbers, not in transmitted
packets. Sequence numbers that are skipped without a DATA packet being sent,
for example by too-late packet drop or an expired message TTL, count toward
the refresh as well.

`SRTO_KMREFRESHRATE` accepts values up to `2^31 - 1`, the maximum positive
`int32_t`. The same bound applies to the internal native configuration paths.
The smallest positive interval is 3. Values 1 and 2 are rejected because no
positive pre-announcement fits below half of those intervals.
The effective refresh interval is capped at `2^30` sequence positions, and the
pre-announcement at half of that interval. Larger configured values are
accepted and reported unchanged, but rotate at the cap. Zero selects the
default, not an unlimited key lifetime.

The send buffer assigns a monotonic 64-bit position to each allocated packet.
Positions survive TTL/TLPKTDROP discards and 31-bit wire-sequence wrap. Before
selecting and encrypting new DATA, the runtime accounts for all skipped
positions and validates the prospective packet against the key budget. It
never derives this budget from a signed modular sequence distance or waits
until UDP submission to detect an exhausted budget.

If a gap carries the count past the refresh boundary before the successor key
is acknowledged, it consumes the bounded overrun. Past that bound, new DATA
waits for KMREQ/KMRSP completion. If a jump would exhaust the remaining
31-bit IV space, the connection fails closed before encryption or submission.
Already protected retransmissions retain their original ciphertext and do not
consume another sequence position. Local UDP retries likewise reuse the
prepared ciphertext without reserving the position again.

The receiver retains current receive keys and a bounded history of prior
selector generations for delayed packets. Known delayed KMREQ duplicates can
be answered again without reinstalling old keys. A request containing only retired
selector keys is rejected while those generations remain in the bounded key
history (four per selector). A two-selector request with a retired key and a fresh companion may restore
that retired key only over replacements that have not received DATA. It cannot
erase a current or intervening retained generation already used for reception.
This is a bounded rollback guard. CTR reception does not authenticate the key
choice, and material older than both histories is still indistinguishable from
a fresh announcement. Unused provisional replacements can still be removed to
recover original retransmissions, while older legitimate generations remain
available.

### Long-horizon KMREQ replay compatibility boundary

Default passphrase mode (`SRTO_ROBOTWEAX_SESSIONAUTH = false`) preserves
`draft-sharabayko-srt-01` and Haivision `v1.5.x` wire compatibility (`KEKI == 0`,
unauthenticated `SRT_CMD_KMREQ` and `SRT_CMD_KMRSP`). Changing the default wire
format to carry a MAC or monotonic key epoch would break interoperability with
standard SRT peers. Default passphrase mode therefore provides **bounded-history
replay rejection plus recovery on subsequent legitimate rotation**, not
unbounded key-epoch freshness.

Applications that require unbounded long-horizon `KMREQ`/`KMRSP` replay
protection must opt into one of the authenticated profiles:

| Profile | Topologies | Data cipher | Key-control replay protection |
| --- | --- | --- | --- |
| Default passphrase (`SRTO_ROBOTWEAX_SESSIONAUTH = false`) | All Haivision-compatible modes | `AES-CTR` or `AES-GCM` | Bounded-history rejection (4 retired generations per selector) + recovery on subsequent rotation |
| `SRTO_ROBOTWEAX_SESSIONAUTH = true` ([session-authentication.md](session-authentication.md)) | Caller/Listener | `AES-CTR` or `AES-GCM` | Unbounded monotonic `uint64` `0x7f03`/`0x7f04` MAC counters; fail-closed negotiation without downgrade |
| `SRTO_ROBOTWEAX_PEERAUTH` | Caller/Listener (and Backup groups when enabled) | `AES-GCM` | Unbounded monotonic `uint64` `0x7f03`/`0x7f04` MAC counters bound to mutual peer identity |
| `SRTO_ROBOTWEAX_ACP1_REQUIRED = true` ([experimental-acp1.md](experimental-acp1.md)) | Caller/Listener (`v3`), Rendezvous (`v4`), Broadcast/Backup Groups (`v5`), Group Rendezvous (`v6`) | `AES-GCM` mandatory | Unbounded monotonic `0x7f03`/`0x7f04` counters inside `0x7f05` directional control envelopes, with per-member group isolation |

Key material the receiver does not remember is accepted as a new key. That
covers this session's own announcements once they have aged out of the bounded
history, and also any `KMREQ` recorded from another session that used the same
passphrase, which needs no ageing at all. Such a replay displaces the real
receive key for one selector, or for both, until the sender's next
announcement. In that interval AES-GCM drops the affected DATA and AES-CTR
delivers it as wrong plaintext. The sender's next announcement names its
current key again together with the successor, and the receiver restores the
displaced key from its history and installs the successor.

The receiver refuses to restore a retired key over a generation it has
already received DATA under, so that a replayed announcement cannot roll a
live key back. With AES-GCM, "received" means a tag verified. With AES-CTR it
would mean any DATA carrying the selector, including DATA encrypted under the
displaced real key. For AES-CTR the refusal therefore applies only to a
generation that was announced in a chain from the session's own keys: the
first key material, or an announcement that also carried a chained key the
receiver already held (as current or restored from its bounded history).
Replayed material is never chained in that sense, even when several consecutive
announcements from another session or from beyond the history are replayed in
order. Earlier releases applied the refusal to every AES-CTR generation. One
replayed `KMREQ` followed by ordinary DATA then made the receiver reject every
later announcement, and the session did not recover. A peer that announces a
new key without repeating its current one gets the same recovery, with rollback
refusal for AES-CTR limited to its first generation.

A delayed DATA packet names only its selector, which both the retired and the
current generation share. Generations occupy disjoint, ordered sequence ranges
and the companion selector's generation lies between two generations of one
selector, so the receiver routes by sequence position alone, never by trial
decryption or plaintext inspection. It records the lowest and highest
positions accepted under every retained generation (authenticated for GCM,
reported by the receive window for CTR). A packet below the companion
generation's accepted range belongs to the retired generation, a packet above
it to the replacement, and a packet with the wrong selector inside an accepted
range is rejected. The receive frontier at a replacement is only a floor for
the new key. A rotation retires a generation while its companion is current,
and DATA of that generation may still arrive above the frontier after a burst
loss or delay longer than the pre-announcement window. Until a companion
position separates the two generations, such a packet is routed by policy to
the retired generation already seen at the frontier rather than to a key two
generations newer, for as long as the companion generation that followed the
retired one is itself current. Once that companion is retired as well, the
whole companion generation was missed and the newest key is preferred. A
replacement without a rotated companion, that is one
whose companion generation is older than the retiring generation or is
replaced by the same announcement (a fresh key pair), closes the retired
generation at the frontier as before. Only an unambiguous routing extends a
generation's accepted range, so a policy choice never records positions.

In that ambiguous window the two modes differ. AES-GCM verifies the
authentication tag against the policy choice first and then against the
other generations that the position rules still allow, in order. A verified
tag identifies the generation and records its position, a tag that verifies
under none of them rejects the packet, and keys outside the position and
lifetime rules are never tried. AES-CTR has no authentication. The receiver
cannot tell a late retired-generation packet from the first packet of a
replacement generation whose entire companion generation was lost, and never
guesses a key from plaintext. The policy choice is then applied as is.
Routing becomes exact again as soon as one companion-generation packet is
accepted, and the policy itself switches to the newest key once the companion
generation is retired, so the window is bounded by one key generation. With
the default refresh rate this requires a receiver to accept nothing for
almost a whole generation of 16,777,216 packets.

A member of a connection group reports one more kind of position. When the
group has already taken a sequence from another member, this member's own copy
arrives behind its receive window and is not accepted there. The member still
reports that position to its key routing. Otherwise a member whose copies of
one whole generation all arrived second would have no position of that
generation, although it received every packet, and would open the first copies
of the next generation under the same selector with the retired key. Such a
copy lies behind the member's window, so it cannot move the routing ahead of
what the group accepted.

A retired generation remains eligible only while its retirement is within
half the sequence space (2^30 positions) of the receive frontier. Beyond that
its finite sequences are being reused by a later generation, and an old
packet is rejected even where its tag would still verify. This bound assumes
the sender rotates keys within half the sequence space, which the default
refresh rate satisfies. The receiver never expires a current key.

A failed authenticated open leaves the ciphertext and tag unchanged, including
when the destination buffer overlaps them, so the same bytes can be attempted
again. Destination bytes outside the inputs are erased and unauthenticated
output is never published. Known key bytes must retain the same
salt, selector, and cipher mode across both current receive slots and their
bounded histories. Relabeled material is rejected without changing the
session. Stale KMRSP messages cannot
acknowledge a newer request or roll the session back.
New receive material is also rejected atomically if either unwrapped key
matches an active local transmit key or one of the eight most recently replaced
transmit keys. This comparison ignores selector, salt, and mode to prevent
relabeling a local secret into the receive direction. Cached duplicates of the
initial handshake remain idempotent. They return the original response without
reinstalling material, which preserves legacy bootstrap compatibility. Retired
local key storage is fixed-size and securely erased. This bounds
direction-reflection protection to the retained generations. It does not
authenticate legacy KMREQ
or KMRSP controls or add a connection-lifetime replay guarantee.

Ciphertext outside the bounded history fails closed. Like libsrt, this side
cannot tell a replayed announcement older than the whole history from a fresh
key. Runtime KM messages are not authenticated, so such a replay installs the
old key and disrupts reception. Recovery at the next rotation is not
guaranteed. Runtime KM messages are not bound to an established sender
identity. An actor with the passphrase and the ability
to send from the peer endpoint can still disrupt receive-key state.

For this residual attack, knowing the passphrase is not necessary if an attacker
can capture a valid KMREQ and inject it from the expected peer endpoint. Once
both bounded histories have forgotten the material, it may be reinstalled.
After packet sequence reuse, a captured GCM DATA packet under that same key and
salt can also have a valid authentication tag. GCM payload authentication is
not a connection-lifetime key-epoch replay defense.

Enabling `SRTO_ROBOTWEAX_SESSIONAUTH` on both peers prevents this
KMREQ rollback through authenticated monotonic counters, independently of the
bounded key histories. It requires a passphrase and enforced encryption and
supports Caller/Listener only, not Rendezvous. This remains default-off for ordinary Haivision wire
compatibility. Neither mandatory session authentication nor a new automatic
reconnection limit is silently imposed on compatible sessions. A lifetime
history, connection limit, or new authenticated wire epoch would need a
separate compatibility and resource contract.

## Retransmission and reliability

The first transmission replaces the send-buffer slot with its complete wire
payload and selector. Every retransmission reuses those bytes unchanged and
does not invoke the provider again or advance a key counter.

For GCM, the retransmission bit may change because it is excluded from AAD. No
other authenticated header field may change. This preserves the rule that one
`(key, IV)` pair creates only one cryptogram.

On receive, protected bytes are validated against the negotiated payload
budget before provider work. GCM plaintext remains provisional until the tag
passes. Only then can it enter reliability ordering, TSBPD, replay history, or
application delivery.

## FEC and encryption

FEC operates on wire payload rather than plaintext:

- with CTR, parity covers ciphertext;
- with GCM, parity covers `ciphertext || tag`;
- the receiver reconstructs the complete protected packet and authenticated
  header before decryption/authentication; and
- corrupt parity or a failed reconstructed tag publishes no plaintext.

With GCM, each reconstructed packet is authenticated before the decoder marks
its sequence as seen or feeds it into the other dimension of a Matrix filter.
A failed candidate leaves the sequence missing for on-request ARQ. An authentic
late source can still fill that hole. Loss reports are retained on rejection.
Unauthenticated parity cannot advance the source sequence anchor, expire source
groups, replace groups containing authenticated sources, or refresh peer
liveness. Only authenticated source/reconstructed DATA provides DATA liveness.

Parity itself has no independent authentication tag in the compatible wire
format. A forged parity packet may still occupy a bounded tentative recovery
slot and prevent recovery in that group. After a candidate fails authentication,
that group falls back to source arrival/ARQ rather than repeatedly attempting the
same candidate. This is not full parity authentication or protection against
all control-packet denial of service. CTR behavior and the default-off session
authentication option are unchanged.

Row, Column, and recursive Matrix filters are supported for encrypted
Live/Message traffic. Fragmented authenticated Message DATA is not emitted
when the recovery header cannot reproduce all authenticated boundary fields.

## Connection Groups

Set the encryption options on a Broadcast or Backup group before its first
connection. The group copies the configuration into each initial,
late-joining, or replacement member.

Every member negotiates its own mode and owns independent salts, traffic keys,
rotation, receive history, receiver identity, sequence context, and
ciphertext. Keys and protected payloads are never shared between paths.

Broadcast encrypts the logical message independently for each member. Backup
replay retains bounded logical plaintext and original message/timing metadata,
then encrypts it through the replacement member. If required replay history is
no longer available, failover fails closed rather than emitting an incomplete
or unauthenticated prefix.

### Multicast dispatch groups: one traffic key per group

A [multicast dispatch group](connection-groups.md#multicast-dispatch-groups)
sends one copy of every DATA packet to all receivers, so the rule above does
not hold for it. **Member sessions keep independent key-encrypting keys and
independent KMREQ/KMRSP exchanges, but the traffic key (SEK) and salt are
one per dispatch sender.** This is experimental and Robotweax-to-Robotweax.

Mechanism. When the first receiver is admitted, the dispatch sender creates
a `SharedTransmitKeySchedule` from the listener's crypto configuration: one
random salt, the configured key length and mode, and the group's refresh
rate and pre-announcement. Each admitted member session attaches the
schedule in place of the directional transmit key it would otherwise draw
for itself. The handshake still runs the ordinary per-connection KM exchange
and the member announces the group key to its own receiver with the usual
runtime KMREQ, wrapped under that receiver's passphrase-derived KEK. A
member whose receiver negotiated another mode or key length than the group
is refused at admission. A group is encrypted for all receivers or for none.

Rotation is positional, not acknowledgement-driven. The group's 31-bit
sequence space is divided into generations of `SRTO_KMREFRESHRATE`
positions counted from the group's initial sequence. Generation *g* uses one
SEK, selected on the wire by the parity of *g*, and a packet's generation is
a pure function of its sequence number. The member that transmits the
multicast copy and a member that later repeats the same sequence over
unicast therefore encrypt byte-for-byte identically without coordination,
and the schedule retains the last four generations for repeats. Inside the
pre-announcement window of a generation each member rebuilds its KMREQ with
both keys and sends it at once rather than on the retry timer, because the
switch happens at the boundary whether or not a receiver has answered. Only
the initial key is awaited. A member does not record DATA as sent until its
receiver acknowledged the group key, and `SRTO_SNDKMSTATE` on the member
reports `SRT_KM_S_SECURED` at that point. A receiver that has not installed
a generation when its first packet arrives leaves that sequence
unacknowledged (enforced encryption, the default) and reads it from the
unicast repeat once the key is in place, or loses it to TLPKTDROP if the
key is later than the latency. The receiver never sees plaintext decrypted
with a wrong key, because a dispatch receiver does not keep the handshake
key clone that HSv5 otherwise retains for legacy reverse reception.

Nonce uniqueness. AES-CTR and AES-GCM derive the IV from the salt and the
31-bit sequence number. Under one SEK a sequence number is used at most
once because every DATA packet of the group, original or repeat, carries
the group's sequence. A sequence number recurs only after 2^31 positions,
and a generation period is capped at 2^30 positions, so the recurrence is
at least two generations and therefore two keys later. There is exactly one
sender per dispatch group (the listener-side-only rule), so two senders
never share a key. GCM also authenticates the header. Every DATA
packet of a dispatch member names the dispatch group as destination socket
ID so the authenticated header is identical on the multicast copy and on a
unicast repeat.

Trust boundary. Any host that can join the multicast group sees ciphertext.
Every holder of the passphrase admitted through `SRTO_ROBOTWEAX_GROUPDOMAIN`
and the admission key holds the plaintext. A dispatch group is one trust
domain per stream, as a bonded listener is. Receivers do not authenticate
each other. The public receiver API cannot send DATA, but every admitted
receiver holds the shared traffic keys. AES-GCM therefore does not provide
cryptographic sender identity against another holder of those keys. Source
address filtering is not a sender signature. AES-CTR provides no DATA integrity.

Membership is not cryptographic revocation. Joining or leaving does not force
a new traffic-key generation. Rotation follows sequence position. Closing a
receiver's control connection does not erase keys it already learned or prevent
it from using those keys on captured multicast traffic. A late joiner learns
the keys distributed at admission, so historical ciphertext protected by those
same keys has no per-receiver backward-access guarantee. Applications must not
assume forward or backward secrecy from admission or control-link closure.

The pre-announcement window
must cover the KMREQ/KMRSP round trip at the stream's packet rate for
receivers to follow a rotation without loss. The default of 4096 packets
does for ordinary links. A window of a few packets at wire speed does not.

The completed 2026-11-04 Codex Security source review covered cryptography,
key-material state, groups and multicast at commit
`cdacfcb58330e3a9b172f9fa32ddfbfe9c3c857f`. It established no reportable
cryptographic or multicast issue. See the
[review scope and disposition](security-review-2026-11-04.md) for its exact
coverage and the subsequent fixes. The shared-key trust, admission and
revocation limits above remain part of the contract.

## Error and security behavior

AES-CTR does not authenticate DATA or its sequence/key-selection metadata.
Receive-window and sequence-epoch checks bound accepted input, but cannot
distinguish forged in-window traffic from genuine reordered packets or prove
which retained key generation encrypted it. Applications requiring DATA
integrity must use and verify the negotiated AES-GCM profile described above.
AES-GCM authenticates DATA, not SRT control packets. A plausible DROPREQ can
still affect reliability state. These checks do not replace authentication of
the transport peer and path.

Controlled CTR/GCM tests cover one-position and 5,000-position peer skips
with an eight-packet receive buffer, including sequence wrap. A wrong source
endpoint, truncated payload or ambiguous distant range leaves the receive
floor and peer liveness unchanged. A valid range advances the floor once,
and subsequent protected DATA retains its exact payload. These are source,
shape and range checks. The accepted DROPREQ itself has no authentication tag.

- An incompatible cryptographic mode or transport bundle rejects
  establishment with the bad-crypto-mode state.
- A wrong passphrase reports the normal bad-secret result before protected
  DATA is accepted.
- Malformed, mixed, or unsupported key material is rejected without replacing
  installed keys or downgrading an already secured session.
- A missing/truncated GCM tag, AAD mismatch, or tag failure erases provisional
  output and drops the packet.
- Authentication failure does not refresh peer liveness, advance reliability,
  or advance receive-key sequence state. A later authentic retransmission may
  recover normally.
- Logs and public errors do not contain passphrases, derived keys, salts,
  plaintext, ciphertext, or authentication tags.

PBKDF2-HMAC-SHA1 with 2048 iterations is retained for SRT wire compatibility,
not as a password-storage recommendation. Use a high-entropy passphrase unique
to the intended trust domain and protect it as an application secret.

## Interoperability boundary

The default AES-CTR profile is qualified for AES-128/192/256 operation in both
implementation directions across Caller/Listener and Rendezvous, including
Live/Message and File/Stream rotation and recovery.

The released Robotweax-to-Robotweax GCM profile covers AES-128/192/256
primitives, IPv4/IPv6 Caller/Listener and Rendezvous, Live/Message,
File/Stream, FEC, Broadcast/Backup groups, rotation, and supported timing
profiles.

Positive GCM interoperability with the pinned capable reference profile is
limited to AES-128 Live/Message. Cross-implementation GCM File/Stream,
AES-192/256 transfer, encrypted mixed-implementation groups, and
reference-side Caller/Listener rotation are not claimed in the current 1.0.0 boundary.

Validate passphrase policy, mode selection, MSS, latency, loss recovery,
rotation intervals, and failover behavior under the intended deployment's
network and workload before production use.

See [Optional session authentication](session-authentication.md) for the default-off
`SRTO_ROBOTWEAX_SESSIONAUTH` option and its private wire contract.

Version 2 of [optional session authentication](session-authentication.md)
also authenticates FEC parity before decoder admission. Both peers must enable
it explicitly and support version 2. With it disabled, the standard parity
format and its documented residual authentication limits are unchanged.

## Key-option ordering and release history

Set `SRTO_KMREFRESHRATE` before `SRTO_KMPREANNOUNCE`. Lowering the refresh
interval clamps an excessive effective preannouncement to `(refresh - 1) / 2`.
Raising refresh later does not restore the former preannouncement. Setting an
excessive preannouncement directly fails instead. Read back both options when
configuration order matters.

Version 0.2.8 corrected explicit caller-key preservation during INDUCTION and
listener reporting of the accepted key length during CONCLUSION. The earlier
unadvertised-length handling is already present in v0.2.7. Do not treat all
0.2.7 listeners as requiring an explicit PBKEYLEN workaround. Applications
should use the current negotiation rules above rather than infer the selected
key length from the listener's pre-admission default.
