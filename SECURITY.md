# Security policy

## Supported versions

The maintainers provide security fixes for `main` and the active `1.x` release
line. Pre-1.0 series (`0.5.x` and earlier) are historical; upgrade to `1.0.x`
for security fixes.

| Version | Security support |
| --- | --- |
| `main` | Active development |
| `1.0.x` | Supported |
| `0.5.x` | Historical; upgrade to `1.0.x` |
| `0.4.x` | Historical; upgrade required |
| `0.3.x` | Historical; upgrade required |
| `0.2.x` | Historical; upgrade required |
| `0.1.x` | Historical; upgrade required |

Evaluate the documented [compatibility](docs/compatibility.md),
[stability policy](docs/stability-policy.md), [limitations](docs/limitations.md),
and your deployment threat model before production use.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability.

Email suspected vulnerabilities to Robotweax GmbH at
[info@robotweax.ai](mailto:info@robotweax.ai), with the subject
`Robotweax SRT security report`. This contact is available to new reporters.
No prior relationship with the maintainers is required.

Alternatively, use GitHub's **Report a vulnerability** button on the
repository's [Security advisories page](https://github.com/Robotweax/transport/security/advisories)
when private vulnerability reporting is enabled. If that option is unavailable,
use the email address above rather than a public issue or discussion.

Include:

- the affected Robotweax version or commit and platform;
- the smallest reproducible input or scenario;
- expected and observed behavior;
- security impact and required preconditions;
- relevant sanitizer output or packet evidence with secrets and payloads
  removed.

Never send production passphrases, private keys, credentials, unredacted
packet captures, or confidential application data.

The maintainers will acknowledge the report, reproduce it, determine affected
versions, and coordinate a fix and disclosure. They offer no fixed
response-time or embargo guarantee.

## Security model

Security-relevant components include packet and extension decoders, handshake
state machines, cryptographic negotiation and key-material processing,
sequence arithmetic, replay and retransmission state, bounded queues and
buffers, compatible public APIs, file adapters, and lifecycle cleanup.

### AES-CTR

The default SRT security mode uses the protocol's compatible AES-CTR/HaiCrypt
profile. It provides payload confidentiality but not authenticated payload
integrity. PBKDF2 parameters are implemented for wire compatibility and are
not a modern password-storage recommendation.

### AES-GCM extension

Since 0.2.0, Robotweax Transport also provides a version-pinned authenticated AES-GCM
extension. It is compiled into every build. The former
`ENABLE_AEAD_API_PREVIEW` build option was removed after 0.5.2, and passing
`-DENABLE_AEAD_API_PREVIEW=OFF` is now a configure error. New sockets
use AUTO. With encryption configured, two AUTO peers use CTR, but an AUTO
listener can accept an explicit GCM caller. Set `SRTO_CRYPTOMODE=1` to require
CTR. Both the library and consumer must use the matching public header
contract. Explicit GCM negotiation fails closed and never silently falls back
to CTR.

Every build compiles in opt-in ACP1 runtime-control authentication and (on
OpenSSL and Windows BCrypt) pinned-key P-256 peer authentication and
authenticated `GROUP_BOUND` groups. Builds with OpenSSL 3.5 or newer
(`ROBOTWEAX_SRT_ENABLE_PQC=AUTO|ON`) also include opt-in hybrid post-quantum
[PEERAUTH v2-KEM](docs/experimental-peerauth-v2.md) (`X25519+ML-KEM-768` and
`P-384+ML-KEM-1024`), `ACP1 v2` runtime controls, and the session key exporter.
All remain off by default on new sockets. The Stage B security review of P-256
peer authentication, ACP1, and authenticated groups, as well as the ProVerif
and fuzzing review of PEERAUTH v2-KEM, were conducted by the project owner, not
an independent third party. An independent external security audit remains
planned for a later release.

[Encryption and key rotation](docs/encryption.md) and the
[AES-GCM extension contract](docs/aes-gcm-contract.md) document the supported
algorithms, wire contract, interoperability boundary, and deployment limits.

### Runtime key material

The compatible SRT key-material control format is not independently
authenticated. Robotweax therefore rejects malformed, recently retired, inconsistent, or
unwrappable KMREQ/KMRSP input without downgrading an established encrypted
state or enabling clear payload. Authentication failures never publish
provisional plaintext.

Established-session packets must also match the connection's source endpoint.
That check limits off-path injection, but it does not authenticate a packet.
An on-path sender or someone able to spoof the peer endpoint can still submit
runtime controls and AES-CTR DATA. A single packet that violates the negotiated
encryption policy is counted and dropped without acknowledging it or refreshing
peer liveness. It does not terminate the established session. Rejected KMREQs
that leave an already secured/securing receive state unchanged
are silently discarded. Where a failure KMRSP is sent, responses are limited
to one per 100 ms per connection. These bounds are not a recovery guarantee. AES-CTR
still has no payload integrity guarantee. Use the opt-in AES-GCM extension
when authenticated DATA is required.

AES-GCM has one case where rejected packets do end a session. Each receive
key allows 2^24 (16,777,216) DATA packets whose authentication tag fails to
verify. When the current receive key for either selector reaches that limit,
the connection is broken, its key material is erased, and it cannot be
recovered. The application must connect again. The limit bounds forgery
attempts against one key. It also means that an on-path sender, or one able to
spoof the peer endpoint, can end an AES-GCM connection by delivering that many
bad packets within one key's lifetime. See
[Failed-verification limit](docs/aes-gcm-contract.md#failed-verification-limit).

### Optional session binding

During caller setup, responses and rejections after induction must match the
learned cookie. A CONCLUSION response or a rejection with cookie 0 is also
accepted because deployed listeners omit the echo (see
[Caller cookie continuity](docs/protocol-edge-cases.md#caller-cookie-continuity)).
The induction socket ID is not pinned. Compatible listeners may
echo the caller ID and then assign a child ID at conclusion. Rendezvous packets
must match the learned peer cookie, socket ID and flow window. Mismatched or
out-of-state setup packets are ignored before crypto and metadata processing.
They do not reset retry budgets. Legitimate early rejections remain supported
before peer binding exists. Compatible setup is not cryptographically
authenticated, and endpoint spoofing before binding remains a protocol limit.

The default-off `SRTO_ROBOTWEAX_SESSIONAUTH` extension
authenticates session key establishment and runtime KM controls. Both peers
must support it. Enabled sessions do not interoperate with ordinary Haivision
peers. See the [wire contract and protection limits](docs/session-authentication.md).
The standard compatible mode remains unchanged. Its bounded receive-key history
cannot reject every captured KMREQ after history eviction. GCM authenticates
DATA but does not provide a lifetime key-epoch replay identity. See the
[bounded-history limitations](docs/encryption.md).

### Encrypted listener admission

Each listener limits encrypted setup attempts with token buckets: a burst of
128 attempts and replenishment of 64 per second overall, and a burst of 32
with replenishment of 16 per second per source IP. Ports, cookies, salts and
IPv4-mapped address spellings share the source budget. Failed attempts and
retries consume it too. Each admitted setup can derive at most one receive
and one transmit key-encryption key, plus one session-authentication key
when the optional protection is enabled. The source table has 128 fixed entries
and only reuses entries whose full burst has replenished.

Excess conclusions are dropped before key derivation and normally before
accepted-socket allocation. If a listen callback enables encryption, the same
budget is checked after that callback and before crypto construction. Peers
can retry within their connection timeout. Clients sharing a NAT also share
the source budget. Existing established connections and plaintext admissions
are unaffected. These bounds contain listener-local derivation work. They do
not guarantee admission during a distributed flood or impose a process-wide
limit across multiple listeners.

### Bonded listener isolation

Starting with 1.0.2, a listener rejects incompatible sender instances within
an established bonded group. This applies to broadcast and backup groups.
A sender-provided instance value can rule out a join. It cannot authenticate
a peer. Legacy peers may omit this value, and different peers can present
the same value.

Authorize each member before admission. Keep independent trust domains on
separate listeners or assign distinct `SRTO_ROBOTWEAX_GROUPDOMAIN` values
from trusted application policy. A stream name alone is insufficient.
Use separate listeners when independent groups with conflicting identifiers
must operate concurrently. See the [1.0.2 release notes](docs/release-notes-1.0.2.md).

### Listener accept capacity

Queued accepts and in-flight reservations share the configured backlog bound.
Publishing an accept consumes a reservation. Failure or close releases it.
For ordinary connections without peer authentication, the listener checks
capacity at CONCLUSION admission after cookie validation. For peer-authenticated
connections, it checks capacity after verifying M3 and before sending KMREQ.

When the queue is full, the listener sends `SRT_REJ_BACKLOG` (wire `1005`).
Callers can retry with the same credentials after backing off. A dedicated
budget limits these replies to a burst of 32 and 16 per second per source,
and a burst of 128 and 64 per second across the listener. When either budget
is exhausted, the listener silently drops the request and the caller may time
out. The listener's `SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS` snapshot tracks
explicit replies in `backlog_rejections_sent` and silent backlog drops in
`drops_backlog_full`.

Additional members of an existing group do not publish another accept. A
cookie-valid bonding proposal may proceed without an accept reservation only
when a live mirror of the proposed remote group already exists within this
listener or its explicit listener bond. This lookup does not authorize the peer.
The callback's admission domain and negotiated extension checks still apply.
Unknown bonding groups are dropped before provisional allocation or callbacks.
Multicast proposals use the exceptional path because their admission key is
selected by the callback. Before provisional allocation, plaintext proposals
on this exceptional path use a separate
listener-wide token bucket with the same overall and per-source bounds as
encrypted admission above. Encrypted proposals retain the existing crypto
budget. Negotiation must reserve capacity for a first member before attaching
a transport runtime; additional members release any unnecessary reservation.
These limits preserve group joins without permitting unbounded setup work
through group-marked conclusions.

Every group also has a durable membership limit, including pending and connected
members. The build option `ROBOTWEAX_SRT_MAX_GROUP_MEMBERS` defaults to 64
(range 1..65536). Coordinated multicast also retains its 64-member
implementation limit. Enrollment reserves a slot under the group lock before
transport attachment, including joins that do not publish an accept. Failed
enrollment leaves the group unchanged. Rollback and removal free the slot.
Broken members remain charged until removed. This is a per-group limit, not a
process-wide quota. Applications must still bound the number of groups.

## Secure integration guidance

- Use unique, high-entropy passphrases delivered through a secure secret
  channel.
- Set encryption requirements before connecting or listening.
- Treat compatibility downgrade, authentication failure, peer error, and
  negotiation rejection as terminal unless the application deliberately
  starts a new connection.
- Do not log passphrases, derived keys, key-encryption keys, unwrapped session
  keys, plaintext, or full sensitive packets.
- Keep OpenSSL and the host operating system within their supported security
  lifecycles.
- Validate resource, latency, and failure behavior for the intended topology
  before production deployment.

### Crypto backend lifecycle

OpenSSL 3 is the default provider. Windows x64 BCrypt is a supported opt-in backend
that uses the operating system's crypto provider. The formerly deprecated
Mbed TLS 3.6 (`mbedcrypto`) backend has been removed ahead of upstream Mbed TLS
3.6 LTS end-of-life in March 2027 (TF-PSA-Crypto 1.x / Mbed TLS 4.x does not
preserve the allocation-free prepared-key packet path). Keep OpenSSL and Windows
security updates current within their supported lifecycles. Backend selection
does not expand the protocol's authentication scope. See
[Cryptographic backends](docs/crypto-backends.md) and
[Windows BCrypt](docs/windows-bcrypt.md).

## Release signing and verification

Windows SDK installers (`.exe`) are Authenticode-signed by Robotweax GmbH with
trusted timestamps. Starting with releases after `v0.5.1`, Robotweax Transport
also signs release manifests offline using post-quantum signatures over
domain-separated `SHA384SUMS` (`"Robotweax Release Manifest Signature v1\n"`):

- **Primary key (NIST FIPS 204 `ML-DSA-87`):**
  - Repository path: `keys/release-mldsa87.pub.pem`
  - PEM SHA-256: `fe17ef1b21c9f774cb6cfb4281d6434272661474d774c5992f695cd687b1bee1`
  - SPKI DER SHA-256: `7462f473c51792cb1b2d3d9c7836251704e4db070a0eeb61ada08e403819bf6c`
- **Backup key (NIST FIPS 205 `SLH-DSA-SHA2-256f`):**
  - Repository path: `keys/release-slhdsa256f.pub.pem`
  - PEM SHA-256: `1c456565daab7569e8351ddae79c5f1833630f59954939e28fe1e34798add9b0`
  - SPKI DER SHA-256: `eb3f28bbd3b24732354525a53347dc4e88dd2383508e9a1774c56ffd6190d2aa`

Private signing keys (`*.key.pem`) remain offline on maintainer-owned
media and are never stored in Git, GitHub Actions secrets, or CI runners.

To verify a signed release locally (requires Python 3 and OpenSSL `>= 3.5`):

```sh
python3 tools/sign_release_manifest.py verify \
  --release-dir /path/to/downloaded-release-assets \
  --mldsa-pub keys/release-mldsa87.pub.pem \
  --slhdsa-pub keys/release-slhdsa256f.pub.pem
```
