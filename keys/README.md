# Robotweax Transport release signing public keys

This directory holds the public post-quantum release signing keys for
Robotweax Transport (`Robotweax/transport`), used to sign release manifests
starting with releases after `v0.5.1`.

Private signing keys (`*.key.pem`) remain offline on maintainer-owned
media and are never stored in Git, GitHub Actions secrets, or CI runners.

## Published public keys

| File | Algorithm | Standard | PEM SHA-256 | SPKI DER SHA-256 |
| --- | --- | --- | --- | --- |
| `release-mldsa87.pub.pem` | `ML-DSA-87` (primary) | NIST FIPS 204 | `fe17ef1b21c9f774cb6cfb4281d6434272661474d774c5992f695cd687b1bee1` | `7462f473c51792cb1b2d3d9c7836251704e4db070a0eeb61ada08e403819bf6c` |
| `release-slhdsa256f.pub.pem` | `SLH-DSA-SHA2-256f` (backup) | NIST FIPS 205 | `1c456565daab7569e8351ddae79c5f1833630f59954939e28fe1e34798add9b0` | `eb3f28bbd3b24732354525a53347dc4e88dd2383508e9a1774c56ffd6190d2aa` |

## Verifying a signed GitHub release

Verification requires Python 3 and OpenSSL `>= 3.5`:

```sh
# Option 1: verify a downloaded directory of all release assets
python3 tools/sign_release_manifest.py verify \
  --release-dir /path/to/downloaded-release-assets \
  --mldsa-pub keys/release-mldsa87.pub.pem \
  --slhdsa-pub keys/release-slhdsa256f.pub.pem

# Option 2: download and verify directly from GitHub with gh
python3 tools/sign_github_release.py verify --tag v0.5.2 --require-signed
```

## Maintainer offline signing workflow

Attach **all** qualified Windows, Linux, and FreeBSD assets while the release
is still a Draft, then sign and upload the additive PQC manifest and signature
files from the offline-key host:

```sh
python3 tools/sign_github_release.py sign \
  --tag v0.5.2 \
  --commit <40-hex-release-commit-sha> \
  --keys-dir /path/to/offline-release-keys \
  --upload
```

(`--commit` is required before `packaging/source-<version>.json` is committed.
Once that manifest exists, `--commit` may be omitted and is resolved
automatically.)

This keeps the existing Windows-signed `SHA256SUMS` file untouched (including
it inside `SHA256SUMS-all` and the signed `SHA384SUMS`). It verifies the signature
against the committed `keys/*.pub.pem` files before upload, uploads only the
new PQC manifest/signature files additively, and leaves the release as a Draft
for final review and publication.

**Do not backfill or add assets after signing.** Because verification requires
an exact match between all non-PQC release assets and the signed `SHA384SUMS`,
`packaging/windows/upload_draft_assets.py` refuses to upload new assets once
PQC signature files exist. If an asset must ever be added to an already-signed
release, delete the five PQC files (`SHA256SUMS-all`, `SHA384SUMS`,
`SHA384SUMS.mldsa87.sig`, `SHA384SUMS.slhdsa256f.sig`,
`RELEASE_SIGNATURE_MANIFEST.json`), upload the missing asset, and re-run
`tools/sign_github_release.py sign` (adding `--allow-published` if already
published).
