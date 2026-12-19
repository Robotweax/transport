# Cryptographic backends

OpenSSL 3 is the default cryptographic backend on all platforms. Windows x64
also supports the native [BCrypt opt-in](windows-bcrypt.md) (`-DROBOTWEAX_SRT_CRYPTO_BACKEND=bcrypt`).
Backend selection is a build-time choice; the SRT wire format, key derivation,
key exchange, rotation, and authentication protocols stay the same across
supported backends.

The former optional `Mbed TLS 3.6` backend (`-DROBOTWEAX_SRT_CRYPTO_BACKEND=mbedtls`)
was deprecated in `0.5.1` and removed ahead of the March 2027 Mbed TLS 3.6 LTS
upstream end-of-life.

## Supported backends and profile matrix

| Capability | `openssl` (default) | `bcrypt` (Windows x64 opt-in) |
| --- | --- | --- |
| Stock SRT `AES-128/192/256-CTR` & `PBKDF2-HMAC-SHA1` | Supported (`>= 3.0`) | Supported opt-in on Windows x64 (Win32/ARM64 experimental) |
| `AES-GCM` (`SRTO_CRYPTOMODE`, runtime opt-in, `ENABLE_AEAD_API_PREVIEW` always exported) | Always compiled in (`>= 3.0`) | Always compiled in on Windows x64 (Win32/ARM64 experimental) |
| `SRTO_ROBOTWEAX_SESSIONAUTH` & `ACP1` (runtime opt-in) | Always compiled in (`>= 3.0`) | Always compiled in on Windows x64 (Win32/ARM64 experimental) |
| Peer authentication (`P-256`, runtime opt-in) | Always compiled in (`>= 3.0` with EC P-256) | Always compiled in on Windows x64 (CNG `ECDH_P256` / `ECDSA_P256`) |
| Post-quantum peer authentication (`PEERAUTH v2-KEM`, `ROBOTWEAX_SRT_ENABLE_PQC`, default `AUTO`, runtime opt-in) | Enabled automatically with OpenSSL `>= 3.5` (`ML-KEM-768`/`1024`, `X25519`, `P-384`, `HKDF-SHA384`); `OFF` on `3.0`–`3.4` | Disabled automatically under `AUTO`; explicit `ON` fails at configure time |

`P-256` peer authentication is unconditionally compiled on both `openssl`
(`>= 3.0` with EC P-256) and Windows `bcrypt` (CNG `BCRYPT_ECDH_P256_ALGORITHM`
/ `BCRYPT_ECDSA_P256_ALGORITHM`), with configure-time capability probes and
`2x2` OpenSSL/BCrypt interoperability on Windows x64 CI. Post-quantum peer
authentication ([PEERAUTH v2-KEM](experimental-peerauth-v2.md)) is scoped to
`openssl` (`>= 3.5`) via `ROBOTWEAX_SRT_ENABLE_PQC=AUTO|ON|OFF`.

`SRTO_ROBOTWEAX_CRYPTO_BACKEND` returns `ROBOTWEAX_SRT_CRYPTO_BACKEND_OPENSSL`
(`1`) or `ROBOTWEAX_SRT_CRYPTO_BACKEND_BCRYPT` (`2`) on valid sockets and
groups. This observation is local and does not identify the remote
implementation. `ROBOTWEAX_SRT_CRYPTO_BACKEND_MBEDTLS` (`3`) remains defined in
`<srt/srt.h>` as a retired, reserved constant for ABI stability and is no longer
returned.

## OpenSSL floor and provider lifecycle

Builds without PQC require OpenSSL 3.0 or newer (`libcrypto >= 3.0`) and
validate `session_authentication` and `ACP1` against Ubuntu 22.04's OpenSSL
3.0.2 in CI (`openssl_floor`) so older distribution packages remain covered
alongside current OpenSSL 3.5+/3.6+ releases. With `ROBOTWEAX_SRT_ENABLE_PQC=AUTO`
(default) or `ON`, OpenSSL `>= 3.5` is probed for `ML-KEM-768`, `ML-KEM-1024`,
`X25519`, `P-384`, and `HKDF-SHA384`; when PQC is enabled, `libcrypto >= 3.5` is
recorded in `pkg-config` and CMake package metadata.

The existing [fork and lifecycle boundary](api-compatibility.md) applies to all
crypto backends.

## Retirement of the Mbed TLS 3.6 backend

Configuring with `-DROBOTWEAX_SRT_CRYPTO_BACKEND=mbedtls` fails at CMake
configure time with a migration diagnostic pointing to `openssl` or Windows x64
`bcrypt`.

Mbed TLS 3.6 LTS reaches upstream end-of-life in March 2027 (see the
[upstream support policy](https://github.com/Mbed-TLS/mbedtls/blob/development/BRANCHES.md)
and [PSA migration guide](https://github.com/Mbed-TLS/TF-PSA-Crypto/blob/tf-psa-crypto-1.1.1/docs/1.0-migration-guide.md)),
and no EOL `3.6.x` dependency is carried past upstream support. Migration to
Mbed TLS 4.x / TF-PSA-Crypto was explicitly rejected after an empirical
evaluation of TF-PSA-Crypto 1.3.0 against Mbed TLS 3.6.7 and OpenSSL 3.5.9
(macOS ARM64, AppleClang 21.0.0, Release, 1,316-byte SRT payloads) confirmed
that the PSA cipher/AEAD APIs cannot preserve the library's allocation-free,
prepared-key packet path:

- **Default TF-PSA-Crypto 1.3.0:** 16,000 heap allocations (11.74 MB) across
  4,000 AES-256-CTR packets and 48,000 (multipart) / 40,000 (one-shot)
  allocations (23.71 MB) across 8,000 AES-256-GCM seal/open operations, versus
  0 allocations for Mbed TLS 3.6.7; median single-thread AES-256-CTR cost rose
  to 498.9 ns/pkt (2.18x Mbed TLS 3.6.7 at 229.2 ns/pkt, 3.76x OpenSSL 3.5.9 at
  132.6 ns/pkt, and 6.02x Mbed TLS 3.6.7 on 188-byte payloads).
- **Tuned TF-PSA-Crypto 1.3.0 (`MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS` +
  `MBEDTLS_THREADING_PTHREAD`):** `mbedtls_cipher_setup` (`aes_ctx_alloc`)
  still performs 1 heap allocation (288 B) per packet (4,000 allocations across
  4,000 CTR packets; 8,000 across 8,000 GCM operations) because PSA tears down
  operation contexts on finish; `MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS` rejects
  in-place 1,316-byte AES-CTR (`PSA_ERROR_INVALID_ARGUMENT`, since
  `1316 % 16 != 0`); and per-packet global PSA key-slot locking degraded
  4-thread concurrent AES-256-CTR throughput to 4.98x slower than Mbed TLS
  3.6.7 (8.41x slower than OpenSSL 3.5.9).
