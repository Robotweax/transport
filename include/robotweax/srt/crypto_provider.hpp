#pragma once

#include "robotweax/srt/error.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace robotweax::srt {

inline constexpr std::size_t aes_block_size = 16;

// A prepared payload cipher owns the provider-specific AES key schedule.
// transform() supports in-place operation and is allocation-free.
class PayloadCipher {
public:
    virtual ~PayloadCipher() = default;

    [[nodiscard]] virtual Error transform(
        std::span<const std::byte, aes_block_size> initialization_vector,
        std::span<const std::byte> input,
        std::span<std::byte> output) noexcept = 0;
};

// A prepared authenticated payload cipher owns the provider-specific key
// schedule. seal() and open() accept exact in-place operation. A successful
// operation writes one output byte for every input byte; open() erases its
// complete destination before returning an authentication failure.
class AuthenticatedPayloadCipher {
public:
    virtual ~AuthenticatedPayloadCipher() = default;

    [[nodiscard]] virtual Error seal(
        std::span<const std::byte> initialization_vector,
        std::span<const std::byte> additional_authenticated_data,
        std::span<const std::byte> plaintext, std::span<std::byte> ciphertext,
        std::span<std::byte> authentication_tag) noexcept = 0;

    [[nodiscard]] virtual Error open(
        std::span<const std::byte> initialization_vector,
        std::span<const std::byte> additional_authenticated_data,
        std::span<const std::byte> ciphertext,
        std::span<const std::byte> authentication_tag,
        std::span<std::byte> plaintext) noexcept = 0;
};

// A prepared keyed authenticator owns the provider-specific HMAC state (for
// example, precomputed ipad/opad). compute() accepts multi-chunk inputs to
// avoid contiguous staging copies and is allocation-free.
class MessageAuthenticator {
public:
    virtual ~MessageAuthenticator() = default;

    [[nodiscard]] virtual Error compute(
        std::span<const std::span<const std::byte>> chunks,
        std::span<std::byte, 32> output) noexcept = 0;
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
// Owns a provider-native P-256 private key; destruction releases/erases it.
// No raw private-key export. A handle is session-owned, not used concurrently.
// Points are fixed-width big-endian X || Y; signatures are r || s. All failed
// output-producing operations must erase the complete output. Input and output
// spans must not overlap. agree() validates the received point before ECDH.
class P256Key {
public:
    virtual ~P256Key() = default;
    [[nodiscard]] virtual Error public_key(
        std::span<std::byte, 64>) noexcept = 0;
    [[nodiscard]] virtual Error agree(std::span<const std::byte, 64> peer,
        std::span<std::byte, 32> secret) noexcept = 0;
    [[nodiscard]] virtual Error sign_sha256(std::span<const std::byte> message,
        std::span<std::byte, 64> signature) noexcept = 0;
};
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
// A prepared keyed authenticator owning provider-specific HMAC-SHA384 state.
// compute() accepts multi-chunk inputs to avoid contiguous staging copies and
// is allocation-free.
class MessageAuthenticator384 {
public:
    virtual ~MessageAuthenticator384() = default;

    [[nodiscard]] virtual Error compute(
        std::span<const std::span<const std::byte>> chunks,
        std::span<std::byte, 48> output) noexcept = 0;
};

// Owns a provider-native X25519 private key; destruction releases/erases it.
// No raw private-key export. agree() enforces canonical peer public-key
// validation (bit 255 == 0, u < 2^255 - 19, not a low-order point) and rejects
// an all-zero shared secret before returning.
class X25519Key {
public:
    virtual ~X25519Key() = default;

    [[nodiscard]] virtual Error public_key(
        std::span<std::byte, 32> output) noexcept = 0;
    [[nodiscard]] virtual Error agree(std::span<const std::byte, 32> peer,
        std::span<std::byte, 32> secret) noexcept = 0;
};

// Owns a provider-native NIST P-384 private key; destruction releases/erases
// it. Public keys use the canonical 97-byte uncompressed SEC1 format
// (0x04 || X[48] || Y[48]). agree() enforces the raw 0x04 prefix and curve
// membership before ECDH and rejects an all-zero shared secret.
class P384Key {
public:
    virtual ~P384Key() = default;

    [[nodiscard]] virtual Error public_key(
        std::span<std::byte, 97> output) noexcept = 0;
    [[nodiscard]] virtual Error agree(std::span<const std::byte, 97> peer,
        std::span<std::byte, 48> secret) noexcept = 0;
};

enum class MlKemParameterSet : std::uint8_t {
    ml_kem_768 = 1,
    ml_kem_1024 = 2,
};

[[nodiscard]] constexpr std::size_t mlkem_encapsulation_key_size(
    MlKemParameterSet parameter_set) noexcept
{
    switch (parameter_set) {
    case MlKemParameterSet::ml_kem_768:
        return 1184U;
    case MlKemParameterSet::ml_kem_1024:
        return 1568U;
    }
    return 0U;
}

[[nodiscard]] constexpr std::size_t mlkem_ciphertext_size(
    MlKemParameterSet parameter_set) noexcept
{
    switch (parameter_set) {
    case MlKemParameterSet::ml_kem_768:
        return 1088U;
    case MlKemParameterSet::ml_kem_1024:
        return 1568U;
    }
    return 0U;
}

// Owns a provider-native FIPS 203 ML-KEM decapsulation key. Destruction
// releases/erases key material. decapsulate() rejects ciphertexts whose length
// does not match the parameter set and delegates FIPS 203 implicit rejection
// to the underlying provider.
class MlKemKey {
public:
    virtual ~MlKemKey() = default;

    [[nodiscard]] virtual MlKemParameterSet parameter_set() const noexcept = 0;
    [[nodiscard]] virtual Error encapsulation_key(
        std::span<std::byte> output, std::size_t& bytes_written) noexcept = 0;
    [[nodiscard]] virtual Error decapsulate(
        std::span<const std::byte> ciphertext,
        std::span<std::byte, 32> shared_secret) noexcept = 0;
};
#endif

// This is the only boundary between the SRT protocol implementation and a
// cryptographic library. Expensive key setup happens when a key is installed,
// not in the per-packet path.
class CryptoProvider {
public:
    virtual ~CryptoProvider() = default;

    [[nodiscard]] virtual Error random_bytes(
        std::span<std::byte> destination) noexcept = 0;

    [[nodiscard]] virtual Error pbkdf2_hmac_sha1(
        std::span<const std::byte> passphrase,
        std::span<const std::byte> salt,
        std::uint32_t iterations,
        std::span<std::byte> derived_key) noexcept = 0;

    // Optional primitive for the explicitly enabled session-binding extension.
    // Existing custom providers fail closed until they implement it.
    [[nodiscard]] virtual Error hmac_sha256(std::span<const std::byte>,
        std::span<const std::byte>, std::span<std::byte, 32> output) noexcept
    {
        secure_erase(output);
        return Error::unsupported;
    }

    // Optional reusable HMAC-SHA256 authenticator. Callers fall back to
    // hmac_sha256() when this returns Error::unsupported.
    [[nodiscard]] virtual Error make_hmac_sha256(std::span<const std::byte>,
        std::unique_ptr<MessageAuthenticator>& authenticator) noexcept
    {
        authenticator.reset();
        return Error::unsupported;
    }

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Optional operations: providers without P-256 support fail closed.
    [[nodiscard]] virtual Error generate_p256_key(
        std::unique_ptr<P256Key>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }
    [[nodiscard]] virtual Error import_p256_key(
        std::span<const std::byte, 32>, std::unique_ptr<P256Key>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }
    [[nodiscard]] virtual Error validate_p256_public_key(
        std::span<const std::byte, 64>) noexcept
    {
        return Error::unsupported;
    }
    [[nodiscard]] virtual Error verify_p256_sha256(
        std::span<const std::byte, 64>, std::span<const std::byte>,
        std::span<const std::byte, 64>) noexcept
    {
        return Error::unsupported;
    }

    // Optional transcript primitive. Custom providers fail closed until supplied.
    [[nodiscard]] virtual Error sha256(
        std::span<const std::byte>, std::span<std::byte, 32> output) noexcept
    {
        secure_erase(output);
        return Error::unsupported;
    }
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
    // Optional primitives for experimental PEERAUTH v2-KEM, ACP1 v2, and
    // session key exporter (requires OpenSSL >= 3.5). Providers without support
    // fail closed and erase outputs.
    [[nodiscard]] virtual Error sha384(
        std::span<const std::byte>, std::span<std::byte, 48> output) noexcept
    {
        secure_erase(output);
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error hmac_sha384(std::span<const std::byte>,
        std::span<const std::byte>, std::span<std::byte, 48> output) noexcept
    {
        secure_erase(output);
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error make_hmac_sha384(std::span<const std::byte>,
        std::unique_ptr<MessageAuthenticator384>& authenticator) noexcept
    {
        authenticator.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error hkdf_extract_sha384(std::span<const std::byte>,
        std::span<const std::byte>, std::span<std::byte, 48> prk) noexcept
    {
        secure_erase(prk);
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error hkdf_expand_sha384(std::span<const std::byte>,
        std::span<const std::byte>, std::span<std::byte> output) noexcept
    {
        secure_erase(output);
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error hkdf_extract_and_expand_sha384(
        std::span<const std::byte>, std::span<const std::byte>,
        std::span<const std::byte>, std::span<std::byte> output) noexcept
    {
        secure_erase(output);
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error generate_x25519_key(
        std::unique_ptr<X25519Key>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error import_x25519_key(
        std::span<const std::byte, 32>,
        std::unique_ptr<X25519Key>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error validate_x25519_public_key(
        std::span<const std::byte, 32>) noexcept
    {
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error validate_x25519_static_public_key(
        std::span<const std::byte, 32>) noexcept
    {
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error generate_p384_key(
        std::unique_ptr<P384Key>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error import_p384_key(
        std::span<const std::byte, 48>, std::unique_ptr<P384Key>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error validate_p384_public_key(
        std::span<const std::byte>) noexcept
    {
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error generate_mlkem_key(
        MlKemParameterSet, std::unique_ptr<MlKemKey>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error import_mlkem_seed(MlKemParameterSet,
        std::span<const std::byte, 64>, std::unique_ptr<MlKemKey>& key) noexcept
    {
        key.reset();
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error validate_mlkem_encapsulation_key(
        MlKemParameterSet, std::span<const std::byte>) noexcept
    {
        return Error::unsupported;
    }

    [[nodiscard]] virtual Error encapsulate_mlkem(MlKemParameterSet,
        std::span<const std::byte>, std::span<std::byte> ciphertext,
        std::size_t& ciphertext_written,
        std::span<std::byte, 32> shared_secret) noexcept
    {
        ciphertext_written = 0U;
        secure_erase(ciphertext);
        secure_erase(shared_secret);
        return Error::unsupported;
    }

    // Deterministic FIPS 203 ML-KEM.Encaps_internal(ek, m) using a caller-
    // supplied 32-byte randomness seed (for Known-Answer Tests only; live
    // protocol handshakes must always call encapsulate_mlkem()).
    [[nodiscard]] virtual Error encapsulate_mlkem_deterministic(
        MlKemParameterSet, std::span<const std::byte>,
        std::span<const std::byte, 32>, std::span<std::byte> ciphertext,
        std::size_t& ciphertext_written,
        std::span<std::byte, 32> shared_secret) noexcept
    {
        ciphertext_written = 0U;
        secure_erase(ciphertext);
        secure_erase(shared_secret);
        return Error::unsupported;
    }
#endif

    [[nodiscard]] virtual Error wrap_key(
        std::span<const std::byte> key_encrypting_key,
        std::span<const std::byte> plaintext_keys,
        std::span<std::byte> destination,
        std::size_t& bytes_written) noexcept = 0;

    [[nodiscard]] virtual Error unwrap_key(
        std::span<const std::byte> key_encrypting_key,
        std::span<const std::byte> wrapped_keys,
        std::span<std::byte> destination,
        std::size_t& bytes_written) noexcept = 0;

    [[nodiscard]] virtual Error make_aes_ctr_cipher(
        std::span<const std::byte> key,
        std::unique_ptr<PayloadCipher>& cipher) noexcept = 0;

    // A provider that returns false must reset the output and return
    // Error::unsupported from make_aes_gcm_cipher().
    [[nodiscard]] virtual bool supports_aes_gcm() const noexcept = 0;

    [[nodiscard]] virtual Error make_aes_gcm_cipher(
        std::span<const std::byte> key,
        std::unique_ptr<AuthenticatedPayloadCipher>& cipher) noexcept = 0;

    virtual void secure_erase(std::span<std::byte> bytes) noexcept = 0;
};

// The returned provider is process-wide and safe to use for constructing
// independent CryptoSession instances. Prepared ciphers are session-owned.
[[nodiscard]] CryptoProvider& default_crypto_provider() noexcept;

} // namespace robotweax::srt
