// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
// Private OpenSSL >= 3.5 provider implementation, included only when
// ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH_V2=ON.

#include "robotweax/srt/crypto_provider.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <utility>

namespace robotweax::srt::openssl_peer_auth_v2 {

template <class T, auto Free> struct Deleter {
    void operator()(T* value) const noexcept
    {
        Free(value);
    }
};

template <class T, auto Free>
using Owned = std::unique_ptr<T, Deleter<T, Free>>;

using Key = Owned<EVP_PKEY, EVP_PKEY_free>;
using KeyContext = Owned<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
using Big = Owned<BIGNUM, BN_clear_free>;
using Kdf = Owned<EVP_KDF, EVP_KDF_free>;
using KdfContext = Owned<EVP_KDF_CTX, EVP_KDF_CTX_free>;

struct ParametersDeleter {
    void operator()(OSSL_PARAM* params) const noexcept
    {
        if (params != nullptr) {
            auto* scalar = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);
            if (scalar != nullptr && scalar->data != nullptr) {
                OPENSSL_cleanse(scalar->data, scalar->data_size);
            }
            OSSL_PARAM_free(params);
        }
    }
};
using Parameters = std::unique_ptr<OSSL_PARAM, ParametersDeleter>;

struct ErrorQueueScope {
    ErrorQueueScope() noexcept
    {
        ERR_set_mark();
    }
    ~ErrorQueueScope()
    {
        ERR_pop_to_mark();
    }
    ErrorQueueScope(const ErrorQueueScope&) = delete;
    ErrorQueueScope& operator=(const ErrorQueueScope&) = delete;
};

inline void erase(std::span<std::byte> output) noexcept
{
    if (!output.empty()) {
        OPENSSL_cleanse(output.data(), output.size());
    }
}

template <std::size_t N>
inline const unsigned char* bytes_ptr(
    std::span<const std::byte, N> input) noexcept
{
    return reinterpret_cast<const unsigned char*>(input.data());
}

template <std::size_t N>
inline unsigned char* bytes_ptr(std::span<std::byte, N> output) noexcept
{
    return reinterpret_cast<unsigned char*>(output.data());
}

[[nodiscard]] inline bool ct_is_zero(std::span<const std::byte> bytes) noexcept
{
    volatile std::uint8_t acc = 0U;
    for (const std::byte value : bytes) {
        acc = static_cast<std::uint8_t>(acc | static_cast<std::uint8_t>(value));
    }
    return acc == 0U;
}

[[nodiscard]] inline bool ct_equal_32(std::span<const std::byte, 32> left,
    const std::array<std::uint8_t, 32>& right) noexcept
{
    volatile std::uint8_t diff = 0U;
    for (std::size_t index = 0U; index < 32U; ++index) {
        diff = static_cast<std::uint8_t>(
            diff | (static_cast<std::uint8_t>(left[index]) ^ right[index]));
    }
    return diff == 0U;
}

// Constant-time canonical X25519 public-key validation:
// 1) exact 32 bytes, bit 255 == 0, little-endian u < 2^255 - 19
// 2) u not equal to any of the 5 canonical low-order Curve25519 points < p
[[nodiscard]] inline bool is_canonical_x25519_public_key(
    std::span<const std::byte, 32> public_key) noexcept
{
    if ((static_cast<std::uint8_t>(public_key[31]) & 0x80U) != 0U) {
        return false;
    }

    static constexpr std::array<std::uint8_t, 32> kPrime = {
        0xedU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0x7fU,
    };
    std::uint16_t borrow = 0U;
    for (std::size_t index = 0U; index < 32U; ++index) {
        const auto sub = static_cast<std::uint16_t>(kPrime[index] + borrow);
        borrow = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(
                static_cast<std::uint8_t>(public_key[index]))
                    < sub
                ? 1U
                : 0U);
    }
    if (borrow != 1U) {
        return false;
    }

    static constexpr std::array<std::array<std::uint8_t, 32>, 5> kLowOrder = {{
        {{0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U}},
        {{0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U}},
        {{0xe0U, 0xebU, 0x7aU, 0x7cU, 0x3bU, 0x41U, 0xb8U, 0xaeU, 0x16U, 0x56U,
            0xe3U, 0xfaU, 0xf1U, 0x9fU, 0xc4U, 0x6aU, 0xdaU, 0x09U, 0x8dU,
            0xebU, 0x9cU, 0x32U, 0xb1U, 0xfdU, 0x86U, 0x62U, 0x05U, 0x16U,
            0x5fU, 0x49U, 0xb8U, 0x00U}},
        {{0x5fU, 0x9cU, 0x95U, 0xbcU, 0xa3U, 0x50U, 0x8cU, 0x24U, 0xb1U, 0xd0U,
            0xb1U, 0x55U, 0x9cU, 0x83U, 0xefU, 0x5bU, 0x04U, 0x44U, 0x5cU,
            0xc4U, 0x58U, 0x1cU, 0x8eU, 0x86U, 0xd8U, 0x22U, 0x4eU, 0xddU,
            0xd0U, 0x9fU, 0x11U, 0x57U}},
        {{0xecU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU,
            0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU,
            0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU,
            0xffU, 0xffU, 0xffU, 0x7fU}},
    }};
    unsigned hit_low = 0U;
    for (const auto& low_order : kLowOrder) {
        hit_low |= static_cast<unsigned>(ct_equal_32(public_key, low_order));
    }
    return hit_low == 0U;
}

// Static X25519 prime-order subgroup validation: accepts public_key iff
// canonical AND [l]*P is the point at infinity (projective Z_2 == 0 on the
// unclamped RFC 7748 Montgomery ladder).
[[nodiscard]] inline Error validate_x25519_static_public(
    std::span<const std::byte, 32> public_key) noexcept
{
    if (!is_canonical_x25519_public_key(public_key)) {
        return Error::invalid_key_material;
    }

    const ErrorQueueScope errors;
    Owned<BN_CTX, BN_CTX_free> ctx(BN_CTX_new());
    if (!ctx) {
        return Error::cryptographic_failure;
    }
    BN_CTX_start(ctx.get());
    struct BnFrameGuard {
        BN_CTX* value;
        ~BnFrameGuard()
        {
            BN_CTX_end(value);
        }
    } frame {ctx.get()};

    auto alloc = [&]() noexcept -> BIGNUM* {
        return BN_CTX_get(ctx.get());
    };
    BIGNUM* p = alloc();
    BIGNUM* l = alloc();
    BIGNUM* x1 = alloc();
    BIGNUM* x2 = alloc();
    BIGNUM* z2 = alloc();
    BIGNUM* x3 = alloc();
    BIGNUM* z3 = alloc();
    BIGNUM* a = alloc();
    BIGNUM* aa = alloc();
    BIGNUM* b = alloc();
    BIGNUM* bb = alloc();
    BIGNUM* e = alloc();
    BIGNUM* c = alloc();
    BIGNUM* d = alloc();
    BIGNUM* da = alloc();
    BIGNUM* cb = alloc();
    BIGNUM* t = alloc();
    if (t == nullptr) {
        return Error::cryptographic_failure;
    }

    static constexpr const char* kSubgroupOrderHex =
        "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed";
    if (BN_set_word(p, 0U) != 1 || BN_set_bit(p, 255) != 1
        || BN_sub_word(p, 19U) != 1 || BN_hex2bn(&l, kSubgroupOrderHex) != 64
        || BN_lebin2bn(bytes_ptr(public_key), 32, x1) == nullptr
        || BN_one(x2) != 1 || BN_set_word(z2, 0U) != 1
        || BN_copy(x3, x1) == nullptr || BN_one(z3) != 1) {
        return Error::cryptographic_failure;
    }

    for (int bit = BN_num_bits(l) - 1; bit >= 0; --bit) {
        const bool swap = BN_is_bit_set(l, bit) == 1;
        if (swap) {
            BN_swap(x2, x3);
            BN_swap(z2, z3);
        }
        if (BN_mod_add(a, x2, z2, p, ctx.get()) != 1
            || BN_mod_sqr(aa, a, p, ctx.get()) != 1
            || BN_mod_sub(b, x2, z2, p, ctx.get()) != 1
            || BN_mod_sqr(bb, b, p, ctx.get()) != 1
            || BN_mod_sub(e, aa, bb, p, ctx.get()) != 1
            || BN_mod_add(c, x3, z3, p, ctx.get()) != 1
            || BN_mod_sub(d, x3, z3, p, ctx.get()) != 1
            || BN_mod_mul(da, d, a, p, ctx.get()) != 1
            || BN_mod_mul(cb, c, b, p, ctx.get()) != 1
            || BN_mod_add(t, da, cb, p, ctx.get()) != 1
            || BN_mod_sqr(x3, t, p, ctx.get()) != 1
            || BN_mod_sub(t, da, cb, p, ctx.get()) != 1
            || BN_mod_sqr(t, t, p, ctx.get()) != 1
            || BN_mod_mul(z3, x1, t, p, ctx.get()) != 1
            || BN_mod_mul(x2, aa, bb, p, ctx.get()) != 1
            || BN_copy(t, e) == nullptr || BN_mul_word(t, 121665U) != 1
            || BN_mod_add(t, aa, t, p, ctx.get()) != 1
            || BN_mod_mul(z2, e, t, p, ctx.get()) != 1) {
            return Error::cryptographic_failure;
        }
        if (swap) {
            BN_swap(x2, x3);
            BN_swap(z2, z3);
        }
    }
    return BN_is_zero(z2) == 1 ? Error::none : Error::invalid_key_material;
}

class OpenSslHmacSha384 final : public MessageAuthenticator384 {
public:
    explicit OpenSslHmacSha384(std::span<const std::byte> key) noexcept
        : mac_(EVP_MAC_fetch(nullptr, "HMAC", nullptr))
        , context_(mac_ != nullptr ? EVP_MAC_CTX_new(mac_) : nullptr)
    {
        if (context_ == nullptr) {
            return;
        }
        char digest[] = "SHA384";
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string("digest", digest, 0U),
            OSSL_PARAM_construct_end(),
        };
        valid_ =
            EVP_MAC_init(context_, bytes_ptr(key), key.size(), params) == 1;
    }

    ~OpenSslHmacSha384() override
    {
        EVP_MAC_CTX_free(context_);
        EVP_MAC_free(mac_);
    }

    OpenSslHmacSha384(const OpenSslHmacSha384&) = delete;
    OpenSslHmacSha384& operator=(const OpenSslHmacSha384&) = delete;

    [[nodiscard]] bool valid() const noexcept
    {
        return valid_;
    }

    Error compute(std::span<const std::span<const std::byte>> chunks,
        std::span<std::byte, 48> output) noexcept override
    {
        if (!valid_ || EVP_MAC_init(context_, nullptr, 0U, nullptr) != 1) {
            erase(output);
            return Error::cryptographic_failure;
        }
        for (const auto chunk : chunks) {
            if (!chunk.empty()
                && EVP_MAC_update(context_, bytes_ptr(chunk), chunk.size())
                    != 1) {
                erase(output);
                return Error::cryptographic_failure;
            }
        }
        std::size_t written = 0U;
        if (EVP_MAC_final(context_, bytes_ptr(output), &written, output.size())
                != 1
            || written != output.size()) {
            erase(output);
            return Error::cryptographic_failure;
        }
        return Error::none;
    }

private:
    EVP_MAC* mac_ = nullptr;
    EVP_MAC_CTX* context_ = nullptr;
    bool valid_ = false;
};

[[nodiscard]] inline bool probe_hmac_sha384_restart() noexcept
{
    std::array<std::byte, 48> key {};
    key.fill(std::byte {0x0b});
    const std::array<std::byte, 8> first_message {std::byte {'r'},
        std::byte {'e'}, std::byte {'s'}, std::byte {'t'}, std::byte {'a'},
        std::byte {'r'}, std::byte {'t'}, std::byte {'1'}};
    const std::array<std::byte, 8> second_message {std::byte {'r'},
        std::byte {'e'}, std::byte {'s'}, std::byte {'t'}, std::byte {'a'},
        std::byte {'r'}, std::byte {'t'}, std::byte {'2'}};
    OpenSslHmacSha384 context {key};
    if (!context.valid()) {
        return false;
    }
    std::array<std::byte, 48> tag {};
    const std::array<std::span<const std::byte>, 1> first_chunks {
        std::span<const std::byte> {first_message}};
    const std::array<std::span<const std::byte>, 1> second_chunks {
        std::span<const std::byte> {second_message}};
    if (context.compute(first_chunks, tag) != Error::none
        || context.compute(second_chunks, tag) != Error::none) {
        return false;
    }
    std::array<unsigned char, 48> expected {};
    unsigned int size = 0U;
    if (HMAC(EVP_sha384(), key.data(), static_cast<int>(key.size()),
            bytes_ptr(std::span<const std::byte> {second_message}),
            second_message.size(), expected.data(), &size)
            == nullptr
        || size != expected.size()) {
        return false;
    }
    return CRYPTO_memcmp(tag.data(), expected.data(), expected.size()) == 0;
}

[[nodiscard]] inline bool hmac_sha384_context_restarts() noexcept
{
    static const bool restarts = probe_hmac_sha384_restart();
    return restarts;
}

[[nodiscard]] inline Error sha384(
    std::span<const std::byte> input, std::span<std::byte, 48> output) noexcept
{
    const ErrorQueueScope errors;
    unsigned int size = 0U;
    if (EVP_Digest(input.data(), input.size(), bytes_ptr(output), &size,
            EVP_sha384(), nullptr)
            == 1
        && size == output.size()) {
        return Error::none;
    }
    erase(output);
    return Error::cryptographic_failure;
}

[[nodiscard]] inline Error hmac_sha384(std::span<const std::byte> key,
    std::span<const std::byte> input, std::span<std::byte, 48> output) noexcept
{
    const ErrorQueueScope errors;
    unsigned int size = 0U;
    if (key.size() <= static_cast<std::size_t>(INT_MAX)
        && HMAC(EVP_sha384(), key.data(), static_cast<int>(key.size()),
               bytes_ptr(input), input.size(), bytes_ptr(output), &size)
            != nullptr
        && size == output.size()) {
        return Error::none;
    }
    erase(output);
    return Error::cryptographic_failure;
}

[[nodiscard]] inline Error make_hmac_sha384(std::span<const std::byte> key,
    std::unique_ptr<MessageAuthenticator384>& authenticator) noexcept
{
    authenticator.reset();
    if (!hmac_sha384_context_restarts()) {
        return Error::unsupported;
    }
    auto prepared = std::unique_ptr<OpenSslHmacSha384> {
        new (std::nothrow) OpenSslHmacSha384 {key}};
    if (prepared == nullptr || !prepared->valid()) {
        return Error::cryptographic_failure;
    }
    authenticator = std::move(prepared);
    return Error::none;
}

[[nodiscard]] inline Error hkdf_extract_sha384(std::span<const std::byte> salt,
    std::span<const std::byte> ikm, std::span<std::byte, 48> prk) noexcept
{
    const ErrorQueueScope errors;
    if (ikm.size() < 14U) {
        erase(prk);
        return Error::invalid_key_material;
    }
    Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    KdfContext ctx(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr);
    if (!ctx) {
        erase(prk);
        return Error::cryptographic_failure;
    }
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    char digest[] = "SHA384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0U),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            const_cast<void*>(static_cast<const void*>(salt.data())),
            salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            const_cast<void*>(static_cast<const void*>(ikm.data())),
            ikm.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(ctx.get(), bytes_ptr(prk), prk.size(), params) != 1) {
        erase(prk);
        return Error::cryptographic_failure;
    }
    return Error::none;
}

[[nodiscard]] inline Error hkdf_expand_sha384(std::span<const std::byte> prk,
    std::span<const std::byte> info, std::span<std::byte> output) noexcept
{
    const ErrorQueueScope errors;
    if (prk.size() < 14U || output.empty() || output.size() > 255U * 48U) {
        erase(output);
        return Error::invalid_key_material;
    }
    Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    KdfContext ctx(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr);
    if (!ctx) {
        erase(output);
        return Error::cryptographic_failure;
    }
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    char digest[] = "SHA384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0U),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            const_cast<void*>(static_cast<const void*>(prk.data())),
            prk.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            const_cast<void*>(static_cast<const void*>(info.data())),
            info.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(ctx.get(), bytes_ptr(output), output.size(), params)
        != 1) {
        erase(output);
        return Error::cryptographic_failure;
    }
    return Error::none;
}

[[nodiscard]] inline Error hkdf_extract_and_expand_sha384(
    std::span<const std::byte> salt, std::span<const std::byte> ikm,
    std::span<const std::byte> info, std::span<std::byte> output) noexcept
{
    const ErrorQueueScope errors;
    if (ikm.size() < 14U || output.empty() || output.size() > 255U * 48U) {
        erase(output);
        return Error::invalid_key_material;
    }
    Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    KdfContext ctx(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr);
    if (!ctx) {
        erase(output);
        return Error::cryptographic_failure;
    }
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    char digest[] = "SHA384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0U),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            const_cast<void*>(static_cast<const void*>(salt.data())),
            salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            const_cast<void*>(static_cast<const void*>(ikm.data())),
            ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
            const_cast<void*>(static_cast<const void*>(info.data())),
            info.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(ctx.get(), bytes_ptr(output), output.size(), params)
        != 1) {
        erase(output);
        return Error::cryptographic_failure;
    }
    return Error::none;
}

class OpenSslX25519Key final : public X25519Key {
public:
    explicit OpenSslX25519Key(Key key) noexcept
        : key_(std::move(key))
    {
    }

    Error public_key(std::span<std::byte, 32> output) noexcept override
    {
        const ErrorQueueScope errors;
        std::size_t size = output.size();
        if (EVP_PKEY_get_raw_public_key(key_.get(), bytes_ptr(output), &size)
                != 1
            || size != output.size()
            || !is_canonical_x25519_public_key(output)) {
            erase(output);
            return Error::cryptographic_failure;
        }
        return Error::none;
    }

    Error agree(std::span<const std::byte, 32> peer,
        std::span<std::byte, 32> secret) noexcept override
    {
        const ErrorQueueScope errors;
        if (!is_canonical_x25519_public_key(peer)) {
            erase(secret);
            return Error::invalid_key_material;
        }
        Key peer_key(EVP_PKEY_new_raw_public_key_ex(
            nullptr, "X25519", nullptr, bytes_ptr(peer), peer.size()));
        if (!peer_key) {
            erase(secret);
            return Error::invalid_key_material;
        }
        KeyContext ctx(
            EVP_PKEY_CTX_new_from_pkey(nullptr, key_.get(), nullptr));
        std::size_t size = secret.size();
        if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1
            || EVP_PKEY_derive_set_peer(ctx.get(), peer_key.get()) != 1
            || EVP_PKEY_derive(ctx.get(), bytes_ptr(secret), &size) != 1
            || size != secret.size()) {
            erase(secret);
            return Error::cryptographic_failure;
        }
        if (ct_is_zero(secret)) {
            erase(secret);
            return Error::invalid_key_material;
        }
        return Error::none;
    }

private:
    Key key_;
};

[[nodiscard]] inline Error generate_x25519(
    std::unique_ptr<X25519Key>& output) noexcept
{
    const ErrorQueueScope errors;
    output.reset();
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, "X25519", nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
        return Error::cryptographic_failure;
    }
    EVP_PKEY* raw = nullptr;
    const int generated = EVP_PKEY_generate(ctx.get(), &raw);
    Key key(raw);
    if (generated != 1 || !key) {
        return Error::cryptographic_failure;
    }
    output.reset(new (std::nothrow) OpenSslX25519Key(std::move(key)));
    return output ? Error::none : Error::cryptographic_failure;
}

[[nodiscard]] inline Error import_x25519(
    std::span<const std::byte, 32> private_key,
    std::unique_ptr<X25519Key>& output) noexcept
{
    const ErrorQueueScope errors;
    output.reset();
    Key key(EVP_PKEY_new_raw_private_key_ex(nullptr, "X25519", nullptr,
        bytes_ptr(private_key), private_key.size()));
    if (!key) {
        return Error::invalid_key_material;
    }
    output.reset(new (std::nothrow) OpenSslX25519Key(std::move(key)));
    return output ? Error::none : Error::cryptographic_failure;
}

[[nodiscard]] inline Error import_p384_public(
    std::span<const std::byte> point, Key& result) noexcept
{
    const ErrorQueueScope errors;
    result.reset();
    // Enforce raw 97-byte uncompressed SEC1 prefix 0x04 BEFORE OpenSSL import.
    if (point.size() != 97U || point[0] != std::byte {0x04}) {
        return Error::invalid_key_material;
    }
    char group[] = "P-384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0U),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            const_cast<void*>(static_cast<const void*>(point.data())),
            point.size()),
        OSSL_PARAM_construct_end(),
    };
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) {
        return Error::cryptographic_failure;
    }
    EVP_PKEY* raw = nullptr;
    const int imported =
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params);
    Key key(raw);
    if (imported != 1 || !key) {
        return Error::invalid_key_material;
    }
    KeyContext check(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
    if (!check) {
        return Error::cryptographic_failure;
    }
    if (EVP_PKEY_public_check(check.get()) != 1) {
        return Error::invalid_key_material;
    }
    result = std::move(key);
    return Error::none;
}

[[nodiscard]] inline Error import_p384_private(
    std::span<const std::byte, 48> scalar, Key& result) noexcept
{
    const ErrorQueueScope errors;
    result.reset();
    Owned<EC_GROUP, EC_GROUP_free> group(
        EC_GROUP_new_by_curve_name(NID_secp384r1));
    Big secret(BN_secure_new());
    Owned<BN_CTX, BN_CTX_free> bn_context(BN_CTX_secure_new());
    if (!group || !secret || !bn_context) {
        return Error::cryptographic_failure;
    }
    if (BN_bin2bn(bytes_ptr(scalar), 48, secret.get()) == nullptr) {
        return Error::cryptographic_failure;
    }
    if (BN_is_zero(secret.get())
        || BN_cmp(secret.get(), EC_GROUP_get0_order(group.get())) >= 0) {
        return Error::invalid_key_material;
    }
    BN_set_flags(secret.get(), BN_FLG_CONSTTIME);
    Owned<EC_POINT, EC_POINT_clear_free> point(EC_POINT_new(group.get()));
    std::array<unsigned char, 97> encoded {};
    if (!point
        || EC_POINT_mul(group.get(), point.get(), secret.get(), nullptr,
               nullptr, bn_context.get())
            != 1
        || EC_POINT_point2oct(group.get(), point.get(),
               POINT_CONVERSION_UNCOMPRESSED, encoded.data(), encoded.size(),
               bn_context.get())
            != encoded.size()) {
        return Error::cryptographic_failure;
    }
    Owned<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free> builder(OSSL_PARAM_BLD_new());
    if (!builder
        || OSSL_PARAM_BLD_push_utf8_string(
               builder.get(), OSSL_PKEY_PARAM_GROUP_NAME, "P-384", 0U)
            != 1
        || OSSL_PARAM_BLD_push_BN(
               builder.get(), OSSL_PKEY_PARAM_PRIV_KEY, secret.get())
            != 1
        || OSSL_PARAM_BLD_push_octet_string(builder.get(),
               OSSL_PKEY_PARAM_PUB_KEY, encoded.data(), encoded.size())
            != 1) {
        return Error::cryptographic_failure;
    }
    Parameters params(OSSL_PARAM_BLD_to_param(builder.get()));
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) {
        return Error::cryptographic_failure;
    }
    EVP_PKEY* raw = nullptr;
    const int imported =
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, params.get());
    Key key(raw);
    if (imported != 1 || !key) {
        return Error::cryptographic_failure;
    }
    KeyContext check(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
    if (!check || EVP_PKEY_private_check(check.get()) != 1
        || EVP_PKEY_pairwise_check(check.get()) != 1) {
        return Error::cryptographic_failure;
    }
    result = std::move(key);
    return Error::none;
}

class OpenSslP384Key final : public P384Key {
public:
    explicit OpenSslP384Key(Key key) noexcept
        : key_(std::move(key))
    {
    }

    Error public_key(std::span<std::byte, 97> output) noexcept override
    {
        const ErrorQueueScope errors;
        std::size_t size = 0U;
        if (EVP_PKEY_get_octet_string_param(key_.get(), OSSL_PKEY_PARAM_PUB_KEY,
                bytes_ptr(output), output.size(), &size)
                != 1
            || size != output.size()
            || output[0] != std::byte {POINT_CONVERSION_UNCOMPRESSED}) {
            erase(output);
            return Error::cryptographic_failure;
        }
        return Error::none;
    }

    Error agree(std::span<const std::byte, 97> peer,
        std::span<std::byte, 48> secret) noexcept override
    {
        const ErrorQueueScope errors;
        Key peer_key;
        const Error import_error = import_p384_public(peer, peer_key);
        if (import_error != Error::none) {
            erase(secret);
            return import_error;
        }
        KeyContext ctx(
            EVP_PKEY_CTX_new_from_pkey(nullptr, key_.get(), nullptr));
        std::size_t size = secret.size();
        if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1
            || EVP_PKEY_derive_set_peer(ctx.get(), peer_key.get()) != 1
            || EVP_PKEY_derive(ctx.get(), bytes_ptr(secret), &size) != 1
            || size != secret.size()) {
            erase(secret);
            return Error::cryptographic_failure;
        }
        if (ct_is_zero(secret)) {
            erase(secret);
            return Error::invalid_key_material;
        }
        return Error::none;
    }

private:
    Key key_;
};

[[nodiscard]] inline Error generate_p384(
    std::unique_ptr<P384Key>& output) noexcept
{
    const ErrorQueueScope errors;
    output.reset();
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1
        || EVP_PKEY_CTX_set_group_name(ctx.get(), "P-384") != 1) {
        return Error::cryptographic_failure;
    }
    EVP_PKEY* raw = nullptr;
    const int generated = EVP_PKEY_generate(ctx.get(), &raw);
    Key key(raw);
    if (generated != 1 || !key) {
        return Error::cryptographic_failure;
    }
    output.reset(new (std::nothrow) OpenSslP384Key(std::move(key)));
    return output ? Error::none : Error::cryptographic_failure;
}

[[nodiscard]] inline Error import_p384(std::span<const std::byte, 48> scalar,
    std::unique_ptr<P384Key>& output) noexcept
{
    output.reset();
    Key key;
    const Error error = import_p384_private(scalar, key);
    if (error != Error::none) {
        return error;
    }
    output.reset(new (std::nothrow) OpenSslP384Key(std::move(key)));
    return output ? Error::none : Error::cryptographic_failure;
}

[[nodiscard]] inline const char* mlkem_algorithm_name(
    MlKemParameterSet parameter_set) noexcept
{
    switch (parameter_set) {
    case MlKemParameterSet::ml_kem_768:
        return "ML-KEM-768";
    case MlKemParameterSet::ml_kem_1024:
        return "ML-KEM-1024";
    }
    return nullptr;
}

class OpenSslMlKemKey final : public MlKemKey {
public:
    OpenSslMlKemKey(MlKemParameterSet parameter_set, Key key) noexcept
        : parameter_set_(parameter_set)
        , key_(std::move(key))
    {
    }

    MlKemParameterSet parameter_set() const noexcept override
    {
        return parameter_set_;
    }

    Error encapsulation_key(std::span<std::byte> output,
        std::size_t& bytes_written) noexcept override
    {
        const ErrorQueueScope errors;
        bytes_written = 0U;
        const std::size_t expected =
            mlkem_encapsulation_key_size(parameter_set_);
        if (expected == 0U) {
            erase(output);
            return Error::cryptographic_failure;
        }
        if (output.size() < expected) {
            return Error::buffer_too_small;
        }
        std::size_t size = expected;
        if (EVP_PKEY_get_raw_public_key(key_.get(), bytes_ptr(output), &size)
                != 1
            || size != expected) {
            erase(output.first(expected));
            return Error::cryptographic_failure;
        }
        bytes_written = size;
        return Error::none;
    }

    Error decapsulate(std::span<const std::byte> ciphertext,
        std::span<std::byte, 32> shared_secret) noexcept override
    {
        const ErrorQueueScope errors;
        const std::size_t expected_ct = mlkem_ciphertext_size(parameter_set_);
        if (expected_ct == 0U || ciphertext.size() != expected_ct) {
            erase(shared_secret);
            return Error::invalid_key_material;
        }
        KeyContext ctx(
            EVP_PKEY_CTX_new_from_pkey(nullptr, key_.get(), nullptr));
        std::size_t ss_len = shared_secret.size();
        if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) != 1
            || EVP_PKEY_decapsulate(ctx.get(), bytes_ptr(shared_secret),
                   &ss_len, bytes_ptr(ciphertext), ciphertext.size())
                != 1
            || ss_len != shared_secret.size()) {
            erase(shared_secret);
            return Error::cryptographic_failure;
        }
        return Error::none;
    }

private:
    MlKemParameterSet parameter_set_;
    Key key_;
};

[[nodiscard]] inline Error generate_mlkem(
    MlKemParameterSet parameter_set, std::unique_ptr<MlKemKey>& output) noexcept
{
    const ErrorQueueScope errors;
    output.reset();
    const char* alg = mlkem_algorithm_name(parameter_set);
    if (alg == nullptr) {
        return Error::invalid_key_material;
    }
    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
        return Error::cryptographic_failure;
    }
    EVP_PKEY* raw = nullptr;
    const int generated = EVP_PKEY_keygen(ctx.get(), &raw);
    Key key(raw);
    if (generated != 1 || !key) {
        return Error::cryptographic_failure;
    }
    output.reset(
        new (std::nothrow) OpenSslMlKemKey(parameter_set, std::move(key)));
    return output ? Error::none : Error::cryptographic_failure;
}

[[nodiscard]] inline Error import_mlkem_seed(MlKemParameterSet parameter_set,
    std::span<const std::byte, 64> seed,
    std::unique_ptr<MlKemKey>& output) noexcept
{
    const ErrorQueueScope errors;
    output.reset();
    const char* alg = mlkem_algorithm_name(parameter_set);
    if (alg == nullptr) {
        return Error::invalid_key_material;
    }
    std::array<unsigned char, 64> seed_copy {};
    std::copy_n(bytes_ptr(seed), seed_copy.size(), seed_copy.begin());
    struct SeedCleanseGuard {
        std::array<unsigned char, 64>& buffer;
        ~SeedCleanseGuard()
        {
            OPENSSL_cleanse(buffer.data(), buffer.size());
        }
    } cleanse_guard {seed_copy};

    KeyContext ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg, nullptr));
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) {
        return Error::cryptographic_failure;
    }
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_ML_KEM_SEED, seed_copy.data(), seed_copy.size()),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_CTX_set_params(ctx.get(), params) != 1
        || EVP_PKEY_keygen(ctx.get(), &raw) != 1) {
        return Error::cryptographic_failure;
    }
    Key key(raw);
    if (!key) {
        return Error::cryptographic_failure;
    }
    output.reset(
        new (std::nothrow) OpenSslMlKemKey(parameter_set, std::move(key)));
    return output ? Error::none : Error::cryptographic_failure;
}

[[nodiscard]] inline Error validate_mlkem_public(
    MlKemParameterSet parameter_set,
    std::span<const std::byte> encapsulation_key) noexcept
{
    const ErrorQueueScope errors;
    const char* alg = mlkem_algorithm_name(parameter_set);
    const std::size_t expected_ek = mlkem_encapsulation_key_size(parameter_set);
    if (alg == nullptr || expected_ek == 0U
        || encapsulation_key.size() != expected_ek) {
        return Error::invalid_key_material;
    }
    Key pub(EVP_PKEY_new_raw_public_key_ex(nullptr, alg, nullptr,
        bytes_ptr(encapsulation_key), encapsulation_key.size()));
    return pub ? Error::none : Error::invalid_key_material;
}

[[nodiscard]] inline Error encapsulate_mlkem_impl(
    MlKemParameterSet parameter_set,
    std::span<const std::byte> encapsulation_key,
    std::span<const std::byte> deterministic_ikme,
    std::span<std::byte> ciphertext, std::size_t& ciphertext_written,
    std::span<std::byte, 32> shared_secret) noexcept
{
    const ErrorQueueScope errors;
    ciphertext_written = 0U;
    const char* alg = mlkem_algorithm_name(parameter_set);
    const std::size_t expected_ek = mlkem_encapsulation_key_size(parameter_set);
    const std::size_t expected_ct = mlkem_ciphertext_size(parameter_set);
    if (alg == nullptr || expected_ek == 0U || expected_ct == 0U
        || encapsulation_key.size() != expected_ek) {
        erase(shared_secret);
        return Error::invalid_key_material;
    }
    if (ciphertext.size() < expected_ct) {
        erase(shared_secret);
        return Error::buffer_too_small;
    }
    Key pub(EVP_PKEY_new_raw_public_key_ex(nullptr, alg, nullptr,
        bytes_ptr(encapsulation_key), encapsulation_key.size()));
    if (!pub) {
        erase(ciphertext.first(expected_ct));
        erase(shared_secret);
        return Error::invalid_key_material;
    }
    KeyContext ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pub.get(), nullptr));
    if (!ctx) {
        erase(ciphertext.first(expected_ct));
        erase(shared_secret);
        return Error::cryptographic_failure;
    }
    std::array<unsigned char, 32> ikme_copy {};
    struct IkmeCleanseGuard {
        std::array<unsigned char, 32>& buffer;
        ~IkmeCleanseGuard()
        {
            OPENSSL_cleanse(buffer.data(), buffer.size());
        }
    } cleanse_guard {ikme_copy};

    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_end(),
        OSSL_PARAM_construct_end(),
    };
    const OSSL_PARAM* init_params = nullptr;
    if (!deterministic_ikme.empty()) {
        if (deterministic_ikme.size() != 32U) {
            erase(ciphertext.first(expected_ct));
            erase(shared_secret);
            return Error::invalid_key_material;
        }
        std::copy_n(bytes_ptr(deterministic_ikme), 32U, ikme_copy.begin());
        params[0] = OSSL_PARAM_construct_octet_string(
            OSSL_KEM_PARAM_IKME, ikme_copy.data(), ikme_copy.size());
        init_params = params;
    }
    std::size_t ct_len = expected_ct;
    std::size_t ss_len = shared_secret.size();
    if (EVP_PKEY_encapsulate_init(ctx.get(), init_params) != 1
        || EVP_PKEY_encapsulate(ctx.get(), bytes_ptr(ciphertext), &ct_len,
               bytes_ptr(shared_secret), &ss_len)
            != 1
        || ct_len != expected_ct || ss_len != shared_secret.size()) {
        erase(ciphertext.first(expected_ct));
        erase(shared_secret);
        return Error::cryptographic_failure;
    }
    ciphertext_written = ct_len;
    return Error::none;
}

} // namespace robotweax::srt::openssl_peer_auth_v2
#endif
