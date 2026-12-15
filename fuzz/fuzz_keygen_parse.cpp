// SPDX-License-Identifier: MIT
#include "../tools/peerauth_keygen_codec.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>
#include <string_view>

using namespace robotweax::srt;
namespace kc = robotweax::srt::keygen_codec;

namespace {

bool all_zero(std::span<const std::byte> bytes) noexcept
{
    return std::all_of(bytes.begin(), bytes.end(), [](std::byte b) {
        return b == std::byte {0};
    });
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size > 512U) {
        return 0;
    }
    const auto input = std::as_bytes(std::span {data, size});
    const std::string_view as_text {
        reinterpret_cast<const char*>(input.data()), input.size()};
    auto& provider = default_crypto_provider();

    // 1. Direct hex decode of a 32-byte private key must wipe output on error
    //    and round-trip identically on success.
    {
        std::array<std::byte, 32> scalar {};
        scalar.fill(std::byte {0xAA});
        if (kc::decode_exact_hex(as_text, scalar)) {
            std::array<char, 65> encoded {};
            kc::encode_hex_into(scalar, encoded, true);
            if (encoded[64] != '\n') {
                std::abort();
            }
            std::array<std::byte, 32> roundtrip {};
            if (!kc::decode_exact_hex(
                    std::string_view {encoded.data(), encoded.size()},
                    roundtrip)
                || roundtrip != scalar) {
                std::abort();
            }
            kc::erase_bytes(roundtrip);
            kc::erase_bytes(std::as_writable_bytes(std::span<char> {encoded}));
        } else if (!all_zero(scalar)) {
            std::abort();
        }
        kc::erase_bytes(scalar);
    }

    // 2. Raw-or-hex 32-byte private key decode + scalar_in_range + P-256 import.
    {
        std::array<std::byte, 32> scalar {};
        scalar.fill(std::byte {0x55});
        if (kc::try_decode_raw_or_hex_bytes(input, scalar)) {
            const bool in_range = kc::scalar_in_range(scalar);
            std::unique_ptr<P256Key> key;
            const Error err = provider.import_p256_key(scalar, key);
            if (err != Error::unsupported) {
                if (in_range) {
                    if (err != Error::none || key == nullptr) {
                        std::abort();
                    }
                    std::array<std::byte, 64> pub {};
                    std::array<std::byte, 32> key_id {};
                    if (key->public_key(pub) != Error::none
                        || provider.validate_p256_public_key(pub) != Error::none
                        || provider.sha256(pub, key_id) != Error::none) {
                        std::abort();
                    }
                    std::array<char, 129> pub_hex {};
                    kc::encode_hex_into(pub, pub_hex, true);
                    std::array<std::byte, 64> pub_rt {};
                    if (!kc::decode_exact_hex(
                            std::string_view {pub_hex.data(), pub_hex.size()},
                            pub_rt)
                        || pub_rt != pub) {
                        std::abort();
                    }
                } else if (err == Error::none || key != nullptr) {
                    std::abort();
                }
            }
        } else if (!all_zero(scalar)) {
            std::abort();
        }
        kc::erase_bytes(scalar);
    }

    // 3. Raw-or-hex 64-byte public key decode + P-256 curve validation.
    {
        std::array<std::byte, 64> pub {};
        pub.fill(std::byte {0xCC});
        if (kc::try_decode_raw_or_hex_bytes(input, pub)) {
            const Error err = provider.validate_p256_public_key(pub);
            if (err == Error::none) {
                std::array<std::byte, 32> key_id {};
                if (provider.sha256(pub, key_id) != Error::none) {
                    std::abort();
                }
                const std::string hex = kc::to_hex(pub);
                std::array<std::byte, 64> rt {};
                if (!kc::decode_exact_hex(hex, rt) || rt != pub) {
                    std::abort();
                }
            }
        } else if (!all_zero(pub)) {
            std::abort();
        }
    }

    return 0;
}
