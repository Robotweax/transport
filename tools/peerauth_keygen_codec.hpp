/* SPDX-License-Identifier: MIT */
#pragma once

// Shared P-256 scalar/point raw+hex codec used by robotweax_srt_peer_auth_keygen
// and fuzz_keygen_parse.
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace robotweax::srt::keygen_codec {

inline void erase_bytes(std::span<std::byte> bytes) noexcept
{
    if (!bytes.empty()) {
        robotweax::srt::default_crypto_provider().secure_erase(bytes);
    }
}

// NIST P-256 subgroup order n (FIPS 186-4 / SEC 2 secp256r1).
inline constexpr std::array<std::uint8_t, 32> p256_order = {
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0x00U,
    0x00U,
    0x00U,
    0x00U,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xbcU,
    0xe6U,
    0xfaU,
    0xadU,
    0xa7U,
    0x17U,
    0x9eU,
    0x84U,
    0xf3U,
    0xb9U,
    0xcaU,
    0xc2U,
    0xfcU,
    0x63U,
    0x25U,
    0x51U,
};

[[nodiscard]] inline bool scalar_in_range(
    std::span<const std::byte, 32> scalar) noexcept
{
    bool non_zero = false;
    for (const std::byte b : scalar) {
        if (b != std::byte {0}) {
            non_zero = true;
            break;
        }
    }
    if (!non_zero) {
        return false;
    }
    for (std::size_t i = 0; i < 32U; ++i) {
        const auto byte = std::to_integer<std::uint8_t>(scalar[i]);
        if (byte < p256_order[i]) {
            return true;
        }
        if (byte > p256_order[i]) {
            return false;
        }
    }
    return false;
}

inline void encode_hex_into(std::span<const std::byte> bytes,
    std::span<char> output, bool trailing_newline) noexcept
{
    static constexpr char digits[] = "0123456789abcdef";
    const std::size_t hex_len = bytes.size() * 2U;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto value = std::to_integer<unsigned int>(bytes[i]);
        output[i * 2U] = digits[(value >> 4U) & 0x0fU];
        output[i * 2U + 1U] = digits[value & 0x0fU];
    }
    if (trailing_newline) {
        output[hex_len] = '\n';
    }
}

[[nodiscard]] inline std::string to_hex(std::span<const std::byte> bytes)
{
    std::string out(bytes.size() * 2U, '\0');
    encode_hex_into(bytes, out, false);
    return out;
}

[[nodiscard]] inline std::optional<std::uint8_t> hex_nibble(char ch) noexcept
{
    if (ch >= '0' && ch <= '9') {
        return static_cast<std::uint8_t>(ch - '0');
    }
    if (ch >= 'a' && ch <= 'f') {
        return static_cast<std::uint8_t>(10 + (ch - 'a'));
    }
    if (ch >= 'A' && ch <= 'F') {
        return static_cast<std::uint8_t>(10 + (ch - 'A'));
    }
    return std::nullopt;
}

[[nodiscard]] inline std::string_view trim_ascii(std::string_view text) noexcept
{
    while (!text.empty()
        && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
        text.remove_prefix(1U);
    }
    while (!text.empty()
        && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
        text.remove_suffix(1U);
    }
    return text;
}

[[nodiscard]] inline bool decode_exact_hex(
    std::string_view text, std::span<std::byte> output) noexcept
{
    const std::string_view trimmed = trim_ascii(text);
    if (trimmed.size() != output.size() * 2U) {
        erase_bytes(output);
        return false;
    }
    for (std::size_t i = 0; i < output.size(); ++i) {
        const auto hi = hex_nibble(trimmed[i * 2U]);
        const auto lo = hex_nibble(trimmed[i * 2U + 1U]);
        if (!hi || !lo) {
            erase_bytes(output);
            return false;
        }
        output[i] = static_cast<std::byte>(((*hi) << 4U) | (*lo));
    }
    return true;
}

[[nodiscard]] inline bool try_decode_raw_or_hex_bytes(
    std::span<const std::byte> input, std::span<std::byte> output) noexcept
{
    if (input.size() == output.size()) {
        std::copy(input.begin(), input.end(), output.begin());
        return true;
    }
    const std::string_view as_text {
        reinterpret_cast<const char*>(input.data()), input.size()};
    return decode_exact_hex(as_text, output);
}

inline void decode_raw_or_hex_bytes(std::span<const std::byte> input,
    std::span<std::byte> output, const char* label)
{
    if (!try_decode_raw_or_hex_bytes(input, output)) {
        throw std::runtime_error(std::string {"invalid "} + label
            + " encoding (expected " + std::to_string(output.size())
            + " raw bytes or " + std::to_string(output.size() * 2U)
            + " hex characters)");
    }
}

} // namespace robotweax::srt::keygen_codec
