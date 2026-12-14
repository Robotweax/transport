// SPDX-License-Identifier: MIT
#include "../tests/session_authentication_test_access.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/session_authentication.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

using namespace robotweax::srt;
namespace {

constexpr std::size_t window_pool_size = 96U;
constexpr std::size_t sealed_keepalive_size =
    packet_header_size + 4U + authenticated_control_overhead;

struct SealedEnvelope {
    std::array<std::byte, sealed_keepalive_size> bytes {};
    std::size_t size = 0;
    std::uint32_t timestamp = 0;
};

struct EstablishedPair {
    SessionAuthentication caller {default_crypto_provider()};
    SessionAuthentication listener {default_crypto_provider()};
    std::array<SealedEnvelope, window_pool_size> caller_pool {};
    SealedEnvelope listener_reflected {};
    bool valid = false;
};

struct ReferenceReplayWindow {
    std::uint64_t highest = 0;
    std::uint64_t bitmap = 0;

    [[nodiscard]] bool accept(std::uint64_t counter) noexcept
    {
        if (counter == 0U) {
            return false;
        }
        if (counter > highest) {
            const std::uint64_t shift = counter - highest;
            if (shift >= 64U) {
                bitmap = 1ULL;
            } else {
                bitmap = (bitmap << shift) | 1ULL;
            }
            highest = counter;
            return true;
        }
        const std::uint64_t age = highest - counter;
        if (age >= 64U) {
            return false;
        }
        const std::uint64_t mask = std::uint64_t {1} << age;
        if ((bitmap & mask) != 0U) {
            return false;
        }
        bitmap |= mask;
        return true;
    }
};

[[nodiscard]] bool encode_keepalive_packet(std::uint32_t timestamp,
    std::uint32_t destination_socket_id,
    std::array<std::byte, packet_header_size + 4U>& out) noexcept
{
    std::array<std::byte, 4> zero_body {};
    MutablePacketView keepalive;
    keepalive.kind = PacketKind::control;
    keepalive.control.type = ControlType::keepalive;
    keepalive.control.subtype = 0;
    keepalive.control.type_specific = 0;
    keepalive.control.timestamp = PacketTimestamp {timestamp};
    keepalive.control.destination_socket_id = destination_socket_id;
    keepalive.payload = zero_body;
    const auto encoded = encode_packet(keepalive, out);
    return static_cast<bool>(encoded) && encoded.bytes_written == out.size();
}

bool populate_control_pool(EstablishedPair& pair) noexcept
{
    SessionAuthenticationTestAccess::reset_control_replay(pair.caller);
    SessionAuthenticationTestAccess::reset_control_replay(pair.listener);
    std::array<std::byte, packet_header_size + 4U> inner {};
    for (std::size_t index = 0; index < window_pool_size; ++index) {
        const auto ts = static_cast<std::uint32_t>(index + 1U);
        if (!encode_keepalive_packet(ts, 102U, inner)) {
            return false;
        }
        auto& slot = pair.caller_pool[index];
        slot.timestamp = ts;
        if (pair.caller.seal_control(inner, slot.bytes, slot.size)
                != Error::none
            || slot.size != sealed_keepalive_size) {
            return false;
        }
    }
    if (!encode_keepalive_packet(1U, 101U, inner)) {
        return false;
    }
    pair.listener_reflected.timestamp = 1U;
    if (pair.listener.seal_control(
            inner, pair.listener_reflected.bytes, pair.listener_reflected.size)
            != Error::none
        || pair.listener_reflected.size != sealed_keepalive_size) {
        return false;
    }
    SessionAuthenticationTestAccess::reset_control_replay(pair.caller);
    SessionAuthenticationTestAccess::reset_control_replay(pair.listener);
    return true;
}

// Setup costs two 2,048-iteration PBKDF2-HMAC-SHA1 derivations per standalone
// pair (eight derivations across all four ACP1 versions, plus unicast and
// GROUP_BOUND PEERAUTH + ACP1 pairs when PEERAUTH is enabled), so the pairs
// derive and cache their keys and sealed control pools once while resetting
// their replay state before every fuzz input.
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
constexpr std::size_t fuzz_pair_count = 6U;
#else
constexpr std::size_t fuzz_pair_count = 4U;
#endif
std::array<EstablishedPair, fuzz_pair_count>& established_pairs()
{
    static std::array<EstablishedPair, fuzz_pair_count> pairs {};
    static const bool initialized = [] {
        constexpr std::array<std::uint8_t, 4> versions {acp1_session_version,
            acp1_rendezvous_session_version, acp1_group_session_version,
            acp1_group_rendezvous_session_version};
        constexpr std::string_view secret = "synthetic-acp1-fuzz-password";
        const auto pass =
            std::as_bytes(std::span {secret.data(), secret.size()});
        std::array<std::byte, acp1_group_rendezvous_context_size> context {};
        for (std::size_t index = 0; index < versions.size(); ++index) {
            const auto version = versions[index];
            auto& pair = pairs[index];
            const bool rendezvous = version == acp1_rendezvous_session_version
                || version == acp1_group_rendezvous_session_version;
            const bool group = version == acp1_group_session_version
                || version == acp1_group_rendezvous_session_version;
            const auto binding = group
                ? std::span<const std::byte> {context}.first(
                      version == acp1_group_session_version
                          ? acp1_group_context_size
                          : acp1_group_rendezvous_context_size)
                : std::span<const std::byte> {};
            pair.valid = pair.caller.start(true, version) == Error::none
                && pair.listener.start(false, version) == Error::none
                && pair.listener.establish(pass, pair.caller.parameters(), 102,
                       101, rendezvous ? 100U : 0U, rendezvous ? 200U : 0U,
                       binding)
                    == Error::none
                && pair.caller.establish(pass, pair.listener.parameters(), 101,
                       102, rendezvous ? 200U : 0U, rendezvous ? 100U : 0U,
                       binding)
                    == Error::none
                && populate_control_pool(pair);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        {
            std::array<std::byte, 32> key4 {}, key7 {}, key8 {};
            key4.fill(std::byte {0x44});
            key7.fill(std::byte {0x77});
            key8.fill(std::byte {0x88});
            for (std::size_t i = 0; i < 2U; ++i) {
                const bool group_bound = (i == 1U);
                auto& pair = pairs[4U + i];
                pair.valid =
                    SessionAuthenticationTestAccess::import_peer_key(
                        pair.caller, true, key4, false, key7, key8, group_bound)
                        == Error::none
                    && SessionAuthenticationTestAccess::import_peer_key(
                           pair.listener, false, key4, false, key7, key8,
                           group_bound)
                        == Error::none
                    && populate_control_pool(pair);
            }
        }
#endif
        return true;
    }();
    (void)initialized;
    return pairs;
}

// Exercise the 64-packet ACP1 control replay window with genuine MACs across
// fuzz-chosen reorderings, duplicates, window slides (age < 64 and >= 64),
// single-bit tampering, counter-zero forgery, and directional reflection,
// asserting exact equivalence with ReferenceReplayWindow.
void exercise_control_replay_window(
    EstablishedPair& fixture, std::span<const std::byte> input)
{
    SessionAuthenticationTestAccess::reset_control_replay(fixture.listener);
    ReferenceReplayWindow reference;
    PacketView opened;

    const std::size_t steps = std::min<std::size_t>(input.size() / 2U, 64U);
    for (std::size_t step = 0; step < steps; ++step) {
        const auto selector = std::to_integer<std::size_t>(input[step * 2U]);
        const auto op = std::to_integer<std::uint8_t>(input[step * 2U + 1U]);
        const std::size_t pool_index = selector % window_pool_size;
        const std::uint64_t counter =
            static_cast<std::uint64_t>(pool_index) + 1U;
        const auto& slot = fixture.caller_pool[pool_index];
        const std::uint8_t action = op & 0x07U;

        if (action <= 4U) {
            const auto decoded =
                decode_packet(std::span {slot.bytes}.first(slot.size));
            if (!decoded) {
                std::abort();
            }
            const bool expected = reference.accept(counter);
            const bool actual =
                fixture.listener.open_control(decoded.packet, opened);
            if (actual != expected) {
                std::abort();
            }
            if (actual
                && (opened.kind != PacketKind::control
                    || opened.control.type != ControlType::keepalive
                    || opened.control.timestamp.value() != slot.timestamp)) {
                std::abort();
            }
        } else if (action == 5U) {
            auto damaged = slot.bytes;
            const std::size_t byte_pos =
                (static_cast<std::size_t>(op >> 3U) + step) % slot.size;
            damaged[byte_pos] ^= std::byte {1};
            const auto decoded =
                decode_packet(std::span {damaged}.first(slot.size));
            if (decoded
                && fixture.listener.open_control(decoded.packet, opened)) {
                std::abort();
            }
        } else if (action == 6U) {
            const auto decoded = decode_packet(
                std::span {fixture.listener_reflected.bytes}.first(
                    fixture.listener_reflected.size));
            if (!decoded) {
                std::abort();
            }
            if (fixture.listener.open_control(decoded.packet, opened)) {
                std::abort();
            }
        } else {
            auto zero_counter = slot.bytes;
            for (std::size_t i = 20U; i < 28U; ++i) {
                zero_counter[i] = std::byte {0};
            }
            const auto decoded =
                decode_packet(std::span {zero_counter}.first(slot.size));
            if (decoded
                && fixture.listener.open_control(decoded.packet, opened)) {
                std::abort();
            }
        }
    }
}

// The authenticated key-material (0x7f03 request, 0x7f04 response) and FEC
// parity paths: the raw input, then a genuine sealed record with one bit
// damaged, then the genuine record twice. A damaged record must not open,
// and what opens must be what was sealed.
void open_key_material_and_fec(
    EstablishedPair& fixture, std::span<const std::byte> input)
{
    SessionAuthenticationTestAccess::reset_material_replay(fixture.caller);
    SessionAuthenticationTestAccess::reset_material_replay(fixture.listener);
    std::span<const std::byte> opened;
    (void)fixture.listener.open(false, input, opened);
    (void)fixture.caller.open(true, input, opened);
    const auto raw = decode_packet(input);
    if (raw && raw.packet.kind == PacketKind::data) {
        (void)fixture.listener.open_fec(
            raw.packet.data, raw.packet.payload, opened);
    }
    SessionAuthenticationTestAccess::reset_material_replay(fixture.listener);
    SessionAuthenticationTestAccess::reset_material_replay(fixture.caller);
    if (input.size() < 2U) {
        return;
    }
    const auto damage = std::to_integer<std::size_t>(input[0]);
    const auto body =
        input.subspan(1, std::min<std::size_t>(input.size() - 1U, 1024U));
    std::array<std::byte, 1500> wire {};
    std::size_t written = 0;

    if (fixture.caller.seal(false, body, wire, written) == Error::none) {
        auto damaged = wire;
        damaged[damage % written] ^= std::byte {1};
        if (fixture.listener.open(
                false, std::span {damaged}.first(written), opened)) {
            std::abort();
        }
        const auto sealed = std::span<const std::byte> {wire}.first(written);
        if (!fixture.listener.open(false, sealed, opened)
            || !std::equal(
                opened.begin(), opened.end(), body.begin(), body.end())) {
            std::abort();
        }
        (void)fixture.listener.open(false, sealed, opened);
        std::array<std::byte, 1500> response {};
        std::size_t response_size = 0;
        if (fixture.listener.seal(true, body, response, response_size)
                != Error::none
            || !fixture.caller.open(
                true, std::span {response}.first(response_size), opened)
            || !std::equal(
                opened.begin(), opened.end(), body.begin(), body.end())) {
            std::abort();
        }
    }

    const DataHeader header {
        // Parity packets carry message number zero.
        .sequence = SequenceNumber {static_cast<std::uint32_t>(damage)},
        .message_number = 0,
        .timestamp = PacketTimestamp {7},
        .destination_socket_id = 102,
    };
    if (fixture.caller.seal_fec(header, body, wire, written) == Error::none) {
        auto damaged = wire;
        damaged[damage % written] ^= std::byte {1};
        if (fixture.listener.open_fec(
                header, std::span {damaged}.first(written), opened)) {
            std::abort();
        }
        const auto sealed = std::span<const std::byte> {wire}.first(written);
        if (!fixture.listener.open_fec(header, sealed, opened)
            || !std::equal(
                opened.begin(), opened.end(), body.begin(), body.end())) {
            std::abort();
        }
        // A replay of the same parity record is refused.
        if (fixture.listener.open_fec(header, sealed, opened)) {
            std::abort();
        }
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size > 1500)
        return 0;
    const auto input = std::as_bytes(std::span {data, size});
    for (auto& fixture : established_pairs()) {
        // A pair that cannot establish would leave nothing to fuzz, so fail
        // loudly instead of reporting a clean run.
        if (!fixture.valid)
            std::abort();
        SessionAuthenticationTestAccess::reset_control_replay(fixture.caller);
        SessionAuthenticationTestAccess::reset_control_replay(fixture.listener);
        PacketView opened;
        const auto raw = decode_packet(input);
        if (raw) {
            (void)fixture.listener.open_control(raw.packet, opened);
            SessionAuthenticationTestAccess::reset_control_replay(
                fixture.listener);
        }
        std::array<std::byte, 1500> wire {};
        std::size_t written = 0;
        if (fixture.caller.seal_control(input, wire, written) == Error::none) {
            const auto decoded = decode_packet(std::span {wire}.first(written));
            if (!decoded) {
                std::abort();
            }
            // One damaged bit in a freshly sealed control envelope must fail.
            if (size > 0U) {
                auto damaged = wire;
                const auto idx =
                    std::to_integer<std::size_t>(input[0]) % written;
                damaged[idx] ^= std::byte {1};
                const auto bad_dec =
                    decode_packet(std::span {damaged}.first(written));
                if (bad_dec
                    && fixture.listener.open_control(bad_dec.packet, opened)) {
                    std::abort();
                }
            }
            if (!fixture.listener.open_control(decoded.packet, opened)) {
                std::abort();
            }
            // Exact replay of counter 1 must be refused.
            if (fixture.listener.open_control(decoded.packet, opened)) {
                std::abort();
            }
        }
        exercise_control_replay_window(fixture, input);
        open_key_material_and_fec(fixture, input);
    }
    return 0;
}
