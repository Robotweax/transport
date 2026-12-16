// SPDX-License-Identifier: MIT
#include "peer_authentication.hpp"
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/session.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>
#include <vector>

using namespace robotweax::srt;
namespace {

constexpr std::uint32_t group_refresh_rate =
    minimum_group_bound_peer_auth_key_refresh_rate;
constexpr auto max_drop_distance =
    static_cast<std::int32_t>(SequenceNumber::half_range / 2U);

struct CachedGroupBoundExchanges {
    peer_authentication::Exchange caller {default_crypto_provider(), true};
    peer_authentication::Exchange listener {default_crypto_provider(), false};
    bool valid = false;

    CachedGroupBoundExchanges() noexcept
    {
        namespace pa = peer_authentication;
        auto& provider = default_crypto_provider();

        std::array<std::byte, 32> caller_scalar {};
        std::array<std::byte, 32> listener_scalar {};
        caller_scalar[31] = std::byte {0x11};
        listener_scalar[31] = std::byte {0x22};

        std::unique_ptr<P256Key> caller_key;
        std::unique_ptr<P256Key> listener_key;
        std::array<std::byte, 64> caller_pub {};
        std::array<std::byte, 64> listener_pub {};
        pa::Digest caller_id {};
        pa::Digest listener_id {};
        if (provider.import_p256_key(caller_scalar, caller_key) != Error::none
            || provider.import_p256_key(listener_scalar, listener_key)
                != Error::none
            || !caller_key || !listener_key
            || caller_key->public_key(caller_pub) != Error::none
            || listener_key->public_key(listener_pub) != Error::none
            || provider.sha256(caller_pub, caller_id) != Error::none
            || provider.sha256(listener_pub, listener_id) != Error::none) {
            return;
        }

        const std::uint8_t flags = pa::flag_acp1_controls
            | pa::flag_passwordless | pa::flag_group_bound;
        if (caller.configure(
                caller_scalar, listener_pub, std::span {&listener_id, 1}, flags)
                != Error::none
            || listener.configure(listener_scalar, caller_pub,
                   std::span {&caller_id, 1}, flags)
                != Error::none) {
            return;
        }

        const auto encode_flight = [](const pa::Record& record,
                                       std::span<std::byte> out,
                                       std::size_t& out_size) noexcept -> bool {
            const bool is_response = record.message == pa::Message::response;
            const bool is_confirm = record.message == pa::Message::confirmation;
            Handshake hs {};
            hs.version = 5;
            hs.encryption_field = 2;
            hs.extension_field = handshake_extension_flag_config;
            if (!is_confirm) {
                hs.extension_field |= handshake_extension_flag_handshake;
            }
            hs.initial_sequence = SequenceNumber {is_response ? 200U : 100U};
            hs.socket_id = is_response ? 1002U : 1001U;
            hs.syn_cookie = 0x12345678U;
            hs.maximum_transmission_unit = 1500;
            hs.flow_window = 8192;
            hs.request = is_confirm ? HandshakeRequest::agreement
                                    : HandshakeRequest::conclusion;
            if (encode_handshake(hs, out.first(handshake_size))
                != Error::none) {
                return false;
            }
            std::span<std::byte> tail = out.subspan(handshake_size);
            if (!is_confirm) {
                HandshakeExtensionParameters params {};
                params.flags = 0x3fU;
                const auto p_res = encode_handshake_parameters(is_response
                        ? HandshakeExtensionType::handshake_response
                        : HandshakeExtensionType::handshake_request,
                    params, tail);
                if (!p_res) {
                    return false;
                }
                tail = tail.subspan(p_res.bytes_written);
                const auto g_res = encode_group_membership(
                    {.group_id = is_response ? 0x4000'0022U : 0x4000'0011U,
                        .type = GroupType::backup,
                        .flags = 0,
                        .weight = 0},
                    tail);
                if (!g_res) {
                    return false;
                }
                tail = tail.subspan(g_res.bytes_written);
            }
            std::size_t rec_len = 0;
            if (pa::encode_record(record, tail.subspan(4U), rec_len)
                != Error::none) {
                return false;
            }
            const auto ext_words = static_cast<std::uint16_t>(rec_len / 4U);
            tail[0] = std::byte(pa::record_type >> 8U);
            tail[1] = std::byte(pa::record_type & 0xffU);
            tail[2] = std::byte(ext_words >> 8U);
            tail[3] = std::byte(ext_words & 0xffU);
            tail = tail.subspan(4U + rec_len);
            out_size = out.size() - tail.size();
            return true;
        };

        std::array<std::byte, pa::maximum_payload_size> m1 {};
        std::array<std::byte, pa::maximum_payload_size> m2 {};
        std::array<std::byte, pa::maximum_payload_size> m3 {};
        std::size_t m1_len = 0;
        std::size_t m2_len = 0;
        std::size_t m3_len = 0;

        pa::Record offer {};
        pa::Record response {};
        pa::Record confirmation {};
        if (caller.prepare_offer(16, offer) != Error::none
            || !encode_flight(offer, m1, m1_len)
            || caller.bind_offer(std::span {m1}.first(m1_len)) != Error::none) {
            return;
        }
        if (listener.prepare_response(
                std::span {m1}.first(m1_len), 16, response)
                != Error::none
            || !encode_flight(response, m2, m2_len)
            || listener.seal_response(std::span {m2}.first(m2_len))
                != Error::none) {
            return;
        }
        if (caller.prepare_confirmation(
                std::span {m2}.first(m2_len), confirmation)
                != Error::none
            || !encode_flight(confirmation, m3, m3_len)
            || caller.seal_confirmation(std::span {m3}.first(m3_len), {})
                != Error::none
            || listener.accept_confirmation(std::span {m3}.first(m3_len), {})
                != Error::none) {
            return;
        }
        valid = caller.ready_for_key_exchange()
            && listener.ready_for_key_exchange();
    }
};

const CachedGroupBoundExchanges& cached_exchanges()
{
    static const CachedGroupBoundExchanges exchanges;
    if (!exchanges.valid) {
        std::abort();
    }
    return exchanges;
}

std::unique_ptr<CryptoSession> make_pre_ack_group_crypto()
{
    const auto& exchanges = cached_exchanges();
    CryptoConfiguration cfg {};
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;
    cfg.refresh_rate_packets = group_refresh_rate;
    cfg.preannouncement_packets = 4'096;
    cfg.peer_authentication_passwordless = true;
    cfg.peer_authentication_group_bound = true;

    auto caller = std::make_unique<CryptoSession>(cfg);
    CryptoSession listener {cfg};
    if (caller->start_peer_authentication(exchanges.caller) != Error::none
        || listener.start_peer_authentication(exchanges.listener) != Error::none
        || listener.accept_key_material(caller->pending_key_material(), false)
            != Error::none
        || caller->acknowledge_key_material(
               listener.key_material_response(), false)
            != Error::none
        || caller->accept_key_material(listener.pending_key_material(), false)
            != Error::none
        || listener.acknowledge_key_material(
               caller->key_material_response(), false)
            != Error::none
        || caller->anchor_group_bound_pre_ack(0U) != Error::none
        || !caller->pre_ack_deferral_active()) {
        std::abort();
    }
    return caller;
}

std::uint32_t read_u32(
    std::span<const std::byte> data, std::size_t& offset) noexcept
{
    if (offset + 4U > data.size()) {
        return 0U;
    }
    const auto b0 = std::to_integer<std::uint32_t>(data[offset + 0U]);
    const auto b1 = std::to_integer<std::uint32_t>(data[offset + 1U]);
    const auto b2 = std::to_integer<std::uint32_t>(data[offset + 2U]);
    const auto b3 = std::to_integer<std::uint32_t>(data[offset + 3U]);
    offset += 4U;
    return (b0 << 24U) | (b1 << 16U) | (b2 << 8U) | b3;
}

SequenceNumber choose_floor_candidate(std::uint8_t mode, std::uint32_t raw,
    SequenceNumber isn, SequenceNumber first_seq, SequenceNumber next_seq,
    SequenceNumber group_next, std::uint64_t ceiling_target_offset) noexcept
{
    switch (mode & 0x0fU) {
    case 0:
        return isn;
    case 1:
        return first_seq;
    case 2:
        return next_seq;
    case 3:
        return group_next;
    case 4:
        return SequenceNumber {first_seq.value() + (raw % 16U)};
    case 5:
        return SequenceNumber {first_seq.value() - (1U + (raw % 8U))};
    case 6:
        return SequenceNumber {next_seq.value() + (raw % 32U)};
    case 7:
        return SequenceNumber {group_next.value() + 1U + (raw % 16U)};
    case 8:
        return SequenceNumber {isn.value() - 1U - (raw % 8U)};
    case 9:
        return SequenceNumber {isn.value()
            + static_cast<std::uint32_t>(
                ceiling_target_offset >= 2U ? ceiling_target_offset - 2U : 0U)};
    case 10:
        return SequenceNumber {isn.value()
            + static_cast<std::uint32_t>(
                ceiling_target_offset >= 1U ? ceiling_target_offset - 1U : 0U)};
    case 11:
        return SequenceNumber {
            isn.value() + static_cast<std::uint32_t>(ceiling_target_offset)};
    case 12:
        return SequenceNumber {isn.value()
            + static_cast<std::uint32_t>(ceiling_target_offset + 1U)};
    case 13:
        return SequenceNumber {first_seq.value()
            + static_cast<std::uint32_t>(max_drop_distance) + 1U};
    case 14:
        return SequenceNumber {first_seq.value()
            - static_cast<std::uint32_t>(max_drop_distance) - 1U};
    default:
        return SequenceNumber {raw & SequenceNumber::mask};
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size < 8U || size > 1024U) {
        return 0;
    }
    const auto input = std::as_bytes(std::span {data, size});
    std::size_t offset = 0U;

    const auto config_byte = std::to_integer<std::uint8_t>(input[offset++]);
    const bool use_crypto = (config_byte & 1U) != 0U;
    SequenceNumber isn {10'000U};
    if ((config_byte & 6U) == 2U) {
        // Near 31-bit sequence number wraparound boundary.
        isn = SequenceNumber {SequenceNumber::mask - 32U};
    } else if ((config_byte & 6U) == 4U) {
        isn = SequenceNumber {0U};
    } else if ((config_byte & 6U) == 6U) {
        isn = SequenceNumber {read_u32(input, offset) & SequenceNumber::mask};
    }

    ReliabilitySession::Configuration sender_cfg {};
    sender_cfg.local_initial_sequence = isn;
    sender_cfg.peer_initial_sequence = isn;
    sender_cfg.peer_socket_id = 77U;
    sender_cfg.send_capacity_packets = 64U;
    sender_cfg.receive_capacity_packets = 64U;
    ReliabilitySession sender {sender_cfg};
    sender.enable_group_ack_tracking();

    ReliabilitySession::Configuration listener_cfg {};
    listener_cfg.local_initial_sequence = isn;
    listener_cfg.peer_initial_sequence = isn;
    listener_cfg.peer_socket_id = 66U;
    listener_cfg.send_capacity_packets = 64U;
    listener_cfg.receive_capacity_packets = 64U;
    ReliabilitySession listener {listener_cfg};

    std::unique_ptr<CryptoSession> crypto;
    if (use_crypto) {
        crypto = make_pre_ack_group_crypto();
    }

    SequenceNumber group_next = isn;
    std::uint32_t msg_number = 1U;
    bool caller_committed = false;
    std::uint64_t now_us = 1'000'000U;
    SequenceNumber last_listener_ack =
        listener.receive_acknowledgement_sequence();

    constexpr std::array<std::byte, 32> payload {};
    std::array<std::byte, 64> ciphertext {};
    std::size_t steps = 0U;
    while (offset + 6U <= input.size() && steps < 64U) {
        ++steps;
        now_us += 1'000U;
        const auto op = std::to_integer<std::uint8_t>(input[offset++]);
        const auto arg = std::to_integer<std::uint8_t>(input[offset++]);
        const std::uint32_t raw = read_u32(input, offset);

        switch (op % 6U) {
        case 0: {
            // Queue a group message on this member and advance group_next.
            const Error err = sender.queue_group_message(
                payload, group_next, msg_number, PacketTimestamp {100U});
            if (err == Error::none) {
                group_next = SequenceNumber {group_next.value() + 1U};
                ++msg_number;
            }
            break;
        }
        case 1: {
            // Advance group_next ahead (simulating sibling traffic), optionally
            // skipping sequences locally on this member too.
            std::uint32_t jump = 1U + (raw % 16U);
            if ((arg & 0x03U) == 1U) {
                jump = group_refresh_rate;
            } else if ((arg & 0x03U) == 2U) {
                jump = static_cast<std::uint32_t>(
                    (2ULL * group_refresh_rate) - 2U);
            } else if ((arg & 0x03U) == 3U) {
                jump = static_cast<std::uint32_t>(
                    (2ULL * group_refresh_rate) + 2U);
            }
            // Keep group_next within half-space of first_sequence so distance
            // remains well-defined as a forward advance.
            const std::int32_t cur_ahead =
                group_next.distance_from(sender.send_buffer().first_sequence());
            if (cur_ahead >= 0
                && static_cast<std::uint64_t>(cur_ahead) + jump
                    < static_cast<std::uint64_t>(max_drop_distance)) {
                group_next = SequenceNumber {group_next.value() + jump};
                if ((arg & 0x04U) != 0U && jump <= 32U) {
                    (void)sender.skip_group_sequences(group_next);
                }
            }
            break;
        }
        case 2:
        case 3: {
            // Exercise acknowledge_group_floor and verify all invariants,
            // including exact pre-ACK crypto ceiling rejection and C-1 acceptance.
            const std::uint64_t ceiling = crypto ? crypto->pre_ack_ceiling()
                                                 : (2ULL * group_refresh_rate);
            const std::uint64_t consumed =
                crypto ? crypto->consumed_sequence_end() : 0U;
            const std::uint64_t packets =
                crypto ? crypto->packets_on_active_key() : 0U;
            const std::uint64_t ceiling_target_offset = (packets < ceiling)
                ? (consumed + (ceiling - packets))
                : consumed;
            const SequenceNumber floor = choose_floor_candidate(arg, raw, isn,
                sender.send_buffer().first_sequence(),
                sender.send_buffer().next_sequence(), group_next,
                ceiling_target_offset);

            GroupFloorAckRequest req {};
            const std::uint8_t kind_sel = (arg >> 4U) & 0x03U;
            if (kind_sel == 0U) {
                req.acknowledgement.kind = AcknowledgementKind::lite;
            } else if (kind_sel == 1U) {
                req.acknowledgement.kind = AcknowledgementKind::small;
            } else {
                req.acknowledgement.kind = AcknowledgementKind::full;
            }
            req.acknowledgement.acknowledgement_number =
                ((arg & 0x40U) != 0U) ? 0U : (1U + (raw % 10'000U));
            req.acknowledgement.next_sequence = floor;
            req.acknowledgement.round_trip_time_microseconds = 10'000U;
            req.acknowledgement.round_trip_time_variance_microseconds = 2'000U;
            req.acknowledgement.available_receive_buffer_packets = 256U;
            req.group_next_sequence = group_next;
            req.caller_committed = caller_committed;
            req.now_microseconds = now_us;
            req.crypto = crypto.get();

            // Pre-call snapshot for no-mutation-on-reject, monotonicity, and
            // exact pre-commit ceiling oracle.
            const SequenceNumber before_first =
                sender.send_buffer().first_sequence();
            const SequenceNumber before_next =
                sender.send_buffer().next_sequence();
            const std::size_t before_size = sender.send_buffer().size();
            const std::uint64_t before_next_pos =
                sender.send_buffer().next_sequence_position();
            const std::uint64_t before_first_pos =
                before_next_pos - sender.send_buffer().sequence_span();
            const std::uint64_t before_validated_ack =
                sender.validated_peer_ack_position();
            const bool before_ack_known = sender.authenticated_peer_ack_known();
            const std::uint64_t before_ack_wm =
                sender.authenticated_peer_ack_watermark();
            const std::vector<CoalescedPositionIntervals::Interval>
                before_clean(sender.clean_ack_ranges().entries().begin(),
                    sender.clean_ack_ranges().entries().end());
            const bool before_pre_ack =
                crypto ? crypto->pre_ack_deferral_active() : false;
            const std::uint64_t before_packets =
                crypto ? crypto->packets_on_active_key() : 0U;
            const std::uint64_t before_consumed =
                crypto ? crypto->consumed_sequence_end() : 0U;
            const bool before_pos_known =
                crypto ? crypto->prepared_sequence_position_known() : false;

            const std::int32_t advance_from_first =
                floor.distance_from(before_first);
            bool floor_abs_valid = false;
            std::uint64_t floor_abs_pos = 0U;
            if (advance_from_first >= 0) {
                floor_abs_pos = before_first_pos
                    + static_cast<std::uint64_t>(advance_from_first);
                floor_abs_valid = true;
            } else {
                const auto lag =
                    static_cast<std::uint64_t>(-advance_from_first);
                if (lag <= before_first_pos) {
                    floor_abs_pos = before_first_pos - lag;
                    floor_abs_valid = true;
                }
            }
            const bool valid_pre_commit_shape = !caller_committed
                && floor.distance_from(group_next) <= 0
                && advance_from_first >= -max_drop_distance
                && advance_from_first <= max_drop_distance
                && req.acknowledgement.kind != AcknowledgementKind::lite
                && floor.distance_from(isn) >= 0 && floor_abs_valid;

            const GroupFloorAckResult res = sender.acknowledge_group_floor(req);

            if (valid_pre_commit_shape && crypto && before_pre_ack) {
                const std::uint64_t skipped =
                    (advance_from_first >= 0 && before_pos_known
                        && floor_abs_pos > before_consumed)
                    ? (floor_abs_pos - before_consumed)
                    : 0U;
                const bool exceeds_ceiling = (before_packets >= ceiling)
                    || (skipped >= ceiling)
                    || (before_packets >= ceiling - skipped);
                if (exceeds_ceiling) {
                    if (res.error != Error::cryptographic_failure
                        || !res.crypto_ceiling_failed) {
                        std::abort();
                    }
                } else {
                    if (res.error != Error::none || !res.committed_now
                        || res.crypto_ceiling_failed) {
                        std::abort();
                    }
                }
            }

            if (res.error != Error::none) {
                // Invariant 1: No mutation on reject and no ACKACK emitted.
                if (res.committed_now || res.emit_ackack
                    || res.actions.size != 0U) {
                    std::abort();
                }
                if (sender.send_buffer().first_sequence() != before_first
                    || sender.send_buffer().next_sequence() != before_next
                    || sender.send_buffer().size() != before_size
                    || sender.send_buffer().next_sequence_position()
                        != before_next_pos
                    || sender.validated_peer_ack_position()
                        != before_validated_ack
                    || sender.authenticated_peer_ack_known() != before_ack_known
                    || sender.authenticated_peer_ack_watermark()
                        != before_ack_wm) {
                    std::abort();
                }
                const auto after_clean = sender.clean_ack_ranges().entries();
                if (after_clean.size() != before_clean.size()
                    || !std::equal(before_clean.begin(), before_clean.end(),
                        after_clean.begin())) {
                    std::abort();
                }
                if (crypto
                    && crypto->pre_ack_deferral_active() != before_pre_ack) {
                    std::abort();
                }
            } else {
                // Invariant 2: Rejected invalid inputs must never succeed.
                if (floor.distance_from(group_next) > 0) {
                    std::abort();
                }
                if (!caller_committed
                    && (req.acknowledgement.kind == AcknowledgementKind::lite
                        || floor.distance_from(isn) < 0)) {
                    std::abort();
                }
                // Invariant 3: Monotonic cursors.
                if (sender.send_buffer().next_sequence_position()
                        < before_next_pos
                    || sender.validated_peer_ack_position()
                        < before_validated_ack
                    || sender.authenticated_peer_ack_watermark() < before_ack_wm
                    || !sender.authenticated_peer_ack_known()) {
                    std::abort();
                }
                // Invariant 4: Commit-before-ACKACK and crypto deferral exit.
                if (!caller_committed) {
                    if (!res.committed_now) {
                        std::abort();
                    }
                    if (crypto && crypto->pre_ack_deferral_active()) {
                        std::abort();
                    }
                    caller_committed = true;
                } else if (res.committed_now) {
                    std::abort();
                }
                // Invariant 5: ACKACK emission matches ACK kind & number.
                const bool expect_ackack =
                    req.acknowledgement.kind != AcknowledgementKind::lite
                    && (req.acknowledgement.kind == AcknowledgementKind::full
                        || req.acknowledgement.acknowledgement_number != 0U);
                if (res.emit_ackack != expect_ackack) {
                    std::abort();
                }
                if (expect_ackack) {
                    if (res.actions.size != 1U
                        || res.actions.values[0].kind
                            != ReliabilityActionKind::acknowledgement_of_ack
                        || res.actions.values[0].acknowledgement_number
                            != req.acknowledgement.acknowledgement_number) {
                        std::abort();
                    }
                } else if (res.actions.size != 0U) {
                    std::abort();
                }
            }
            break;
        }
        case 4: {
            // Exercise listener make_group_commit_acknowledgement monotonicity.
            const SequenceNumber target {
                last_listener_ack.value() + (raw % 64U)};
            const ReliabilityAction action =
                listener.make_group_commit_acknowledgement(target, now_us);
            if (action.kind != ReliabilityActionKind::acknowledgement
                || action.acknowledgement.kind != AcknowledgementKind::full
                || action.acknowledgement.acknowledgement_number == 0U
                || action.acknowledgement.next_sequence.distance_from(
                       last_listener_ack)
                    < 0) {
                std::abort();
            }
            last_listener_ack = listener.receive_acknowledgement_sequence();
            break;
        }
        default: {
            // Seal DATA through CryptoSession (pre-commit and post-commit) so
            // packets_on_active_key_ is non-zero before the first ACK and
            // pre-ACK DATA sealing enforces the strict < pre_ack_ceiling bound.
            if (!crypto) {
                break;
            }
            const SequenceNumber seq = group_next;
            const Error q_err = sender.queue_group_message(
                payload, seq, msg_number, PacketTimestamp {100U});
            if (q_err != Error::none) {
                break;
            }
            group_next = SequenceNumber {group_next.value() + 1U};
            ++msg_number;
            const std::uint64_t pkt_pos =
                sender.send_buffer().next_sequence_position() - 1U;
            const bool pre_ack = crypto->pre_ack_deferral_active();
            const std::uint64_t ceiling = crypto->pre_ack_ceiling();
            const std::uint64_t before_pkts = crypto->packets_on_active_key();
            const std::uint64_t consumed = crypto->consumed_sequence_end();
            const Error prep = crypto->prepare_data_packet(pkt_pos);
            if (pre_ack && pkt_pos >= consumed) {
                const std::uint64_t skipped = pkt_pos - consumed;
                const bool should_fail = (skipped >= ceiling)
                    || (before_pkts >= ceiling - skipped)
                    || (before_pkts + skipped + 1U >= ceiling);
                if (should_fail != (prep != Error::none)) {
                    std::abort();
                }
            }
            if (prep != Error::none) {
                break;
            }
            DataHeader header {};
            header.sequence = seq;
            header.boundary = MessageBoundary::solo;
            header.message_number = msg_number - 1U;
            header.encryption_key = crypto->active_sender_key();
            header.timestamp = PacketTimestamp {100U};
            header.destination_socket_id = 77U;
            std::array<std::byte, 16> auth_tag {};
            EncryptionKey sealed_key = EncryptionKey::none;
            const Error seal_err = crypto->seal(header, payload,
                std::span {ciphertext}.first(payload.size()), auth_tag,
                sealed_key);
            if (seal_err == Error::none) {
                if (crypto->note_data_packet_sent() != Error::none) {
                    std::abort();
                }
            }
            break;
        }
        }
    }
    return 0;
}
