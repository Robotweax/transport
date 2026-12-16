// SPDX-License-Identifier: MIT
// Compat-layer fuzzer for GROUP_BOUND Backup groups: exercises
// has_qualifying_probe_clean_ack, prune_backup_member_ack_tracking, replay
// abandonment (ring eviction and sole-survivor ahead), Backup probe promotion
// and failover, and ConnectionRuntime commit-deadline enforcement.

#include "compat/group_registry.hpp"
#include "compat/message_io.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "peer_authentication.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/session.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <span>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

using namespace robotweax::srt;
using robotweax::srt::compat::ConnectionRuntime;
using robotweax::srt::compat::DatagramChannel;
using robotweax::srt::compat::GroupRecord;
using robotweax::srt::compat::GroupRegistry;
using robotweax::srt::compat::GroupReplayBuffer;
using robotweax::srt::compat::recheck_backup_group;
using robotweax::srt::compat::SocketRegistry;

namespace {

constexpr std::uint32_t group_refresh_rate =
    minimum_group_bound_peer_auth_key_refresh_rate;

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

void ensure_srt_started() noexcept
{
    static const bool started = [] {
        (void)srt_startup();
        srt_setloglevel(LOG_CRIT);
        return true;
    }();
    (void)started;
}

struct GroupCryptoPair {
    std::shared_ptr<CryptoSession> caller;
    std::shared_ptr<CryptoSession> listener;
};

GroupCryptoPair make_group_crypto_pair()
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

    auto caller = std::make_shared<CryptoSession>(cfg);
    auto listener = std::make_shared<CryptoSession>(cfg);
    if (caller->start_peer_authentication(exchanges.caller) != Error::none
        || listener->start_peer_authentication(exchanges.listener)
            != Error::none
        || listener->accept_key_material(caller->pending_key_material(), false)
            != Error::none
        || caller->acknowledge_key_material(
               listener->key_material_response(), false)
            != Error::none
        || caller->accept_key_material(listener->pending_key_material(), false)
            != Error::none
        || listener->acknowledge_key_material(
               caller->key_material_response(), false)
            != Error::none) {
        std::abort();
    }
    return {std::move(caller), std::move(listener)};
}

UdpIoResult accept_datagram_hook(
    std::span<const std::byte> bytes, IpEndpoint, void*) noexcept
{
    return {.bytes_transferred = bytes.size()};
}

UdpIoResult toggleable_send_hook(
    std::span<const std::byte> bytes, IpEndpoint, void* context) noexcept
{
    const auto* blocked = static_cast<const std::atomic<bool>*>(context);
    if (blocked != nullptr && blocked->load(std::memory_order_acquire)) {
        return {.error = Error::would_block, .bytes_transferred = 0};
    }
    return {.bytes_transferred = bytes.size()};
}

std::uint64_t read_atomic_clock(void* context) noexcept
{
    return static_cast<const std::atomic<std::uint64_t>*>(context)->load(
        std::memory_order_acquire);
}

void deliver_sealed_ack(const std::shared_ptr<ConnectionRuntime>& runtime,
    CryptoSession& peer_crypto, AcknowledgementKind kind,
    SequenceNumber next_seq, std::uint32_t ack_number,
    std::uint32_t local_socket_id, bool seal) noexcept
{
    Acknowledgement ack {};
    ack.kind = kind;
    ack.acknowledgement_number = ack_number;
    ack.next_sequence = next_seq;
    ack.round_trip_time_microseconds = 10'000;
    ack.round_trip_time_variance_microseconds = 2'000;
    ack.available_receive_buffer_packets = 256;

    std::array<std::byte, 64> ack_payload {};
    const auto encoded_payload =
        encode_acknowledgement_payload(ack, ack_payload);
    if (!encoded_payload) {
        std::abort();
    }

    MutablePacketView bare_packet {};
    bare_packet.kind = PacketKind::control;
    bare_packet.control.type = ControlType::acknowledgement;
    bare_packet.control.type_specific = ack_number;
    bare_packet.control.timestamp = PacketTimestamp {100};
    bare_packet.control.destination_socket_id = local_socket_id;
    bare_packet.payload =
        std::span {ack_payload}.first(encoded_payload.bytes_written);

    std::array<std::byte, 128> bare {};
    const auto encoded_bare = encode_packet(bare_packet, bare);
    if (!encoded_bare) {
        std::abort();
    }

    if (!seal) {
        const auto decoded =
            decode_packet(std::span {bare}.first(encoded_bare.bytes_written));
        if (decoded) {
            runtime->process_packet(decoded.packet, IpEndpoint::loopback(9000));
        }
        return;
    }
    std::array<std::byte, 256> sealed {};
    std::size_t sealed_size = 0;
    if (peer_crypto.session_authentication()->seal_control(
            std::span {bare}.first(encoded_bare.bytes_written), sealed,
            sealed_size)
        != Error::none) {
        return;
    }
    const auto decoded = decode_packet(std::span {sealed}.first(sealed_size));
    if (decoded) {
        runtime->process_packet(decoded.packet, IpEndpoint::loopback(9000));
    }
}

void deliver_sealed_keepalive(const std::shared_ptr<ConnectionRuntime>& runtime,
    CryptoSession& peer_crypto, std::uint32_t local_socket_id,
    bool seal) noexcept
{
    std::array<std::byte, 4> padding {};
    MutablePacketView bare_packet {};
    bare_packet.kind = PacketKind::control;
    bare_packet.control.type = ControlType::keepalive;
    bare_packet.control.timestamp = PacketTimestamp {200};
    bare_packet.control.destination_socket_id = local_socket_id;
    bare_packet.payload = padding;

    std::array<std::byte, 64> bare {};
    const auto encoded_bare = encode_packet(bare_packet, bare);
    if (!encoded_bare) {
        std::abort();
    }

    if (!seal) {
        const auto decoded =
            decode_packet(std::span {bare}.first(encoded_bare.bytes_written));
        if (decoded) {
            runtime->process_packet(decoded.packet, IpEndpoint::loopback(9000));
        }
        return;
    }
    std::array<std::byte, 128> sealed {};
    std::size_t sealed_size = 0;
    if (peer_crypto.session_authentication()->seal_control(
            std::span {bare}.first(encoded_bare.bytes_written), sealed,
            sealed_size)
        != Error::none) {
        return;
    }
    const auto decoded = decode_packet(std::span {sealed}.first(sealed_size));
    if (decoded) {
        runtime->process_packet(decoded.packet, IpEndpoint::loopback(9000));
    }
}

void verify_interval_invariants(const CoalescedPositionIntervals& set) noexcept
{
    const auto entries = set.entries();
    if (entries.size() > CoalescedPositionIntervals::max_intervals) {
        std::abort();
    }
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].start >= entries[i].end) {
            std::abort();
        }
        if (i > 0U && entries[i - 1U].end >= entries[i].start) {
            std::abort();
        }
    }
}

struct FuzzMember {
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::uint64_t member_generation = 0;
    std::shared_ptr<DatagramChannel> channel;
    std::size_t blocked_slot = 0;
    std::shared_ptr<ConnectionRuntime> runtime;
    GroupCryptoPair crypto;
    SequenceNumber isn {100U};
    std::uint64_t commit_deadline_us = 0;
    bool closed = false;
};

// Process-lifetime storage so asynchronous close/timer teardown can never
// observe a dangling stack pointer after LLVMFuzzerTestOneInput returns.
std::atomic<std::uint64_t> g_fuzz_clock_us {10'000U};
std::array<std::atomic<bool>, 4> g_member_send_blocked {};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size < 8U || size > 1024U) {
        return 0;
    }
    ensure_srt_started();

    const auto input = std::as_bytes(std::span {data, size});
    std::size_t offset = 0U;

    const auto cfg0 = std::to_integer<std::uint8_t>(input[offset++]);
    const auto cfg1 = std::to_integer<std::uint8_t>(input[offset++]);
    const auto cfg2 = std::to_integer<std::uint8_t>(input[offset++]);
    const auto cfg3 = std::to_integer<std::uint8_t>(input[offset++]);

    const std::size_t replay_capacity = 2U + (cfg0 % 15U);
    const std::int32_t group_min_stable_ms =
        static_cast<std::int32_t>(10U + (cfg1 % 90U));
    const std::int32_t commit_timeout_ms =
        static_cast<std::int32_t>(1'000U + (cfg2 % 4U) * 1'000U);
    const SequenceNumber initial_seq {
        (cfg3 & 1U) != 0U ? (SequenceNumber::mask - 8U) : 100U};

    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BACKUP);
    if (group == SRT_INVALID_SOCK) {
        return 0;
    }
    const int nonblocking = 0;
    (void)srt_setsockflag(
        group, SRTO_SNDSYN, &nonblocking, sizeof(nonblocking));
    (void)srt_setsockflag(group, SRTO_GROUPMINSTABLETIMEO, &group_min_stable_ms,
        sizeof(group_min_stable_ms));

    const auto record = GroupRegistry::instance().find(group);
    if (record == nullptr) {
        (void)srt_close(group);
        return 0;
    }
    {
        std::lock_guard lock(record->mutex);
        record->group_bound_peer_auth = true;
        record->initial_sequence = initial_seq.value();
        record->next_send_sequence = initial_seq.value();
        record->atomic_next_send_sequence.store(
            initial_seq.value(), std::memory_order_release);
        record->next_send_position = 0;
        record->replay_acknowledged_sequence = initial_seq.value();
        record->replay_confirmed_position = 0;
        record->replay_abandoned_position = 0;
        record->next_receive_sequence = initial_seq.value();
        record->replay_history = GroupReplayBuffer {
            replay_capacity * maximum_data_payload_size, replay_capacity};
    }

    g_fuzz_clock_us.store(10'000U, std::memory_order_release);
    for (auto& flag : g_member_send_blocked) {
        flag.store(false, std::memory_order_release);
    }
    std::uint32_t next_ack_number = 1U;
    std::deque<FuzzMember> members;

    const auto attach_member = [&](SequenceNumber member_isn,
                                   std::uint16_t weight,
                                   std::int32_t send_buf_pkts) {
        if (members.size() >= g_member_send_blocked.size()) {
            return;
        }
        const std::size_t slot = members.size();
        const SRTSOCKET sock = srt_create_socket();
        if (sock == SRT_INVALID_SOCK) {
            return;
        }
        auto crypto = make_group_crypto_pair();
        auto channel = std::make_shared<DatagramChannel>();
        g_member_send_blocked[slot].store(false, std::memory_order_release);
        channel->set_send_hook_for_testing(
            toggleable_send_hook, &g_member_send_blocked[slot]);

        SocketOptions options;
        (void)options.set(SocketOption::tsbpd_mode, 1);
        (void)options.set(SocketOption::experimental_acp1, 1);
        (void)options.set(SocketOption::send_buffer_packets, send_buf_pkts);

        const IpEndpoint peer = IpEndpoint::loopback(9000);
        sockaddr_storage peer_storage {};
        auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_storage);
        peer4.sin_family = AF_INET;
        peer4.sin_port = htons(peer.port);
        peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        if (!GroupRegistry::instance().add_member(group, sock, peer_storage,
                weight, sock, group_gen, member_gen)) {
            channel->set_send_hook_for_testing(accept_datagram_hook, nullptr);
            (void)srt_close(sock);
            return;
        }

        const std::uint64_t created_at =
            g_fuzz_clock_us.load(std::memory_order_acquire);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .group = record,
                .peer = peer,
                .local_socket_id = static_cast<std::uint32_t>(sock),
                .peer_socket_id = 77U,
                .initial_sequence = member_isn,
                .peer_initial_sequence = member_isn,
                .has_distinct_peer_initial_sequence = true,
                .options = options,
                .negotiated_options =
                    {
                        .receive_tsbpd = true,
                        .too_late_packet_drop = true,
                    },
                .origin = ConnectionRuntime::Clock::now(),
                .handshake_arrival_microseconds = created_at,
                .peer_idle_timeout_milliseconds = 60'000,
                .crypto = crypto.caller,
                .now_function = read_atomic_clock,
                .now_context = &g_fuzz_clock_us,
                .group_bound_peer_auth = true,
                .group_bound_caller = true,
                .group_commit_timeout_milliseconds = commit_timeout_ms,
                .group_member_id = sock,
                .group_member_generation = member_gen,
            });

        if (const auto sock_record = SocketRegistry::instance().find(sock)) {
            std::lock_guard lock(sock_record->mutex);
            sock_record->state = SRTS_CONNECTED;
            sock_record->runtime = runtime;
            sock_record->group_id = group;
            sock_record->group_generation = group_gen;
            sock_record->member_generation = member_gen;
            sock_record->group_type = SRT_GTYPE_BACKUP;
            sock_record->group_weight = weight;
        }
        GroupRegistry::instance().update_member(
            group, group_gen, sock, member_gen, SRTS_CONNECTED, SRT_SUCCESS);
        GroupRegistry::instance().mark_opened(group, group_gen);

        const std::uint64_t deadline = created_at
            + static_cast<std::uint64_t>(
                  std::clamp<std::int32_t>(commit_timeout_ms, 1'000, 30'000))
                * 1'000U;
        members.push_back(FuzzMember {
            .socket = sock,
            .member_generation = member_gen,
            .channel = std::move(channel),
            .blocked_slot = slot,
            .runtime = std::move(runtime),
            .crypto = std::move(crypto),
            .isn = member_isn,
            .commit_deadline_us = deadline,
            .closed = false,
        });
    };

    const std::uint16_t w0 = static_cast<std::uint16_t>(10U + (cfg3 & 0x0eU));
    const std::uint16_t w1 =
        static_cast<std::uint16_t>(10U + ((cfg3 >> 4U) & 0x0fU));
    attach_member(initial_seq, w0, 16);
    attach_member(initial_seq, w1, 16);

    ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 prev_status {};
    bool have_prev_status = false;
    bool any_member_ever_committed = false;

    constexpr char payload[] = "fuzz-backup-pkt";
    std::size_t steps = 0U;
    while (offset + 4U <= input.size() && steps < 48U) {
        ++steps;
        const auto op = std::to_integer<std::uint8_t>(input[offset++]);
        const auto idx_byte = std::to_integer<std::uint8_t>(input[offset++]);
        const auto arg0 = std::to_integer<std::uint8_t>(input[offset++]);
        const auto arg1 = std::to_integer<std::uint8_t>(input[offset++]);

        const std::size_t m_idx =
            members.empty() ? 0U : (idx_byte % members.size());

        switch (op % 8U) {
        case 0: {
            // Send Backup group message (drives replay ring, ring eviction,
            // probe selection/qualification, failover, and abandonment).
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            (void)srt_sendmsg2(
                group, payload, static_cast<int>(sizeof(payload) - 1U), &ctrl);
            break;
        }
        case 1: {
            // Deliver Full or Lite ACK (sealed or bare) to a member.
            if (members.empty() || members[m_idx].closed) {
                break;
            }
            auto& m = members[m_idx];
            const SequenceNumber group_next {
                record->atomic_next_send_sequence.load(
                    std::memory_order_acquire)};
            SequenceNumber floor = m.isn;
            switch (arg0 & 0x03U) {
            case 0:
                floor = group_next;
                break;
            case 1:
                floor = m.isn.advanced(arg1 % 16U);
                break;
            case 2:
                floor = group_next.advanced(
                    SequenceNumber::mask - (arg1 % 4U) + 1U);
                break;
            default:
                floor = group_next.advanced(1U + (arg1 % 8U));
                break;
            }
            const AcknowledgementKind kind = ((arg0 & 0x04U) != 0U)
                ? AcknowledgementKind::lite
                : AcknowledgementKind::full;
            const bool seal = (arg0 & 0x08U) == 0U;
            deliver_sealed_ack(m.runtime, *m.crypto.listener, kind, floor,
                next_ack_number++, static_cast<std::uint32_t>(m.socket), seal);
            if (m.runtime->caller_committed()) {
                any_member_ever_committed = true;
            }
            break;
        }
        case 2: {
            // Deliver KEEPALIVE (sealed or bare) to exercise freshness and
            // notify_backup_probe_authenticated_control.
            if (members.empty() || members[m_idx].closed) {
                break;
            }
            auto& m = members[m_idx];
            const bool seal = (arg0 & 0x01U) == 0U;
            deliver_sealed_keepalive(m.runtime, *m.crypto.listener,
                static_cast<std::uint32_t>(m.socket), seal);
            break;
        }
        case 3: {
            // Advance deterministic clock and poll member to exercise
            // group_commit_deadline_us_ expiry and timer transitions.
            const std::uint64_t delta_us = ((arg0 & 0x01U) != 0U)
                ? static_cast<std::uint64_t>(commit_timeout_ms + 500) * 1'000U
                : static_cast<std::uint64_t>(20U + (arg1 % 100U)) * 1'000U;
            const std::uint64_t now =
                g_fuzz_clock_us.fetch_add(delta_us, std::memory_order_acq_rel)
                + delta_us;
            if (members.empty() || members[m_idx].closed) {
                break;
            }
            auto& m = members[m_idx];
            const bool was_committed = m.runtime->caller_committed();
            const bool was_broken = m.runtime->broken();
            (void)m.runtime->poll();
            if (!was_committed && !was_broken && !m.runtime->closed()
                && now >= m.commit_deadline_us) {
                if (!m.runtime->broken()) {
                    std::abort();
                }
            }
            if (was_committed && !m.runtime->caller_committed()) {
                std::abort();
            }
            break;
        }
        case 4: {
            // Run synchronous Backup recheck (probe promotion / failover).
            recheck_backup_group(record);
            break;
        }
        case 5: {
            // Toggle would_block, break member, or close member (driving
            // failover and sole-survivor ahead abandonment).
            if (members.empty() || members[m_idx].closed) {
                break;
            }
            auto& m = members[m_idx];
            if ((arg0 % 3U) == 0U) {
                g_member_send_blocked[m.blocked_slot].store(
                    (arg1 & 1U) != 0U, std::memory_order_release);
            } else if ((arg0 % 3U) == 1U) {
                m.runtime->mark_broken(0);
            } else {
                m.closed = true;
                m.channel->set_send_hook_for_testing(
                    accept_datagram_hook, nullptr);
                (void)srt_close(m.socket);
            }
            break;
        }
        case 6: {
            // Attach a late-joining ahead member (up to 4 total members).
            if (members.size() >= 4U) {
                break;
            }
            const SequenceNumber group_next {
                record->atomic_next_send_sequence.load(
                    std::memory_order_acquire)};
            const std::uint16_t weight =
                static_cast<std::uint16_t>(5U + (arg0 % 30U));
            attach_member(group_next, weight, 16);
            break;
        }
        default: {
            // Exercise retire_group_prefix / skip_group_sequences to populate
            // sender_dropped_ranges and verify clean-ACK invariants.
            if (members.empty() || members[m_idx].closed) {
                break;
            }
            auto& m = members[m_idx];
            const SequenceNumber group_next {
                record->atomic_next_send_sequence.load(
                    std::memory_order_acquire)};
            if ((arg0 & 1U) == 0U) {
                (void)m.runtime->retire_group_prefix(group_next);
            } else {
                (void)m.runtime->skip_group_sequences(group_next);
            }
            break;
        }
        }

        // Verify public replay status and per-member invariants after each op.
        ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 status {};
        int status_len = static_cast<int>(sizeof(status));
        if (srt_getsockflag(
                group, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &status, &status_len)
            != 0) {
            std::abort();
        }
        const std::uint32_t expected_covered =
            (status.replay_abandoned_position
                <= status.replay_confirmed_position)
            ? 1U
            : 0U;
        if (status.zero_loss_failover_covered != expected_covered) {
            std::abort();
        }
        if (have_prev_status) {
            if (status.replay_confirmed_position
                    < prev_status.replay_confirmed_position
                || status.replay_abandoned_position
                    < prev_status.replay_abandoned_position
                || status.replay_copies_discarded_packets
                    < prev_status.replay_copies_discarded_packets
                || status.replay_copies_discarded_ranges
                    < prev_status.replay_copies_discarded_ranges) {
                std::abort();
            }
            if (status.replay_confirmed_position
                    > prev_status.replay_confirmed_position
                && !any_member_ever_committed) {
                std::abort();
            }
        }
        if (status.replay_abandoned_position > 0U) {
            if (status.replay_copies_discarded_ranges == 0U
                || status.replay_copies_discarded_packets == 0U
                || status.last_discard_reason
                    == ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_NONE) {
                std::abort();
            }
        }
        prev_status = status;
        have_prev_status = true;

        SRTSOCKET probe_id = SRT_INVALID_SOCK;
        bool probe_clean_ack = false;
        {
            std::lock_guard lock(record->mutex);
            probe_id = record->probe_send_member;
            probe_clean_ack = record->probe_clean_ack_observed;
        }
        for (const auto& m : members) {
            if (m.closed) {
                continue;
            }
            const auto tracking = m.runtime->group_ack_tracking();
            verify_interval_invariants(tracking.clean_ack_ranges);
            verify_interval_invariants(tracking.sender_dropped_ranges);
            if (m.runtime->caller_committed()) {
                any_member_ever_committed = true;
            } else if (probe_id == m.socket && probe_clean_ack) {
                // An uncommitted member must never qualify probe clean-ACK.
                std::abort();
            }
        }
    }

    // Tear down cleanly: detach hooks and close all sockets before member state
    // (including send_blocked atomics and clock_us) goes out of scope.
    for (auto& m : members) {
        if (m.channel != nullptr) {
            m.channel->set_send_hook_for_testing(accept_datagram_hook, nullptr);
        }
        if (!m.closed) {
            m.closed = true;
            (void)srt_close(m.socket);
        }
    }
    (void)srt_close(group);
    members.clear();
    return 0;
}
