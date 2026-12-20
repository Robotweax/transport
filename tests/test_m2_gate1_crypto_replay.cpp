// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "compat/group_registry.hpp"
#include "compat/group_replay_buffer.hpp"
#include "compat/message_io.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "peer_authentication.hpp"
#include "peer_authentication_test_hooks.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/control.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/session.hpp"
#include "session_authentication_test_access.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

namespace robotweax::srt::compat {
struct M2Gate1RuntimeTestAccess {
    static void expire_submitted_prefix(ConnectionRuntime& runtime,
        std::uint64_t now_us = 1'000U, std::uint32_t threshold_us = 500U)
    {
        std::lock_guard lock(runtime.mutex_);
        const auto actions =
            runtime.session_.drop_too_late_sender(now_us, threshold_us);
        REQUIRE(actions.size != 0U);
    }

    static void submit_group_data(
        ConnectionRuntime& runtime, SequenceNumber boundary)
    {
        std::lock_guard lock(runtime.mutex_);
        while (const auto next =
                   runtime.session_.send_buffer().peek_new_packet()) {
            if (next->header.sequence.distance_from(boundary) >= 0) {
                break;
            }
            const auto packet = runtime.session_.next_data_packet();
            REQUIRE(packet.has_value());
            runtime.session_.note_packet_submitted(packet->header.sequence);
        }
    }

    static void record_sender_drop(ConnectionRuntime& runtime,
        std::uint64_t start_pos, std::uint64_t end_pos)
    {
        std::lock_guard lock(runtime.mutex_);
        runtime.session_.record_sender_dropped_range(start_pos, end_pos);
    }

    static void force_interval_overflow(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        for (std::uint64_t i = 0;
            i <= CoalescedPositionIntervals::max_intervals; ++i) {
            runtime.session_.record_sender_dropped_range(
                10'000U + i * 2U, 10'000U + i * 2U + 1U);
        }
        REQUIRE(runtime.session_.ack_interval_overflow());
    }

    static std::optional<SequenceNumber> peek_first_sequence(
        ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.session_.send_buffer().first_sequence();
    }

    static void configure_group_bound_backup_member(ConnectionRuntime& runtime,
        const std::shared_ptr<GroupRecord>& group, SRTSOCKET member_id,
        std::uint64_t member_generation, bool caller_committed) noexcept
    {
        std::lock_guard lock(runtime.mutex_);
        runtime.backup_group_ = group;
        runtime.backup_member_id_ = member_id;
        runtime.backup_member_generation_ = member_generation;
        runtime.group_bound_peer_auth_ = true;
        runtime.caller_committed_ = caller_committed;
        runtime.session_.enable_group_ack_tracking();
    }

    static bool acp1_controls_active(const ConnectionRuntime& runtime) noexcept
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.acp1_controls_active();
    }

    static bool submit_control_datagram(
        ConnectionRuntime& runtime, std::span<const std::byte> bytes) noexcept
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.submit_datagram(bytes,
            {.kind = ConnectionRuntime::DatagramKind::control,
                .control = ControlType::keepalive},
            runtime.now_microseconds());
    }

    static bool process_reliability_packet(
        ConnectionRuntime& runtime, const PacketView& packet) noexcept
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.process_reliability_packet_locked(
            packet, runtime.now_microseconds());
    }

    static SequenceNumber receive_ack_sequence(
        const ConnectionRuntime& runtime) noexcept
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.session_.receive_acknowledgement_sequence();
    }
};
} // namespace robotweax::srt::compat

namespace {

using robotweax::srt::Acknowledgement;
using robotweax::srt::AcknowledgementKind;
using robotweax::srt::CoalescedPositionIntervals;
using robotweax::srt::ControlHeader;
using robotweax::srt::ControlType;
using robotweax::srt::CryptoConfiguration;
using robotweax::srt::CryptoMode;
using robotweax::srt::CryptoProvider;
using robotweax::srt::CryptoSession;
using robotweax::srt::DataHeader;
using robotweax::srt::EncryptionKey;
using robotweax::srt::Error;
using robotweax::srt::GroupFloorAckRequest;
using robotweax::srt::IpEndpoint;
using robotweax::srt::KeyMaterialAuthentication;
using robotweax::srt::KeyMaterialCipher;
using robotweax::srt::KeyMaterialView;
using robotweax::srt::MessageBoundary;
using robotweax::srt::PacketKind;
using robotweax::srt::PacketTimestamp;
using robotweax::srt::PacketView;
using robotweax::srt::PeerAuthenticationMode;
using robotweax::srt::ReliabilitySession;
using robotweax::srt::SequenceNumber;
using robotweax::srt::SocketOption;
using robotweax::srt::SocketOptions;
using robotweax::srt::StreamEncapsulation;
using robotweax::srt::compat::ConnectionRuntime;
using robotweax::srt::compat::DatagramChannel;
using robotweax::srt::compat::GroupRecord;
using robotweax::srt::compat::GroupRegistry;
using robotweax::srt::compat::M2Gate1RuntimeTestAccess;
using robotweax::srt::compat::SocketRegistry;
namespace peer_auth_test = robotweax::srt::peer_auth_test;
using robotweax::srt::peer_auth_test::ScopedMaximumGcmFailedOpensOverride;
using robotweax::srt::peer_auth_test::ScopedMinimumRefreshRateOverride;

// Synchronous Backup recheck for assertions that follow it. A background
// recheck from the production scheduler may own send_mutex at this moment,
// possibly having read member ACK state before the test's latest ack(). The
// production try-lock would then only re-arm and return, leaving stale shared
// replay state for the next assertion. Wait for that owner instead, so the
// decision always runs against every ACK delivered so far.
void recheck_backup(const std::shared_ptr<GroupRecord>& record)
{
    robotweax::srt::compat::recheck_backup_group_waiting_for_send_lock(record);
}

constexpr std::string_view test_passphrase =
    "m2-gate1-crypto-replay-passphrase";

robotweax::srt::UdpIoResult accept_datagram(
    std::span<const std::byte> bytes, IpEndpoint, void*) noexcept
{
    return {.bytes_transferred = bytes.size()};
}

struct CapturedDatagrams {
    std::mutex mutex;
    std::vector<std::vector<std::byte>> packets;
};

robotweax::srt::UdpIoResult capture_datagram(
    std::span<const std::byte> bytes, IpEndpoint, void* context) noexcept
{
    auto& captured = *static_cast<CapturedDatagrams*>(context);
    std::lock_guard lock(captured.mutex);
    captured.packets.emplace_back(bytes.begin(), bytes.end());
    return {.bytes_transferred = bytes.size()};
}

// Build a raw wrapped KMREQ for AES-GCM using the passphrase KEK for `salt`.
std::vector<std::byte> make_gcm_kmreq(std::string_view passphrase,
    std::span<const std::byte, robotweax::srt::srt_salt_size> salt,
    EncryptionKey selector, std::span<const std::byte> even_key,
    std::span<const std::byte> odd_key)
{
    auto& provider = robotweax::srt::default_crypto_provider();
    const std::size_t key_len =
        !even_key.empty() ? even_key.size() : odd_key.size();
    std::array<std::byte, 32> kek {};
    const auto pbkdf_salt = salt.last<robotweax::srt::pbkdf2_salt_size>();
    const auto passphrase_bytes = std::as_bytes(std::span {passphrase});
    REQUIRE_EQ(provider.pbkdf2_hmac_sha1(passphrase_bytes, pbkdf_salt,
                   robotweax::srt::srt_pbkdf2_iterations,
                   std::span {kek}.first(key_len)),
        Error::none);

    std::array<std::byte, 64> plain {};
    std::size_t plain_size = 0;
    if (selector == EncryptionKey::even) {
        std::copy(even_key.begin(), even_key.end(), plain.begin());
        plain_size = key_len;
    } else if (selector == EncryptionKey::odd) {
        std::copy(odd_key.begin(), odd_key.end(), plain.begin());
        plain_size = key_len;
    } else {
        REQUIRE_EQ(selector, EncryptionKey::reserved);
        std::copy(even_key.begin(), even_key.end(), plain.begin());
        std::copy(odd_key.begin(), odd_key.end(), plain.begin() + key_len);
        plain_size = 2U * key_len;
    }

    std::array<std::byte, robotweax::srt::maximum_wrapped_key_size> wrapped {};
    std::size_t wrapped_size = 0;
    REQUIRE_EQ(provider.wrap_key(std::span {kek}.first(key_len),
                   std::span {plain}.first(plain_size), wrapped, wrapped_size),
        Error::none);

    KeyMaterialView view {};
    view.keys = selector;
    view.cipher = KeyMaterialCipher::aes_gcm;
    view.authentication = KeyMaterialAuthentication::aes_gcm;
    view.stream_encapsulation = StreamEncapsulation::mpeg_ts_srt;
    view.salt = salt;
    view.key_length = key_len;
    view.wrapped_keys = std::span {wrapped}.first(wrapped_size);

    std::array<std::byte, robotweax::srt::maximum_key_material_size> encoded {};
    const auto res = robotweax::srt::encode_key_material(view, encoded);
    REQUIRE(res);
    return {encoded.begin(), encoded.begin() + res.bytes_written};
}

std::array<std::byte, 16> make_key_bytes(std::uint32_t id)
{
    std::array<std::byte, 16> key {};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::byte>(((id * 31U) + i * 17U + 7U) & 0xFFU);
    }
    key[0] = static_cast<std::byte>(id & 0xFFU);
    key[1] = static_cast<std::byte>((id >> 8U) & 0xFFU);
    key[2] = static_cast<std::byte>((id >> 16U) & 0xFFU);
    key[3] = static_cast<std::byte>((id >> 24U) & 0xFFU);
    return key;
}

struct Acp1CryptoPair {
    std::shared_ptr<CryptoSession> caller;
    std::shared_ptr<CryptoSession> listener;
};

Acp1CryptoPair make_acp1_crypto_pair(std::uint32_t caller_id,
    std::uint32_t listener_id,
    std::uint32_t refresh_rate = robotweax::srt::default_key_refresh_rate,
    std::uint32_t preannounce = robotweax::srt::default_key_preannouncement)
{
    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;
    cfg.refresh_rate_packets = refresh_rate;
    cfg.preannouncement_packets = preannounce;

    auto caller = std::make_shared<CryptoSession>(cfg);
    auto listener = std::make_shared<CryptoSession>(cfg);
    REQUIRE_EQ(caller->start_session_authentication(true, 5), Error::none);
    REQUIRE_EQ(listener->start_session_authentication(false, 5), Error::none);
    std::array<std::byte, robotweax::srt::acp1_group_context_size> group_ctx {};
    group_ctx[0] = std::byte {1};
    REQUIRE_EQ(listener->establish_session_authentication(
                   caller->session_authentication()->parameters(), listener_id,
                   caller_id, 0, 0, group_ctx),
        Error::none);
    REQUIRE_EQ(caller->establish_session_authentication(
                   listener->session_authentication()->parameters(), caller_id,
                   listener_id, 0, 0, group_ctx),
        Error::none);
    REQUIRE_EQ(caller->start_initiator(), Error::none);
    REQUIRE_EQ(
        listener->accept_key_material(caller->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(caller->acknowledge_key_material(
                   listener->key_material_response(), false),
        Error::none);
    REQUIRE_EQ(
        caller->accept_key_material(listener->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(listener->acknowledge_key_material(
                   caller->key_material_response(), false),
        Error::none);
    return {std::move(caller), std::move(listener)};
}

void deliver_authenticated_full_ack(
    const std::shared_ptr<ConnectionRuntime>& runtime,
    CryptoSession& peer_listener_crypto, SequenceNumber next_sequence,
    std::uint32_t ack_number, std::uint32_t local_socket_id = 66,
    std::uint32_t available_window = 256)
{
    Acknowledgement ack {};
    ack.kind = AcknowledgementKind::full;
    ack.acknowledgement_number = ack_number;
    ack.next_sequence = next_sequence;
    ack.round_trip_time_microseconds = 10'000;
    ack.round_trip_time_variance_microseconds = 2'000;
    ack.available_receive_buffer_packets = available_window;

    std::array<std::byte, 64> ack_payload {};
    const auto encoded_payload =
        robotweax::srt::encode_acknowledgement_payload(ack, ack_payload);
    REQUIRE(encoded_payload);

    robotweax::srt::MutablePacketView bare_packet {};
    bare_packet.kind = PacketKind::control;
    bare_packet.control.type = ControlType::acknowledgement;
    bare_packet.control.type_specific = ack_number;
    bare_packet.control.timestamp = PacketTimestamp {100};
    bare_packet.control.destination_socket_id = local_socket_id;
    bare_packet.payload =
        std::span {ack_payload}.first(encoded_payload.bytes_written);

    std::array<std::byte, 128> bare {};
    const auto encoded_bare = robotweax::srt::encode_packet(bare_packet, bare);
    REQUIRE(encoded_bare);

    std::array<std::byte, 256> sealed {};
    std::size_t sealed_size = 0;
    REQUIRE_EQ(peer_listener_crypto.session_authentication()->seal_control(
                   std::span {bare}.first(encoded_bare.bytes_written), sealed,
                   sealed_size),
        Error::none);
    const auto decoded =
        robotweax::srt::decode_packet(std::span {sealed}.first(sealed_size));
    REQUIRE(decoded);
    runtime->process_packet(decoded.packet, IpEndpoint::loopback(9'000));
}

void deliver_authenticated_keepalive(
    const std::shared_ptr<ConnectionRuntime>& runtime,
    CryptoSession& peer_listener_crypto, std::uint32_t local_socket_id = 66)
{
    std::array<std::byte, 4> padding {};
    robotweax::srt::MutablePacketView bare_packet {};
    bare_packet.kind = PacketKind::control;
    bare_packet.control.type = ControlType::keepalive;
    bare_packet.control.timestamp = PacketTimestamp {200};
    bare_packet.control.destination_socket_id = local_socket_id;
    bare_packet.payload = padding;

    std::array<std::byte, 64> bare {};
    const auto encoded_bare = robotweax::srt::encode_packet(bare_packet, bare);
    REQUIRE(encoded_bare);

    std::array<std::byte, 128> sealed {};
    std::size_t sealed_size = 0;
    REQUIRE_EQ(peer_listener_crypto.session_authentication()->seal_control(
                   std::span {bare}.first(encoded_bare.bytes_written), sealed,
                   sealed_size),
        Error::none);
    const auto decoded =
        robotweax::srt::decode_packet(std::span {sealed}.first(sealed_size));
    REQUIRE(decoded);
    runtime->process_packet(decoded.packet, IpEndpoint::loopback(9'000));
}

struct GroupBoundBackupMember {
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::uint64_t member_generation = 0;
    std::shared_ptr<ConnectionRuntime> runtime;
    Acp1CryptoPair crypto;
};

struct ProbeWakeupSnapshot {
    std::uint64_t armed = 0;
    std::uint64_t fired = 0;
    std::uint64_t busy = 0;
    std::uint64_t probe_busy = 0;
    std::uint64_t stale_reject = 0;

    static ProbeWakeupSnapshot capture() noexcept
    {
        return {
            .armed = peer_auth_test::backup_recheck_probe_armed_count.load(
                std::memory_order_relaxed),
            .fired = peer_auth_test::backup_recheck_probe_fired_count.load(
                std::memory_order_relaxed),
            .busy = peer_auth_test::backup_recheck_busy_rearm_count.load(
                std::memory_order_relaxed),
            .probe_busy =
                peer_auth_test::backup_recheck_probe_busy_rearm_count.load(
                    std::memory_order_relaxed),
            .stale_reject =
                peer_auth_test::backup_recheck_probe_stale_reject_count.load(
                    std::memory_order_relaxed),
        };
    }
};

void require_probe_wakeup_condition(bool ok, const char* reason,
    const std::shared_ptr<GroupRecord>& record,
    const GroupBoundBackupMember& probe, const ProbeWakeupSnapshot& before,
    std::chrono::steady_clock::time_point probe_started,
    std::chrono::steady_clock::time_point keepalive_at,
    std::chrono::steady_clock::time_point wait_started,
    std::int32_t probe_timeout_ms, const char* file, int line)
{
    if (ok) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    const auto after = ProbeWakeupSnapshot::capture();
    const auto health = probe.runtime->response_health();
    const auto to_ms = [](std::chrono::steady_clock::duration d) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(d).count();
    };
    SRTSOCKET active_member = SRT_INVALID_SOCK;
    SRTSOCKET probe_member = SRT_INVALID_SOCK;
    bool probe_scheduled = false;
    bool clean_ack_observed = false;
    std::uint64_t probe_since_us = 0;
    std::uint64_t probe_token = 0;
    std::chrono::steady_clock::time_point probe_deadline {};
    {
        std::lock_guard lock(record->mutex);
        active_member = record->active_send_member;
        probe_member = record->probe_send_member;
        probe_scheduled = record->backup_probe_recheck_scheduled;
        clean_ack_observed = record->probe_clean_ack_observed;
        probe_since_us = record->probe_send_since_microseconds;
        probe_token = record->backup_probe_recheck_token;
        probe_deadline = record->backup_probe_recheck_deadline;
    }
    const std::uint64_t auth_age_us =
        health.last_authenticated_peer_control_known
            && health.now_microseconds
                >= health.last_authenticated_peer_control_microseconds
        ? health.now_microseconds
            - health.last_authenticated_peer_control_microseconds
        : 0U;
    const std::uint64_t probe_age_us = health.now_microseconds >= probe_since_us
        ? health.now_microseconds - probe_since_us
        : 0U;
    const auto deadline_remaining_ms =
        probe_deadline != std::chrono::steady_clock::time_point {}
        ? to_ms(probe_deadline - now)
        : 0LL;
    std::ostringstream message;
    message << file << ':' << line << ": " << reason
            << "; elapsed_since_start_ms=" << to_ms(now - probe_started)
            << " elapsed_since_keepalive_ms=" << to_ms(now - keepalive_at)
            << " elapsed_wait_ms=" << to_ms(now - wait_started)
            << " probe_timeout_ms=" << probe_timeout_ms
            << " probe_age_us=" << probe_age_us << " auth_ctrl_known="
            << (health.last_authenticated_peer_control_known ? 1 : 0)
            << " auth_age_us=" << auth_age_us << " probe_token=" << probe_token
            << " deadline_remaining_ms=" << deadline_remaining_ms
            << " armed_delta=" << (after.armed - before.armed)
            << " fired_delta=" << (after.fired - before.fired)
            << " probe_busy_delta=" << (after.probe_busy - before.probe_busy)
            << " busy_delta=" << (after.busy - before.busy)
            << " stale_reject_delta="
            << (after.stale_reject - before.stale_reject)
            << " probe_scheduled=" << (probe_scheduled ? 1 : 0)
            << " clean_ack=" << (clean_ack_observed ? 1 : 0)
            << " active=" << active_member << " probe=" << probe_member
            << " expected_probe=" << probe.socket;
    throw std::runtime_error(message.str());
}

struct GroupBoundBackupFixture {
    SRTSOCKET group = SRT_INVALID_SOCK;
    std::shared_ptr<GroupRecord> record;
    std::shared_ptr<DatagramChannel> channel;
    std::atomic<std::uint64_t> clock_us {1'000};
    bool use_wall_clock = false;
    std::uint32_t initial_seq = 100;
    std::uint32_t next_ack_number = 1;
    std::deque<GroupBoundBackupMember> owned_members;

    static std::uint64_t read_atomic_clock(void* ctx) noexcept
    {
        return static_cast<std::atomic<std::uint64_t>*>(ctx)->load(
            std::memory_order_acquire);
    }

    explicit GroupBoundBackupFixture(std::uint32_t initial = 100,
        std::int32_t group_min_stable_ms = 60, std::size_t replay_capacity = 64,
        bool wall_clock = false)
        : use_wall_clock(wall_clock)
        , initial_seq(initial)
    {
        group = srt_create_group(SRT_GTYPE_BACKUP);
        REQUIRE(group != SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_setsockflag(group, SRTO_GROUPMINSTABLETIMEO,
                       &group_min_stable_ms, sizeof(group_min_stable_ms)),
            0);
        record = GroupRegistry::instance().find(group);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            record->group_bound_peer_auth = true;
            record->initial_sequence = initial;
            record->next_send_sequence = initial;
            record->atomic_next_send_sequence.store(
                initial, std::memory_order_release);
            record->next_send_position = 0;
            record->replay_acknowledged_sequence = initial;
            record->replay_confirmed_position = 0;
            record->replay_abandoned_position = 0;
            record->next_receive_sequence = initial;
            record->replay_history = robotweax::srt::compat::GroupReplayBuffer {
                replay_capacity * robotweax::srt::maximum_data_payload_size,
                replay_capacity};
        }
        channel = std::make_shared<DatagramChannel>();
        channel->set_send_hook_for_testing(accept_datagram, nullptr);
    }

    ~GroupBoundBackupFixture()
    {
        for (auto& member : owned_members) {
            if (member.socket != SRT_INVALID_SOCK) {
                const auto sr = SocketRegistry::instance().find(member.socket);
                bool matches = false;
                if (sr != nullptr) {
                    std::lock_guard lock(sr->mutex);
                    matches = (sr->runtime == member.runtime);
                }
                if (matches) {
                    (void)srt_close(member.socket);
                }
            }
        }
        if (group != SRT_INVALID_SOCK) {
            (void)srt_close(group);
        }
        owned_members.clear();
        record.reset();
        channel.reset();
    }

    GroupBoundBackupMember& attach_member(std::uint32_t member_isn,
        std::uint16_t weight, bool caller_committed = true,
        std::int32_t member_min_stable_ms = 0,
        std::uint16_t peer_receive_delay_ms = 0,
        std::int32_t send_buffer_packets = 0)
    {
        const SRTSOCKET sock = srt_create_socket();
        REQUIRE(sock != SRT_INVALID_SOCK);
        auto crypto =
            make_acp1_crypto_pair(static_cast<std::uint32_t>(sock), 77U);

        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);
        if (send_buffer_packets > 0) {
            REQUIRE_EQ(options.set(SocketOption::send_buffer_packets,
                           send_buffer_packets),
                Error::none);
        }

        const IpEndpoint peer = IpEndpoint::loopback(9'000);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .group = record,
                .peer = peer,
                .local_socket_id = static_cast<std::uint32_t>(sock),
                .peer_socket_id = 77U,
                .initial_sequence = SequenceNumber {member_isn},
                .peer_initial_sequence = SequenceNumber {member_isn},
                .has_distinct_peer_initial_sequence = true,
                .options = options,
                .negotiated_options =
                    {
                        .receive_tsbpd = true,
                        .too_late_packet_drop = true,
                        .receive_delay_milliseconds = peer_receive_delay_ms,
                        .peer_receive_delay_milliseconds =
                            peer_receive_delay_ms,
                    },
                .origin = ConnectionRuntime::Clock::now(),
                .handshake_arrival_microseconds =
                    use_wall_clock ? 0U : clock_us.load(),
                .crypto = crypto.caller,
                .now_function = use_wall_clock ? nullptr : read_atomic_clock,
                .now_context = use_wall_clock ? nullptr : &clock_us,
            });

        sockaddr_storage peer_storage {};
        auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_storage);
        peer4.sin_family = AF_INET;
        peer4.sin_port = htons(peer.port);
        peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(
            group, sock, peer_storage, weight, sock, group_gen, member_gen));
        robotweax::srt::compat::M2Gate1RuntimeTestAccess::
            configure_group_bound_backup_member(
                *runtime, record, sock, member_gen, caller_committed);

        const auto sock_record = SocketRegistry::instance().find(sock);
        REQUIRE(sock_record != nullptr);
        {
            std::lock_guard lock(sock_record->mutex);
            sock_record->state = SRTS_CONNECTED;
            sock_record->runtime = runtime;
            sock_record->group_id = group;
            sock_record->group_generation = group_gen;
            sock_record->member_generation = member_gen;
            sock_record->group_type = SRT_GTYPE_BACKUP;
            sock_record->group_weight = weight;
            sock_record->group_minimum_stability_timeout_milliseconds =
                member_min_stable_ms;
        }
        GroupRegistry::instance().update_member(
            group, group_gen, sock, member_gen, SRTS_CONNECTED, SRT_SUCCESS);
        GroupRegistry::instance().mark_opened(group, group_gen);

        owned_members.push_back({
            .socket = sock,
            .member_generation = member_gen,
            .runtime = std::move(runtime),
            .crypto = std::move(crypto),
        });
        return owned_members.back();
    }

    void send_one(const char* payload = "m2-pkt")
    {
        const int len = static_cast<int>(std::strlen(payload));
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(group, payload, len, &ctrl), len);
    }

    void ack(GroupBoundBackupMember& member, std::uint32_t next_seq)
    {
        deliver_authenticated_full_ack(member.runtime, *member.crypto.listener,
            SequenceNumber {next_seq}, next_ack_number++,
            static_cast<std::uint32_t>(member.socket));
    }

    void keepalive(GroupBoundBackupMember& member)
    {
        deliver_authenticated_keepalive(member.runtime, *member.crypto.listener,
            static_cast<std::uint32_t>(member.socket));
    }

    struct PendingProbe {
        std::uint64_t token;
        std::chrono::steady_clock::time_point deadline;
    };

    PendingProbe armed_probe_deadline(GroupBoundBackupMember& probe,
        std::int32_t timeout_ms, const ProbeWakeupSnapshot& before,
        std::chrono::steady_clock::time_point probe_started)
    {
        const auto now = std::chrono::steady_clock::now();
        bool probe_matches = false;
        bool scheduled = false;
        PendingProbe armed {};
        {
            std::lock_guard lock(record->mutex);
            probe_matches = record->probe_send_member == probe.socket;
            scheduled = record->backup_probe_recheck_scheduled;
            armed = {record->backup_probe_recheck_token,
                record->backup_probe_recheck_deadline};
        }
        require_probe_wakeup_condition(probe_matches,
            "armed_probe_deadline: probe not active", record, probe, before,
            probe_started, now, now, timeout_ms, __FILE__, __LINE__);
        require_probe_wakeup_condition(scheduled,
            "armed_probe_deadline: probe recheck not scheduled", record, probe,
            before, probe_started, now, now, timeout_ms, __FILE__, __LINE__);
        return armed;
    }

    // The scheduler adds a grace interval. Check the probe's own clock too,
    // since control received after stability expiry can arm a new 1 ms wakeup.
    // When send_mutex is already held by the caller, a clock tick past the
    // armed deadline after a pre-expiry keepalive is expected contention, not
    // a precondition violation.
    PendingProbe keepalive_before_deadline(GroupBoundBackupMember& probe,
        std::int32_t timeout_ms, const ProbeWakeupSnapshot& before,
        std::chrono::steady_clock::time_point probe_started,
        bool send_mutex_held)
    {
        const auto start = probe.runtime->response_health().now_microseconds;
        const auto pre_now = std::chrono::steady_clock::now();
        std::uint64_t expiry = 0;
        bool pre_probe_matches = false;
        bool pre_scheduled = false;
        PendingProbe pre_armed {};
        {
            std::lock_guard lock(record->mutex);
            pre_probe_matches = record->probe_send_member == probe.socket;
            expiry = record->probe_send_since_microseconds
                + static_cast<std::uint64_t>(timeout_ms) * 1'000U;
            pre_scheduled = record->backup_probe_recheck_scheduled;
            pre_armed = {record->backup_probe_recheck_token,
                record->backup_probe_recheck_deadline};
        }
        require_probe_wakeup_condition(pre_probe_matches,
            "keepalive_before_deadline: probe not active before keepalive",
            record, probe, before, probe_started, pre_now, pre_now, timeout_ms,
            __FILE__, __LINE__);
        require_probe_wakeup_condition(start < expiry,
            "keepalive_before_deadline: probe clock already reached expiry "
            "before keepalive",
            record, probe, before, probe_started, pre_now, pre_now, timeout_ms,
            __FILE__, __LINE__);
        require_probe_wakeup_condition(pre_scheduled,
            "keepalive_before_deadline: probe recheck not armed before "
            "keepalive",
            record, probe, before, probe_started, pre_now, pre_now, timeout_ms,
            __FILE__, __LINE__);
        require_probe_wakeup_condition(pre_now < pre_armed.deadline,
            "keepalive_before_deadline: steady_clock already reached armed "
            "deadline before keepalive",
            record, probe, before, probe_started, pre_now, pre_now, timeout_ms,
            __FILE__, __LINE__);

        keepalive(probe);
        const auto post_now = std::chrono::steady_clock::now();
        const auto health = probe.runtime->response_health();
        const auto probe_busy_now =
            peer_auth_test::backup_recheck_probe_busy_rearm_count.load(
                std::memory_order_relaxed);
        bool post_probe_matches = false;
        bool post_scheduled = false;
        PendingProbe post_armed {};
        {
            std::lock_guard lock(record->mutex);
            post_probe_matches = record->probe_send_member == probe.socket;
            post_scheduled = record->backup_probe_recheck_scheduled;
            post_armed = {record->backup_probe_recheck_token,
                record->backup_probe_recheck_deadline};
        }
        require_probe_wakeup_condition(
            health.last_authenticated_peer_control_known,
            "keepalive_before_deadline: authenticated peer control not "
            "recorded",
            record, probe, before, probe_started, post_now, post_now,
            timeout_ms, __FILE__, __LINE__);
        require_probe_wakeup_condition(
            health.last_authenticated_peer_control_microseconds >= start,
            "keepalive_before_deadline: authenticated control timestamp "
            "predates keepalive",
            record, probe, before, probe_started, post_now, post_now,
            timeout_ms, __FILE__, __LINE__);
        require_probe_wakeup_condition(
            health.last_authenticated_peer_control_microseconds < expiry,
            "keepalive_before_deadline: keepalive arrived at or after "
            "stability expiry",
            record, probe, before, probe_started, post_now, post_now,
            timeout_ms, __FILE__, __LINE__);
        require_probe_wakeup_condition(post_probe_matches,
            "keepalive_before_deadline: probe no longer active after keepalive",
            record, probe, before, probe_started, post_now, post_now,
            timeout_ms, __FILE__, __LINE__);
        if (send_mutex_held) {
            // The callback clears the pending flag before scheduling its
            // retry. If sampled in that gap, let the caller wait for both
            // contention and a newer scheduled token under the send lock.
            if (!post_scheduled) {
                return pre_armed;
            }
            // If the pre-deadline timer already contended on send_mutex and
            // re-armed a later retry while keepalive() returned, hand back the
            // original pre-keepalive token/deadline so the contention check
            // observes that re-arm directly.
            if (probe_busy_now > before.probe_busy
                && post_armed.token > pre_armed.token
                && post_armed.deadline > pre_armed.deadline) {
                return pre_armed;
            }
            return post_armed;
        }
        require_probe_wakeup_condition(post_scheduled,
            "keepalive_before_deadline: probe recheck not scheduled after "
            "keepalive",
            record, probe, before, probe_started, post_now, post_now,
            timeout_ms, __FILE__, __LINE__);
        require_probe_wakeup_condition(post_now < post_armed.deadline,
            "keepalive_before_deadline: steady_clock reached armed deadline "
            "after keepalive",
            record, probe, before, probe_started, post_now, post_now,
            timeout_ms, __FILE__, __LINE__);
        return post_armed;
    }
};

} // namespace

// ============================================================================
// Part 1: Crypto Layer — GROUP_BOUND refresh bounds, 128-pos pre-ACK ceiling,
//         GCM failed-open counter preservation/restoration, tombstones & cap.
// ============================================================================

TEST(m2_gate1_group_bound_refresh_bounds_and_setup_validation)
{
    auto& provider = robotweax::srt::default_crypto_provider();
    std::array<std::byte, 32> priv {};
    priv[31] = std::byte {0x07};
    std::unique_ptr<robotweax::srt::P256Key> peer;
    REQUIRE_EQ(provider.generate_p256_key(peer), Error::none);
    std::array<std::byte, 64> peer_pub {};
    REQUIRE_EQ(peer->public_key(peer_pub), Error::none);

    const auto make_opts = [&](std::uint32_t refresh_rate,
                               bool compat_no_acp1) {
        SocketOptions opts;
        REQUIRE_EQ(opts.set_passphrase(test_passphrase), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::enforced_encryption, 1), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::crypto_mode,
                       static_cast<std::int64_t>(CryptoMode::aes_gcm)),
            Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::peer_authentication_policy, 1), Error::none);
        REQUIRE_EQ(opts.set_peer_authentication_key(priv), Error::none);
        REQUIRE_EQ(opts.set_peer_authentication_trusted(peer_pub), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::key_refresh_rate_packets,
                       static_cast<std::int64_t>(refresh_rate)),
            Error::none);
        REQUIRE_EQ(opts.set(SocketOption::key_preannouncement_packets, 4'096),
            Error::none);
        if (compat_no_acp1) {
            REQUIRE_EQ(
                opts.set(SocketOption::peer_authentication_compat_no_acp1, 1),
                Error::none);
        }
        return opts;
    };

    // Unicast M1 keeps its 2^16 floor; GROUP_BOUND rejects 2^16 and 2^20 - 1.
    const auto unicast_floor = make_opts(1U << 16U, false);
    REQUIRE_EQ(
        unicast_floor.validate_peer_authentication_setup(false, false, false),
        Error::none);
    REQUIRE_EQ(
        unicast_floor.validate_peer_authentication_setup(false, false, true),
        Error::invalid_state);

    const auto below_group_floor = make_opts((1U << 20U) - 1U, false);
    REQUIRE_EQ(below_group_floor.validate_peer_authentication_setup(
                   false, false, true),
        Error::invalid_state);

    // GROUP_BOUND accepts [2^20, 2^24] and rejects > 2^24.
    const auto at_group_floor = make_opts(1U << 20U, false);
    REQUIRE_EQ(
        at_group_floor.validate_peer_authentication_setup(false, false, true),
        Error::none);

    const auto at_group_cap = make_opts(1U << 24U, false);
    REQUIRE_EQ(
        at_group_cap.validate_peer_authentication_setup(false, false, true),
        Error::none);

    const auto above_group_cap = make_opts((1U << 24U) + 1U, false);
    REQUIRE_EQ(
        above_group_cap.validate_peer_authentication_setup(false, false, true),
        Error::invalid_state);

    // GROUP_BOUND mandates ACP1_CONTROLS; compat_no_acp1 is refused.
    const auto compat_off = make_opts(1U << 20U, true);
    REQUIRE_EQ(
        compat_off.validate_peer_authentication_setup(false, false, true),
        Error::invalid_state);

    // CryptoConfiguration defense-in-depth enforces [2^20, 2^24] directly.
    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.peer_authentication_group_bound = true;
    cfg.refresh_rate_packets = 1U << 16U;
    cfg.preannouncement_packets = 4'096;
    {
        CryptoSession s {cfg};
        REQUIRE_EQ(s.start_initiator(), Error::invalid_state);
    }
    cfg.refresh_rate_packets = (1U << 24U) + 1U;
    {
        CryptoSession s {cfg};
        REQUIRE_EQ(s.start_initiator(), Error::invalid_state);
    }
    cfg.refresh_rate_packets = 1U << 20U;
    {
        CryptoSession s {cfg};
        REQUIRE_EQ(s.start_initiator(), Error::none);
    }
}

TEST(m2_gate1_pre_ack_128_position_ceiling_and_whole_jump_boundaries)
{
    ScopedMinimumRefreshRateOverride override_floor {64U};

    const auto make_anchored_pair = [](std::uint64_t initial_pos) {
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;
        cfg.refresh_rate_packets = 64;
        cfg.preannouncement_packets = 8;
        cfg.peer_authentication_group_bound = true;

        auto sender = std::make_unique<CryptoSession>(cfg);
        auto receiver = std::make_unique<CryptoSession>(cfg);
        REQUIRE_EQ(sender->start_initiator(), Error::none);
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(
            sender->anchor_group_bound_pre_ack(initial_pos), Error::none);
        REQUIRE(sender->pre_ack_deferral_active());
        REQUIRE_EQ(sender->pre_ack_ceiling(), 128U);
        REQUIRE_EQ(sender->consumed_sequence_end(), initial_pos);
        REQUIRE_EQ(sender->packets_on_active_key(), 0U);
        return std::pair {std::move(sender), std::move(receiver)};
    };

    // (a) Contiguous DATA ceiling: 1..127 seal with zero send pause past R=64;
    //     position 128 fails closed before sealing with zero KMREQ emitted.
    {
        auto [sender, receiver] = make_anchored_pair(0U);
        const std::array<std::byte, 16> plain {};
        std::array<std::byte, 16> cipher {};
        std::array<std::byte, 16> tag {};
        for (std::uint64_t pos = 0; pos < 127U; ++pos) {
            REQUIRE(sender->ready_to_send_data());
            REQUIRE_EQ(sender->prepare_data_packet(pos), Error::none);
            REQUIRE(sender->pending_key_material().empty());
            DataHeader hdr {};
            hdr.sequence = SequenceNumber {static_cast<std::uint32_t>(pos)};
            hdr.encryption_key = sender->active_sender_key();
            EncryptionKey used = EncryptionKey::none;
            REQUIRE_EQ(
                sender->seal(hdr, plain, cipher, tag, used), Error::none);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
            REQUIRE_EQ(sender->packets_on_active_key(), pos + 1U);
        }
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE(!sender->ready_to_send_data());
        REQUIRE(sender->pending_key_material().empty());
        // Position 128 (pos = 127, prospective_total = 128) fails closed
        // before mutating state or sealing.
        REQUIRE_EQ(
            sender->prepare_data_packet(127U), Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 127U);
        REQUIRE(sender->pending_key_material().empty());

        // (b) Whole-jump crossing ceiling (127 -> 129) fails closed without
        //     mutating state or initiating rotation.
        REQUIRE(!sender->can_skip_to_position(129U));
        REQUIRE_EQ(sender->note_idle_sequence_skip(129U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 127U);
        REQUIRE_EQ(
            sender->prepare_data_packet(128U), Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE(sender->pending_key_material().empty());
    }

    // (c) Pre-first-DATA skip: 0 -> 128 and 0 -> 130 fail closed immediately
    //     before mutating state; 0 -> 60 charges 60 once, leaving 67 packets.
    {
        auto [sender, receiver] = make_anchored_pair(0U);
        REQUIRE(!sender->can_skip_to_position(128U));
        REQUIRE_EQ(sender->note_idle_sequence_skip(128U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 0U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 0U);

        REQUIRE_EQ(sender->note_idle_sequence_skip(130U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 0U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 0U);

        REQUIRE_EQ(sender->note_idle_sequence_skip(60U), Error::none);
        REQUIRE_EQ(sender->packets_on_active_key(), 60U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 60U);
        for (std::uint64_t pos = 60U; pos < 127U; ++pos) {
            REQUIRE(sender->ready_to_send_data());
            REQUIRE_EQ(sender->prepare_data_packet(pos), Error::none);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
        }
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE(!sender->ready_to_send_data());
        REQUIRE_EQ(
            sender->prepare_data_packet(127U), Error::cryptographic_failure);
    }

    // (d) Post-commit transition triggers immediate rotation when past
    //     preannouncement, enforces post-commit overrun guard on skips while
    //     unacknowledged, and activates #610 exemption only after rotation.
    {
        auto [sender, receiver] = make_anchored_pair(0U);
        REQUIRE_EQ(sender->note_idle_sequence_skip(60U), Error::none);
        REQUIRE(sender->pending_key_material().empty());
        REQUIRE_EQ(sender->complete_group_bound_pre_ack(), Error::none);
        REQUIRE(!sender->pre_ack_deferral_active());
        REQUIRE(sender->prepared_sequence_position_known());
        REQUIRE(!sender->pending_key_material().empty());

        // While successor KMRSP is pending, jumping past overrun limit (128)
        // fails closed before mutating state.
        REQUIRE(!sender->can_skip_to_position(128U));
        REQUIRE_EQ(sender->note_idle_sequence_skip(128U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 60U);

        // Once KMRSP confirms the successor, crossing refresh (64) switches to
        // the fresh zero-sealed odd key and clears the anchor (#610 exemption).
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(sender->note_idle_sequence_skip(64U), Error::none);
        REQUIRE_EQ(sender->active_sender_key(), EncryptionKey::odd);
        REQUIRE(!sender->prepared_sequence_position_known());
        REQUIRE_EQ(sender->note_idle_sequence_skip(10'000U), Error::none);
        REQUIRE(sender->pending_key_material().empty());
    }
}

TEST(m2_gate1_gcm_failed_opens_preserved_across_history_and_restoration)
{
    ScopedMaximumGcmFailedOpensOverride limit_override {5U};

    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;

    CryptoSession receiver {cfg};
    std::array<std::byte, robotweax::srt::srt_salt_size> salt {};
    salt.fill(std::byte {0x42});
    const auto key_e1 = make_key_bytes(1U);
    const auto key_e2 = make_key_bytes(2U);
    const auto key_o1 = make_key_bytes(3U);

    // Install E1 as active even receive key.
    const auto km_e1 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e1, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e1, false), Error::none);

    // Trigger k = 3 failed GCM opens on E1 (no valid payload received yet).
    const std::array<std::byte, 16> bad_ct {};
    std::array<std::byte, 16> bad_tag {};
    bad_tag.fill(std::byte {0xEE});
    std::array<std::byte, 16> out {};
    DataHeader hdr {};
    hdr.encryption_key = EncryptionKey::even;
    for (std::uint32_t i = 0; i < 3U; ++i) {
        hdr.sequence = SequenceNumber {10U + i};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::authentication_failure);
    }
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 3U);
    REQUIRE(!receiver.receive_key_exhausted());

    // Displace E1 into receive_even_history_ with unused provisional E2.
    const auto km_e2 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e2, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e2, false), Error::none);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 0U);

    // Permitted restoration: re-announce E1 alongside fresh companion O1.
    const auto km_restore_e1 = make_gcm_kmreq(
        test_passphrase, salt, EncryptionKey::reserved, key_e1, key_o1);
    REQUIRE_EQ(receiver.accept_key_material(km_restore_e1, false), Error::none);

    // Counter k = 3 MUST be preserved verbatim across history + restoration.
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 3U);
    REQUIRE(!receiver.receive_key_exhausted());

    // 4th failed open leaves E1 alive; 5th (MAX - k = 2nd post-restore)
    // exhausts and erases active E1 fail-closed with a recorded tombstone.
    hdr.sequence = SequenceNumber {20U};
    REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
        Error::authentication_failure);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 4U);
    REQUIRE(!receiver.receive_key_exhausted());

    hdr.sequence = SequenceNumber {21U};
    REQUIRE_EQ(
        receiver.open(hdr, bad_ct, bad_tag, out), Error::cryptographic_failure);
    REQUIRE(receiver.receive_key_exhausted());
    REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(), 1U);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 0U);
}

TEST(
    m2_gate1_gcm_retired_slot_exhaustion_evicts_and_tombstone_refuses_reinstall)
{
    ScopedMaximumGcmFailedOpensOverride limit_override {3U};

    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;

    CryptoSession receiver {cfg};
    std::array<std::byte, robotweax::srt::srt_salt_size> salt {};
    salt.fill(std::byte {0x55});
    const auto key_e1 = make_key_bytes(10U);
    const auto key_e2 = make_key_bytes(11U);
    const auto key_o1 = make_key_bytes(12U);

    const auto km_e1 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e1, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e1, false), Error::none);

    // Accumulate 2/3 failed opens on E1 before moving it into history.
    const std::array<std::byte, 16> bad_ct {};
    std::array<std::byte, 16> bad_tag {};
    bad_tag.fill(std::byte {0xAA});
    std::array<std::byte, 16> out {};
    DataHeader hdr {};
    hdr.encryption_key = EncryptionKey::even;
    for (std::uint32_t i = 0; i < 2U; ++i) {
        hdr.sequence = SequenceNumber {100U + i};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::authentication_failure);
    }

    // Install fresh active E2 (moves E1 into receive_even_history_ with 2/3).
    const auto km_e2 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e2, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e2, false), Error::none);

    // 1 tampered even packet tries E2 (0 -> 1/3, alive) then retired E1
    // (2 -> 3/3, exhausted -> erased, tombstoned, evicted from history).
    hdr.sequence = SequenceNumber {102U};
    REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
        Error::authentication_failure);
    REQUIRE(!receiver.receive_key_exhausted());
    REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(), 1U);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 1U);

    // Genuine packet encrypted under active E2 still decrypts cleanly.
    std::unique_ptr<robotweax::srt::AuthenticatedPayloadCipher> e2_cipher;
    REQUIRE_EQ(robotweax::srt::default_crypto_provider().make_aes_gcm_cipher(
                   key_e2, e2_cipher),
        Error::none);
    const std::array<std::byte, 12> clear {
        std::byte {'g'},
        std::byte {'e'},
        std::byte {'n'},
        std::byte {'u'},
        std::byte {'i'},
        std::byte {'n'},
        std::byte {'e'},
        std::byte {'-'},
        std::byte {'e'},
        std::byte {'2'},
        std::byte {'!'},
        std::byte {'!'},
    };
    hdr.sequence = SequenceNumber {103U};
    const auto iv =
        robotweax::srt::make_srt_gcm_initialization_vector(hdr.sequence, salt);
    const auto aad =
        robotweax::srt::make_srt_gcm_additional_authenticated_data(hdr);
    std::array<std::byte, 12> ct {};
    std::array<std::byte, 16> tag {};
    REQUIRE_EQ(e2_cipher->seal(iv, aad, clear, ct, tag), Error::none);
    std::array<std::byte, 12> opened {};
    REQUIRE_EQ(receiver.open(hdr, ct, tag, opened), Error::none);
    REQUIRE(std::ranges::equal(clear, opened));

    // Attempting to restore/re-install exhausted E1 with a fresh companion O1
    // fails closed with Error::cryptographic_failure (tombstone check).
    const auto km_reinstall_e1 = make_gcm_kmreq(
        test_passphrase, salt, EncryptionKey::reserved, key_e1, key_o1);
    REQUIRE_EQ(receiver.accept_key_material(km_reinstall_e1, false),
        Error::cryptographic_failure);

    // Byte-identical retry of the original KMREQ hits received history without
    // re-installing the erased slot: a packet sealed with E1 still fails.
    REQUIRE_EQ(receiver.accept_key_material(km_e1, false), Error::none);
    std::unique_ptr<robotweax::srt::AuthenticatedPayloadCipher> e1_cipher;
    REQUIRE_EQ(robotweax::srt::default_crypto_provider().make_aes_gcm_cipher(
                   key_e1, e1_cipher),
        Error::none);
    hdr.sequence = SequenceNumber {104U};
    const auto iv1 =
        robotweax::srt::make_srt_gcm_initialization_vector(hdr.sequence, salt);
    const auto aad1 =
        robotweax::srt::make_srt_gcm_additional_authenticated_data(hdr);
    REQUIRE_EQ(e1_cipher->seal(iv1, aad1, clear, ct, tag), Error::none);
    REQUIRE_EQ(
        receiver.open(hdr, ct, tag, opened), Error::authentication_failure);
}

TEST(m2_gate1_gcm_tombstone_table_cap_1024_and_runtime_fail_closed)
{
    // 1. Exhaust 1,024 distinct retired receive keys cleanly, then verify the
    //    1,025th retired key exceeds the 1,024-entry tombstone cap fail-closed.
    {
        ScopedMaximumGcmFailedOpensOverride limit_override {2U};
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;

        CryptoSession receiver {cfg};
        std::array<std::byte, robotweax::srt::srt_salt_size> salt {};
        salt.fill(std::byte {0x77});
        const std::array<std::byte, 16> bad_ct {};
        std::array<std::byte, 16> bad_tag {};
        bad_tag.fill(std::byte {0xBB});
        std::array<std::byte, 16> out {};
        DataHeader hdr {};
        hdr.encryption_key = EncryptionKey::even;

        // Prime key 0 with 1/2 failed opens.
        const auto km0 = make_gcm_kmreq(test_passphrase, salt,
            EncryptionKey::even, make_key_bytes(1'000U), {});
        REQUIRE_EQ(receiver.accept_key_material(km0, false), Error::none);
        hdr.sequence = SequenceNumber {1U};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::authentication_failure);

        for (std::uint32_t i = 1U;
            i <= robotweax::srt::maximum_exhausted_receive_key_digests; ++i) {
            const auto km = make_gcm_kmreq(test_passphrase, salt,
                EncryptionKey::even, make_key_bytes(1'000U + i), {});
            REQUIRE_EQ(receiver.accept_key_material(km, false), Error::none);
            hdr.sequence = SequenceNumber {1U + i};
            // Current key gets 1/2 (stays alive); retired key hits 2/2 ->
            // tombstoned and evicted.
            REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
                Error::authentication_failure);
            REQUIRE(!receiver.receive_key_exhausted());
            REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(), i);
        }

        // 1,025th retired key exhaustion overflows the 1,024-entry tombstone
        // table and terminates the session fail-closed.
        const auto km_overflow = make_gcm_kmreq(test_passphrase, salt,
            EncryptionKey::even, make_key_bytes(5'000U), {});
        REQUIRE_EQ(
            receiver.accept_key_material(km_overflow, false), Error::none);
        hdr.sequence = SequenceNumber {2'000U};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::cryptographic_failure);
        REQUIRE(receiver.receive_key_exhausted());
        REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(),
            robotweax::srt::maximum_exhausted_receive_key_digests);
    }

    // 2. Runtime fail-closed teardown on active receive-key exhaustion:
    //    ConnectionRuntime breaks immediately and emits best-effort 0x7f05 SHUTDOWN.
    {
        ScopedMaximumGcmFailedOpensOverride limit_override {2U};
        auto pair = make_acp1_crypto_pair(66U, 77U);
        auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams captured;
        channel->set_send_hook_for_testing(capture_datagram, &captured);

        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::enforced_encryption, 1), Error::none);
        REQUIRE_EQ(options.set(SocketOption::crypto_mode,
                       static_cast<std::int64_t>(CryptoMode::aes_gcm)),
            Error::none);

        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = IpEndpoint::loopback(9'000),
                .local_socket_id = 66U,
                .peer_socket_id = 77U,
                .initial_sequence = SequenceNumber {100U},
                .peer_initial_sequence = SequenceNumber {100U},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = pair.caller,
            });

        // Feed 2 tampered AES-GCM DATA packets under the active receive key.
        std::array<std::byte, 32> tampered_payload {};
        tampered_payload.fill(std::byte {0x99});
        PacketView forged {};
        forged.kind = PacketKind::data;
        forged.data.sequence = SequenceNumber {100U};
        forged.data.message_number = 1U;
        forged.data.encryption_key = pair.listener->active_sender_key();
        forged.data.destination_socket_id = 66U;
        forged.payload = tampered_payload;

        runtime->process_packet(forged, IpEndpoint::loopback(9'000));
        REQUIRE(!runtime->broken());
        forged.data.sequence = SequenceNumber {101U};
        runtime->process_packet(forged, IpEndpoint::loopback(9'000));
        REQUIRE(runtime->broken());
        REQUIRE(pair.caller->receive_key_exhausted());

        // Verify a 0x7f05-sealed SHUTDOWN was emitted best-effort.
        bool saw_authenticated_shutdown = false;
        std::lock_guard lock(captured.mutex);
        for (const auto& bytes : captured.packets) {
            const auto wire = robotweax::srt::decode_packet(bytes);
            if (!wire || wire.packet.kind != PacketKind::control) {
                continue;
            }
            PacketView opened;
            if (pair.listener->session_authentication()->open_control(
                    wire.packet, opened)
                && opened.kind == PacketKind::control
                && opened.control.type == ControlType::shutdown) {
                saw_authenticated_shutdown = true;
            }
        }
        REQUIRE(saw_authenticated_shutdown);
    }
}

// ============================================================================
// Part 2: Session Layer — Coalesced intervals (256 cap) & acknowledge_group_floor
// ============================================================================

TEST(m2_gate1_coalesced_intervals_and_256_overflow_fail_closed)
{
    ReliabilitySession::Configuration cfg {};
    cfg.local_initial_sequence = SequenceNumber {100U};
    cfg.peer_initial_sequence = SequenceNumber {100U};
    cfg.send_capacity_packets = 64U;
    cfg.receive_capacity_packets = 64U;
    ReliabilitySession session {cfg};
    session.enable_group_ack_tracking();

    // Adjacent and overlapping drops coalesce to a single entry.
    session.record_sender_dropped_range(0U, 5U);
    session.record_sender_dropped_range(5U, 10U);
    session.record_sender_dropped_range(3U, 12U);
    REQUIRE_EQ(session.sender_dropped_ranges().size(), 1U);
    REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].start, 0U);
    REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].end, 12U);

    // Fill to exact 256 non-adjacent intervals: zero overflow.
    for (std::uint64_t i = 1U; i < CoalescedPositionIntervals::max_intervals;
        ++i) {
        session.record_sender_dropped_range(20U + i * 2U, 20U + i * 2U + 1U);
    }
    REQUIRE_EQ(session.sender_dropped_ranges().size(),
        CoalescedPositionIntervals::max_intervals);
    REQUIRE(!session.ack_interval_overflow());
    REQUIRE_EQ(session.ack_interval_overflow_events(), 0U);

    // 257th non-adjacent interval latches overflow permanently, emits one
    // diagnostic event, and drops zero stored intervals.
    session.record_sender_dropped_range(10'000U, 10'001U);
    REQUIRE(session.ack_interval_overflow());
    REQUIRE_EQ(session.ack_interval_overflow_events(), 1U);
    REQUIRE_EQ(session.sender_dropped_ranges().size(),
        CoalescedPositionIntervals::max_intervals);

    // Subsequent inserts do not double-emit the overflow event.
    session.record_sender_dropped_range(10'010U, 10'011U);
    REQUIRE_EQ(session.ack_interval_overflow_events(), 1U);

    // Pruning below the overflow high-water mark keeps ack_interval_overflow_
    // set; pruning at or past the high-water mark clears it cleanly (P3-L5).
    session.prune_group_ack_tracking_before(10'010U);
    REQUIRE(session.ack_interval_overflow());
    session.prune_group_ack_tracking_before(20'000U);
    REQUIRE(session.sender_dropped_ranges().empty());
    REQUIRE(!session.ack_interval_overflow());

    // CoalescedPositionIntervals::erase: split, left/right trim, multi-remove,
    // and fail-closed refusal when splitting at max_intervals capacity.
    CoalescedPositionIntervals iv;
    REQUIRE(iv.insert(10U, 20U));
    REQUIRE(iv.insert(25U, 30U));
    REQUIRE(iv.insert(32U, 40U));
    REQUIRE(iv.erase(12U, 15U)); // split [10,20) -> [10,12), [15,20)
    REQUIRE_EQ(iv.size(), 4U);
    REQUIRE_EQ(iv.entries()[0].start, 10U);
    REQUIRE_EQ(iv.entries()[0].end, 12U);
    REQUIRE_EQ(iv.entries()[1].start, 15U);
    REQUIRE_EQ(iv.entries()[1].end, 20U);
    REQUIRE(iv.erase(
        18U, 35U)); // right-trim [15,20), remove [25,30), left-trim [32,40)
    REQUIRE_EQ(iv.size(), 3U);
    REQUIRE_EQ(iv.entries()[1].start, 15U);
    REQUIRE_EQ(iv.entries()[1].end, 18U);
    REQUIRE_EQ(iv.entries()[2].start, 35U);
    REQUIRE_EQ(iv.entries()[2].end, 40U);

    // Fill to max_intervals; splitting an interval must fail without mutating.
    iv.clear();
    for (std::uint64_t i = 0U; i < CoalescedPositionIntervals::max_intervals;
        ++i) {
        REQUIRE(iv.insert(i * 10U, i * 10U + 6U));
    }
    REQUIRE_EQ(iv.size(), CoalescedPositionIntervals::max_intervals);
    REQUIRE(!iv.erase(2U, 4U)); // split would require 257 intervals
    REQUIRE_EQ(iv.size(), CoalescedPositionIntervals::max_intervals);
    REQUIRE_EQ(iv.entries()[0].start, 0U);
    REQUIRE_EQ(iv.entries()[0].end, 6U);
    // Trimming or full removal at max_intervals still succeeds.
    REQUIRE(iv.erase(0U, 2U));
    REQUIRE_EQ(iv.entries()[0].start, 2U);
    REQUIRE_EQ(iv.entries()[0].end, 6U);
    REQUIRE(iv.erase(2U, 6U));
    REQUIRE_EQ(iv.size(), CoalescedPositionIntervals::max_intervals - 1U);
}

TEST(m2_gate1_acknowledge_group_floor_a1_a2_a3_b1_b2_and_rollover)
{
    ScopedMinimumRefreshRateOverride override_floor {64U};

    const auto make_anchored_crypto = [](std::uint64_t initial_pos) {
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;
        cfg.refresh_rate_packets = 64;
        cfg.preannouncement_packets = 8;
        cfg.peer_authentication_group_bound = true;
        auto sender = std::make_unique<CryptoSession>(cfg);
        auto receiver = std::make_unique<CryptoSession>(cfg);
        REQUIRE_EQ(sender->start_initiator(), Error::none);
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(
            sender->anchor_group_bound_pre_ack(initial_pos), Error::none);
        return sender;
    };

    // 1. Sub-case A1 (stale valid first floor after local TTL drop) + B1 retry
    //    + invalid first floor (< ISN, > group_next, outside +-2^29).
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {100U};
        cfg.peer_initial_sequence = SequenceNumber {100U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();
        auto crypto = make_anchored_crypto(0U);

        const std::array<std::byte, 8> payload {};
        for (std::uint32_t i = 0; i < 5U; ++i) {
            REQUIRE_EQ(session.queue_message(
                           payload, PacketTimestamp {i + 1U}, true, 100U, 0U),
                Error::none);
            const auto pkt = session.next_data_packet();
            REQUIRE(pkt.has_value());
            REQUIRE_EQ(crypto->prepare_data_packet(i), Error::none);
            REQUIRE_EQ(crypto->note_data_packet_sent(), Error::none);
            session.note_packet_submitted(pkt->header.sequence);
        }
        // Locally expire 100..104 so member_first = 105 > member_isn = 100.
        const auto dropped = session.drop_too_late_sender(1'000U, 500U);
        REQUIRE(dropped.size != 0U);
        REQUIRE_EQ(
            session.send_buffer().first_sequence(), SequenceNumber {105U});
        REQUIRE_EQ(crypto->packets_on_active_key(), 5U);

        // Invalid first floor < ISN (99): no mutation, no commit, NO ACKACK.
        {
            Acknowledgement bad {};
            bad.kind = AcknowledgementKind::full;
            bad.acknowledgement_number = 1U;
            bad.next_sequence = SequenceNumber {99U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = bad,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'100U,
                .caller_committed = false,
                .crypto = crypto.get(),
            });
            REQUIRE(!r);
            REQUIRE(!r.committed_now);
            REQUIRE(!r.emit_ackack);
            REQUIRE(crypto->pre_ack_deferral_active());
            REQUIRE(!session.authenticated_peer_ack_known());
        }

        // Invalid floor > group_next (106): no mutation, NO ACKACK.
        {
            Acknowledgement ahead {};
            ahead.kind = AcknowledgementKind::full;
            ahead.acknowledgement_number = 2U;
            ahead.next_sequence = SequenceNumber {106U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = ahead,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'100U,
                .caller_committed = false,
                .crypto = crypto.get(),
            });
            REQUIRE(!r);
            REQUIRE(!r.emit_ackack);
        }

        // Valid stale first floor == member_isn (100 < member_first 105):
        // commits cleanly, no rewind, no double skip, emits ACKACK(#10).
        {
            Acknowledgement a1 {};
            a1.kind = AcknowledgementKind::full;
            a1.acknowledgement_number = 10U;
            a1.next_sequence = SequenceNumber {100U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = a1,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'200U,
                .caller_committed = false,
                .crypto = crypto.get(),
            });
            REQUIRE(r);
            REQUIRE(r.committed_now);
            REQUIRE(r.emit_ackack);
            REQUIRE_EQ(r.acknowledgement_number, 10U);
            REQUIRE(!crypto->pre_ack_deferral_active());
            REQUIRE_EQ(crypto->packets_on_active_key(), 5U);
            REQUIRE_EQ(
                session.send_buffer().first_sequence(), SequenceNumber {105U});
            REQUIRE(session.authenticated_peer_ack_known());
            REQUIRE_EQ(session.authenticated_peer_ack_watermark(), 0U);
        }

        // Retry B1 after lost first ACKACK: idempotent ACKACK(#11), no rewind.
        {
            Acknowledgement b1 {};
            b1.kind = AcknowledgementKind::full;
            b1.acknowledgement_number = 11U;
            b1.next_sequence = SequenceNumber {100U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = b1,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'300U,
                .caller_committed = true,
                .crypto = crypto.get(),
            });
            REQUIRE(r);
            REQUIRE(!r.committed_now);
            REQUIRE(r.emit_ackack);
            REQUIRE_EQ(r.acknowledgement_number, 11U);
            REQUIRE_EQ(crypto->packets_on_active_key(), 5U);
            REQUIRE_EQ(
                session.send_buffer().first_sequence(), SequenceNumber {105U});
        }
    }

    // 2. Sub-case A2 (sibling-delivered unsubmitted slots in local buffer).
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {200U};
        cfg.peer_initial_sequence = SequenceNumber {200U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();
        auto crypto = make_anchored_crypto(0U);

        const std::array<std::byte, 8> payload {};
        for (std::uint32_t i = 0; i < 4U; ++i) {
            REQUIRE_EQ(session.queue_message(
                           payload, PacketTimestamp {i + 1U}, true, 100U, 0U),
                Error::none);
        }
        // None of 200..203 were submitted on UDP locally, yet sibling
        // delivered 200..201 -> A2 retires [200, 202), charges 2 once, and
        // records [0, 2) as commit-discarded rather than clean delivery on
        // this member (P3-C2).
        Acknowledgement a2 {};
        a2.kind = AcknowledgementKind::full;
        a2.acknowledgement_number = 20U;
        a2.next_sequence = SequenceNumber {202U};
        const auto r = session.acknowledge_group_floor({
            .acknowledgement = a2,
            .group_next_sequence = SequenceNumber {204U},
            .now_microseconds = 2'000U,
            .caller_committed = false,
            .crypto = crypto.get(),
        });
        REQUIRE(r);
        REQUIRE(r.committed_now);
        REQUIRE(r.emit_ackack);
        REQUIRE_EQ(
            session.send_buffer().first_sequence(), SequenceNumber {202U});
        REQUIRE_EQ(crypto->packets_on_active_key(), 2U);
        REQUIRE(session.clean_ack_ranges().empty());
        REQUIRE_EQ(session.sender_dropped_ranges().size(), 1U);
        REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].start, 0U);
        REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].end, 2U);
        REQUIRE_EQ(session.authenticated_peer_ack_watermark(), 2U);
    }

    // 3. Sub-case A3 across 31-bit sequence rollover (0x7FFFFFF0 -> 0x00000020)
    //    AND A3 whole-jump ceiling enforcement before mutating SendBuffer.
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {0x7FFF'FFF0U};
        cfg.peer_initial_sequence = SequenceNumber {0x7FFF'FFF0U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();
        auto crypto = make_anchored_crypto(0U);

        // First try an A3 jump >= 128 (pre-ACK ceiling): MUST fail closed
        // BEFORE mutating SendBuffer and withhold ACKACK.
        Acknowledgement too_far {};
        too_far.kind = AcknowledgementKind::full;
        too_far.acknowledgement_number = 30U;
        too_far.next_sequence = SequenceNumber {0x7FFF'FFF0U}.advanced(128U);
        const auto fail_r = session.acknowledge_group_floor({
            .acknowledgement = too_far,
            .group_next_sequence = SequenceNumber {0x7FFF'FFF0U}.advanced(140U),
            .now_microseconds = 3'000U,
            .caller_committed = false,
            .crypto = crypto.get(),
        });
        REQUIRE(!fail_r);
        REQUIRE(fail_r.crypto_ceiling_failed);
        REQUIRE(!fail_r.committed_now);
        REQUIRE(!fail_r.emit_ackack);
        REQUIRE_EQ(session.send_buffer().first_sequence(),
            SequenceNumber {0x7FFF'FFF0U});
        REQUIRE_EQ(session.send_buffer().next_sequence_position(), 0U);
        REQUIRE_EQ(crypto->packets_on_active_key(), 0U);

        // Now deliver valid rollover floor 0x00000020 (48 positions ahead).
        Acknowledgement rollover {};
        rollover.kind = AcknowledgementKind::full;
        rollover.acknowledgement_number = 31U;
        rollover.next_sequence = SequenceNumber {0x0000'0020U};
        const auto ok_r = session.acknowledge_group_floor({
            .acknowledgement = rollover,
            .group_next_sequence = SequenceNumber {0x0000'0030U},
            .now_microseconds = 3'100U,
            .caller_committed = false,
            .crypto = crypto.get(),
        });
        REQUIRE(ok_r);
        REQUIRE(ok_r.committed_now);
        REQUIRE(ok_r.emit_ackack);
        REQUIRE_EQ(session.send_buffer().first_sequence(),
            SequenceNumber {0x0000'0020U});
        REQUIRE_EQ(session.send_buffer().next_sequence(),
            SequenceNumber {0x0000'0020U});
        REQUIRE_EQ(session.send_buffer().next_sequence_position(), 48U);
        REQUIRE_EQ(crypto->packets_on_active_key(), 48U);
        REQUIRE(session.clean_ack_ranges().empty());
        REQUIRE_EQ(session.sender_dropped_ranges().size(), 1U);
        REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].start, 0U);
        REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].end, 48U);
        REQUIRE_EQ(session.authenticated_peer_ack_watermark(), 48U);
    }
}

// ============================================================================
// Part 3: GROUP_BOUND Backup Replay, Probe Latch, Freshness & Scheduler Tests
// ============================================================================

TEST(m2_gate1_backup_member_ahead_100_110_120_preserves_replay)
{
    GroupBoundBackupFixture f {100U, 60, 64, false};
    auto& active = f.attach_member(100U, 20, true);
    auto& standby = f.attach_member(100U, 10, true);
    for (int i = 0; i < 20; ++i) {
        f.send_one();
    }
    // Joining member attaches at ISN = 110 (ahead of replay_confirmed = 100)
    // and commits with floor = 110.
    auto& joiner = f.attach_member(110U, 15, false);
    f.ack(joiner, 110U);
    REQUIRE(joiner.runtime->caller_committed());

    // Shared replay_confirmed_sequence MUST stay 100 with 100..119 retained.
    recheck_backup(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
        REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
    }
    // Covering standby (cursor 100) can recover all 20 packets zero-loss.
    REQUIRE_EQ(srt_close(active.socket), 0);
    f.send_one();
    REQUIRE_EQ(standby.runtime->sender_buffer_status().packets, 21U);
}

TEST(m2_gate1_backup_acceptance_case_1_local_drop_and_outcome_a_b)
{
    // (a) Local TTL drop on lone active + covering standby zero-loss rescue.
    {
        GroupBoundBackupFixture f {100U, 60, 64, false};
        auto& active = f.attach_member(100U, 20, true);
        auto& standby = f.attach_member(100U, 10, true);
        for (int i = 0; i < 20; ++i) {
            f.send_one();
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {110U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 1'000U, 500U);
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        }
        REQUIRE_EQ(srt_close(active.socket), 0);
        f.send_one();
        REQUIRE_EQ(standby.runtime->sender_buffer_status().packets, 21U);
    }

    // (b) Active drops [100, 110) then receives authenticated 0x7f05 Full ACK(110)
    //     on BOTH Outcome A (uncommitted first ACK) AND Outcome B (post-commit).
    for (const bool initially_committed : {false, true}) {
        GroupBoundBackupFixture f {100U, 60, 64, false};
        auto& active = f.attach_member(100U, 20, initially_committed);
        for (int i = 0; i < 20; ++i) {
            f.send_one();
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {110U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 1'000U, 500U);
        // Authenticated Full ACK(110) passes self-dropped [100, 110).
        f.ack(active, 110U);
        REQUIRE(active.runtime->caller_committed());
        const auto tracking = active.runtime->group_ack_tracking();
        REQUIRE(tracking.authenticated_peer_ack_known);
        REQUIRE_EQ(tracking.authenticated_peer_ack_watermark, 10U);
        REQUIRE(tracking.clean_ack_ranges.empty());

        recheck_backup(f.record);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
        REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
    }
}

TEST(m2_gate1_backup_acceptance_case_2_probe_and_active_both_orderings)
{
    for (const bool probe_first : {false, true}) {
        GroupBoundBackupFixture f {100U, 200, 64, false};
        auto& active = f.attach_member(100U, 10, true, 200);
        f.send_one(); // active establishes authority at 100
        auto& probe = f.attach_member(100U, 20, true, 200);
        for (int i = 1; i < 20; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        }

        // Active cleanly confirms [100, 110).
        f.ack(active, 110U);
        recheck_backup(f.record);
        // Probe is still at 100 -> [100, 110) MUST stay retained.
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
            REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        }

        if (!probe_first) {
            // Ordering (i): active drops [110, 115) & receives Full ACK(115)
            // BEFORE probe supplies clean Full ACK(110) and Full ACK(115).
            M2Gate1RuntimeTestAccess::submit_group_data(
                *active.runtime, SequenceNumber {115U});
            M2Gate1RuntimeTestAccess::expire_submitted_prefix(
                *active.runtime, 1'000U, 500U);
            f.ack(active, 115U);
            recheck_backup(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
                REQUIRE_EQ(
                    f.record->replay_first_sequence, std::optional {100U});
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
            }
            f.ack(probe, 110U);
            recheck_backup(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 110U);
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
            }
            f.ack(probe, 115U);
            recheck_backup(f.record);
        } else {
            // Ordering (ii): probe supplies clean Full ACK(115) BEFORE active
            // drops [110, 115).
            f.ack(probe, 115U);
            recheck_backup(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 110U);
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
            }
            M2Gate1RuntimeTestAccess::submit_group_data(
                *active.runtime, SequenceNumber {115U});
            M2Gate1RuntimeTestAccess::expire_submitted_prefix(
                *active.runtime, 1'000U, 500U);
            f.ack(active, 115U);
            recheck_backup(f.record);
        }

        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 115U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 15U);
        REQUIRE_EQ(f.record->replay_first_sequence, std::optional {115U});
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 0U);
    }
}

TEST(m2_gate1_backup_acceptance_case_3_authorized_abandonment_and_clean_suffix)
{
    // (a) Ring-capacity eviction abandons [100, 110); subsequent clean ACK(120)
    //     resumes advancing replay_confirmed_sequence while preserving exact
    //     sender discard telemetry.
    {
        GroupBoundBackupFixture f {100U, 60, 10U, false};
        auto& active = f.attach_member(100U, 20, true);
        // Send 20 messages into a 10-message ring -> evicts 100..109 (10 pkts).
        for (int i = 0; i < 20; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
            REQUIRE(!f.record->backup_zero_loss_failover_covered());
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
        }
        f.ack(active, 120U);
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 120U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 20U);
            REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
            REQUIRE(!f.record->replay_first_sequence.has_value());
        }
    }

    // (b) Sole-survivor ahead-joiner fallback with join_group_position = 10
    //     (tested both with clean ACK(120) arriving AFTER and ALREADY pending
    //     in clean_ack_ranges_ BEFORE abandonment).
    for (const bool ack_before_abandon : {false, true}) {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& first = f.attach_member(100U, 20, true);
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        auto& joiner = f.attach_member(110U, 10, true);
        REQUIRE_EQ(srt_close(first.socket), 0);
        // Send 10 more messages (110..119) on the sole surviving ahead joiner.
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        if (ack_before_abandon) {
            // Queue clean ACK(120) before sole-survivor abandonment runs.
            f.ack(joiner, 120U);
            recheck_backup(f.record);
        } else {
            // P2-L12: sole-survivor ahead abandonment waits for commit AND an
            // authenticated ACK past join_pos before discarding replay copies.
            recheck_backup(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
                REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
                REQUIRE_EQ(f.record->replay_abandoned_position, 0U);
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
                REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 0U);
            }
            f.ack(joiner, 120U);
            recheck_backup(f.record);
        }
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 120U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 20U);
        REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
        REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 1U);
        REQUIRE(!f.record->replay_first_sequence.has_value());
    }
}

TEST(m2_gate1_backup_interval_overflow_freezes_retirement_and_probe)
{
    GroupBoundBackupFixture f {100U, 60, 64U, false};
    auto& active = f.attach_member(100U, 10, true, 60);
    f.send_one();
    auto& probe = f.attach_member(100U, 20, true, 60);
    f.send_one();
    f.send_one();

    // Probe cleanly ACKs 100..102 and latches probe_clean_ack_observed.
    f.ack(probe, 103U);
    recheck_backup(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE(f.record->probe_clean_ack_observed);
    }

    // Now latch ack_interval_overflow_ on the probe AFTER latching clean ACK.
    M2Gate1RuntimeTestAccess::force_interval_overflow(*probe.runtime);

    // Active also cleanly ACKs 103, and probe stability timeout elapses with
    // fresh authenticated control -> BOTH shared retirement AND probe promotion
    // MUST remain frozen fail-closed because probe overflowed.
    f.ack(active, 103U);
    f.clock_us.store(100'000U, std::memory_order_release);
    f.keepalive(probe);
    recheck_backup(f.record);

    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
    REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
    REQUIRE_EQ(f.record->active_send_member, active.socket);
    // P2-L11: an interval-overflowed probe cannot qualify and is cleared
    // instead of duplicating traffic indefinitely.
    REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
}

TEST(m2_gate1_backup_idle_probe_scheduler_wakeup_and_negatives)
{
    // The active response callback must retire the acknowledged data
    // before the later probe timer promotes the idle path. Only the
    // production scheduler runs the rechecks.
    {
        constexpr std::int32_t probe_timeout_ms = 1'000;
        constexpr auto refresh_after = std::chrono::milliseconds {450};
        GroupBoundBackupFixture f {100U, 60, 64U, true};
        auto& active = f.attach_member(100U, 10, true, 200, 200);
        f.send_one();
        auto& probe =
            f.attach_member(100U, 20, true, probe_timeout_ms, probe_timeout_ms);
        const auto probe_started = std::chrono::steady_clock::now();
        for (int i = 0; i < 5; ++i) {
            f.send_one();
        }
        std::uint64_t rev_before = 0;
        std::uint64_t expiry_us = 0;
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
            rev_before = f.record->send_authority_revision;
            expiry_us = f.record->probe_send_since_microseconds
                + static_cast<std::uint64_t>(probe_timeout_ms) * 1'000U;
        }
        // Both paths cleanly ACK and drain their send buffers; DATA stops now!
        f.ack(active, 106U);
        f.ack(probe, 106U);
        REQUIRE(active.runtime->response_health().send_buffer_empty);
        REQUIRE(probe.runtime->response_health().send_buffer_empty);

        // A contended callback can arm a short retry. Its deadline is
        // independent of the probe's stability window, so check the
        // authenticated control timestamp against the probe clock.
        const auto before = ProbeWakeupSnapshot::capture();
        std::this_thread::sleep_until(probe_started + refresh_after);
        for (;;) {
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->active_send_member, active.socket);
                REQUIRE_EQ(f.record->probe_send_member, probe.socket);
                if (f.record->replay_acknowledged_sequence == 106U) {
                    break;
                }
            }
            REQUIRE(
                probe.runtime->response_health().now_microseconds < expiry_us);
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        const auto refresh_us =
            probe.runtime->response_health().now_microseconds;
        REQUIRE(refresh_us < expiry_us);
        f.keepalive(probe);
        const auto health = probe.runtime->response_health();
        REQUIRE(health.last_authenticated_peer_control_known);
        REQUIRE(
            health.last_authenticated_peer_control_microseconds >= refresh_us);
        REQUIRE(
            health.last_authenticated_peer_control_microseconds < expiry_us);
        const auto keepalive_at = std::chrono::steady_clock::now();
        const auto wait_limit = keepalive_at + std::chrono::seconds {3};
        bool promoted = false;
        while (std::chrono::steady_clock::now() < wait_limit) {
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == probe.socket) {
                    promoted = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        require_probe_wakeup_condition(promoted, "idle probe not promoted",
            f.record, probe, before, probe_started, keepalive_at, keepalive_at,
            probe_timeout_ms, __FILE__, __LINE__);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, probe.socket);
            REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
            REQUIRE(!f.record->probe_clean_ack_observed);
            REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 106U);
        }
    }

    // Negative variant (i): replaced/cancelled probe resets latch and an
    // already-queued wakeup cannot promote a replacement without new clean ACK.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60);
        f.send_one();
        auto& probe_a = f.attach_member(100U, 20, true, 100);
        f.send_one();
        f.ack(probe_a, 102U);
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE(f.record->probe_clean_ack_observed);
        }
        // Replace probe_a with a new probe_b at higher weight after closing A.
        REQUIRE_EQ(srt_close(probe_a.socket), 0);
        auto& probe_b = f.attach_member(100U, 30, true, 100);
        f.send_one();
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->probe_send_member, probe_b.socket);
            REQUIRE(!f.record->probe_clean_ack_observed);
        }
        f.clock_us.store(250'000U, std::memory_order_release);
        f.keepalive(probe_b);
        recheck_backup(f.record);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
    }

    // Negative variant (ii): drop-only ACK on probe never latches clean ACK
    // and never qualifies promotion.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, 100);
        f.send_one();
        f.send_one();
        M2Gate1RuntimeTestAccess::submit_group_data(
            *probe.runtime, SequenceNumber {103U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *probe.runtime, 1'000U, 500U);
        f.ack(probe, 103U);
        f.clock_us.store(250'000U, std::memory_order_release);
        f.keepalive(probe);
        recheck_backup(f.record);
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->probe_clean_ack_observed);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
    }
}

TEST(m2_gate1_backup_stale_callback_idle_freshness_and_keepalive_recovery)
{
    // Production scheduler test (r5f §5.2.4 #9): probe cleanly ACKs and drains,
    // then peer goes silent past its stability timeout. Delayed/scheduled
    // callback with empty probe buffer MUST NOT promote
    // (authenticated_fresh == false). One verified 0x7f05 KEEPALIVE then
    // updates freshness and triggers the scheduled wakeup, promoting once.
    constexpr std::int32_t probe_timeout_ms = 150;
    GroupBoundBackupFixture f {100U, 60, 64U, true};
    auto& active = f.attach_member(100U, 10, true, 60, 60);
    f.send_one();
    auto& probe =
        f.attach_member(100U, 20, true, probe_timeout_ms, probe_timeout_ms);
    const auto probe_started = std::chrono::steady_clock::now();
    for (int i = 0; i < 4; ++i) {
        f.send_one();
    }
    std::uint64_t rev_before = 0;
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        rev_before = f.record->send_authority_revision;
    }

    // Hold send_mutex while delivering the immediate ACKs and across the 150 ms
    // stability timeout so the scheduled probe-deadline callback is delayed
    // into the stale window (now - last_authenticated_peer_control > 150 ms)
    // instead of racing the small gap between probe_since and f.ack(probe).
    {
        std::unique_lock delay_callback(f.record->send_mutex);
        f.ack(active, 105U);
        f.ack(probe, 105U);
        REQUIRE(probe.runtime->response_health().send_buffer_empty);
        std::this_thread::sleep_for(std::chrono::milliseconds {180});
    }

    // Run a synchronous recheck and allow any re-armed background callback to
    // execute while the probe is idle and stale. Empty buffer alone MUST NOT
    // allow promotion because last_authenticated_peer_control is > 150 ms old.
    recheck_backup(f.record);
    std::this_thread::sleep_for(std::chrono::milliseconds {30});
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        REQUIRE(f.record->probe_clean_ack_observed);
    }

    // Deliver one verified 0x7f05 KEEPALIVE on the probe: updates freshness
    // and triggers event-driven scheduled wakeup (1 ms) -> promotes once!
    const auto before = ProbeWakeupSnapshot::capture();
    f.keepalive(probe);
    const auto keepalive_at = std::chrono::steady_clock::now();
    REQUIRE(
        probe.runtime->response_health().last_authenticated_peer_control_known);

    const auto wait_limit = keepalive_at + std::chrono::seconds {3};
    bool promoted = false;
    while (std::chrono::steady_clock::now() < wait_limit) {
        {
            std::lock_guard lock(f.record->mutex);
            if (f.record->active_send_member == probe.socket) {
                promoted = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
    }
    require_probe_wakeup_condition(promoted, "probe not promoted", f.record,
        probe, before, probe_started, keepalive_at, keepalive_at,
        probe_timeout_ms, __FILE__, __LINE__);
    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->active_send_member, probe.socket);
    REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
    REQUIRE(!f.record->probe_clean_ack_observed);
    REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
}

TEST(m2_gate1_backup_direct_registry_removal_resets_probe_latch)
{
    GroupBoundBackupFixture f {100U, 60, 64U, false};
    auto& active = f.attach_member(100U, 10, true, 60);
    f.send_one();
    auto& probe_a = f.attach_member(100U, 20, true, 100);
    f.send_one();
    f.ack(probe_a, 102U);
    recheck_backup(f.record);
    std::uint64_t group_gen = 0;
    {
        std::lock_guard lock(f.record->mutex);
        group_gen = f.record->generation;
        REQUIRE_EQ(f.record->probe_send_member, probe_a.socket);
        REQUIRE(f.record->probe_clean_ack_observed);
    }

    // Remove probe A directly through GroupRegistry::remove_member().
    GroupRegistry::instance().remove_member(
        f.group, group_gen, probe_a.socket, probe_a.member_generation);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
        REQUIRE_EQ(f.record->probe_send_start_position, 0U);
        REQUIRE(!f.record->probe_clean_ack_observed);
    }

    // Start a new probe B with no clean ACK since B started -> cannot qualify.
    auto& probe_b = f.attach_member(100U, 25, true, 100);
    f.send_one();
    f.clock_us.store(250'000U, std::memory_order_release);
    f.keepalive(probe_b);
    recheck_backup(f.record);
    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->active_send_member, active.socket);
    REQUIRE_EQ(f.record->probe_send_member, probe_b.socket);
    REQUIRE(!f.record->probe_clean_ack_observed);
}

TEST(m2_gate1_backup_probe_deadline_send_mutex_contention_never_loses_wakeup)
{
    // Mandatory Stage A-2 implementation qualification condition:
    // Hold group->send_mutex right across the production scheduler's probe-
    // deadline callback so try_to_lock fails after clearing the pending flag.
    // Release group->send_mutex without sending DATA, delivering KEEPALIVE, or
    // calling recheck directly, and verify the re-armed wakeup fires and
    // promotes the probe.
    //
    // Use a 1,000 ms probe stability timeout (which also governs the idle
    // authenticated control freshness window), deliver one KEEPALIVE at ~450 ms
    // strictly before the deadline, and release send_mutex as soon as the
    // contending probe-deadline callback has fired and re-armed (~1,001 ms).
    // That leaves ~450 ms of freshness headroom after lock release (versus
    // ~35 ms with a 120 ms timeout and 80 ms hold) without allowing any
    // post-deadline control packet to mask a lost busy-lock wakeup.
    constexpr std::int32_t probe_timeout_ms = 1'000;
    constexpr auto pre_deadline_margin = std::chrono::milliseconds {550};
    GroupBoundBackupFixture f {100U, 60, 64U, true};
    auto& active = f.attach_member(100U, 10, true, 2'000, 2'000);
    f.send_one();
    auto& probe =
        f.attach_member(100U, 20, true, probe_timeout_ms, probe_timeout_ms);
    const auto probe_started = std::chrono::steady_clock::now();
    for (int i = 0; i < 4; ++i) {
        f.send_one();
    }
    std::uint64_t rev_before = 0;
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        rev_before = f.record->send_authority_revision;
    }

    // Cleanly ACK and drain both paths; DATA stops completely.
    f.ack(active, 105U);
    f.ack(probe, 105U);

    // Anchor the contention phase from the armed probe deadline rather than a
    // fixed post-setup sleep, so slow setup (e.g. under TSan) shrinks the wait
    // instead of pushing the pre-deadline keepalive past the armed deadline.
    const auto initial_snapshot = ProbeWakeupSnapshot::capture();
    const auto armed = f.armed_probe_deadline(
        probe, probe_timeout_ms, initial_snapshot, probe_started);
    const auto refresh_at = armed.deadline - pre_deadline_margin;
    if (std::chrono::steady_clock::now() < refresh_at) {
        std::this_thread::sleep_until(refresh_at);
    }

    // Hold the send lock from the refresh through the pending deadline,
    // so the scheduled callback must take the contention path.
    const auto before = ProbeWakeupSnapshot::capture();
    bool rearmed = false;
    std::chrono::steady_clock::time_point keepalive_at;
    {
        std::unique_lock contend_send_lock(f.record->send_mutex);
        const auto pending = f.keepalive_before_deadline(
            probe, probe_timeout_ms, before, probe_started, true);
        keepalive_at = std::chrono::steady_clock::now();
        const auto contend_limit =
            std::chrono::steady_clock::now() + std::chrono::seconds {3};
        while (std::chrono::steady_clock::now() < contend_limit) {
            const auto probe_busy_after =
                peer_auth_test::backup_recheck_probe_busy_rearm_count.load(
                    std::memory_order_relaxed);
            if (probe_busy_after > before.probe_busy
                && std::chrono::steady_clock::now() >= pending.deadline) {
                std::lock_guard lock(f.record->mutex);
                if (f.record->backup_probe_recheck_scheduled
                    && f.record->backup_probe_recheck_token > pending.token) {
                    rearmed = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {2});
        }
        // While send_mutex was held across the deadline, probe did not promote
        // yet, and the contending callback re-armed a retry wakeup.
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
    }
    const auto released_at = std::chrono::steady_clock::now();
    require_probe_wakeup_condition(rearmed,
        "contending probe_deadline did not re-arm under send_mutex", f.record,
        probe, before, probe_started, keepalive_at, keepalive_at,
        probe_timeout_ms, __FILE__, __LINE__);

    // Release send_mutex with ZERO further sends, ZERO keepalives, and ZERO
    // direct recheck calls. The re-armed 5 ms wakeup MUST fire and promote the
    // probe cleanly within the remaining ~450 ms freshness window; the 3 s
    // wait bound ensures a slow wakeup is distinguished from a lost wakeup or
    // freshness expiry in the failure diagnostics.
    const auto wait_limit = released_at + std::chrono::seconds {3};
    bool promoted = false;
    while (std::chrono::steady_clock::now() < wait_limit) {
        {
            std::lock_guard lock(f.record->mutex);
            if (f.record->active_send_member == probe.socket) {
                promoted = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
    }
    require_probe_wakeup_condition(promoted, "probe not promoted", f.record,
        probe, before, probe_started, keepalive_at, released_at,
        probe_timeout_ms, __FILE__, __LINE__);
    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->active_send_member, probe.socket);
    REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
    REQUIRE(!f.record->probe_clean_ack_observed);
    REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
}

TEST(
    m2_gate1_backup_blocking_send_blackholed_promotes_probe_and_fails_over_no_probe)
{
    // Sub-case (a): active path is blackholed while a blocking srt_sendmsg2()
    // holds group->send_mutex inside wait_for_group_send() with an active probe.
    // The probe deadline must wake the blocked sender and promote the probe
    // within a bounded time without any new application sends.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, true};
        const int blocking_timeout_ms = 3'000;
        REQUIRE_EQ(srt_setsockflag(f.group, SRTO_SNDTIMEO, &blocking_timeout_ms,
                       sizeof(blocking_timeout_ms)),
            0);
        auto& active = f.attach_member(100U, 10, true, 60, 60, 12);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, 100, 100, 12);
        // Establish clean ACK on probe first, then fill both 12-packet send
        // buffers while blackholing active (zero ACKs on active).
        f.send_one();
        f.ack(probe, 102U);
        for (int i = 0; i < 12; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        }

        const std::uint64_t busy_before =
            peer_auth_test::backup_recheck_busy_rearm_count.load(
                std::memory_order_relaxed);
        std::atomic<int> send_rc {0};
        std::atomic_bool send_finished {false};
        std::thread blocked_sender([&] {
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            constexpr char msg[] = "blocked-probe-msg";
            send_rc.store(srt_sendmsg2(f.group, msg,
                              static_cast<int>(sizeof(msg) - 1U), &ctrl),
                std::memory_order_release);
            send_finished.store(true, std::memory_order_release);
        });

        // Keep probe fresh via verified 0x7f05 KEEPALIVE without draining its
        // send buffer yet so the blocked sender stays in wait_for_group_send()
        // across the 100 ms probe stability deadline.
        const auto started = std::chrono::steady_clock::now();
        bool promoted_while_blocked = false;
        while (std::chrono::steady_clock::now() - started
            < std::chrono::seconds {2}) {
            f.keepalive(probe);
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == probe.socket
                    && f.record->probe_send_member == SRT_INVALID_SOCK) {
                    promoted_while_blocked = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {10});
        }
        // Now ACK probe so the blocked send completes cleanly and exits.
        f.ack(probe, 114U);
        blocked_sender.join();

        REQUIRE(promoted_while_blocked);
        REQUIRE(send_finished.load(std::memory_order_acquire));
        REQUIRE_EQ(send_rc.load(std::memory_order_acquire), 17);
        REQUIRE(peer_auth_test::backup_recheck_busy_rearm_count.load(
                    std::memory_order_relaxed)
            > busy_before);
    }

    // Sub-case (b): active path (higher weight) is blackholed while a blocking
    // srt_sendmsg2() holds group->send_mutex with NO active probe. The busy
    // response-deadline wakeup must re-arm and wake the blocked sender so
    // failover starts and promotes the standby within a bounded time without
    // any new application sends.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, true};
        const int blocking_timeout_ms = 3'000;
        REQUIRE_EQ(srt_setsockflag(f.group, SRTO_SNDTIMEO, &blocking_timeout_ms,
                       sizeof(blocking_timeout_ms)),
            0);
        auto& active = f.attach_member(100U, 20, true, 70, 70, 8);
        auto& standby = f.attach_member(100U, 10, true, 70, 70, 8);
        // Fill active's 8-packet send buffer while blackholing active (zero
        // ACKs). Lower-weight standby stays idle with no probe.
        for (int i = 0; i < 8; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
        }

        const std::uint64_t resp_busy_before =
            peer_auth_test::backup_recheck_response_busy_rearm_count.load(
                std::memory_order_relaxed);
        std::atomic<int> send_rc {0};
        std::atomic_bool send_finished {false};
        std::thread blocked_sender([&] {
            // Replay of the 8 unconfirmed packets fills standby's 8-packet
            // buffer, so this 9th message blocks inside wait_for_group_send()
            // holding send_mutex with no active probe.
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            constexpr char msg[] = "blocked-noprobe";
            send_rc.store(srt_sendmsg2(f.group, msg,
                              static_cast<int>(sizeof(msg) - 1U), &ctrl),
                std::memory_order_release);
            send_finished.store(true, std::memory_order_release);
        });

        // Wait for the busy response-deadline wakeup to fire while blocked and
        // start failover onto standby (probe_send_member == standby.socket)
        // before acknowledging standby's replayed packets.
        const auto started = std::chrono::steady_clock::now();
        bool failover_started_while_blocked = false;
        while (std::chrono::steady_clock::now() - started
            < std::chrono::seconds {2}) {
            bool is_probe = false;
            {
                std::lock_guard lock(f.record->mutex);
                is_probe = f.record->probe_send_member == standby.socket;
            }
            if (is_probe
                && standby.runtime->sender_buffer_status().packets == 8U) {
                failover_started_while_blocked = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        // Acknowledge standby's replayed 8 packets so the blocked send queues
        // message #9 on standby and completes without any new application send.
        f.ack(standby, 108U);
        blocked_sender.join();

        REQUIRE(failover_started_while_blocked);
        REQUIRE(send_finished.load(std::memory_order_acquire));
        REQUIRE_EQ(send_rc.load(std::memory_order_acquire), 15);
        REQUIRE(peer_auth_test::backup_recheck_response_busy_rearm_count.load(
                    std::memory_order_relaxed)
            > resp_busy_before);

        // Acknowledge message #9 on standby and keep standby fresh with zero
        // new application sends; standby must promote to active within 2 s.
        // Once promoted, higher-weight blackholed `active` may legitimately be
        // selected as a failback probe (which cannot qualify while blackholed).
        f.ack(standby, 109U);
        bool promoted = false;
        const auto promote_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        while (std::chrono::steady_clock::now() < promote_deadline) {
            f.keepalive(standby);
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == standby.socket
                    && f.record->probe_send_member != standby.socket) {
                    promoted = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {10});
        }
        REQUIRE(promoted);
    }
}

TEST(
    m2_gate1_backup_recheck_scheduler_and_executor_full_retries_promote_idle_probe)
{
    struct Refusals {
        unsigned scheduler;
        unsigned executor;
    };
    // Exercise scheduler saturation alone (service-deadline fallback), executor
    // saturation alone (single-flight coalesced fallback), and simultaneous
    // saturation on both queues.
    for (const auto refusals :
        {Refusals {1, 0}, Refusals {0, 1}, Refusals {1, 1}}) {
        // Match the contention test's window. A refresh at ~450 ms leaves
        // 550 ms for a delayed wakeup and ~450 ms of control freshness
        // after probe expiry, without any post-deadline keepalive.
        constexpr std::int32_t probe_timeout_ms = 1'000;
        constexpr auto pre_deadline_margin = std::chrono::milliseconds {550};
        GroupBoundBackupFixture f {100U, 60, 64U, true};
        auto& active = f.attach_member(100U, 10, true, 2'000, 2'000);
        f.send_one();
        f.ack(active, 101U);
        auto& probe =
            f.attach_member(100U, 20, true, probe_timeout_ms, probe_timeout_ms);

        const std::uint64_t retries_before =
            peer_auth_test::backup_recheck_full_retry_count.load(
                std::memory_order_relaxed);
        peer_auth_test::ScopedBackupRecheckFullInjection inject(
            refusals.scheduler, refusals.executor);

        // Start the probe (arming probe_deadline at 1,000 ms, ahead of active's
        // 2,000 ms response_deadline), cleanly ACK both paths, then stop DATA
        // completely. Refresh once before the deadline. Repeated KEEPALIVEs
        // after expiry could accidentally rescue a lost scheduler wakeup.
        const auto probe_started = std::chrono::steady_clock::now();
        f.send_one();
        f.ack(active, 102U);
        f.ack(probe, 102U);

        const auto initial_snapshot = ProbeWakeupSnapshot::capture();
        const auto armed = f.armed_probe_deadline(
            probe, probe_timeout_ms, initial_snapshot, probe_started);
        const auto refresh_at = armed.deadline - pre_deadline_margin;
        if (std::chrono::steady_clock::now() < refresh_at) {
            std::this_thread::sleep_until(refresh_at);
        }
        const auto before = ProbeWakeupSnapshot::capture();
        f.keepalive_before_deadline(
            probe, probe_timeout_ms, before, probe_started, false);
        const auto keepalive_at = std::chrono::steady_clock::now();
        bool promoted = false;
        const auto wait_limit = keepalive_at + std::chrono::seconds {3};
        while (std::chrono::steady_clock::now() < wait_limit) {
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == probe.socket
                    && f.record->probe_send_member == SRT_INVALID_SOCK) {
                    promoted = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {10});
        }
        require_probe_wakeup_condition(promoted, "probe not promoted", f.record,
            probe, before, probe_started, keepalive_at, keepalive_at,
            probe_timeout_ms, __FILE__, __LINE__);
        const std::uint64_t retries_after =
            peer_auth_test::backup_recheck_full_retry_count.load(
                std::memory_order_relaxed);
        REQUIRE_EQ(
            peer_auth_test::backup_recheck_inject_scheduler_full.load(), 0U);
        REQUIRE_EQ(
            peer_auth_test::backup_recheck_inject_executor_full.load(), 0U);
        REQUIRE(retries_after
            >= retries_before + refusals.scheduler + refusals.executor);
    }
}

TEST(m2_gate1_zero_data_joiner_sibling_1000_ahead_replays_at_isn_plus_1000)
{
    // Gate 1 r5f §5.2.4 #11: join an idle Backup member at ISN (zero member
    // DATA) while an active sibling advances 1,000 single-packet Live messages
    // ahead (replay_confirmed_sequence = ISN + 1,000) with 50 further
    // unconfirmed messages [ISN + 1,000 .. ISN + 1,049] retained in
    // GroupReplayBuffer. Verify commit syncs the joiner to ISN + 1,000
    // (counted once), sends ACKACK, and on primary loss failover enters
    // begin_at(ISN + 1,000) on the exact message boundary and replays
    // ISN + 1,000 as the first eligible replay packet.
    constexpr std::uint32_t isn = 500U;
    GroupBoundBackupFixture f {isn, 60, 128U, false};
    auto& active = f.attach_member(isn, 20, true);
    for (std::uint32_t i = 0; i < 1'000U; ++i) {
        f.send_one("msg");
        if ((i + 1U) % 50U == 0U) {
            f.ack(active, isn + i + 1U);
            recheck_backup(f.record);
        }
    }
    for (std::uint32_t i = 0; i < 50U; ++i) {
        f.send_one("unconf");
    }
    {
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, isn + 1'000U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 1'000U);
        REQUIRE_EQ(f.record->next_send_sequence, isn + 1'050U);
        REQUIRE_EQ(f.record->replay_history.size(), 50U);
        REQUIRE_EQ(
            f.record->replay_first_sequence, std::optional {isn + 1'000U});
    }

    // Attach idle zero-DATA joiner at ISN (initially uncommitted).
    auto& joiner = f.attach_member(isn, 10, false);
    REQUIRE(!joiner.runtime->caller_committed());
    REQUIRE_EQ(joiner.runtime->sender_buffer_status().packets, 0U);

    // Commit joiner with committed_receive_floor = ISN + 1,000.
    f.ack(joiner, isn + 1'000U);
    REQUIRE(joiner.runtime->caller_committed());
    const auto tracking = joiner.runtime->group_ack_tracking();
    REQUIRE(tracking.authenticated_peer_ack_known);
    REQUIRE_EQ(tracking.authenticated_peer_ack_watermark, 1'000U);
    REQUIRE_EQ(joiner.runtime->response_health().next_send_sequence,
        SequenceNumber {isn + 1'000U});

    // Primary fails; send one new message (ISN + 1,050) to trigger takeover.
    REQUIRE_EQ(srt_close(active.socket), 0);
    f.send_one("after-failover");

    // Joiner's send buffer must start at the exact first eligible replay packet
    // ISN + 1,000 and hold all 50 replayed packets plus the new message (51).
    const auto status = joiner.runtime->sender_buffer_status();
    REQUIRE_EQ(status.packets, 51U);
    const auto first_replayed =
        M2Gate1RuntimeTestAccess::peek_first_sequence(*joiner.runtime);
    REQUIRE(first_replayed.has_value());
    REQUIRE_EQ(*first_replayed, SequenceNumber {isn + 1'000U});
}

TEST(
    m2_gate1_replay_buffer_discard_front_and_append_failure_clear_report_evictions)
{
    // Sub-case (a): GroupReplayBuffer::discard_front() ring-capacity eviction
    // reports exact discarded prefix, advances replay_abandoned_position
    // without touching replay_confirmed_position, and allows clean suffix
    // confirmation afterwards.
    {
        GroupBoundBackupFixture f {200U, 60, 8U, false};
        auto& active = f.attach_member(200U, 20, true);
        for (int i = 0; i < 12; ++i) {
            f.send_one("ring-item");
        }
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_history.size(), 8U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(f.record->replay_abandoned_position, 4U);
            REQUIRE_EQ(f.record->replay_abandoned_before,
                std::optional {SequenceNumber {204U}});
            REQUIRE(!f.record->backup_zero_loss_failover_covered());
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 4U);
            REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 4U);
            REQUIRE_EQ(f.record->last_discarded_range_start, 3U);
            REQUIRE_EQ(f.record->last_discarded_range_end, 4U);
            REQUIRE_EQ(f.record->replay_first_sequence, std::optional {204U});
        }
        // Clean suffix ACK through 212 resumes replay_confirmed_position cleanly
        // without erasing or double-counting the 4 discarded packets.
        f.ack(active, 212U);
        recheck_backup(f.record);
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_confirmed_position, 12U);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 212U);
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 4U);
            REQUIRE_EQ(f.record->replay_history.size(), 0U);
        }
    }

    // Sub-case (b): GroupReplayBuffer::append() failure triggers clear() and
    // reports the entire unconfirmed prefix + newly sent message as discarded.
    {
        GroupBoundBackupFixture f {300U, 60, 8U, false};
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            // Tight byte capacity (64 B): three 16 B messages fit (48 B),
            // fourth 96 B message exceeds byte_capacity and fails append(),
            // invoking replay_history.clear().
            f.record->replay_history =
                robotweax::srt::compat::GroupReplayBuffer {64U, 8U};
        }
        auto& active = f.attach_member(300U, 20, true);
        (void)active;
        for (int i = 0; i < 3; ++i) {
            f.send_one("0123456789abcdef");
        }
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_history.size(), 3U);
            REQUIRE_EQ(f.record->replay_history.buffered_bytes(), 48U);
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        }
        const std::string oversized(96U, 'x');
        f.send_one(oversized.c_str());
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_history.size(), 0U);
            REQUIRE_EQ(f.record->replay_history.buffered_bytes(), 0U);
            REQUIRE(!f.record->replay_first_sequence.has_value());
            REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(f.record->replay_abandoned_position, 4U);
            REQUIRE_EQ(f.record->replay_abandoned_before,
                std::optional {SequenceNumber {304U}});
            REQUIRE(!f.record->backup_zero_loss_failover_covered());
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 4U);
            REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 1U);
            REQUIRE_EQ(f.record->last_discarded_range_start, 0U);
            REQUIRE_EQ(f.record->last_discarded_range_end, 4U);
        }
    }
}

TEST(m2_gate1_lone_active_drop_measures_ring_occupancy_without_false_retirement)
{
    GroupBoundBackupFixture f {400U, 60, 64U, false};
    auto& active = f.attach_member(400U, 10, true);
    constexpr const char payload[] = "ring-occupancy-16";
    constexpr std::size_t payload_len = sizeof(payload) - 1U;
    for (int i = 0; i < 20; ++i) {
        f.send_one(payload);
    }
    {
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_history.size(), 20U);
        REQUIRE_EQ(
            f.record->replay_history.buffered_bytes(), 20U * payload_len);
    }

    // Lone active locally drops [400, 410) and receives authenticated Full
    // ACK(410) across its own DROPREQ; ring occupancy must stay at all 20
    // packets (20 * payload_len bytes) with zero false retirement or discard.
    M2Gate1RuntimeTestAccess::submit_group_data(
        *active.runtime, SequenceNumber {410U});
    M2Gate1RuntimeTestAccess::expire_submitted_prefix(
        *active.runtime, 1'000U, 500U);
    f.ack(active, 410U);
    recheck_backup(f.record);
    {
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        REQUIRE_EQ(f.record->replay_history.size(), 20U);
        REQUIRE_EQ(
            f.record->replay_history.buffered_bytes(), 20U * payload_len);
    }

    // Attach a committed rescue standby, close lone active, and send one new
    // message so rescue replays all 20 retained packets plus the new message.
    auto& rescue = f.attach_member(400U, 20, true);
    REQUIRE_EQ(srt_close(active.socket), 0);
    f.send_one(payload);
    {
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_history.size(), 21U);
        REQUIRE_EQ(
            f.record->replay_history.buffered_bytes(), 21U * payload_len);
    }

    // Clean covering rescue ACK retires [400, 410) cleanly and lowers ring
    // occupancy to exactly 11 packets; full ACK(421) drains occupancy to 0.
    f.ack(rescue, 410U);
    recheck_backup(f.record);
    {
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_confirmed_position, 10U);
        REQUIRE_EQ(f.record->replay_history.size(), 11U);
        REQUIRE_EQ(
            f.record->replay_history.buffered_bytes(), 11U * payload_len);
    }
    f.ack(rescue, 421U);
    recheck_backup(f.record);
    {
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_confirmed_position, 21U);
        REQUIRE_EQ(f.record->replay_history.size(), 0U);
        REQUIRE_EQ(f.record->replay_history.buffered_bytes(), 0U);
    }
}

TEST(
    m2_gate1_gcm_misroute_counts_failed_open_without_tearing_down_member_during_rotation)
{
    ScopedMinimumRefreshRateOverride refresh_override {16U};
    ScopedMaximumGcmFailedOpensOverride limit_override {5U};

    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;
    cfg.refresh_rate_packets = 16U;
    cfg.preannouncement_packets = 4U;

    CryptoSession sender {cfg};
    CryptoSession foreign {cfg};
    CryptoSession foreign_rx {cfg};
    CryptoSession receiver {cfg};

    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(foreign.start_initiator(), Error::none);
    REQUIRE_EQ(
        foreign_rx.accept_key_material(foreign.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(foreign.acknowledge_key_material(
                   foreign_rx.key_material_response(), false),
        Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);

    auto make_hdr = [](std::uint32_t seq, EncryptionKey key) {
        return DataHeader {
            .sequence = SequenceNumber {seq},
            .message_number = seq,
            .boundary = MessageBoundary::solo,
            .in_order = true,
            .encryption_key = key,
            .retransmitted = false,
            .timestamp = PacketTimestamp {1'000U + seq},
            .destination_socket_id = 77U,
        };
    };

    const std::array<std::byte, 8> plain_g1 {std::byte {1}, std::byte {2},
        std::byte {3}, std::byte {4}, std::byte {5}, std::byte {6},
        std::byte {7}, std::byte {8}};
    const std::array<std::byte, 8> plain_g3 {std::byte {9}, std::byte {10},
        std::byte {11}, std::byte {12}, std::byte {13}, std::byte {14},
        std::byte {15}, std::byte {16}};

    std::array<std::byte, 8> ct_g1 {}, ct_g3 {}, ct_foreign {}, scratch_ct {};
    std::array<std::byte, 16> tag_g1 {}, tag_g3 {}, tag_foreign {},
        scratch_tag {};
    EncryptionKey used_key = EncryptionKey::none;

    // Seal delayed packet under generation 1 (even key E1).
    REQUIRE_EQ(sender.prepare_data_packet(1U), Error::none);
    auto hdr_g1 = make_hdr(1U, sender.active_sender_key());
    REQUIRE_EQ(
        sender.seal(hdr_g1, plain_g1, ct_g1, tag_g1, used_key), Error::none);
    REQUIRE_EQ(used_key, EncryptionKey::even);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);

    // Rotate sender through E1 -> O1 -> E2 (exchanging KMREQ/KMRSP with
    // receiver) so receiver holds current E2 alongside retained history E1.
    for (std::uint32_t seq = 2U; seq <= 34U; ++seq) {
        REQUIRE_EQ(sender.prepare_data_packet(seq), Error::none);
        if (!sender.pending_key_material().empty()) {
            REQUIRE_EQ(receiver.accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
        auto hdr = make_hdr(seq, sender.active_sender_key());
        REQUIRE_EQ(
            sender.seal(hdr, plain_g1, scratch_ct, scratch_tag, used_key),
            Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        if (!sender.pending_key_material().empty()) {
            REQUIRE_EQ(receiver.accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
    }
    REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::even);

    // Seal current-generation packet under E2.
    REQUIRE_EQ(sender.prepare_data_packet(35U), Error::none);
    auto hdr_g3 = make_hdr(35U, sender.active_sender_key());
    REQUIRE_EQ(
        sender.seal(hdr_g3, plain_g3, ct_g3, tag_g3, used_key), Error::none);
    REQUIRE_EQ(used_key, EncryptionKey::even);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);

    // Seal unrelated foreign packet with the same even key flag.
    REQUIRE_EQ(foreign.prepare_data_packet(20U), Error::none);
    auto hdr_foreign = make_hdr(20U, foreign.active_sender_key());
    REQUIRE_EQ(
        foreign.seal(hdr_foreign, plain_g3, ct_foreign, tag_foreign, used_key),
        Error::none);
    REQUIRE_EQ(used_key, EncryptionKey::even);

    // 1. Delayed gen-1 packet arrives while gen-2 (E2) is current: receiver
    //    tries current E2 first (recording 1 failed open on E2), then verifies
    //    via retained history slot E1 without tearing down the member.
    std::array<std::byte, 8> opened {};
    CryptoSession::PendingReceivePosition pending {};
    REQUIRE_EQ(
        receiver.open(hdr_g1, ct_g1, tag_g1, opened, pending), Error::none);
    REQUIRE_EQ(opened, plain_g1);
    receiver.commit_receive_position(pending);
    REQUIRE(!receiver.receive_key_exhausted());
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 1U);

    // 2. Two genuine misrouted foreign packets (still below per-key cap of 5)
    //    fail authentication and increment failed_gcm_opens without tearing
    //    down the member.
    for (int i = 0; i < 2; ++i) {
        CryptoSession::PendingReceivePosition bad_pending {};
        REQUIRE_EQ(receiver.open(hdr_foreign, ct_foreign, tag_foreign, opened,
                       bad_pending),
            Error::authentication_failure);
        REQUIRE(!receiver.receive_key_exhausted());
    }
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 3U);

    // 3. Current-generation legitimate packet still decrypts cleanly while
    //    failed opens stay below the per-key cap.
    CryptoSession::PendingReceivePosition ok_pending {};
    REQUIRE_EQ(
        receiver.open(hdr_g3, ct_g3, tag_g3, opened, ok_pending), Error::none);
    REQUIRE_EQ(opened, plain_g3);
    receiver.commit_receive_position(ok_pending);
    REQUIRE(!receiver.receive_key_exhausted());
}

TEST(m2_gate1_backup_recheck_delay_probe_toctou_arms_wakeup)
{
    struct ClockSkewTarget {
        std::atomic<std::uint64_t>* clock_us = nullptr;
        std::uint64_t target_us = 0;
        std::atomic<bool> invoked {false};
    };
    const auto advance_clock = [](void* context) noexcept {
        auto& skew = *static_cast<ClockSkewTarget*>(context);
        skew.clock_us->store(skew.target_us, std::memory_order_release);
        skew.invoked.store(true, std::memory_order_release);
    };

    constexpr std::int32_t timeout_ms = 4'000;
    constexpr std::uint64_t probe_deadline_us = 4'001'000U;

    // Sub-case (a): recheck_backup_group_impl() sees probe_now = deadline - 1us
    // (!elapsed), then the clock crosses to deadline + 1us before
    // backup_recheck_delay(). The 1 ms recovery wakeup must arm and promote
    // the probe well before the 4 s initial timer could fire.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, timeout_ms, timeout_ms);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, timeout_ms, timeout_ms);
        f.send_one();
        f.ack(active, 102U);
        f.ack(probe, 102U);

        f.clock_us.store(500'000U, std::memory_order_release);
        f.keepalive(probe);
        f.clock_us.store(probe_deadline_us - 1U, std::memory_order_release);
        std::uint64_t rev_before = 0;
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
            rev_before = f.record->send_authority_revision;
            f.record->backup_probe_recheck_scheduled = false;
        }

        const std::uint64_t armed_before =
            peer_auth_test::backup_recheck_probe_armed_count.load(
                std::memory_order_relaxed);
        ClockSkewTarget skew {&f.clock_us, probe_deadline_us + 1U};
        {
            peer_auth_test::ScopedBackupRecheckBeforeDelayHook hook(
                advance_clock, &skew);
            recheck_backup(f.record);
        }
        REQUIRE(skew.invoked.load(std::memory_order_acquire));
        REQUIRE(peer_auth_test::backup_recheck_probe_armed_count.load(
                    std::memory_order_relaxed)
            > armed_before);

        const auto wait_limit =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        bool promoted = false;
        while (std::chrono::steady_clock::now() < wait_limit) {
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == probe.socket) {
                    promoted = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {2});
        }
        REQUIRE(promoted);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
        REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
    }

    // Sub-case (b): same clock-crossing skew on the send_group_message path.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, timeout_ms, timeout_ms);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, timeout_ms, timeout_ms);
        f.send_one();
        f.ack(active, 102U);
        f.ack(probe, 102U);

        f.clock_us.store(500'000U, std::memory_order_release);
        f.keepalive(probe);
        f.clock_us.store(probe_deadline_us - 1U, std::memory_order_release);
        {
            std::lock_guard lock(f.record->mutex);
            f.record->backup_probe_recheck_scheduled = false;
        }

        const std::uint64_t armed_before =
            peer_auth_test::backup_recheck_probe_armed_count.load(
                std::memory_order_relaxed);
        ClockSkewTarget skew {&f.clock_us, probe_deadline_us + 1U};
        {
            peer_auth_test::ScopedBackupRecheckBeforeDelayHook hook(
                advance_clock, &skew);
            f.send_one();
        }
        REQUIRE(skew.invoked.load(std::memory_order_acquire));
        REQUIRE(peer_auth_test::backup_recheck_probe_armed_count.load(
                    std::memory_order_relaxed)
            > armed_before);

        const auto wait_limit =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        bool promoted = false;
        while (std::chrono::steady_clock::now() < wait_limit) {
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == probe.socket) {
                    promoted = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {2});
        }
        REQUIRE(promoted);
    }

    // Sub-case (c): no-spin negative check. Once order_backup_members() has
    // observed elapsed == true on a stale probe (authenticated_fresh == false),
    // backup_recheck_delay() must return 0 and arm no retry.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, timeout_ms, timeout_ms);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, timeout_ms, timeout_ms);
        f.send_one();
        f.ack(active, 102U);
        f.ack(probe, 102U);

        f.clock_us.store(12'000'000U, std::memory_order_release);
        {
            std::lock_guard lock(f.record->mutex);
            f.record->backup_probe_recheck_scheduled = false;
        }
        const std::uint64_t armed_before =
            peer_auth_test::backup_recheck_probe_armed_count.load(
                std::memory_order_relaxed);
        recheck_backup(f.record);
        REQUIRE_EQ(peer_auth_test::backup_recheck_probe_armed_count.load(
                       std::memory_order_relaxed),
            armed_before);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        REQUIRE(!f.record->backup_probe_recheck_scheduled);
    }
}

TEST(m2_gate1_backup_recheck_delay_response_toctou_arms_wakeup)
{
    struct ClockSkewTarget {
        std::atomic<std::uint64_t>* clock_us = nullptr;
        std::uint64_t target_us = 0;
        std::atomic<bool> invoked {false};
    };
    const auto advance_clock = [](void* context) noexcept {
        auto& skew = *static_cast<ClockSkewTarget*>(context);
        skew.clock_us->store(skew.target_us, std::memory_order_release);
        skew.invoked.store(true, std::memory_order_release);
    };

    constexpr std::int32_t timeout_ms = 4'000;
    constexpr std::uint64_t response_deadline_us = 4'001'000U;

    // Sub-case (a): order_backup_members() sees active responsive at
    // deadline - 1us, then the clock crosses to deadline + 1us before
    // backup_recheck_delay(). The 1 ms recovery wakeup must arm and start the
    // fallback probe on standby well before the 4 s initial timer could fire.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 20, true, timeout_ms, timeout_ms);
        auto& standby = f.attach_member(100U, 10, true, timeout_ms, timeout_ms);
        f.send_one();

        f.clock_us.store(response_deadline_us - 1U, std::memory_order_release);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
            f.record->backup_recheck_scheduled = false;
        }

        const std::uint64_t armed_before =
            peer_auth_test::backup_recheck_response_armed_count.load(
                std::memory_order_relaxed);
        ClockSkewTarget skew {&f.clock_us, response_deadline_us + 1U};
        {
            peer_auth_test::ScopedBackupRecheckBeforeDelayHook hook(
                advance_clock, &skew);
            recheck_backup(f.record);
        }
        REQUIRE(skew.invoked.load(std::memory_order_acquire));
        REQUIRE(peer_auth_test::backup_recheck_response_armed_count.load(
                    std::memory_order_relaxed)
            > armed_before);

        const auto wait_limit =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        bool probe_started = false;
        while (std::chrono::steady_clock::now() < wait_limit) {
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->probe_send_member == standby.socket) {
                    probe_started = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {2});
        }
        REQUIRE(probe_started);
    }

    // Sub-case (b): exact-equality boundary (now == response_deadline) with
    // zero skew. backup_member_responsive() uses <= (responsive == true), so
    // backup_recheck_delay() must still arm a 1 ms recheck rather than 0.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 20, true, timeout_ms, timeout_ms);
        (void)f.attach_member(100U, 10, true, timeout_ms, timeout_ms);
        f.send_one();

        f.clock_us.store(response_deadline_us, std::memory_order_release);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
            f.record->backup_recheck_scheduled = false;
        }
        const std::uint64_t armed_before =
            peer_auth_test::backup_recheck_response_armed_count.load(
                std::memory_order_relaxed);
        recheck_backup(f.record);
        REQUIRE(peer_auth_test::backup_recheck_response_armed_count.load(
                    std::memory_order_relaxed)
            > armed_before);
    }

    // Sub-case (c): no-spin negative check. Once order_backup_members() has
    // observed responsive == false and acted on it, backup_recheck_delay() must
    // return 0 for response_delay and arm no further response recheck.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 20, true, timeout_ms, timeout_ms);
        auto& standby = f.attach_member(100U, 10, true, timeout_ms, timeout_ms);
        f.send_one();

        f.clock_us.store(response_deadline_us + 1U, std::memory_order_release);
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, standby.socket);
            f.record->backup_recheck_scheduled = false;
        }
        const std::uint64_t armed_before =
            peer_auth_test::backup_recheck_response_armed_count.load(
                std::memory_order_relaxed);
        recheck_backup(f.record);
        REQUIRE_EQ(peer_auth_test::backup_recheck_response_armed_count.load(
                       std::memory_order_relaxed),
            armed_before);
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->backup_recheck_scheduled);
    }
}

TEST(m2_gate1_m1_pruned_probe_dropreq_ack_cannot_promote_until_genuine_delivery)
{
    // Part A: ReliabilitySession unit check for monotonic group_ack_prune_floor_.
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {100U};
        cfg.peer_initial_sequence = SequenceNumber {100U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();

        // Sender drops [0, 10), then sibling confirms [0, 10) and prunes < 10.
        session.record_sender_dropped_range(0U, 10U);
        session.prune_group_ack_tracking_before(10U);
        REQUIRE(session.sender_dropped_ranges().empty());

        // Delayed DROPREQ-driven ACK(10) MUST NOT credit [0, 10) as clean.
        session.record_authenticated_peer_ack(10U);
        REQUIRE(session.authenticated_peer_ack_known());
        REQUIRE_EQ(session.authenticated_peer_ack_watermark(), 10U);
        REQUIRE(session.clean_ack_ranges().empty());

        // Late drop partially below prune floor clamps cleanly to [10, 12).
        session.record_sender_dropped_range(2U, 12U);
        REQUIRE_EQ(session.sender_dropped_ranges().size(), 1U);
        REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].start, 10U);
        REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].end, 12U);

        // Genuine delivery up to 15 credits only [12, 15).
        session.record_authenticated_peer_ack(15U);
        REQUIRE_EQ(session.clean_ack_ranges().size(), 1U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].start, 12U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].end, 15U);
    }

    // Part B: End-to-end Backup probe scenario (Gate 1 §5.2.4 #8(ii)).
    GroupBoundBackupFixture f {100U, 60, 64U, false};
    auto& active = f.attach_member(100U, 10, true, 60, 60);
    f.send_one(); // active establishes authority at 100
    auto& probe = f.attach_member(100U, 20, true, 60, 60);
    for (int i = 1; i < 20; ++i) {
        f.send_one();
    }
    // Deliver initial authenticated commit ACK(100) so probe has known watermark 0.
    f.ack(probe, 100U);
    recheck_backup(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        REQUIRE(!f.record->probe_clean_ack_observed);
    }

    // Probe locally TTL-drops [100, 110) before its DROPREQ-driven ACK arrives.
    M2Gate1RuntimeTestAccess::submit_group_data(
        *probe.runtime, SequenceNumber {110U});
    M2Gate1RuntimeTestAccess::expire_submitted_prefix(
        *probe.runtime, 1'000U, 500U);

    // Active cleanly confirms [100, 110). Because active confirmed [0, 10) and
    // probe recorded [0, 10) as dropped, shared replay advances to 10 and
    // prunes probe's tracking below 10.
    f.ack(active, 110U);
    recheck_backup(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_confirmed_position, 10U);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 110U);
        REQUIRE(!f.record->probe_clean_ack_observed);
    }

    // Delayed DROPREQ-driven authenticated Full ACK(110) now arrives on probe.
    // Even though probe's sender_dropped_ranges_ was pruned below 10, the
    // monotonic prune floor MUST prevent crediting [0, 10) as clean or latching
    // probe_clean_ack_observed.
    f.ack(probe, 110U);
    f.clock_us.store(120'000U, std::memory_order_release);
    f.keepalive(probe);
    recheck_backup(f.record);
    {
        const auto tracking = probe.runtime->group_ack_tracking();
        REQUIRE_EQ(tracking.authenticated_peer_ack_watermark, 10U);
        REQUIRE(tracking.clean_ack_ranges.empty());
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->probe_clean_ack_observed);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
    }

    // Once probe genuinely delivers [110, 115) and receives clean Full ACK(115),
    // clean_ack_ranges records [10, 15) and probe promotes cleanly.
    f.ack(probe, 115U);
    f.clock_us.store(200'000U, std::memory_order_release);
    f.keepalive(probe);
    recheck_backup(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, probe.socket);
        REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
    }
}

TEST(m2_gate1_m2_l10_replay_status_option_and_abandonment_log_events)
{
    // Part A: Option validation on standalone sockets, non-Backup groups,
    // read-only setsockopt, and short output buffers.
    {
        const SRTSOCKET sock = srt_create_socket();
        const SRTSOCKET bcast = srt_create_group(SRT_GTYPE_BROADCAST);
        const SRTSOCKET mcast = srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST);
        const SRTSOCKET backup = srt_create_group(SRT_GTYPE_BACKUP);
        REQUIRE(sock != SRT_INVALID_SOCK);
        REQUIRE(bcast != SRT_INVALID_SOCK);
        REQUIRE(mcast != SRT_INVALID_SOCK);
        REQUIRE(backup != SRT_INVALID_SOCK);

        ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 st {};
        int len = static_cast<int>(sizeof(st));
        for (const SRTSOCKET bad : {sock, bcast, mcast}) {
            len = static_cast<int>(sizeof(st));
            REQUIRE_EQ(srt_getsockflag(
                           bad, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &len),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        }
        REQUIRE_EQ(srt_setsockflag(backup, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS,
                       &st, static_cast<int>(sizeof(st))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

        int short_len = static_cast<int>(sizeof(st)) - 1;
        REQUIRE_EQ(srt_getsockflag(backup, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS,
                       &st, &short_len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        len = static_cast<int>(sizeof(st));
        REQUIRE_EQ(srt_getsockflag(
                       backup, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &len),
            0);
        REQUIRE_EQ(len, static_cast<int>(sizeof(st)));
        REQUIRE_EQ(st.struct_size, static_cast<std::uint32_t>(sizeof(st)));
        REQUIRE_EQ(st.abi_version,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_VERSION));
        REQUIRE_EQ(st.zero_loss_failover_covered, 1U);
        REQUIRE_EQ(st.last_discard_reason,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_NONE));
        REQUIRE_EQ(st.replay_copies_discarded_packets, 0U);
        REQUIRE_EQ(st.replay_copies_discarded_ranges, 0U);

        REQUIRE_EQ(srt_close(sock), 0);
        REQUIRE_EQ(srt_close(bcast), 0);
        REQUIRE_EQ(srt_close(mcast), 0);
        REQUIRE_EQ(srt_close(backup), 0);
    }

    struct LogCapture {
        std::mutex mutex;
        std::condition_variable cv;
        std::atomic<SRTSOCKET> query_group {SRT_INVALID_SOCK};
        std::vector<std::string> messages;
        std::vector<ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1> queried_statuses;
        std::atomic<bool> query_ok {true};
    };
    struct LogHandlerGuard {
        LogCapture* capture = nullptr;
        explicit LogHandlerGuard(LogCapture* c)
            : capture(c)
        {
            srt_setloghandler(capture,
                [](void* opaque, int, const char*, int, const char*,
                    const char* message) {
                    auto* cap = static_cast<LogCapture*>(opaque);
                    if (message == nullptr) {
                        return;
                    }
                    const std::string_view sv {message};
                    if (sv.find("replay copies discarded, delivery unknown")
                        == std::string_view::npos) {
                        return;
                    }
                    // Query SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS directly from
                    // inside the log handler to prove send_mutex and
                    // group->mutex are unlocked before logging.
                    ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 snap {};
                    int len = static_cast<int>(sizeof(snap));
                    const SRTSOCKET target =
                        cap->query_group.load(std::memory_order_acquire);
                    const bool ok = target != SRT_INVALID_SOCK
                        && srt_getsockflag(target,
                               SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &snap, &len)
                            == 0;
                    if (!ok) {
                        cap->query_ok.store(false, std::memory_order_release);
                    }
                    {
                        std::lock_guard lock(cap->mutex);
                        cap->messages.emplace_back(sv);
                        if (ok) {
                            cap->queried_statuses.push_back(snap);
                        }
                    }
                    cap->cv.notify_all();
                });
        }
        ~LogHandlerGuard()
        {
            srt_setloghandler(nullptr, nullptr);
        }
    };

    auto read_status = [](SRTSOCKET group) {
        ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 st {};
        int len = static_cast<int>(sizeof(st));
        REQUIRE_EQ(srt_getsockflag(
                       group, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &len),
            0);
        REQUIRE_EQ(len, static_cast<int>(sizeof(st)));
        REQUIRE_EQ(st.struct_size, static_cast<std::uint32_t>(sizeof(st)));
        REQUIRE_EQ(st.abi_version,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_VERSION));
        return st;
    };

    // Part B: Ring-capacity eviction (RING_EVICTION) + log event + 0 -> 1 recovery.
    {
        LogCapture cap;
        LogHandlerGuard guard {&cap};
        GroupBoundBackupFixture f {100U, 60, 10U, false};
        cap.query_group.store(f.group, std::memory_order_release);
        auto& active = f.attach_member(100U, 20, true);
        for (int i = 0; i < 15; ++i) {
            f.send_one();
        }
        REQUIRE(cap.query_ok.load(std::memory_order_acquire));
        {
            // Five evictions in a row are one episode: the warning is
            // limited to one per second, the counters below count all five.
            std::lock_guard lock(cap.mutex);
            REQUIRE_EQ(cap.messages.size(), 1U);
            REQUIRE_EQ(cap.queried_statuses.size(), 1U);
            for (const auto& m : cap.messages) {
                REQUIRE(m.find("reason=ring_eviction") != std::string::npos);
            }
            REQUIRE_EQ(
                cap.queried_statuses.back().zero_loss_failover_covered, 0U);
        }
        auto st = read_status(f.group);
        REQUIRE_EQ(st.zero_loss_failover_covered, 0U);
        REQUIRE_EQ(st.last_discard_reason,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION));
        REQUIRE_EQ(st.replay_confirmed_position, 0U);
        REQUIRE_EQ(st.replay_abandoned_position, 5U);
        REQUIRE_EQ(st.replay_copies_discarded_packets, 5U);
        REQUIRE_EQ(st.replay_copies_discarded_ranges, 5U);
        REQUIRE_EQ(st.last_discarded_range_start, 4U);
        REQUIRE_EQ(st.last_discarded_range_end, 5U);

        // Subsequent clean ACK advances confirmed past abandoned -> recovers 1.
        f.ack(active, 115U);
        recheck_backup(f.record);
        st = read_status(f.group);
        REQUIRE_EQ(st.zero_loss_failover_covered, 1U);
        REQUIRE_EQ(st.replay_confirmed_position, 15U);
        REQUIRE_EQ(st.replay_abandoned_position, 5U);
        REQUIRE_EQ(st.replay_copies_discarded_packets, 5U);
        REQUIRE_EQ(st.last_discard_reason,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION));
    }

    // Part C: Sole-survivor ahead joiner (SOLE_SURVIVOR_AHEAD) + log event.
    {
        LogCapture cap;
        LogHandlerGuard guard {&cap};
        GroupBoundBackupFixture f {200U, 60, 64U, false};
        cap.query_group.store(f.group, std::memory_order_release);
        auto& first = f.attach_member(200U, 20, true);
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        auto& joiner = f.attach_member(210U, 10, true);
        REQUIRE_EQ(srt_close(first.socket), 0);
        f.send_one();
        recheck_backup(f.record);
        // P2-L12: before the sole surviving ahead-joiner confirms delivery
        // with an authenticated ACK, [0, 10) is NOT prematurely discarded.
        {
            const auto st_before = read_status(f.group);
            REQUIRE_EQ(st_before.replay_abandoned_position, 0U);
            REQUIRE_EQ(st_before.replay_copies_discarded_ranges, 0U);
        }
        // Authenticated ACK past join_pos authorizes SOLE_SURVIVOR_AHEAD
        // abandonment of [0, 10) and confirms packet 210 (position 11).
        f.ack(joiner, 211U);
        recheck_backup(f.record);

        {
            std::unique_lock lock(cap.mutex);
            REQUIRE(cap.cv.wait_for(lock, std::chrono::seconds(5), [&] {
                return !cap.messages.empty();
            }));
            REQUIRE_EQ(cap.messages.size(), 1U);
            REQUIRE(cap.messages[0].find("reason=sole_survivor_ahead")
                != std::string::npos);
            REQUIRE_EQ(cap.queried_statuses.size(), 1U);
            REQUIRE_EQ(cap.queried_statuses[0].replay_abandoned_position, 10U);
        }
        REQUIRE(cap.query_ok.load(std::memory_order_acquire));
        // Confirm a subsequent recheck never emits a duplicate warning for the
        // already-abandoned range.
        recheck_backup(f.record);
        {
            std::lock_guard lock(cap.mutex);
            REQUIRE_EQ(cap.messages.size(), 1U);
        }
        auto st = read_status(f.group);
        REQUIRE_EQ(st.zero_loss_failover_covered, 1U);
        REQUIRE_EQ(st.last_discard_reason,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_SOLE_SURVIVOR_AHEAD));
        REQUIRE_EQ(st.replay_abandoned_position, 10U);
        REQUIRE_EQ(st.replay_copies_discarded_packets, 10U);
        REQUIRE_EQ(st.replay_copies_discarded_ranges, 1U);
        REQUIRE_EQ(st.last_discarded_range_start, 0U);
        REQUIRE_EQ(st.last_discarded_range_end, 10U);
        REQUIRE_EQ(st.replay_confirmed_position, 11U);
    }

    // Part D: Replay storage failure (L-10: STORAGE_FAILURE) + log event.
    {
        LogCapture cap;
        LogHandlerGuard guard {&cap};
        GroupBoundBackupFixture f {300U, 60, 8U, false};
        cap.query_group.store(f.group, std::memory_order_release);
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            f.record->replay_history =
                robotweax::srt::compat::GroupReplayBuffer {64U, 8U};
        }
        auto& active = f.attach_member(300U, 20, true);
        for (int i = 0; i < 3; ++i) {
            f.send_one("0123456789abcdef");
        }
        const std::string oversized(96U, 'x');
        f.send_one(oversized.c_str());

        REQUIRE(cap.query_ok.load(std::memory_order_acquire));
        {
            std::lock_guard lock(cap.mutex);
            REQUIRE_EQ(cap.messages.size(), 1U);
            REQUIRE(cap.messages[0].find("reason=replay_storage_failure")
                != std::string::npos);
            REQUIRE_EQ(cap.queried_statuses.size(), 1U);
            REQUIRE_EQ(cap.queried_statuses[0].zero_loss_failover_covered, 0U);
        }
        auto st = read_status(f.group);
        REQUIRE_EQ(st.zero_loss_failover_covered, 0U);
        REQUIRE_EQ(st.last_discard_reason,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_STORAGE_FAILURE));
        REQUIRE_EQ(st.replay_abandoned_position, 4U);
        REQUIRE_EQ(st.replay_copies_discarded_packets, 4U);
        REQUIRE_EQ(st.replay_copies_discarded_ranges, 1U);
        REQUIRE_EQ(st.last_discarded_range_start, 0U);
        REQUIRE_EQ(st.last_discarded_range_end, 4U);

        // A subsequent clean message + ACK advances replay_confirmed_position
        // past the abandoned prefix (4) and restores zero_loss_failover_covered.
        f.send_one("0123456789abcdef");
        f.ack(active, 305U);
        recheck_backup(f.record);
        st = read_status(f.group);
        REQUIRE_EQ(st.zero_loss_failover_covered, 1U);
        REQUIRE_EQ(st.replay_confirmed_position, 5U);
    }
}

TEST(
    m2_gate1_l3_post_commit_unacked_rotation_pauses_sequential_and_terminates_skip)
{
    ScopedMinimumRefreshRateOverride refresh_override {16U};

    auto make_committed_pair = []() {
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;
        cfg.refresh_rate_packets = 16U;
        cfg.preannouncement_packets = 4U;
        cfg.peer_authentication_group_bound = true;

        auto sender = std::make_shared<CryptoSession>(cfg);
        auto receiver = std::make_shared<CryptoSession>(cfg);
        REQUIRE_EQ(sender->start_initiator(), Error::none);
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(sender->anchor_group_bound_pre_ack(0U), Error::none);
        REQUIRE_EQ(sender->complete_group_bound_pre_ack(), Error::none);
        REQUIRE(!sender->pre_ack_deferral_active());
        return std::pair {std::move(sender), std::move(receiver)};
    };

    // Part A: Post-commit unacknowledged rotation keeps the normal Gate 1
    // bounded overrun [R, min(2R, 2^25)) for sequential DATA (skipped == 0),
    // pauses cleanly via ready_to_send_data() == false once the overrun limit
    // is reached without breaking the session, and resumes once KMRSP arrives.
    {
        auto [sender, receiver] = make_committed_pair();
        const auto seal_and_send = [&](std::uint32_t position,
                                       EncryptionKey expected) {
            const std::array<std::byte, 16> plain {};
            std::array<std::byte, 16> cipher {};
            std::array<std::byte, 16> tag {};
            DataHeader hdr {};
            hdr.sequence = SequenceNumber {position};
            hdr.encryption_key = sender->active_sender_key();
            EncryptionKey used = EncryptionKey::none;
            REQUIRE_EQ(
                sender->seal(hdr, plain, cipher, tag, used), Error::none);
            REQUIRE_EQ(used, expected);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
        };
        for (std::uint32_t i = 0; i < 16U; ++i) {
            REQUIRE(sender->ready_to_send_data());
            REQUIRE_EQ(sender->prepare_data_packet(i), Error::none);
            seal_and_send(i, EncryptionKey::even);
        }
        // Rotation announced at packet 12 (16 - 4); no KMRSP delivered yet.
        // Normal post-ACK bounded overrun [R, 2R) stays open for sequential
        // DATA while KMRSP is in flight.
        REQUIRE(!sender->pending_key_material().empty());
        REQUIRE(sender->ready_to_send_data());
        for (std::uint32_t i = 16U; i < 31U; ++i) {
            REQUIRE(sender->ready_to_send_data());
            REQUIRE_EQ(sender->prepare_data_packet(i), Error::none);
            seal_and_send(i, EncryptionKey::even);
        }
        REQUIRE_EQ(sender->packets_on_active_key(), 31U);
        REQUIRE_EQ(sender->refresh_overrun_positions(), 15U);
        REQUIRE(!sender->ready_to_send_data());

        // Sequential prepare_data_packet (skipped == 0) at the 2R pause bound
        // does NOT terminate the session (runtime pauses via
        // ready_to_send_data() == false).
        REQUIRE_EQ(sender->prepare_data_packet(31U), Error::none);
        REQUIRE(!sender->ready_to_send_data());

        // Delivering KMREQ -> KMRSP unblocks rotation and resumes sending.
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE(sender->pending_key_material().empty());
        REQUIRE(sender->ready_to_send_data());
        REQUIRE_EQ(sender->prepare_data_packet(31U), Error::none);
        seal_and_send(31U, EncryptionKey::odd);
        REQUIRE_EQ(sender->active_sender_key(), EncryptionKey::odd);
        REQUIRE_EQ(sender->packets_on_active_key(), 1U);
        REQUIRE_EQ(sender->prepare_data_packet(32U), Error::none);
        seal_and_send(32U, EncryptionKey::odd);
        REQUIRE_EQ(sender->packets_on_active_key(), 2U);
    }

    // Part B: Post-commit sequence skip (skipped > 0) stays allowed within the
    // bounded overrun (< min(2R, 2^25)) and terminates fail-closed without
    // mutating state if it reaches min(2R, 2^25) while rotation is unacked.
    {
        auto [sender, receiver] = make_committed_pair();
        (void)receiver;
        for (std::uint32_t i = 0; i < 13U; ++i) {
            REQUIRE_EQ(sender->prepare_data_packet(i), Error::none);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
        }
        REQUIRE(!sender->pending_key_material().empty());

        // Skip within bounded overrun (12 -> 20, skipped == 7, prospective
        // total 13 + 7 + 1 = 21 < 32) succeeds.
        REQUIRE_EQ(sender->prepare_data_packet(20U), Error::none);
        REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender->packets_on_active_key(), 21U);

        // Skip reaching 2R (20 -> 31, skipped == 10, prospective total
        // 21 + 10 + 1 = 32 >= 32) MUST terminate fail-closed before mutation.
        REQUIRE_EQ(
            sender->prepare_data_packet(31U), Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 21U);
    }

    // Part C: Standby idle skip guard also uses min(2R, 2^25) while rotation
    // is unacknowledged (preserving the [R, 2R) window and failing closed at
    // 2R without mutating state).
    {
        auto [sender, receiver] = make_committed_pair();
        (void)receiver;
        for (std::uint32_t i = 0; i < 13U; ++i) {
            REQUIRE_EQ(sender->prepare_data_packet(i), Error::none);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
        }
        REQUIRE(!sender->pending_key_material().empty());
        REQUIRE(sender->can_skip_to_position(31U));
        REQUIRE(!sender->can_skip_to_position(32U));
        REQUIRE_EQ(
            sender->note_idle_sequence_skip(32U), Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 13U);
    }
}

TEST(m2_gate1_l9_break_locked_erases_key_material_immediately)
{
    auto pair = make_acp1_crypto_pair(501U, 502U);
    auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(accept_datagram, nullptr);

    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::none);
    REQUIRE_EQ(options.set(SocketOption::experimental_acp1, 1), Error::none);

    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = IpEndpoint::loopback(9'100),
            .local_socket_id = 501U,
            .peer_socket_id = 502U,
            .initial_sequence = SequenceNumber {100U},
            .peer_initial_sequence = SequenceNumber {100U},
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .crypto = pair.caller,
        });

    REQUIRE(!pair.caller->key_material_erased());
    REQUIRE(pair.caller->ready_to_send_data());
    REQUIRE(pair.caller->session_authentication() != nullptr);
    REQUIRE(pair.caller->session_authentication()->acp1_controls_active());

    // Trigger break_locked() via mark_broken() while runtime is still alive.
    runtime->mark_broken(0);

    // Key material MUST be erased immediately (before destructor runs).
    REQUIRE(pair.caller->key_material_erased());
    REQUIRE(!pair.caller->ready_to_send_data());
    REQUIRE(pair.caller->pending_key_material().empty());
    REQUIRE(pair.caller->key_material_response().empty());
    REQUIRE(!pair.caller->session_authentication()->acp1_controls_active());

    const DataHeader hdr {
        .sequence = SequenceNumber {100U},
        .message_number = 1U,
        .boundary = MessageBoundary::solo,
        .in_order = true,
        .encryption_key = EncryptionKey::even,
        .retransmitted = false,
        .timestamp = PacketTimestamp {1'000U},
        .destination_socket_id = 502U,
    };
    const std::array<std::byte, 8> plain {std::byte {1}, std::byte {2}};
    std::array<std::byte, 8> ct {}, opened {};
    std::array<std::byte, 16> tag {};
    EncryptionKey used_key = EncryptionKey::none;
    CryptoSession::PendingReceivePosition pending {};
    REQUIRE_EQ(
        pair.caller->seal(hdr, plain, ct, tag, used_key), Error::invalid_state);
    REQUIRE_EQ(
        pair.caller->open(hdr, ct, tag, opened, pending), Error::invalid_state);
    REQUIRE_EQ(pair.caller->accept_key_material(
                   pair.listener->pending_key_material(), false),
        Error::invalid_state);

    std::array<std::byte, 16> bare_ctrl {};
    std::array<std::byte, 128> sealed_ctrl {};
    std::size_t sealed_size = 0;
    REQUIRE_EQ(pair.caller->session_authentication()->seal_control(
                   bare_ctrl, sealed_ctrl, sealed_size),
        Error::invalid_state);
}

TEST(m2_gate1_l12_backup_in_loop_failover_prefers_committed_covering_member)
{
    // Part A: zero_loss_failover_covered == true -> when active fails in-loop
    // (full send buffer + non-blocking), failover MUST choose the committed
    // covering member (weight 10) over higher-weight uncommitted (weight 25)
    // and ahead-joining (weight 20) members, preserving zero-loss replay.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        const int non_blocking = 0;
        REQUIRE_EQ(srt_setsockflag(f.group, SRTO_SNDSYN, &non_blocking,
                       sizeof(non_blocking)),
            0);
        auto& active = f.attach_member(100U, 30, true, 60, 60, 10);
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        // Attach higher-weight uncommitted member, higher-weight committed
        // ahead-joiner, and lower-weight committed covering member.
        auto& uncommitted_hi = f.attach_member(100U, 25, false, 60, 60, 64);
        auto& ahead_hi = f.attach_member(110U, 20, true, 60, 60, 64);
        auto& covering_lo = f.attach_member(100U, 10, true, 60, 60, 64);
        (void)uncommitted_hi;
        (void)ahead_hi;

        // Active is still connected (members[0]) with a full 10-packet send
        // buffer, so the 11th send hits would_block on active and fails over
        // in-loop into members[1..].
        f.send_one();
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, covering_lo.socket);
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        }
        REQUIRE_EQ(covering_lo.runtime->sender_buffer_status().packets, 11U);
        REQUIRE_EQ(active.runtime->sender_buffer_status().packets, 10U);
    }

    // Part B (P2-L11c): zero_loss_failover_covered == false (after ring
    // eviction, effective_floor == 5) -> covering-before-ahead partition still
    // applies unconditionally, so a lower-weight committed replacement at 105
    // (covering the surviving suffix [105, 110)) wins over BOTH a higher-weight
    // uncommitted member (weight 25) and a higher-weight ahead-joiner at 110
    // (weight 20).
    {
        GroupBoundBackupFixture f {100U, 60, 5U, false};
        const int non_blocking = 0;
        REQUIRE_EQ(srt_setsockflag(f.group, SRTO_SNDSYN, &non_blocking,
                       sizeof(non_blocking)),
            0);
        auto& active = f.attach_member(100U, 30, true, 60, 60, 10);
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE(!f.record->backup_zero_loss_failover_covered());
        }
        auto& uncommitted_hi = f.attach_member(100U, 25, false, 60, 60, 64);
        auto& ahead_hi = f.attach_member(110U, 20, true, 60, 60, 64);
        auto& covering_lo = f.attach_member(105U, 10, true, 60, 60, 64);
        (void)uncommitted_hi;
        (void)ahead_hi;

        f.send_one();
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, covering_lo.socket);
        }
        REQUIRE_EQ(covering_lo.runtime->sender_buffer_status().packets, 6U);
        REQUIRE_EQ(active.runtime->sender_buffer_status().packets, 10U);
    }
}

TEST(m2_gate1_p2_l1_l2_l3_terminal_key_erasure_and_post_erase_guards)
{
    // Part A (P2-L2): Peer SHUTDOWN erases key material immediately while
    // runtime is still alive.
    {
        auto channel = std::make_shared<DatagramChannel>();
        channel->set_send_hook_for_testing(accept_datagram, nullptr);
        auto pair = make_acp1_crypto_pair(601U, 602U);
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::none);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = IpEndpoint::loopback(9'110),
                .local_socket_id = 601U,
                .peer_socket_id = 602U,
                .initial_sequence = SequenceNumber {100U},
                .peer_initial_sequence = SequenceNumber {100U},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = pair.caller,
            });
        REQUIRE(!pair.caller->key_material_erased());
        REQUIRE(pair.caller->session_authentication()->ready());
        REQUIRE(M2Gate1RuntimeTestAccess::acp1_controls_active(*runtime));

        // Deliver an authenticated 0x7f05 SHUTDOWN from peer listener.
        std::array<std::byte, 4> shutdown_payload {};
        robotweax::srt::MutablePacketView bare_shutdown {};
        bare_shutdown.kind = PacketKind::control;
        bare_shutdown.control.type = ControlType::shutdown;
        bare_shutdown.control.timestamp = PacketTimestamp {300U};
        bare_shutdown.control.destination_socket_id = 601U;
        bare_shutdown.payload = shutdown_payload;
        std::array<std::byte, 64> bare {};
        const auto enc = robotweax::srt::encode_packet(bare_shutdown, bare);
        REQUIRE(enc);
        std::array<std::byte, 128> sealed {};
        std::size_t sealed_size = 0;
        REQUIRE_EQ(
            pair.listener->session_authentication()->seal_control(
                std::span {bare}.first(enc.bytes_written), sealed, sealed_size),
            Error::none);
        const auto decoded = robotweax::srt::decode_packet(
            std::span {sealed}.first(sealed_size));
        REQUIRE(decoded);
        runtime->process_packet(decoded.packet, IpEndpoint::loopback(9'110));

        REQUIRE(runtime->broken());
        REQUIRE(pair.caller->key_material_erased());
        REQUIRE(!pair.caller->session_authentication()->ready());
        REQUIRE(!pair.caller->session_authentication()->acp1_controls_active());
        // P2-L1: Runtime ACP1 latch stays active post-terminal.
        REQUIRE(M2Gate1RuntimeTestAccess::acp1_controls_active(*runtime));
    }

    // Part B (P2-L2): Local close() sends the ACP1-sealed SHUTDOWN first, then
    // erases key material immediately before returning.
    {
        struct Capture {
            std::vector<std::vector<std::byte>> datagrams;
        } capture;
        auto channel = std::make_shared<DatagramChannel>();
        channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void* ctx) noexcept -> robotweax::srt::UdpIoResult {
                auto* cap = static_cast<Capture*>(ctx);
                cap->datagrams.emplace_back(bytes.begin(), bytes.end());
                return {.bytes_transferred = bytes.size()};
            },
            &capture);
        auto pair = make_acp1_crypto_pair(611U, 612U);
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::none);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = IpEndpoint::loopback(9'111),
                .local_socket_id = 611U,
                .peer_socket_id = 612U,
                .initial_sequence = SequenceNumber {100U},
                .peer_initial_sequence = SequenceNumber {100U},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = pair.caller,
            });
        REQUIRE(!pair.caller->key_material_erased());
        runtime->close();

        // Key material MUST be erased immediately while runtime is still alive.
        REQUIRE(pair.caller->key_material_erased());
        REQUIRE(!pair.caller->session_authentication()->ready());
        REQUIRE(!pair.caller->ready_to_send_data());
        // Verify an ACP1-sealed SHUTDOWN was emitted before erasure.
        bool saw_sealed_shutdown = false;
        for (const auto& dgram : capture.datagrams) {
            const auto dec = robotweax::srt::decode_packet(dgram);
            REQUIRE(dec);
            PacketView opened {};
            if (pair.listener->session_authentication()->open_control(
                    dec.packet, opened)
                && opened.kind == PacketKind::control
                && opened.control.type == ControlType::shutdown) {
                saw_sealed_shutdown = true;
            }
        }
        REQUIRE(saw_sealed_shutdown);
    }

    // Part C (P2-L1): After break_locked(), ACP1 stays latched (even without
    // options.experimental_acp1()) and both submit_datagram() and
    // process_reliability_packet_locked() fail closed without sending bare
    // controls.
    {
        std::size_t sent_count = 0;
        auto channel = std::make_shared<DatagramChannel>();
        channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void* ctx) noexcept -> robotweax::srt::UdpIoResult {
                ++(*static_cast<std::size_t*>(ctx));
                return {.bytes_transferred = bytes.size()};
            },
            &sent_count);
        auto pair = make_acp1_crypto_pair(621U, 622U);
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::none);
        REQUIRE(!options.experimental_acp1());
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = IpEndpoint::loopback(9'112),
                .local_socket_id = 621U,
                .peer_socket_id = 622U,
                .initial_sequence = SequenceNumber {100U},
                .peer_initial_sequence = SequenceNumber {100U},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = pair.caller,
            });
        REQUIRE(M2Gate1RuntimeTestAccess::acp1_controls_active(*runtime));
        runtime->mark_broken(0);
        REQUIRE(M2Gate1RuntimeTestAccess::acp1_controls_active(*runtime));
        REQUIRE(!pair.caller->session_authentication()->acp1_controls_active());

        std::array<std::byte, 4> ka_payload {};
        robotweax::srt::MutablePacketView ka {};
        ka.kind = PacketKind::control;
        ka.control.type = ControlType::keepalive;
        ka.control.destination_socket_id = 622U;
        ka.payload = ka_payload;
        std::array<std::byte, 64> encoded_ka {};
        const auto enc = robotweax::srt::encode_packet(ka, encoded_ka);
        REQUIRE(enc);
        REQUIRE(!M2Gate1RuntimeTestAccess::submit_control_datagram(
            *runtime, std::span {encoded_ka}.first(enc.bytes_written)));
        const auto dec = robotweax::srt::decode_packet(
            std::span {encoded_ka}.first(enc.bytes_written));
        REQUIRE(dec);
        REQUIRE(!M2Gate1RuntimeTestAccess::process_reliability_packet(
            *runtime, dec.packet));
        REQUIRE_EQ(sent_count, 0U);
    }

    // Part D (P2-L3): SessionAuthentication and CryptoSession refuse all
    // key-using and key-deriving methods after erasure.
    {
        auto pair = make_acp1_crypto_pair(631U, 632U);
        auto* sa = pair.caller->session_authentication();
        REQUIRE(sa != nullptr);
        REQUIRE(sa->ready());
        const auto peer_params =
            pair.listener->session_authentication()->parameters();

        pair.caller->erase_key_material();
        REQUIRE(pair.caller->key_material_erased());
        REQUIRE(!sa->ready());

        std::array<std::byte, 32> mac_out {};
        const std::array<std::byte, 8> msg {std::byte {1}, std::byte {2}};
        REQUIRE_EQ(robotweax::srt::SessionAuthenticationTestAccess::mac(
                       *sa, 1U, true, 1U, msg, mac_out),
            Error::invalid_state);
        robotweax::srt::SessionAuthenticationParameters proof_out {};
        REQUIRE_EQ(
            sa->handshake_proof(true, msg, proof_out), Error::invalid_state);
        REQUIRE(!sa->verify_handshake(false, msg, peer_params));

        REQUIRE_EQ(pair.caller->start_initiator(), Error::invalid_state);
        REQUIRE_EQ(pair.caller->continue_without_peer_key(
                       robotweax::srt::CryptoState::no_secret),
            Error::invalid_state);
        REQUIRE_EQ(
            pair.caller->prepare_data_position(0U), Error::invalid_state);
        REQUIRE_EQ(pair.caller->prepare_data_sequence(SequenceNumber {100U}),
            Error::invalid_state);
        REQUIRE_EQ(pair.caller->prepare_rotation(), Error::invalid_state);
        REQUIRE_EQ(
            pair.caller->note_idle_sequence_skip(1U), Error::invalid_state);
        REQUIRE(!pair.caller->can_skip_to_position(1U));
        REQUIRE_EQ(pair.caller->start_session_authentication(true),
            Error::invalid_state);
        REQUIRE_EQ(pair.caller->establish_session_authentication(
                       peer_params, 631U, 632U),
            Error::invalid_state);
        auto schedule =
            std::make_shared<robotweax::srt::SharedTransmitKeySchedule>(
                robotweax::srt::SharedTransmitKeySchedule::Configuration {
                    .key_length = 16U,
                    .mode = CryptoMode::aes_gcm,
                    .origin = SequenceNumber {100U},
                });
        REQUIRE_EQ(pair.caller->attach_shared_transmit_schedule(schedule),
            Error::invalid_state);
    }
}

TEST(
    m2_gate1_p2_c1_backup_eviction_established_standby_fails_closed_and_replacement_recovers)
{
    // P2-C1 runtime verification:
    // 1) Stall active + established standby past ring capacity (4 packets) ->
    //    ring eviction abandons [100, 104), zero_loss_failover_covered == 0.
    // 2) Close active so established standby is the sole surviving member ->
    //    sender-side failover fails closed explicitly with SRT_EINVOP rather
    //    than silently skipping the evicted gap on an established path.
    // 3) Connect a fresh replacement member via describe_connect() (joining at
    //    replay_first_sequence = 104) -> failover recovers cleanly, retires the
    //    stranded established standby, replays [104, 108), and clean ACKs
    //    restore zero_loss_failover_covered == 1.
    GroupBoundBackupFixture f {100U, 60, 4U, false};
    auto& active = f.attach_member(100U, 20, true);
    auto& standby = f.attach_member(100U, 10, true);
    for (int i = 0; i < 8; ++i) {
        f.send_one();
    }
    ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 status {};
    int status_len = static_cast<int>(sizeof(status));
    REQUIRE_EQ(srt_getsockflag(f.group, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS,
                   &status, &status_len),
        0);
    REQUIRE_EQ(status.zero_loss_failover_covered, 0U);
    REQUIRE_EQ(status.replay_abandoned_position, 4U);
    REQUIRE_EQ(status.last_discard_reason,
        ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION);

    // Kill and remove active so established standby is the sole survivor.
    REQUIRE_EQ(srt_close(active.socket), 0);

    // Established standby fails closed with SRT_EINVOP (no silent gap skip).
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(f.group, "after-eviction", 14, &ctrl), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(standby.runtime->sender_buffer_status().packets, 0U);

    // Connecting a fresh replacement member via describe_connect() recovers.
    GroupRegistry::ConnectDescription join {};
    REQUIRE(GroupRegistry::instance().describe_connect(f.group, join));
    REQUIRE(join.starts_backup_replay);
    REQUIRE_EQ(join.initial_sequence, 104U);
    REQUIRE_EQ(join.initial_group_position, 4U);

    // Give replacement lower weight (5) than established standby (10) to prove
    // recovery succeeds even when the stranded standby is tried first.
    auto& replacement = f.attach_member(join.initial_sequence, 5, true);
    {
        const auto sr = SocketRegistry::instance().find(replacement.socket);
        REQUIRE(sr != nullptr);
        std::lock_guard slock(sr->mutex);
        sr->backup_replay_join_sequence =
            SequenceNumber {join.initial_sequence};
    }
    {
        std::lock_guard lock(f.record->mutex);
        for (auto& m : f.record->members) {
            if (m.public_data.id == replacement.socket) {
                m.backup_join_group_position = join.initial_group_position;
            }
        }
    }

    f.send_one("recovered");
    // Replacement replayed [104, 108) (4 packets) + queued 108 (5 total).
    REQUIRE_EQ(replacement.runtime->sender_buffer_status().packets, 5U);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, replacement.socket);
    }
    // Clean ACK past abandonment restores zero_loss_failover_covered == 1.
    f.ack(replacement, 109U);
    recheck_backup(f.record);
    status_len = static_cast<int>(sizeof(status));
    REQUIRE_EQ(srt_getsockflag(f.group, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS,
                   &status, &status_len),
        0);
    REQUIRE_EQ(status.zero_loss_failover_covered, 1U);
    REQUIRE_EQ(status.replay_confirmed_position, 9U);
}

TEST(
    m2_gate1_p2_c2_sender_skips_and_cross_member_receiver_skip_never_fabricate_clean_ack)
{
    // Part A (Sender P2-C2): skip_group_sequences, retire_group_prefix, and
    // acknowledge_group_floor sub-case A3 record sender_dropped_ranges_ for
    // unsent/DROPREQ'd positions so a later ACK never credits them clean.
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {100U};
        cfg.peer_initial_sequence = SequenceNumber {100U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;

        // A.1: skip_group_sequences [100, 110) + Full ACK(110) -> 0 clean ACKs.
        {
            ReliabilitySession s {cfg};
            s.enable_group_ack_tracking();
            REQUIRE_EQ(
                s.skip_group_sequences(SequenceNumber {110U}), Error::none);
            Acknowledgement ack {};
            ack.kind = AcknowledgementKind::full;
            ack.acknowledgement_number = 1U;
            ack.next_sequence = SequenceNumber {110U};
            const auto r = s.acknowledge_group_floor({
                .acknowledgement = ack,
                .group_next_sequence = SequenceNumber {110U},
                .now_microseconds = 1'000U,
                .caller_committed = true,
            });
            REQUIRE(r);
            REQUIRE(s.clean_ack_ranges().empty());
            REQUIRE_EQ(s.sender_dropped_ranges().size(), 1U);
            REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].start, 0U);
            REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].end, 10U);
        }

        // A.2: retire_group_prefix [100, 110) with queued [100, 105) -> 0 clean.
        {
            ReliabilitySession s {cfg};
            s.enable_group_ack_tracking();
            const std::array<std::byte, 8> payload {};
            for (std::uint32_t i = 0; i < 5U; ++i) {
                REQUIRE_EQ(s.queue_message(payload, PacketTimestamp {i + 1U},
                               true, 100U, 0U),
                    Error::none);
            }
            REQUIRE_EQ(
                s.retire_group_prefix(SequenceNumber {110U}), Error::none);
            Acknowledgement ack {};
            ack.kind = AcknowledgementKind::full;
            ack.acknowledgement_number = 2U;
            ack.next_sequence = SequenceNumber {110U};
            const auto r = s.acknowledge_group_floor({
                .acknowledgement = ack,
                .group_next_sequence = SequenceNumber {110U},
                .now_microseconds = 1'000U,
                .caller_committed = true,
            });
            REQUIRE(r);
            REQUIRE(s.clean_ack_ranges().empty());
            REQUIRE_EQ(s.sender_dropped_ranges().size(), 1U);
            REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].start, 0U);
            REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].end, 10U);
        }

        // A.3: Sub-case A3 (uncommitted commit ACK) vs B2-sibling-ahead
        // (post-commit) with queued [100, 103) and floor 110.
        // - Uncommitted commit ACK (P3-C2): [0, 10) is recorded dropped; zero
        //   clean credit because commit ACK may discard lost pre-ACK DATA.
        // - Post-commit sibling-ahead jump: queued [0, 3) is clean; unsent
        //   [3, 10) is recorded dropped.
        for (const bool committed : {false, true}) {
            ReliabilitySession s {cfg};
            s.enable_group_ack_tracking();
            const std::array<std::byte, 8> payload {};
            for (std::uint32_t i = 0; i < 3U; ++i) {
                REQUIRE_EQ(s.queue_message(payload, PacketTimestamp {i + 1U},
                               true, 100U, 0U),
                    Error::none);
            }
            Acknowledgement ack {};
            ack.kind = AcknowledgementKind::full;
            ack.acknowledgement_number = 3U;
            ack.next_sequence = SequenceNumber {110U};
            const auto r = s.acknowledge_group_floor({
                .acknowledgement = ack,
                .group_next_sequence = SequenceNumber {110U},
                .now_microseconds = 1'000U,
                .caller_committed = committed,
            });
            REQUIRE(r);
            REQUIRE_EQ(r.committed_now, !committed);
            if (!committed) {
                REQUIRE(s.clean_ack_ranges().empty());
                REQUIRE_EQ(s.sender_dropped_ranges().size(), 1U);
                REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].start, 0U);
                REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].end, 10U);
            } else {
                REQUIRE_EQ(s.clean_ack_ranges().size(), 1U);
                REQUIRE_EQ(s.clean_ack_ranges().entries()[0].start, 0U);
                REQUIRE_EQ(s.clean_ack_ranges().entries()[0].end, 3U);
                REQUIRE_EQ(s.sender_dropped_ranges().size(), 1U);
                REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].start, 3U);
                REQUIRE_EQ(s.sender_dropped_ranges().entries()[0].end, 10U);
            }
        }
    }

    // Part B (Cross-member active TTL-drop + pending probe end-to-end):
    // Active TTL-drops [110, 115) and delivers 115; probe loses [110, 115) on
    // the wire and delivers only 115. Receiver group skips undelivered
    // [110, 115) and delivers 115 from A_rx. P_rx MUST NOT advance its floor
    // across the skipped gap or emit Full ACK(116); sender probe MUST NOT
    // qualify or advance replay_confirmed_position over undelivered [110, 115).
    {
        GroupBoundBackupFixture sender {100U, 60, 64U, false};
        auto& active = sender.attach_member(100U, 10, true, 60);
        sender.send_one(); // establish active at 100
        auto& probe = sender.attach_member(100U, 20, true, 60);
        for (int i = 1; i < 10; ++i) {
            sender.send_one(); // 100..109
        }
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->active_send_member, active.socket);
            REQUIRE_EQ(sender.record->probe_send_member, probe.socket);
        }

        // Mirror GROUP_BOUND Backup receiver group with A_rx and P_rx.
        const SRTSOCKET rx_group = srt_create_group(SRT_GTYPE_BACKUP);
        REQUIRE(rx_group != SRT_INVALID_SOCK);
        const auto rx_record = GroupRegistry::instance().find(rx_group);
        REQUIRE(rx_record != nullptr);
        {
            std::lock_guard lock(rx_record->mutex);
            rx_record->group_bound_peer_auth = true;
            rx_record->initial_sequence = 100U;
            rx_record->next_receive_sequence = 100U;
            rx_record->receive_sequence_initialized = true;
        }
        std::atomic<std::uint64_t> rx_clock {10'000U};
        auto rx_channel = std::make_shared<DatagramChannel>();
        rx_channel->set_send_hook_for_testing(accept_datagram, nullptr);

        auto attach_rx = [&](std::uint32_t local_id, bool tlpktdrop)
            -> std::pair<SRTSOCKET, std::shared_ptr<ConnectionRuntime>> {
            const SRTSOCKET sock = srt_create_socket();
            REQUIRE(sock != SRT_INVALID_SOCK);
            SocketOptions opts;
            REQUIRE_EQ(opts.set(SocketOption::tsbpd_mode, 1), Error::none);
            REQUIRE_EQ(
                opts.set(SocketOption::too_late_packet_drop, tlpktdrop ? 1 : 0),
                Error::none);
            const IpEndpoint peer = IpEndpoint::loopback(9'200);
            auto rt = std::make_shared<ConnectionRuntime>(
                ConnectionRuntime::Configuration {
                    .channel = rx_channel,
                    .group = rx_record,
                    .peer = peer,
                    .local_socket_id = local_id,
                    .peer_socket_id = local_id + 1000U,
                    .initial_sequence = SequenceNumber {1U},
                    .peer_initial_sequence = SequenceNumber {100U},
                    .has_distinct_peer_initial_sequence = true,
                    .options = opts,
                    .negotiated_options =
                        {
                            .receive_tsbpd = true,
                            .too_late_packet_drop = tlpktdrop,
                            .receive_delay_milliseconds = 0U,
                            .peer_receive_delay_milliseconds = 0U,
                        },
                    .origin = ConnectionRuntime::Clock::now(),
                    .handshake_arrival_microseconds = 0U,
                    .now_function = GroupBoundBackupFixture::read_atomic_clock,
                    .now_context = &rx_clock,
                });
            sockaddr_storage peer_storage {};
            auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_storage);
            peer4.sin_family = AF_INET;
            peer4.sin_port = htons(peer.port);
            peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            std::uint64_t ggen = 0;
            std::uint64_t mgen = 0;
            REQUIRE(GroupRegistry::instance().add_member(
                rx_group, sock, peer_storage, 10, local_id, ggen, mgen));
            const auto sr = SocketRegistry::instance().find(sock);
            REQUIRE(sr != nullptr);
            {
                std::lock_guard lock(sr->mutex);
                sr->state = SRTS_CONNECTED;
                sr->runtime = rt;
                sr->group_id = rx_group;
                sr->group_generation = ggen;
                sr->member_generation = mgen;
                sr->group_type = SRT_GTYPE_BACKUP;
            }
            GroupRegistry::instance().update_member(
                rx_group, ggen, sock, mgen, SRTS_CONNECTED, SRT_SUCCESS);
            GroupRegistry::instance().mark_opened(rx_group, ggen);
            return {sock, std::move(rt)};
        };
        auto [a_rx_sock, a_rx] = attach_rx(701U, true);
        auto [p_rx_sock, p_rx] = attach_rx(702U, false);

        auto deliver_data = [&](const std::shared_ptr<ConnectionRuntime>& rt,
                                std::uint32_t seq, std::uint32_t ts_us) {
            const char text[] = "payload";
            PacketView pkt {};
            pkt.kind = PacketKind::data;
            pkt.data.sequence = SequenceNumber {seq};
            pkt.data.message_number = seq - 99U;
            pkt.data.boundary = MessageBoundary::solo;
            pkt.data.in_order = true;
            pkt.data.timestamp = PacketTimestamp {ts_us};
            pkt.payload = std::as_bytes(std::span {text, 7U});
            rt->process_packet(pkt, IpEndpoint::loopback(9'200));
        };

        // Deliver [100, 110) cleanly on both paths and confirm on sender.
        std::array<char, SRT_LIVE_DEF_PLSIZE> recv_buf {};
        for (std::uint32_t seq = 100U; seq < 110U; ++seq) {
            deliver_data(a_rx, seq, 1'000U + seq);
            deliver_data(p_rx, seq, 1'000U + seq);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_recvmsg2(rx_group, recv_buf.data(),
                           static_cast<int>(recv_buf.size()), &ctrl),
                7);
            REQUIRE_EQ(ctrl.pktseq, static_cast<std::int32_t>(seq));
        }
        sender.ack(active, 110U);
        sender.ack(probe, 110U);
        recheck_backup(sender.record);
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->replay_confirmed_position, 10U);
            REQUIRE_EQ(sender.record->probe_send_member, probe.socket);
            // Reset probe start to position 10 (seq 110) so qualification
            // tests strictly [110, 116).
            sender.record->probe_send_start_sequence = 110U;
            sender.record->probe_send_start_position = 10U;
            sender.record->probe_clean_ack_observed = false;
        }

        // Send 110..115 (6 messages) to both active and probe.
        for (int i = 0; i < 6; ++i) {
            sender.send_one();
        }
        // Active TTL-drops [110, 115).
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {115U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 2'000U, 500U);

        // Receiver: A_rx receives DROPREQ [110, 114] + DATA 115; P_rx has NOT
        // received [110, 115). Receiver group skips undelivered [110, 115) and
        // delivers 115 from A_rx.
        std::array<std::byte, 8> drop_payload {};
        const auto enc_drop = robotweax::srt::encode_drop_request_payload(
            {.message_number = 0U,
                .sequences = {.first = SequenceNumber {110U},
                    .last = SequenceNumber {114U}}},
            drop_payload);
        REQUIRE(enc_drop);
        PacketView drop_pkt {};
        drop_pkt.kind = PacketKind::control;
        drop_pkt.control.type = ControlType::drop_request;
        drop_pkt.payload =
            std::span {drop_payload}.first(enc_drop.bytes_written);
        a_rx->process_packet(drop_pkt, IpEndpoint::loopback(9'200));
        deliver_data(a_rx, 115U, 1'115U);

        rx_clock.store(20'000U, std::memory_order_release);
        // Exercise the post-pop readiness refresh with an edge observer.
        const int eid = srt_epoll_create();
        REQUIRE(eid >= 0);
        const int watched = SRT_EPOLL_IN | SRT_EPOLL_ET;
        REQUIRE_EQ(srt_epoll_add_usock(eid, rx_group, &watched), 0);
        SRT_EPOLL_EVENT event {};
        REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
        REQUIRE((event.events & SRT_EPOLL_IN) != 0);

        SRT_MSGCTRL ctrl115 = srt_msgctrl_default;
        REQUIRE_EQ(srt_recvmsg2(rx_group, recv_buf.data(),
                       static_cast<int>(recv_buf.size()), &ctrl115),
            7);
        REQUIRE_EQ(ctrl115.pktseq, 115);

        const auto check_probe_gap = [&] {
            REQUIRE_EQ(p_rx->receive_floor_sequence(), SequenceNumber {110U});
            REQUIRE_EQ(M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx),
                SequenceNumber {110U});
        };
        check_probe_gap();
        REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 0);
        REQUIRE_EQ(srt_epoll_release(eid), 0);
        check_probe_gap();

        // Neither readiness query may retire the gap on the probe.
        REQUIRE(!robotweax::srt::compat::group_receive_readiness(rx_record)
                .message_ready);
        check_probe_gap();
        REQUIRE((robotweax::srt::compat::group_poll_readiness(rx_record).events
                    & SRT_EPOLL_IN)
            == 0);
        check_probe_gap();

        // Now DATA 115 arrives on P_rx while [110, 115) was lost on P's wire.
        // Without the skip_barrier fix, discard_received_before(116) would have
        // jumped P_rx's floor to 116 and receiving 115 would emit Full ACK(116).
        deliver_data(p_rx, 115U, 1'115U);

        // P_rx MUST NOT have discarded across the skipped [110, 115) gap and
        // MUST NOT advertise Full ACK(116)!
        REQUIRE_EQ(p_rx->receive_floor_sequence(), SequenceNumber {110U});
        const SequenceNumber p_rx_ack =
            M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx);
        const SequenceNumber a_rx_ack =
            M2Gate1RuntimeTestAccess::receive_ack_sequence(*a_rx);
        REQUIRE_EQ(p_rx_ack, SequenceNumber {110U});
        REQUIRE_EQ(a_rx_ack, SequenceNumber {116U});

        // Feed the real receiver ACK floors back to sender active and probe.
        sender.clock_us.fetch_add(100'000U, std::memory_order_acq_rel);
        sender.ack(active, a_rx_ack.value());
        sender.ack(probe, p_rx_ack.value());
        recheck_backup(sender.record);
        {
            std::lock_guard lock(sender.record->mutex);
            // Probe MUST NOT qualify or promote; replay_confirmed_position
            // MUST NOT advance over undelivered [110, 115).
            REQUIRE_EQ(sender.record->active_send_member, active.socket);
            REQUIRE_EQ(sender.record->probe_send_member, probe.socket);
            REQUIRE(!sender.record->probe_clean_ack_observed);
            REQUIRE_EQ(sender.record->replay_confirmed_position, 10U);
            REQUIRE_EQ(
                sender.record->replay_first_sequence, std::optional {110U});
        }

        // Positive control (Gate 1 Acceptance Case 2): once P_rx genuinely
        // receives [110, 115), its ACK advances to 116 and sender confirms.
        for (std::uint32_t seq = 110U; seq < 115U; ++seq) {
            deliver_data(p_rx, seq, 1'000U + seq);
        }
        const SequenceNumber p_rx_ack_after =
            M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx);
        REQUIRE_EQ(p_rx_ack_after, SequenceNumber {116U});
        sender.ack(probe, p_rx_ack_after.value());
        recheck_backup(sender.record);
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->replay_confirmed_position, 16U);
            REQUIRE_EQ(sender.record->active_send_member, probe.socket);
        }

        REQUIRE_EQ(srt_close(a_rx_sock), 0);
        REQUIRE_EQ(srt_close(p_rx_sock), 0);
        REQUIRE_EQ(srt_close(rx_group), 0);
    }
}

TEST(
    m2_gate1_p3_c1_receiver_tlpktdrop_below_skip_barrier_never_credits_clean_ack)
{
    // Stage B Phase 2 remediation candidate P3-C1:
    // On a GROUP_BOUND Backup probe with TSBPD + TLPKTDROP enabled, the
    // receiver's own too-late drop (service_receiver_tlpktdrop_locked after
    // the skip-barrier clamp in receive_snapshot) may drop an unreceived gap
    // below the barrier. That local drop MUST NOT cause the receiver to emit a
    // Full ACK that credits undelivered packets as clean or flips
    // zero_loss_failover_covered back to 1.
    GroupBoundBackupFixture sender {100U, 60, 10U, false};
    auto& active = sender.attach_member(100U, 10, true, 60);
    sender.send_one(); // active (weight 10) establishes send authority at 100
    auto& probe = sender.attach_member(100U, 20, true, 60);

    // Send 101..109 cleanly (100..109 total) and confirm on both paths.
    for (int i = 1; i < 10; ++i) {
        sender.send_one();
    }

    const SRTSOCKET rx_group = srt_create_group(SRT_GTYPE_BACKUP);
    REQUIRE(rx_group != SRT_INVALID_SOCK);
    const auto rx_record = GroupRegistry::instance().find(rx_group);
    REQUIRE(rx_record != nullptr);
    {
        std::lock_guard lock(rx_record->mutex);
        rx_record->group_bound_peer_auth = true;
        rx_record->initial_sequence = 100U;
        rx_record->next_receive_sequence = 100U;
        rx_record->receive_sequence_initialized = true;
    }

    struct AckCapture {
        std::mutex mutex;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> full_acks;
        std::vector<std::pair<std::uint32_t, std::vector<std::byte>>> naks;
    } ack_capture;
    const auto capture_datagram =
        +[](std::span<const std::byte> bytes, IpEndpoint,
             void* opaque) noexcept -> robotweax::srt::UdpIoResult {
        auto* cap = static_cast<AckCapture*>(opaque);
        const auto parsed = robotweax::srt::decode_packet(bytes);
        if (parsed && parsed.packet.kind == PacketKind::control) {
            if (parsed.packet.control.type == ControlType::acknowledgement) {
                const auto decoded =
                    robotweax::srt::decode_acknowledgement(parsed.packet);
                if (decoded
                    && decoded.acknowledgement.kind
                        == AcknowledgementKind::full) {
                    std::lock_guard lock(cap->mutex);
                    cap->full_acks.emplace_back(
                        parsed.packet.control.destination_socket_id,
                        decoded.acknowledgement.next_sequence.value());
                }
            } else if (parsed.packet.control.type
                == ControlType::negative_acknowledgement) {
                std::lock_guard lock(cap->mutex);
                cap->naks.emplace_back(
                    parsed.packet.control.destination_socket_id,
                    std::vector<std::byte>(bytes.begin(), bytes.end()));
            }
        }
        return {.bytes_transferred = bytes.size()};
    };

    std::atomic<std::uint64_t> rx_clock {10'000U};
    auto rx_channel = std::make_shared<DatagramChannel>();
    rx_channel->set_send_hook_for_testing(capture_datagram, &ack_capture);

    auto attach_rx = [&](std::uint32_t local_id, std::uint32_t peer_id)
        -> std::pair<SRTSOCKET, std::shared_ptr<ConnectionRuntime>> {
        const SRTSOCKET sock = srt_create_socket();
        REQUIRE(sock != SRT_INVALID_SOCK);
        SocketOptions opts;
        REQUIRE_EQ(opts.set(SocketOption::tsbpd_mode, 1), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::too_late_packet_drop, 1), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::periodic_nak, 1), Error::none);
        const IpEndpoint peer = IpEndpoint::loopback(9'201);
        auto rt = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = rx_channel,
                .group = rx_record,
                .peer = peer,
                .local_socket_id = local_id,
                .peer_socket_id = peer_id,
                .initial_sequence = SequenceNumber {1U},
                .peer_initial_sequence = SequenceNumber {100U},
                .has_distinct_peer_initial_sequence = true,
                .options = opts,
                .negotiated_options =
                    {
                        .receive_tsbpd = true,
                        .too_late_packet_drop = true,
                        .periodic_nak = true,
                        .receive_delay_milliseconds = 0U,
                        .peer_receive_delay_milliseconds = 0U,
                        .local_periodic_nak = true,
                    },
                .origin = ConnectionRuntime::Clock::now(),
                .handshake_arrival_microseconds = 0U,
                .now_function = GroupBoundBackupFixture::read_atomic_clock,
                .now_context = &rx_clock,
                .group_bound_peer_auth = true,
                .group_bound_caller = false,
            });
        sockaddr_storage peer_storage {};
        auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_storage);
        peer4.sin_family = AF_INET;
        peer4.sin_port = htons(peer.port);
        peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        std::uint64_t ggen = 0;
        std::uint64_t mgen = 0;
        REQUIRE(GroupRegistry::instance().add_member(
            rx_group, sock, peer_storage, 10, local_id, ggen, mgen));
        const auto sr = SocketRegistry::instance().find(sock);
        REQUIRE(sr != nullptr);
        {
            std::lock_guard lock(sr->mutex);
            sr->state = SRTS_CONNECTED;
            sr->runtime = rt;
            sr->group_id = rx_group;
            sr->group_generation = ggen;
            sr->member_generation = mgen;
            sr->group_type = SRT_GTYPE_BACKUP;
        }
        GroupRegistry::instance().update_member(
            rx_group, ggen, sock, mgen, SRTS_CONNECTED, SRT_SUCCESS);
        GroupRegistry::instance().mark_opened(rx_group, ggen);
        return {sock, std::move(rt)};
    };

    auto [a_rx_sock, a_rx] = attach_rx(801U, 1801U);
    auto [p_rx_sock, p_rx] = attach_rx(802U, 1802U);

    auto deliver_data = [&](const std::shared_ptr<ConnectionRuntime>& rt,
                            std::uint32_t seq, std::uint32_t ts_us) {
        const char text[] = "payload";
        PacketView pkt {};
        pkt.kind = PacketKind::data;
        pkt.data.sequence = SequenceNumber {seq};
        pkt.data.message_number = seq - 99U;
        pkt.data.boundary = MessageBoundary::solo;
        pkt.data.in_order = true;
        pkt.data.timestamp = PacketTimestamp {ts_us};
        pkt.payload = std::as_bytes(std::span {text, 7U});
        rt->process_packet(pkt, IpEndpoint::loopback(9'201));
    };

    std::array<char, SRT_LIVE_DEF_PLSIZE> recv_buf {};
    for (std::uint32_t seq = 100U; seq < 110U; ++seq) {
        deliver_data(a_rx, seq, 1'000U + seq);
        deliver_data(p_rx, seq, 1'000U + seq);
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_recvmsg2(rx_group, recv_buf.data(),
                       static_cast<int>(recv_buf.size()), &ctrl),
            7);
        REQUIRE_EQ(ctrl.pktseq, static_cast<std::int32_t>(seq));
    }
    sender.ack(active, 110U);
    sender.ack(probe, 110U);
    recheck_backup(sender.record);
    {
        std::lock_guard lock(sender.record->mutex);
        REQUIRE_EQ(sender.record->replay_confirmed_position, 10U);
        REQUIRE_EQ(sender.record->probe_send_member, probe.socket);
        sender.record->probe_send_start_sequence = 110U;
        sender.record->probe_send_start_position = 10U;
        sender.record->probe_clean_ack_observed = false;
    }

    // Send 15 more messages (110..124) into a 10-packet replay ring so
    // [110, 115) is evicted (RING_EVICTION -> zero_loss_failover_covered == 0).
    for (int i = 0; i < 15; ++i) {
        sender.send_one();
    }
    const auto query_status = [&]() {
        ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 status {};
        int sz = static_cast<int>(sizeof(status));
        REQUIRE_EQ(srt_getsockflag(sender.group,
                       SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &status, &sz),
            0);
        return status;
    };
    {
        const auto st = query_status();
        REQUIRE_EQ(st.zero_loss_failover_covered, 0U);
        REQUIRE_EQ(st.last_discard_reason,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION);
        REQUIRE_EQ(st.replay_abandoned_position, 15U);
    }

    // Active TTL-drops [110, 115); probe has NOT dropped [110, 115) on sender
    // (they are lost on the probe wire).
    M2Gate1RuntimeTestAccess::submit_group_data(
        *active.runtime, SequenceNumber {115U});
    M2Gate1RuntimeTestAccess::expire_submitted_prefix(
        *active.runtime, 2'000U, 500U);

    // A_rx receives DROPREQ [110, 114] + DATA 115; group skips [110, 115) and
    // delivers 115, setting group->last_receive_skip_end = 115.
    std::array<std::byte, 8> drop_payload {};
    const auto enc_drop = robotweax::srt::encode_drop_request_payload(
        {.message_number = 0U,
            .sequences = {.first = SequenceNumber {110U},
                .last = SequenceNumber {114U}}},
        drop_payload);
    REQUIRE(enc_drop);
    PacketView drop_pkt {};
    drop_pkt.kind = PacketKind::control;
    drop_pkt.control.type = ControlType::drop_request;
    drop_pkt.payload = std::span {drop_payload}.first(enc_drop.bytes_written);
    a_rx->process_packet(drop_pkt, IpEndpoint::loopback(9'201));
    deliver_data(a_rx, 115U, 1'115U);

    rx_clock.store(20'000U, std::memory_order_release);
    SRT_MSGCTRL ctrl115 = srt_msgctrl_default;
    REQUIRE_EQ(srt_recvmsg2(rx_group, recv_buf.data(),
                   static_cast<int>(recv_buf.size()), &ctrl115),
        7);
    REQUIRE_EQ(ctrl115.pktseq, 115);

    {
        std::lock_guard lock(ack_capture.mutex);
        ack_capture.full_acks.clear();
    }

    // Now DATA 115 arrives on P_rx (TSBPD + TLPKTDROP ON) while [110, 115) was
    // lost on P's wire, and receive_snapshot() runs service_receiver_tlpktdrop_locked
    // after the skip-barrier clamp.
    deliver_data(p_rx, 115U, 1'115U);
    (void)robotweax::srt::compat::group_receive_readiness(rx_record);
    (void)robotweax::srt::compat::group_poll_readiness(rx_record);

    // P_rx MUST NOT advertise an ACK past 110 after a receiver-autonomous
    // too-late drop of [110, 114] (neither in receive_ack_sequence nor on wire).
    const SequenceNumber p_rx_ack =
        M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx);
    REQUIRE_EQ(p_rx_ack, SequenceNumber {110U});
    {
        std::lock_guard lock(ack_capture.mutex);
        for (const auto& [dst_id, ack_seq] : ack_capture.full_acks) {
            if (dst_id == 1802U) {
                REQUIRE_EQ(ack_seq, 110U);
            }
        }
    }

    // Feed P_rx's real ACK floor back to sender probe (active's 116 stays
    // withheld until probe also covers [110, 116) or drops [110, 115)).
    sender.clock_us.fetch_add(100'000U, std::memory_order_acq_rel);
    sender.ack(active, 116U);
    sender.ack(probe, p_rx_ack.value());
    recheck_backup(sender.record);
    {
        const auto probe_tracking = probe.runtime->group_ack_tracking();
        REQUIRE(!probe_tracking.clean_ack_ranges.contains(10U));
        REQUIRE(!probe_tracking.clean_ack_ranges.contains(14U));
        REQUIRE(!probe_tracking.clean_ack_ranges.contains(15U));
        std::lock_guard lock(sender.record->mutex);
        REQUIRE_EQ(sender.record->active_send_member, active.socket);
        REQUIRE_EQ(sender.record->probe_send_member, probe.socket);
        REQUIRE(!sender.record->probe_clean_ack_observed);
        REQUIRE_EQ(sender.record->replay_confirmed_position, 10U);
    }
    REQUIRE_EQ(query_status().zero_loss_failover_covered, 0U);

    // Lost-DROPREQ recovery path:
    // 1. Sender probe expires [110, 115), generating its initial DROPREQ
    //    [110, 114], which is lost on the wire (withheld from P_rx).
    // 2. P_rx (receive floor 116, periodic NAKs enabled) holds ACK at 110 and
    //    emits bounded, rate-limited confirmation-solicitation NAKs for
    //    [110, 114] rather than stalling indefinitely.
    // 3. Delivering one retry NAK to sender probe prompts probe's stale-NAK
    //    handler to emit a repeated ACP1-authenticated DROPREQ [110, 114].
    // 4. Delivering that recovered DROPREQ releases P_rx's ACK to 116 (only
    //    packet 115 receives clean credit; zero_loss_failover_covered stays 0).
    // 5. A duplicate DROPREQ [110, 114] is handled idempotently and retries
    //    stop completely after confirmation.
    struct SenderCapture {
        std::mutex mutex;
        std::vector<std::vector<std::byte>> datagrams;
    } sender_capture;
    const auto capture_sender_datagram =
        +[](std::span<const std::byte> bytes, IpEndpoint,
             void* opaque) noexcept -> robotweax::srt::UdpIoResult {
        auto* cap = static_cast<SenderCapture*>(opaque);
        std::lock_guard lock(cap->mutex);
        cap->datagrams.emplace_back(bytes.begin(), bytes.end());
        return {.bytes_transferred = bytes.size()};
    };
    sender.channel->set_send_hook_for_testing(
        capture_sender_datagram, &sender_capture);

    M2Gate1RuntimeTestAccess::submit_group_data(
        *probe.runtime, SequenceNumber {115U});
    M2Gate1RuntimeTestAccess::expire_submitted_prefix(
        *probe.runtime, 2'000U, 500U); // initial DROPREQ [110, 114] withheld

    {
        std::lock_guard lock(ack_capture.mutex);
        ack_capture.full_acks.clear();
        ack_capture.naks.clear();
    }
    REQUIRE_EQ(p_rx->receive_floor_sequence(), SequenceNumber {116U});

    // Advance rx_clock in 100 steps of 10 ms (1 second total) and poll P_rx.
    for (int step = 0; step < 100; ++step) {
        rx_clock.fetch_add(10'000U, std::memory_order_acq_rel);
        (void)p_rx->poll();
    }
    REQUIRE_EQ(p_rx->receive_floor_sequence(), SequenceNumber {116U});
    REQUIRE_EQ(M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx),
        SequenceNumber {110U});

    std::vector<std::vector<std::byte>> p_rx_retry_naks;
    {
        std::lock_guard lock(ack_capture.mutex);
        for (const auto& [dst_id, ack_seq] : ack_capture.full_acks) {
            if (dst_id == 1802U) {
                REQUIRE_EQ(ack_seq, 110U);
            }
        }
        for (const auto& [dst_id, raw] : ack_capture.naks) {
            if (dst_id == 1802U) {
                p_rx_retry_naks.push_back(raw);
            }
        }
    }
    // Rate-limited and bounded: 2 retries in 1 second (+150 ms, +450 ms) under
    // default startup RTT — never spamming every 10 ms poll.
    REQUIRE(p_rx_retry_naks.size() >= 1U);
    REQUIRE(p_rx_retry_naks.size() <= 4U);

    // Verify each retry NAK requests exactly [110, 114] and feed the first
    // retry NAK through probe's real ACP1 receive + stale-NAK path.
    std::vector<std::byte> retry_nak_payload;
    for (const auto& raw : p_rx_retry_naks) {
        const auto parsed = robotweax::srt::decode_packet(raw);
        REQUIRE(parsed);
        REQUIRE_EQ(parsed.packet.kind, PacketKind::control);
        REQUIRE_EQ(
            parsed.packet.control.type, ControlType::negative_acknowledgement);
        const auto range =
            robotweax::srt::decode_loss_range(parsed.packet.payload);
        REQUIRE(range);
        REQUIRE_EQ(range.range.first, SequenceNumber {110U});
        REQUIRE_EQ(range.range.last, SequenceNumber {114U});
        REQUIRE_EQ(range.bytes_consumed, parsed.packet.payload.size());
        if (retry_nak_payload.empty()) {
            retry_nak_payload.assign(
                parsed.packet.payload.begin(), parsed.packet.payload.end());
        }
    }

    {
        std::lock_guard lock(sender_capture.mutex);
        sender_capture.datagrams.clear();
    }
    {
        robotweax::srt::MutablePacketView bare_nak {};
        bare_nak.kind = PacketKind::control;
        bare_nak.control.type = ControlType::negative_acknowledgement;
        bare_nak.control.timestamp = PacketTimestamp {300U};
        bare_nak.control.destination_socket_id =
            static_cast<std::uint32_t>(probe.socket);
        bare_nak.payload = retry_nak_payload;
        std::array<std::byte, 64> bare {};
        const auto encoded_bare = robotweax::srt::encode_packet(bare_nak, bare);
        REQUIRE(encoded_bare);
        std::array<std::byte, 128> sealed {};
        std::size_t sealed_size = 0;
        REQUIRE_EQ(
            probe.crypto.listener->session_authentication()->seal_control(
                std::span {bare}.first(encoded_bare.bytes_written), sealed,
                sealed_size),
            Error::none);
        const auto decoded = robotweax::srt::decode_packet(
            std::span {sealed}.first(sealed_size));
        REQUIRE(decoded);
        probe.runtime->process_packet(
            decoded.packet, IpEndpoint::loopback(9'000));
    }

    // Open the ACP1-authenticated repeated DROPREQ [110, 114] emitted by probe.
    std::vector<std::byte> recovered_drop_payload;
    {
        std::lock_guard lock(sender_capture.mutex);
        for (const auto& wire : sender_capture.datagrams) {
            const auto parsed = robotweax::srt::decode_packet(wire);
            if (!parsed || parsed.packet.kind != PacketKind::control) {
                continue;
            }
            PacketView opened {};
            if (!probe.crypto.listener->session_authentication()->open_control(
                    parsed.packet, opened)) {
                continue;
            }
            if (opened.kind == PacketKind::control
                && opened.control.type == ControlType::drop_request) {
                const auto dec = robotweax::srt::decode_drop_request(opened);
                REQUIRE(dec);
                REQUIRE_EQ(dec.request.sequences.first, SequenceNumber {110U});
                REQUIRE_EQ(dec.request.sequences.last, SequenceNumber {114U});
                recovered_drop_payload.assign(
                    opened.payload.begin(), opened.payload.end());
            }
        }
    }
    REQUIRE(!recovered_drop_payload.empty());
    sender.channel->set_send_hook_for_testing(accept_datagram, nullptr);

    {
        std::lock_guard lock(ack_capture.mutex);
        ack_capture.full_acks.clear();
        ack_capture.naks.clear();
    }

    PacketView recovered_drop_pkt {};
    recovered_drop_pkt.kind = PacketKind::control;
    recovered_drop_pkt.control.type = ControlType::drop_request;
    recovered_drop_pkt.payload = recovered_drop_payload;
    p_rx->process_packet(recovered_drop_pkt, IpEndpoint::loopback(9'201));

    const SequenceNumber p_rx_ack_after_dropreq =
        M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx);
    REQUIRE_EQ(p_rx_ack_after_dropreq, SequenceNumber {116U});
    {
        std::lock_guard lock(ack_capture.mutex);
        bool saw_116 = false;
        for (const auto& [dst_id, ack_seq] : ack_capture.full_acks) {
            if (dst_id == 1802U && ack_seq == 116U) {
                saw_116 = true;
            }
        }
        REQUIRE(saw_116);
    }

    // Deliver a duplicate confirmation (the withheld original DROPREQ arriving
    // late) and verify idempotency and complete cessation of retry NAKs.
    p_rx->process_packet(drop_pkt, IpEndpoint::loopback(9'201));
    REQUIRE_EQ(M2Gate1RuntimeTestAccess::receive_ack_sequence(*p_rx),
        SequenceNumber {116U});
    {
        std::lock_guard lock(ack_capture.mutex);
        ack_capture.naks.clear();
    }
    for (int step = 0; step < 200; ++step) {
        rx_clock.fetch_add(10'000U, std::memory_order_acq_rel);
        (void)p_rx->poll();
    }
    {
        std::lock_guard lock(ack_capture.mutex);
        for (const auto& [dst_id, raw] : ack_capture.naks) {
            (void)raw;
            REQUIRE(dst_id != 1802U);
        }
    }

    // Feed P_rx's released ACK(116) to probe while holding send_mutex so an
    // asynchronous backup recheck cannot retire and prune [15, 16) before we
    // verify exact clean-delivery attribution (packet 115 only, never 110..114).
    {
        std::lock_guard send_lock(sender.record->send_mutex);
        sender.ack(probe, p_rx_ack_after_dropreq.value());
        const auto probe_tracking = probe.runtime->group_ack_tracking();
        for (std::uint64_t pos = 10U; pos < 15U; ++pos) {
            REQUIRE(!probe_tracking.clean_ack_ranges.contains(pos));
        }
        REQUIRE(probe_tracking.clean_ack_ranges.contains(15U));
        REQUIRE(!probe_tracking.clean_ack_ranges.contains(16U));
    }
    // Now that both active and probe genuinely delivered packet 115 past the
    // abandoned [10, 15) prefix, recheck_backup retires 115 (confirmed = 16)
    // while retaining the recorded 5-packet abandonment history.
    recheck_backup(sender.record);
    {
        const auto st = query_status();
        REQUIRE_EQ(st.replay_abandoned_position, 15U);
        REQUIRE_EQ(st.replay_confirmed_position, 16U);
        REQUIRE_EQ(st.replay_copies_discarded_packets, 5U);
        REQUIRE_EQ(st.zero_loss_failover_covered, 1U);
    }

    REQUIRE_EQ(srt_close(a_rx_sock), 0);
    REQUIRE_EQ(srt_close(p_rx_sock), 0);
    REQUIRE_EQ(srt_close(rx_group), 0);

    // Part B (Non-evicted ring): verify [10, 15) stays in probe's
    // sender_dropped_ranges (never clean) and replay_confirmed_position stays
    // at 10 even after probe drops [110, 115) and P_rx releases its ACK to 116.
    {
        GroupBoundBackupFixture s2 {100U, 60, 64U, false};
        auto& a2 = s2.attach_member(100U, 10, true, 60);
        s2.send_one();
        auto& p2 = s2.attach_member(100U, 20, true, 60);
        for (int i = 1; i < 10; ++i) {
            s2.send_one();
        }
        s2.ack(a2, 110U);
        s2.ack(p2, 110U);
        recheck_backup(s2.record);
        for (int i = 0; i < 6; ++i) {
            s2.send_one();
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *a2.runtime, SequenceNumber {115U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *a2.runtime, 2'000U, 500U);
        M2Gate1RuntimeTestAccess::submit_group_data(
            *p2.runtime, SequenceNumber {115U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *p2.runtime, 2'000U, 500U);
        s2.ack(a2, 116U);
        s2.ack(p2, 116U);
        recheck_backup(s2.record);
        const auto pt = p2.runtime->group_ack_tracking();
        for (std::uint64_t pos = 10U; pos < 15U; ++pos) {
            REQUIRE(!pt.clean_ack_ranges.contains(pos));
            REQUIRE(pt.sender_dropped_ranges.contains(pos));
        }
        REQUIRE(pt.clean_ack_ranges.contains(15U));
        std::lock_guard lock(s2.record->mutex);
        REQUIRE_EQ(s2.record->replay_confirmed_position, 10U);
        REQUIRE_EQ(s2.record->replay_first_sequence, std::optional {110U});
    }

    // Part C (Session-level retry cap, backoff, and multi-gap frontier advance):
    // Verify confirmation-solicitation NAKs are strictly bounded (capped at 8
    // attempts with monotonic exponential backoff), cannot be revived on an
    // exhausted frontier by unrelated DROPREQs, and cleanly advance with a
    // fresh budget when the leading unconfirmed frontier is confirmed.
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {1U};
        cfg.peer_initial_sequence = SequenceNumber {100U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        cfg.start_microseconds = 0U;

        auto make_live_receiver = [&]() {
            ReliabilitySession session {cfg};
            session.enable_local_receive_drop_ack_hold();
            robotweax::srt::NegotiatedLiveOptions opts {};
            opts.receive_tsbpd = true;
            opts.too_late_packet_drop = true;
            opts.periodic_nak = true;
            opts.local_periodic_nak = true;
            opts.receive_delay_milliseconds = 0U;
            opts.peer_receive_delay_milliseconds = 0U;
            session.configure_live(opts, 0U, PacketTimestamp {0U}, {});
            return session;
        };

        auto feed_data = [](ReliabilitySession& session, std::uint32_t seq,
                             std::uint32_t ts_us, std::uint64_t now_us) {
            const char text[] = "payload";
            PacketView pkt {};
            pkt.kind = PacketKind::data;
            pkt.data.sequence = SequenceNumber {seq};
            pkt.data.message_number = seq - 99U;
            pkt.data.boundary = MessageBoundary::solo;
            pkt.data.in_order = true;
            pkt.data.timestamp = PacketTimestamp {ts_us};
            pkt.payload = std::as_bytes(std::span {text, 7U});
            REQUIRE(session.receive(pkt, now_us));
        };

        auto feed_dropreq = [](ReliabilitySession& session, std::uint32_t first,
                                std::uint32_t last, std::uint64_t now_us) {
            std::array<std::byte, 8> payload {};
            const auto enc = robotweax::srt::encode_drop_request_payload(
                {.message_number = 0U,
                    .sequences = {.first = SequenceNumber {first},
                        .last = SequenceNumber {last}}},
                payload);
            REQUIRE(enc);
            PacketView pkt {};
            pkt.kind = PacketKind::control;
            pkt.control.type = ControlType::drop_request;
            pkt.payload = std::span {payload}.first(enc.bytes_written);
            REQUIRE(session.receive(pkt, now_us));
        };

        // C.1: Exhaust retry cap on an unconfirmed local drop [100, 102], then
        // confirm unrelated later drop [106, 107] does not revive retries.
        {
            auto session = make_live_receiver();
            feed_data(session, 103U, 1'000U, 10'000U);
            REQUIRE(session.drop_too_late_receiver(20'000U));
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {100U});
            std::array<std::byte, 32> out {};
            REQUIRE(session.pop_message_at(out, 20'000U));
            feed_data(session, 104U, 1'100U, 20'000U);
            REQUIRE(session.pop_message_at(out, 20'000U));
            feed_data(session, 105U, 1'200U, 20'000U);
            REQUIRE(session.pop_message_at(out, 20'000U));
            feed_data(session, 108U, 1'300U, 20'000U);
            REQUIRE(session.drop_too_late_receiver(20'000U));
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {100U});

            std::vector<std::uint64_t> retry_times;
            std::uint64_t now = 20'000U;
            for (int step = 0; step < 3'000; ++step) {
                now += 10'000U;
                const auto actions = session.poll_timers(now);
                for (std::size_t i = 0; i < actions.size; ++i) {
                    if (actions.values[i].kind
                        == robotweax::srt::ReliabilityActionKind::loss_report) {
                        const auto ranges =
                            actions.loss_ranges(actions.values[i]);
                        REQUIRE_EQ(ranges.size(), 2U);
                        REQUIRE_EQ(ranges[0].first, SequenceNumber {100U});
                        REQUIRE_EQ(ranges[0].last, SequenceNumber {102U});
                        REQUIRE_EQ(ranges[1].first, SequenceNumber {106U});
                        REQUIRE_EQ(ranges[1].last, SequenceNumber {107U});
                        retry_times.push_back(now);
                    }
                }
            }
            REQUIRE_EQ(retry_times.size(), 8U);
            for (std::size_t i = 2; i < retry_times.size(); ++i) {
                const auto prev_gap = retry_times[i - 1U] - retry_times[i - 2U];
                const auto curr_gap = retry_times[i] - retry_times[i - 1U];
                REQUIRE(curr_gap >= prev_gap);
            }
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {100U});

            // Confirming only the second gap [106, 107] leaves the exhausted
            // leading frontier at 100 unchanged -> ACK stays 100, 0 new retries.
            feed_dropreq(session, 106U, 107U, now);
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {100U});
            for (int step = 0; step < 200; ++step) {
                now += 10'000U;
                const auto actions = session.poll_timers(now);
                for (std::size_t i = 0; i < actions.size; ++i) {
                    REQUIRE(actions.values[i].kind
                        != robotweax::srt::ReliabilityActionKind::loss_report);
                }
            }

            // Confirming the leading gap [100, 102] releases ACK to 109.
            feed_dropreq(session, 100U, 102U, now);
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {109U});
        }

        // C.2: Confirming the leading gap [100, 102] while [106, 107] remains
        // unconfirmed advances ACK to 106 and arms fresh retries for [106, 107]
        // only; confirming [106, 107] releases ACK to 109 and stops retries.
        {
            auto session = make_live_receiver();
            feed_data(session, 103U, 1'000U, 10'000U);
            REQUIRE(session.drop_too_late_receiver(20'000U));
            std::array<std::byte, 32> out {};
            REQUIRE(session.pop_message_at(out, 20'000U));
            feed_data(session, 104U, 1'100U, 20'000U);
            REQUIRE(session.pop_message_at(out, 20'000U));
            feed_data(session, 105U, 1'200U, 20'000U);
            REQUIRE(session.pop_message_at(out, 20'000U));
            feed_data(session, 108U, 1'300U, 20'000U);
            REQUIRE(session.drop_too_late_receiver(20'000U));

            feed_dropreq(session, 100U, 102U, 20'000U);
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {106U});

            std::size_t second_gap_retries = 0U;
            std::uint64_t now = 20'000U;
            for (int step = 0; step < 50; ++step) {
                now += 10'000U;
                const auto actions = session.poll_timers(now);
                for (std::size_t i = 0; i < actions.size; ++i) {
                    if (actions.values[i].kind
                        == robotweax::srt::ReliabilityActionKind::loss_report) {
                        const auto ranges =
                            actions.loss_ranges(actions.values[i]);
                        REQUIRE_EQ(ranges.size(), 1U);
                        REQUIRE_EQ(ranges[0].first, SequenceNumber {106U});
                        REQUIRE_EQ(ranges[0].last, SequenceNumber {107U});
                        ++second_gap_retries;
                    }
                }
            }
            REQUIRE(second_gap_retries >= 1U);
            REQUIRE(second_gap_retries <= 3U);

            feed_dropreq(session, 106U, 107U, now);
            REQUIRE_EQ(session.receive_acknowledgement_sequence(),
                SequenceNumber {109U});
            for (int step = 0; step < 200; ++step) {
                now += 10'000U;
                const auto actions = session.poll_timers(now);
                for (std::size_t i = 0; i < actions.size; ++i) {
                    REQUIRE(actions.values[i].kind
                        != robotweax::srt::ReliabilityActionKind::loss_report);
                }
            }
        }
    }
}

TEST(m2_gate1_p3_c2_commit_ack_over_lost_pre_ack_data_never_credits_clean_ack)
{
    // Stage B Phase 2 remediation candidate P3-C2:
    // When pre-ACK DATA below committed_floor is lost on a joining member's
    // wire and the listener's make_group_commit_acknowledgement(committed_floor)
    // discards to committed_floor and emits the commit Full ACK, the sender
    // MUST NOT credit [0, committed_floor) as clean ACK delivery.
    {
        // Part A: 64-packet ring (no eviction). Active TTL-drops [100, 105);
        // uncommitted joiner loses pre-ACK DATA [100, 105) on its wire and
        // receives the listener's commit Full ACK(105). Without the fix,
        // joiner credits [0, 5) as clean and advances replay_confirmed_position
        // over undelivered [100, 105).
        GroupBoundBackupFixture sender {100U, 60, 64U, false};
        auto& active = sender.attach_member(100U, 10, true, 60);
        sender.send_one(); // active (weight 10) takes authority at 100
        auto& joiner = sender.attach_member(100U, 20, false, 60);
        for (int i = 1; i < 10; ++i) {
            sender.send_one();
        }
        // P2-L11a: an uncommitted joiner is not selected as a probe yet.
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->probe_send_member, SRT_INVALID_SOCK);
        }
        // Queue pre-ACK DATA [100, 110) directly onto the uncommitted joiner
        // (simulating pre-commit traffic that is lost before commit ACK(105)).
        const std::array<std::byte, 16> pre_ack_payload {};
        for (std::uint32_t seq = 100U; seq < 110U; ++seq) {
            const auto q = joiner.runtime->queue_group_message(pre_ack_payload,
                SequenceNumber {seq}, seq - 99U, 1'000, true, -1);
            REQUIRE_EQ(
                q.status, robotweax::srt::compat::MessageIoStatus::success);
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {105U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 2'000U, 500U);
        sender.ack(active, 105U);
        recheck_backup(sender.record);
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(sender.record->replay_abandoned_position, 0U);
            REQUIRE(!sender.record->probe_clean_ack_observed);
        }
        REQUIRE(!joiner.runtime->caller_committed());
        REQUIRE_EQ(joiner.runtime->sender_buffer_status().packets, 10U);

        // Listener-side GROUP_BOUND Backup runtime commits joiner at
        // committed_floor = 105 without ever receiving [100, 105).
        const SRTSOCKET rx_group = srt_create_group(SRT_GTYPE_BACKUP);
        REQUIRE(rx_group != SRT_INVALID_SOCK);
        const auto rx_record = GroupRegistry::instance().find(rx_group);
        REQUIRE(rx_record != nullptr);
        {
            std::lock_guard lock(rx_record->mutex);
            rx_record->group_bound_peer_auth = true;
            rx_record->initial_sequence = 100U;
            rx_record->next_receive_sequence = 105U;
            rx_record->receive_sequence_initialized = true;
        }
        std::atomic<std::uint64_t> rx_clock {10'000U};
        std::uint32_t captured_commit_ack_seq = 0U;
        auto rx_channel = std::make_shared<DatagramChannel>();
        const auto capture_commit_ack =
            +[](std::span<const std::byte> bytes, IpEndpoint,
                 void* opaque) noexcept -> robotweax::srt::UdpIoResult {
            const auto parsed = robotweax::srt::decode_packet(bytes);
            if (parsed && parsed.packet.kind == PacketKind::control
                && parsed.packet.control.type == ControlType::acknowledgement) {
                const auto decoded =
                    robotweax::srt::decode_acknowledgement(parsed.packet);
                if (decoded
                    && decoded.acknowledgement.kind
                        == AcknowledgementKind::full) {
                    *static_cast<std::uint32_t*>(opaque) =
                        decoded.acknowledgement.next_sequence.value();
                }
            }
            return {.bytes_transferred = bytes.size()};
        };
        rx_channel->set_send_hook_for_testing(
            capture_commit_ack, &captured_commit_ack_seq);

        SocketOptions rx_opts;
        REQUIRE_EQ(rx_opts.set(SocketOption::tsbpd_mode, 1), Error::none);
        auto joiner_rx = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = rx_channel,
                .group = rx_record,
                .peer = IpEndpoint::loopback(9'202),
                .local_socket_id = 803U,
                .peer_socket_id = 1803U,
                .initial_sequence = SequenceNumber {1U},
                .peer_initial_sequence = SequenceNumber {100U},
                .has_distinct_peer_initial_sequence = true,
                .options = rx_opts,
                .negotiated_options =
                    {
                        .receive_tsbpd = true,
                        .too_late_packet_drop = true,
                    },
                .origin = ConnectionRuntime::Clock::now(),
                .handshake_arrival_microseconds = 0U,
                .now_function = GroupBoundBackupFixture::read_atomic_clock,
                .now_context = &rx_clock,
                .group_bound_peer_auth = true,
                .group_bound_caller = false,
            });
        joiner_rx->notify_group_bound_committed(SequenceNumber {105U});
        REQUIRE_EQ(captured_commit_ack_seq, 105U);
        REQUIRE_EQ(M2Gate1RuntimeTestAccess::receive_ack_sequence(*joiner_rx),
            SequenceNumber {105U});

        // Feed the listener's real commit Full ACK(105) back to sender joiner.
        sender.clock_us.fetch_add(100'000U, std::memory_order_acq_rel);
        sender.ack(joiner, captured_commit_ack_seq);
        REQUIRE(joiner.runtime->caller_committed());

        // Commit ACK over lost pre-ACK DATA [100, 105) MUST NOT be credited
        // as clean delivery, MUST NOT qualify/promote joiner, and MUST NOT
        // advance replay_confirmed_position over undelivered [100, 105).
        const auto tracking = joiner.runtime->group_ack_tracking();
        REQUIRE(tracking.authenticated_peer_ack_known);
        REQUIRE_EQ(tracking.authenticated_peer_ack_watermark, 5U);
        REQUIRE(tracking.clean_ack_ranges.empty());
        REQUIRE(tracking.sender_dropped_ranges.contains(0U));
        REQUIRE(tracking.sender_dropped_ranges.contains(4U));

        recheck_backup(sender.record);
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->active_send_member, active.socket);
            REQUIRE_EQ(sender.record->probe_send_member, joiner.socket);
            REQUIRE(!sender.record->probe_clean_ack_observed);
            REQUIRE_EQ(sender.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(
                sender.record->replay_first_sequence, std::optional {100U});
        }
        REQUIRE_EQ(srt_close(rx_group), 0);
    }

    {
        // Part B: 10-packet ring with RING_EVICTION ([100, 105) evicted,
        // zero_loss_failover_covered == 0). Active drops [100, 105) and gets
        // ACK(106); uncommitted joiner loses ALL of [100, 106) and receives
        // commit Full ACK(106). Joiner MUST NOT credit [5, 6) as clean or
        // qualify as a probe.
        GroupBoundBackupFixture sender {100U, 60, 10U, false};
        auto& active = sender.attach_member(100U, 10, true, 60);
        sender.send_one();
        auto& joiner = sender.attach_member(100U, 20, false, 60);
        for (int i = 1; i < 15; ++i) {
            sender.send_one();
        }
        const std::array<std::byte, 16> pre_ack_payload_b {};
        for (std::uint32_t seq = 100U; seq < 115U; ++seq) {
            const auto q =
                joiner.runtime->queue_group_message(pre_ack_payload_b,
                    SequenceNumber {seq}, seq - 99U, 1'000, true, -1);
            REQUIRE_EQ(
                q.status, robotweax::srt::compat::MessageIoStatus::success);
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {105U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 2'000U, 500U);
        sender.ack(active, 105U);
        recheck_backup(sender.record);
        {
            ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 st {};
            int sz = static_cast<int>(sizeof(st));
            REQUIRE_EQ(srt_getsockflag(sender.group,
                           SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &sz),
                0);
            REQUIRE_EQ(st.zero_loss_failover_covered, 0U);
            REQUIRE_EQ(st.replay_abandoned_position, 5U);
        }
        sender.clock_us.fetch_add(100'000U, std::memory_order_acq_rel);
        sender.ack(joiner, 106U);
        REQUIRE(joiner.runtime->caller_committed());
        const auto tracking = joiner.runtime->group_ack_tracking();
        REQUIRE(tracking.clean_ack_ranges.empty());
        recheck_backup(sender.record);
        {
            std::lock_guard lock(sender.record->mutex);
            REQUIRE_EQ(sender.record->active_send_member, active.socket);
            REQUIRE(!sender.record->probe_clean_ack_observed);
        }
        {
            ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 st {};
            int sz = static_cast<int>(sizeof(st));
            REQUIRE_EQ(srt_getsockflag(sender.group,
                           SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &sz),
                0);
            REQUIRE_EQ(st.zero_loss_failover_covered, 0U);
        }
    }

    // Session-level check across sub-case A2 (lost pre-ACK DATA within
    // SendBuffer) and sub-case A3 (lost pre-ACK DATA + unsent jump), followed
    // by a genuine post-commit ACK that DOES credit post-commit delivery.
    for (const std::uint32_t queued_count : {6U, 3U}) {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {100U};
        cfg.peer_initial_sequence = SequenceNumber {100U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();

        const std::array<std::byte, 8> payload {};
        for (std::uint32_t i = 0; i < queued_count; ++i) {
            REQUIRE_EQ(session.queue_message(
                           payload, PacketTimestamp {i + 1U}, true, 100U, 0U),
                Error::none);
        }
        // Listener commits at floor 105 (sub-case A2 when queued_count==6,
        // sub-case A3 when queued_count==3 with [100, 103) lost + [103, 105)
        // unsent). Neither case may credit [0, 5) as clean.
        Acknowledgement commit_ack {};
        commit_ack.kind = AcknowledgementKind::full;
        commit_ack.acknowledgement_number = 1U;
        commit_ack.next_sequence = SequenceNumber {105U};
        const auto commit_r = session.acknowledge_group_floor({
            .acknowledgement = commit_ack,
            .group_next_sequence = SequenceNumber {108U},
            .now_microseconds = 1'000U,
            .caller_committed = false,
            .crypto = nullptr,
        });
        REQUIRE(commit_r);
        REQUIRE(commit_r.committed_now);
        REQUIRE(session.clean_ack_ranges().empty());
        for (std::uint64_t pos = 0U; pos < 5U; ++pos) {
            REQUIRE(session.sender_dropped_ranges().contains(pos));
        }
        REQUIRE_EQ(session.authenticated_peer_ack_watermark(), 5U);

        // Positive post-commit control: queue/confirm 105..107 post-commit.
        while (session.send_buffer().next_sequence().distance_from(
                   SequenceNumber {108U})
            < 0) {
            REQUIRE_EQ(session.queue_message(
                           payload, PacketTimestamp {10U}, true, 1'100U, 0U),
                Error::none);
        }
        Acknowledgement post_ack {};
        post_ack.kind = AcknowledgementKind::full;
        post_ack.acknowledgement_number = 2U;
        post_ack.next_sequence = SequenceNumber {108U};
        const auto post_r = session.acknowledge_group_floor({
            .acknowledgement = post_ack,
            .group_next_sequence = SequenceNumber {108U},
            .now_microseconds = 1'200U,
            .caller_committed = true,
            .crypto = nullptr,
        });
        REQUIRE(post_r);
        REQUIRE(!post_r.committed_now);
        REQUIRE_EQ(session.clean_ack_ranges().size(), 1U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].start, 5U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].end, 8U);
    }
}

TEST(m2_gate1_ack_interval_overflow_recovers_after_prune_passes_high_water)
{
    ReliabilitySession::Configuration cfg {};
    cfg.local_initial_sequence = SequenceNumber {100U};
    cfg.peer_initial_sequence = SequenceNumber {100U};
    cfg.send_capacity_packets = 64U;
    cfg.receive_capacity_packets = 64U;
    ReliabilitySession session {cfg};
    session.enable_group_ack_tracking();

    // Insert 257 disjoint dropped ranges so the 256-entry table overflows.
    for (std::uint64_t i = 0U; i < 257U; ++i) {
        session.record_sender_dropped_range(i * 2U, i * 2U + 1U);
    }
    REQUIRE(session.ack_interval_overflow());
    REQUIRE_EQ(session.ack_interval_overflow_events(), 1U);

    // Further dropped ranges and peer ACKs while overflowed raise the
    // high-water mark so premature pruning cannot clear the flag.
    session.record_sender_dropped_range(600U, 610U);
    session.record_authenticated_peer_ack(650U);
    REQUIRE(session.ack_interval_overflow());
    REQUIRE(session.clean_ack_ranges().empty());

    session.prune_group_ack_tracking_before(649U);
    REQUIRE(session.ack_interval_overflow());

    // Once pruning reaches the overflow high-water mark, all untracked ranges
    // are strictly behind the confirmed floor and tracking resumes cleanly.
    session.prune_group_ack_tracking_before(650U);
    REQUIRE(!session.ack_interval_overflow());

    session.record_sender_dropped_range(655U, 660U);
    session.record_authenticated_peer_ack(670U);
    REQUIRE(!session.ack_interval_overflow());
    REQUIRE(session.clean_ack_ranges().contains(652U));
    REQUIRE(!session.clean_ack_ranges().contains(657U));
    REQUIRE(session.clean_ack_ranges().contains(665U));
}

TEST(m2_gate1_control_auth_active_concurrent_with_key_erasure)
{
    for (int round = 0; round < 32; ++round) {
        auto pair = make_acp1_crypto_pair(501U, 502U);
        auto* auth = pair.caller->session_authentication();
        REQUIRE(auth != nullptr);
        REQUIRE(auth->acp1_controls_active());

        std::atomic<bool> stop {false};
        std::thread reader([&] {
            while (!stop.load(std::memory_order_acquire)) {
                (void)auth->acp1_controls_active();
            }
        });
        std::this_thread::yield();
        pair.caller->erase_key_material();
        REQUIRE(!auth->acp1_controls_active());
        stop.store(true, std::memory_order_release);
        reader.join();
    }
}

TEST(
    m2_gate1_p2_l11_l13_probe_filtering_would_block_gate_and_no_standby_cascade)
{
    // Part A (P2-L11a): Probe selection skips higher-weight uncommitted,
    // ahead-joining, and interval-overflowing members and picks the eligible
    // committed covering member instead.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60);
        for (int i = 0; i < 4; ++i) {
            f.send_one();
        }
        auto& uncommitted = f.attach_member(100U, 50, false, 60);
        auto& ahead = f.attach_member(104U, 40, true, 60);
        auto& overflowed = f.attach_member(100U, 30, true, 60);
        M2Gate1RuntimeTestAccess::force_interval_overflow(*overflowed.runtime);
        auto& eligible = f.attach_member(100U, 20, true, 60);
        (void)active;
        (void)uncommitted;
        (void)ahead;

        f.send_one();
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->probe_send_member, eligible.socket);
        }
        REQUIRE_EQ(uncommitted.runtime->sender_buffer_status().packets, 0U);
        REQUIRE_EQ(ahead.runtime->sender_buffer_status().packets, 0U);
        REQUIRE_EQ(overflowed.runtime->sender_buffer_status().packets, 0U);
        REQUIRE_EQ(eligible.runtime->sender_buffer_status().packets, 5U);
    }

    // Part B (P2-L11b): When the committed covering member returns
    // would_block, GROUP_BOUND stops with SRT_EASYNCSND instead of handing
    // authority to a higher-weight uncommitted or ahead-joining member.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        const int non_blocking = 0;
        REQUIRE_EQ(srt_setsockflag(f.group, SRTO_SNDSYN, &non_blocking,
                       sizeof(non_blocking)),
            0);
        auto& active = f.attach_member(100U, 10, true, 60, 60, 4);
        for (int i = 0; i < 4; ++i) {
            f.send_one();
        }
        auto& uncommitted = f.attach_member(100U, 50, false, 60, 60, 64);
        auto& ahead = f.attach_member(104U, 40, true, 60, 60, 64);

        const char payload[16] {'p', '2', 'l', '1', '1', 'b'};
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(
            srt_sendmsg2(f.group, payload, sizeof(payload), &ctrl), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), static_cast<int>(SRT_EASYNCSND));
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
        }
        REQUIRE_EQ(uncommitted.runtime->sender_buffer_status().packets, 0U);
        REQUIRE_EQ(ahead.runtime->sender_buffer_status().packets, 0U);

        // The lower tiers have space, but neither can take this send. Level
        // polling must stay quiet until a usable path has capacity again.
        const int eid = srt_epoll_create();
        REQUIRE(eid >= 0);
        const int watched = SRT_EPOLL_OUT;
        REQUIRE_EQ(srt_epoll_add_usock(eid, f.group, &watched), 0);
        SRT_EPOLL_EVENT event {};
        REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 0);
        f.ack(active, 102U);
        REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
        REQUIRE_EQ(event.fd, f.group);
        REQUIRE((event.events & SRT_EPOLL_OUT) != 0);
        f.send_one();
        f.send_one();
        REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 0);

        // A covering standby in the same tier can accept the next send.
        auto& covering = f.attach_member(102U, 5, true, 60, 60, 64);
        REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
        REQUIRE((event.events & SRT_EPOLL_OUT) != 0);
        REQUIRE_EQ(srt_epoll_release(eid), 0);
        f.send_one();
        REQUIRE(covering.runtime->sender_buffer_status().packets > 0U);
    }

    // Part C (P2-L13): After the active member succeeds and the probe fails
    // with would_block, remaining idle standbys receive ZERO packets and do
    // not cascade to RUNNING.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60, 60, 64);
        for (int i = 0; i < 4; ++i) {
            f.send_one();
        }
        // Probe has a tiny 2-packet send buffer so replaying 4 packets blocks.
        auto& blocked_probe = f.attach_member(100U, 30, true, 60, 60, 2);
        auto& bystander = f.attach_member(100U, 20, true, 60, 60, 64);

        f.send_one();
        REQUIRE_EQ(active.runtime->sender_buffer_status().packets, 5U);
        REQUIRE_EQ(bystander.runtime->sender_buffer_status().packets, 0U);
        std::array<SRT_SOCKGROUPDATA, 4> rows {};
        std::size_t count = rows.size();
        REQUIRE_EQ(srt_group_data(f.group, rows.data(), &count), 3);
        for (std::size_t i = 0; i < count; ++i) {
            if (rows[i].id == bystander.socket) {
                REQUIRE_EQ(rows[i].memberstate, SRT_GST_IDLE);
            }
            if (rows[i].id == blocked_probe.socket) {
                REQUIRE_EQ(rows[i].memberstate, SRT_GST_IDLE);
            }
        }
    }
}

TEST(m2_gate1_ring_eviction_warning_is_rate_limited_and_counters_stay_exact)
{
    // A full replay ring discards one packet on every send. Each discard is
    // counted, but the warning reaches the log handler once per second, not
    // once per packet.
    struct Capture {
        std::mutex mutex;
        std::vector<std::string> warnings;
        static void log(void* opaque, int level, const char*, int, const char*,
            const char* message)
        {
            if (level != LOG_WARNING || message == nullptr) {
                return;
            }
            const std::string text(message);
            if (text.find("replay copies discarded") == std::string::npos) {
                return;
            }
            auto* self = static_cast<Capture*>(opaque);
            std::lock_guard lock(self->mutex);
            self->warnings.push_back(text);
        }
    };
    Capture cap;
    srt_setloghandler(&cap, Capture::log);
    struct ResetLog {
        ~ResetLog()
        {
            srt_setloghandler(nullptr, nullptr);
        }
    } reset_log;
    const auto warnings = [&cap] {
        std::lock_guard lock(cap.mutex);
        return cap.warnings.size();
    };
    const auto status = [](const GroupBoundBackupFixture& f) {
        ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 st {};
        int sz = static_cast<int>(sizeof(st));
        REQUIRE_EQ(srt_getsockflag(
                       f.group, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &sz),
            0);
        return st;
    };

    GroupBoundBackupFixture f {100U, 60, 4U, false};
    auto& active = f.attach_member(100U, 10, true, 60);
    // Nothing is acknowledged, so the four-packet ring is full after four
    // sends and every further send evicts the oldest copy.
    for (int i = 0; i < 4; ++i) {
        f.send_one();
    }
    REQUIRE_EQ(status(f).replay_copies_discarded_packets, 0U);
    REQUIRE_EQ(warnings(), 0U);
    for (int i = 0; i < 20; ++i) {
        f.send_one();
    }
    auto st = status(f);
    REQUIRE_EQ(st.replay_copies_discarded_packets, 20U);
    REQUIRE_EQ(st.replay_copies_discarded_ranges, 20U);
    REQUIRE_EQ(st.last_discard_reason,
        static_cast<std::uint32_t>(
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION));
    REQUIRE_EQ(st.zero_loss_failover_covered, 0U);
    REQUIRE_EQ(warnings(), 1U);

    // Clean delivery past the abandoned frontier ends the episode, so the
    // next eviction warns at once instead of waiting out the interval.
    f.ack(active, 124U);
    recheck_backup(f.record);
    REQUIRE_EQ(status(f).zero_loss_failover_covered, 1U);
    for (int i = 0; i < 4; ++i) {
        f.send_one();
    }
    REQUIRE_EQ(warnings(), 1U);
    for (int i = 0; i < 10; ++i) {
        f.send_one();
    }
    st = status(f);
    REQUIRE_EQ(st.replay_copies_discarded_packets, 30U);
    REQUIRE_EQ(st.replay_copies_discarded_ranges, 30U);
    REQUIRE_EQ(warnings(), 2U);

    // Deterministic timestamp boundary and reason-switch transitions:
    // the same reason stays suppressed under 1 s, emits again at 1 s, and
    // switching reasons or observing a non-rate-limited reason emits at once.
    {
        GroupBoundBackupFixture t {100U, 60, 4U, false};
        std::lock_guard lock(t.record->mutex);
        const auto ev1 = t.record->note_backup_replay_abandonment(1U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION,
            1'000'000U);
        REQUIRE(ev1.has_value());
        REQUIRE(ev1->emit_log);

        const auto ev2 = t.record->note_backup_replay_abandonment(2U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION,
            1'999'999U);
        REQUIRE(ev2.has_value());
        REQUIRE(!ev2->emit_log);

        const auto ev3 = t.record->note_backup_replay_abandonment(3U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION,
            2'000'000U);
        REQUIRE(ev3.has_value());
        REQUIRE(ev3->emit_log);

        const auto ev4 = t.record->note_backup_replay_abandonment(4U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_STORAGE_FAILURE,
            2'000'100U);
        REQUIRE(ev4.has_value());
        REQUIRE(ev4->emit_log);

        const auto ev5 = t.record->note_backup_replay_abandonment(5U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_STORAGE_FAILURE,
            2'000'200U);
        REQUIRE(ev5.has_value());
        REQUIRE(!ev5->emit_log);

        const auto ev6 = t.record->note_backup_replay_abandonment(6U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION,
            2'000'300U);
        REQUIRE(ev6.has_value());
        REQUIRE(ev6->emit_log);

        const auto ev7 = t.record->note_backup_replay_abandonment(7U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_SOLE_SURVIVOR_AHEAD,
            2'000'400U);
        REQUIRE(ev7.has_value());
        REQUIRE(ev7->emit_log);

        const auto ev8 = t.record->note_backup_replay_abandonment(8U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION,
            2'000'450U);
        REQUIRE(ev8.has_value());
        REQUIRE(ev8->emit_log);
    }
}

TEST(
    m2_gate1_p2_l12_storage_warning_rate_limit_saturating_counters_and_ack_gate)
{
    // Part A: Persistent STORAGE_FAILURE increments exact status counters on
    // every send while rate-limiting LOG_WARNING emissions to 1 per second.
    {
        struct Capture {
            std::mutex mutex;
            std::vector<std::string> warnings;
            static void log(void* opaque, int level, const char*, int,
                const char*, const char* message)
            {
                if (level != LOG_WARNING || message == nullptr) {
                    return;
                }
                const std::string text(message);
                if (text.find("replay copies discarded") == std::string::npos) {
                    return;
                }
                auto* self = static_cast<Capture*>(opaque);
                std::lock_guard lock(self->mutex);
                self->warnings.push_back(text);
            }
        };
        Capture cap;
        srt_setloghandler(&cap, Capture::log);
        struct ResetLog {
            ~ResetLog()
            {
                srt_setloghandler(nullptr, nullptr);
            }
        } reset_log;

        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60);
        // Set replay buffer byte capacity smaller than one 16-byte message so
        // every send fails replay storage.
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            f.record->replay_history =
                robotweax::srt::compat::GroupReplayBuffer {4U, 64U};
        }
        for (int i = 0; i < 5; ++i) {
            f.send_one();
        }
        ROBOTWEAX_SRT_GROUP_REPLAY_STATUS_V1 st {};
        int sz = static_cast<int>(sizeof(st));
        REQUIRE_EQ(srt_getsockflag(
                       f.group, SRTO_ROBOTWEAX_GROUP_REPLAY_STATUS, &st, &sz),
            0);
        REQUIRE_EQ(st.replay_copies_discarded_packets, 5U);
        REQUIRE_EQ(st.replay_copies_discarded_ranges, 5U);
        REQUIRE_EQ(st.last_discard_reason,
            static_cast<std::uint32_t>(
                ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_STORAGE_FAILURE));
        {
            std::lock_guard lock(cap.mutex);
            REQUIRE_EQ(cap.warnings.size(), 1U);
        }

        // Recovery past the abandoned frontier clears the rate-limiter so a
        // subsequent storage failure emits a fresh warning immediately.
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            f.record->replay_history =
                robotweax::srt::compat::GroupReplayBuffer {65'536U, 64U};
        }
        f.send_one();
        f.ack(active, 106U);
        recheck_backup(f.record);
        {
            std::lock_guard send_lock(f.record->send_mutex);
            std::lock_guard lock(f.record->mutex);
            f.record->replay_history =
                robotweax::srt::compat::GroupReplayBuffer {4U, 64U};
        }
        f.send_one();
        {
            std::lock_guard lock(cap.mutex);
            REQUIRE_EQ(cap.warnings.size(), 2U);
        }
    }

    // Part B: Saturating counters near UINT64_MAX never wrap around.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        std::lock_guard lock(f.record->mutex);
        constexpr std::uint64_t max_u64 =
            std::numeric_limits<std::uint64_t>::max();
        f.record->replay_copies_discarded_packets = max_u64 - 2U;
        f.record->replay_copies_discarded_ranges = max_u64;
        const auto ev = f.record->note_backup_replay_abandonment(10U,
            ROBOTWEAX_SRT_GROUP_REPLAY_DISCARD_REASON_RING_EVICTION, 1'000U);
        REQUIRE(ev.has_value());
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, max_u64);
        REQUIRE_EQ(f.record->replay_copies_discarded_ranges, max_u64);
    }

    // Part C: Sole-survivor ahead-joiner requires BOTH commit AND an
    // authenticated ACK past join_pos before triggering SOLE_SURVIVOR_AHEAD.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& first = f.attach_member(100U, 20, true, 60);
        for (int i = 0; i < 4; ++i) {
            f.send_one();
        }
        auto& joiner = f.attach_member(104U, 10, false, 60);
        REQUIRE_EQ(srt_close(first.socket), 0);
        // 1. Uncommitted: no abandonment.
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_abandoned_position, 0U);
            REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 0U);
        }
        // 2. Commit ACK at join floor 104 (watermark == 0): still no
        // abandonment until at least one packet past join_pos is confirmed.
        f.ack(joiner, 104U);
        REQUIRE(joiner.runtime->caller_committed());
        f.send_one();
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_abandoned_position, 0U);
            REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 0U);
        }
        // 3. Post-commit authenticated ACK(105) confirms delivery past
        // join_pos, authorizing SOLE_SURVIVOR_AHEAD of [0, 4) and advancing
        // replay_confirmed_position to 5 (restoring zero-loss coverage).
        f.ack(joiner, 105U);
        recheck_backup(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_abandoned_position, 4U);
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 4U);
            REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 1U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 5U);
            REQUIRE(f.record->backup_zero_loss_failover_covered());
        }
    }
}

TEST(m2_gate1_p2_i1_seal_and_note_sequences_enforce_overrun_ceiling_directly)
{
    ScopedMinimumRefreshRateOverride refresh_override {16U};
    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;
    cfg.refresh_rate_packets = 16U;
    cfg.preannouncement_packets = 4U;
    cfg.peer_authentication_group_bound = true;

    auto sender = std::make_shared<CryptoSession>(cfg);
    auto receiver = std::make_shared<CryptoSession>(cfg);
    REQUIRE_EQ(sender->start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver->accept_key_material(sender->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender->acknowledge_key_material(
                   receiver->key_material_response(), false),
        Error::none);
    REQUIRE_EQ(sender->anchor_group_bound_pre_ack(0U), Error::none);
    REQUIRE_EQ(sender->complete_group_bound_pre_ack(), Error::none);
    REQUIRE(!sender->pre_ack_deferral_active());

    const std::array<std::byte, 16> pt {};
    std::array<std::byte, 16> ct {};
    std::array<std::byte, 16> tag {};
    // Consume positions 0..30 (31 packets == refresh_overrun_limit() - 1)
    // without confirming the successor key.
    for (std::uint64_t pos = 0; pos < 31U; ++pos) {
        REQUIRE_EQ(sender->prepare_data_packet(pos), Error::none);
        DataHeader hdr {};
        hdr.sequence =
            SequenceNumber {100U}.advanced(static_cast<std::uint32_t>(pos));
        hdr.encryption_key = sender->active_sender_key();
        EncryptionKey used = EncryptionKey::none;
        REQUIRE_EQ(sender->seal(hdr, pt, ct, tag, used), Error::none);
        REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
    }
    // Position 31 (32nd packet == refresh_overrun_limit()): both seal() and
    // note_data_packet_sent() MUST fail closed directly.
    REQUIRE(!sender->ready_to_send_data());
    DataHeader over {};
    over.sequence = SequenceNumber {131U};
    over.encryption_key = sender->active_sender_key();
    EncryptionKey used = EncryptionKey::none;
    REQUIRE_EQ(
        sender->seal(over, pt, ct, tag, used), Error::cryptographic_failure);
    REQUIRE_EQ(sender->note_data_packet_sent(), Error::cryptographic_failure);
}
