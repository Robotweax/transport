// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_PQC

#include "compat/monotonic_sync.hpp"
#include "compat/public_socket_options.hpp"
#include "compat/readiness.hpp"
#include "compat/statistics.hpp"
#include "compat/transport_runtime.hpp"
#include "peer_authentication_v2_runtime.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <thread>
#include <unordered_map>
#include <vector>

namespace robotweax::srt::compat {

struct SocketRecord;
class PeerAuthV2ListenerRuntime;

class PeerAuthV2ConnectionRuntime
    : public std::enable_shared_from_this<PeerAuthV2ConnectionRuntime> {
public:
    using Clock = std::chrono::steady_clock;

    [[nodiscard]] static std::shared_ptr<PeerAuthV2ConnectionRuntime>
    create_caller(std::weak_ptr<SocketRecord> socket,
        std::shared_ptr<DatagramChannel> channel, IpEndpoint peer,
        const peer_authentication_v2::HandshakeV2Config& config,
        std::uint32_t max_payload_size, bool message_api,
        std::int32_t peer_idle_timeout_ms) noexcept;

    [[nodiscard]] static std::shared_ptr<PeerAuthV2ConnectionRuntime>
    create_listener_child(std::weak_ptr<SocketRecord> socket,
        std::shared_ptr<PeerAuthV2ListenerRuntime> owner,
        std::shared_ptr<DatagramChannel> channel, IpEndpoint peer,
        std::shared_ptr<peer_authentication_v2::PeerAuthenticationV2Session>
            session,
        std::uint32_t max_payload_size, bool message_api,
        std::int32_t peer_idle_timeout_ms,
        bool fec_filter_negotiated = false) noexcept;

    ~PeerAuthV2ConnectionRuntime();

    PeerAuthV2ConnectionRuntime(const PeerAuthV2ConnectionRuntime&) = delete;
    PeerAuthV2ConnectionRuntime& operator=(
        const PeerAuthV2ConnectionRuntime&) = delete;

    // Starts the caller handshake/runtime thread. When blocking is true, waits
    // until handshake completion or failure and sets thread-local SRT error on
    // failure.
    [[nodiscard]] int start_caller(bool blocking) noexcept;

    [[nodiscard]] MessageIoResult send_message(std::span<const std::byte> bytes,
        std::int64_t source_time_microseconds, bool in_order, bool blocking,
        std::int32_t timeout_milliseconds,
        std::int32_t msg_ttl_milliseconds) noexcept;

    [[nodiscard]] MessageIoResult send_stream(std::span<const std::byte> bytes,
        bool blocking, std::int32_t timeout_milliseconds) noexcept;

    [[nodiscard]] MessageIoResult receive_message(std::span<std::byte> buffer,
        bool blocking, std::int32_t timeout_milliseconds) noexcept;

    [[nodiscard]] MessageIoResult receive_stream(std::span<std::byte> buffer,
        bool blocking, std::int32_t timeout_milliseconds) noexcept;

    [[nodiscard]] SocketReadinessSnapshot readiness(
        bool socket_broken) const noexcept;
    [[nodiscard]] std::shared_ptr<ReadinessSource>
    readiness_source() const noexcept
    {
        return readiness_source_;
    }

    [[nodiscard]] bool terminal() const noexcept;
    [[nodiscard]] std::int32_t snd_data_packets() const noexcept;
    [[nodiscard]] std::int32_t rcv_data_packets() const noexcept;
    [[nodiscard]] SenderBufferStatus sender_buffer_status() const noexcept;
    void populate_statistics(
        SRT_TRACEBSTATS& output, bool clear, bool instantaneous) noexcept;
    [[nodiscard]] std::uint32_t protocol_socket_id() const noexcept
    {
        return local_socket_id_.load(std::memory_order_acquire);
    }
    [[nodiscard]] const std::shared_ptr<
        peer_authentication_v2::PeerAuthenticationV2Session>&
    session() const noexcept
    {
        return session_;
    }

    [[nodiscard]] bool finish_admission(int reason) noexcept;
    void close() noexcept;

    // Listener-child ingress and periodic timer hooks driven exclusively by
    // PeerAuthV2ListenerRuntime's single I/O loop thread.
    void on_datagram(std::span<const std::byte> datagram, IpEndpoint peer,
        Clock::time_point now) noexcept;
    void poll_timers(Clock::time_point now) noexcept;

private:
    struct ReceivedMessage {
        std::vector<std::byte> payload;
        std::uint32_t first_seq = 0U;
        std::uint32_t msg_no = 0U;
        Clock::time_point delivery_time {};
        std::size_t packets = 1U;
    };

    PeerAuthV2ConnectionRuntime() = default;

    void caller_thread_main() noexcept;
    void handle_connected_datagram_locked(std::span<const std::byte> datagram,
        Clock::time_point now,
        std::vector<std::vector<std::byte>>& to_send) noexcept;
    void handle_nak_locked(std::span<const std::byte> cif,
        std::vector<std::vector<std::byte>>& to_send) noexcept;
    void ingest_delivered_locked(
        peer_authentication_v2::RxDeliveryWindowV2::DeliveryBatch&
            delivered) noexcept;
    void flush_timers_locked(Clock::time_point now,
        std::vector<std::vector<std::byte>>& to_send) noexcept;
    void mark_broken_locked(bool peer_shutdown) noexcept;
    void send_packets(
        const std::vector<std::vector<std::byte>>& packets) noexcept;
    [[nodiscard]] bool tx_can_accept_locked(
        std::size_t count = 1U) const noexcept;
    [[nodiscard]] Clock::time_point delivery_time_locked(
        std::uint32_t timestamp) const noexcept;
    [[nodiscard]] bool readable_locked(Clock::time_point now) const noexcept;
    [[nodiscard]] bool playout_due_locked(Clock::time_point now) noexcept;
    void queue_ack_locked(Clock::time_point now,
        std::vector<std::vector<std::byte>>& to_send) noexcept;
    [[nodiscard]] std::uint64_t monotonic_ms(
        Clock::time_point now) const noexcept;

    std::weak_ptr<SocketRecord> socket_;
    std::shared_ptr<PeerAuthV2ListenerRuntime> listener_owner_;
    std::shared_ptr<DatagramChannel> channel_;
    IpEndpoint peer_endpoint_ {};
    std::shared_ptr<ReadinessSource> readiness_source_;

    bool is_caller_ = true;
    peer_authentication_v2::HandshakeV2Config caller_config_ {};
    std::uint32_t max_payload_size_ = 1316U;
    bool message_api_ = true;
    std::int32_t peer_idle_timeout_ms_ = 5000;
    bool fec_filter_negotiated_ = false;
    std::atomic<std::uint32_t> local_socket_id_ {0U};

    mutable std::mutex mutex_;
    MonotonicConditionVariable cv_;
    std::thread worker_;
    std::atomic_bool stop_requested_ {false};

    Clock::time_point origin_ {};
    Clock::time_point last_peer_activity_ {};
    Clock::time_point last_tx_progress_ {};
    Clock::time_point last_ack_sent_ {};
    Clock::time_point last_nak_sent_ {};
    Clock::time_point last_keepalive_sent_ {};

    bool handshake_done_ = false;
    bool connected_ = false;
    bool local_closed_ = false;
    bool peer_closed_ = false;
    bool broken_ = false;
    int connect_error_ = SRT_SUCCESS;
    int rejection_reason_ = SRT_REJ_UNKNOWN;

    std::shared_ptr<peer_authentication_v2::PeerAuthenticationV2Session>
        session_;
    std::unique_ptr<peer_authentication_v2::PeerAuthenticationV2Runtime>
        runtime_;

    std::uint32_t next_msg_no_ = 1U;
    std::uint32_t last_acked_rx_next_seq_ = 0U;
    std::uint32_t rx_packets_since_ack_ = 0U;
    bool ack_dirty_ = false;
    bool playout_pending_ = false;
    std::chrono::milliseconds receive_delay_ {};
    std::uint32_t peer_window_ = 0U;
    std::size_t unread_packets_ = 0U;
    std::size_t reassembly_packets_ = 0U;

    // Multi-packet message reassembly buffer (message_api_ == true).
    std::uint32_t reassembly_msg_no_ = 0U;
    std::uint32_t reassembly_first_seq_ = 0U;
    std::uint32_t reassembly_timestamp_ = 0U;
    std::vector<std::byte> reassembly_buf_;

    std::deque<ReceivedMessage> rx_messages_;
    std::size_t stream_offset_ = 0U;

    // Mode-2 finite-TTL TX expiration deadlines indexed by 31-bit seq.
    std::map<std::uint32_t, Clock::time_point> tx_ttl_deadlines_;
    std::map<std::uint32_t, std::size_t> tx_unacked_payload_sizes_;

    RuntimeStatisticsState stats_;
};

class PeerAuthV2ListenerRuntime
    : public std::enable_shared_from_this<PeerAuthV2ListenerRuntime> {
public:
    using Clock = std::chrono::steady_clock;

    PeerAuthV2ListenerRuntime(std::weak_ptr<SocketRecord> listener,
        std::shared_ptr<DatagramChannel> channel, std::size_t capacity,
        const peer_authentication_v2::SetupPoolConfigV2& pool_config,
        const PublicSocketOptions& listener_public_options,
        bool fec_filter_negotiated) noexcept;
    ~PeerAuthV2ListenerRuntime();

    PeerAuthV2ListenerRuntime(const PeerAuthV2ListenerRuntime&) = delete;
    PeerAuthV2ListenerRuntime& operator=(
        const PeerAuthV2ListenerRuntime&) = delete;

    [[nodiscard]] bool start() noexcept;
    [[nodiscard]] bool set_accept_capacity(std::size_t capacity) noexcept;
    [[nodiscard]] SRTSOCKET pop(bool blocking, IpEndpoint& peer) noexcept;
    void close_listener() noexcept;
    void unregister_child(std::uint32_t child_socket_id) noexcept;

private:
    struct PendingAccept {
        SRTSOCKET handle = SRT_INVALID_SOCK;
        IpEndpoint peer {};
    };

    void worker_main() noexcept;
    void handle_datagram(std::span<const std::byte> datagram, IpEndpoint peer,
        Clock::time_point now) noexcept;
    void handle_induction(std::span<const std::byte> datagram, IpEndpoint peer,
        Clock::time_point now) noexcept;
    void publish_connected_child(std::uint32_t accepted_socket_id,
        IpEndpoint peer,
        std::shared_ptr<peer_authentication_v2::PeerAuthenticationV2Session>
            session) noexcept;
    [[nodiscard]] std::uint32_t compute_syn_cookie(const IpEndpoint& peer,
        std::uint32_t caller_socket_id,
        std::uint64_t time_bucket) const noexcept;
    [[nodiscard]] bool validate_syn_cookie(const IpEndpoint& peer,
        std::uint32_t caller_socket_id, std::uint32_t cookie,
        Clock::time_point now) const noexcept;

    std::weak_ptr<SocketRecord> listener_;
    std::shared_ptr<DatagramChannel> channel_;
    peer_authentication_v2::SetupPoolConfigV2 pool_config_ {};
    PublicSocketOptions listener_public_options_ {};
    bool fec_filter_negotiated_ = false;
    std::array<std::byte, 16> cookie_secret_ {};
    bool cookie_secret_ready_ = false;
    Clock::time_point start_time_ {};

    peer_authentication_v2::SetupContextPoolV2 pool_;

    mutable std::mutex mutex_;
    MonotonicConditionVariable accept_cv_;
    std::size_t accept_capacity_ = 16U;
    std::deque<PendingAccept> accept_queue_;
    std::unordered_map<std::uint32_t,
        std::shared_ptr<PeerAuthV2ConnectionRuntime>>
        children_;
    bool accepting_ = true;
    bool stop_requested_ = false;
    std::thread worker_;
};

[[nodiscard]] std::uint64_t current_peer_auth_v2_unix_time_seconds() noexcept;

[[nodiscard]] int listen_peer_auth_v2_socket(
    std::shared_ptr<SocketRecord> socket, int backlog) noexcept;

[[nodiscard]] int connect_peer_auth_v2_socket(
    std::shared_ptr<SocketRecord> socket, IpEndpoint peer,
    std::int32_t forced_initial_sequence = SRT_SEQNO_NONE) noexcept;

} // namespace robotweax::srt::compat

#endif // ROBOTWEAX_SRT_PQC
