// SPDX-License-Identifier: MIT
#ifdef ROBOTWEAX_SRT_PQC

#include "compat/peer_authentication_v2_transport.hpp"

#include "compat/error_state.hpp"
#include "compat/socket_io.hpp"
#include "compat/socket_registry.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_extensions.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <new>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif

namespace robotweax::srt::compat {
namespace {

constexpr std::size_t srt_header_size = 16U;
constexpr std::size_t induction_packet_size = srt_header_size + handshake_size;
constexpr std::uint16_t ctrl_type_handshake = 0x0000U;
constexpr std::uint16_t ctrl_type_keepalive = 0x0001U;
constexpr std::uint16_t ctrl_type_ack = 0x0002U;
constexpr std::uint16_t ctrl_type_nak = 0x0003U;
constexpr std::uint16_t ctrl_type_shutdown = 0x0005U;
constexpr std::size_t max_nak_retransmits_per_packet = 64U;
constexpr std::size_t max_nak_entries_per_packet = 64U;
constexpr std::chrono::milliseconds induction_retry_interval {100};
constexpr std::chrono::milliseconds pin_attempt_stagger {500};
constexpr std::chrono::milliseconds ack_flush_interval {10};
constexpr std::chrono::milliseconds nak_retry_interval {20};
constexpr std::chrono::milliseconds keepalive_interval {1000};
constexpr std::uint64_t cookie_rotation_seconds = 60ULL;
constexpr std::uint32_t default_srt_version = 0x00010500U;

[[nodiscard]] int fail(SRT_ERRNO error, int system_error = 0) noexcept
{
    set_last_error(error, system_error);
    return SRT_ERROR;
}

[[nodiscard]] std::uint32_t read_u32_be(
    std::span<const std::byte> data, std::size_t offset) noexcept
{
    return (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(data[offset]))
               << 24U)
        | (static_cast<std::uint32_t>(
               std::to_integer<std::uint8_t>(data[offset + 1U]))
            << 16U)
        | (static_cast<std::uint32_t>(
               std::to_integer<std::uint8_t>(data[offset + 2U]))
            << 8U)
        | static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 3U]));
}

void write_u32_be(
    std::span<std::byte> out, std::size_t offset, std::uint32_t value) noexcept
{
    out[offset] = static_cast<std::byte>((value >> 24U) & 0xffU);
    out[offset + 1U] = static_cast<std::byte>((value >> 16U) & 0xffU);
    out[offset + 2U] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 3U] = static_cast<std::byte>(value & 0xffU);
}

[[nodiscard]] std::uint32_t random_nonzero_u31() noexcept
{
    std::array<std::byte, 4> buf {};
    for (int attempt = 0; attempt < 16; ++attempt) {
        if (default_crypto_provider().random_bytes(buf) == Error::none) {
            const std::uint32_t v = read_u32_be(buf, 0U) & 0x7fffffffU;
            if (v != 0U) {
                return v;
            }
        }
    }
    return 0x13572468U;
}

[[nodiscard]] std::array<std::byte, 16> endpoint_ip_bytes(
    const IpEndpoint& endpoint) noexcept
{
    std::array<std::byte, 16> out {};
    const std::size_t count = endpoint.is_ipv4() ? 4U : 16U;
    for (std::size_t i = 0U; i < count; ++i) {
        out[i] = static_cast<std::byte>(endpoint.address[i]);
    }
    return out;
}

[[nodiscard]] std::array<std::uint32_t, 4> endpoint_peer_words(
    const IpEndpoint& endpoint) noexcept
{
    std::array<std::uint32_t, 4> words {};
    if (endpoint.is_ipv4()) {
        words[0] = (static_cast<std::uint32_t>(endpoint.address[3]) << 24U)
            | (static_cast<std::uint32_t>(endpoint.address[2]) << 16U)
            | (static_cast<std::uint32_t>(endpoint.address[1]) << 8U)
            | static_cast<std::uint32_t>(endpoint.address[0]);
    } else {
        for (std::size_t w = 0U; w < 4U; ++w) {
            const std::size_t base = w * 4U;
            words[w] =
                (static_cast<std::uint32_t>(endpoint.address[base + 3U]) << 24U)
                | (static_cast<std::uint32_t>(endpoint.address[base + 2U])
                    << 16U)
                | (static_cast<std::uint32_t>(endpoint.address[base + 1U])
                    << 8U)
                | static_cast<std::uint32_t>(endpoint.address[base]);
        }
    }
    return words;
}

[[nodiscard]] peer_authentication_v2::PeerEndpointKey to_peer_endpoint_key(
    const IpEndpoint& endpoint) noexcept
{
    peer_authentication_v2::PeerEndpointKey key {};
    key.port = endpoint.port;
    if (endpoint.is_ipv4()) {
        key.raw_address =
            peer_authentication_v2::NormalizedPeerAddress::from_ipv4(
                {endpoint.address[0], endpoint.address[1], endpoint.address[2],
                    endpoint.address[3]});
    } else {
        key.raw_address =
            peer_authentication_v2::NormalizedPeerAddress::from_ipv6(
                endpoint.address, 128U);
    }
    return key;
}

[[nodiscard]] std::vector<std::byte> encode_inner_control(
    std::uint16_t ctrl_type, std::uint16_t subtype, std::uint32_t timestamp,
    std::uint32_t dest_socket_id, std::span<const std::byte> cif = {})
{
    std::vector<std::byte> inner(srt_header_size + cif.size(), std::byte {0});
    const std::uint32_t word0 = 0x80000000U
        | (static_cast<std::uint32_t>(ctrl_type) << 16U)
        | static_cast<std::uint32_t>(subtype);
    write_u32_be(inner, 0U, word0);
    write_u32_be(inner, 4U, 0U);
    write_u32_be(inner, 8U, timestamp);
    write_u32_be(inner, 12U, dest_socket_id);
    if (!cif.empty()) {
        std::copy(cif.begin(), cif.end(), inner.begin() + srt_header_size);
    }
    return inner;
}

[[nodiscard]] bool encode_induction_packet(const Handshake& hs,
    std::uint32_t dest_socket_id, std::uint32_t timestamp,
    std::array<std::byte, induction_packet_size>& out) noexcept
{
    out.fill(std::byte {0});
    write_u32_be(out, 0U, 0x80000000U);
    write_u32_be(out, 4U, 0U);
    write_u32_be(out, 8U, timestamp);
    write_u32_be(out, 12U, dest_socket_id);
    return encode_handshake(
               hs, std::span<std::byte>(out).subspan(srt_header_size))
        == Error::none;
}

[[nodiscard]] std::uint32_t compute_v2_hs_flags(
    const PublicSocketOptions& pub) noexcept
{
    const bool live_tsbpd =
        pub.tsbpd_mode && pub.transmission_type == SRTT_LIVE;
    std::uint32_t flags = 0x00000004U | 0x00000020U; // CRYPT | REXMITFLG
    if (live_tsbpd) {
        flags |= 0x00000001U | 0x00000002U; // TSBPDSND | TSBPDRCV
        if (pub.too_late_packet_drop) {
            flags |= 0x00000008U; // TLPKTDROP
        }
    }
    if (pub.periodic_nak) {
        flags |= 0x00000010U; // PERIODICNAK
    }
    return flags;
}

[[nodiscard]] std::uint32_t compute_v2_handshake_mtu(
    const PublicSocketOptions& pub, IpAddressFamily family) noexcept
{
    const std::uint32_t header = family == IpAddressFamily::ipv6 ? 48U : 28U;
    const std::uint32_t mss = static_cast<std::uint32_t>(
        std::clamp<std::int32_t>(pub.maximum_segment_size, 576, 1500));
    const std::uint32_t payload = mss > header ? mss - header : 512U;
    return std::min<std::uint32_t>(payload, 1452U);
}

[[nodiscard]] std::uint32_t compute_v2_max_data_payload(
    const PublicSocketOptions& pub, std::uint32_t negotiated_mtu,
    IpAddressFamily family) noexcept
{
    const std::uint32_t ip_udp = family == IpAddressFamily::ipv6 ? 48U : 28U;
    const std::uint32_t srt_gcm_overhead = srt_header_size + 16U;
    const std::uint32_t mss = static_cast<std::uint32_t>(
        std::clamp<std::int32_t>(pub.maximum_segment_size, 576, 1500));
    const std::uint32_t wire_budget =
        std::min(negotiated_mtu > 0U ? negotiated_mtu : 1452U,
            mss > ip_udp ? mss - ip_udp : 512U);
    const std::uint32_t from_mtu =
        wire_budget > srt_gcm_overhead ? wire_budget - srt_gcm_overhead : 64U;
    const std::uint32_t configured = pub.maximum_payload_size > 0
        ? static_cast<std::uint32_t>(pub.maximum_payload_size)
        : 1316U;
    return std::max<std::uint32_t>(64U, std::min(configured, from_mtu));
}

[[nodiscard]] NegotiatedLiveOptions negotiated_options(
    const peer_authentication_v2::PeerAuthenticationV2Session& session) noexcept
{
    const auto& p = session.retirement_params();
    const bool caller = session.is_caller();
    NegotiatedLiveOptions result {};
    result.receive_tsbpd = caller ? p.l2c_tsbpd : p.c2l_tsbpd;
    result.send_tsbpd = caller ? p.c2l_tsbpd : p.l2c_tsbpd;
    result.receive_delay_milliseconds =
        caller ? p.l2c_eff_latency_ms : p.c2l_eff_latency_ms;
    result.peer_receive_delay_milliseconds =
        caller ? p.c2l_eff_latency_ms : p.l2c_eff_latency_ms;
    result.too_late_packet_drop =
        caller ? p.l2c_late_drop_active : p.c2l_late_drop_active;
    result.sender_too_late_packet_drop =
        caller ? p.c2l_late_drop_active : p.l2c_late_drop_active;
    return result;
}

[[nodiscard]] int build_v2_handshake_config_locked(const SocketRecord& socket,
    bool is_caller, IpAddressFamily family,
    peer_authentication_v2::HandshakeV2Config& cfg_out) noexcept
{
    using namespace peer_authentication_v2;
    const auto& v2 = socket.peer_auth_v2_options;
    const auto& pub = socket.public_options;

    if (pub.rendezvous || pub.group_connect
        || socket.group_id != SRT_INVALID_SOCK || pub.multicast_group_set
        || pub.multicast_independent || pub.multicast_source_set
        || pub.multicast_coordinated
        || socket.native_options.session_authentication()
        || socket.native_options.peer_authentication_required()
    ) {
        return fail(SRT_EINVOP);
    }
    if (!is_supported_suite(static_cast<std::uint16_t>(v2.suite_id))) {
        return fail(SRT_ESECFAIL);
    }
    const auto suite = static_cast<SuiteId>(v2.suite_id);
    if (v2.credentials == nullptr || v2.credentials->suite_id() != suite
        || v2.trusted_pins.empty()) {
        return fail(SRT_ESECFAIL);
    }
    if (v2.active_binding_set.has_value()
        && validate_sim_binding_set_2_policy(
               *v2.active_binding_set, current_peer_auth_v2_unix_time_seconds())
            != Error::none) {
        return fail(SRT_ESECFAIL);
    }
    bool has_matching_pin = false;
    std::vector<TrustedPinV2> filtered_pins;
    try {
        for (const auto& pin : v2.trusted_pins) {
            if (pin.suite_id != suite) {
                continue;
            }
            if (is_caller && !v2.allow_self_key
                && constant_time_equal(v2.credentials->key_id(), pin.key_id)) {
                continue;
            }
            filtered_pins.push_back(pin);
            has_matching_pin = true;
        }
    } catch (...) {
        return fail(SRT_ENOBUF);
    }
    if (!has_matching_pin) {
        return fail(SRT_ESECFAIL);
    }

    const std::string_view passphrase = socket.native_options.passphrase();
    if (!passphrase.empty()
        && (passphrase.size() < 32U || passphrase.size() > 64U)) {
        return fail(SRT_ESECFAIL);
    }

    if (pub.flow_window_packets <= 0
        || static_cast<std::uint32_t>(pub.flow_window_packets)
            >= maximum_flow_window_exclusive) {
        return fail(SRT_EINVPARAM);
    }

    const auto refresh_opt =
        socket.native_options.get(SocketOption::key_refresh_rate_packets);
    const std::uint64_t km_refresh =
        (refresh_opt.error == Error::none && refresh_opt.value > 0)
        ? static_cast<std::uint64_t>(refresh_opt.value)
        : default_refresh_rate;
    if (km_refresh < minimum_refresh_rate
        || km_refresh > maximum_refresh_rate) {
        return fail(SRT_EINVPARAM);
    }

    const auto pre_opt =
        socket.native_options.get(SocketOption::key_preannouncement_packets);
    std::uint64_t km_pre = (pre_opt.error == Error::none && pre_opt.value > 0)
        ? static_cast<std::uint64_t>(pre_opt.value)
        : minimum_preannounce;
    km_pre = std::clamp<std::uint64_t>(
        km_pre, minimum_preannounce, (km_refresh - 1ULL) / 2ULL);

    cfg_out = HandshakeV2Config {};
    cfg_out.is_caller = is_caller;
    cfg_out.rendezvous = false;
    cfg_out.allow_self_key = v2.allow_self_key;
    cfg_out.suite_id = suite;
    std::uint32_t mode_flags =
        mode_flag_peerauth_required | mode_flag_acp1_required;
    if (passphrase.empty()) {
        mode_flags |= mode_flag_psk_empty;
    }
    if ((v2.direction_mask & ROBOTWEAX_SRT_PEERAUTH_V2_DIR_CALLER_TX) != 0) {
        mode_flags |= mode_flag_caller_tx_data;
    }
    if ((v2.direction_mask & ROBOTWEAX_SRT_PEERAUTH_V2_DIR_LISTENER_TX) != 0) {
        mode_flags |= mode_flag_listener_tx_data;
    }
    cfg_out.mode_flags = mode_flags;
    cfg_out.local_credentials = v2.credentials;
    cfg_out.trusted_pins = std::move(filtered_pins);
    if (!passphrase.empty()) {
        try {
            cfg_out.passphrase.resize(passphrase.size());
            std::transform(passphrase.begin(), passphrase.end(),
                cfg_out.passphrase.begin(), [](char ch) {
                    return static_cast<std::byte>(ch);
                });
        } catch (...) {
            return fail(SRT_ENOBUF);
        }
    }
    cfg_out.mtu = compute_v2_handshake_mtu(pub, family);
    // Both directions share a window. Even the initial flight (before
    // receiving any ACKs) must fit the configured buffers.
    cfg_out.flow_window_size = static_cast<std::uint32_t>(
        std::min({static_cast<std::size_t>(pub.flow_window_packets),
            socket.native_options.receive_buffer_packets(),
            socket.native_options.send_buffer_packets()}));
    cfg_out.srt_version = default_srt_version;
    cfg_out.hs_flags = compute_v2_hs_flags(pub);
    cfg_out.recv_delay_ms = static_cast<std::uint16_t>(
        std::clamp<std::int32_t>(pub.receiver_latency_milliseconds, 0, 65535));
    cfg_out.send_delay_ms = static_cast<std::uint16_t>(
        std::clamp<std::int32_t>(pub.peer_latency_milliseconds, 0, 65535));
    cfg_out.km_refresh_rate = km_refresh;
    cfg_out.km_preannounce = km_pre;
    cfg_out.connect_timeout = std::chrono::milliseconds(
        std::max<std::int32_t>(500, pub.connection_timeout_milliseconds));
    cfg_out.smoothed_rtt = std::chrono::milliseconds(50);
    if (v2.active_binding_set.has_value()) {
        cfg_out.binding_set_not_after_unix_sec =
            v2.active_binding_set->not_after_unix_sec;
    }
    cfg_out.outbound_nonce_registry = &ActiveOutboundNonceRegistry::global();

    if (is_caller && pub.stream_id.size > 0U) {
        std::array<std::byte, 4U + maximum_stream_id_size> sid_buf {};
        const auto encoded = encode_stream_id(pub.stream_id.view(), sid_buf);
        if (!encoded) {
            return fail(SRT_EINVPARAM);
        }
        try {
            cfg_out.extra_companion_exts.assign(sid_buf.begin(),
                sid_buf.begin()
                    + static_cast<std::ptrdiff_t>(encoded.bytes_written));
        } catch (...) {
            return fail(SRT_ENOBUF);
        }
    }
    return 0;
}

} // namespace

// ---------------------------------------------------------------------------
// PeerAuthV2ConnectionRuntime
// ---------------------------------------------------------------------------

std::shared_ptr<PeerAuthV2ConnectionRuntime>
PeerAuthV2ConnectionRuntime::create_caller(std::weak_ptr<SocketRecord> socket,
    std::shared_ptr<DatagramChannel> channel, IpEndpoint peer,
    const peer_authentication_v2::HandshakeV2Config& config,
    std::uint32_t max_payload_size, bool message_api,
    std::int32_t peer_idle_timeout_ms) noexcept
{
    try {
        std::shared_ptr<PeerAuthV2ConnectionRuntime> rt(
            new PeerAuthV2ConnectionRuntime());
        rt->socket_ = std::move(socket);
        rt->channel_ = std::move(channel);
        rt->peer_endpoint_ = peer;
        rt->readiness_source_ = std::make_shared<ReadinessSource>();
        rt->is_caller_ = true;
        rt->caller_config_ = config;
        rt->max_payload_size_ = std::max<std::uint32_t>(64U, max_payload_size);
        rt->message_api_ = message_api;
        rt->peer_idle_timeout_ms_ =
            peer_idle_timeout_ms > 0 ? peer_idle_timeout_ms : 5000;
        rt->origin_ = Clock::now();
        rt->last_peer_activity_ = rt->origin_;
        rt->local_socket_id_.store(
            config.local_socket_id, std::memory_order_relaxed);
        rt->stats_ = RuntimeStatisticsState(
            static_cast<std::uint64_t>(
                std::max<std::int64_t>(0, srt_time_now())),
            peer.is_ipv6() ? ipv6_statistics_packet_header_bytes
                           : ipv4_statistics_packet_header_bytes);
        return rt;
    } catch (...) {
        return nullptr;
    }
}

std::shared_ptr<PeerAuthV2ConnectionRuntime>
PeerAuthV2ConnectionRuntime::create_listener_child(
    std::weak_ptr<SocketRecord> socket,
    std::shared_ptr<PeerAuthV2ListenerRuntime> owner,
    std::shared_ptr<DatagramChannel> channel, IpEndpoint peer,
    std::shared_ptr<peer_authentication_v2::PeerAuthenticationV2Session>
        session,
    std::uint32_t max_payload_size, bool message_api,
    std::int32_t peer_idle_timeout_ms, bool fec_filter_negotiated) noexcept
{
    if (session == nullptr || !session->publication_gate().connected()) {
        return nullptr;
    }
    try {
        std::shared_ptr<PeerAuthV2ConnectionRuntime> rt(
            new PeerAuthV2ConnectionRuntime());
        rt->socket_ = std::move(socket);
        rt->listener_owner_ = std::move(owner);
        rt->channel_ = std::move(channel);
        rt->peer_endpoint_ = peer;
        rt->readiness_source_ = std::make_shared<ReadinessSource>();
        rt->is_caller_ = false;
        rt->max_payload_size_ = std::max<std::uint32_t>(64U, max_payload_size);
        rt->message_api_ = message_api;
        rt->peer_idle_timeout_ms_ =
            peer_idle_timeout_ms > 0 ? peer_idle_timeout_ms : 5000;
        rt->fec_filter_negotiated_ = fec_filter_negotiated;
        rt->local_socket_id_.store(
            session->local_socket_id(), std::memory_order_relaxed);
        rt->session_ = std::move(session);
        rt->runtime_ = std::make_unique<
            peer_authentication_v2::PeerAuthenticationV2Runtime>(
            rt->session_, fec_filter_negotiated);
        if (rt->runtime_->initialize() != Error::none) {
            return nullptr;
        }
        rt->origin_ = Clock::now();
        rt->last_peer_activity_ = rt->origin_;
        rt->last_ack_sent_ = rt->origin_;
        rt->last_nak_sent_ = rt->origin_;
        rt->last_keepalive_sent_ = rt->origin_;
        rt->last_acked_rx_next_seq_ = rt->runtime_->rx_delivery().rx_next_seq;
        rt->peer_window_ = rt->session_->negotiated_flow_window();
        rt->receive_delay_ = std::chrono::milliseconds(
            negotiated_options(*rt->session_).receive_delay_milliseconds);
        rt->handshake_done_ = true;
        rt->stats_ = RuntimeStatisticsState(
            static_cast<std::uint64_t>(
                std::max<std::int64_t>(0, srt_time_now())),
            peer.is_ipv6() ? ipv6_statistics_packet_header_bytes
                           : ipv4_statistics_packet_header_bytes);
        return rt;
    } catch (...) {
        return nullptr;
    }
}

PeerAuthV2ConnectionRuntime::~PeerAuthV2ConnectionRuntime()
{
    stop_requested_.store(true, std::memory_order_release);
    if (worker_.joinable()) {
        if (worker_.get_id() == std::this_thread::get_id()) {
            worker_.detach();
        } else {
            worker_.join();
        }
    }
    if (!caller_config_.passphrase.empty()) {
        default_crypto_provider().secure_erase(caller_config_.passphrase);
        caller_config_.passphrase.clear();
    }
}

std::uint64_t PeerAuthV2ConnectionRuntime::monotonic_ms(
    Clock::time_point now) const noexcept
{
    if (now <= origin_) {
        return 0ULL;
    }
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now - origin_)
            .count());
}

void PeerAuthV2ConnectionRuntime::send_packets(
    const std::vector<std::vector<std::byte>>& packets) noexcept
{
    if (channel_ == nullptr) {
        return;
    }
    for (const auto& pkt : packets) {
        if (!pkt.empty()) {
            (void)channel_->send_datagram(pkt, peer_endpoint_);
        }
    }
}

bool PeerAuthV2ConnectionRuntime::tx_can_accept_locked(
    std::size_t count) const noexcept
{
    if (!connected_ || local_closed_ || peer_closed_ || broken_
        || runtime_ == nullptr || session_ == nullptr || runtime_->aborted()) {
        return false;
    }
    if (!session_->publication_gate().tx_enabled()) {
        return false;
    }
    const auto& tx = session_->tx_rotation();
    if (tx.consumed_sequences_current_sek + count > tx.ceiling_per_sek) {
        return false;
    }
    const std::uint32_t in_flight =
        peer_authentication_v2::seq_dist_31(tx.snd_una_seq, tx.next_tx_seq);
    const std::uint32_t win =
        std::min<std::uint32_t>(session_->negotiated_flow_window(),
            static_cast<std::uint32_t>(
                peer_authentication_v2::maximum_sequences_per_sek - 1ULL));
    return in_flight + count <= std::min(win, peer_window_);
}

int PeerAuthV2ConnectionRuntime::start_caller(bool blocking) noexcept
{
    try {
        auto self = shared_from_this();
        worker_ = std::thread([self]() noexcept {
            self->caller_thread_main();
        });
    } catch (...) {
        return fail(SRT_ESYSOBJ);
    }

    if (!blocking) {
        return 0;
    }

    int err_code = SRT_SUCCESS;
    bool ok = false;
    {
        std::unique_lock lock(mutex_);
        cv_.wait(lock, [this]() {
            return handshake_done_;
        });
        ok = connected_ && !broken_ && !local_closed_;
        err_code = connect_error_;
    }
    if (!ok) {
        return fail(static_cast<SRT_ERRNO>(
            err_code != SRT_SUCCESS ? err_code : SRT_ECONNREJ));
    }
    return 0;
}

void PeerAuthV2ConnectionRuntime::caller_thread_main() noexcept
{
    using namespace peer_authentication_v2;
    const auto deadline = Clock::now() + caller_config_.connect_timeout;

    int failure_error = SRT_ENOSERVER;
    int failure_reason = SRT_REJ_TIMEOUT;
    std::array<std::byte, 1500> rx_buf {};

    // One handshake per eligible trusted pin. Each attempt has its own caller
    // socket ID, and so its own Induction and SYN cookie: the listener keys a
    // setup by (endpoint, caller socket ID, cookie), so attempts for different
    // pins never share a setup, and every reply names its attempt by its
    // destination socket ID. Attempts start one after another and stay alive,
    // so a late reply to an earlier pin still completes that attempt.
    {
        struct PinAttempt {
            std::size_t pin_index = 0U;
            std::uint32_t socket_id = 0U;
            Clock::time_point start {};
            Clock::time_point next_induction {};
            std::uint32_t ts_seq = 1U;
            std::unique_ptr<PeerAuthenticationV2Handshake> handshake;
            bool finished = false;
        };
        std::vector<PinAttempt> attempts;
        const auto fresh_socket_id = [&attempts]() noexcept {
            for (;;) {
                const std::uint32_t id = random_nonzero_u31();
                const bool taken = std::any_of(attempts.begin(), attempts.end(),
                    [id](const PinAttempt& a) {
                        return a.socket_id == id;
                    });
                if (!taken) {
                    return id;
                }
            }
        };
        const auto note_failure = [&](const auto& res) noexcept {
            // A timeout keeps the default; a refusal is the better report.
            if (!res.timed_out) {
                failure_error = SRT_ECONNREJ;
                failure_reason = res.rejection_reason != 0
                    ? res.rejection_reason
                    : SRT_REJ_ROGUE;
            }
        };
        try {
            const auto& pins = caller_config_.trusted_pins;
            for (std::size_t i = 0U; i < pins.size(); ++i) {
                const bool duplicate = std::any_of(
                    attempts.begin(), attempts.end(), [&](const PinAttempt& a) {
                        return constant_time_equal(
                            pins[a.pin_index].key_id, pins[i].key_id);
                    });
                if (!duplicate) {
                    PinAttempt attempt {};
                    attempt.pin_index = i;
                    attempts.push_back(std::move(attempt));
                }
            }
        } catch (...) {
            failure_error = SRT_ENOBUF;
            failure_reason = SRT_REJ_RESOURCE;
            goto handshake_failed;
        }
        if (attempts.empty()) {
            failure_error = SRT_ESECFAIL;
            failure_reason = SRT_REJ_ROGUE;
            goto handshake_failed;
        }
        {
            // Start the next pin after 500 ms, or after 250 ms when the
            // connect timeout is too short to give every pin 500 ms.
            const auto started = Clock::now();
            const auto pin_count = static_cast<std::int64_t>(attempts.size());
            const auto stagger = caller_config_.connect_timeout
                    >= pin_attempt_stagger * pin_count
                ? pin_attempt_stagger
                : pin_attempt_stagger / 2;
            for (std::size_t i = 0U; i < attempts.size(); ++i) {
                attempts[i].socket_id = i == 0U ? caller_config_.local_socket_id
                                                : fresh_socket_id();
                attempts[i].start =
                    started + stagger * static_cast<std::int64_t>(i);
                attempts[i].next_induction = attempts[i].start;
            }
        }

        PinAttempt* winner = nullptr;
        std::size_t unfinished = attempts.size();
        while (!stop_requested_.load(std::memory_order_acquire)
            && winner == nullptr && unfinished != 0U
            && Clock::now() < deadline) {
            const auto now = Clock::now();
            for (auto& attempt : attempts) {
                if (attempt.finished || now < attempt.start) {
                    continue;
                }
                if (attempt.handshake == nullptr) {
                    // HSv5 Induction for this attempt's socket ID.
                    if (now >= attempt.next_induction) {
                        Handshake ind {};
                        ind.version = handshake_version_4;
                        ind.encryption_field = 0U;
                        ind.extension_field = 2U;
                        ind.initial_sequence =
                            SequenceNumber {caller_config_.initial_seq_31};
                        ind.maximum_transmission_unit = caller_config_.mtu;
                        ind.flow_window = caller_config_.flow_window_size;
                        ind.request = HandshakeRequest::induction;
                        ind.socket_id = attempt.socket_id;
                        ind.syn_cookie = 0U;
                        ind.peer_address = endpoint_peer_words(peer_endpoint_);
                        std::array<std::byte, induction_packet_size> pkt {};
                        if (encode_induction_packet(
                                ind, 0U, attempt.ts_seq++, pkt)) {
                            (void)channel_->send_datagram(pkt, peer_endpoint_);
                        }
                        attempt.next_induction = now + induction_retry_interval;
                    }
                    continue;
                }
                const auto tick_res = attempt.handshake->tick(now);
                send_packets(tick_res.outgoing);
                if (tick_res.failed) {
                    note_failure(tick_res);
                    attempt.finished = true;
                    --unfinished;
                }
            }
            if (unfinished == 0U) {
                break;
            }

            if (!channel_->socket.wait_readable(5).ready) {
                continue;
            }
            while (!stop_requested_.load(std::memory_order_acquire)
                && winner == nullptr) {
                const auto rec = channel_->socket.receive_from(rx_buf);
                if (rec.error != Error::none) {
                    break;
                }
                if (rec.peer != peer_endpoint_
                    || rec.bytes_transferred < srt_header_size) {
                    continue;
                }
                const auto span = std::span<const std::byte>(
                    rx_buf.data(), rec.bytes_transferred);
                const std::uint32_t w0 = read_u32_be(span, 0U);
                const std::uint32_t dest_id = read_u32_be(span, 12U);
                const auto found = std::find_if(attempts.begin(),
                    attempts.end(), [dest_id](const PinAttempt& a) {
                        return !a.finished && a.socket_id == dest_id;
                    });
                if (found == attempts.end()) {
                    continue;
                }
                PinAttempt& attempt = *found;
                const bool is_handshake_control = (w0 & 0x80000000U) != 0U
                    && ((w0 >> 16U) & 0x7fffU) == ctrl_type_handshake;

                if (attempt.handshake != nullptr) {
                    if (is_handshake_control
                        && rec.bytes_transferred == induction_packet_size) {
                        const auto repeated =
                            decode_handshake(span.subspan(srt_header_size));
                        if (repeated
                            && repeated.handshake.request
                                == HandshakeRequest::induction) {
                            // A reply to an Induction retry sent before the
                            // first reply arrived. It is not a refusal.
                            continue;
                        }
                    }
                    const auto res =
                        attempt.handshake->receive(span, Clock::now());
                    send_packets(res.outgoing);
                    if (res.failed) {
                        note_failure(res);
                        attempt.finished = true;
                        --unfinished;
                    } else if (attempt.handshake->connected()) {
                        winner = &attempt;
                    }
                    continue;
                }

                if (!is_handshake_control
                    || rec.bytes_transferred < induction_packet_size) {
                    continue;
                }
                const auto decoded =
                    decode_handshake(span.subspan(srt_header_size));
                if (!decoded) {
                    continue;
                }
                const auto req_val =
                    static_cast<std::int32_t>(decoded.handshake.request);
                if (req_val >= SRT_REJC_PREDEFINED) {
                    failure_error = SRT_ECONNREJ;
                    failure_reason = req_val;
                    goto handshake_failed;
                }
                if (decoded.handshake.version != handshake_version_5
                    || decoded.handshake.request != HandshakeRequest::induction
                    || decoded.handshake.extension_field != handshake_srt_magic
                    || decoded.handshake.socket_id == 0U
                    || decoded.handshake.syn_cookie == 0U) {
                    continue;
                }
                if (decoded.handshake.socket_id == attempt.socket_id) {
                    // 1-in-2^31 collision: pick fresh caller socket ID.
                    attempt.socket_id = fresh_socket_id();
                    attempt.next_induction = Clock::time_point {};
                    continue;
                }

                // Draft-11 PEERAUTH v2-KEM handshake for this pin
                // (M1 -> M2 -> M3 -> KMREQ/KMRSP).
                bool started_ok = false;
                try {
                    HandshakeV2Config cfg = caller_config_;
                    cfg.local_socket_id = attempt.socket_id;
                    cfg.trusted_pins.assign(
                        1U, caller_config_.trusted_pins[attempt.pin_index]);
                    cfg.listener_discovery_socket_id =
                        decoded.handshake.socket_id;
                    cfg.syn_cookie = decoded.handshake.syn_cookie;
                    cfg.peer_ip_bytes = endpoint_ip_bytes(peer_endpoint_);
                    attempt.handshake =
                        std::make_unique<PeerAuthenticationV2Handshake>(
                            default_crypto_provider());
                    if (attempt.handshake->configure(cfg) == Error::none) {
                        const auto start_res =
                            attempt.handshake->start_caller(Clock::now());
                        if (start_res.error == Error::none
                            && !start_res.failed) {
                            send_packets(start_res.outgoing);
                            started_ok = true;
                        } else {
                            failure_error = SRT_ESECFAIL;
                            failure_reason = start_res.rejection_reason != 0
                                ? start_res.rejection_reason
                                : SRT_REJ_ROGUE;
                        }
                    } else {
                        failure_error = SRT_ESECFAIL;
                        failure_reason = SRT_REJ_ROGUE;
                    }
                } catch (...) {
                    failure_error = SRT_ENOBUF;
                    failure_reason = SRT_REJ_RESOURCE;
                }
                if (!started_ok) {
                    attempt.finished = true;
                    --unfinished;
                }
            }
        }

        if (winner == nullptr) {
            goto handshake_failed;
        }
        // The connection keeps the socket ID of the attempt that completed.
        caller_config_.local_socket_id = winner->socket_id;
        local_socket_id_.store(winner->socket_id, std::memory_order_release);
        PeerAuthenticationV2Handshake& handshake = *winner->handshake;

        auto session = handshake.release_session();
        if (session == nullptr) {
            failure_error = SRT_ESECFAIL;
            failure_reason = SRT_REJ_ROGUE;
            goto handshake_failed;
        }

        std::unique_ptr<PeerAuthenticationV2Runtime> rt;
        try {
            rt = std::make_unique<PeerAuthenticationV2Runtime>(
                session, fec_filter_negotiated_);
        } catch (...) {
            failure_error = SRT_ENOBUF;
            failure_reason = SRT_REJ_RESOURCE;
            goto handshake_failed;
        }
        if (rt->initialize() != Error::none) {
            failure_error = SRT_ESECFAIL;
            failure_reason = SRT_REJ_ROGUE;
            goto handshake_failed;
        }

        // Wipe passphrase copy now that handshake keys are established.
        if (!caller_config_.passphrase.empty()) {
            default_crypto_provider().secure_erase(caller_config_.passphrase);
            caller_config_.passphrase.clear();
        }

        // The key exchange can finish before the listener has run its
        // callback or reserved backlog space. Only an authenticated listener
        // KEEPALIVE confirms admission. Continue servicing initial KM retries.
        std::optional<Clock::time_point> peer_origin;
        while (!stop_requested_.load(std::memory_order_acquire)
            && Clock::now() < deadline) {
            if (!channel_->socket.wait_readable(5).ready) {
                continue;
            }
            const auto packet = channel_->socket.receive_from(rx_buf);
            if (packet.error != Error::none || packet.peer != peer_endpoint_
                || packet.bytes_transferred < srt_header_size) {
                continue;
            }
            const auto arrival = Clock::now();
            auto control =
                rt->on_runtime_control(std::span<const std::byte>(rx_buf.data(),
                                           packet.bytes_transferred),
                    monotonic_ms(arrival));
            send_packets(control.outgoing_controls);
            if (control.aborted) {
                failure_error = SRT_ESECFAIL;
                failure_reason = SRT_REJ_ROGUE;
                goto handshake_failed;
            }
            const auto& inner = control.authenticated_inner_control;
            if (!control.accepted || inner.size() < srt_header_size) {
                continue;
            }
            const auto type = (read_u32_be(inner, 0U) >> 16U) & 0x7fffU;
            if (type == ctrl_type_shutdown) {
                const auto reason = static_cast<int>(read_u32_be(inner, 4U));
                failure_error = SRT_ECONNREJ;
                failure_reason = reason > 0 ? reason : SRT_REJ_PEER;
                goto handshake_failed;
            }
            if (type == ctrl_type_keepalive) {
                peer_origin =
                    arrival - std::chrono::microseconds(read_u32_be(inner, 8U));
                break;
            }
        }
        if (!peer_origin) {
            failure_error = SRT_ENOSERVER;
            failure_reason = SRT_REJ_TIMEOUT;
            goto handshake_failed;
        }

        const auto now = Clock::now();
        {
            std::lock_guard lock(mutex_);
            session_ = session;
            runtime_ = std::move(rt);
            origin_ = *peer_origin;
            last_peer_activity_ = now;
            last_ack_sent_ = now;
            last_nak_sent_ = now;
            last_keepalive_sent_ = now;
            last_acked_rx_next_seq_ = runtime_->rx_delivery().rx_next_seq;
            peer_window_ = session->negotiated_flow_window();
            receive_delay_ = std::chrono::milliseconds(
                negotiated_options(*session).receive_delay_milliseconds);
        }

        // Publish connected state onto SocketRecord (never holding mutex_).
        if (const auto rec = socket_.lock()) {
            std::lock_guard slock(rec->mutex);
            if (rec->state == SRTS_CONNECTING) {
                rec->peer_auth_v2_session = session;
                rec->negotiated_live_options = negotiated_options(*session);
                rec->peer_protocol_socket_id = session->peer_socket_id();
                rec->peer_flow_window_packets =
                    session->negotiated_flow_window();
                rec->connection_initial_sequence =
                    session->local_initial_seq_31();
                rec->peer_connection_initial_sequence =
                    session->peer_initial_seq_31();
                rec->peer_srt_version = session->peer_srt_version();
                rec->public_options.maximum_payload_size =
                    static_cast<std::int32_t>(
                        compute_v2_max_data_payload(rec->public_options,
                            session->negotiated_mtu(), peer_endpoint_.family));
                {
                    std::lock_guard rlock(mutex_);
                    max_payload_size_ = static_cast<std::uint32_t>(
                        rec->public_options.maximum_payload_size);
                    connected_ = !local_closed_;
                    connect_error_ = SRT_SUCCESS;
                }
                rec->open_time_microseconds = srt_time_now();
                rec->state = SRTS_CONNECTED;
                rec->connect_error = SRT_SUCCESS;
            }
        }
        {
            std::lock_guard lock(mutex_);
            handshake_done_ = true;
        }
        cv_.notify_all();
        if (readiness_source_ != nullptr) {
            ReadinessSignal::notify(*readiness_source_);
        }
        ReadinessSignal::notify();
    }

    // Phase C: Live operational event loop (DATA, ACP1 v2 controls, timers).
    while (!stop_requested_.load(std::memory_order_acquire)) {
        const auto waited = channel_->socket.wait_readable(5);
        std::vector<std::vector<std::byte>> to_send;
        bool notify_readiness = false;
        const auto now = Clock::now();
        if (waited.ready) {
            while (!stop_requested_.load(std::memory_order_acquire)) {
                const auto rec = channel_->socket.receive_from(rx_buf);
                if (rec.error != Error::none) {
                    break;
                }
                if (rec.peer != peer_endpoint_
                    || rec.bytes_transferred < srt_header_size) {
                    continue;
                }
                std::lock_guard lock(mutex_);
                handle_connected_datagram_locked(
                    std::span<const std::byte>(
                        rx_buf.data(), rec.bytes_transferred),
                    now, to_send);
                notify_readiness = true;
            }
        }
        {
            std::lock_guard lock(mutex_);
            flush_timers_locked(Clock::now(), to_send);
            if (broken_ || local_closed_ || playout_due_locked(Clock::now())) {
                notify_readiness = true;
            }
        }
        send_packets(to_send);
        if (notify_readiness) {
            cv_.notify_all();
            if (readiness_source_ != nullptr) {
                ReadinessSignal::notify(*readiness_source_);
            }
        }
        bool is_done = false;
        {
            std::lock_guard lock(mutex_);
            is_done = local_closed_ || broken_;
        }
        if (is_done) {
            break;
        }
    }
    return;

handshake_failed:
    if (!caller_config_.passphrase.empty()) {
        default_crypto_provider().secure_erase(caller_config_.passphrase);
        caller_config_.passphrase.clear();
    }
    {
        std::lock_guard lock(mutex_);
        connected_ = false;
        broken_ = true;
        connect_error_ = failure_error;
        rejection_reason_ = failure_reason;
    }
    srt_connect_callback_fn* cb = nullptr;
    void* cb_opaque = nullptr;
    int cb_token = -1;
    SRTSOCKET cb_handle = SRT_INVALID_SOCK;
    if (const auto rec = socket_.lock()) {
        std::lock_guard slock(rec->mutex);
        if (rec->state == SRTS_CONNECTING) {
            rec->state = SRTS_BROKEN;
            rec->connect_error = failure_error;
            rec->rejection_reason = failure_reason;
            cb = rec->connect_callback;
            cb_opaque = rec->connect_callback_opaque;
            cb_token = rec->connect_callback_token;
            cb_handle = static_cast<SRTSOCKET>(rec->protocol_socket_id);
        }
    }
    {
        std::lock_guard lock(mutex_);
        handshake_done_ = true;
    }
    cv_.notify_all();
    if (readiness_source_ != nullptr) {
        ReadinessSignal::notify(*readiness_source_);
    }
    ReadinessSignal::notify();

    if (!stop_requested_.load(std::memory_order_acquire) && cb != nullptr
        && cb_handle != SRT_INVALID_SOCK && failure_error != SRT_SUCCESS
        && failure_error != SRT_ESCLOSED) {
        sockaddr_storage addr_storage {};
        int addr_len = static_cast<int>(sizeof(addr_storage));
        if (write_ip_endpoint(peer_endpoint_,
                reinterpret_cast<sockaddr*>(&addr_storage), &addr_len)
            == 0) {
            RuntimeCallbackScope scope;
            try {
                cb(cb_opaque, cb_handle, failure_error,
                    reinterpret_cast<const sockaddr*>(&addr_storage), cb_token);
            } catch (...) {
                // User callbacks must not unwind through the I/O thread.
            }
        }
    }
}

void PeerAuthV2ConnectionRuntime::on_datagram(
    std::span<const std::byte> datagram, IpEndpoint peer,
    Clock::time_point now) noexcept
{
    if (peer != peer_endpoint_ || datagram.size() < srt_header_size) {
        return;
    }
    std::vector<std::vector<std::byte>> to_send;
    {
        std::lock_guard lock(mutex_);
        if (!connected_ || local_closed_ || broken_ || runtime_ == nullptr) {
            return;
        }
        handle_connected_datagram_locked(datagram, now, to_send);
    }
    send_packets(to_send);
    cv_.notify_all();
    if (readiness_source_ != nullptr) {
        ReadinessSignal::notify(*readiness_source_);
    }
}

void PeerAuthV2ConnectionRuntime::poll_timers(Clock::time_point now) noexcept
{
    std::vector<std::vector<std::byte>> to_send;
    bool notify = false;
    {
        std::lock_guard lock(mutex_);
        if (!connected_ || local_closed_ || broken_ || runtime_ == nullptr) {
            return;
        }
        const bool was_broken = broken_;
        flush_timers_locked(now, to_send);
        notify = playout_due_locked(now) || !to_send.empty()
            || (!was_broken && broken_);
    }
    send_packets(to_send);
    if (notify) {
        cv_.notify_all();
        if (readiness_source_ != nullptr) {
            ReadinessSignal::notify(*readiness_source_);
        }
    }
}

void PeerAuthV2ConnectionRuntime::handle_connected_datagram_locked(
    std::span<const std::byte> datagram, Clock::time_point now,
    std::vector<std::vector<std::byte>>& to_send) noexcept
{
    if (runtime_ == nullptr || session_ == nullptr || runtime_->aborted()) {
        return;
    }
    const std::uint64_t now_ms = monotonic_ms(now);
    const std::uint32_t word0 = read_u32_be(datagram, 0U);

    if ((word0 & 0x80000000U) != 0U) {
        auto out = runtime_->on_runtime_control(datagram, now_ms);
        for (auto& pkt : out.outgoing_controls) {
            try {
                to_send.push_back(std::move(pkt));
            } catch (...) {
            }
        }
        if (out.aborted) {
            mark_broken_locked(false);
            return;
        }
        if (!out.accepted) {
            return;
        }
        last_peer_activity_ = now;
        if (out.ack_advanced) {
            last_tx_progress_ = now;
            stats_.note_control_received(ControlType::acknowledgement);
            const std::uint32_t una = session_->tx_rotation().snd_una_seq;
            for (auto it = tx_ttl_deadlines_.begin();
                it != tx_ttl_deadlines_.end();) {
                if (peer_authentication_v2::seq_dist_31(una, it->first)
                    >= peer_authentication_v2::maximum_flow_window_exclusive) {
                    it = tx_ttl_deadlines_.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto it = tx_unacked_payload_sizes_.begin();
                it != tx_unacked_payload_sizes_.end();) {
                if (peer_authentication_v2::seq_dist_31(una, it->first)
                    >= peer_authentication_v2::maximum_flow_window_exclusive) {
                    it = tx_unacked_payload_sizes_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if (!out.delivered.empty()) {
            ingest_delivered_locked(out.delivered);
            ack_dirty_ = true;
        }
        if (out.authenticated_inner_control.size() >= srt_header_size) {
            const auto inner =
                std::span<const std::byte>(out.authenticated_inner_control);
            const std::uint32_t iw0 = read_u32_be(inner, 0U);
            const std::uint16_t itype =
                static_cast<std::uint16_t>((iw0 >> 16U) & 0x7fffU);
            const auto cif = inner.subspan(srt_header_size);
            if (itype == ctrl_type_ack && cif.size() >= 16U
                && read_u32_be(cif, 0U)
                    == session_->tx_rotation().snd_una_seq) {
                // A reordered window update at the same cumulative position
                // can only return credit, never take it back.
                const auto available = std::min(
                    read_u32_be(cif, 12U), session_->negotiated_flow_window());
                peer_window_ = out.ack_advanced
                    ? available
                    : std::max(peer_window_, available);
            } else if (itype == ctrl_type_nak) {
                stats_.note_control_received(
                    ControlType::negative_acknowledgement);
                handle_nak_locked(cif, to_send);
            } else if (itype == ctrl_type_shutdown) {
                stats_.note_control_received(ControlType::shutdown);
                mark_broken_locked(true);
            } else if (itype == ctrl_type_keepalive) {
                stats_.note_control_received(ControlType::keepalive);
                // Refresh a lost cumulative ACK or window update on idle links.
                if (runtime_->rx_delivery().rx_next_seq
                    != session_->peer_initial_seq_31()) {
                    ack_dirty_ = true;
                }
            }
        }
        return;
    }

    // Reserve room for every missing position before an out-of-order
    // packet. The reorder buffer and unread application data share one bound.
    const auto ahead = peer_authentication_v2::seq_dist_31(
        runtime_->rx_delivery().rx_next_seq, word0);
    if (ahead + unread_packets_ >= session_->negotiated_flow_window()) {
        return;
    }
    // Data packet (F=0).
    const std::size_t loss_before = runtime_->rx_delivery().loss_list.size();
    auto out = runtime_->on_wire_data_packet(datagram, now_ms);
    if (!out.accepted) {
        if (datagram.size() > srt_header_size + 16U) {
            stats_.note_receiver_undecryptable(
                datagram.size() - srt_header_size - 16U);
        }
        return;
    }
    last_peer_activity_ = now;
    if (out.is_fec_parity) {
        return;
    }
    const std::size_t wire_payload = datagram.size() > srt_header_size + 16U
        ? datagram.size() - srt_header_size - 16U
        : 0U;
    const bool rexmit =
        (std::to_integer<std::uint8_t>(datagram[4]) & 0x04U) != 0U;
    stats_.note_data_received(wire_payload, !out.delivered.empty(), rexmit);
    if (!out.delivered.empty()) {
        ingest_delivered_locked(out.delivered);
    }

    const std::uint32_t cur_rx_next = runtime_->rx_delivery().rx_next_seq;
    if (cur_rx_next != last_acked_rx_next_seq_) {
        ack_dirty_ = true;
        ++rx_packets_since_ack_;
        if (rx_packets_since_ack_ >= 16U
            || now - last_ack_sent_ >= ack_flush_interval) {
            queue_ack_locked(now, to_send);
        }
    }

    const auto& losses = runtime_->rx_delivery().loss_list;
    if (!losses.empty()
        && (losses.size() > loss_before
            || now - last_nak_sent_ >= nak_retry_interval)) {
        std::vector<std::byte> nak_cif;
        try {
            const std::size_t count =
                std::min(losses.size(), max_nak_entries_per_packet);
            nak_cif.resize(count * 4U);
            std::size_t idx = 0U;
            for (const std::uint32_t seq : losses) {
                if (idx >= count) {
                    break;
                }
                write_u32_be(nak_cif, idx * 4U, seq & 0x7fffffffU);
                ++idx;
            }
            const auto inner_nak = encode_inner_control(ctrl_type_nak, 0U,
                static_cast<std::uint32_t>(now_ms * 1000ULL),
                session_->peer_socket_id(), nak_cif);
            std::vector<std::byte> wrapped_nak;
            if (session_->seal_control(inner_nak, wrapped_nak) == Error::none) {
                to_send.push_back(std::move(wrapped_nak));
                stats_.note_control_sent(ControlType::negative_acknowledgement);
                last_nak_sent_ = now;
            }
        } catch (...) {
        }
    }
}

void PeerAuthV2ConnectionRuntime::handle_nak_locked(
    std::span<const std::byte> cif,
    std::vector<std::vector<std::byte>>& to_send) noexcept
{
    if (runtime_ == nullptr || (cif.size() % 4U) != 0U) {
        return;
    }
    std::size_t emitted = 0U;
    std::size_t offset = 0U;
    while (
        offset + 4U <= cif.size() && emitted < max_nak_retransmits_per_packet) {
        const std::uint32_t w = read_u32_be(cif, offset);
        offset += 4U;
        if ((w & 0x80000000U) == 0U) {
            const std::uint32_t seq = w & 0x7fffffffU;
            std::vector<std::byte> rexmit;
            if (runtime_->build_retransmission(seq, rexmit) == Error::none) {
                try {
                    const std::size_t plen =
                        rexmit.size() > srt_header_size + 16U
                        ? rexmit.size() - srt_header_size - 16U
                        : 0U;
                    to_send.push_back(std::move(rexmit));
                    stats_.note_data_sent(plen, true);
                    stats_.note_sender_loss(1U, plen);
                    ++emitted;
                } catch (...) {
                    break;
                }
            }
        } else if (offset + 4U <= cif.size()) {
            const std::uint32_t first = w & 0x7fffffffU;
            const std::uint32_t last = read_u32_be(cif, offset) & 0x7fffffffU;
            offset += 4U;
            const std::uint32_t span =
                peer_authentication_v2::seq_dist_31(first, last);
            const std::uint32_t limit = std::min<std::uint32_t>(span,
                static_cast<std::uint32_t>(
                    max_nak_retransmits_per_packet - emitted));
            for (std::uint32_t d = 0U;
                d <= limit && emitted < max_nak_retransmits_per_packet; ++d) {
                const std::uint32_t seq = (first + d) & 0x7fffffffU;
                std::vector<std::byte> rexmit;
                if (runtime_->build_retransmission(seq, rexmit)
                    == Error::none) {
                    try {
                        const std::size_t plen =
                            rexmit.size() > srt_header_size + 16U
                            ? rexmit.size() - srt_header_size - 16U
                            : 0U;
                        to_send.push_back(std::move(rexmit));
                        stats_.note_data_sent(plen, true);
                        stats_.note_sender_loss(1U, plen);
                        ++emitted;
                    } catch (...) {
                        break;
                    }
                }
            }
        }
    }
}

PeerAuthV2ConnectionRuntime::Clock::time_point
PeerAuthV2ConnectionRuntime::delivery_time_locked(
    std::uint32_t timestamp) const noexcept
{
    // Extend the peer's wrapping microsecond timestamp to the epoch nearest
    // the local session clock. This also handles long idle gaps between packets.
    const auto now = Clock::now();
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::microseconds>(now - origin_);
    const auto delta = static_cast<std::int32_t>(
        timestamp - static_cast<std::uint32_t>(elapsed.count()));
    return now + std::chrono::microseconds(delta) + receive_delay_;
}

bool PeerAuthV2ConnectionRuntime::readable_locked(
    Clock::time_point now) const noexcept
{
    return !rx_messages_.empty()
        && (receive_delay_.count() == 0
            || rx_messages_.front().delivery_time <= now);
}

bool PeerAuthV2ConnectionRuntime::playout_due_locked(
    Clock::time_point now) noexcept
{
    if (!playout_pending_ || !readable_locked(now)) {
        return false;
    }
    playout_pending_ = false;
    return true;
}

void PeerAuthV2ConnectionRuntime::ingest_delivered_locked(
    peer_authentication_v2::RxDeliveryWindowV2::DeliveryBatch&
        delivered) noexcept
{
    try {
        for (auto& pkt : delivered) {
            if (unread_packets_ >= session_->negotiated_flow_window()) {
                mark_broken_locked(false);
                return;
            }
            if (!message_api_ || pkt.pp == 3U || pkt.pp == 2U) {
                unread_packets_ -= reassembly_packets_;
                reassembly_packets_ = 0U;
                reassembly_buf_.clear();
                if (message_api_ && pkt.pp == 2U) {
                    reassembly_msg_no_ = pkt.msg_no;
                    reassembly_first_seq_ = pkt.seq;
                    reassembly_timestamp_ = pkt.timestamp;
                    reassembly_buf_ = std::move(pkt.payload);
                    ++reassembly_packets_;
                    ++unread_packets_;
                    continue;
                }
                rx_messages_.push_back({std::move(pkt.payload), pkt.seq,
                    pkt.msg_no, delivery_time_locked(pkt.timestamp)});
                ++unread_packets_;
            } else if (reassembly_packets_ != 0U
                && pkt.msg_no == reassembly_msg_no_) {
                reassembly_buf_.insert(reassembly_buf_.end(),
                    pkt.payload.begin(), pkt.payload.end());
                ++reassembly_packets_;
                ++unread_packets_;
                if (pkt.pp == 1U) {
                    rx_messages_.push_back({std::move(reassembly_buf_),
                        reassembly_first_seq_, reassembly_msg_no_,
                        delivery_time_locked(reassembly_timestamp_),
                        reassembly_packets_});
                    reassembly_packets_ = 0U;
                }
            } else {
                unread_packets_ -= reassembly_packets_;
                reassembly_packets_ = 0U;
                reassembly_buf_.clear();
            }
        }
        playout_pending_ =
            !rx_messages_.empty() && !readable_locked(Clock::now());
    } catch (...) {
        // Never acknowledge delivery after failing to enqueue the payload.
        mark_broken_locked(false);
    }
}

void PeerAuthV2ConnectionRuntime::queue_ack_locked(Clock::time_point now,
    std::vector<std::vector<std::byte>>& to_send) noexcept
{
    if (broken_) {
        return;
    }
    std::vector<std::byte> packet;
    const auto available = session_->negotiated_flow_window()
        - static_cast<std::uint32_t>(unread_packets_);
    if (runtime_->build_wrapped_ack(
            static_cast<std::uint32_t>(monotonic_ms(now) * 1000ULL), packet,
            available)
        != Error::none) {
        return;
    }
    try {
        to_send.push_back(std::move(packet));
        stats_.note_control_sent(ControlType::acknowledgement);
        last_acked_rx_next_seq_ = runtime_->rx_delivery().rx_next_seq;
        rx_packets_since_ack_ = 0U;
        ack_dirty_ = false;
        last_ack_sent_ = now;
    } catch (...) {
    }
}

void PeerAuthV2ConnectionRuntime::flush_timers_locked(Clock::time_point now,
    std::vector<std::vector<std::byte>>& to_send) noexcept
{
    if (runtime_ == nullptr || session_ == nullptr || broken_
        || local_closed_) {
        return;
    }
    const std::uint64_t now_ms = monotonic_ms(now);

    // Peer idle timeout check.
    if (now - last_peer_activity_
        >= std::chrono::milliseconds(peer_idle_timeout_ms_)) {
        mark_broken_locked(false);
        return;
    }

    // Runtime KMREQ_V2 retries + Mode-2 RX slot expiry.
    (void)runtime_->tick(now_ms, to_send);

    // Delayed ACK flush so sender ACK-drains quickly in Mode 1 & Mode 2.
    const std::uint32_t cur_rx_next = runtime_->rx_delivery().rx_next_seq;
    if ((ack_dirty_ || cur_rx_next != last_acked_rx_next_seq_)
        && now - last_ack_sent_ >= ack_flush_interval) {
        queue_ack_locked(now, to_send);
    }

    // Periodic NAK retry if gaps remain unrecovered.
    const auto& losses = runtime_->rx_delivery().loss_list;
    if (!losses.empty() && now - last_nak_sent_ >= nak_retry_interval) {
        std::vector<std::byte> nak_cif;
        try {
            const std::size_t count =
                std::min(losses.size(), max_nak_entries_per_packet);
            nak_cif.resize(count * 4U);
            std::size_t idx = 0U;
            for (const std::uint32_t seq : losses) {
                if (idx >= count) {
                    break;
                }
                write_u32_be(nak_cif, idx * 4U, seq & 0x7fffffffU);
                ++idx;
            }
            const auto inner_nak = encode_inner_control(ctrl_type_nak, 0U,
                static_cast<std::uint32_t>(now_ms * 1000ULL),
                session_->peer_socket_id(), nak_cif);
            std::vector<std::byte> wrapped_nak;
            if (session_->seal_control(inner_nak, wrapped_nak) == Error::none) {
                to_send.push_back(std::move(wrapped_nak));
                stats_.note_control_sent(ControlType::negative_acknowledgement);
                last_nak_sent_ = now;
            }
        } catch (...) {
        }
    }

    // Mode-2 finite-TTL TX drops -> 0x7f05(DROPREQ).
    if (session_->tx_rotation().late_drop_active
        && !tx_ttl_deadlines_.empty()) {
        std::vector<std::uint32_t> expired;
        try {
            for (const auto& [seq, exp] : tx_ttl_deadlines_) {
                if (now >= exp) {
                    expired.push_back(seq);
                }
            }
        } catch (...) {
        }
        for (const std::uint32_t seq : expired) {
            std::vector<std::byte> dropreq_pkt;
            std::vector<std::vector<std::byte>> rot_ctrls;
            if (runtime_->drop_expired_tx_positions(seq, seq,
                    static_cast<std::uint32_t>(now_ms * 1000ULL), now_ms,
                    dropreq_pkt, rot_ctrls)
                == Error::none) {
                tx_ttl_deadlines_.erase(seq);
                const auto psz_it = tx_unacked_payload_sizes_.find(seq);
                const std::size_t plen =
                    psz_it != tx_unacked_payload_sizes_.end() ? psz_it->second
                                                              : 0U;
                if (psz_it != tx_unacked_payload_sizes_.end()) {
                    tx_unacked_payload_sizes_.erase(psz_it);
                }
                stats_.note_sender_message_ttl_drop(1U, plen);
                try {
                    to_send.push_back(std::move(dropreq_pkt));
                    for (auto& c : rot_ctrls) {
                        to_send.push_back(std::move(c));
                    }
                } catch (...) {
                }
            }
        }
    }

    // A missing final DATA packet produces no gap and thus no NAK.
    // Probe only the oldest outstanding position, using the ARQ cache.
    const auto retry =
        std::max(std::chrono::milliseconds(200), session_->smoothed_rtt() * 4);
    const bool stalled =
        !tx_unacked_payload_sizes_.empty() && now - last_tx_progress_ >= retry;
    if (stalled) {
        std::array<std::byte, 4> request {};
        write_u32_be(request, 0U, session_->tx_rotation().snd_una_seq);
        handle_nak_locked(request, to_send);
        last_tx_progress_ = now;
    }

    // Prompt an authenticated ACK refresh on a stalled flight as well
    // as on idle links. A replayed DATA packet alone cannot do this.
    if (stalled || now - last_keepalive_sent_ >= keepalive_interval) {
        try {
            const auto inner_ka = encode_inner_control(ctrl_type_keepalive, 0U,
                static_cast<std::uint32_t>(now_ms * 1000ULL),
                session_->peer_socket_id());
            std::vector<std::byte> wrapped_ka;
            if (session_->seal_control(inner_ka, wrapped_ka) == Error::none) {
                to_send.push_back(std::move(wrapped_ka));
                stats_.note_control_sent(ControlType::keepalive);
                last_keepalive_sent_ = now;
            }
        } catch (...) {
        }
    }
}

void PeerAuthV2ConnectionRuntime::mark_broken_locked(
    bool peer_shutdown) noexcept
{
    if (peer_shutdown) {
        peer_closed_ = true;
    } else {
        broken_ = true;
    }
    if (readiness_source_ != nullptr) {
        ReadinessSignal::notify(*readiness_source_);
    }
}

MessageIoResult PeerAuthV2ConnectionRuntime::send_message(
    std::span<const std::byte> bytes, std::int64_t source_time_microseconds,
    bool in_order, bool blocking, std::int32_t timeout_milliseconds,
    std::int32_t msg_ttl_milliseconds) noexcept
{
    MessageIoResult res {};
    if (bytes.empty()) {
        res.status = MessageIoStatus::invalid_state;
        return res;
    }

    const auto deadline = (blocking && timeout_milliseconds >= 0)
        ? std::optional<Clock::time_point>(
              Clock::now() + std::chrono::milliseconds(timeout_milliseconds))
        : std::nullopt;

    std::size_t offset = 0U;
    std::uint32_t msg_no = 0U;
    SequenceNumber first_seq {};
    bool first_chunk = true;

    const auto finish = [&](MessageIoStatus status) {
        if (!message_api_ && offset != 0U) {
            res.status = MessageIoStatus::success;
            res.bytes = offset;
        } else {
            res.status = status;
        }
        return res;
    };

    std::vector<std::vector<std::byte>> to_send;
    std::unique_lock lock(mutex_);
    while (offset < bytes.size()) {
        for (;;) {
            if (local_closed_) {
                return finish(MessageIoStatus::local_closed);
            }
            if (peer_closed_) {
                return finish(MessageIoStatus::peer_closed);
            }
            if (broken_ || !connected_ || runtime_ == nullptr
                || session_ == nullptr || runtime_->aborted()) {
                return finish(MessageIoStatus::broken);
            }
            if (!session_->publication_gate().tx_enabled()) {
                return finish(MessageIoStatus::invalid_state);
            }
            if (!runtime_->can_queue_message(msg_ttl_milliseconds)) {
                return finish(MessageIoStatus::invalid_state);
            }
            // Reserve the whole message before sealing its first fragment.
            // Keep the lock across fragments to prevent interleaved writes.
            const auto needed = message_api_
                ? 1U + (bytes.size() - offset - 1U) / max_payload_size_
                : 1U;
            if (needed > session_->negotiated_flow_window()
                || needed > session_->tx_rotation().ceiling_per_sek) {
                return finish(MessageIoStatus::buffer_too_small);
            }
            if (tx_can_accept_locked(needed)) {
                break;
            }
            if (!blocking) {
                if (readiness_source_ != nullptr) {
                    readiness_source_->note_not_ready(SRT_EPOLL_OUT);
                }
                return finish(MessageIoStatus::would_block);
            }
            if (deadline.has_value()) {
                if (cv_.wait_until(lock, *deadline)
                    == std::cv_status::timeout) {
                    return finish(MessageIoStatus::timeout);
                }
            } else {
                cv_.wait(lock);
            }
        }

        if (first_chunk) {
            msg_no = next_msg_no_;
            next_msg_no_ =
                (next_msg_no_ >= 0x03ffffffU) ? 1U : (next_msg_no_ + 1U);
        }

        const std::size_t chunk_len =
            std::min<std::size_t>(bytes.size() - offset, max_payload_size_);
        const bool is_last = (offset + chunk_len == bytes.size());
        std::uint8_t pp = 0U;
        if (first_chunk && is_last) {
            pp = 3U;
        } else if (first_chunk) {
            pp = 2U;
        } else if (is_last) {
            pp = 1U;
        } else {
            pp = 0U;
        }

        const auto now = Clock::now();
        const std::uint64_t now_ms = monotonic_ms(now);
        const auto origin_us =
            std::chrono::duration_cast<std::chrono::microseconds>(
                origin_.time_since_epoch())
                .count();
        const auto source_us = source_time_microseconds > 0
            ? source_time_microseconds
            : std::chrono::duration_cast<std::chrono::microseconds>(
                  now.time_since_epoch())
                  .count();
        const auto ts = static_cast<std::uint32_t>(
            std::max<std::int64_t>(0, source_us - origin_us));
        peer_authentication_v2::PeerAuthenticationV2Runtime::SealedDataResult
            sealed {};
        runtime_->seal_data_packet(pp, in_order, msg_no, ts,
            bytes.subspan(offset, chunk_len), now_ms, sealed);
        for (auto& ctrl : sealed.outgoing_controls) {
            try {
                to_send.push_back(std::move(ctrl));
            } catch (...) {
                mark_broken_locked(false);
                return finish(MessageIoStatus::broken);
            }
        }
        if (sealed.error == Error::would_block) {
            if (!to_send.empty()) {
                lock.unlock();
                send_packets(to_send);
                to_send.clear();
                lock.lock();
                continue;
            }
            if (!blocking) {
                if (readiness_source_ != nullptr) {
                    readiness_source_->note_not_ready(SRT_EPOLL_OUT);
                }
                return finish(MessageIoStatus::would_block);
            }
            if (deadline.has_value()) {
                if (cv_.wait_until(lock, *deadline)
                    == std::cv_status::timeout) {
                    return finish(MessageIoStatus::timeout);
                }
            } else {
                cv_.wait(lock);
            }
            continue;
        }
        if (sealed.error != Error::none) {
            mark_broken_locked(false);
            return finish(MessageIoStatus::broken);
        }
        if (first_chunk) {
            first_seq = SequenceNumber {sealed.seq_31};
            first_chunk = false;
        }
        try {
            if (tx_unacked_payload_sizes_.empty()) {
                last_tx_progress_ = now;
            }
            tx_unacked_payload_sizes_[sealed.seq_31] = chunk_len;
            if (msg_ttl_milliseconds >= 0) {
                tx_ttl_deadlines_[sealed.seq_31] =
                    now + std::chrono::milliseconds(msg_ttl_milliseconds);
            }
            to_send.push_back(std::move(sealed.wire_packet));
        } catch (...) {
            mark_broken_locked(false);
            return finish(MessageIoStatus::broken);
        }
        stats_.note_data_sent(chunk_len, false);
        offset += chunk_len;
        if (!tx_can_accept_locked()) {
            readiness_source_->note_not_ready(SRT_EPOLL_OUT);
            ReadinessSignal::notify(*readiness_source_);
        }
        if (!message_api_ || is_last) {
            lock.unlock();
            send_packets(to_send);
            to_send.clear();
            if (!is_last) {
                lock.lock();
            }
        }
    }

    res.status = MessageIoStatus::success;
    res.bytes = offset;
    res.message_number = msg_no;
    res.first_sequence = first_seq;
    return res;
}

MessageIoResult PeerAuthV2ConnectionRuntime::send_stream(
    std::span<const std::byte> bytes, bool blocking,
    std::int32_t timeout_milliseconds) noexcept
{
    return send_message(bytes, 0, true, blocking, timeout_milliseconds, -1);
}

MessageIoResult PeerAuthV2ConnectionRuntime::receive_message(
    std::span<std::byte> buffer, bool blocking,
    std::int32_t timeout_milliseconds) noexcept
{
    MessageIoResult res {};
    const auto deadline = (blocking && timeout_milliseconds >= 0)
        ? std::optional<Clock::time_point>(
              Clock::now() + std::chrono::milliseconds(timeout_milliseconds))
        : std::nullopt;

    std::unique_lock lock(mutex_);
    for (;;) {
        if (local_closed_) {
            res.status = MessageIoStatus::local_closed;
            return res;
        }
        if (session_ != nullptr && !session_->publication_gate().rx_enabled()) {
            res.status = MessageIoStatus::invalid_state;
            return res;
        }
        if (readable_locked(Clock::now())) {
            auto msg = std::move(rx_messages_.front());
            rx_messages_.pop_front();
            unread_packets_ -= msg.packets;
            ack_dirty_ = true;
            playout_pending_ =
                !rx_messages_.empty() && !readable_locked(Clock::now());
            if (rx_messages_.empty() || playout_pending_) {
                readiness_source_->note_not_ready(SRT_EPOLL_IN);
                ReadinessSignal::notify(*readiness_source_);
            }
            const std::size_t copy_len =
                std::min(buffer.size(), msg.payload.size());
            if (copy_len > 0U) {
                std::memcpy(buffer.data(), msg.payload.data(), copy_len);
            }
            res.status = MessageIoStatus::success;
            res.bytes = copy_len;
            res.first_sequence = SequenceNumber {msg.first_seq};
            res.message_number = msg.msg_no;
            res.source_time_microseconds =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    msg.delivery_time.time_since_epoch())
                    .count();
            return res;
        }
        if (peer_closed_ && rx_messages_.empty()) {
            res.status = MessageIoStatus::peer_closed;
            return res;
        }
        if (broken_ || !connected_ || runtime_ == nullptr
            || runtime_->aborted()) {
            res.status = MessageIoStatus::broken;
            return res;
        }
        if (!blocking) {
            if (readiness_source_ != nullptr) {
                readiness_source_->note_not_ready(SRT_EPOLL_IN);
            }
            res.status = MessageIoStatus::would_block;
            return res;
        }
        if (!rx_messages_.empty()
            && (!deadline || rx_messages_.front().delivery_time < *deadline)) {
            cv_.wait_until(lock, rx_messages_.front().delivery_time);
        } else if (deadline.has_value()) {
            if (cv_.wait_until(lock, *deadline) == std::cv_status::timeout) {
                res.status = MessageIoStatus::timeout;
                return res;
            }
        } else {
            cv_.wait(lock);
        }
    }
}

MessageIoResult PeerAuthV2ConnectionRuntime::receive_stream(
    std::span<std::byte> buffer, bool blocking,
    std::int32_t timeout_milliseconds) noexcept
{
    MessageIoResult res {};
    const auto deadline = (blocking && timeout_milliseconds >= 0)
        ? std::optional<Clock::time_point>(
              Clock::now() + std::chrono::milliseconds(timeout_milliseconds))
        : std::nullopt;

    std::unique_lock lock(mutex_);
    for (;;) {
        if (local_closed_) {
            res.status = MessageIoStatus::local_closed;
            return res;
        }
        if (session_ != nullptr && !session_->publication_gate().rx_enabled()) {
            res.status = MessageIoStatus::invalid_state;
            return res;
        }
        if (readable_locked(Clock::now())) {
            while (res.bytes < buffer.size() && readable_locked(Clock::now())) {
                const auto& chunk = rx_messages_.front().payload;
                const auto count = std::min(
                    buffer.size() - res.bytes, chunk.size() - stream_offset_);
                if (count != 0U) {
                    std::memcpy(buffer.data() + res.bytes,
                        chunk.data() + stream_offset_, count);
                }
                res.bytes += count;
                stream_offset_ += count;
                if (stream_offset_ == chunk.size()) {
                    rx_messages_.pop_front();
                    stream_offset_ = 0U;
                    --unread_packets_;
                    ack_dirty_ = true;
                }
            }
            playout_pending_ =
                !rx_messages_.empty() && !readable_locked(Clock::now());
            if (rx_messages_.empty() || playout_pending_) {
                readiness_source_->note_not_ready(SRT_EPOLL_IN);
                ReadinessSignal::notify(*readiness_source_);
            }
            res.status = MessageIoStatus::success;
            return res;
        }
        if (peer_closed_ && rx_messages_.empty()) {
            res.status = MessageIoStatus::peer_closed;
            return res;
        }
        if (broken_ || !connected_ || runtime_ == nullptr
            || runtime_->aborted()) {
            res.status = MessageIoStatus::broken;
            return res;
        }
        if (!blocking) {
            if (readiness_source_ != nullptr) {
                readiness_source_->note_not_ready(SRT_EPOLL_IN);
            }
            res.status = MessageIoStatus::would_block;
            return res;
        }
        if (!rx_messages_.empty()
            && (!deadline || rx_messages_.front().delivery_time < *deadline)) {
            cv_.wait_until(lock, rx_messages_.front().delivery_time);
        } else if (deadline.has_value()) {
            if (cv_.wait_until(lock, *deadline) == std::cv_status::timeout) {
                res.status = MessageIoStatus::timeout;
                return res;
            }
        } else {
            cv_.wait(lock);
        }
    }
}

SocketReadinessSnapshot PeerAuthV2ConnectionRuntime::readiness(
    bool socket_broken) const noexcept
{
    SocketReadinessSnapshot snap {};
    snap.exists = true;
    snap.source = readiness_source_;
    std::lock_guard lock(mutex_);
    const bool has_rx = readable_locked(Clock::now());
    const bool is_term = socket_broken || broken_ || local_closed_
        || (runtime_ != nullptr && runtime_->aborted());
    if (has_rx || (peer_closed_ && rx_messages_.empty())) {
        snap.events |= SRT_EPOLL_IN;
    }
    if (is_term) {
        snap.events |= SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
        return snap;
    }
    if (peer_closed_) {
        snap.events |= SRT_EPOLL_ERR;
    }
    if (tx_can_accept_locked()) {
        snap.events |= SRT_EPOLL_OUT;
    }
    return snap;
}

bool PeerAuthV2ConnectionRuntime::terminal() const noexcept
{
    std::lock_guard lock(mutex_);
    return broken_ || local_closed_ || peer_closed_
        || (runtime_ != nullptr && runtime_->aborted());
}

std::int32_t PeerAuthV2ConnectionRuntime::snd_data_packets() const noexcept
{
    std::lock_guard lock(mutex_);
    if (runtime_ == nullptr) {
        return 0;
    }
    return static_cast<std::int32_t>(std::min<std::size_t>(
        runtime_->arq_cache_size(),
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())));
}

std::int32_t PeerAuthV2ConnectionRuntime::rcv_data_packets() const noexcept
{
    std::lock_guard lock(mutex_);
    const std::size_t count = unread_packets_
        + (runtime_ ? runtime_->rx_delivery().rx_buf.size() : 0U);
    return static_cast<std::int32_t>(std::min<std::size_t>(count,
        static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max())));
}

SenderBufferStatus
PeerAuthV2ConnectionRuntime::sender_buffer_status() const noexcept
{
    std::lock_guard lock(mutex_);
    SenderBufferStatus status {};
    status.packets = tx_unacked_payload_sizes_.size();
    for (const auto& [seq, sz] : tx_unacked_payload_sizes_) {
        (void)seq;
        status.bytes += sz;
    }
    return status;
}

void PeerAuthV2ConnectionRuntime::populate_statistics(
    SRT_TRACEBSTATS& output, bool clear, bool /*instantaneous*/) noexcept
{
    std::lock_guard lock(mutex_);
    RuntimeStatisticsInstantaneous inst {};
    inst.round_trip_time_milliseconds = session_ != nullptr
        ? static_cast<double>(session_->smoothed_rtt().count())
        : 50.0;
    inst.maximum_segment_size_bytes = max_payload_size_;
    inst.sender_buffer_packets = tx_unacked_payload_sizes_.size();
    for (const auto& [seq, sz] : tx_unacked_payload_sizes_) {
        (void)seq;
        inst.sender_buffer_bytes += sz;
    }
    inst.receiver_buffer_packets = unread_packets_
        + (runtime_ ? runtime_->rx_delivery().rx_buf.size() : 0U);
    if (session_ != nullptr) {
        const auto& tx = session_->tx_rotation();
        inst.packets_in_flight =
            peer_authentication_v2::seq_dist_31(tx.snd_una_seq, tx.next_tx_seq);
        inst.flow_window_packets = session_->negotiated_flow_window();
    }
    const auto now_us =
        static_cast<std::uint64_t>(std::max<std::int64_t>(0, srt_time_now()));
    const auto snap = stats_.snapshot(now_us, inst, clear);
    populate_trace_statistics(snap, output);
}

bool PeerAuthV2ConnectionRuntime::finish_admission(int reason) noexcept
{
    std::lock_guard lock(mutex_);
    if (local_closed_ || session_ == nullptr) {
        return false;
    }
    try {
        const auto now = Clock::now();
        auto inner =
            encode_inner_control(reason == SRT_REJ_UNKNOWN ? ctrl_type_keepalive
                                                           : ctrl_type_shutdown,
                0U, static_cast<std::uint32_t>(monotonic_ms(now) * 1000ULL),
                session_->peer_socket_id());
        write_u32_be(inner, 4U, static_cast<std::uint32_t>(reason));
        std::vector<std::byte> packet;
        if (session_->seal_control(inner, packet) != Error::none) {
            return false;
        }
        if (!channel_->send_datagram(packet, peer_endpoint_)) {
            return false;
        }
        connected_ = reason == SRT_REJ_UNKNOWN;
        rejection_reason_ = reason;
        last_keepalive_sent_ = now;
        return connected_;
    } catch (...) {
        return false;
    }
}

void PeerAuthV2ConnectionRuntime::close() noexcept
{
    std::vector<std::byte> shutdown_pkt;
    std::shared_ptr<PeerAuthV2ListenerRuntime> owner;
    std::uint32_t id = 0U;
    std::thread worker_to_join;
    {
        std::lock_guard lock(mutex_);
        if (local_closed_) {
            return;
        }
        local_closed_ = true;
        handshake_done_ = true;
        // Closing the provisional socket inside the callback also rejects
        // admission. Avoid a second SHUTDOWN after an explicit rejection.
        if ((connected_
                || (!is_caller_ && rejection_reason_ == SRT_REJ_UNKNOWN))
            && !broken_ && session_ != nullptr && runtime_ != nullptr
            && !runtime_->aborted()) {
            try {
                const auto inner = encode_inner_control(ctrl_type_shutdown, 0U,
                    static_cast<std::uint32_t>(
                        monotonic_ms(Clock::now()) * 1000ULL),
                    session_->peer_socket_id());
                (void)session_->seal_control(inner, shutdown_pkt);
            } catch (...) {
                shutdown_pkt.clear();
            }
        }
        owner = std::move(listener_owner_);
        id = local_socket_id_.load(std::memory_order_acquire);
        if (worker_.joinable()
            && worker_.get_id() != std::this_thread::get_id()) {
            worker_to_join = std::move(worker_);
        }
    }

    stop_requested_.store(true, std::memory_order_release);
    cv_.notify_all();
    if (!shutdown_pkt.empty() && channel_ != nullptr) {
        (void)channel_->send_datagram(shutdown_pkt, peer_endpoint_);
    }
    if (worker_to_join.joinable()) {
        worker_to_join.join();
    }
    if (owner != nullptr && id != 0U) {
        owner->unregister_child(id);
    }

    {
        std::lock_guard lock(mutex_);
        runtime_.reset();
        session_.reset();
        rx_messages_.clear();
        unread_packets_ = 0U;
        tx_ttl_deadlines_.clear();
        tx_unacked_payload_sizes_.clear();
    }
    if (readiness_source_ != nullptr) {
        ReadinessSignal::notify(*readiness_source_);
    }
}

// ---------------------------------------------------------------------------
// PeerAuthV2ListenerRuntime
// ---------------------------------------------------------------------------

PeerAuthV2ListenerRuntime::PeerAuthV2ListenerRuntime(
    std::weak_ptr<SocketRecord> listener,
    std::shared_ptr<DatagramChannel> channel, std::size_t capacity,
    const peer_authentication_v2::SetupPoolConfigV2& pool_config,
    const PublicSocketOptions& listener_public_options,
    bool fec_filter_negotiated) noexcept
    : listener_(std::move(listener))
    , channel_(std::move(channel))
    , pool_config_(pool_config)
    , listener_public_options_(listener_public_options)
    , fec_filter_negotiated_(fec_filter_negotiated)
    , start_time_(Clock::now())
    , pool_(default_crypto_provider())
    , accept_capacity_(std::clamp<std::size_t>(capacity, 1U, 4096U))
{
    cookie_secret_ready_ =
        default_crypto_provider().random_bytes(cookie_secret_) == Error::none;
}

PeerAuthV2ListenerRuntime::~PeerAuthV2ListenerRuntime()
{
    stop_requested_ = true;
    if (worker_.joinable()) {
        if (worker_.get_id() == std::this_thread::get_id()) {
            worker_.detach();
        } else {
            worker_.join();
        }
    }
    default_crypto_provider().secure_erase(cookie_secret_);
    if (!pool_config_.listener_template.passphrase.empty()) {
        default_crypto_provider().secure_erase(
            pool_config_.listener_template.passphrase);
        pool_config_.listener_template.passphrase.clear();
    }
}

bool PeerAuthV2ListenerRuntime::start() noexcept
{
    // Without a random secret every cookie would be predictable.
    if (channel_ == nullptr || !cookie_secret_ready_) {
        return false;
    }
    if (pool_.configure(pool_config_) != Error::none) {
        return false;
    }
    try {
        auto self = shared_from_this();
        worker_ = std::thread([self]() noexcept {
            self->worker_main();
        });
        return true;
    } catch (...) {
        return false;
    }
}

bool PeerAuthV2ListenerRuntime::set_accept_capacity(
    std::size_t capacity) noexcept
{
    if (capacity == 0U) {
        return false;
    }
    std::lock_guard lock(mutex_);
    accept_capacity_ = std::clamp<std::size_t>(capacity, 1U, 4096U);
    return true;
}

SRTSOCKET PeerAuthV2ListenerRuntime::pop(
    bool blocking, IpEndpoint& peer) noexcept
{
    SRTSOCKET handle = SRT_INVALID_SOCK;
    std::size_t remaining = 0U;
    std::shared_ptr<ReadinessSource> source;
    {
        std::unique_lock lock(mutex_);
        if (blocking) {
            accept_cv_.wait(lock, [this]() {
                return !accept_queue_.empty() || !accepting_ || stop_requested_;
            });
        }
        if (accept_queue_.empty()) {
            if (const auto rec = listener_.lock()) {
                source = rec->readiness_source;
            }
            if (source != nullptr) {
                source->note_not_ready(SRT_EPOLL_IN);
            }
            return SRT_INVALID_SOCK;
        }
        const auto front = accept_queue_.front();
        accept_queue_.pop_front();
        handle = front.handle;
        peer = front.peer;
        remaining = accept_queue_.size();
        if (const auto rec = listener_.lock()) {
            rec->pending_accepts.store(remaining, std::memory_order_release);
            source = rec->readiness_source;
            if (remaining == 0U && source != nullptr) {
                source->note_not_ready(SRT_EPOLL_IN);
            }
        }
    }
    if (source != nullptr) {
        ReadinessSignal::notify(*source);
    }
    return handle;
}

void PeerAuthV2ListenerRuntime::close_listener() noexcept
{
    std::deque<PendingAccept> dropped;
    std::thread worker_to_join;
    {
        std::lock_guard lock(mutex_);
        accepting_ = false;
        dropped = std::move(accept_queue_);
        accept_queue_.clear();
        if (children_.empty()) {
            stop_requested_ = true;
            if (worker_.joinable()
                && worker_.get_id() != std::this_thread::get_id()) {
                worker_to_join = std::move(worker_);
            }
        }
    }
    accept_cv_.notify_all();
    if (const auto rec = listener_.lock()) {
        rec->pending_accepts.store(0U, std::memory_order_release);
        if (rec->readiness_source != nullptr) {
            ReadinessSignal::notify(*rec->readiness_source);
        }
    }
    for (const auto& pending : dropped) {
        if (pending.handle != SRT_INVALID_SOCK) {
            SocketRegistry::instance().close(pending.handle);
        }
    }
    // Re-check whether closing dropped unaccepted children emptied children_.
    if (!worker_to_join.joinable()) {
        std::lock_guard lock(mutex_);
        if (children_.empty()) {
            stop_requested_ = true;
            if (worker_.joinable()
                && worker_.get_id() != std::this_thread::get_id()) {
                worker_to_join = std::move(worker_);
            }
        }
    }
    if (worker_to_join.joinable()) {
        worker_to_join.join();
    }
}

void PeerAuthV2ListenerRuntime::unregister_child(
    std::uint32_t child_socket_id) noexcept
{
    std::thread worker_to_join;
    {
        std::lock_guard lock(mutex_);
        children_.erase(child_socket_id);
        if (!accepting_ && children_.empty()) {
            stop_requested_ = true;
            if (worker_.joinable()
                && worker_.get_id() != std::this_thread::get_id()) {
                worker_to_join = std::move(worker_);
            }
        }
    }
    if (worker_to_join.joinable()) {
        worker_to_join.join();
    }
}

std::uint32_t PeerAuthV2ListenerRuntime::compute_syn_cookie(
    const IpEndpoint& peer, std::uint32_t caller_socket_id,
    std::uint64_t time_bucket) const noexcept
{
    std::array<std::byte, 48> input {};
    std::copy_n(cookie_secret_.begin(), 16U, input.begin());
    input[16] = static_cast<std::byte>(peer.is_ipv6() ? 6U : 4U);
    for (std::size_t i = 0U; i < 16U; ++i) {
        input[17U + i] = static_cast<std::byte>(peer.address[i]);
    }
    input[33] = static_cast<std::byte>((peer.port >> 8U) & 0xffU);
    input[34] = static_cast<std::byte>(peer.port & 0xffU);
    write_u32_be(input, 35U, caller_socket_id);
    write_u32_be(input, 39U, static_cast<std::uint32_t>(time_bucket >> 32U));
    write_u32_be(
        input, 43U, static_cast<std::uint32_t>(time_bucket & 0xffffffffU));

    std::array<std::byte, 48> digest {};
    if (default_crypto_provider().sha384(input, digest) != Error::none) {
        // Zero is never issued and never validates, so a digest failure
        // refuses admission instead of yielding a cookie anyone can guess.
        return 0U;
    }
    const std::uint32_t v = read_u32_be(digest, 0U);
    return v != 0U ? v : 1U;
}

bool PeerAuthV2ListenerRuntime::validate_syn_cookie(const IpEndpoint& peer,
    std::uint32_t caller_socket_id, std::uint32_t cookie,
    Clock::time_point now) const noexcept
{
    if (cookie == 0U) {
        return false;
    }
    const std::uint64_t secs = now > start_time_
        ? static_cast<std::uint64_t>(
              std::chrono::duration_cast<std::chrono::seconds>(
                  now - start_time_)
                  .count())
        : 0ULL;
    const std::uint64_t bucket = secs / cookie_rotation_seconds;
    if (cookie == compute_syn_cookie(peer, caller_socket_id, bucket)) {
        return true;
    }
    if (bucket > 0ULL
        && cookie
            == compute_syn_cookie(peer, caller_socket_id, bucket - 1ULL)) {
        return true;
    }
    return false;
}

void PeerAuthV2ListenerRuntime::worker_main() noexcept
{
    std::array<std::byte, 1500> rx_buf {};
    for (;;) {
        {
            std::lock_guard lock(mutex_);
            if (stop_requested_) {
                break;
            }
        }
        const auto waited = channel_->socket.wait_readable(5);
        const auto now = Clock::now();
        if (waited.ready) {
            for (int batch = 0; batch < 64; ++batch) {
                const auto rec = channel_->socket.receive_from(rx_buf);
                if (rec.error != Error::none) {
                    break;
                }
                if (rec.bytes_transferred >= srt_header_size) {
                    handle_datagram(std::span<const std::byte>(
                                        rx_buf.data(), rec.bytes_transferred),
                        rec.peer, now);
                }
            }
        }

        // Tick setup pool (handshake retries & stale slot reaping).
        bool accepting = false;
        std::vector<std::shared_ptr<PeerAuthV2ConnectionRuntime>>
            active_children;
        {
            std::lock_guard lock(mutex_);
            if (stop_requested_) {
                break;
            }
            accepting = accepting_;
            try {
                active_children.reserve(children_.size());
                for (const auto& [id, child] : children_) {
                    (void)id;
                    active_children.push_back(child);
                }
            } catch (...) {
            }
        }
        if (accepting) {
            const auto retries = pool_.tick(now);
            for (const auto& [peer_key, pkts] : retries) {
                IpEndpoint dst {};
                dst.port = peer_key.port;
                if (peer_key.raw_address.is_ipv6) {
                    dst.family = IpAddressFamily::ipv6;
                    dst.address = peer_key.raw_address.bytes;
                } else {
                    dst.family = IpAddressFamily::ipv4;
                    std::copy_n(peer_key.raw_address.bytes.begin(), 4U,
                        dst.address.begin());
                }
                for (const auto& pkt : pkts) {
                    (void)channel_->send_datagram(pkt, dst);
                }
            }
        }
        for (const auto& child : active_children) {
            child->poll_timers(now);
        }
    }
}

void PeerAuthV2ListenerRuntime::handle_induction(
    std::span<const std::byte> datagram, IpEndpoint peer,
    Clock::time_point now) noexcept
{
    if (datagram.size() < induction_packet_size) {
        return;
    }
    const auto decoded = decode_handshake(datagram.subspan(srt_header_size));
    if (!decoded || decoded.handshake.version != handshake_version_4
        || decoded.handshake.request != HandshakeRequest::induction
        || decoded.handshake.socket_id == 0U) {
        return;
    }
    const std::uint64_t secs = now > start_time_
        ? static_cast<std::uint64_t>(
              std::chrono::duration_cast<std::chrono::seconds>(
                  now - start_time_)
                  .count())
        : 0ULL;
    const std::uint32_t cookie = compute_syn_cookie(
        peer, decoded.handshake.socket_id, secs / cookie_rotation_seconds);
    if (cookie == 0U) {
        return;
    }

    Handshake resp {};
    resp.version = handshake_version_5;
    resp.encryption_field = 0U;
    resp.extension_field = handshake_srt_magic;
    resp.initial_sequence = decoded.handshake.initial_sequence;
    resp.maximum_transmission_unit = pool_config_.listener_template.mtu;
    resp.flow_window = pool_config_.listener_template.flow_window_size;
    resp.request = HandshakeRequest::induction;
    resp.socket_id =
        pool_config_.listener_template.listener_discovery_socket_id;
    resp.syn_cookie = cookie;
    resp.peer_address = endpoint_peer_words(peer);

    std::array<std::byte, induction_packet_size> out {};
    if (encode_induction_packet(resp, decoded.handshake.socket_id,
            read_u32_be(datagram, 8U), out)) {
        (void)channel_->send_datagram(out, peer);
    }
}

void PeerAuthV2ListenerRuntime::handle_datagram(
    std::span<const std::byte> datagram, IpEndpoint peer,
    Clock::time_point now) noexcept
{
    const std::uint32_t dest_id = read_u32_be(datagram, 12U);

    // 1. Existing published child route?
    std::shared_ptr<PeerAuthV2ConnectionRuntime> child;
    bool accepting = false;
    {
        std::lock_guard lock(mutex_);
        const auto it = children_.find(dest_id);
        if (it != children_.end()) {
            child = it->second;
        }
        accepting = accepting_;
    }
    if (child != nullptr) {
        child->on_datagram(datagram, peer, now);
        return;
    }

    if (!accepting) {
        return;
    }

    const bool binding_set_expired =
        pool_config_.listener_template.binding_set_not_after_unix_sec
            .has_value()
        && [&]() noexcept {
               const std::uint64_t now_unix =
                   current_peer_auth_v2_unix_time_seconds();
               return now_unix == 0U
                   || now_unix >= *pool_config_.listener_template
                                       .binding_set_not_after_unix_sec;
           }();

    // 2. Standard HSv5 Induction request?
    const std::uint32_t word0 = read_u32_be(datagram, 0U);
    const bool is_hs = (word0 & 0x80000000U) != 0U
        && ((word0 >> 16U) & 0x7fffU) == ctrl_type_handshake;
    if (is_hs && dest_id == 0U && datagram.size() >= induction_packet_size) {
        if (!binding_set_expired) {
            handle_induction(datagram, peer, now);
        }
        return;
    }

    // 3. Stateless SYN cookie check for a handshake addressed to the
    //    discovery socket ID. Only such a datagram, with a cookie this
    //    listener issued to this source, may open a new setup slot. Anything
    //    else can only continue a setup that already exists.
    using NewSetup = peer_authentication_v2::SetupContextPoolV2::NewSetup;
    NewSetup new_setup = NewSetup::refused;
    if (!binding_set_expired && is_hs
        && dest_id
            == pool_config_.listener_template.listener_discovery_socket_id
        && datagram.size() >= induction_packet_size) {
        const std::uint32_t sender_id = read_u32_be(datagram, 16U + 24U);
        const std::uint32_t cookie = read_u32_be(datagram, 16U + 28U);
        if (!validate_syn_cookie(peer, sender_id, cookie, now)) {
            return;
        }
        new_setup = NewSetup::allowed;
    }

    // 4. Dispatch into bounded DoS-hardened SetupContextPoolV2.
    peer_authentication_v2::SetupContextPoolV2::DispatchResult res {};
    pool_.dispatch(to_peer_endpoint_key(peer), datagram, now, res, new_setup);
    for (const auto& pkt : res.outgoing) {
        (void)channel_->send_datagram(pkt, peer);
    }
    if (res.connected && res.session != nullptr) {
        publish_connected_child(
            res.accepted_listener_socket_id, peer, res.session);
    }
}

void PeerAuthV2ListenerRuntime::publish_connected_child(
    std::uint32_t accepted_socket_id, IpEndpoint peer,
    std::shared_ptr<peer_authentication_v2::PeerAuthenticationV2Session>
        session) noexcept
{
    const auto listener_rec = listener_.lock();
    if (listener_rec == nullptr) {
        return;
    }

    // Snapshot listener callback & options without holding locks across callback.
    srt_listen_callback_fn* listen_cb = nullptr;
    void* listen_cb_opaque = nullptr;
    IpEndpoint local_ep {};
    bool effective_ipv6_only = false;
    PublicSocketOptions child_pub = listener_public_options_;
    {
        std::lock_guard lock(listener_rec->mutex);
        if (listener_rec->state != SRTS_LISTENING) {
            return;
        }
        listen_cb = listener_rec->listen_callback;
        listen_cb_opaque = listener_rec->listen_callback_opaque;
        local_ep = listener_rec->local_endpoint;
        effective_ipv6_only = listener_rec->effective_ipv6_only;
    }

    const SRTSOCKET child_handle = SocketRegistry::instance().create();
    if (child_handle == SRT_INVALID_SOCK) {
        return;
    }
    const auto child_rec = SocketRegistry::instance().find(child_handle);
    if (child_rec == nullptr) {
        return;
    }

    const std::uint32_t max_payload = compute_v2_max_data_payload(
        child_pub, session->negotiated_mtu(), peer.family);
    child_pub.maximum_payload_size = static_cast<std::int32_t>(max_payload);
    if (!session->peer_stream_id().empty()) {
        (void)child_pub.stream_id.assign(session->peer_stream_id());
    }

    auto child_rt = PeerAuthV2ConnectionRuntime::create_listener_child(
        child_rec, shared_from_this(), channel_, peer, session, max_payload,
        child_pub.message_api, child_pub.peer_idle_timeout_milliseconds,
        fec_filter_negotiated_);
    if (child_rt == nullptr) {
        SocketRegistry::instance().close(child_handle);
        return;
    }

    {
        std::lock_guard lock(child_rec->mutex);
        child_rec->public_options = child_pub;
        child_rec->channel = channel_;
        child_rec->local_endpoint = local_ep;
        child_rec->effective_ipv6_only = effective_ipv6_only;
        child_rec->has_local_endpoint = true;
        child_rec->peer_endpoint = peer;
        child_rec->has_peer_endpoint = true;
        child_rec->peer_protocol_socket_id = session->peer_socket_id();
        child_rec->peer_flow_window_packets = session->negotiated_flow_window();
        child_rec->connection_initial_sequence =
            session->local_initial_seq_31();
        child_rec->peer_connection_initial_sequence =
            session->peer_initial_seq_31();
        child_rec->peer_srt_version = session->peer_srt_version();
        child_rec->open_time_microseconds = srt_time_now();
        child_rec->peer_auth_v2_session = session;
        child_rec->negotiated_live_options = negotiated_options(*session);
        auto& options = child_rec->peer_auth_v2_options;
        options.suite_id = static_cast<std::int32_t>(session->suite_id());
        options.direction_mask = static_cast<std::int32_t>(
            session->mode_flags() & ROBOTWEAX_SRT_PEERAUTH_V2_DIR_FULL_DUPLEX);
        options.ipv6_prefix_bits = pool_config_.ipv6_prefix_bits;
        options.allow_self_key = pool_config_.listener_template.allow_self_key;
        child_rec->peer_auth_v2_runtime = child_rt;
        child_rec->state = SRTS_CONNECTING;
        child_rec->listen_callback_active = listen_cb != nullptr;
    }

    int cb_rc = 0;
    if (listen_cb != nullptr) {
        sockaddr_storage addr_storage {};
        int addr_len = static_cast<int>(sizeof(addr_storage));
        cb_rc = -1;
        if (write_ip_endpoint(
                peer, reinterpret_cast<sockaddr*>(&addr_storage), &addr_len)
            == 0) {
            const std::string& sid = session->peer_stream_id();
            RuntimeCallbackScope scope;
            try {
                cb_rc = listen_cb(listen_cb_opaque, child_handle, 5,
                    reinterpret_cast<const sockaddr*>(&addr_storage),
                    sid.empty() ? nullptr : sid.c_str());
            } catch (...) {
                cb_rc = -1;
            }
        }
    }

    int reason = SRT_REJ_UNKNOWN;
    {
        std::lock_guard lock(child_rec->mutex);
        child_rec->listen_callback_active = false;
        if (cb_rc != 0 || child_rec->state != SRTS_CONNECTING) {
            reason = child_rec->rejection_reason != SRT_REJ_UNKNOWN
                ? child_rec->rejection_reason
                : SRT_REJ_PEER;
        } else {
            child_rec->state = SRTS_CONNECTED;
        }
    }

    bool accepted_into_queue = false;
    {
        std::lock_guard lock(mutex_);
        if (reason == SRT_REJ_UNKNOWN
            && (!accepting_ || accept_queue_.size() >= accept_capacity_)) {
            reason = SRT_REJ_BACKLOG;
        }
        if (reason == SRT_REJ_UNKNOWN) {
            try {
                children_[accepted_socket_id] = child_rt;
                accept_queue_.push_back({child_handle, peer});
                accepted_into_queue =
                    child_rt->finish_admission(SRT_REJ_UNKNOWN);
                if (accepted_into_queue) {
                    listener_rec->pending_accepts.store(
                        accept_queue_.size(), std::memory_order_release);
                } else {
                    accept_queue_.pop_back();
                    children_.erase(accepted_socket_id);
                    reason = SRT_REJ_RESOURCE;
                }
            } catch (...) {
                reason = SRT_REJ_RESOURCE;
                children_.erase(accepted_socket_id);
            }
        }
    }
    if (!accepted_into_queue) {
        (void)child_rt->finish_admission(reason);
        SocketRegistry::instance().close(child_handle);
        return;
    }

    accept_cv_.notify_one();
    if (listener_rec->readiness_source != nullptr) {
        ReadinessSignal::notify(*listener_rec->readiness_source);
    }
    ReadinessSignal::notify();
}

// ---------------------------------------------------------------------------
// Public compat entry points (listen_socket / connect_socket)
// ---------------------------------------------------------------------------

int listen_peer_auth_v2_socket(
    std::shared_ptr<SocketRecord> socket, int backlog) noexcept
{
    if (backlog <= 0) {
        return fail(SRT_EINVPARAM);
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::lock_guard listen_lock(socket->listen_mutex);
    std::shared_ptr<DatagramChannel> channel;
    peer_authentication_v2::SetupPoolConfigV2 pool_cfg {};
    PublicSocketOptions pub_copy {};
    bool fec_negotiated = false;

    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        if (socket->state == SRTS_LISTENING) {
            if (socket->peer_auth_v2_listener_runtime == nullptr) {
                return fail(SRT_ECONNSOCK);
            }
            if (!socket->peer_auth_v2_listener_runtime->set_accept_capacity(
                    static_cast<std::size_t>(backlog))) {
                return fail(SRT_ENOBUF);
            }
            socket->listen_backlog = backlog;
            return 0;
        }
        if (socket->state == SRTS_INIT) {
            return fail(SRT_EUNBOUNDSOCK);
        }
        if (socket->state != SRTS_OPENED || socket->channel == nullptr) {
            return fail(socket->state == SRTS_CONNECTING
                        || socket->state == SRTS_CONNECTED
                    ? SRT_ECONNSOCK
                    : SRT_EINVOP);
        }

        const int cfg_rc = build_v2_handshake_config_locked(*socket, false,
            socket->local_endpoint.family, pool_cfg.listener_template);
        if (cfg_rc != 0) {
            return cfg_rc;
        }
        pool_cfg.listener_template.listener_discovery_socket_id =
            socket->protocol_socket_id != 0U ? socket->protocol_socket_id
                                             : random_nonzero_u31();
        pool_cfg.listener_template.initial_seq_31 = random_nonzero_u31();
        pool_cfg.max_concurrent = peer_authentication_v2::max_concurrent_setups;
        pool_cfg.max_per_ip = peer_authentication_v2::default_max_setup_per_ip;
        pool_cfg.ipv6_prefix_bits = static_cast<std::uint8_t>(
            socket->peer_auth_v2_options.ipv6_prefix_bits);

        channel = socket->channel;
        pub_copy = socket->public_options;
        fec_negotiated = !socket->native_options.packet_filter().empty();
    }

    std::shared_ptr<PeerAuthV2ListenerRuntime> listener_rt;
    try {
        listener_rt = std::make_shared<PeerAuthV2ListenerRuntime>(socket,
            channel, static_cast<std::size_t>(backlog), pool_cfg, pub_copy,
            fec_negotiated);
    } catch (...) {
        return fail(SRT_ENOBUF);
    }

    {
        std::lock_guard lock(socket->mutex);
        if (socket->state != SRTS_OPENED || socket->channel != channel) {
            return fail(SRT_EINVOP);
        }
        if (socket->readiness_source == nullptr) {
            try {
                socket->readiness_source = std::make_shared<ReadinessSource>();
            } catch (...) {
                return fail(SRT_ENOBUF);
            }
        }
        socket->peer_auth_v2_listener_runtime = listener_rt;
        socket->listen_backlog = backlog;
        socket->state = SRTS_LISTENING;
    }

    if (!listener_rt->start()) {
        std::lock_guard lock(socket->mutex);
        if (socket->peer_auth_v2_listener_runtime == listener_rt) {
            socket->peer_auth_v2_listener_runtime.reset();
            socket->state = SRTS_OPENED;
        }
        return fail(SRT_ESYSOBJ);
    }
    return 0;
}

int connect_peer_auth_v2_socket(std::shared_ptr<SocketRecord> socket,
    IpEndpoint peer, std::int32_t forced_initial_sequence) noexcept
{
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::shared_ptr<DatagramChannel> channel;
    peer_authentication_v2::HandshakeV2Config cfg {};
    bool blocking = true;
    std::uint32_t max_payload = 1316U;
    bool message_api = true;
    std::int32_t peer_idle_ms = 5000;

    bool need_bind = false;
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        if (socket->state != SRTS_INIT && socket->state != SRTS_OPENED) {
            return fail(socket->state == SRTS_LISTENING
                        || socket->state == SRTS_CONNECTING
                        || socket->state == SRTS_CONNECTED
                        || socket->state == SRTS_BROKEN
                        || socket->state == SRTS_CLOSING
                    ? SRT_ECONNSOCK
                    : SRT_EINVOP);
        }

        const int cfg_rc =
            build_v2_handshake_config_locked(*socket, true, peer.family, cfg);
        if (cfg_rc != 0) {
            return cfg_rc;
        }
        need_bind = (socket->state == SRTS_INIT);
    }

    if (need_bind) {
        if (bind_any_socket(*socket, peer.family) == SRT_ERROR) {
            return SRT_ERROR;
        }
    }

    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        if (socket->state != SRTS_OPENED || socket->channel == nullptr) {
            return fail(SRT_ESOCKFAIL);
        }

        const int cfg_rc =
            build_v2_handshake_config_locked(*socket, true, peer.family, cfg);
        if (cfg_rc != 0) {
            return cfg_rc;
        }

        cfg.local_socket_id = socket->protocol_socket_id != 0U
            ? socket->protocol_socket_id
            : random_nonzero_u31();
        cfg.initial_seq_31 = forced_initial_sequence != SRT_SEQNO_NONE
            ? (static_cast<std::uint32_t>(forced_initial_sequence)
                  & 0x7fffffffU)
            : random_nonzero_u31();

        channel = socket->channel;
        blocking = socket->public_options.receive_synchronous;
        max_payload = compute_v2_max_data_payload(
            socket->public_options, cfg.mtu, peer.family);
        message_api = socket->public_options.message_api;
        peer_idle_ms = socket->public_options.peer_idle_timeout_milliseconds;

        socket->peer_endpoint = peer;
        socket->has_peer_endpoint = true;
        socket->connect_error = SRT_SUCCESS;
        socket->rejection_reason = SRT_REJ_UNKNOWN;
        socket->state = SRTS_CONNECTING;
    }

    auto rt = PeerAuthV2ConnectionRuntime::create_caller(
        socket, channel, peer, cfg, max_payload, message_api, peer_idle_ms);
    if (rt == nullptr) {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CONNECTING) {
            socket->state = SRTS_BROKEN;
            socket->connect_error = SRT_ENOBUF;
        }
        return fail(SRT_ENOBUF);
    }

    {
        std::lock_guard lock(socket->mutex);
        if (socket->state != SRTS_CONNECTING) {
            return fail(SRT_ESCLOSED);
        }
        socket->peer_auth_v2_runtime = rt;
    }

    return rt->start_caller(blocking);
}

std::uint64_t current_peer_auth_v2_unix_time_seconds() noexcept
{
    // Wall-clock Unix seconds strictly for SimBindingSet2 not_after_unix_sec
    // expiry comparison; never used for timeouts or condition waits.
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto secs =
        std::chrono::duration_cast<std::chrono::seconds>(now).count();
    return secs > 0 ? static_cast<std::uint64_t>(secs) : 0U;
}

} // namespace robotweax::srt::compat

#endif // ROBOTWEAX_SRT_PQC
