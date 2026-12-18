#include "test.hpp"

#include "compat/statistics.hpp"
#include "compat/transport_runtime.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/control.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/session.hpp"
#include "robotweax/srt/timing.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <thread>
#include <vector>

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {

struct CapturedDatagrams {
    std::mutex mutex;
    std::vector<std::vector<std::byte>> values;
};

UdpIoResult capture_datagram(
    std::span<const std::byte> bytes, IpEndpoint, void* context) noexcept
{
    auto& captured = *static_cast<CapturedDatagrams*>(context);
    try {
        std::lock_guard lock(captured.mutex);
        captured.values.emplace_back(bytes.begin(), bytes.end());
        return {.bytes_transferred = bytes.size()};
    } catch (...) {
        return {.error = Error::io_error};
    }
}

std::vector<std::vector<std::byte>> take_datagrams(CapturedDatagrams& captured)
{
    std::lock_guard lock(captured.mutex);
    std::vector<std::vector<std::byte>> values;
    values.swap(captured.values);
    return values;
}

std::uint64_t injected_now(void* context) noexcept
{
    return *static_cast<const std::uint64_t*>(context);
}

void deliver_datagram(ConnectionRuntime& target,
    std::span<const std::byte> datagram, IpEndpoint peer)
{
    const auto decoded = decode_packet(datagram);
    REQUIRE(decoded);
    target.process_packet(decoded.packet, peer);
}

struct PairedCrypto {
    std::shared_ptr<CryptoSession> sender;
    std::shared_ptr<CryptoSession> receiver;
};

PairedCrypto make_paired_crypto(CryptoMode mode)
{
    CryptoConfiguration config {
        .passphrase = "reg-l01-bandwidth-telemetry-passphrase",
        .mode = mode,
        .enable_aes_gcm = (mode == CryptoMode::aes_gcm),
        .key_length = 16,
    };
    auto sender = std::make_shared<CryptoSession>(config);
    auto receiver = std::make_shared<CryptoSession>(config);
    REQUIRE_EQ(sender->start_initiator(), Error::none);
    const std::vector<std::byte> handshake_km(
        sender->pending_key_material().begin(),
        sender->pending_key_material().end());
    REQUIRE_EQ(receiver->accept_key_material(handshake_km, true), Error::none);
    REQUIRE_EQ(sender->acknowledge_key_material(
                   receiver->key_material_response(), true),
        Error::none);
    if (!sender->ready_to_send_data()) {
        const std::vector<std::byte> sender_dir_km(
            sender->pending_key_material().begin(),
            sender->pending_key_material().end());
        REQUIRE(!sender_dir_km.empty());
        REQUIRE_EQ(
            receiver->accept_key_material(sender_dir_km, false), Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
    }
    if (!receiver->ready_to_send_data()) {
        const std::vector<std::byte> receiver_dir_km(
            receiver->pending_key_material().begin(),
            receiver->pending_key_material().end());
        REQUIRE(!receiver_dir_km.empty());
        REQUIRE_EQ(
            sender->accept_key_material(receiver_dir_km, false), Error::none);
        REQUIRE_EQ(receiver->acknowledge_key_material(
                       sender->key_material_response(), false),
            Error::none);
    }
    REQUIRE(sender->ready_to_send_data());
    REQUIRE_EQ(
        sender->authenticated_data_enabled(), mode == CryptoMode::aes_gcm);
    REQUIRE_EQ(
        receiver->authenticated_data_enabled(), mode == CryptoMode::aes_gcm);
    return {std::move(sender), std::move(receiver)};
}

struct Bw02Measurement {
    std::size_t data_packets = 0;
    std::size_t wire_udp_size = 0;
    SRT_TRACEBSTATS sender_stats {};
    SRT_TRACEBSTATS receiver_stats {};
    ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 sender_telemetry {};
};

// Keep polling the receiver at least every 500 us, but wake exactly at
// earlier send deadlines. On Windows each interval starts at the actual
// submission time, so rounding every wake to a fixed tick lowers the rate.
void advance_pacing_clock(std::uint64_t& now_us, std::uint64_t end_us,
    const RuntimePollResult& sender_poll)
{
    auto step = std::min<std::uint64_t>(500U, end_us - now_us);
    if (sender_poll.next_work_delay
        && sender_poll.next_work_delay->count() > 0) {
        step = std::min(step,
            static_cast<std::uint64_t>(sender_poll.next_work_delay->count()));
    }
    now_us += step;
}

Bw02Measurement run_bw02_deterministic(
    CryptoMode mode, bool include_ip_udp, IpAddressFamily family)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_out;
    CapturedDatagrams receiver_out;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_out);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_out);

    IpEndpoint sender_peer {};
    IpEndpoint receiver_peer {};
    if (family == IpAddressFamily::ipv6) {
        sender_peer = IpEndpoint {
            .address = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                2},
            .port = 9202,
            .family = IpAddressFamily::ipv6,
        };
        receiver_peer = IpEndpoint {
            .address = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                1},
            .port = 9201,
            .family = IpAddressFamily::ipv6,
        };
    } else {
        sender_peer = Ipv4Endpoint {.address = {192, 0, 2, 22}, .port = 9202};
        receiver_peer = Ipv4Endpoint {.address = {192, 0, 2, 21}, .port = 9201};
    }

    auto crypto = make_paired_crypto(mode);
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_bandwidth_bytes_per_second, 1'250'000),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_include_ip_udp,
                   include_ip_udp ? 1 : 0),
        Error::none);

    constexpr NegotiatedLiveOptions live_opts {
        .send_tsbpd = true,
        .receive_tsbpd = true,
        .too_late_packet_drop = true,
        .sender_too_late_packet_drop = true,
        .periodic_nak = true,
        .retransmit_flag = true,
        .receive_delay_milliseconds = 120,
        .peer_receive_delay_milliseconds = 120,
    };

    std::uint64_t now_us = 1'000'000U;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = sender_peer,
        .peer_socket_id = 702,
        .initial_sequence = SequenceNumber {1'000U},
        .flow_window_packets = 2'048,
        .options = options,
        .negotiated_options = live_opts,
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = now_us,
        .crypto = crypto.sender,
        .now_function = injected_now,
        .now_context = &now_us,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = receiver_peer,
        .peer_socket_id = 701,
        .initial_sequence = SequenceNumber {1'000U},
        .flow_window_packets = 2'048,
        .options = options,
        .negotiated_options = live_opts,
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = now_us,
        .crypto = crypto.receiver,
        .now_function = injected_now,
        .now_context = &now_us,
    }};

    std::array<std::byte, 1316> payload {};
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::byte>((i * 31U + 7U) & 0xffU);
    }

    Bw02Measurement result {};
    // Keep the sender backlogged for one second and relay ACKs immediately.
    constexpr std::uint64_t duration_us = 1'000'000U;
    const std::uint64_t end_us = now_us + duration_us;
    std::array<std::byte, 2048> drain_buf {};

    while (now_us < end_us) {
        while (sender.buffer_packet_counts().unacknowledged_send < 64U) {
            const auto send_res =
                sender.queue_message(payload, 0, true, false, 0);
            if (send_res.status != MessageIoStatus::success) {
                break;
            }
        }
        const auto sender_poll = sender.poll();
        for (const auto& datagram : take_datagrams(sender_out)) {
            const auto decoded = decode_packet(datagram);
            if (decoded && decoded.packet.kind == PacketKind::data) {
                ++result.data_packets;
                result.wire_udp_size = datagram.size();
            }
            deliver_datagram(receiver, datagram, receiver_peer);
        }
        (void)receiver.poll();
        while (receiver.receive_message(drain_buf, false, 0).status
            == MessageIoStatus::success) {
        }
        for (const auto& datagram : take_datagrams(receiver_out)) {
            deliver_datagram(sender, datagram, sender_peer);
        }
        advance_pacing_clock(now_us, end_us, sender_poll);
    }

    populate_trace_statistics(
        sender.statistics(false, false), result.sender_stats);
    populate_trace_statistics(
        receiver.statistics(false, false), result.receiver_stats);
    result.sender_telemetry = sender.transport_telemetry();
    return result;
}

struct SocketCleanup {
    std::vector<SRTSOCKET> handles;
    bool cleanup_srt = false;
    ~SocketCleanup()
    {
        for (auto it = handles.rbegin(); it != handles.rend(); ++it) {
            if (*it != SRT_INVALID_SOCK) {
                (void)srt_close(*it);
            }
        }
        if (cleanup_srt) {
            (void)srt_cleanup();
        }
    }
};

sockaddr_in loopback_addr(std::uint16_t port = 0) noexcept
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

} // namespace

TEST(reg_l01_pacer_late_wake_reset_counter)
{
    PacketPacer pacer(1'250'000U, 256U);
    REQUIRE_EQ(pacer.late_wake_resets(), 0U);

    // First send initializes schedule: never counted as a late-wake reset.
    std::uint64_t t = 1'000'000U;
    pacer.on_packet_sent(1'332U, t);
    REQUIRE_EQ(pacer.late_wake_resets(), 0U);

    // Punctual sends (and sends within the 1 ms credit) keep the schedule.
    for (int i = 0; i < 10; ++i) {
        const auto decision = pacer.query(t, 0U);
        if (!decision.ready) {
            t = decision.next_ready_microseconds;
        }
        pacer.on_packet_sent(1'332U, t);
    }
    REQUIRE_EQ(pacer.late_wake_resets(), 0U);

    // A send 500 us late (<= 1000 us credit) does not reset the schedule.
    t = pacer.query(t, 0U).next_ready_microseconds + 500U;
    pacer.on_packet_sent(1'332U, t);
    REQUIRE_EQ(pacer.late_wake_resets(), 0U);

    // A 2-second stall triggers exactly one late-wake schedule reset.
    t += 2'000'000U;
    pacer.on_packet_sent(1'332U, t);
    REQUIRE_EQ(pacer.late_wake_resets(), 1U);

    // Subsequent punctual sends keep the fresh schedule; next ready is ~1066 us
    // ahead (no credit backlog burst).
    const auto after_stall = pacer.query(t, 0U);
    REQUIRE(!after_stall.ready);
    REQUIRE(after_stall.next_ready_microseconds >= t + 1'060U);
    t = after_stall.next_ready_microseconds;
    pacer.on_packet_sent(1'332U, t);
    REQUIRE_EQ(pacer.late_wake_resets(), 1U);

    // A second stall past the credit increments late_wake_resets to 2.
    t = pacer.query(t, 0U).next_ready_microseconds + 5'000U;
    pacer.on_packet_sent(1'332U, t);
    REQUIRE_EQ(pacer.late_wake_resets(), 2U);

    // Adding the quantum to maximal credit must not wrap the threshold.
    pacer.set_schedule_credit((std::numeric_limits<std::uint64_t>::max)());
    pacer.set_coalescing_quantum(100U);
    t = pacer.query(t, 0U).next_ready_microseconds + 200U;
    pacer.on_packet_sent(1'332U, t);
    REQUIRE_EQ(pacer.late_wake_resets(), 2U);
}

TEST(reg_l01_bw02_ctr_vs_gcm_mbps_parity_and_ipudp_option)
{
    const auto ctr_default = run_bw02_deterministic(
        CryptoMode::aes_ctr, false, IpAddressFamily::ipv4);
    REQUIRE(ctr_default.data_packets > 850U);
    REQUIRE_EQ(ctr_default.wire_udp_size, 16U + 1316U);
    REQUIRE_EQ(ctr_default.sender_stats.byteSentTotal,
        ctr_default.data_packets * (1316U + 44U));
    REQUIRE_EQ(ctr_default.receiver_stats.byteRecvTotal,
        ctr_default.data_packets * (1316U + 44U));
    REQUIRE_EQ(ctr_default.sender_telemetry.wire_bytes_sent,
        ctr_default.sender_stats.byteSentTotal);
    REQUIRE_EQ(ctr_default.sender_telemetry.abi_version,
        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION);
    REQUIRE_EQ(ctr_default.sender_telemetry.struct_size,
        sizeof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1));
    REQUIRE_EQ(ctr_default.sender_telemetry.flags, 0U);
    REQUIRE_EQ(
        ctr_default.sender_telemetry.group_aggregate_wire_bytes_sent, 0U);
    REQUIRE_EQ(
        ctr_default.sender_telemetry.group_aggregate_mbps_send_rate, 0.0);
    // Default SRT-datagram pacing on IPv4 1316 B: ~10.0 * 1360/1332 = 10.21 Mbps.
    REQUIRE(ctr_default.sender_stats.mbpsSendRate >= 10.10);
    REQUIRE(ctr_default.sender_stats.mbpsSendRate <= 10.30);

    // Opt-in SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP=true caps IPv4 L3+L4 at 10.00 Mbps.
    const auto ctr_ipudp = run_bw02_deterministic(
        CryptoMode::aes_ctr, true, IpAddressFamily::ipv4);
    REQUIRE(ctr_ipudp.data_packets > 850U);
    REQUIRE(ctr_ipudp.data_packets < ctr_default.data_packets);
    REQUIRE_EQ(ctr_ipudp.sender_telemetry.flags,
        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_MAXBW_INCLUDE_IPUDP);
    REQUIRE(ctr_ipudp.sender_stats.mbpsSendRate >= 9.90);
    REQUIRE(ctr_ipudp.sender_stats.mbpsSendRate <= 10.08);
    REQUIRE_EQ(ctr_ipudp.sender_telemetry.wire_bytes_sent,
        ctr_ipudp.sender_stats.byteSentTotal);

    // IPv6 + SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP=true charges 48 B IPv6+UDP header.
    const auto ctr_ipv6_default = run_bw02_deterministic(
        CryptoMode::aes_ctr, false, IpAddressFamily::ipv6);
    const auto ctr_ipv6_ipudp = run_bw02_deterministic(
        CryptoMode::aes_ctr, true, IpAddressFamily::ipv6);
    REQUIRE_EQ(ctr_ipv6_default.sender_stats.byteSentTotal,
        ctr_ipv6_default.data_packets * (1316U + 64U));
    REQUIRE(ctr_ipv6_default.sender_stats.mbpsSendRate >= 10.25);
    REQUIRE(ctr_ipv6_ipudp.sender_stats.mbpsSendRate >= 9.90);
    REQUIRE(ctr_ipv6_ipudp.sender_stats.mbpsSendRate <= 10.08);
    REQUIRE(ctr_ipv6_ipudp.data_packets < ctr_ipv6_default.data_packets);

#ifdef ENABLE_AEAD_API_PREVIEW
    // AES-GCM includes the 16-byte authentication tag in wire-byte accounting
    // on both sender and receiver, aligning CTR and GCM mbpsSendRate / RecvRate.
    const auto gcm_default = run_bw02_deterministic(
        CryptoMode::aes_gcm, false, IpAddressFamily::ipv4);
    REQUIRE(gcm_default.data_packets > 850U);
    REQUIRE_EQ(gcm_default.wire_udp_size,
        16U + 1316U + srt_gcm_authentication_tag_size);
    REQUIRE_EQ(gcm_default.sender_stats.byteSentTotal,
        gcm_default.data_packets
            * (1316U + srt_gcm_authentication_tag_size + 44U));
    REQUIRE_EQ(gcm_default.sender_stats.byteSentUniqueTotal,
        gcm_default.sender_stats.byteSentTotal);
    REQUIRE_EQ(gcm_default.receiver_stats.byteRecvTotal,
        gcm_default.data_packets
            * (1316U + srt_gcm_authentication_tag_size + 44U));
    REQUIRE_EQ(gcm_default.receiver_stats.byteRecvUniqueTotal,
        gcm_default.receiver_stats.byteRecvTotal);
    REQUIRE(std::fabs(gcm_default.sender_stats.mbpsSendRate
                - ctr_default.sender_stats.mbpsSendRate)
        < 0.05);
    REQUIRE(std::fabs(gcm_default.receiver_stats.mbpsRecvRate
                - ctr_default.receiver_stats.mbpsRecvRate)
        < 0.05);

    const auto gcm_ipudp = run_bw02_deterministic(
        CryptoMode::aes_gcm, true, IpAddressFamily::ipv4);
    REQUIRE(gcm_ipudp.sender_stats.mbpsSendRate >= 9.90);
    REQUIRE(gcm_ipudp.sender_stats.mbpsSendRate <= 10.08);
    REQUIRE(std::fabs(gcm_ipudp.sender_stats.mbpsSendRate
                - ctr_ipudp.sender_stats.mbpsSendRate)
        < 0.05);
#endif
}

TEST(reg_l01_post_2s_stall_reopen_burst_and_late_wake_telemetry)
{
    for (const bool include_ip_udp : {false, true}) {
        const auto sender_channel = std::make_shared<DatagramChannel>();
        const auto receiver_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams sender_out;
        CapturedDatagrams receiver_out;
        sender_channel->set_send_hook_for_testing(
            capture_datagram, &sender_out);
        receiver_channel->set_send_hook_for_testing(
            capture_datagram, &receiver_out);

        const Ipv4Endpoint sender_peer {
            .address = {192, 0, 2, 32}, .port = 9302};
        const Ipv4Endpoint receiver_peer {
            .address = {192, 0, 2, 31}, .port = 9301};

        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second,
                       1'250'000),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_include_ip_udp,
                       include_ip_udp ? 1 : 0),
            Error::none);

        constexpr NegotiatedLiveOptions live_opts {
            .send_tsbpd = true,
            .receive_tsbpd = true,
            .too_late_packet_drop = true,
            .sender_too_late_packet_drop = true,
            .periodic_nak = true,
            .retransmit_flag = true,
            .receive_delay_milliseconds = 120,
            .peer_receive_delay_milliseconds = 120,
        };

        std::uint64_t now_us = 1'000'000U;
        ConnectionRuntime sender {{
            .channel = sender_channel,
            .peer = sender_peer,
            .peer_socket_id = 802,
            .initial_sequence = SequenceNumber {2'000U},
            .flow_window_packets = 2'048,
            .options = options,
            .negotiated_options = live_opts,
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_arrival_microseconds = now_us,
            .now_function = injected_now,
            .now_context = &now_us,
        }};
        ConnectionRuntime receiver {{
            .channel = receiver_channel,
            .peer = receiver_peer,
            .peer_socket_id = 801,
            .initial_sequence = SequenceNumber {2'000U},
            .flow_window_packets = 2'048,
            .options = options,
            .negotiated_options = live_opts,
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_arrival_microseconds = now_us,
            .now_function = injected_now,
            .now_context = &now_us,
        }};

        std::array<std::byte, 1316> payload {};
        payload.fill(std::byte {0x42});
        std::array<std::byte, 2048> drain_buf {};

        auto step_interval = [&](std::uint64_t duration_us,
                                 bool feed_data) -> std::uint64_t {
            const std::uint64_t start_bytes =
                sender.transport_telemetry().wire_bytes_sent;
            const std::uint64_t target = now_us + duration_us;
            while (now_us < target) {
                if (feed_data) {
                    while (sender.buffer_packet_counts().unacknowledged_send
                        < 64U) {
                        if (sender.queue_message(payload, 0, true, false, 0)
                                .status
                            != MessageIoStatus::success) {
                            break;
                        }
                    }
                }
                const auto sender_poll = sender.poll();
                for (const auto& datagram : take_datagrams(sender_out)) {
                    deliver_datagram(receiver, datagram, receiver_peer);
                }
                (void)receiver.poll();
                while (receiver.receive_message(drain_buf, false, 0).status
                    == MessageIoStatus::success) {
                }
                for (const auto& datagram : take_datagrams(receiver_out)) {
                    deliver_datagram(sender, datagram, sender_peer);
                }
                advance_pacing_clock(now_us, target, sender_poll);
            }
            return sender.transport_telemetry().wire_bytes_sent - start_bytes;
        };

        // 1. Steady 300 ms flow before stall: zero late-wake resets.
        REQUIRE(step_interval(300'000U, true) > 0U);
        REQUIRE_EQ(sender.transport_telemetry().pacer_late_wake_resets, 0U);

        // 2. Drain buffered packets, then stall for 2.0 seconds (keepalive
        //    ticks only, zero DATA sent) so the pacer schedule goes stale.
        (void)step_interval(150'000U, false);
        for (int i = 0; i < 40; ++i) {
            now_us += 50'000U;
            (void)sender.poll();
            for (const auto& datagram : take_datagrams(sender_out)) {
                deliver_datagram(receiver, datagram, receiver_peer);
            }
            (void)receiver.poll();
            for (const auto& datagram : take_datagrams(receiver_out)) {
                deliver_datagram(sender, datagram, sender_peer);
            }
        }
        REQUIRE_EQ(sender.transport_telemetry().pacer_late_wake_resets, 0U);

        // 3. Reopen across five 100 ms buckets and verify p100ms <= 10.6 Mbps
        //    plus non-zero pacer_late_wake_resets.
        double peak_100ms_mbps = 0.0;
        for (int bucket = 0; bucket < 5; ++bucket) {
            const std::uint64_t bytes = step_interval(100'000U, true);
            const double mbps = static_cast<double>(bytes) * 8.0 / 100'000.0;
            peak_100ms_mbps = std::max(peak_100ms_mbps, mbps);
        }
        const auto telemetry = sender.transport_telemetry();
        REQUIRE_EQ(telemetry.pacer_late_wake_resets, 1U);
        REQUIRE(peak_100ms_mbps <= 10.6);
        if (include_ip_udp) {
            REQUIRE(peak_100ms_mbps <= 10.2);
        }
    }
}

#ifdef ENABLE_MAXREXMITBW
TEST(reg_l01_maxrexmitbw_throttling_telemetry_edge_triggered)
{
    for (const bool include_ip_udp : {false, true}) {
        const auto sender_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams sender_out;
        sender_channel->set_send_hook_for_testing(
            capture_datagram, &sender_out);

        const Ipv4Endpoint peer {.address = {192, 0, 2, 42}, .port = 9402};
        SocketOptions options;
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                20'000),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_include_ip_udp,
                       include_ip_udp ? 1 : 0),
            Error::none);

        constexpr NegotiatedLiveOptions live_opts {
            .send_tsbpd = true,
            .receive_tsbpd = true,
            .too_late_packet_drop = false,
            .sender_too_late_packet_drop = false,
            .periodic_nak = true,
            .retransmit_flag = true,
            .receive_delay_milliseconds = 2'000,
            .peer_receive_delay_milliseconds = 2'000,
        };

        std::uint64_t now_us = 1'000'000U;
        ConnectionRuntime sender {{
            .channel = sender_channel,
            .peer = peer,
            .peer_socket_id = 902,
            .initial_sequence = SequenceNumber {3'000U},
            .flow_window_packets = 128,
            .options = options,
            .negotiated_options = live_opts,
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_arrival_microseconds = now_us,
            .now_function = injected_now,
            .now_context = &now_us,
        }};

        std::array<std::byte, 1316> payload {};
        payload.fill(std::byte {0x7e});
        for (int i = 0; i < 5; ++i) {
            REQUIRE_EQ(sender.queue_message(payload, 0, true, false, 0).status,
                MessageIoStatus::success);
        }
        // Drain the 5 original packets cleanly.
        for (int tick = 0; tick < 20; ++tick) {
            (void)sender.poll();
            now_us += 1'000U;
        }
        const auto originals = take_datagrams(sender_out);
        REQUIRE_EQ(originals.size(), 5U);
        REQUIRE_EQ(
            sender.transport_telemetry().maxrexmitbw_throttled_packets, 0U);
        REQUIRE_EQ(sender.transport_telemetry().maxrexmitbw_deferred_bytes, 0U);

        // Reset the token bucket by lowering to 0 and back to 20,000 B/s so
        // tokens start at 0 right before the NAK arrives.
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                0),
            Error::none);
        sender.apply_options(options);
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                20'000),
            Error::none);
        sender.apply_options(options);

        // Inject a NAK reporting sequences 3001..3003 lost (3 packets).
        const SequenceRange lost_range {
            SequenceNumber {3'001U}, SequenceNumber {3'003U}};
        std::array<std::byte, 64> nak_storage {};
        const auto nak_encoded = encode_reliability_action(
            {.kind = ReliabilityActionKind::loss_report},
            std::span {&lost_range, 1U},
            PacketTimestamp {static_cast<std::uint32_t>(now_us)}, 901U,
            nak_storage);
        REQUIRE(nak_encoded);
        deliver_datagram(sender,
            std::span {nak_storage}.first(nak_encoded.bytes_written), peer);

        // Poll 300 times in 1 ms steps: each 1332/1360 B retransmission waits
        // ~67-68 ms for tokens, exercising dozens of throttled polls per packet.
        std::size_t rexmit_sent = 0;
        for (int tick = 0; tick < 300 && rexmit_sent < 3U; ++tick) {
            (void)sender.poll();
            for (const auto& datagram : take_datagrams(sender_out)) {
                const auto decoded = decode_packet(datagram);
                if (decoded && decoded.packet.kind == PacketKind::data
                    && decoded.packet.data.retransmitted) {
                    ++rexmit_sent;
                }
            }
            now_us += 1'000U;
        }
        REQUIRE_EQ(rexmit_sent, 3U);

        const auto expected_packet_cost = static_cast<std::uint64_t>(
            16U + 1316U + (include_ip_udp ? 28U : 0U));
        const auto telemetry = sender.transport_telemetry();
        // Edge-triggered: exactly 3 throttled episodes despite ~200 waiting polls.
        REQUIRE_EQ(telemetry.maxrexmitbw_throttled_packets, 3U);
        REQUIRE_EQ(
            telemetry.maxrexmitbw_deferred_bytes, 3U * expected_packet_cost);

        // Now prohibit retransmissions (limit = 0) and report seq 3004 lost:
        // 25 polls must count exactly 1 additional throttled episode, not 25.
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                0),
            Error::none);
        sender.apply_options(options);
        const SequenceRange lost_fourth {
            SequenceNumber {3'004U}, SequenceNumber {3'004U}};
        const auto nak2 = encode_reliability_action(
            {.kind = ReliabilityActionKind::loss_report},
            std::span {&lost_fourth, 1U},
            PacketTimestamp {static_cast<std::uint32_t>(now_us)}, 901U,
            nak_storage);
        REQUIRE(nak2);
        deliver_datagram(
            sender, std::span {nak_storage}.first(nak2.bytes_written), peer);
        for (int tick = 0; tick < 25; ++tick) {
            (void)sender.poll();
            now_us += 1'000U;
        }
        const auto after_prohibit = sender.transport_telemetry();
        REQUIRE_EQ(after_prohibit.maxrexmitbw_throttled_packets, 4U);
        REQUIRE_EQ(after_prohibit.maxrexmitbw_deferred_bytes,
            4U * expected_packet_cost);
    }
}
#endif

TEST(reg_l01_public_api_options_validation_and_loopback_stats)
{
    REQUIRE_EQ(srt_startup(), 0);
    SocketCleanup cleanup {{}, true};

    // Option validation on an unconnected socket.
    const SRTSOCKET probe = srt_create_socket();
    REQUIRE(probe != SRT_INVALID_SOCK);
    cleanup.handles.push_back(probe);

    bool include_ipudp = true;
    int bool_size = static_cast<int>(sizeof(include_ipudp));
    REQUIRE_EQ(srt_getsockflag(probe, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &include_ipudp, &bool_size),
        0);
    REQUIRE_EQ(bool_size, static_cast<int>(sizeof(include_ipudp)));
    REQUIRE(!include_ipudp);

    // Accepts both 4-byte int32 (0/1) and 1-byte bool; rejects invalid values.
    std::int32_t bad_value = 2;
    REQUIRE_EQ(srt_setsockflag(probe, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &bad_value, static_cast<int>(sizeof(bad_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    std::int32_t one = 1;
    REQUIRE_EQ(srt_setsockflag(probe, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP, &one,
                   static_cast<int>(sizeof(one))),
        0);
    bool_size = static_cast<int>(sizeof(include_ipudp));
    REQUIRE_EQ(srt_getsockflag(probe, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &include_ipudp, &bool_size),
        0);
    REQUIRE(include_ipudp);

    // Telemetry option is read-only and rejects undersized/null buffers.
    ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 telemetry {};
    REQUIRE_EQ(srt_setsockflag(probe, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &telemetry, static_cast<int>(sizeof(telemetry))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    int too_small = static_cast<int>(sizeof(telemetry)) - 1;
    REQUIRE_EQ(srt_getsockflag(probe, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &telemetry, &too_small),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    int tel_size = static_cast<int>(sizeof(telemetry));
    REQUIRE_EQ(srt_getsockflag(probe, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &telemetry, &tel_size),
        0);
    REQUIRE_EQ(tel_size, static_cast<int>(sizeof(telemetry)));
    REQUIRE_EQ(
        telemetry.abi_version, ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION);
    REQUIRE_EQ(telemetry.struct_size, sizeof(telemetry));
    REQUIRE_EQ(telemetry.flags,
        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_MAXBW_INCLUDE_IPUDP);
    REQUIRE_EQ(telemetry.elapsed_us, 0U);
    REQUIRE_EQ(telemetry.wire_bytes_sent, 0U);

    // Closed socket returns SRT_EINVSOCK.
    REQUIRE_EQ(srt_close(probe), 0);
    cleanup.handles.pop_back();
    tel_size = static_cast<int>(sizeof(telemetry));
    REQUIRE_EQ(srt_getsockflag(probe, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &telemetry, &tel_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    // Real loopback connection: verify listener inheritance, PRE stage
    // rejection after connect, and exact CTR + GCM wire-byte accounting.
    const auto run_loopback = [&](bool use_gcm) {
        const SRTSOCKET listener = srt_create_socket();
        const SRTSOCKET caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        REQUIRE(caller != SRT_INVALID_SOCK);
        SocketCleanup pair_cleanup {{listener, caller}, false};

        constexpr std::int32_t timeout_ms = 2'000;
        constexpr char passphrase[] = "reg-l01-loopback-passphrase";
        const std::int32_t pbkeylen = 16;
        const bool enable_ipudp = true;

        for (const SRTSOCKET sock : {listener, caller}) {
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_CONNTIMEO, &timeout_ms,
                           static_cast<int>(sizeof(timeout_ms))),
                0);
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_RCVTIMEO, &timeout_ms,
                           static_cast<int>(sizeof(timeout_ms))),
                0);
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_PASSPHRASE, passphrase,
                           static_cast<int>(sizeof(passphrase) - 1U)),
                0);
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_PBKEYLEN, &pbkeylen,
                           static_cast<int>(sizeof(pbkeylen))),
                0);
#ifdef ENABLE_AEAD_API_PREVIEW
            const std::int32_t mode = use_gcm ? 2 : 1;
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_CRYPTOMODE, &mode,
                           static_cast<int>(sizeof(mode))),
                0);
#else
            (void)use_gcm;
#endif
        }
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                       &enable_ipudp, static_cast<int>(sizeof(enable_ipudp))),
            0);

        auto bind_addr = loopback_addr();
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_addr),
                static_cast<int>(sizeof(bind_addr))),
            0);
        REQUIRE_EQ(srt_listen(listener, 1), 0);

        // PRE option cannot change once listening.
        const bool disable_ipudp = false;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                       &disable_ipudp, static_cast<int>(sizeof(disable_ipudp))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);

        sockaddr_in listen_name {};
        int name_size = static_cast<int>(sizeof(listen_name));
        REQUIRE_EQ(srt_getsockname(listener,
                       reinterpret_cast<sockaddr*>(&listen_name), &name_size),
            0);

        std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
        std::thread accept_thread([&] {
            accepted.store(srt_accept(listener, nullptr, nullptr));
        });
        const int connect_rc =
            srt_connect(caller, reinterpret_cast<const sockaddr*>(&listen_name),
                static_cast<int>(sizeof(listen_name)));
        if (connect_rc == SRT_ERROR) {
            (void)srt_close(listener);
        }
        accept_thread.join();
        REQUIRE_EQ(connect_rc, 0);
        const SRTSOCKET server = accepted.load();
        REQUIRE(server != SRT_INVALID_SOCK);
        pair_cleanup.handles.push_back(server);

        // Accepted socket inherited listener's SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP=true,
        // while caller kept default false; both reject post-connect mutation.
        bool server_flag = false;
        int sz = static_cast<int>(sizeof(server_flag));
        REQUIRE_EQ(srt_getsockflag(server, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                       &server_flag, &sz),
            0);
        REQUIRE(server_flag);
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                       &enable_ipudp, static_cast<int>(sizeof(enable_ipudp))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);

        std::array<char, 1024> msg {};
        msg.fill('R');
        std::array<char, 1316> rcv {};
        constexpr int packet_count = 8;
        for (int i = 0; i < packet_count; ++i) {
            REQUIRE_EQ(
                srt_send(caller, msg.data(), static_cast<int>(msg.size())),
                static_cast<int>(msg.size()));
            REQUIRE_EQ(
                srt_recv(server, rcv.data(), static_cast<int>(rcv.size())),
                static_cast<int>(msg.size()));
        }

        SRT_TRACEBSTATS caller_stats {};
        SRT_TRACEBSTATS server_stats {};
        REQUIRE_EQ(srt_bstats(caller, &caller_stats, 0), 0);
        REQUIRE_EQ(srt_bstats(server, &server_stats, 0), 0);

        const std::uint64_t expected_per_packet = msg.size()
            + ipv4_statistics_packet_header_bytes
            + (use_gcm ? srt_gcm_authentication_tag_size : 0U);
        REQUIRE_EQ(caller_stats.pktSentUniqueTotal, packet_count);
        REQUIRE_EQ(server_stats.pktRecvUniqueTotal, packet_count);
        REQUIRE_EQ(caller_stats.byteSentUniqueTotal,
            static_cast<std::uint64_t>(packet_count) * expected_per_packet);
        REQUIRE_EQ(server_stats.byteRecvUniqueTotal,
            static_cast<std::uint64_t>(packet_count) * expected_per_packet);

        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 tel1 {};
        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 tel2 {};
        int t1 = static_cast<int>(sizeof(tel1));
        int t2 = static_cast<int>(sizeof(tel2));
        REQUIRE_EQ(srt_getsockflag(
                       caller, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY, &tel1, &t1),
            0);
        REQUIRE_EQ(srt_getsockflag(
                       caller, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY, &tel2, &t2),
            0);
        REQUIRE_EQ(tel1.wire_bytes_sent, caller_stats.byteSentTotal);
        REQUIRE(tel2.wire_bytes_sent >= tel1.wire_bytes_sent);
        REQUIRE(tel2.elapsed_us >= tel1.elapsed_us);
        REQUIRE_EQ(tel1.group_aggregate_wire_bytes_sent, 0U);
        REQUIRE_EQ(tel1.group_aggregate_mbps_send_rate, 0.0);
    };

    run_loopback(false);
#ifdef ENABLE_AEAD_API_PREVIEW
    run_loopback(true);
#endif
}

TEST(reg_l01_group_aggregate_transport_telemetry)
{
    REQUIRE_EQ(srt_startup(), 0);
    SocketCleanup cleanup {{}, true};

    const SRTSOCKET listener = srt_create_socket();
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE(group != SRT_INVALID_SOCK);
    cleanup.handles.push_back(listener);
    cleanup.handles.push_back(group);

    constexpr std::int32_t timeout_ms = 2'000;
    const std::int32_t group_connect = 1;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_GROUPCONNECT, &group_connect,
                   static_cast<int>(sizeof(group_connect))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO, &timeout_ms,
                   static_cast<int>(sizeof(timeout_ms))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVTIMEO, &timeout_ms,
                   static_cast<int>(sizeof(timeout_ms))),
        0);

    // Pre-open group option and read-only telemetry checks.
    const bool enable_ipudp = true;
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &enable_ipudp, static_cast<int>(sizeof(enable_ipudp))),
        0);
    bool observed_ipudp = false;
    int bool_sz = static_cast<int>(sizeof(observed_ipudp));
    REQUIRE_EQ(srt_getsockflag(group, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &observed_ipudp, &bool_sz),
        0);
    REQUIRE(observed_ipudp);

    ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 pre_tel {};
    int tel_sz = static_cast<int>(sizeof(pre_tel));
    REQUIRE_EQ(srt_getsockflag(group, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &pre_tel, &tel_sz),
        0);
    REQUIRE_EQ(pre_tel.abi_version, ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION);
    REQUIRE_EQ(pre_tel.struct_size, sizeof(pre_tel));
    REQUIRE_EQ(pre_tel.flags,
        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_GROUP
            | ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_MAXBW_INCLUDE_IPUDP);
    REQUIRE_EQ(pre_tel.group_aggregate_wire_bytes_sent, 0U);
    REQUIRE_EQ(pre_tel.group_aggregate_mbps_send_rate, 0.0);

    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &pre_tel, static_cast<int>(sizeof(pre_tel))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    int small_sz = static_cast<int>(sizeof(pre_tel)) - 1;
    REQUIRE_EQ(srt_getsockflag(group, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &pre_tel, &small_sz),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    auto bind_addr = loopback_addr();
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_addr),
                   static_cast<int>(sizeof(bind_addr))),
        0);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    sockaddr_in listen_name {};
    int name_sz = static_cast<int>(sizeof(listen_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listen_name), &name_sz),
        0);

    // Connect 2 Broadcast members, overriding endpoint 2 via srt_config_add.
    SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_name),
        static_cast<int>(sizeof(listen_name)));
    SRT_SOCKOPT_CONFIG* cfg2 = srt_create_config();
    REQUIRE(cfg2 != nullptr);
    const bool ep2_ipudp = true;
    REQUIRE_EQ(srt_config_add(cfg2, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &ep2_ipudp, static_cast<int>(sizeof(ep2_ipudp))),
        0);
    SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_name),
        static_cast<int>(sizeof(listen_name)));
    ep2.config = cfg2;

    std::atomic<SRTSOCKET> accepted_mirror {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted_mirror.store(srt_accept(listener, nullptr, nullptr));
    });

    const int rc1 = srt_connect_group(group, &ep1, 1);
    const int rc2 =
        rc1 != SRT_ERROR ? srt_connect_group(group, &ep2, 1) : SRT_ERROR;
    srt_delete_config(cfg2);
    if (rc1 == SRT_ERROR || rc2 == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();
    REQUIRE(rc1 != SRT_ERROR);
    REQUIRE(rc2 != SRT_ERROR);
    const SRTSOCKET mirror = accepted_mirror.load();
    REQUIRE(mirror != SRT_INVALID_SOCK);
    cleanup.handles.push_back(mirror);

    // Post-open mutation of PRE option on group fails with SRT_ECONNSOCK.
    const bool disable_ipudp = false;
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                   &disable_ipudp, static_cast<int>(sizeof(disable_ipudp))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);

    // Wait briefly until both members are connected.
    const auto connect_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    while (std::chrono::steady_clock::now() < connect_deadline) {
        if (srt_getsockstate(ep1.id) == SRTS_CONNECTED
            && srt_getsockstate(ep2.id) == SRTS_CONNECTED) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    REQUIRE_EQ(srt_getsockstate(ep1.id), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(ep2.id), SRTS_CONNECTED);

    std::array<char, 1024> payload {};
    payload.fill('G');
    std::array<char, 1316> rcv {};
    constexpr int count = 20;
    for (int i = 0; i < count; ++i) {
        REQUIRE_EQ(srt_sendmsg2(group, payload.data(),
                       static_cast<int>(payload.size()), nullptr),
            static_cast<int>(payload.size()));
        REQUIRE_EQ(
            srt_recvmsg(mirror, rcv.data(), static_cast<int>(rcv.size())),
            static_cast<int>(payload.size()));
    }

    // Give both Broadcast member runtimes a brief moment to complete UDP send.
    const std::uint64_t expected_single_member =
        static_cast<std::uint64_t>(count)
        * (payload.size() + ipv4_statistics_packet_header_bytes);
    const auto drain_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    SRT_TRACEBSTATS m1_stats {};
    SRT_TRACEBSTATS m2_stats {};
    while (std::chrono::steady_clock::now() < drain_deadline) {
        REQUIRE_EQ(srt_bstats(ep1.id, &m1_stats, 0), 0);
        REQUIRE_EQ(srt_bstats(ep2.id, &m2_stats, 0), 0);
        if (m1_stats.byteSentTotal >= expected_single_member
            && m2_stats.byteSentTotal >= expected_single_member) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    REQUIRE(m1_stats.byteSentTotal >= expected_single_member);
    REQUIRE(m2_stats.byteSentTotal >= expected_single_member);

    // Group srt_bstats preserves upstream semantics (pktSent == 0,
    // mbpsSendRate == 0), while SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY reports
    // the full aggregate across both Broadcast members.
    SRT_TRACEBSTATS group_bstats {};
    REQUIRE_EQ(srt_bstats(group, &group_bstats, 0), 0);
    REQUIRE_EQ(group_bstats.pktSent, 0);
    REQUIRE_EQ(group_bstats.mbpsSendRate, 0.0);

    ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 group_tel {};
    tel_sz = static_cast<int>(sizeof(group_tel));
    REQUIRE_EQ(srt_getsockflag(group, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &group_tel, &tel_sz),
        0);
    REQUIRE_EQ(tel_sz, static_cast<int>(sizeof(group_tel)));
    REQUIRE(
        (group_tel.flags & ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_GROUP) != 0U);
    REQUIRE(group_tel.elapsed_us > 0U);
    REQUIRE_EQ(
        group_tel.wire_bytes_sent, group_tel.group_aggregate_wire_bytes_sent);
    REQUIRE(group_tel.group_aggregate_wire_bytes_sent
        >= m1_stats.byteSentTotal + m2_stats.byteSentTotal);
    REQUIRE(group_tel.group_aggregate_wire_bytes_sent
        >= 2U * expected_single_member);
    REQUIRE(group_tel.group_aggregate_mbps_send_rate > 0.0);
    const double expected_rate =
        static_cast<double>(group_tel.group_aggregate_wire_bytes_sent) * 8.0
        / static_cast<double>(group_tel.elapsed_us);
    REQUIRE(std::fabs(group_tel.group_aggregate_mbps_send_rate - expected_rate)
        < 1e-6);

    // Closing one member must never decrease the group's cumulative aggregate
    // wire bytes sent (retired member counters are folded into the group).
    const std::uint64_t before_close =
        group_tel.group_aggregate_wire_bytes_sent;
    REQUIRE_EQ(srt_close(ep1.id), 0);
    ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 after_member_close {};
    tel_sz = static_cast<int>(sizeof(after_member_close));
    REQUIRE_EQ(srt_getsockflag(group, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &after_member_close, &tel_sz),
        0);
    REQUIRE(after_member_close.group_aggregate_wire_bytes_sent >= before_close);

    // Closing the group handle makes subsequent telemetry queries fail with
    // SRT_EINVSOCK.
    REQUIRE_EQ(srt_close(group), 0);
    cleanup.handles.erase(
        std::remove(cleanup.handles.begin(), cleanup.handles.end(), group),
        cleanup.handles.end());
    tel_sz = static_cast<int>(sizeof(after_member_close));
    REQUIRE_EQ(srt_getsockflag(group, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                   &after_member_close, &tel_sz),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
}
