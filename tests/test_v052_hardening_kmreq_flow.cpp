#include "test.hpp"

#include "compat/statistics.hpp"
#include "compat/transport_runtime.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/control.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/receive_buffer.hpp"
#include "robotweax/srt/session.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <future>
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
    std::span<const std::byte> bytes, Ipv4Endpoint, void* context) noexcept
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

struct InFlightDatagram {
    std::uint64_t deliver_at_us = 0;
    std::vector<std::byte> bytes;
};

bool is_key_material_request(std::span<const std::byte> datagram) noexcept
{
    const auto decoded = decode_packet(datagram);
    return decoded && decoded.packet.kind == PacketKind::control
        && decoded.packet.control.type == ControlType::user_defined
        && decoded.packet.control.subtype == key_material_request_subtype;
}

bool is_data_packet(std::span<const std::byte> datagram) noexcept
{
    const auto decoded = decode_packet(datagram);
    return decoded && decoded.packet.kind == PacketKind::data;
}

PacketView make_data_packet(SequenceNumber sequence,
    std::uint32_t message_number, PacketTimestamp timestamp,
    std::span<const std::byte> payload) noexcept
{
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = sequence;
    packet.data.message_number = message_number;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.in_order = true;
    packet.data.timestamp = timestamp;
    packet.payload = payload;
    return packet;
}

PacketView encode_and_decode_action(const ReliabilityAction& action,
    std::uint32_t destination_socket_id, std::uint32_t timestamp,
    std::span<std::byte> storage)
{
    const auto encoded = encode_reliability_action(
        action, PacketTimestamp {timestamp}, destination_socket_id, storage);
    REQUIRE(encoded);
    const auto decoded = decode_packet(storage.first(encoded.bytes_written));
    REQUIRE(decoded);
    return decoded.packet;
}

bool strip_secdist_from_hsreq(std::span<std::byte> datagram) noexcept
{
    constexpr std::size_t extensions_offset = 16U + 48U;
    if (datagram.size() < extensions_offset + 16U) {
        return false;
    }
    const auto decoded = decode_handshake_datagram(datagram);
    if (!decoded || !decoded.message.has_handshake_extension
        || decoded.message.extension_type
            != HandshakeExtensionType::handshake_request) {
        return false;
    }
    std::size_t pos = extensions_offset;
    while (pos + 4U <= datagram.size()) {
        const std::uint16_t type = static_cast<std::uint16_t>(
            (std::to_integer<std::uint16_t>(datagram[pos]) << 8U)
            | std::to_integer<std::uint16_t>(datagram[pos + 1U]));
        const std::uint16_t words = static_cast<std::uint16_t>(
            (std::to_integer<std::uint16_t>(datagram[pos + 2U]) << 8U)
            | std::to_integer<std::uint16_t>(datagram[pos + 3U]));
        const std::size_t length = static_cast<std::size_t>(words) * 4U;
        if (pos + 4U + length > datagram.size()) {
            return false;
        }
        if (type
                == static_cast<std::uint16_t>(
                    HandshakeExtensionType::handshake_request)
            && length >= 12U) {
            // HSREQ payload: [0..3]=version, [4..7]=flags (big-endian).
            // distinct_encryption_keys = 0x00000100u sits at bit 0 of byte 6.
            datagram[pos + 4U + 6U] &= ~std::byte {0x01U};
            return true;
        }
        pos += 4U + length;
    }
    return false;
}

struct PreRttRetryMeasurement {
    std::uint64_t kmreq1_us = 0;
    std::uint64_t kmreq2_us = 0;
    bool saw_kmreq1 = false;
    bool saw_kmreq2 = false;
};

PreRttRetryMeasurement measure_pre_rtt_kmreq_retry(
    bool send_tsbpd, std::uint16_t peer_receive_delay_ms)
{
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams listener_output;
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint peer_endpoint {.address = {192, 0, 2, 12}, .port = 9102};

    const CryptoConfiguration crypto_config {
        .passphrase = "pre-rtt-kmreq-bounds-passphrase",
        .key_length = 16,
    };
    auto caller_crypto = std::make_shared<CryptoSession>(crypto_config);
    auto listener_crypto = std::make_shared<CryptoSession>(crypto_config);
    REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(listener_crypto->accept_key_material(
                   caller_crypto->pending_key_material(), true, false),
        Error::none);
    REQUIRE(listener_crypto->directional_key_pending());

    SocketOptions options;
    if (!send_tsbpd) {
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::file)),
            Error::none);
    } else {
        REQUIRE_EQ(options.set(SocketOption::peer_latency_milliseconds,
                       peer_receive_delay_ms),
            Error::none);
    }

    std::uint64_t now_us = 1'000'000U;
    ConnectionRuntime listener {{
        .channel = listener_channel,
        .peer = peer_endpoint,
        .peer_socket_id = 401,
        .initial_sequence = SequenceNumber {500U},
        .flow_window_packets = 128,
        .options = options,
        .negotiated_options =
            {
                .send_tsbpd = send_tsbpd,
                .receive_tsbpd = send_tsbpd,
                .too_late_packet_drop = send_tsbpd,
                .sender_too_late_packet_drop = send_tsbpd,
                .periodic_nak = true,
                .retransmit_flag = true,
                .receive_delay_milliseconds = peer_receive_delay_ms,
                .peer_receive_delay_milliseconds = peer_receive_delay_ms,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = now_us,
        .crypto = listener_crypto,
        .now_function = injected_now,
        .now_context = &now_us,
    }};

    const std::array<std::byte, 32> payload {std::byte {0x5a}};
    REQUIRE_EQ(listener.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);

    PreRttRetryMeasurement result {};
    for (std::uint64_t elapsed = 0; elapsed <= 150'000U; elapsed += 1'000U) {
        now_us = 1'000'000U + elapsed;
        (void)listener.poll();
        for (const auto& datagram : take_datagrams(listener_output)) {
            if (is_key_material_request(datagram)) {
                if (!result.saw_kmreq1) {
                    result.saw_kmreq1 = true;
                    result.kmreq1_us = elapsed;
                } else if (!result.saw_kmreq2) {
                    result.saw_kmreq2 = true;
                    result.kmreq2_us = elapsed;
                    return result;
                }
            }
        }
    }
    return result;
}

} // namespace

// REG-J-02 (WI-1): Listener-sender startup against a non-SECDIST peer at 20 ms
// RTT and 120 ms latency with premature KMREQ #1 and DATA #1 dropped must
// recover with 0 drops, 0 gaps, and first DATA < 60 ms across 10 consecutive
// runs.
TEST(reg_j02_listener_sender_pre_rtt_kmreq_retry_10_runs)
{
    constexpr std::uint64_t one_way_delay_us = 10'000U; // 20 ms RTT
    constexpr std::uint16_t latency_ms = 120U;
    constexpr std::size_t total_messages = 10U;

    for (std::uint32_t run = 0; run < 10U; ++run) {
        const auto listener_channel = std::make_shared<DatagramChannel>();
        const auto caller_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams listener_out;
        CapturedDatagrams caller_out;
        listener_channel->set_send_hook_for_testing(
            capture_datagram, &listener_out);
        caller_channel->set_send_hook_for_testing(
            capture_datagram, &caller_out);

        const Ipv4Endpoint listener_ep {
            .address = {192, 0, 2, 101}, .port = 9201};
        const Ipv4Endpoint caller_ep {
            .address = {192, 0, 2, 102}, .port = 9202};

        const CryptoConfiguration crypto_config {
            .passphrase = "reg-j02-listener-sender-secret",
            .key_length = 16,
        };
        auto caller_crypto = std::make_shared<CryptoSession>(crypto_config);
        auto listener_crypto = std::make_shared<CryptoSession>(crypto_config);
        REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
        // Non-SECDIST handshake: peer_distinct_keys = false, so listener
        // leaves handshake with directional_key_pending() == true.
        REQUIRE_EQ(listener_crypto->accept_key_material(
                       caller_crypto->pending_key_material(), true, false),
            Error::none);
        REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                       listener_crypto->key_material_response(), true),
            Error::none);
        REQUIRE(listener_crypto->directional_key_pending());

        SocketOptions options;
        REQUIRE_EQ(options.set(
                       SocketOption::receiver_latency_milliseconds, latency_ms),
            Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::peer_latency_milliseconds, latency_ms),
            Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::maximum_payload_size, 1316), Error::none);

        const SequenceNumber isn {10'000U + run * 100U};
        const auto origin = ConnectionRuntime::Clock::now();
        constexpr std::uint64_t base_us = 2'000'000U;
        std::uint64_t listener_now = base_us;
        // Caller receives HSRSP one-way later (10 ms after listener accept).
        std::uint64_t caller_now = base_us + one_way_delay_us;

        const NegotiatedLiveOptions live_opts {
            .send_tsbpd = true,
            .receive_tsbpd = true,
            .too_late_packet_drop = true,
            .sender_too_late_packet_drop = true,
            .periodic_nak = true,
            .retransmit_flag = true,
            .receive_delay_milliseconds = latency_ms,
            .peer_receive_delay_milliseconds = latency_ms,
        };

        ConnectionRuntime listener {{
            .channel = listener_channel,
            .peer = caller_ep,
            .peer_socket_id = 8001,
            .initial_sequence = isn,
            .flow_window_packets = 256,
            .options = options,
            .negotiated_options = live_opts,
            .origin = origin,
            .handshake_arrival_microseconds = base_us,
            .peer_handshake_timestamp =
                PacketTimestamp {static_cast<std::uint32_t>(base_us)},
            .crypto = listener_crypto,
            .now_function = injected_now,
            .now_context = &listener_now,
        }};

        ConnectionRuntime caller {{
            .channel = caller_channel,
            .peer = listener_ep,
            .peer_socket_id = 8002,
            .initial_sequence = isn,
            .flow_window_packets = 256,
            .options = options,
            .negotiated_options = live_opts,
            .origin = origin,
            .handshake_arrival_microseconds = base_us + one_way_delay_us,
            .peer_handshake_timestamp =
                PacketTimestamp {static_cast<std::uint32_t>(base_us)},
            .crypto = caller_crypto,
            .now_function = injected_now,
            .now_context = &caller_now,
        }};

        std::deque<InFlightDatagram> l2c_wire;
        std::deque<InFlightDatagram> c2l_wire;
        std::uint32_t kmreq_seen = 0;
        std::uint64_t kmreq2_elapsed_us = 0;
        std::uint32_t data_seen = 0;
        std::uint64_t first_data_elapsed_us = 0;
        std::size_t queued = 0;
        std::vector<std::uint32_t> received_ids;

        for (std::uint64_t elapsed_us = 0; elapsed_us <= 400'000U;
            elapsed_us += 1'000U) {
            listener_now = base_us + elapsed_us;
            caller_now = base_us + elapsed_us;

            // Queue 10 Live packets spaced 10 ms apart starting at t = 0 ms.
            if (queued < total_messages && elapsed_us == queued * 10'000U) {
                std::array<std::byte, 64> msg {};
                const std::uint32_t id = static_cast<std::uint32_t>(queued);
                std::memcpy(msg.data(), &id, sizeof(id));
                std::memcpy(msg.data() + 4U, &run, sizeof(run));
                REQUIRE_EQ(
                    listener.queue_message(msg, 0, true, false, -1).status,
                    MessageIoStatus::success);
                ++queued;
            }

            // Deliver due packets to listener and caller.
            while (!c2l_wire.empty()
                && c2l_wire.front().deliver_at_us <= listener_now) {
                const auto decoded = decode_packet(c2l_wire.front().bytes);
                REQUIRE(decoded);
                listener.process_packet(decoded.packet, caller_ep);
                c2l_wire.pop_front();
            }
            while (!l2c_wire.empty()
                && l2c_wire.front().deliver_at_us <= caller_now) {
                const auto decoded = decode_packet(l2c_wire.front().bytes);
                REQUIRE(decoded);
                caller.process_packet(decoded.packet, listener_ep);
                l2c_wire.pop_front();
            }

            (void)listener.poll();
            if (elapsed_us >= one_way_delay_us) {
                (void)caller.poll();
            }

            // Inspect listener -> caller egress: drop premature KMREQ #1 and
            // first encrypted DATA #1.
            for (auto& datagram : take_datagrams(listener_out)) {
                if (is_key_material_request(datagram)) {
                    ++kmreq_seen;
                    if (kmreq_seen == 1U) {
                        // Premature KMREQ #1 arrives before caller enters
                        // CONNECTED and is dropped.
                        continue;
                    }
                    if (kmreq_seen == 2U) {
                        kmreq2_elapsed_us = elapsed_us;
                    }
                } else if (is_data_packet(datagram)) {
                    ++data_seen;
                    if (data_seen == 1U) {
                        first_data_elapsed_us = elapsed_us;
                        // Drop DATA #1 to verify NAK recovery beats the 120 ms
                        // TSBPD deadline.
                        continue;
                    }
                }
                l2c_wire.push_back(
                    {listener_now + one_way_delay_us, std::move(datagram)});
            }

            for (auto& datagram : take_datagrams(caller_out)) {
                c2l_wire.push_back(
                    {caller_now + one_way_delay_us, std::move(datagram)});
            }

            // Drain any TSBPD-ready messages on caller.
            if (elapsed_us >= one_way_delay_us) {
                for (;;) {
                    std::array<std::byte, 128> buf {};
                    const auto res = caller.receive_message(buf, false, 0);
                    if (res.status != MessageIoStatus::success) {
                        break;
                    }
                    REQUIRE_EQ(res.bytes, 64U);
                    std::uint32_t id = 0;
                    std::uint32_t got_run = 0;
                    std::memcpy(&id, buf.data(), sizeof(id));
                    std::memcpy(&got_run, buf.data() + 4U, sizeof(got_run));
                    REQUIRE_EQ(got_run, run);
                    received_ids.push_back(id);
                }
            }
        }

        // At 120 ms latency, pre-RTT retry fires at 120/4 = 30 ms (not 100 ms),
        // giving hs_to_first_data_ms = 50 ms (< 60 ms) and zero TSBPD drops.
        REQUIRE_EQ(kmreq2_elapsed_us, 30'000U);
        REQUIRE(first_data_elapsed_us > 0U);
        REQUIRE(first_data_elapsed_us < 60'000U);
        REQUIRE_EQ(received_ids.size(), total_messages);
        for (std::size_t i = 0; i < total_messages; ++i) {
            REQUIRE_EQ(received_ids[i], static_cast<std::uint32_t>(i));
        }

        SRT_TRACEBSTATS rcv_stats {};
        populate_trace_statistics(caller.statistics(false, false), rcv_stats);
        REQUIRE_EQ(rcv_stats.pktRcvDropTotal, 0);
        SRT_TRACEBSTATS snd_stats {};
        populate_trace_statistics(listener.statistics(false, false), snd_stats);
        REQUIRE_EQ(snd_stats.pktSndDropTotal, 0);
    }
}

// WI-1 bounds & steady-state verification: latency clamp [20 ms, 100 ms],
// File-mode preservation, cache transition when directional_key_pending clears
// pre-RTT, and zero increase in KMREQ traffic once rtt_has_sample is true.
TEST(reg_j02_pre_rtt_kmreq_retry_bounds_and_steady_state_rotation)
{
    // 1. Low latency (40 ms -> 40/4 = 10 ms, clamped to 20 ms floor).
    {
        const auto m = measure_pre_rtt_kmreq_retry(true, 40U);
        REQUIRE(m.saw_kmreq1 && m.saw_kmreq2);
        REQUIRE_EQ(m.kmreq2_us - m.kmreq1_us, 20'000U);
    }
    // 2. Typical broadcast latency (120 ms -> 30 ms).
    {
        const auto m = measure_pre_rtt_kmreq_retry(true, 120U);
        REQUIRE(m.saw_kmreq1 && m.saw_kmreq2);
        REQUIRE_EQ(m.kmreq2_us - m.kmreq1_us, 30'000U);
    }
    // 3. High latency (600 ms -> 600/4 = 150 ms, capped at 100 ms).
    {
        const auto m = measure_pre_rtt_kmreq_retry(true, 600U);
        REQUIRE(m.saw_kmreq1 && m.saw_kmreq2);
        REQUIRE_EQ(m.kmreq2_us - m.kmreq1_us, 100'000U);
    }
    // 4. File mode (no TSBPD) keeps 100 ms pre-RTT retry.
    {
        const auto m = measure_pre_rtt_kmreq_retry(false, 0U);
        REQUIRE(m.saw_kmreq1 && m.saw_kmreq2);
        REQUIRE_EQ(m.kmreq2_us - m.kmreq1_us, 100'000U);
    }

    // 5. Steady-state rotation after RTT sample (100 ms RTT -> 150 ms retry)
    //    and pre-RTT rotation after directional_key_pending clears (100 ms).
    for (const bool supply_rtt_sample : {false, true}) {
        const auto listener_channel = std::make_shared<DatagramChannel>();
        const auto caller_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams listener_out;
        CapturedDatagrams caller_out;
        listener_channel->set_send_hook_for_testing(
            capture_datagram, &listener_out);
        caller_channel->set_send_hook_for_testing(
            capture_datagram, &caller_out);

        const Ipv4Endpoint listener_ep {
            .address = {192, 0, 2, 111}, .port = 9211};
        const Ipv4Endpoint caller_ep {
            .address = {192, 0, 2, 112}, .port = 9212};

        const CryptoConfiguration crypto_config {
            .passphrase = "reg-j02-steady-state-rotation",
            .key_length = 16,
            .refresh_rate_packets = 6,
            .preannouncement_packets = 2,
        };
        auto caller_crypto = std::make_shared<CryptoSession>(crypto_config);
        auto listener_crypto = std::make_shared<CryptoSession>(crypto_config);
        REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
        REQUIRE_EQ(listener_crypto->accept_key_material(
                       caller_crypto->pending_key_material(), true, false),
            Error::none);
        REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                       listener_crypto->key_material_response(), true),
            Error::none);

        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::receiver_latency_milliseconds, 120),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::peer_latency_milliseconds, 120),
            Error::none);

        constexpr std::uint64_t base_us = 3'000'000U;
        std::uint64_t listener_now = base_us;
        std::uint64_t caller_now = base_us;
        const NegotiatedLiveOptions live_opts {
            .send_tsbpd = true,
            .receive_tsbpd = true,
            .too_late_packet_drop = true,
            .sender_too_late_packet_drop = true,
            .periodic_nak = true,
            .retransmit_flag = true,
            .receive_delay_milliseconds = 120U,
            .peer_receive_delay_milliseconds = 120U,
        };

        ConnectionRuntime listener {{
            .channel = listener_channel,
            .peer = caller_ep,
            .peer_socket_id = 8101,
            .initial_sequence = SequenceNumber {2000U},
            .flow_window_packets = 128,
            .options = options,
            .negotiated_options = live_opts,
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_arrival_microseconds = base_us,
            .crypto = listener_crypto,
            .now_function = injected_now,
            .now_context = &listener_now,
        }};

        // Confirm initial directional KMREQ -> clears directional_key_pending()
        // without supplying any RTT sample yet.
        const std::array<std::byte, 32> payload {std::byte {0x11}};
        REQUIRE_EQ(listener.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
        (void)listener.poll();
        bool saw_initial_kmreq = false;
        for (const auto& datagram : take_datagrams(listener_out)) {
            if (is_key_material_request(datagram)) {
                saw_initial_kmreq = true;
                const auto decoded = decode_packet(datagram);
                REQUIRE(decoded);
                REQUIRE_EQ(caller_crypto->accept_key_material(
                               decoded.packet.payload, false),
                    Error::none);
                std::array<std::byte, 256> kmrsp_wire {};
                const auto encoded = encode_packet(
                    {.kind = PacketKind::control,
                        .control =
                            {
                                .type = ControlType::user_defined,
                                .subtype = key_material_response_subtype,
                                .timestamp =
                                    PacketTimestamp {
                                        static_cast<std::uint32_t>(caller_now)},
                                .destination_socket_id = 8102,
                            },
                        .payload = caller_crypto->key_material_response()},
                    kmrsp_wire);
                REQUIRE(encoded);
                const auto resp_decoded = decode_packet(
                    std::span {kmrsp_wire}.first(encoded.bytes_written));
                REQUIRE(resp_decoded);
                listener.process_packet(resp_decoded.packet, caller_ep);
            }
        }
        REQUIRE(saw_initial_kmreq);
        REQUIRE(!listener_crypto->directional_key_pending());

        // Poll once so encrypted DATA seq 2000 actually leaves the sender
        // before acknowledging seq 2001 with an RTT observation.
        listener_now += 1'000U;
        (void)listener.poll();
        (void)take_datagrams(listener_out);

        if (supply_rtt_sample) {
            // Establish a real 100 ms RTT observation on listener via Full ACK
            // carrying rtt = 100 ms -> steady-state KMREQ retry = 3 * 100 / 2
            // = 150 ms.
            std::array<std::byte, 128> ack_buf {};
            const auto ack = encode_and_decode_action(
                {.kind = ReliabilityActionKind::acknowledgement,
                    .acknowledgement =
                        {
                            .kind = AcknowledgementKind::full,
                            .acknowledgement_number = 1U,
                            .next_sequence = SequenceNumber {2001U},
                            .round_trip_time_microseconds = 100'000U,
                            .round_trip_time_variance_microseconds = 5'000U,
                            .available_receive_buffer_packets = 128U,
                        }},
                8102, static_cast<std::uint32_t>(listener_now), ack_buf);
            listener.process_packet(ack, caller_ep);
        }

        // Send enough packets to trigger rotation preannouncement
        // (refresh_rate = 6, preannouncement = 2 -> packet 4 prepares rotation).
        for (int i = 0; i < 4; ++i) {
            REQUIRE_EQ(
                listener.queue_message(payload, 0, true, false, -1).status,
                MessageIoStatus::success);
        }

        // Drop rotation KMREQ #1 and measure exact interval until retry #2.
        std::uint64_t rot_kmreq1_us = 0;
        std::uint64_t rot_kmreq2_us = 0;
        bool saw_rot1 = false;
        bool saw_rot2 = false;
        for (std::uint64_t step = 0; step <= 300'000U; step += 1'000U) {
            listener_now = base_us + 5'000U + step;
            (void)listener.poll();
            for (const auto& datagram : take_datagrams(listener_out)) {
                if (is_key_material_request(datagram)) {
                    if (!saw_rot1) {
                        saw_rot1 = true;
                        rot_kmreq1_us = step;
                    } else if (!saw_rot2) {
                        saw_rot2 = true;
                        rot_kmreq2_us = step;
                        break;
                    }
                }
            }
            if (saw_rot2) {
                break;
            }
        }
        REQUIRE(saw_rot1 && saw_rot2);
        const std::uint64_t expected_retry_us =
            supply_rtt_sample ? 150'000U : 100'000U;
        REQUIRE_EQ(rot_kmreq2_us - rot_kmreq1_us, expected_retry_us);
    }
}

// REG-J-02 (public C API live loopback): strip SECDIST from caller HSREQ via a
// UDP relay with 10 ms one-way delay (20 ms RTT), drop listener-sender's
// premature KMREQ #1 and DATA #1, and verify zero drops and zero gaps at 120 ms
// latency.
TEST(reg_j02_listener_sender_public_api_non_secdist_relay)
{
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        SRTSOCKET listener = SRT_INVALID_SOCK;
        SRTSOCKET caller = SRT_INVALID_SOCK;
        SRTSOCKET accepted = SRT_INVALID_SOCK;
        ~Cleanup()
        {
            if (caller != SRT_INVALID_SOCK) {
                (void)srt_close(caller);
            }
            if (accepted != SRT_INVALID_SOCK) {
                (void)srt_close(accepted);
            }
            if (listener != SRT_INVALID_SOCK) {
                (void)srt_close(listener);
            }
            (void)srt_cleanup();
        }
    } cleanup;

    cleanup.listener = srt_create_socket();
    REQUIRE(cleanup.listener != SRT_INVALID_SOCK);
    constexpr char passphrase[] = "reg-j02-public-api-relay";
    constexpr int latency_ms = 120;
    constexpr int timeout_ms = 3'000;
    REQUIRE_EQ(srt_setsockflag(cleanup.listener, SRTO_PASSPHRASE, passphrase,
                   sizeof(passphrase) - 1),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   cleanup.listener, SRTO_LATENCY, &latency_ms, sizeof(int)),
        0);
    REQUIRE_EQ(srt_setsockflag(cleanup.listener, SRTO_PEERLATENCY, &latency_ms,
                   sizeof(int)),
        0);

    sockaddr_in listen_addr {};
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(cleanup.listener,
                   reinterpret_cast<const sockaddr*>(&listen_addr),
                   sizeof(listen_addr)),
        0);
    int addr_len = sizeof(listen_addr);
    REQUIRE_EQ(srt_getsockname(cleanup.listener,
                   reinterpret_cast<sockaddr*>(&listen_addr), &addr_len),
        0);
    REQUIRE_EQ(srt_listen(cleanup.listener, 1), 0);

    const IpEndpoint listener_ep =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));
    UdpSocket relay_front {IpAddressFamily::ipv4};
    UdpSocket relay_back {IpAddressFamily::ipv4};
    REQUIRE_EQ(relay_front.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(relay_back.bind(IpEndpoint::loopback()), Error::none);
    const auto front_ep = relay_front.local_endpoint();
    REQUIRE(front_ep);

    std::atomic_bool stop = false;
    std::atomic_bool stripped_secdist = false;
    std::atomic_bool dropped_kmreq1 = false;
    std::atomic_bool dropped_data1 = false;

    struct DelayedUdp {
        std::chrono::steady_clock::time_point due;
        std::vector<std::byte> bytes;
    };

    std::thread relay {[&] {
        IpEndpoint caller_peer {};
        bool have_caller = false;
        std::deque<DelayedUdp> c2l;
        std::deque<DelayedUdp> l2c;
        std::array<std::byte, 2048> buf {};
        constexpr auto one_way = std::chrono::milliseconds {10};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {8};
        while (!stop.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < deadline) {
            bool progress = false;
            const auto now = std::chrono::steady_clock::now();
            const auto from_caller = relay_front.receive_from(buf);
            if (from_caller) {
                progress = true;
                caller_peer = from_caller.peer;
                have_caller = true;
                std::vector<std::byte> pkt(
                    buf.begin(), buf.begin() + from_caller.bytes_transferred);
                if (strip_secdist_from_hsreq(pkt)) {
                    stripped_secdist.store(true, std::memory_order_release);
                }
                c2l.push_back({now + one_way, std::move(pkt)});
            }
            const auto from_listener = relay_back.receive_from(buf);
            if (from_listener && have_caller) {
                progress = true;
                std::vector<std::byte> pkt(
                    buf.begin(), buf.begin() + from_listener.bytes_transferred);
                if (is_key_material_request(pkt)
                    && !dropped_kmreq1.exchange(
                        true, std::memory_order_acq_rel)) {
                    // Drop premature listener-sender KMREQ #1.
                } else if (is_data_packet(pkt)
                    && !dropped_data1.exchange(
                        true, std::memory_order_acq_rel)) {
                    // Drop encrypted DATA #1.
                } else {
                    l2c.push_back({now + one_way, std::move(pkt)});
                }
            }
            while (!c2l.empty() && c2l.front().due <= now) {
                (void)relay_back.send_to(c2l.front().bytes, listener_ep);
                c2l.pop_front();
                progress = true;
            }
            while (!l2c.empty() && l2c.front().due <= now) {
                (void)relay_front.send_to(l2c.front().bytes, caller_peer);
                l2c.pop_front();
                progress = true;
            }
            if (!progress) {
                std::this_thread::sleep_for(std::chrono::milliseconds {1});
            }
        }
    }};

    struct RelayJoinGuard {
        std::atomic_bool& stop;
        std::thread& thread;
        ~RelayJoinGuard()
        {
            stop.store(true, std::memory_order_release);
            if (thread.joinable()) {
                thread.join();
            }
        }
    } relay_guard {stop, relay};

    cleanup.caller = srt_create_socket();
    REQUIRE(cleanup.caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(cleanup.caller, SRTO_PASSPHRASE, passphrase,
                   sizeof(passphrase) - 1),
        0);
    REQUIRE_EQ(
        srt_setsockflag(cleanup.caller, SRTO_LATENCY, &latency_ms, sizeof(int)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   cleanup.caller, SRTO_CONNTIMEO, &timeout_ms, sizeof(int)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   cleanup.caller, SRTO_RCVTIMEO, &timeout_ms, sizeof(int)),
        0);

    sockaddr_in relay_addr {};
    relay_addr.sin_family = AF_INET;
    relay_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    relay_addr.sin_port = htons(front_ep.endpoint.port);

    auto connect_future = std::async(std::launch::async, [&] {
        return srt_connect(cleanup.caller,
            reinterpret_cast<const sockaddr*>(&relay_addr), sizeof(relay_addr));
    });
    cleanup.accepted = srt_accept_bond(&cleanup.listener, 1, timeout_ms);
    REQUIRE(cleanup.accepted != SRT_INVALID_SOCK);
    REQUIRE_EQ(connect_future.get(), 0);

    constexpr int message_count = 8;
    for (int i = 0; i < message_count; ++i) {
        std::array<char, 64> msg {};
        std::memcpy(msg.data(), &i, sizeof(i));
        REQUIRE_EQ(srt_sendmsg2(cleanup.accepted, msg.data(),
                       static_cast<int>(msg.size()), nullptr),
            static_cast<int>(msg.size()));
        std::this_thread::sleep_for(std::chrono::milliseconds {10});
    }

    for (int i = 0; i < message_count; ++i) {
        std::array<char, 2048> recv_buf {};
        const int n = srt_recvmsg2(cleanup.caller, recv_buf.data(),
            static_cast<int>(recv_buf.size()), nullptr);
        REQUIRE_EQ(n, 64);
        int got = -1;
        std::memcpy(&got, recv_buf.data(), sizeof(got));
        REQUIRE_EQ(got, i);
    }

    REQUIRE(stripped_secdist.load(std::memory_order_acquire));
    REQUIRE(dropped_kmreq1.load(std::memory_order_acquire));
    REQUIRE(dropped_data1.load(std::memory_order_acquire));

    SRT_TRACEBSTATS rcv_stats {};
    REQUIRE_EQ(srt_bstats(cleanup.caller, &rcv_stats, 0), 0);
    REQUIRE_EQ(rcv_stats.pktRcvDropTotal, 0);
}

// REG-F-04 (WI-2 E1): Out-of-order packets behind a gap do not over-subtract
// from Live/File advertised receive window, while sensor profile preserves
// window_available().
TEST(reg_f04_e1_ooo_packets_behind_gap_do_not_shrink_advertised_window)
{
    const std::array<std::byte, 4> payload {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};

    // 1. ReceiveBuffer unit invariant: gap at 100, OOO packets at 101..110.
    ReceiveBuffer buffer {SequenceNumber {100U}, 16U};
    for (std::uint32_t seq = 101U; seq <= 110U; ++seq) {
        REQUIRE(buffer.insert(make_data_packet(
            SequenceNumber {seq}, seq, PacketTimestamp {seq}, payload)));
    }
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {100U});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {100U});
    REQUIRE_EQ(buffer.occupied(), 10U);
    REQUIRE_EQ(buffer.available(), 6U);
    REQUIRE_EQ(buffer.window_available(), 5U);
    // next_ack + contiguous_available == 100 + 16 == first_stored + capacity.
    REQUIRE_EQ(buffer.contiguous_available(), 16U);

    // Fill the gap at 100: next_ack jumps to 111, contiguous_available -> 5.
    REQUIRE(buffer.insert(make_data_packet(
        SequenceNumber {100U}, 100U, PacketTimestamp {100U}, payload)));
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {111U});
    REQUIRE_EQ(buffer.contiguous_available(), 5U);

    // 2. ReliabilitySession Full ACK in Live mode advertises contiguous_available.
    ReliabilitySession live_receiver {{
        .local_initial_sequence = SequenceNumber {50U},
        .peer_initial_sequence = SequenceNumber {100U},
        .peer_socket_id = 700U,
        .send_capacity_packets = 16U,
        .receive_capacity_packets = 16U,
    }};
    live_receiver.configure_live({.send_tsbpd = true,
                                     .receive_tsbpd = true,
                                     .too_late_packet_drop = false,
                                     .periodic_nak = true,
                                     .retransmit_flag = true,
                                     .receive_delay_milliseconds = 120U,
                                     .peer_receive_delay_milliseconds = 120U},
        0U, PacketTimestamp {0U});

    // Unread head at 100, gap at 101, OOO 102..111 (10 OOO packets).
    REQUIRE(live_receiver.receive(make_data_packet(SequenceNumber {100U}, 1U,
                                      PacketTimestamp {1'000U}, payload),
        1'000U));
    for (std::uint32_t seq = 102U; seq <= 111U; ++seq) {
        REQUIRE(live_receiver.receive(
            make_data_packet(SequenceNumber {seq}, seq - 99U,
                PacketTimestamp {seq * 10U}, payload),
            1'000U + seq));
    }
    const auto ack_actions = live_receiver.poll_timers(20'000U);
    bool found_full_ack = false;
    for (std::size_t i = 0; i < ack_actions.size; ++i) {
        const auto& a = ack_actions.values[i];
        if (a.kind == ReliabilityActionKind::acknowledgement
            && a.acknowledgement.kind == AcknowledgementKind::full) {
            found_full_ack = true;
            // first_stored = 100, next_ack = 101 -> contiguous_available = 15
            // (not 16 - 11 = 5).
            REQUIRE_EQ(a.acknowledgement.next_sequence, SequenceNumber {101U});
            REQUIRE_EQ(a.acknowledgement.available_receive_buffer_packets, 15U);
        }
    }
    REQUIRE(found_full_ack);

    // 3. Sensor profile keeps window_available() unchanged.
    ReliabilitySession sensor_receiver {{
        .local_initial_sequence = SequenceNumber {50U},
        .peer_initial_sequence = SequenceNumber {100U},
        .peer_socket_id = 701U,
        .send_capacity_packets = 16U,
        .receive_capacity_packets = 16U,
    }};
    const auto sensor_cfg =
        parse_packet_filter_configuration(sensor_profile_filter_v1);
    REQUIRE(sensor_cfg);
    sensor_receiver.configure_packet_filter(sensor_cfg.configuration, true);
    for (std::uint32_t seq = 101U; seq <= 110U; ++seq) {
        REQUIRE(
            sensor_receiver.receive(make_data_packet(SequenceNumber {seq}, seq,
                                        PacketTimestamp {seq}, payload),
                1'000U + seq));
    }
    const auto sensor_ack = sensor_receiver.poll_timers(20'000U);
    bool found_sensor_ack = false;
    for (std::size_t i = 0; i < sensor_ack.size; ++i) {
        const auto& a = sensor_ack.values[i];
        if (a.kind == ReliabilityActionKind::acknowledgement
            && a.acknowledgement.kind == AcknowledgementKind::full) {
            found_sensor_ack = true;
            REQUIRE_EQ(a.acknowledgement.available_receive_buffer_packets, 5U);
        }
    }
    REQUIRE(found_sensor_ack);
}

// REG-F-04 (WI-2 E2): Dropped tombstones ahead of an unread TSBPD head packet
// are counted in contiguous_available() so advertised ack + avail never exceeds
// first_stored + capacity.
TEST(reg_f04_e2_dropped_tombstones_ahead_of_unread_head_bound_window)
{
    const std::array<std::byte, 4> payload {
        std::byte {0xaa}, std::byte {0xbb}, std::byte {0xcc}, std::byte {0xdd}};

    // 1. Direct ReceiveBuffer test: unread head 100 + dropped 101..105.
    ReceiveBuffer buffer {SequenceNumber {100U}, 8U};
    REQUIRE(buffer.insert(make_data_packet(
        SequenceNumber {100U}, 1U, PacketTimestamp {50'000U}, payload)));
    REQUIRE_EQ(buffer.drop_range({.first = SequenceNumber {101U},
                   .last = SequenceNumber {105U}}),
        Error::none);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {100U});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {106U});
    REQUIRE_EQ(buffer.occupied(), 1U);
    REQUIRE_EQ(buffer.available(), 7U); // Raw storage excludes tombstones.
    // Contiguous space strictly respects first_stored + capacity = 108.
    REQUIRE_EQ(buffer.contiguous_available(), 2U);

    // Drop the last two slots 106..107 while head 100 remains unread -> 0.
    REQUIRE_EQ(buffer.drop_range({.first = SequenceNumber {106U},
                   .last = SequenceNumber {107U}}),
        Error::none);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {108U});
    REQUIRE_EQ(buffer.contiguous_available(), 0U);
    // Sequence 108 would indeed be rejected with beyond_window by insert().
    REQUIRE_EQ(buffer
                   .insert(make_data_packet(SequenceNumber {108U}, 9U,
                       PacketTimestamp {60'000U}, payload))
                   .status,
        ReceiveStatus::beyond_window);

    // Popping unread head 100 trims all 7 tombstones and restores full capacity.
    std::array<std::byte, 16> out {};
    REQUIRE(buffer.pop_message(out));
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {108U});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {108U});
    REQUIRE_EQ(buffer.contiguous_available(), 8U);

    // 2. ReliabilitySession Full ACK with peer DROPREQ tombstones ahead of an
    //    unread TSBPD head advertises exact contiguous space, reaches 0, and
    //    immediately reopens when the head is popped.
    ReliabilitySession receiver {{
        .local_initial_sequence = SequenceNumber {20U},
        .peer_initial_sequence = SequenceNumber {200U},
        .peer_socket_id = 702U,
        .send_capacity_packets = 8U,
        .receive_capacity_packets = 8U,
    }};
    receiver.configure_live({.send_tsbpd = true,
                                .receive_tsbpd = true,
                                .too_late_packet_drop = true,
                                .periodic_nak = true,
                                .retransmit_flag = true,
                                .receive_delay_milliseconds = 120U,
                                .peer_receive_delay_milliseconds = 120U},
        0U, PacketTimestamp {0U});

    REQUIRE(receiver.receive(make_data_packet(SequenceNumber {200U}, 1U,
                                 PacketTimestamp {10'000U}, payload),
        1'000U));
    // Receive seq 207 out of order so highest_received_sequence_ reaches 207,
    // then apply peer DROPREQ for 201..207 while 200 is held for TSBPD playout.
    REQUIRE(receiver.receive(make_data_packet(SequenceNumber {207U}, 8U,
                                 PacketTimestamp {17'000U}, payload),
        1'500U));
    std::array<std::byte, 64> drop_wire {};
    const auto drop_pkt = encode_and_decode_action(
        {.kind = ReliabilityActionKind::drop_request,
            .drop =
                {
                    .message_number = 0U,
                    .sequences = {.first = SequenceNumber {201U},
                        .last = SequenceNumber {207U}},
                }},
        702U, 2'000U, drop_wire);
    REQUIRE(receiver.receive(drop_pkt, 2'000U));

    const auto zero_ack = receiver.poll_timers(15'000U);
    bool saw_zero = false;
    for (std::size_t i = 0; i < zero_ack.size; ++i) {
        const auto& a = zero_ack.values[i];
        if (a.kind == ReliabilityActionKind::acknowledgement
            && a.acknowledgement.kind == AcknowledgementKind::full) {
            saw_zero = true;
            REQUIRE_EQ(a.acknowledgement.next_sequence, SequenceNumber {208U});
            REQUIRE_EQ(a.acknowledgement.available_receive_buffer_packets, 0U);
        }
    }
    REQUIRE(saw_zero);

    // Pop unread head 200 before pending peer-drop grace expires: 201..206 are
    // still deferred in pending_peer_drops_, so first_stored advances to 201
    // (next_ack = 208) and reopening Full ACK advertises exactly 1 slot
    // (208 + 1 == 201 + 8).
    REQUIRE(receiver.pop_message(out));
    receiver.note_receive_buffer_released(130'001U);
    const auto reopen = receiver.poll_timers(130'001U);
    bool saw_reopen = false;
    for (std::size_t i = 0; i < reopen.size; ++i) {
        const auto& a = reopen.values[i];
        if (a.kind == ReliabilityActionKind::acknowledgement
            && a.acknowledgement.kind == AcknowledgementKind::full) {
            saw_reopen = true;
            REQUIRE_EQ(a.acknowledgement.next_sequence, SequenceNumber {208U});
            REQUIRE_EQ(a.acknowledgement.available_receive_buffer_packets, 1U);
        }
    }
    REQUIRE(saw_reopen);
    // Flushing expired pending peer drops clears tombstones 201..206 up to
    // preserved complete message 207 (avail -> 7); popping 207 restores 8.
    (void)receiver.drop_too_late_receiver(140'000U);
    REQUIRE_EQ(receiver.receive_buffer().contiguous_available(), 7U);
    REQUIRE(receiver.pop_message(out));
    REQUIRE_EQ(receiver.receive_buffer().contiguous_available(), 8U);
}

// REG-F-04 (WI-2 E3): When the very first Full ACK is lost before any ACKACK
// under TLPKTDROP=0 after the sender fills the initial window, the receiver
// retries the Full ACK after SRTT + 4 * RTTVAR instead of stalling until
// keepalive.
TEST(reg_f04_e3_lost_first_full_ack_before_ackack_retries_under_tlpktdrop_off)
{
    constexpr std::size_t window = 8U;
    const std::array<std::byte, 8> payload {std::byte {0x42}};

    ReliabilitySession sender {{
        .local_initial_sequence = SequenceNumber {100U},
        .peer_initial_sequence = SequenceNumber {500U},
        .peer_socket_id = 703U,
        .send_capacity_packets = 32U,
        .receive_capacity_packets = 32U,
    }};
    sender.configure_live({.send_tsbpd = true,
                              .receive_tsbpd = true,
                              .too_late_packet_drop = false,
                              .sender_too_late_packet_drop = false,
                              .periodic_nak = true,
                              .retransmit_flag = true,
                              .receive_delay_milliseconds = 20U,
                              .peer_receive_delay_milliseconds = 20U},
        0U, PacketTimestamp {0U});
    sender.configure_peer_flow_window(window);

    ReliabilitySession receiver {{
        .local_initial_sequence = SequenceNumber {500U},
        .peer_initial_sequence = SequenceNumber {100U},
        .peer_socket_id = 704U,
        .send_capacity_packets = 32U,
        .receive_capacity_packets = window,
    }};
    receiver.configure_live({.send_tsbpd = true,
                                .receive_tsbpd = true,
                                .too_late_packet_drop = false,
                                .sender_too_late_packet_drop = false,
                                .periodic_nak = true,
                                .retransmit_flag = true,
                                .receive_delay_milliseconds = 20U,
                                .peer_receive_delay_milliseconds = 20U},
        0U, PacketTimestamp {0U});

    // Negative check: before initial window is filled (4 < 8 packets), losing
    // Full ACK #1 must NOT trigger a spent-window retry.
    PacketPacer pacer {1'000'000'000ULL, window};
    for (std::uint32_t i = 0; i < window + 2U; ++i) {
        REQUIRE_EQ(sender.queue_message(payload, PacketTimestamp {i + 1U}),
            Error::none);
    }

    std::array<std::byte, 32> app_buf {};
    for (std::uint32_t i = 0; i < 4U; ++i) {
        const auto pkt = sender.next_paced_data_packet(pacer, 1'000U + i);
        REQUIRE(pkt.has_value());
        PacketView view;
        view.kind = PacketKind::data;
        view.data = pkt->header;
        view.payload = pkt->payload;
        REQUIRE(receiver.receive(view, 1'000U + i));
        REQUIRE(receiver.pop_message(app_buf));
    }
    const auto early_ack = receiver.poll_timers(30'000U);
    REQUIRE_EQ(early_ack.size, 1U);
    REQUIRE_EQ(
        early_ack.values[0].kind, ReliabilityActionKind::acknowledgement);
    // Drop that early Full ACK; sender still has 4 packets of initial window.
    REQUIRE(receiver.next_control_deadline(30'001U) >= 1'000'000U);

    // Now sender transmits the remaining 4 packets (filling the 8-packet
    // initial handshake window); packet #9 is blocked at the sender.
    for (std::uint32_t i = 4U; i < window; ++i) {
        const auto pkt = sender.next_paced_data_packet(pacer, 35'000U + i);
        REQUIRE(pkt.has_value());
        PacketView view;
        view.kind = PacketKind::data;
        view.data = pkt->header;
        view.payload = pkt->payload;
        REQUIRE(receiver.receive(view, 35'000U + i));
        REQUIRE(receiver.pop_message(app_buf));
    }
    REQUIRE(!sender.next_paced_data_packet(pacer, 60'000U).has_value());

    // Receiver emits Full ACK covering all 8 packets at t = 60 ms -> DROP IT!
    const auto full_ack_1 = receiver.poll_timers(60'000U);
    REQUIRE_EQ(full_ack_1.size, 1U);
    REQUIRE_EQ(
        full_ack_1.values[0].kind, ReliabilityActionKind::acknowledgement);
    REQUIRE_EQ(full_ack_1.values[0].acknowledgement.next_sequence,
        SequenceNumber {108U});
    REQUIRE_EQ(
        full_ack_1.values[0].acknowledgement.available_receive_buffer_packets,
        window);

    // No ACKACK has ever arrived, yet initial window is spent -> next control
    // deadline must be 60 ms + SRTT (100 ms) + 4 * RTTVAR (200 ms) = 360 ms,
    // well before the 1 s keepalive!
    const std::uint64_t expected_retry_us = 60'000U
        + receiver.rtt().smoothed_microseconds()
        + 4ULL * receiver.rtt().variation_microseconds();
    REQUIRE(expected_retry_us < 1'000'000U);
    REQUIRE_EQ(receiver.next_control_deadline(60'001U), expected_retry_us);

    // Before deadline: no retry yet.
    REQUIRE_EQ(receiver.poll_timers(expected_retry_us - 1U).size, 0U);

    // At deadline: receiver retries Full ACK #2 -> deliver to sender -> sender
    // emits ACKACK and immediately unblocks packet #9 (seq 108)!
    const auto retry_actions = receiver.poll_timers(expected_retry_us);
    REQUIRE_EQ(retry_actions.size, 1U);
    REQUIRE_EQ(
        retry_actions.values[0].kind, ReliabilityActionKind::acknowledgement);
    REQUIRE_EQ(retry_actions.values[0].acknowledgement.kind,
        AcknowledgementKind::full);

    std::array<std::byte, 128> wire {};
    const auto ack_pkt = encode_and_decode_action(retry_actions.values[0], 703U,
        static_cast<std::uint32_t>(expected_retry_us), wire);
    const auto ack_reply = sender.receive(ack_pkt, expected_retry_us);
    REQUIRE(ack_reply);
    REQUIRE_EQ(ack_reply.actions.size, 1U);
    REQUIRE_EQ(ack_reply.actions.values[0].kind,
        ReliabilityActionKind::acknowledgement_of_ack);

    // Sender is immediately unblocked and can transmit seq 108.
    const auto unblocked =
        sender.next_paced_data_packet(pacer, expected_retry_us);
    REQUIRE(unblocked.has_value());
    REQUIRE_EQ(unblocked->header.sequence, SequenceNumber {108U});

    // Deliver ACKACK back to receiver -> spent-window retry clears cleanly.
    const auto ackack_pkt =
        encode_and_decode_action(ack_reply.actions.values[0], 704U,
            static_cast<std::uint32_t>(expected_retry_us + 1'000U), wire);
    REQUIRE(receiver.receive(ackack_pkt, expected_retry_us + 1'000U));
    REQUIRE(receiver.next_control_deadline(expected_retry_us + 1'001U)
        > expected_retry_us + 500'000U);
}

// REG-F-04 (WI-2 E4): next_total_abandonment_probe_deadline() must actively
// bound ConnectionRuntime::poll() wait delay while send_buffer_ is non-empty
// (!idle_for_receive_wait()).
TEST(reg_f04_e4_total_abandonment_probe_deadline_bounds_runtime_poll_wait)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 130}, .port = 9230};

    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::receiver_latency_milliseconds, 40),
        Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::peer_latency_milliseconds, 40), Error::none);
    REQUIRE_EQ(options.set(SocketOption::sender_drop_delay_milliseconds, 0),
        Error::none);

    constexpr std::uint64_t base_us = 1'000'000U;
    std::uint64_t now_us = base_us;
    ConnectionRuntime sender {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 8302,
        .initial_sequence = SequenceNumber {400U},
        .flow_window_packets = 2,
        .peer_flow_window_packets = 2,
        .options = options,
        .negotiated_options =
            {
                .send_tsbpd = true,
                .receive_tsbpd = true,
                .too_late_packet_drop = true,
                .sender_too_late_packet_drop = true,
                .periodic_nak = true,
                .retransmit_flag = true,
                .receive_delay_milliseconds = 40U,
                .peer_receive_delay_milliseconds = 40U,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = base_us,
        .now_function = injected_now,
        .now_context = &now_us,
    }};

    const std::array<std::byte, 16> payload {std::byte {0x7e}};
    // 400 & 401 fill the window with 20 ms TTL; 402 has 60 ms TTL; 403 has no
    // TTL so it stays queued while waiting for probe #2 cooldown (100 ms).
    REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1, 20).status,
        MessageIoStatus::success);
    REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1, 20).status,
        MessageIoStatus::success);
    REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1, 60).status,
        MessageIoStatus::success);
    REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1, -1).status,
        MessageIoStatus::success);
    // Pace out both 400 and 401 to fill the 2-packet peer window.
    (void)sender.poll();
    now_us = base_us + 1'000U;
    (void)sender.poll();
    std::size_t initial_sent = 0;
    for (const auto& d : take_datagrams(output)) {
        if (is_data_packet(d)) {
            ++initial_sent;
        }
    }
    REQUIRE_EQ(initial_sent, 2U);

    // At +30 ms: 400 & 401 expire (one expired message per poll) -> probe #1
    // (seq 402) is emitted at +30 ms; cooldown for probe #2 is +30 ms + 100 ms
    // = +130 ms.
    now_us = base_us + 30'000U;
    (void)sender.poll();
    (void)sender.poll();
    (void)sender.poll();
    bool saw_probe1 = false;
    for (const auto& d : take_datagrams(output)) {
        const auto dec = decode_packet(d);
        if (dec && dec.packet.kind == PacketKind::data
            && dec.packet.data.sequence == SequenceNumber {402U}) {
            saw_probe1 = true;
        }
    }
    REQUIRE(saw_probe1);

    // At +70 ms: probe #1 (402, 60 ms TTL) expires -> flight == 0, unsent 403
    // remains in send_buffer_ (!idle_for_receive_wait), and probe #2 deadline
    // is +130 ms. Poll at +127 ms (3 ms before probe #2 deadline): poll delay
    // MUST be bounded by <= 3 ms (and quiet_receive_wait <= 3 ms)!
    now_us = base_us + 70'000U;
    (void)sender.poll();
    (void)take_datagrams(output);

    now_us = base_us + 127'000U;
    const auto poll_before = sender.poll();
    REQUIRE(!poll_before.immediate_work);
    REQUIRE(poll_before.next_work_delay.has_value());
    REQUIRE(*poll_before.next_work_delay <= std::chrono::microseconds {3'000});
    if (poll_before.quiet_receive_wait.has_value()) {
        REQUIRE(*poll_before.quiet_receive_wait
            <= std::chrono::microseconds {3'000});
    }

    // At +130 ms: probe #2 (seq 403) is emitted immediately.
    now_us = base_us + 130'000U;
    (void)sender.poll();
    bool saw_probe2 = false;
    for (const auto& d : take_datagrams(output)) {
        const auto dec = decode_packet(d);
        if (dec && dec.packet.kind == PacketKind::data
            && dec.packet.data.sequence == SequenceNumber {403U}) {
            saw_probe2 = true;
        }
    }
    REQUIRE(saw_probe2);
}

TEST(reg_f04_e4_abandonment_probe_waits_for_directional_key)
{
    const CryptoConfiguration config {
        .passphrase = "reg-f04-probe-wait",
        .key_length = 16,
    };
    CryptoSession caller {config};
    auto listener = std::make_shared<CryptoSession>(config);
    REQUIRE_EQ(caller.start_initiator(), Error::none);
    REQUIRE_EQ(listener->accept_key_material(
                   caller.pending_key_material(), true, false),
        Error::none);
    REQUIRE_EQ(caller.acknowledge_key_material(
                   listener->key_material_response(), true),
        Error::none);
    REQUIRE(listener->directional_key_pending());

    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::uint64_t now = 1'000'000U;
    ConnectionRuntime sender {{
        .channel = channel,
        .peer = Ipv4Endpoint {.address = {192, 0, 2, 131}, .port = 9231},
        .peer_socket_id = 8303,
        .initial_sequence = SequenceNumber {400U},
        .flow_window_packets = 2,
        .peer_flow_window_packets = 2,
        .negotiated_options =
            {
                .send_tsbpd = true,
                .receive_tsbpd = true,
                .too_late_packet_drop = true,
                .sender_too_late_packet_drop = true,
                .receive_delay_milliseconds = 120U,
                .peer_receive_delay_milliseconds = 120U,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = now,
        .crypto = listener,
        .now_function = injected_now,
        .now_context = &now,
    }};

    // Expire the entire peer window before KMRSP. The third packet is
    // eligible for an abandonment probe but cannot be encrypted yet.
    const std::array<std::byte, 16> payload {};
    for (const int ttl : {20, 20, -1}) {
        REQUIRE_EQ(
            sender.queue_message(payload, 0, true, false, -1, ttl).status,
            MessageIoStatus::success);
    }
    (void)sender.poll();
    const auto initial = take_datagrams(output);
    REQUIRE(
        std::any_of(initial.begin(), initial.end(), is_key_material_request));
    now += 30'000U;
    (void)sender.poll();
    (void)sender.poll();
    for (int i = 0; i < 3; ++i) {
        const auto wait = sender.poll();
        REQUIRE(!wait.immediate_work);
        REQUIRE(!wait.next_work_delay || wait.next_work_delay->count() > 0);
        now += 1'000U;
    }
    const auto blocked = take_datagrams(output);
    REQUIRE(std::none_of(blocked.begin(), blocked.end(), is_data_packet));
    REQUIRE(
        std::any_of(blocked.begin(), blocked.end(), is_key_material_request));

    // The pending probe must still leave as soon as the key is ready.
    REQUIRE_EQ(
        caller.accept_key_material(listener->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(listener->acknowledge_key_material(
                   caller.key_material_response(), false),
        Error::none);
    (void)sender.poll();
    const auto released = take_datagrams(output);
    REQUIRE(
        std::any_of(released.begin(), released.end(), [](const auto& datagram) {
            const auto packet = decode_packet(datagram);
            return packet && packet.packet.kind == PacketKind::data
                && packet.packet.data.sequence == SequenceNumber {402U};
        }));
}

// REG-F-04 (WI-2 E5): File-mode congestion window ceiling is capped to
// min(local_flow_window, peer_negotiated_flow_window).
TEST(reg_f04_e5_file_mode_cwnd_capped_by_peer_negotiated_flow_window)
{
    struct Case {
        std::uint32_t local_fc;
        std::uint32_t peer_fc;
        int expected_cap;
    };
    const std::array<Case, 3> cases {{
        {.local_fc = 256U, .peer_fc = 8U, .expected_cap = 8},
        {.local_fc = 256U, .peer_fc = 32U, .expected_cap = 32},
        {.local_fc = 32U, .peer_fc = 256U, .expected_cap = 32},
    }};

    for (const auto& tc : cases) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const Ipv4Endpoint peer {.address = {192, 0, 2, 140}, .port = 9240};

        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::file)),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::message_api, 1), Error::none);
        REQUIRE_EQ(options.set(SocketOption::flow_window_packets, tc.local_fc),
            Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::send_buffer_packets, 512), Error::none);

        constexpr std::uint64_t base_us = 4'000'000U;
        std::uint64_t now_us = base_us;
        ConnectionRuntime sender {{
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 8401,
            .initial_sequence = SequenceNumber {1000U},
            .flow_window_packets = tc.local_fc,
            .peer_flow_window_packets = tc.peer_fc,
            .options = options,
            .negotiated_options =
                {
                    .send_tsbpd = false,
                    .receive_tsbpd = false,
                    .too_late_packet_drop = false,
                    .sender_too_late_packet_drop = false,
                    .periodic_nak = false,
                    .retransmit_flag = true,
                },
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_arrival_microseconds = base_us,
            .now_function = injected_now,
            .now_context = &now_us,
        }};

        const auto congestion_window = [&] {
            SRT_TRACEBSTATS stats {};
            populate_trace_statistics(sender.statistics(false, false), stats);
            return stats.pktCongestionWindow;
        };
        REQUIRE_EQ(congestion_window(), std::min(16, tc.expected_cap));

        // Force the controller through slow start and congestion avoidance.
        const std::array<std::byte, 64> payload {std::byte {0x33}};
        for (int i = 0; i < 128; ++i) {
            REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
                MessageIoStatus::success);
        }

        std::uint32_t next_ack_seq = 1000U;
        std::uint32_t ack_num = 1U;
        for (int round = 0; round < 30; ++round) {
            for (int tick = 0; tick < 20; ++tick) {
                now_us += 1'000U;
                (void)sender.poll();
            }
            for (const auto& d : take_datagrams(output)) {
                const auto dec = decode_packet(d);
                if (dec && dec.packet.kind == PacketKind::data) {
                    const std::uint32_t next =
                        dec.packet.data.sequence.next().value();
                    if (next > next_ack_seq) {
                        next_ack_seq = next;
                    }
                }
            }
            std::array<std::byte, 128> ack_buf {};
            const auto ack = encode_and_decode_action(
                {.kind = ReliabilityActionKind::acknowledgement,
                    .acknowledgement =
                        {
                            .kind = AcknowledgementKind::full,
                            .acknowledgement_number = ack_num++,
                            .next_sequence = SequenceNumber {next_ack_seq},
                            .round_trip_time_microseconds = 10'000U,
                            .round_trip_time_variance_microseconds = 1'000U,
                            .available_receive_buffer_packets = tc.peer_fc,
                            .receive_rate_packets_per_second = 50'000U,
                            .estimated_link_capacity_packets_per_second =
                                100'000U,
                            .has_rate_metrics = true,
                        }},
                8402, static_cast<std::uint32_t>(now_us), ack_buf);
            sender.process_packet(ack, peer);

            const auto window = congestion_window();
            REQUIRE(window <= tc.expected_cap);
            if (round >= 4) {
                REQUIRE_EQ(window, tc.expected_cap);
            }
        }
        REQUIRE_EQ(next_ack_seq, 1128U);
    }
}

// REG-F-04 regression guards: confirm FC-05 (constrained RCVBUF), FC-07/08
// (explicit avail=0 under TLPKTDROP=1), and FC-09 (3 dropped reopening ACKs)
// remain 100% green with contiguous_available().
TEST(reg_f04_fc05_fc07_08_fc09_regression_guards)
{
    const std::array<std::byte, 8> payload {std::byte {0x99}};
    std::array<std::byte, 128> wire {};
    std::array<std::byte, 32> app_buf {};

    // 1. FC-05 + FC-09: RCVBUF=16, fill to avail=0, drain, drop 3 reopening
    //    Full ACKs, confirm 100% delivery with 0 drops and avail strictly in
    //    [0, 16].
    {
        constexpr std::size_t cap = 16U;
        ReliabilitySession sender {{
            .local_initial_sequence = SequenceNumber {100U},
            .peer_initial_sequence = SequenceNumber {50U},
            .peer_socket_id = 901U,
            .send_capacity_packets = 64U,
            .receive_capacity_packets = 64U,
        }};
        sender.configure_live({.send_tsbpd = true,
                                  .receive_tsbpd = true,
                                  .too_late_packet_drop = false,
                                  .sender_too_late_packet_drop = false,
                                  .periodic_nak = true,
                                  .retransmit_flag = true,
                                  .receive_delay_milliseconds = 20U,
                                  .peer_receive_delay_milliseconds = 20U},
            0U, PacketTimestamp {0U});
        sender.configure_peer_flow_window(cap);

        ReliabilitySession receiver {{
            .local_initial_sequence = SequenceNumber {50U},
            .peer_initial_sequence = SequenceNumber {100U},
            .peer_socket_id = 902U,
            .send_capacity_packets = 64U,
            .receive_capacity_packets = cap,
        }};
        receiver.configure_live({.send_tsbpd = true,
                                    .receive_tsbpd = true,
                                    .too_late_packet_drop = false,
                                    .sender_too_late_packet_drop = false,
                                    .periodic_nak = true,
                                    .retransmit_flag = true,
                                    .receive_delay_milliseconds = 20U,
                                    .peer_receive_delay_milliseconds = 20U},
            0U, PacketTimestamp {0U});

        PacketPacer pacer {1'000'000'000ULL, cap};
        for (std::uint32_t i = 0; i < 32U; ++i) {
            REQUIRE_EQ(sender.queue_message(payload, PacketTimestamp {i + 1U}),
                Error::none);
        }

        // Fill all 16 receive slots without popping -> avail drops to 0.
        for (std::uint32_t i = 0; i < cap; ++i) {
            const auto pkt = sender.next_paced_data_packet(pacer, 1'000U + i);
            REQUIRE(pkt.has_value());
            PacketView view;
            view.kind = PacketKind::data;
            view.data = pkt->header;
            view.payload = pkt->payload;
            REQUIRE(receiver.receive(view, 1'000U + i));
        }
        const auto z_ack = receiver.poll_timers(15'000U);
        REQUIRE_EQ(z_ack.size, 1U);
        REQUIRE_EQ(
            z_ack.values[0].acknowledgement.available_receive_buffer_packets,
            0U);
        const auto z_wire =
            encode_and_decode_action(z_ack.values[0], 901U, 15'000U, wire);
        const auto z_reply = sender.receive(z_wire, 15'000U);
        REQUIRE(z_reply);
        // Deliver ACKACK for the zero-window ACK.
        REQUIRE_EQ(z_reply.actions.size, 1U);
        const auto z_ackack = encode_and_decode_action(
            z_reply.actions.values[0], 902U, 15'500U, wire);
        REQUIRE(receiver.receive(z_ackack, 15'500U));

        // Drain all 16 packets from receiver, then DROP 3 consecutive reopening
        // Full ACKs (FC-09).
        std::size_t delivered = 0;
        while (receiver.pop_message(app_buf)) {
            ++delivered;
        }
        REQUIRE_EQ(delivered, cap);
        receiver.note_receive_buffer_released(30'001U);

        std::uint64_t t = 30'001U;
        for (int drop_i = 0; drop_i < 3; ++drop_i) {
            const auto reopen = receiver.poll_timers(t);
            REQUIRE_EQ(reopen.size, 1U);
            REQUIRE_EQ(
                reopen.values[0].kind, ReliabilityActionKind::acknowledgement);
            const auto avail =
                reopen.values[0]
                    .acknowledgement.available_receive_buffer_packets;
            REQUIRE(avail > 0U && avail <= cap);
            // Drop reopening ACK and advance to next control deadline.
            t = receiver.next_control_deadline(t + 1U);
            REQUIRE(t < 1'000'000U);
        }

        // Deliver the 4th reopening Full ACK -> sender resumes and delivers the
        // remaining 16 packets with 0 drops.
        const auto reopen_4 = receiver.poll_timers(t);
        REQUIRE_EQ(reopen_4.size, 1U);
        const auto r4_wire = encode_and_decode_action(
            reopen_4.values[0], 901U, static_cast<std::uint32_t>(t), wire);
        const auto r4_reply = sender.receive(r4_wire, t);
        REQUIRE(r4_reply);
        const auto r4_ackack =
            encode_and_decode_action(r4_reply.actions.values[0], 902U,
                static_cast<std::uint32_t>(t + 500U), wire);
        REQUIRE(receiver.receive(r4_ackack, t + 500U));

        for (std::uint32_t i = 0; i < cap; ++i) {
            const auto pkt =
                sender.next_paced_data_packet(pacer, t + 1'000U + i);
            REQUIRE(pkt.has_value());
            PacketView view;
            view.kind = PacketKind::data;
            view.data = pkt->header;
            view.payload = pkt->payload;
            REQUIRE(receiver.receive(view, t + 1'000U + i));
        }
        while (receiver.pop_message(app_buf)) {
            ++delivered;
        }
        REQUIRE_EQ(delivered, 32U);
    }

    // 2. FC-07/08: Explicit avail=0 under TLPKTDROP=1 must forbid any new DATA
    //    packet even after total sender abandonment.
    {
        ReliabilitySession sender {{
            .local_initial_sequence = SequenceNumber {200U},
            .peer_initial_sequence = SequenceNumber {10U},
            .peer_socket_id = 903U,
            .send_capacity_packets = 16U,
            .receive_capacity_packets = 16U,
        }};
        sender.configure_live({.send_tsbpd = true,
                                  .receive_tsbpd = true,
                                  .too_late_packet_drop = true,
                                  .sender_too_late_packet_drop = true,
                                  .periodic_nak = true,
                                  .retransmit_flag = true,
                                  .receive_delay_milliseconds = 40U,
                                  .peer_receive_delay_milliseconds = 40U},
            0U, PacketTimestamp {0U});
        sender.configure_peer_flow_window(4U);
        PacketPacer pacer {1'000'000'000ULL, 4U};

        for (std::uint32_t i = 0; i < 6U; ++i) {
            REQUIRE_EQ(sender.queue_message(
                           payload, PacketTimestamp {i + 1U}, true, 1'000U),
                Error::none);
        }
        REQUIRE(sender.next_paced_data_packet(pacer, 1'000U).has_value());
        REQUIRE(sender.next_paced_data_packet(pacer, 1'100U).has_value());

        const auto zero_ack = encode_and_decode_action(
            {.kind = ReliabilityActionKind::acknowledgement,
                .acknowledgement =
                    {
                        .kind = AcknowledgementKind::full,
                        .acknowledgement_number = 1U,
                        .next_sequence = SequenceNumber {200U},
                        .available_receive_buffer_packets = 0U,
                    }},
            903U, 2'000U, wire);
        REQUIRE(sender.receive(zero_ack, 2'000U));

        // Drop all in-flight packets via TLPKTDROP=1: sender must STILL not
        // transmit any new DATA packet while peer explicitly holds avail=0.
        const auto dropped = sender.drop_too_late_sender(5'000U, 1'000U);
        REQUIRE_EQ(dropped.size, 1U);
        REQUIRE_EQ(dropped.values[0].dropped_packets, 2U);
        REQUIRE_EQ(sender.send_buffer().packets_in_flight(), 0U);
        REQUIRE(!sender.total_abandonment_probe_eligible());
        REQUIRE(!sender.next_paced_data_packet(pacer, 500'000U).has_value());
    }
}
