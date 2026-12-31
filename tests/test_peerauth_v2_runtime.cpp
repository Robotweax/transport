// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "compat/socket_registry.hpp"
#include "peer_authentication_v2_runtime.hpp"
#include "peerauth_v2_fixture.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

using namespace robotweax::srt;
using namespace robotweax::srt::peer_authentication_v2;

using namespace robotweax::srt::peer_authentication_v2::fixture;

namespace {

void write_u32_be(
    std::span<std::byte> out, std::size_t off, std::uint32_t v) noexcept
{
    out[off] = static_cast<std::byte>((v >> 24U) & 0xffU);
    out[off + 1U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    out[off + 2U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    out[off + 3U] = static_cast<std::byte>(v & 0xffU);
}

[[nodiscard]] std::vector<std::byte> make_bytes(std::string_view text)
{
    std::vector<std::byte> out(text.size());
    std::transform(text.begin(), text.end(), out.begin(), [](char ch) {
        return static_cast<std::byte>(ch);
    });
    return out;
}

[[nodiscard]] std::vector<std::byte> make_inner_control(std::uint16_t ctrl_type,
    std::uint16_t subtype, std::uint32_t dest_socket_id,
    std::span<const std::byte> cif = {})
{
    std::vector<std::byte> pkt(16U + cif.size(), std::byte {0});
    const std::uint32_t word0 = 0x80000000U
        | (static_cast<std::uint32_t>(ctrl_type) << 16U)
        | static_cast<std::uint32_t>(subtype);
    write_u32_be(pkt, 0U, word0);
    write_u32_be(pkt, 12U, dest_socket_id);
    if (!cif.empty()) {
        std::copy(cif.begin(), cif.end(), pkt.begin() + 16);
    }
    return pkt;
}

struct ReleaseProbeContext {
    std::shared_ptr<const PeerCredentialsV2> inner;
    SRTSOCKET sock = SRT_INVALID_SOCK;
    std::atomic<int> decaps_calls {0};
    std::atomic<int> release_calls {0};
    std::atomic<bool> reentrant_get_succeeded {false};
};

int probe_decaps_callback(void* userdata, std::uint16_t suite_id,
    std::uint8_t purpose_code, const std::uint8_t* ct_t, std::size_t ct_t_len,
    const std::uint8_t* ct_pq, std::size_t ct_pq_len, std::uint8_t out_z[48])
{
    auto* ctx = static_cast<ReleaseProbeContext*>(userdata);
    if (ctx == nullptr || ctx->inner == nullptr) {
        return -1;
    }
    ++ctx->decaps_calls;
    if (static_cast<SuiteId>(suite_id) != ctx->inner->suite_id()) {
        return -1;
    }
    KemPurpose purpose = KemPurpose::eph;
    if (purpose_code == 1U) {
        purpose = KemPurpose::stat_l;
    } else if (purpose_code == 2U) {
        purpose = KemPurpose::stat_c;
    } else if (purpose_code == 3U) {
        purpose = KemPurpose::sim_proof_2;
    } else {
        return -1;
    }
    Secret48 z {};
    if (ctx->inner->decapsulate_combine(purpose,
            std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(ct_t), ct_t_len),
            std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(ct_pq), ct_pq_len),
            z)
        != Error::none) {
        return -1;
    }
    std::memcpy(out_z, z.data(), 48U);
    return 0;
}

void probe_release_callback(void* userdata)
{
    auto* ctx = static_cast<ReleaseProbeContext*>(userdata);
    if (ctx == nullptr) {
        return;
    }
    ++ctx->release_calls;
    if (ctx->sock != SRT_INVALID_SOCK) {
        // Re-entering srt_getsockflag proves option_mutex and socket.mutex are
        // unlocked before release runs.
        std::int32_t suite = -1;
        int len = static_cast<int>(sizeof(suite));
        const int rc = srt_getsockflag(
            ctx->sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &len);
        if (rc == 0) {
            ctx->reentrant_get_succeeded.store(true);
        }
    }
}

[[nodiscard]] std::vector<std::byte> negate_p384_uncompressed(
    std::span<const std::byte> pk)
{
    REQUIRE_EQ(pk.size(), 97U);
    REQUIRE_EQ(pk[0], std::byte {0x04});
    // NIST P-384 prime p = 2^384 - 2^128 - 2^96 + 2^32 - 1.
    constexpr std::array<std::uint8_t, 48> p384_p = {
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0xfeU,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
        0x00U,
        0x00U,
        0x00U,
        0x00U,
        0x00U,
        0x00U,
        0x00U,
        0x00U,
        0xffU,
        0xffU,
        0xffU,
        0xffU,
    };
    std::vector<std::byte> out(pk.begin(), pk.end());
    unsigned int borrow = 0U;
    for (std::size_t i = 48U; i-- > 0U;) {
        const unsigned int p_byte = p384_p[i];
        const unsigned int y_byte = std::to_integer<unsigned int>(pk[49U + i]);
        const int diff = static_cast<int>(p_byte) - static_cast<int>(y_byte)
            - static_cast<int>(borrow);
        if (diff < 0) {
            out[49U + i] = static_cast<std::byte>(diff + 256);
            borrow = 1U;
        } else {
            out[49U + i] = static_cast<std::byte>(diff);
            borrow = 0U;
        }
    }
    REQUIRE_EQ(borrow, 0U);
    return out;
}

} // namespace

TEST(peerauth_v2_runtime_mode1_drain_gate_arq_and_rotation)
{
    CryptoProvider& provider = default_crypto_provider();
    // Mode 1: TSBPD active without TLPKTDROP (bit 0x08 cleared).
    auto connected = run_connected_handshake(
        provider, SuiteId::x25519_mlkem768_sha384, 0x00000037U);

    REQUIRE(!connected.caller_session->tx_rotation().late_drop_active);
    REQUIRE(!connected.listener_session->rx_rotation().late_drop_active);

    PeerAuthenticationV2Runtime caller_rt(connected.caller_session, false);
    PeerAuthenticationV2Runtime listener_rt(connected.listener_session, false);
    REQUIRE_EQ(caller_rt.initialize(), Error::none);
    REQUIRE_EQ(listener_rt.initialize(), Error::none);

    // Mode-1 finite-TTL refusal and DROPREQ refusal.
    REQUIRE(caller_rt.can_queue_message(-1));
    REQUIRE(!caller_rt.can_queue_message(0));
    REQUIRE(!caller_rt.can_queue_message(250));

    std::vector<std::byte> dropped_pkt;
    std::vector<std::vector<std::byte>> rot_ctrls;
    REQUIRE_EQ(caller_rt.drop_expired_tx_positions(0x00100001U, 0x00100001U,
                   10U, 1000ULL, dropped_pkt, rot_ctrls),
        Error::unsupported);

    // Incoming 0x7f05(DROPREQ) must be ignored in Mode 1.
    std::array<std::byte, 8> drop_cif {};
    write_u32_be(drop_cif, 0U, 0x00100001U);
    write_u32_be(drop_cif, 4U, 0x00100001U);
    std::vector<std::byte> wrapped_drop;
    REQUIRE_EQ(connected.caller_session->seal_control(
                   make_inner_control(0x0007U, 0U, 0x20002001U, drop_cif),
                   wrapped_drop),
        Error::none);
    const auto drop_rx = listener_rt.on_runtime_control(wrapped_drop, 1000ULL);
    REQUIRE(!drop_rx.accepted);
    REQUIRE_EQ(listener_rt.rx_delivery().rx_next_seq, 0x00100001U);

    // Seal gen-1 packets s0, s1, s2. Hold s0 on the wire (simulated loss).
    const auto p0 = caller_rt.seal_data_packet(
        3U, true, 1U, 100U, make_bytes("gen1-pkt0"), 1000ULL);
    REQUIRE_EQ(p0.error, Error::none);
    REQUIRE_EQ(p0.seq_31, 0x00100001U);

    const auto p1 = caller_rt.seal_data_packet(
        3U, true, 2U, 110U, make_bytes("gen1-pkt1"), 1010ULL);
    REQUIRE_EQ(p1.error, Error::none);
    REQUIRE_EQ(p1.seq_31, 0x00100002U);

    // Deliver p1 out-of-order (p0 is missing).
    const auto rx_p1 = listener_rt.on_wire_data_packet(p1.wire_packet, 1015ULL);
    REQUIRE(rx_p1.accepted);
    REQUIRE(rx_p1.delivered.empty());

    // Fast-forward gen-1 consumption to trigger KMREQ_V2(2) on s2.
    connected.caller_session->tx_rotation().consumed_sequences_current_sek =
        connected.caller_session->tx_rotation().effective_refresh_rate
        - connected.caller_session->tx_rotation().effective_preannounce - 1ULL;
    const auto p2 = caller_rt.seal_data_packet(
        3U, true, 3U, 120U, make_bytes("gen1-pkt2"), 1020ULL);
    REQUIRE_EQ(p2.error, Error::none);
    REQUIRE_EQ(p2.outgoing_controls.size(), 1U);

    // Complete gen 1 -> gen 2 rotation.
    const auto rx_km2 =
        listener_rt.on_runtime_control(p2.outgoing_controls.at(0), 1025ULL);
    REQUIRE(rx_km2.accepted);
    REQUIRE(rx_km2.km_rotated);
    REQUIRE_EQ(rx_km2.outgoing_controls.size(), 1U);

    const auto tx_km2 =
        caller_rt.on_runtime_control(rx_km2.outgoing_controls.at(0), 1030ULL);
    REQUIRE(tx_km2.accepted);
    REQUIRE(tx_km2.km_rotated);
    REQUIRE_EQ(connected.caller_session->tx_rotation().active_tx_km_seq, 2ULL);
    REQUIRE(!connected.caller_session->tx_rotation().old_gen_drained());

    // Deliver p2 (gen 1) and seal/deliver gen-2 packets p3, p4.
    const auto rx_p2 = listener_rt.on_wire_data_packet(p2.wire_packet, 1035ULL);
    REQUIRE(rx_p2.accepted);

    const auto p3 = caller_rt.seal_data_packet(
        3U, true, 4U, 130U, make_bytes("gen2-pkt3"), 1040ULL);
    REQUIRE_EQ(p3.error, Error::none);
    const auto rx_p3 = listener_rt.on_wire_data_packet(p3.wire_packet, 1045ULL);
    REQUIRE(rx_p3.accepted);

    // Push gen 2 to preannounce threshold while gen-1 p0 is STILL unacked.
    // Mode-1 drain gate MUST defer KMREQ_V2(3).
    connected.caller_session->tx_rotation().consumed_sequences_current_sek =
        connected.caller_session->tx_rotation().effective_refresh_rate
        - connected.caller_session->tx_rotation().effective_preannounce - 1ULL;
    const auto p4 = caller_rt.seal_data_packet(
        3U, true, 5U, 140U, make_bytes("gen2-pkt4"), 1050ULL);
    REQUIRE_EQ(p4.error, Error::none);
    REQUIRE(p4.outgoing_controls.empty());
    REQUIRE_EQ(connected.caller_session->tx_rotation().pending_km_seq, 0ULL);

    const auto rx_p4 = listener_rt.on_wire_data_packet(p4.wire_packet, 1055ULL);
    REQUIRE(rx_p4.accepted);
    REQUIRE(rx_p4.delivered.empty());

    // Advance clock by 60 seconds: Mode 1 must NEVER timer-erase gen-1 RX slot!
    std::vector<std::vector<std::byte>> tick_out;
    REQUIRE_EQ(listener_rt.tick(61055ULL, tick_out), Error::none);
    REQUIRE(tick_out.empty());

    // Retransmit immutable cached ciphertext for p0 with R=1.
    std::vector<std::byte> rexmit_p0;
    REQUIRE_EQ(
        caller_rt.build_retransmission(p0.seq_31, rexmit_p0), Error::none);
    REQUIRE_EQ(rexmit_p0.size(), p0.wire_packet.size());
    REQUIRE((rexmit_p0.at(4) & std::byte {0x04}) != std::byte {0});
    REQUIRE((p0.wire_packet.at(4) & std::byte {0x04}) == std::byte {0});
    REQUIRE(std::equal(
        rexmit_p0.begin() + 16, rexmit_p0.end(), p0.wire_packet.begin() + 16));

    // Listener decrypts gen-1 R=1 retransmission after 60s and delivers all 5.
    const auto rx_p0 = listener_rt.on_wire_data_packet(rexmit_p0, 61100ULL);
    REQUIRE(rx_p0.accepted);
    REQUIRE_EQ(rx_p0.delivered.size(), 5U);
    REQUIRE_EQ(rx_p0.delivered.at(0).seq, p0.seq_31);
    REQUIRE_EQ(rx_p0.delivered.at(0).payload, make_bytes("gen1-pkt0"));
    REQUIRE_EQ(rx_p0.delivered.at(4).seq, p4.seq_31);
    REQUIRE_EQ(rx_p0.delivered.at(4).payload, make_bytes("gen2-pkt4"));

    // Listener sends 0x7f05-wrapped cumulative ACK -> unblocks Mode-1 drain
    // gate, cleanses gen-1 TX slot, evicts ARQ cache, and immediately emits
    // KMREQ_V2(3)!
    std::vector<std::byte> wrapped_ack;
    REQUIRE_EQ(listener_rt.build_wrapped_ack(61105U, wrapped_ack), Error::none);
    const auto tx_ack = caller_rt.on_runtime_control(wrapped_ack, 61110ULL);
    REQUIRE(tx_ack.accepted);
    REQUIRE(tx_ack.ack_advanced);
    REQUIRE(connected.caller_session->tx_rotation().old_gen_drained());
    REQUIRE_EQ(caller_rt.arq_cache_size(), 0U);
    REQUIRE_EQ(tx_ack.outgoing_controls.size(), 1U);

    // Complete gen 2 -> gen 3 rotation and seal/open a gen-3 packet.
    const auto rx_km3 = listener_rt.on_runtime_control(
        tx_ack.outgoing_controls.at(0), 61115ULL);
    REQUIRE(rx_km3.accepted);
    REQUIRE(rx_km3.km_rotated);
    REQUIRE_EQ(rx_km3.outgoing_controls.size(), 1U);

    const auto tx_km3 =
        caller_rt.on_runtime_control(rx_km3.outgoing_controls.at(0), 61120ULL);
    REQUIRE(tx_km3.accepted);
    REQUIRE(tx_km3.km_rotated);
    REQUIRE_EQ(connected.caller_session->tx_rotation().active_tx_km_seq, 3ULL);

    const auto p5 = caller_rt.seal_data_packet(
        3U, true, 6U, 61125U, make_bytes("gen3-pkt5"), 61125ULL);
    REQUIRE_EQ(p5.error, Error::none);
    const auto rx_p5 =
        listener_rt.on_wire_data_packet(p5.wire_packet, 61130ULL);
    REQUIRE(rx_p5.accepted);
    REQUIRE_EQ(rx_p5.delivered.size(), 1U);
    REQUIRE_EQ(rx_p5.delivered.at(0).payload, make_bytes("gen3-pkt5"));
}

TEST(peerauth_v2_runtime_delayed_updates_after_rotation)
{
    for (const auto suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        auto pair =
            run_connected_handshake(default_crypto_provider(), suite, 0x37U);
        PeerAuthenticationV2Runtime caller(pair.caller_session, true);
        PeerAuthenticationV2Runtime listener(pair.listener_session, true);
        REQUIRE_EQ(caller.initialize(), Error::none);
        REQUIRE_EQ(listener.initialize(), Error::none);
        std::uint64_t now = 1000;
        for (const bool from_caller : {true, false}) {
            auto& tx = from_caller ? caller : listener;
            auto& rx = from_caller ? listener : caller;
            auto& sender = tx.session()->tx_rotation();
            auto& receiver = rx.session()->rx_rotation();
            const auto payload = make_bytes(from_caller ? "ingest" : "playout");
            // Advance only the packet count. All KM messages, retries, DATA,
            // parity and ACKs pass through the normal runtime.
            const auto advance = [&](std::uint32_t message) {
                sender.consumed_sequences_current_sek =
                    sender.effective_refresh_rate - sender.effective_preannounce
                    - 1ULL;
                const auto data = tx.seal_data_packet(
                    3U, true, message, message, payload, now++);
                REQUIRE_EQ(data.error, Error::none);
                REQUIRE_EQ(data.outgoing_controls.size(), 1U);
                const auto received =
                    rx.on_wire_data_packet(data.wire_packet, now++);
                REQUIRE_EQ(received.delivered.size(), 1U);
                REQUIRE_EQ(received.delivered.front().payload, payload);
                std::vector<std::byte> ack;
                REQUIRE_EQ(rx.build_wrapped_ack(message, ack), Error::none);
                REQUIRE(tx.on_runtime_control(ack, now++).ack_advanced);
                return data.outgoing_controls.front();
            };
            const auto retry = [&] {
                std::vector<std::vector<std::byte>> controls;
                now += 501; // Beyond the runtime retry interval cap.
                REQUIRE_EQ(tx.tick(now, controls), Error::none);
                REQUIRE_EQ(controls.size(), 1U);
                return rx.on_runtime_control(controls.front(), now++);
            };

            // Hold one request and one response in transit. Both retain unseen
            // ACP1 sequence numbers, so the KM generation check must handle them.
            const auto delayed_request = advance(1U);
            const auto first = retry();
            REQUIRE(first.km_rotated);
            REQUIRE_EQ(first.outgoing_controls.size(), 1U);
            REQUIRE_EQ(sender.active_tx_km_seq, 1ULL);
            const auto second = retry();
            REQUIRE(second.accepted && !second.km_rotated);
            REQUIRE_EQ(second.outgoing_controls.size(), 1U);
            REQUIRE(
                tx.on_runtime_control(second.outgoing_controls.front(), now++)
                    .km_rotated);
            REQUIRE_EQ(sender.active_tx_km_seq, 2ULL);

            std::vector<std::byte> parity;
            REQUIRE_EQ(tx.seal_fec_parity_packet(
                           sender.next_tx_seq, 2U, payload, parity),
                Error::none);
            const auto next_request = advance(2U);
            const auto next = rx.on_runtime_control(next_request, now++);
            REQUIRE(next.km_rotated);
            REQUIRE_EQ(next.outgoing_controls.size(), 1U);
            REQUIRE(tx.on_runtime_control(next.outgoing_controls.front(), now++)
                    .km_rotated);
            REQUIRE_EQ(sender.active_tx_km_seq, 3ULL);
            REQUIRE_EQ(receiver.highest_accepted_km_seq, 3ULL);
            const auto stale_request =
                rx.on_runtime_control(delayed_request, now++);
            const auto stale_reply =
                tx.on_runtime_control(first.outgoing_controls.front(), now++);
            for (const auto* stale : {&stale_request, &stale_reply}) {
                REQUIRE(
                    !stale->accepted && !stale->km_rotated && !stale->aborted);
                REQUIRE(stale->outgoing_controls.empty());
            }
            REQUIRE_EQ(sender.active_tx_km_seq, 3ULL);
            REQUIRE_EQ(sender.pending_km_seq, 0ULL);
            REQUIRE_EQ(receiver.highest_accepted_km_seq, 3ULL);

            const auto fec = rx.on_wire_data_packet(parity, now++);
            REQUIRE(fec.accepted && fec.is_fec_parity && fec.delivered.empty());
            REQUIRE_EQ(fec.fec_parity, payload);
            REQUIRE(!rx.on_wire_data_packet(parity, now++).accepted);
            const auto fresh =
                tx.seal_data_packet(3U, true, 3U, 3U, payload, now++);
            REQUIRE_EQ(fresh.error, Error::none);
            const auto recovered =
                rx.on_wire_data_packet(fresh.wire_packet, now++);
            REQUIRE_EQ(recovered.delivered.size(), 1U);
            REQUIRE_EQ(recovered.delivered.front().payload, payload);
            std::cout << "T05 runtime suite=" << static_cast<int>(suite)
                      << " direction="
                      << (from_caller ? "caller_tx" : "listener_tx")
                      << " generations=1,2,3 delayed_generation_2_ignored "
                         "parity_and_data_verified\n";
        }
    }
}

TEST(peerauth_v2_runtime_mode2_retention_trigger1_trigger2_and_dropreq)
{
    CryptoProvider& provider = default_crypto_provider();
    // Mode 2: Live TSBPD + TLPKTDROP (0x3f) on Suite 0x0003 (P-384 + ML-KEM-1024).
    auto connected = run_connected_handshake(
        provider, SuiteId::p384_mlkem1024_sha384, 0x0000003fU);

    REQUIRE(connected.caller_session->tx_rotation().late_drop_active);
    REQUIRE(connected.listener_session->rx_rotation().late_drop_active);

    PeerAuthenticationV2Runtime caller_rt(connected.caller_session, false);
    PeerAuthenticationV2Runtime listener_rt(connected.listener_session, false);
    REQUIRE_EQ(caller_rt.initialize(), Error::none);
    REQUIRE_EQ(listener_rt.initialize(), Error::none);

    REQUIRE(caller_rt.can_queue_message(-1));
    REQUIRE(caller_rt.can_queue_message(250));

    // Seal three gen-1 packets; hold g1_b and g1_c to test Trigger 1 expiry.
    const auto g1_a = caller_rt.seal_data_packet(
        3U, true, 1U, 100U, make_bytes("m2-g1-a"), 1000ULL);
    const auto g1_b = caller_rt.seal_data_packet(
        3U, true, 2U, 101U, make_bytes("m2-g1-b"), 1001ULL);
    connected.caller_session->tx_rotation().consumed_sequences_current_sek =
        connected.caller_session->tx_rotation().effective_refresh_rate
        - connected.caller_session->tx_rotation().effective_preannounce - 1ULL;
    const auto g1_c = caller_rt.seal_data_packet(
        3U, true, 3U, 102U, make_bytes("m2-g1-c"), 1002ULL);
    REQUIRE_EQ(g1_a.error, Error::none);
    REQUIRE_EQ(g1_b.error, Error::none);
    REQUIRE_EQ(g1_c.error, Error::none);
    REQUIRE_EQ(g1_c.outgoing_controls.size(), 1U);

    // Deliver g1_a and rotate gen 1 -> gen 2.
    REQUIRE(
        listener_rt.on_wire_data_packet(g1_a.wire_packet, 1005ULL).accepted);
    const auto rx_km2 =
        listener_rt.on_runtime_control(g1_c.outgoing_controls.at(0), 1010ULL);
    REQUIRE(rx_km2.accepted);
    REQUIRE(rx_km2.km_rotated);
    const auto tx_km2 =
        caller_rt.on_runtime_control(rx_km2.outgoing_controls.at(0), 1015ULL);
    REQUIRE(tx_km2.accepted);
    REQUIRE(tx_km2.km_rotated);

    // Duplicate KMRSP_V2(2) must be ignored without resetting consumed counter.
    const auto g2_a = caller_rt.seal_data_packet(
        3U, true, 4U, 120U, make_bytes("m2-g2-a"), 2000ULL);
    REQUIRE_EQ(g2_a.error, Error::none);
    REQUIRE_EQ(
        connected.caller_session->tx_rotation().consumed_sequences_current_sek,
        1ULL);
    const auto dup_kmrsp2 =
        caller_rt.on_runtime_control(rx_km2.outgoing_controls.at(0), 2001ULL);
    REQUIRE(!dup_kmrsp2.accepted);
    REQUIRE(!dup_kmrsp2.aborted);
    REQUIRE_EQ(
        connected.caller_session->tx_rotation().consumed_sequences_current_sek,
        1ULL);

    // Trigger 1: delivering g2_a at t=2000 arms gen-1 retirement for
    // retention_duration_ms.
    const std::uint64_t retention_ms =
        connected.listener_session->rx_rotation().retention_duration_ms;
    REQUIRE(retention_ms > 0ULL);
    REQUIRE(
        listener_rt.on_wire_data_packet(g2_a.wire_packet, 2000ULL).accepted);

    // Just before deadline: gen-1 packet g1_b still decrypts!
    REQUIRE(listener_rt
            .on_wire_data_packet(
                g1_b.wire_packet, 2000ULL + retention_ms - 1ULL)
            .accepted);

    // At deadline: tick() erases gen-1 RX slot; late g1_c is rejected cleanly.
    std::vector<std::vector<std::byte>> tick_out;
    REQUIRE_EQ(listener_rt.tick(2000ULL + retention_ms, tick_out), Error::none);
    REQUIRE(!listener_rt
            .on_wire_data_packet(g1_c.wire_packet, 2000ULL + retention_ms)
            .accepted);

    // Mode-2 window-bounded DROPREQ: reject out-of-window DROPREQ, then drop
    // expired g1_c via drop_expired_tx_positions so buffered g2_a delivers!
    std::array<std::byte, 8> bad_drop_cif {};
    write_u32_be(bad_drop_cif, 0U, (g1_c.seq_31 + 50000U) & 0x7fffffffU);
    write_u32_be(bad_drop_cif, 4U, (g1_c.seq_31 + 50005U) & 0x7fffffffU);
    std::vector<std::byte> wrapped_bad_drop;
    REQUIRE_EQ(connected.caller_session->seal_control(
                   make_inner_control(0x0007U, 0U, 0x20002001U, bad_drop_cif),
                   wrapped_bad_drop),
        Error::none);
    const auto bad_drop_rx = listener_rt.on_runtime_control(
        wrapped_bad_drop, 2000ULL + retention_ms + 1ULL);
    REQUIRE(!bad_drop_rx.accepted);
    REQUIRE(bad_drop_rx.authenticated_inner_control.empty());

    std::vector<std::byte> wrapped_drop;
    std::vector<std::vector<std::byte>> rot_ctrls;
    REQUIRE_EQ(
        caller_rt.drop_expired_tx_positions(g1_c.seq_31, g1_c.seq_31, 250U,
            2000ULL + retention_ms + 2ULL, wrapped_drop, rot_ctrls),
        Error::none);
    const auto good_drop_rx = listener_rt.on_runtime_control(
        wrapped_drop, 2000ULL + retention_ms + 3ULL);
    REQUIRE(good_drop_rx.accepted);
    REQUIRE_EQ(good_drop_rx.delivered.size(), 1U);
    REQUIRE_EQ(good_drop_rx.delivered.at(0).seq, g2_a.seq_31);
    REQUIRE_EQ(good_drop_rx.delivered.at(0).payload, make_bytes("m2-g2-a"));

    // Rotate gen 2 -> gen 3 (gen-1 slot was erased, so slot[1] is free!).
    std::uint64_t t = 2000ULL + retention_ms + 10ULL;
    connected.caller_session->tx_rotation().consumed_sequences_current_sek =
        connected.caller_session->tx_rotation().effective_refresh_rate
        - connected.caller_session->tx_rotation().effective_preannounce - 1ULL;
    const auto g2_b = caller_rt.seal_data_packet(
        3U, true, 5U, 300U, make_bytes("m2-g2-b"), t);
    REQUIRE_EQ(g2_b.error, Error::none);
    REQUIRE_EQ(g2_b.outgoing_controls.size(), 1U);

    const auto rx_km3 =
        listener_rt.on_runtime_control(g2_b.outgoing_controls.at(0), t + 1ULL);
    REQUIRE(rx_km3.accepted);
    REQUIRE(rx_km3.km_rotated);
    const auto tx_km3 =
        caller_rt.on_runtime_control(rx_km3.outgoing_controls.at(0), t + 2ULL);
    REQUIRE(tx_km3.accepted);
    REQUIRE(tx_km3.km_rotated);
    REQUIRE_EQ(connected.caller_session->tx_rotation().active_tx_km_seq, 3ULL);

    // Trigger 2 test: do NOT deliver any gen-3 media packet so gen-2 RX slot is
    // still valid & non-retiring; push gen 3 to preannounce and emit KMREQ_V2(4).
    t += 10ULL;
    connected.caller_session->tx_rotation().consumed_sequences_current_sek =
        connected.caller_session->tx_rotation().effective_refresh_rate
        - connected.caller_session->tx_rotation().effective_preannounce - 1ULL;
    const auto g3_a = caller_rt.seal_data_packet(
        3U, true, 6U, 310U, make_bytes("m2-g3-a"), t);
    REQUIRE_EQ(g3_a.error, Error::none);
    REQUIRE_EQ(g3_a.outgoing_controls.size(), 1U);

    // First arrival of KMREQ_V2(4) arms Trigger 2 on gen-2 RX slot without
    // installing gen 4 yet.
    const auto rx_km4_early =
        listener_rt.on_runtime_control(g3_a.outgoing_controls.at(0), t + 1ULL);
    REQUIRE(!rx_km4_early.accepted);
    REQUIRE(!rx_km4_early.aborted);
    REQUIRE(rx_km4_early.outgoing_controls.empty());

    // After Trigger 2 retention expires, sender tick() retries KMREQ_V2(4) under
    // a fresh ACP1 control sequence and completes rotation!
    const std::uint64_t t_ready = t + 1ULL + retention_ms;
    std::vector<std::vector<std::byte>> retry_km4;
    REQUIRE_EQ(caller_rt.tick(t_ready, retry_km4), Error::none);
    REQUIRE_EQ(retry_km4.size(), 1U);

    const auto rx_km4 =
        listener_rt.on_runtime_control(retry_km4.at(0), t_ready);
    REQUIRE(rx_km4.accepted);
    REQUIRE(rx_km4.km_rotated);
    REQUIRE_EQ(rx_km4.outgoing_controls.size(), 1U);

    // Duplicate KMREQ_V2(4) (re-sent via a fresh retry before KMRSP_V2 arrives)
    // must re-emit KMRSP_V2(4, 0) idempotently with km_rotated == false.
    std::vector<std::vector<std::byte>> dup_retry_km4;
    REQUIRE_EQ(caller_rt.tick(t_ready + 500ULL, dup_retry_km4), Error::none);
    REQUIRE_EQ(dup_retry_km4.size(), 1U);
    const auto rx_km4_dup =
        listener_rt.on_runtime_control(dup_retry_km4.at(0), t_ready + 505ULL);
    REQUIRE(rx_km4_dup.accepted);
    REQUIRE(!rx_km4_dup.km_rotated);
    REQUIRE_EQ(rx_km4_dup.outgoing_controls.size(), 1U);

    const auto tx_km4 = caller_rt.on_runtime_control(
        rx_km4_dup.outgoing_controls.at(0), t_ready + 510ULL);
    REQUIRE(tx_km4.accepted);
    REQUIRE(tx_km4.km_rotated);
    REQUIRE_EQ(connected.caller_session->tx_rotation().active_tx_km_seq, 4ULL);
}

TEST(peerauth_v2_runtime_window_and_drop_across_wrap)
{
    auto connected = run_connected_handshake(default_crypto_provider(),
        SuiteId::x25519_mlkem768_sha384, 0x3fU, 0x7fffffffU, 1U,
        minimum_refresh_rate, minimum_preannounce, 120U, 120U, 2U);
    PeerAuthenticationV2Runtime tx(connected.caller_session);
    PeerAuthenticationV2Runtime rx(connected.listener_session);
    REQUIRE_EQ(tx.initialize(), Error::none);
    REQUIRE_EQ(rx.initialize(), Error::none);
    const auto payload = make_bytes("live");
    const auto first = tx.seal_data_packet(3U, true, 1U, 1U, payload, 1U);
    const auto last = tx.seal_data_packet(3U, true, 2U, 2U, payload, 2U);
    REQUIRE_EQ(first.error, Error::none);
    REQUIRE_EQ(last.error, Error::none);
    REQUIRE_EQ(last.seq_31, 0U);
    REQUIRE_EQ(tx.seal_data_packet(3U, true, 3U, 3U, payload, 3U).error,
        Error::would_block);

    std::vector<std::byte> drop;
    std::vector<std::vector<std::byte>> controls;
    for (auto start : {first.seq_31 - 1U, first.seq_31, last.seq_31}) {
        REQUIRE_EQ(
            tx.drop_expired_tx_positions(start, 1U, 4U, 4U, drop, controls),
            Error::invalid_handshake_value);
        REQUIRE(drop.empty());
        REQUIRE_EQ(tx.arq_cache_size(), 2U);
    }
    REQUIRE_EQ(tx.drop_expired_tx_positions(
                   first.seq_31, last.seq_31, 5U, 5U, drop, controls),
        Error::none);
    REQUIRE_EQ(tx.arq_cache_size(), 0U);
    REQUIRE(rx.on_runtime_control(drop, 6U).accepted);
    REQUIRE_EQ(rx.rx_delivery().rx_next_seq, 1U);
    std::vector<std::byte> ack;
    REQUIRE_EQ(rx.build_wrapped_ack(7U, ack), Error::none);
    REQUIRE(tx.on_runtime_control(ack, 8U).ack_advanced);
    const auto resumed = tx.seal_data_packet(3U, true, 3U, 9U, payload, 9U);
    REQUIRE_EQ(resumed.error, Error::none);
    REQUIRE_EQ(resumed.seq_31, 1U);
    REQUIRE_EQ(
        rx.on_wire_data_packet(resumed.wire_packet, 10U).delivered.size(), 1U);
}

TEST(peerauth_v2_runtime_ceiling_pause_and_31bit_wrap)
{
    CryptoProvider& provider = default_crypto_provider();
    // Start 3 packets below the 31-bit wrap boundary 0x7fffffff -> 0x00000000.
    auto connected = run_connected_handshake(provider,
        SuiteId::x25519_mlkem768_sha384, 0x00000037U, 0x7ffffffdU, 0x00000010U);

    PeerAuthenticationV2Runtime caller_rt(connected.caller_session, false);
    PeerAuthenticationV2Runtime listener_rt(connected.listener_session, false);
    REQUIRE_EQ(caller_rt.initialize(), Error::none);
    REQUIRE_EQ(listener_rt.initialize(), Error::none);

    const std::array<std::uint32_t, 5> expected_seqs = {
        0x7ffffffdU, 0x7ffffffeU, 0x7fffffffU, 0x00000000U, 0x00000001U};
    for (std::size_t i = 0U; i < expected_seqs.size(); ++i) {
        const auto sealed = caller_rt.seal_data_packet(3U, true,
            static_cast<std::uint32_t>(i + 1U),
            static_cast<std::uint32_t>(100U + i),
            make_bytes("wrap-" + std::to_string(i)), 1000ULL + i);
        REQUIRE_EQ(sealed.error, Error::none);
        REQUIRE_EQ(sealed.seq_31, expected_seqs.at(i));

        const auto rx =
            listener_rt.on_wire_data_packet(sealed.wire_packet, 1000ULL + i);
        REQUIRE(rx.accepted);
        REQUIRE_EQ(rx.delivered.size(), 1U);
        REQUIRE_EQ(rx.delivered.at(0).seq, expected_seqs.at(i));
    }
    REQUIRE_EQ(listener_rt.rx_delivery().rx_next_seq, 0x00000002U);
    REQUIRE_EQ(listener_rt.initialize(), Error::invalid_state);
    REQUIRE_EQ(listener_rt.rx_delivery().rx_next_seq, 0x00000002U);

    std::vector<std::byte> wrapped_ack;
    REQUIRE_EQ(listener_rt.build_wrapped_ack(1100U, wrapped_ack), Error::none);
    const auto ack_res = caller_rt.on_runtime_control(wrapped_ack, 1105ULL);
    REQUIRE(ack_res.accepted);
    REQUIRE(ack_res.ack_advanced);
    REQUIRE_EQ(
        connected.caller_session->tx_rotation().snd_una_seq, 0x00000002U);
    REQUIRE_EQ(caller_rt.arq_cache_size(), 0U);

    // Push to ceiling_per_sek - 1 and seal final packet under gen 1.
    // Hold the emitted KMREQ_V2(2) so TX hits hard ceiling pause.
    connected.caller_session->tx_rotation().consumed_sequences_current_sek =
        connected.caller_session->tx_rotation().ceiling_per_sek - 1ULL;
    const auto p_last = caller_rt.seal_data_packet(
        3U, true, 10U, 1200U, make_bytes("at-ceiling"), 1200ULL);
    REQUIRE_EQ(p_last.error, Error::none);
    REQUIRE_EQ(p_last.seq_31, 0x00000002U);
    REQUIRE_EQ(p_last.outgoing_controls.size(), 1U);

    const std::uint32_t seq_before =
        connected.caller_session->tx_rotation().next_tx_seq;
    const std::uint64_t consumed_before =
        connected.caller_session->tx_rotation().consumed_sequences_current_sek;

    // Next fresh packet MUST return Error::would_block without advancing state.
    const auto paused = caller_rt.seal_data_packet(
        3U, true, 11U, 1201U, make_bytes("blocked"), 1201ULL);
    REQUIRE_EQ(paused.error, Error::would_block);
    REQUIRE_EQ(connected.caller_session->tx_rotation().next_tx_seq, seq_before);
    REQUIRE_EQ(
        connected.caller_session->tx_rotation().consumed_sequences_current_sek,
        consumed_before);

    // Immutable ARQ retransmission MUST still work while ceiling-paused!
    std::vector<std::byte> rexmit;
    REQUIRE_EQ(
        caller_rt.build_retransmission(p_last.seq_31, rexmit), Error::none);
    REQUIRE(listener_rt.on_wire_data_packet(rexmit, 1205ULL).accepted);

    // Deliver held KMREQ_V2(2) + KMRSP_V2(2, 0) -> ceiling pause clears!
    const auto rx_km2 =
        listener_rt.on_runtime_control(p_last.outgoing_controls.at(0), 1210ULL);
    REQUIRE(rx_km2.accepted);
    const auto tx_km2 =
        caller_rt.on_runtime_control(rx_km2.outgoing_controls.at(0), 1215ULL);
    REQUIRE(tx_km2.accepted);

    const auto resumed = caller_rt.seal_data_packet(
        3U, true, 12U, 1220U, make_bytes("resumed"), 1220ULL);
    REQUIRE_EQ(resumed.error, Error::none);
    REQUIRE_EQ(resumed.seq_31, 0x00000003U);
    const auto rx_resumed =
        listener_rt.on_wire_data_packet(resumed.wire_packet, 1225ULL);
    REQUIRE(rx_resumed.accepted);
    REQUIRE_EQ(rx_resumed.delivered.size(), 1U);
    REQUIRE_EQ(rx_resumed.delivered.at(0).payload, make_bytes("resumed"));
}

TEST(peerauth_v2_runtime_fec_mac_v2_and_acp1_allowlist)
{
    CryptoProvider& provider = default_crypto_provider();
    auto connected = run_connected_handshake(
        provider, SuiteId::x25519_mlkem768_sha384, 0x0000003fU);

    PeerAuthenticationV2Runtime caller_rt(connected.caller_session, true);
    PeerAuthenticationV2Runtime listener_rt(connected.listener_session, true);
    REQUIRE_EQ(caller_rt.initialize(), Error::none);
    REQUIRE_EQ(listener_rt.initialize(), Error::none);

    // Seal 3 authenticated FEC parity packets.
    std::vector<std::byte> fec1, fec2, fec3;
    const auto par1 = make_bytes("parity-block-1");
    const auto par2 = make_bytes("parity-block-2");
    const auto par3 = make_bytes("parity-block-3");
    REQUIRE_EQ(caller_rt.seal_fec_parity_packet(0x00100001U, 10U, par1, fec1),
        Error::none);
    REQUIRE_EQ(caller_rt.seal_fec_parity_packet(0x00100002U, 20U, par2, fec2),
        Error::none);
    REQUIRE_EQ(caller_rt.seal_fec_parity_packet(0x00100003U, 30U, par3, fec3),
        Error::none);

    // Verify wire KK=0x00 and msg_no=0.
    const std::uint8_t kk = static_cast<std::uint8_t>(
        (std::to_integer<std::uint8_t>(fec1.at(4)) >> 3U) & 0x03U);
    REQUIRE_EQ(kk, 0x00U);

    // Accept fec1 and fec3, then out-of-order fec2 within 64-packet window.
    const auto r1 = listener_rt.on_wire_data_packet(fec1, 1000ULL);
    REQUIRE(r1.accepted);
    REQUIRE(r1.is_fec_parity);
    REQUIRE_EQ(r1.fec_seq, 1ULL);
    REQUIRE_EQ(r1.fec_parity, par1);

    const auto r3 = listener_rt.on_wire_data_packet(fec3, 1001ULL);
    REQUIRE(r3.accepted);
    REQUIRE(r3.is_fec_parity);
    REQUIRE_EQ(r3.fec_seq, 3ULL);
    REQUIRE_EQ(listener_rt.rx_fec_highest_seq(), 3ULL);

    const auto r2 = listener_rt.on_wire_data_packet(fec2, 1002ULL);
    REQUIRE(r2.accepted);
    REQUIRE(r2.is_fec_parity);
    REQUIRE_EQ(r2.fec_seq, 2ULL);
    REQUIRE_EQ(r2.fec_parity, par2);

    // Replay of fec1, fec2, fec3 must be rejected.
    REQUIRE(!listener_rt.on_wire_data_packet(fec1, 1003ULL).accepted);
    REQUIRE(!listener_rt.on_wire_data_packet(fec2, 1004ULL).accepted);
    REQUIRE(!listener_rt.on_wire_data_packet(fec3, 1005ULL).accepted);

    // Forged future fec_seq (1000) with invalid MAC must NOT advance replay
    // window!
    std::vector<std::byte> forged = fec3;
    forged.at(22) = std::byte {0x03};
    forged.at(23) = std::byte {0xe8};
    REQUIRE(!listener_rt.on_wire_data_packet(forged, 1006ULL).accepted);
    REQUIRE_EQ(listener_rt.rx_fec_highest_seq(), 3ULL);

    // Tampered tag, header, parity, and non-zero msg_no all rejected.
    std::vector<std::byte> bad_tag = fec3;
    REQUIRE(!bad_tag.empty());
    bad_tag.at(bad_tag.size() - 1U) ^= std::byte {0x01};
    REQUIRE(!listener_rt.on_wire_data_packet(bad_tag, 1007ULL).accepted);

    std::vector<std::byte> bad_msgno = fec3;
    bad_msgno.at(7) = std::byte {0x01};
    REQUIRE(!listener_rt.on_wire_data_packet(bad_msgno, 1008ULL).accepted);

    // Without negotiated FEC filter, KK=0x00 parity must fail closed.
    PeerAuthenticationV2Runtime no_fec_rt(connected.listener_session, false);
    REQUIRE_EQ(no_fec_rt.initialize(), Error::none);
    REQUIRE(!no_fec_rt.on_wire_data_packet(fec1, 1009ULL).accepted);

    // ACP1 v2 runtime control allow-list: unwrapped ACK/DROPREQ/SHUTDOWN/
    // KEEPALIVE/KMREQ_V2 must ALL be dropped!
    for (std::uint16_t ctrl : {std::uint16_t {0x0001U}, std::uint16_t {0x0002U},
             std::uint16_t {0x0005U}, std::uint16_t {0x0007U},
             std::uint16_t {0x7fffU}}) {
        const auto unwrapped = make_inner_control(
            ctrl, 0U, 0x20002001U, std::array<std::byte, 8> {});
        const auto res = listener_rt.on_runtime_control(unwrapped, 1010ULL);
        REQUIRE(!res.accepted);
    }

    // Valid 0x7f05-wrapped KEEPALIVE accepted; tampered envelope dropped.
    const auto inner_ka = make_inner_control(0x0001U, 0U, 0x20002001U);
    std::vector<std::byte> wrapped_ka;
    REQUIRE_EQ(connected.caller_session->seal_control(inner_ka, wrapped_ka),
        Error::none);
    std::vector<std::byte> bad_ka = wrapped_ka;
    REQUIRE(!bad_ka.empty());
    bad_ka.at(bad_ka.size() - 1U) ^= std::byte {0x80};
    REQUIRE(!listener_rt.on_runtime_control(bad_ka, 1011ULL).accepted);

    const auto ok_ka = listener_rt.on_runtime_control(wrapped_ka, 1012ULL);
    REQUIRE(ok_ka.accepted);
    REQUIRE_EQ(ok_ka.authenticated_inner_control, inner_ka);

    // An unwrapped 0x7f1a handshake datagram passes the allow-list without
    // aborting, but must NOT return accepted == true (otherwise unauthenticated
    // datagrams could refresh the transport peer-idle timer).
    const auto pair = make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
    HandshakeV2Config hs_cfg {};
    hs_cfg.is_caller = true;
    hs_cfg.suite_id = SuiteId::x25519_mlkem768_sha384;
    hs_cfg.local_credentials = pair.caller_creds;
    hs_cfg.trusted_pins = {pair.listener_pin};
    hs_cfg.local_socket_id = 0x10002001U;
    hs_cfg.listener_discovery_socket_id = 0x20002001U;
    hs_cfg.initial_seq_31 = 1U;
    hs_cfg.syn_cookie = 0x12345678U;
    PeerAuthenticationV2Handshake hs(provider);
    REQUIRE_EQ(hs.configure(hs_cfg), Error::none);
    const auto m1 = hs.start_caller(SteadyClock::now());
    REQUIRE_EQ(m1.error, Error::none);
    REQUIRE(!m1.outgoing.empty());
    REQUIRE(Acp1V2Authenticator::is_allowed_unwrapped_control(m1.outgoing[0]));
    const auto unwrapped_hs_res =
        listener_rt.on_runtime_control(m1.outgoing[0], 1013ULL);
    REQUIRE(!unwrapped_hs_res.accepted);
    REQUIRE(!unwrapped_hs_res.aborted);
    REQUIRE(unwrapped_hs_res.outgoing_controls.empty());
}

TEST(peerauth_v2_c_api_refuses_incomplete_transport_setup)
{
    REQUIRE_EQ(srt_startup(), 0);
    const auto listener = srt_create_socket();
    const auto caller = srt_create_socket();
    struct Cleanup {
        SRTSOCKET a, b;
        ~Cleanup()
        {
            (void)srt_close(a);
            (void)srt_close(b);
            (void)srt_cleanup();
        }
    } cleanup {caller, listener};
    REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    auto* endpoint = reinterpret_cast<sockaddr*>(&address);
    int size = sizeof(address);
    REQUIRE_EQ(srt_bind(listener, endpoint, size), 0);
    REQUIRE_EQ(srt_getsockname(listener, endpoint, &size), 0);
    for (auto socket : {listener, caller}) {
        const std::int32_t suite =
            ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                       &suite, sizeof(suite)),
            0);
    }
    REQUIRE_EQ(srt_listen(listener, 1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    REQUIRE_EQ(srt_getsockstate(listener), SRTS_OPENED);
    const std::int32_t off = ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &off,
                   sizeof(off)),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    REQUIRE_EQ(srt_connect(caller, endpoint, size), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_INIT);
}

TEST(peerauth_v2_c_api_socket_options_lifecycle_and_exporter)
{
    REQUIRE_EQ(srt_startup(), 0);
    SRTSOCKET sock = srt_create_socket();
    REQUIRE(sock != SRT_INVALID_SOCK);

    // Defaults and get/set round-trips for scalar v2 options.
    std::int32_t suite = -1;
    int len = static_cast<int>(sizeof(suite));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &len),
        0);
    REQUIRE_EQ(suite, ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF);

    std::int32_t bad_suite = 0x0001;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                   &bad_suite, static_cast<int>(sizeof(bad_suite))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    suite = ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite,
                   static_cast<int>(sizeof(suite))),
        0);
    suite = 0;
    len = static_cast<int>(sizeof(suite));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &len),
        0);
    REQUIRE_EQ(suite, ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384);

    // Direction, IPv6 prefix bits, and allow_self_key bounds.
    std::int32_t dir = 0;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, &dir,
                   static_cast<int>(sizeof(dir))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    dir = ROBOTWEAX_SRT_PEERAUTH_V2_DIR_CALLER_TX;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, &dir,
                   static_cast<int>(sizeof(dir))),
        0);
    dir = 0;
    len = static_cast<int>(sizeof(dir));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, &dir, &len),
        0);
    REQUIRE_EQ(dir, ROBOTWEAX_SRT_PEERAUTH_V2_DIR_CALLER_TX);

    std::int32_t prefix = 31;
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS,
            &prefix, static_cast<int>(sizeof(prefix))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    prefix = 129;
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS,
            &prefix, static_cast<int>(sizeof(prefix))),
        SRT_ERROR);
    prefix = 48;
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS,
            &prefix, static_cast<int>(sizeof(prefix))),
        0);
    prefix = 0;
    len = static_cast<int>(sizeof(prefix));
    REQUIRE_EQ(srt_getsockflag(sock,
                   SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS, &prefix, &len),
        0);
    REQUIRE_EQ(prefix, 48);

    bool allow_self = true;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_ALLOW_SELF_KEY,
                   &allow_self, static_cast<int>(sizeof(allow_self))),
        0);
    allow_self = false;
    len = static_cast<int>(sizeof(allow_self));
    REQUIRE_EQ(srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_ALLOW_SELF_KEY,
                   &allow_self, &len),
        0);
    REQUIRE(allow_self);

    // Cross-checks while PEERAUTH v2 suite is active.
    bool flag_true = true;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_RENDEZVOUS, &flag_true,
                   static_cast<int>(sizeof(flag_true))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_GROUPCONNECT, &flag_true,
                   static_cast<int>(sizeof(flag_true))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_SESSIONAUTH, &flag_true,
                   static_cast<int>(sizeof(flag_true))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    std::int32_t v1_policy = 1;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &v1_policy,
                   static_cast<int>(sizeof(v1_policy))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    // SRTO_FC >= 2^30 and SRTO_KMREFRESHRATE out of [2^16, 2^29] rejected.
    std::int32_t bad_fc = 1 << 30;
    REQUIRE_EQ(srt_setsockflag(
                   sock, SRTO_FC, &bad_fc, static_cast<int>(sizeof(bad_fc))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    std::int32_t ok_fc = 25600;
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_FC, &ok_fc, static_cast<int>(sizeof(ok_fc))),
        0);

    for (std::int32_t bad_km : {0, 65535, (1 << 29) + 1}) {
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_KMREFRESHRATE, &bad_km,
                       static_cast<int>(sizeof(bad_km))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    }
    std::int32_t ok_km = 65536;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_KMREFRESHRATE, &ok_km,
                   static_cast<int>(sizeof(ok_km))),
        0);

    // Reverse ordering conflict check on a fresh socket (rendezvous first).
    SRTSOCKET rdv_sock = srt_create_socket();
    REQUIRE(rdv_sock != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(rdv_sock, SRTO_RENDEZVOUS, &flag_true,
                   static_cast<int>(sizeof(flag_true))),
        0);
    REQUIRE_EQ(srt_setsockflag(rdv_sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                   &suite, static_cast<int>(sizeof(suite))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_close(rdv_sock), 0);

    // Neither group type admits a v2 suite through the public API.
    for (const auto type : {SRT_GTYPE_BROADCAST, SRT_GTYPE_BACKUP}) {
        SRTSOCKET group = srt_create_group(type);
        REQUIRE(group != SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                       &suite, static_cast<int>(sizeof(suite))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        len = static_cast<int>(sizeof(suite));
        REQUIRE_EQ(srt_getsockflag(
                       group, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        REQUIRE_EQ(srt_close(group), 0);
        std::cout << "T05 group="
                  << (type == SRT_GTYPE_BROADCAST ? "broadcast" : "backup")
                  << " v2_suite_refused=SRT_EINVOP\n";
    }

    // Credentials: SEED import (both suites) + CALLBACK with lock-free release.
    CryptoProvider& provider = default_crypto_provider();
    std::array<std::byte, 32> x25519_sk {};
    std::array<std::byte, 64> mlkem_seed {};
    REQUIRE_EQ(provider.random_bytes(x25519_sk), Error::none);
    REQUIRE_EQ(provider.random_bytes(mlkem_seed), Error::none);

    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 seed_creds {};
    seed_creds.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
    seed_creds.struct_size = static_cast<std::uint32_t>(sizeof(seed_creds));
    seed_creds.suite_id =
        ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384;
    seed_creds.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_SEEDS;
    seed_creds.classical_private_key =
        reinterpret_cast<const std::uint8_t*>(x25519_sk.data());
    seed_creds.classical_private_key_len = x25519_sk.size();
    seed_creds.mlkem_seed =
        reinterpret_cast<const std::uint8_t*>(mlkem_seed.data());
    seed_creds.mlkem_seed_len = mlkem_seed.size();
    auto bad_seeds = seed_creds;
    bad_seeds.suite_id |= 0x10000U;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &bad_seeds, sizeof(bad_seeds)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &seed_creds, static_cast<int>(sizeof(seed_creds))),
        0);

    // Generate two credential pairs for callback release lifecycle checks.
    std::shared_ptr<const PeerCredentialsV2> cb_inner1;
    std::shared_ptr<const PeerCredentialsV2> cb_inner2;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::x25519_mlkem768_sha384, cb_inner1),
        Error::none);
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, cb_inner2),
        Error::none);

    ReleaseProbeContext ctx1 {};
    ctx1.inner = cb_inner1;
    ctx1.sock = sock;
    ReleaseProbeContext ctx2 {};
    ctx2.inner = cb_inner2;
    ctx2.sock = sock;
    struct CleanupGuard {
        SRTSOCKET& sock_ref;
        ReleaseProbeContext& c1;
        ReleaseProbeContext& c2;
        ~CleanupGuard()
        {
            c1.sock = SRT_INVALID_SOCK;
            c2.sock = SRT_INVALID_SOCK;
            if (sock_ref != SRT_INVALID_SOCK) {
                (void)srt_close(sock_ref);
                sock_ref = SRT_INVALID_SOCK;
            }
            (void)srt_cleanup();
        }
    } guard {sock, ctx1, ctx2};

    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 cb_creds1 {};
    cb_creds1.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
    cb_creds1.struct_size = static_cast<std::uint32_t>(sizeof(cb_creds1));
    cb_creds1.suite_id = ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384;
    cb_creds1.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_CALLBACK;
    cb_creds1.static_pk_t = reinterpret_cast<const std::uint8_t*>(
        cb_inner1->static_public_key_t().data());
    cb_creds1.static_pk_t_len = cb_inner1->static_public_key_t().size();
    cb_creds1.static_ek_pq = reinterpret_cast<const std::uint8_t*>(
        cb_inner1->static_encapsulation_key_pq().data());
    cb_creds1.static_ek_pq_len =
        cb_inner1->static_encapsulation_key_pq().size();
    cb_creds1.decapsulate_combine = probe_decaps_callback;
    cb_creds1.release = probe_release_callback;
    cb_creds1.user_data = &ctx1;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &cb_creds1, static_cast<int>(sizeof(cb_creds1))),
        0);
    REQUIRE_EQ(ctx1.release_calls.load(), 0);

    // Malformed replacement must fail WITHOUT calling release on ctx1 or ctx2.
    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 bad_cb = cb_creds1;
    bad_cb.flags = 1U;
    bad_cb.user_data = &ctx2;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &bad_cb, static_cast<int>(sizeof(bad_cb))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(ctx1.release_calls.load(), 0);
    REQUIRE_EQ(ctx2.release_calls.load(), 0);

    // Valid replacement invokes ctx1 release ONCE strictly outside locks.
    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 cb_creds2 {};
    cb_creds2.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
    cb_creds2.struct_size = static_cast<std::uint32_t>(sizeof(cb_creds2));
    cb_creds2.suite_id = ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384;
    cb_creds2.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_CALLBACK;
    cb_creds2.static_pk_t = reinterpret_cast<const std::uint8_t*>(
        cb_inner2->static_public_key_t().data());
    cb_creds2.static_pk_t_len = cb_inner2->static_public_key_t().size();
    cb_creds2.static_ek_pq = reinterpret_cast<const std::uint8_t*>(
        cb_inner2->static_encapsulation_key_pq().data());
    cb_creds2.static_ek_pq_len =
        cb_inner2->static_encapsulation_key_pq().size();
    cb_creds2.decapsulate_combine = probe_decaps_callback;
    cb_creds2.release = probe_release_callback;
    cb_creds2.user_data = &ctx2;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &cb_creds2, static_cast<int>(sizeof(cb_creds2))),
        0);
    REQUIRE_EQ(ctx1.release_calls.load(), 1);
    REQUIRE(ctx1.reentrant_get_succeeded.load());
    REQUIRE_EQ(ctx2.release_calls.load(), 0);

    // Trusted pins: single PIN_V1 and sim-binding-set-2 monotonic transitions
    // including component-reuse rejection.
    ROBOTWEAX_SRT_PEERAUTH_V2_PIN_V1 pin1 {};
    pin1.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_PIN_VERSION;
    pin1.struct_size = static_cast<std::uint32_t>(sizeof(pin1));
    pin1.suite_id = ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384;
    pin1.static_pk_t = reinterpret_cast<const std::uint8_t*>(
        cb_inner1->static_public_key_t().data());
    pin1.static_pk_t_len = cb_inner1->static_public_key_t().size();
    pin1.static_ek_pq = reinterpret_cast<const std::uint8_t*>(
        cb_inner1->static_encapsulation_key_pq().data());
    pin1.static_ek_pq_len = cb_inner1->static_encapsulation_key_pq().size();
    auto bad_pin = pin1;
    bad_pin.suite_id |= 0x10000U;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   &bad_pin, sizeof(bad_pin)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED, &pin1,
                   static_cast<int>(sizeof(pin1))),
        0);

    std::shared_ptr<const PeerCredentialsV2> pin_k1, pin_k2, pin_k3;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, pin_k1),
        Error::none);
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, pin_k2),
        Error::none);
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, pin_k3),
        Error::none);

    SimBindingSet2 set1 {};
    set1.workspace_id = "ws-v2-test";
    set1.binding_set_id = "bs-v2-test";
    set1.binding_generation = 1ULL;
    set1.state = 1U;
    set1.not_after_unix_sec = 2'000'000'000ULL;
    set1.keys = {make_binding_entry(*pin_k1)};
    std::vector<std::byte> blob1;
    REQUIRE_EQ(serialize_sim_binding_set_2(provider, set1, blob1), Error::none);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   blob1.data(), static_cast<int>(blob1.size())),
        0);

    // Generation 2 replaces pin_k1 with pin_k2 (revoking pin_k1).
    SimBindingSet2 set2 = set1;
    set2.binding_generation = 2ULL;
    set2.keys = {make_binding_entry(*pin_k2)};
    set2.revoked_key_ids = {pin_k1->key_id()};
    std::vector<std::byte> blob2;
    REQUIRE_EQ(serialize_sim_binding_set_2(provider, set2, blob2), Error::none);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   blob2.data(), static_cast<int>(blob2.size())),
        0);

    // Rollback to generation 1 MUST be rejected.
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   blob1.data(), static_cast<int>(blob1.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    // Generation 3 attempting to reuse revoked pin_k1's P-384 key with -P
    // negation (Y -> p - Y in 97-byte SEC1 uncompressed form) and fresh ML-KEM
    // key MUST be rejected!
    SimBindingKeyEntry2 negated_reuse = make_binding_entry(*pin_k3);
    negated_reuse.static_pk_t =
        negate_p384_uncompressed(pin_k1->static_public_key_t());
    REQUIRE_EQ(compute_key_id(provider, SuiteId::p384_mlkem1024_sha384,
                   negated_reuse.static_pk_t, negated_reuse.static_ek_pq,
                   negated_reuse.key_id),
        Error::none);
    SimBindingSet2 set3_bad = set2;
    set3_bad.binding_generation = 3ULL;
    set3_bad.keys = {make_binding_entry(*pin_k2), negated_reuse};
    std::vector<std::byte> blob3_bad;
    REQUIRE_EQ(serialize_sim_binding_set_2(provider, set3_bad, blob3_bad),
        Error::none);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   blob3_bad.data(), static_cast<int>(blob3_bad.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    // Unconnected socket rejects PEER_KEY_ID and EXPORTER with SRT_EINVOP.
    std::array<std::uint8_t, 32> kid_buf {};
    int kid_len = static_cast<int>(kid_buf.size());
    REQUIRE_EQ(srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   kid_buf.data(), &kid_len),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    const char label[] = "exporter-test-label";
    ROBOTWEAX_SRT_EXPORTER_V1 exp_req {};
    exp_req.abi_version = ROBOTWEAX_SRT_EXPORTER_VERSION;
    exp_req.struct_size = static_cast<std::uint32_t>(sizeof(exp_req));
    exp_req.label = label;
    exp_req.label_len = sizeof(label) - 1U;
    exp_req.has_context = 0U;
    exp_req.out_len = 32U;
    int exp_len = static_cast<int>(sizeof(exp_req));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_EXPORTER, &exp_req, &exp_len),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    // Attach a real completed v2 session to verify PEER_KEY_ID and EXPORTER.
    auto connected = run_connected_handshake(
        provider, SuiteId::x25519_mlkem768_sha384, 0x0000003fU);
    {
        const auto record = compat::SocketRegistry::instance().find(sock);
        REQUIRE(record != nullptr);
        std::lock_guard lock(record->mutex);
        record->peer_auth_v2_session = connected.caller_session;
        record->state = SRTS_CONNECTED;
    }

    // Buffer too small -> SRT_EINVPARAM; exact 32 bytes -> matches peer_key_id.
    int small_kid_len = 31;
    REQUIRE_EQ(srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   kid_buf.data(), &small_kid_len),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    kid_len = static_cast<int>(kid_buf.size());
    REQUIRE_EQ(srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   kid_buf.data(), &kid_len),
        0);
    REQUIRE_EQ(kid_len, 32);
    REQUIRE(std::memcmp(kid_buf.data(),
                connected.caller_session->peer_key_id().data(), 32U)
        == 0);

    // Exporter: has_context=0, has_context=1 empty, has_context=1 non-empty.
    exp_len = static_cast<int>(sizeof(exp_req));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_EXPORTER, &exp_req, &exp_len), 0);
    std::array<std::byte, 32> expected_no_ctx {};
    REQUIRE_EQ(connected.caller_session->export_keying_material(
                   label, false, {}, expected_no_ctx),
        Error::none);
    REQUIRE(std::memcmp(exp_req.out, expected_no_ctx.data(), 32U) == 0);

    ROBOTWEAX_SRT_EXPORTER_V1 exp_empty_ctx = exp_req;
    exp_empty_ctx.has_context = 1U;
    exp_empty_ctx.context = nullptr;
    exp_empty_ctx.context_len = 0U;
    exp_len = static_cast<int>(sizeof(exp_empty_ctx));
    REQUIRE_EQ(srt_getsockflag(
                   sock, SRTO_ROBOTWEAX_EXPORTER, &exp_empty_ctx, &exp_len),
        0);
    std::array<std::byte, 32> expected_empty_ctx {};
    REQUIRE_EQ(connected.caller_session->export_keying_material(
                   label, true, {}, expected_empty_ctx),
        Error::none);
    REQUIRE(
        std::memcmp(exp_empty_ctx.out, expected_empty_ctx.data(), 32U) == 0);
    // Domain separation: no-context vs empty-context MUST differ!
    REQUIRE(std::memcmp(exp_req.out, exp_empty_ctx.out, 32U) != 0);

    const std::array<std::uint8_t, 4> ctx_bytes = {0xdeU, 0xadU, 0xbeU, 0xefU};
    ROBOTWEAX_SRT_EXPORTER_V1 exp_with_ctx = exp_req;
    exp_with_ctx.has_context = 1U;
    exp_with_ctx.context = ctx_bytes.data();
    exp_with_ctx.context_len = ctx_bytes.size();
    exp_with_ctx.out_len = 48U;
    exp_len = static_cast<int>(sizeof(exp_with_ctx));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_EXPORTER, &exp_with_ctx, &exp_len),
        0);
    std::array<std::byte, 48> expected_with_ctx {};
    REQUIRE_EQ(connected.caller_session->export_keying_material(label, true,
                   std::as_bytes(std::span {ctx_bytes}), expected_with_ctx),
        Error::none);
    REQUIRE(std::memcmp(exp_with_ctx.out, expected_with_ctx.data(), 48U) == 0);

    // Invalid exporter arguments -> SRT_EINVPARAM.
    ROBOTWEAX_SRT_EXPORTER_V1 bad_exp = exp_req;
    bad_exp.out_len = 65U;
    exp_len = static_cast<int>(sizeof(bad_exp));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_EXPORTER, &bad_exp, &exp_len),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    bad_exp = exp_req;
    bad_exp.has_context = 0U;
    bad_exp.context = ctx_bytes.data();
    exp_len = static_cast<int>(sizeof(bad_exp));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_EXPORTER, &bad_exp, &exp_len),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    // Closing the socket must release ctx2 exactly once (with ctx2.sock cleared
    // because the socket is now closing).
    ctx2.sock = SRT_INVALID_SOCK;
    REQUIRE_EQ(srt_close(sock), 0);
    sock = SRT_INVALID_SOCK;
    REQUIRE_EQ(ctx2.release_calls.load(), 1);
    // CleanupGuard runs srt_cleanup() cleanly.
}

TEST(peerauth_v2_sim_binding_set_2_state_and_expiry_enforcement)
{
    CryptoProvider& provider = default_crypto_provider();
    std::shared_ptr<const PeerCredentialsV2> k1;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::x25519_mlkem768_sha384, k1),
        Error::none);

    auto make_entry = [](const PeerCredentialsV2& creds) {
        SimBindingKeyEntry2 entry {};
        entry.key_id = creds.key_id();
        entry.suite_id = creds.suite_id();
        entry.static_pk_t.assign(creds.static_public_key_t().begin(),
            creds.static_public_key_t().end());
        entry.static_ek_pq.assign(creds.static_encapsulation_key_pq().begin(),
            creds.static_encapsulation_key_pq().end());
        return entry;
    };

    SimBindingSet2 set {};
    set.workspace_id = "ws-policy-test";
    set.binding_set_id = "bs-policy-test";
    set.binding_generation = 1ULL;
    set.state = sim_binding_set_state_active;
    set.not_after_unix_sec = 2000ULL;
    set.keys = {make_entry(*k1)};

    REQUIRE_EQ(validate_sim_binding_set_2_policy(set, 1999ULL), Error::none);
    REQUIRE_EQ(validate_sim_binding_set_2_policy(set, 2000ULL),
        Error::invalid_key_material);
    REQUIRE_EQ(validate_sim_binding_set_2_policy(set, 2001ULL),
        Error::invalid_key_material);
    REQUIRE_EQ(validate_sim_binding_set_2_policy(set, 0ULL),
        Error::invalid_key_material);

    SimBindingSet2 zero_expiry = set;
    zero_expiry.not_after_unix_sec = 0ULL;
    REQUIRE_EQ(validate_sim_binding_set_2_policy(zero_expiry, 100ULL),
        Error::invalid_key_material);

    for (const std::uint8_t bad_state : {std::uint8_t {0U}, std::uint8_t {2U},
             std::uint8_t {3U}, std::uint8_t {255U}}) {
        SimBindingSet2 non_active = set;
        non_active.state = bad_state;
        REQUIRE_EQ(validate_sim_binding_set_2_policy(non_active, 100ULL),
            Error::invalid_key_material);
    }

    // C API: SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED rejects inactive and expired
    // binding sets fail-closed without displacing a previously valid set.
    REQUIRE_EQ(srt_startup(), 0);
    SRTSOCKET sock = srt_create_socket();
    REQUIRE(sock != SRT_INVALID_SOCK);
    struct Guard {
        SRTSOCKET& s;
        ~Guard()
        {
            if (s != SRT_INVALID_SOCK) {
                (void)srt_close(s);
            }
            (void)srt_cleanup();
        }
    } guard {sock};

    const auto now_unix = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());

    auto set_blob = [&](const SimBindingSet2& candidate) {
        std::vector<std::byte> blob;
        REQUIRE_EQ(serialize_sim_binding_set_2(provider, candidate, blob),
            Error::none);
        return srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
            blob.data(), static_cast<int>(blob.size()));
    };

    SimBindingSet2 inactive = set;
    inactive.state = 0U;
    inactive.not_after_unix_sec = now_unix + 3600ULL;
    REQUIRE_EQ(set_blob(inactive), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    SimBindingSet2 revoked_state = set;
    revoked_state.state = 2U;
    revoked_state.not_after_unix_sec = now_unix + 3600ULL;
    REQUIRE_EQ(set_blob(revoked_state), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    SimBindingSet2 expired = set;
    expired.state = sim_binding_set_state_active;
    expired.not_after_unix_sec = now_unix - 1ULL;
    REQUIRE_EQ(set_blob(expired), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    SimBindingSet2 valid = set;
    valid.state = sim_binding_set_state_active;
    valid.not_after_unix_sec = now_unix + 3600ULL;
    REQUIRE_EQ(set_blob(valid), 0);

    // Rejecting a newer expired generation preserves the previously installed
    // generation.
    SimBindingSet2 gen2_expired = valid;
    gen2_expired.binding_generation = 2ULL;
    gen2_expired.not_after_unix_sec = now_unix - 10ULL;
    REQUIRE_EQ(set_blob(gen2_expired), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    SimBindingSet2 gen2_valid = valid;
    gen2_valid.binding_generation = 2ULL;
    gen2_valid.not_after_unix_sec = now_unix + 7200ULL;
    REQUIRE_EQ(set_blob(gen2_valid), 0);
}
