// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_PQC

#include "peer_authentication_v2_handshake.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace robotweax::srt::peer_authentication_v2 {

// Complete post-handshake PEERAUTH v2 runtime engine (Draft-11 §4.4, §4.5).
// Owns per-direction runtime KMREQ_V2/KMRSP_V2 key rotation, immutable ARQ
// ciphertext cache, Mode 1 / Mode 2 slot retirement, authenticated FEC_MAC_V2
// replay protection, and post-GCM-tag RxDeliveryWindowV2 ordering.
class PeerAuthenticationV2Runtime {
public:
    struct SealedDataResult {
        Error error = Error::none;
        std::uint32_t seq_31 = 0U;
        std::vector<std::byte> wire_packet;
        std::vector<std::vector<std::byte>> outgoing_controls;
    };

    struct WireDataOutcome {
        bool accepted = false;
        bool is_fec_parity = false;
        std::uint64_t fec_seq = 0U;
        std::vector<std::byte> fec_parity;
        RxDeliveryWindowV2::DeliveryBatch delivered;
    };

    struct RuntimeControlOutcome {
        bool accepted = false;
        bool aborted = false;
        bool ack_advanced = false;
        bool km_rotated = false;
        std::vector<std::vector<std::byte>> outgoing_controls;
        RxDeliveryWindowV2::DeliveryBatch delivered;
        // Populated for authenticated inner SRT controls other than
        // 0x7f18/0x7f19 (e.g. ACK, NAK, ACKACK, DROPREQ, KEEPALIVE, SHUTDOWN).
        std::vector<std::byte> authenticated_inner_control;
    };

    PeerAuthenticationV2Runtime(
        std::shared_ptr<PeerAuthenticationV2Session> session,
        bool fec_filter_negotiated = false) noexcept;
    ~PeerAuthenticationV2Runtime();

    PeerAuthenticationV2Runtime(const PeerAuthenticationV2Runtime&) = delete;
    PeerAuthenticationV2Runtime& operator=(
        const PeerAuthenticationV2Runtime&) = delete;

    [[nodiscard]] Error initialize() noexcept;

    [[nodiscard]] bool initialized() const noexcept
    {
        return initialized_;
    }
    [[nodiscard]] bool aborted() const noexcept
    {
        return aborted_;
    }
    [[nodiscard]] const std::shared_ptr<PeerAuthenticationV2Session>&
    session() const noexcept
    {
        return session_;
    }
    [[nodiscard]] const RxDeliveryWindowV2& rx_delivery() const noexcept
    {
        return rx_delivery_;
    }
    [[nodiscard]] std::size_t arq_cache_size() const noexcept
    {
        return arq_cache_.size();
    }
    [[nodiscard]] std::uint64_t rx_fec_highest_seq() const noexcept
    {
        return rx_fec_highest_seq_;
    }

    // Mode-1 finite-TTL refusal (§4.4 item 1): returns false when
    // !tx_late_drop_active and msg_ttl_ms >= 0 (only < 0 / SRT_MSGTTL_INF ok).
    [[nodiscard]] bool can_queue_message(
        std::int32_t msg_ttl_ms) const noexcept;

    // Allocates next_tx_seq within the negotiated window and ceiling_k,
    // seals under active TX SEK, caches immutable ciphertext for ARQ, and
    // initiates KMREQ_V2(k + 1) when preannounce threshold + Mode-1 drain hold.
    // A failure after reservation aborts the session. A reserved sequence
    // cannot be reused or left missing from the reliable delivery stream.
    void seal_data_packet(std::uint8_t pp, bool order, std::uint32_t msg_no,
        std::uint32_t timestamp, std::span<const std::byte> plaintext,
        std::uint64_t now_ms, SealedDataResult& out) noexcept;

    [[nodiscard]] SealedDataResult seal_data_packet(std::uint8_t pp, bool order,
        std::uint32_t msg_no, std::uint32_t timestamp,
        std::span<const std::byte> plaintext, std::uint64_t now_ms) noexcept;

    // Emits an R=1 ARQ retransmission from the exact immutable cached
    // ciphertext + GCM tag for seq_31 (never re-sealing under seq_31).
    [[nodiscard]] Error build_retransmission(std::uint32_t seq_31,
        std::vector<std::byte>& wire_packet_out) const noexcept;

    // Mode-2 only: drops expired TX ARQ positions [first_seq, last_seq]_31,
    // cleanses drained old TX SEK if eligible, and emits 0x7f05(DROPREQ).
    // Fails closed with Error::unsupported in Mode 1.
    [[nodiscard]] Error drop_expired_tx_positions(std::uint32_t first_seq,
        std::uint32_t last_seq, std::uint32_t timestamp, std::uint64_t now_ms,
        std::vector<std::byte>& wrapped_dropreq_out,
        std::vector<std::vector<std::byte>>& rotation_controls_out) noexcept;

    // Authenticated FEC_MAC_V2 parity packet sealing (KK=0x00, msg_no=0).
    [[nodiscard]] Error seal_fec_parity_packet(std::uint32_t seq_31,
        std::uint32_t timestamp, std::span<const std::byte> parity_bytes,
        std::vector<std::byte>& wire_packet_out) noexcept;

    // Processes an incoming wire DATA packet (media AES-256-GCM or FEC_MAC_V2).
    [[nodiscard]] WireDataOutcome on_wire_data_packet(
        std::span<const std::byte> wire_packet, std::uint64_t now_ms) noexcept;

    // Processes an incoming runtime control packet with strict ACP1 v2
    // allow-list enforcement, KMREQ_V2/KMRSP_V2 rotation, wrap-aware ACK drain,
    // and Mode-1/Mode-2 DROPREQ handling.
    [[nodiscard]] RuntimeControlOutcome on_runtime_control(
        std::span<const std::byte> datagram, std::uint64_t now_ms) noexcept;

    // Builds an 0x7f05-wrapped cumulative ACK carrying rx_delivery_.rx_next_seq.
    [[nodiscard]] Error build_wrapped_ack(std::uint32_t timestamp,
        std::vector<std::byte>& wrapped_out,
        std::optional<std::uint32_t> available_packets = std::nullopt) noexcept;

    // Periodic timer tick: Mode-2 RX slot expiry + pending KMREQ_V2 retries.
    [[nodiscard]] Error tick(std::uint64_t now_ms,
        std::vector<std::vector<std::byte>>& outgoing_controls_out) noexcept;

private:
    void abort_session() noexcept;
    void erase_runtime_secrets() noexcept;
    void maybe_cleanse_drained_prev_tx_slot() noexcept;
    [[nodiscard]] Error maybe_initiate_tx_rotation(std::uint64_t now_ms,
        std::vector<std::vector<std::byte>>& outgoing_controls) noexcept;
    [[nodiscard]] Error emit_pending_kmreq(
        std::vector<std::byte>& wrapped_out) noexcept;
    void evict_arq_range(std::uint32_t old_una, std::uint32_t adv) noexcept;

    std::shared_ptr<PeerAuthenticationV2Session> session_;
    bool fec_filter_negotiated_ = false;
    bool initialized_ = false;
    bool aborted_ = false;

    RxDeliveryWindowV2 rx_delivery_ {};

    // Immutable cached wire DATA packets indexed by 31-bit sequence number.
    std::map<std::uint32_t, std::vector<std::byte>> arq_cache_;

    // Pending next-generation TX key waiting for KMRSP_V2(k + 1, 0).
    TxKeySlotV2 pending_tx_slot_ {};
    std::array<std::byte, kmreq_v2_cif_size> pending_kmreq_cif_ {};
    bool has_pending_kmreq_ = false;
    std::uint64_t next_kmreq_retry_ms_ = 0ULL;

    // Authenticated FEC_MAC_V2 monotonic sequence & 64-packet sliding window.
    std::uint64_t tx_fec_seq_ = 0ULL;
    std::uint64_t rx_fec_highest_seq_ = 0ULL;
    std::uint64_t rx_fec_replay_bitmap_ = 0ULL;
};

} // namespace robotweax::srt::peer_authentication_v2

#endif // ROBOTWEAX_SRT_PQC
