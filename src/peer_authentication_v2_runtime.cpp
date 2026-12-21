// SPDX-License-Identifier: MIT
#ifdef ROBOTWEAX_SRT_PQC

#include "peer_authentication_v2_runtime.hpp"

#include <algorithm>
#include <cstring>

namespace robotweax::srt::peer_authentication_v2 {
namespace {

constexpr std::size_t srt_header_size = 16U;
constexpr std::size_t gcm_tag_size = 16U;
constexpr std::size_t fec_seq_size = 8U;
constexpr std::uint16_t ctrl_type_ack = 0x0002U;
constexpr std::uint16_t ctrl_type_dropreq = 0x0007U;
constexpr std::uint16_t ctrl_type_user_defined = 0x7fffU;
constexpr std::uint64_t runtime_kmreq_retry_min_ms = 100ULL;
constexpr std::uint64_t runtime_kmreq_retry_max_ms = 500ULL;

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

[[nodiscard]] std::uint64_t read_u64_be(
    std::span<const std::byte> data, std::size_t offset) noexcept
{
    return (static_cast<std::uint64_t>(read_u32_be(data, offset)) << 32U)
        | static_cast<std::uint64_t>(read_u32_be(data, offset + 4U));
}

void write_u32_be(
    std::span<std::byte> out, std::size_t offset, std::uint32_t value) noexcept
{
    out[offset] = static_cast<std::byte>((value >> 24U) & 0xffU);
    out[offset + 1U] = static_cast<std::byte>((value >> 16U) & 0xffU);
    out[offset + 2U] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 3U] = static_cast<std::byte>(value & 0xffU);
}

void write_u64_be(
    std::span<std::byte> out, std::size_t offset, std::uint64_t value) noexcept
{
    write_u32_be(out, offset, static_cast<std::uint32_t>(value >> 32U));
    write_u32_be(
        out, offset + 4U, static_cast<std::uint32_t>(value & 0xffffffffU));
}

[[nodiscard]] bool fec_replay_window_allows(
    std::uint64_t seq, std::uint64_t highest, std::uint64_t bitmap) noexcept
{
    if (seq == 0ULL) {
        return false;
    }
    if (highest == 0ULL || seq > highest) {
        return true;
    }
    const std::uint64_t diff = highest - seq;
    if (diff >= 64ULL) {
        return false;
    }
    return (bitmap & (1ULL << diff)) == 0ULL;
}

void fec_replay_window_commit(
    std::uint64_t seq, std::uint64_t& highest, std::uint64_t& bitmap) noexcept
{
    if (highest == 0ULL) {
        highest = seq;
        bitmap = 1ULL;
        return;
    }
    if (seq > highest) {
        const std::uint64_t shift = seq - highest;
        bitmap = (shift >= 64ULL) ? 1ULL : ((bitmap << shift) | 1ULL);
        highest = seq;
        return;
    }
    const std::uint64_t diff = highest - seq;
    if (diff < 64ULL) {
        bitmap |= (1ULL << diff);
    }
}

[[nodiscard]] std::uint64_t runtime_retry_interval_ms(
    const PeerAuthenticationV2Session& session) noexcept
{
    const auto rtt = std::max<std::int64_t>(0, session.smoothed_rtt().count());
    return std::clamp(static_cast<std::uint64_t>(rtt),
        runtime_kmreq_retry_min_ms, runtime_kmreq_retry_max_ms);
}

} // namespace

PeerAuthenticationV2Runtime::PeerAuthenticationV2Runtime(
    std::shared_ptr<PeerAuthenticationV2Session> session,
    bool fec_filter_negotiated) noexcept
    : session_(std::move(session))
    , fec_filter_negotiated_(fec_filter_negotiated)
{
}

PeerAuthenticationV2Runtime::~PeerAuthenticationV2Runtime()
{
    erase_runtime_secrets();
}

void PeerAuthenticationV2Runtime::erase_runtime_secrets() noexcept
{
    if (session_ != nullptr) {
        session_->provider_.secure_erase(pending_tx_slot_.sek);
        session_->provider_.secure_erase(pending_tx_slot_.salt);
        session_->provider_.secure_erase(pending_kmreq_cif_);
    } else {
        default_crypto_provider().secure_erase(pending_tx_slot_.sek);
        default_crypto_provider().secure_erase(pending_tx_slot_.salt);
        default_crypto_provider().secure_erase(pending_kmreq_cif_);
    }
    pending_tx_slot_ = TxKeySlotV2 {};
    has_pending_kmreq_ = false;
    arq_cache_.clear();
}

void PeerAuthenticationV2Runtime::abort_session() noexcept
{
    aborted_ = true;
    erase_runtime_secrets();
    session_->publication_gate_ = {};
    session_->erase_secrets();
}

Error PeerAuthenticationV2Runtime::initialize() noexcept
{
    if (initialized_ || aborted_ || session_ == nullptr
        || !session_->publication_gate_.connected()) {
        return Error::invalid_state;
    }
    const bool rx_late_drop = session_->is_caller_
        ? session_->retirement_.l2c_late_drop_active
        : session_->retirement_.c2l_late_drop_active;
    const Error err = rx_delivery_.init(session_->peer_initial_seq_31_,
        session_->negotiated_flow_window_, rx_late_drop,
        &session_->publication_gate_);
    if (err != Error::none) {
        return err;
    }
    initialized_ = true;
    return Error::none;
}

bool PeerAuthenticationV2Runtime::can_queue_message(
    std::int32_t msg_ttl_ms) const noexcept
{
    if (!initialized_ || aborted_ || session_ == nullptr
        || !session_->publication_gate_.data_path_allowed()
        || !session_->publication_gate_.tx_enabled()) {
        return false;
    }
    return session_->tx_rotation_.can_queue_message(msg_ttl_ms);
}

void PeerAuthenticationV2Runtime::maybe_cleanse_drained_prev_tx_slot() noexcept
{
    if (session_ == nullptr || !session_->tx_rotation_.old_gen_drained()
        || session_->tx_rotation_.active_tx_km_seq < 2ULL) {
        return;
    }
    const std::size_t active_idx =
        ((session_->tx_rotation_.active_tx_km_seq & 1ULL) != 0ULL) ? 0U : 1U;
    const std::size_t prev_idx = 1U - active_idx;
    auto& prev = session_->tx_slots_[prev_idx];
    if (prev.valid && prev.km_seq < session_->tx_rotation_.active_tx_km_seq) {
        session_->provider_.secure_erase(prev.sek);
        session_->provider_.secure_erase(prev.salt);
        prev = TxKeySlotV2 {};
    }
}

void PeerAuthenticationV2Runtime::evict_arq_range(
    std::uint32_t old_una, std::uint32_t adv) noexcept
{
    for (auto it = arq_cache_.begin(); it != arq_cache_.end();) {
        if (seq_dist_31(old_una, it->first) < adv) {
            it = arq_cache_.erase(it);
        } else {
            ++it;
        }
    }
}

Error PeerAuthenticationV2Runtime::emit_pending_kmreq(
    std::vector<std::byte>& wrapped_out) noexcept
{
    if (session_ == nullptr || !has_pending_kmreq_) {
        return Error::invalid_state;
    }
    std::array<std::byte, srt_header_size + kmreq_v2_cif_size> inner {};
    std::span<std::byte> dst {inner};
    const std::uint32_t word0 = 0x80000000U
        | (static_cast<std::uint32_t>(ctrl_type_user_defined) << 16U)
        | kmreq_v2_control_subtype;
    write_u32_be(dst, 0U, word0);
    write_u32_be(dst, 4U, 0U);
    write_u32_be(dst, 8U, session_->km_timestamp_seq_++);
    write_u32_be(dst, 12U, session_->peer_socket_id_);
    std::copy_n(pending_kmreq_cif_.begin(), kmreq_v2_cif_size,
        inner.begin() + srt_header_size);
    return session_->seal_control(inner, wrapped_out);
}

Error PeerAuthenticationV2Runtime::maybe_initiate_tx_rotation(
    std::uint64_t now_ms,
    std::vector<std::vector<std::byte>>& outgoing_controls) noexcept
{
    if (session_ == nullptr || !session_->publication_gate_.tx_enabled()
        || has_pending_kmreq_
        || !session_->tx_rotation_.can_emit_next_kmreq()) {
        return Error::none;
    }
    const TxKeySlotV2* current_slot = session_->active_tx_slot();
    if (current_slot == nullptr) {
        return Error::invalid_state;
    }

    const std::uint64_t next_km_seq =
        session_->tx_rotation_.active_tx_km_seq + 1ULL;
    const std::uint8_t next_kk = ((next_km_seq & 1ULL) != 0ULL) ? 0x01U : 0x02U;

    Key32 new_sek {};
    Salt16 new_salt {};
    bool distinct = false;
    for (int attempt = 0; attempt < 8; ++attempt) {
        Error err = session_->provider_.random_bytes(new_sek);
        if (err == Error::none) {
            err = session_->provider_.random_bytes(new_salt);
        }
        if (err != Error::none) {
            session_->provider_.secure_erase(new_sek);
            session_->provider_.secure_erase(new_salt);
            return err;
        }
        if (!constant_time_equal(new_sek, current_slot->sek)
            || !constant_time_equal(new_salt, current_slot->salt)) {
            distinct = true;
            break;
        }
    }
    if (!distinct) {
        session_->provider_.secure_erase(new_sek);
        session_->provider_.secure_erase(new_salt);
        return Error::cryptographic_failure;
    }

    std::array<std::byte, 40> wrapped_sek {};
    std::size_t wrapped_len = 0U;
    const auto& k_kek = session_->is_caller_ ? session_->keys_.k_kek_c
                                             : session_->keys_.k_kek_l;
    Error err =
        session_->provider_.wrap_key(k_kek, new_sek, wrapped_sek, wrapped_len);
    if (err != Error::none || wrapped_len != 40U) {
        session_->provider_.secure_erase(new_sek);
        session_->provider_.secure_erase(new_salt);
        session_->provider_.secure_erase(wrapped_sek);
        return err == Error::none ? Error::cryptographic_failure : err;
    }

    std::array<std::byte, haicrypt_km_msg_size> km_msg {};
    err = build_haicrypt_km_msg_v2(next_kk, new_salt, wrapped_sek, km_msg);
    session_->provider_.secure_erase(wrapped_sek);
    if (err != Error::none) {
        session_->provider_.secure_erase(new_sek);
        session_->provider_.secure_erase(new_salt);
        return err;
    }

    const std::uint8_t local_role =
        session_->is_caller_ ? sender_role_caller : sender_role_listener;
    err = encode_kmreq_v2_cif(session_->provider_, session_->keys_.k_session,
        local_role, session_->peer_socket_id_, next_km_seq, km_msg,
        pending_kmreq_cif_);
    if (err != Error::none) {
        session_->provider_.secure_erase(new_sek);
        session_->provider_.secure_erase(new_salt);
        session_->provider_.secure_erase(pending_kmreq_cif_);
        return err;
    }

    if (!session_->tx_rotation_.start_next_kmreq()) {
        session_->provider_.secure_erase(new_sek);
        session_->provider_.secure_erase(new_salt);
        session_->provider_.secure_erase(pending_kmreq_cif_);
        return Error::invalid_state;
    }

    pending_tx_slot_.valid = true;
    pending_tx_slot_.kk_flag = next_kk;
    pending_tx_slot_.km_seq = next_km_seq;
    pending_tx_slot_.sek = new_sek;
    pending_tx_slot_.salt = new_salt;
    has_pending_kmreq_ = true;
    session_->provider_.secure_erase(new_sek);
    session_->provider_.secure_erase(new_salt);

    try {
        std::vector<std::byte> wrapped_kmreq;
        err = emit_pending_kmreq(wrapped_kmreq);
        if (err != Error::none) {
            return err;
        }
        outgoing_controls.push_back(std::move(wrapped_kmreq));
    } catch (...) {
        return Error::cryptographic_failure;
    }
    next_kmreq_retry_ms_ = now_ms + runtime_retry_interval_ms(*session_);
    return Error::none;
}

void PeerAuthenticationV2Runtime::seal_data_packet(std::uint8_t pp, bool order,
    std::uint32_t msg_no, std::uint32_t timestamp,
    std::span<const std::byte> plaintext, std::uint64_t now_ms,
    SealedDataResult& out) noexcept
{
    out.error = Error::none;
    out.seq_31 = 0U;
    out.wire_packet.clear();
    out.outgoing_controls.clear();
    if (!initialized_ || aborted_ || session_ == nullptr
        || !session_->publication_gate_.data_path_allowed()
        || !session_->publication_gate_.tx_enabled()) {
        out.error = Error::invalid_state;
        return;
    }
    if (pp > 3U || msg_no == 0U || msg_no > 0x03ffffffU) {
        out.error = Error::invalid_handshake_value;
        return;
    }
    const TxKeySlotV2* slot = session_->active_tx_slot();
    if (slot == nullptr) {
        out.error = Error::invalid_state;
        return;
    }

    // Reserve next_tx_seq with atomic ceiling_k + < 2^30 half-range gate.
    const std::uint32_t seq_31 = session_->tx_rotation_.next_tx_seq;
    if (seq_dist_31(session_->tx_rotation_.snd_una_seq, seq_31)
        >= session_->negotiated_flow_window_) {
        out.error = Error::would_block;
        return;
    }
    bool consumed = false;
    try {
        consumed = session_->tx_rotation_.consume_positions(1ULL, true);
    } catch (...) {
        out.error = Error::cryptographic_failure;
        return;
    }
    if (!consumed) {
        // Ceiling pause: preserve nonce uniqueness while allowing ARQ retries.
        (void)maybe_initiate_tx_rotation(now_ms, out.outgoing_controls);
        out.error = Error::would_block;
        return;
    }

    std::array<std::byte, srt_header_size> hdr {};
    const std::uint32_t word1 = (static_cast<std::uint32_t>(pp) << 30U)
        | (order ? (1U << 29U) : 0U)
        | (static_cast<std::uint32_t>(slot->kk_flag) << 27U)
        | (msg_no & 0x03ffffffU);
    write_u32_be(hdr, 0U, seq_31 & 0x7fffffffU);
    write_u32_be(hdr, 4U, word1);
    write_u32_be(hdr, 8U, timestamp);
    write_u32_be(hdr, 12U, session_->peer_socket_id_);

    try {
        std::vector<std::byte> ciphertext;
        std::array<std::byte, gcm_tag_size> tag {};
        const Error seal_err =
            session_->seal_data(hdr, plaintext, ciphertext, tag);
        if (seal_err != Error::none) {
            abort_session();
            out.error = seal_err;
            return;
        }
        out.wire_packet.resize(
            srt_header_size + ciphertext.size() + gcm_tag_size);
        std::copy_n(hdr.begin(), srt_header_size, out.wire_packet.begin());
        if (!ciphertext.empty()) {
            std::copy(ciphertext.begin(), ciphertext.end(),
                out.wire_packet.begin() + srt_header_size);
        }
        std::copy_n(tag.begin(), gcm_tag_size,
            out.wire_packet.begin()
                + static_cast<std::ptrdiff_t>(
                    srt_header_size + ciphertext.size()));
        arq_cache_.emplace(seq_31, out.wire_packet);
    } catch (...) {
        abort_session();
        out.wire_packet.clear();
        out.error = Error::cryptographic_failure;
        return;
    }

    out.seq_31 = seq_31;
    (void)maybe_initiate_tx_rotation(now_ms, out.outgoing_controls);
}

PeerAuthenticationV2Runtime::SealedDataResult
PeerAuthenticationV2Runtime::seal_data_packet(std::uint8_t pp, bool order,
    std::uint32_t msg_no, std::uint32_t timestamp,
    std::span<const std::byte> plaintext, std::uint64_t now_ms) noexcept
{
    SealedDataResult out {};
    seal_data_packet(pp, order, msg_no, timestamp, plaintext, now_ms, out);
    return out;
}

Error PeerAuthenticationV2Runtime::build_retransmission(std::uint32_t seq_31,
    std::vector<std::byte>& wire_packet_out) const noexcept
{
    wire_packet_out.clear();
    if (!initialized_ || aborted_ || session_ == nullptr) {
        return Error::invalid_state;
    }
    const auto it = arq_cache_.find(seq_31 & 0x7fffffffU);
    if (it == arq_cache_.end()
        || it->second.size() < srt_header_size + gcm_tag_size) {
        return Error::invalid_state;
    }
    try {
        wire_packet_out = it->second;
    } catch (...) {
        return Error::cryptographic_failure;
    }
    // Draft-11 §4.5 item 3: set ONLY R=1 over exact immutable cached ciphertext + tag.
    wire_packet_out[4] |= std::byte {0x04};
    return Error::none;
}

Error PeerAuthenticationV2Runtime::drop_expired_tx_positions(
    std::uint32_t first_seq, std::uint32_t last_seq, std::uint32_t timestamp,
    std::uint64_t now_ms, std::vector<std::byte>& wrapped_dropreq_out,
    std::vector<std::vector<std::byte>>& rotation_controls_out) noexcept
{
    wrapped_dropreq_out.clear();
    if (!initialized_ || aborted_ || session_ == nullptr
        || !session_->publication_gate_.tx_enabled()) {
        return Error::invalid_state;
    }
    // Draft-11 §4.4 item 1: DROPREQ is strictly forbidden in Mode 1.
    if (!session_->tx_rotation_.late_drop_active) {
        return Error::unsupported;
    }
    const std::uint32_t first = first_seq & 0x7fffffffU;
    const std::uint32_t last = last_seq & 0x7fffffffU;
    const std::uint32_t span = seq_dist_31(first, last);
    const auto& tx = session_->tx_rotation_;
    const auto outstanding = seq_dist_31(tx.snd_una_seq, tx.next_tx_seq);
    const auto offset = seq_dist_31(tx.snd_una_seq, first);
    if (span >= session_->negotiated_flow_window_ || offset >= outstanding
        || span >= outstanding - offset) {
        return Error::invalid_handshake_value;
    }

    std::array<std::byte, srt_header_size + 8U> inner {};
    std::span<std::byte> dst {inner};
    const std::uint32_t word0 =
        0x80000000U | (static_cast<std::uint32_t>(ctrl_type_dropreq) << 16U);
    write_u32_be(dst, 0U, word0);
    write_u32_be(dst, 4U, 0U);
    write_u32_be(dst, 8U, timestamp);
    write_u32_be(dst, 12U, session_->peer_socket_id_);
    write_u32_be(dst, 16U, first);
    write_u32_be(dst, 20U, last);

    const Error err = session_->seal_control(inner, wrapped_dropreq_out);
    if (err != Error::none) {
        return err;
    }
    // Keep retransmissions available if control construction fails.
    auto erase_range = [&](std::set<std::uint32_t>& seqs) {
        for (auto it = seqs.begin(); it != seqs.end();) {
            if (seq_dist_31(first, *it) <= span) {
                it = seqs.erase(it);
            } else {
                ++it;
            }
        }
    };
    erase_range(session_->tx_rotation_.unacked_prev_gen_seqs);
    erase_range(session_->tx_rotation_.unacked_cur_gen_seqs);
    evict_arq_range(first, span + 1U);
    maybe_cleanse_drained_prev_tx_slot();

    return maybe_initiate_tx_rotation(now_ms, rotation_controls_out);
}

Error PeerAuthenticationV2Runtime::seal_fec_parity_packet(std::uint32_t seq_31,
    std::uint32_t timestamp, std::span<const std::byte> parity_bytes,
    std::vector<std::byte>& wire_packet_out) noexcept
{
    wire_packet_out.clear();
    if (!initialized_ || aborted_ || session_ == nullptr
        || !fec_filter_negotiated_
        || !session_->publication_gate_.data_path_allowed()
        || !session_->publication_gate_.tx_enabled()) {
        return Error::invalid_state;
    }
    if (parity_bytes.size() > 0xffffU) {
        return Error::invalid_payload_size;
    }

    std::array<std::byte, srt_header_size> hdr {};
    // Draft-11 §4.4 item 3: F=0, PP=3, O=0, KK=0x00, R=0, msg_no=0.
    write_u32_be(hdr, 0U, seq_31 & 0x7fffffffU);
    write_u32_be(hdr, 4U, 3U << 30U);
    write_u32_be(hdr, 8U, timestamp);
    write_u32_be(hdr, 12U, session_->peer_socket_id_);

    const std::uint64_t next_seq = tx_fec_seq_ + 1ULL;
    const std::uint8_t local_role =
        session_->is_caller_ ? sender_role_caller : sender_role_listener;
    Tag32 fec_tag {};
    const Error mac_err =
        compute_fec_mac_v2(session_->provider_, session_->keys_.k_session,
            local_role, hdr, next_seq, parity_bytes, fec_tag);
    if (mac_err != Error::none) {
        return mac_err;
    }

    try {
        wire_packet_out.resize(srt_header_size + fec_seq_size
            + parity_bytes.size() + fec_mac_v2_tag_size);
        std::copy_n(hdr.begin(), srt_header_size, wire_packet_out.begin());
        write_u64_be(wire_packet_out, srt_header_size, next_seq);
        if (!parity_bytes.empty()) {
            std::copy(parity_bytes.begin(), parity_bytes.end(),
                wire_packet_out.begin() + srt_header_size + fec_seq_size);
        }
        std::copy_n(fec_tag.begin(), fec_mac_v2_tag_size,
            wire_packet_out.begin()
                + static_cast<std::ptrdiff_t>(
                    srt_header_size + fec_seq_size + parity_bytes.size()));
    } catch (...) {
        wire_packet_out.clear();
        return Error::cryptographic_failure;
    }

    tx_fec_seq_ = next_seq;
    return Error::none;
}

PeerAuthenticationV2Runtime::WireDataOutcome
PeerAuthenticationV2Runtime::on_wire_data_packet(
    std::span<const std::byte> wire_packet, std::uint64_t now_ms) noexcept
{
    WireDataOutcome out {};
    if (!initialized_ || aborted_ || session_ == nullptr
        || !session_->publication_gate_.data_path_allowed()
        || !session_->publication_gate_.rx_enabled()
        || wire_packet.size() < srt_header_size) {
        return out;
    }
    const std::uint32_t word0 = read_u32_be(wire_packet, 0U);
    if ((word0 & 0x80000000U) != 0U) {
        return out;
    }
    const std::uint32_t word1 = read_u32_be(wire_packet, 4U);
    const std::uint8_t kk = static_cast<std::uint8_t>((word1 >> 27U) & 0x03U);
    const std::uint32_t msg_no = word1 & 0x03ffffffU;

    // Draft-11 §4.4 item 3: KK==0x00 permitted ONLY for negotiated FEC parity
    // with msg_no == 0 and authenticated by FEC_MAC_V2 + 64-packet replay window.
    if (kk == 0x00U) {
        if (!fec_filter_negotiated_ || msg_no != 0U
            || wire_packet.size()
                < srt_header_size + fec_seq_size + fec_mac_v2_tag_size) {
            return out;
        }
        const std::uint64_t fec_seq = read_u64_be(wire_packet, srt_header_size);
        if (!fec_replay_window_allows(
                fec_seq, rx_fec_highest_seq_, rx_fec_replay_bitmap_)) {
            return out;
        }
        const std::size_t parity_len = wire_packet.size() - srt_header_size
            - fec_seq_size - fec_mac_v2_tag_size;
        const auto hdr = wire_packet.first<srt_header_size>();
        const auto parity =
            wire_packet.subspan(srt_header_size + fec_seq_size, parity_len);
        const auto wire_tag = wire_packet.last<fec_mac_v2_tag_size>();
        const std::uint8_t peer_role =
            session_->is_caller_ ? sender_role_listener : sender_role_caller;

        Tag32 expected {};
        if (compute_fec_mac_v2(session_->provider_, session_->keys_.k_session,
                peer_role, hdr, fec_seq, parity, expected)
            != Error::none) {
            session_->provider_.secure_erase(expected);
            return out;
        }
        const bool ok = constant_time_equal(expected, wire_tag);
        session_->provider_.secure_erase(expected);
        if (!ok) {
            return out;
        }

        // Update replay window strictly AFTER constant-time MAC verification!
        try {
            out.fec_parity.assign(parity.begin(), parity.end());
        } catch (...) {
            return out;
        }
        fec_replay_window_commit(
            fec_seq, rx_fec_highest_seq_, rx_fec_replay_bitmap_);
        out.accepted = true;
        out.is_fec_parity = true;
        out.fec_seq = fec_seq;
        return out;
    }

    if ((kk != 0x01U && kk != 0x02U)
        || wire_packet.size() < srt_header_size + gcm_tag_size) {
        return out;
    }

    const auto hdr = wire_packet.first<srt_header_size>();
    const std::size_t ct_len =
        wire_packet.size() - srt_header_size - gcm_tag_size;
    const auto ct = wire_packet.subspan(srt_header_size, ct_len);
    const auto tag = wire_packet.last<gcm_tag_size>();
    try {
        out.accepted = rx_delivery_.on_wire_data(session_->provider_,
            session_->rx_rotation_, now_ms, hdr, ct, tag, out.delivered);
    } catch (...) {
        out.accepted = false;
        out.delivered.clear();
    }
    return out;
}

PeerAuthenticationV2Runtime::RuntimeControlOutcome
PeerAuthenticationV2Runtime::on_runtime_control(
    std::span<const std::byte> datagram, std::uint64_t now_ms) noexcept
{
    RuntimeControlOutcome out {};
    if (!initialized_ || aborted_ || session_ == nullptr
        || datagram.size() < srt_header_size) {
        return out;
    }

    // Draft-11 §4.4 item 4: strict allow-list stripping defense!
    if (!Acp1V2Authenticator::is_allowed_unwrapped_control(datagram)) {
        return out;
    }
    const std::uint32_t outer_w0 = read_u32_be(datagram, 0U);
    const std::uint16_t outer_type =
        static_cast<std::uint16_t>((outer_w0 >> 16U) & 0x7fffU);
    // Unwrapped 0x7f1a handshake packets are ignored idempotently at runtime
    // without aborting or counting as authenticated peer activity.
    if (outer_type == 0x0000U) {
        return out;
    }

    std::span<const std::byte> inner {};
    if (session_->acp1_.open_control(datagram, inner) != Error::none) {
        return out;
    }
    if (inner.size() < srt_header_size) {
        return out;
    }
    const std::uint32_t inner_w0 = read_u32_be(inner, 0U);
    if ((inner_w0 & 0x80000000U) == 0U) {
        return out;
    }
    const std::uint16_t inner_type =
        static_cast<std::uint16_t>((inner_w0 >> 16U) & 0x7fffU);
    const std::uint16_t inner_subtype =
        static_cast<std::uint16_t>(inner_w0 & 0xffffU);
    const std::uint32_t inner_dest = read_u32_be(inner, 12U);
    if (inner_dest != session_->local_socket_id_) {
        return out;
    }

    const std::span<const std::byte> cif = inner.subspan(srt_header_size);
    const std::uint8_t peer_role =
        session_->is_caller_ ? sender_role_listener : sender_role_caller;

    if (inner_type == ctrl_type_user_defined
        && inner_subtype == kmreq_v2_control_subtype) {
        if (cif.size() != kmreq_v2_cif_size) {
            return out;
        }
        const std::uint64_t km_seq = read_u64_be(cif, 0U);
        const auto haicrypt_msg = cif.subspan<8U, haicrypt_km_msg_size>();
        const auto km_mac = cif.last<48U>();
        const auto& peer_kek = session_->is_caller_ ? session_->keys_.k_kek_l
                                                    : session_->keys_.k_kek_c;
        const std::uint64_t prev_rx_km =
            session_->rx_rotation_.highest_accepted_km_seq;
        const KmProcessingResult km_res =
            session_->rx_rotation_.on_kmreq(session_->provider_, now_ms,
                session_->keys_.k_session, peer_kek, session_->local_socket_id_,
                km_seq, haicrypt_msg, km_mac, peer_role);
        if (km_res == KmProcessingResult::abort) {
            abort_session();
            out.aborted = true;
            return out;
        }
        if (km_res == KmProcessingResult::accepted) {
            std::vector<std::byte> kmrsp_pkt;
            if (session_->build_wrapped_kmrsp_v2(
                    km_seq, km_status_ok, kmrsp_pkt)
                == Error::none) {
                try {
                    out.outgoing_controls.push_back(std::move(kmrsp_pkt));
                } catch (...) {
                    abort_session();
                    out.aborted = true;
                    return out;
                }
            }
            out.accepted = true;
            out.km_rotated =
                session_->rx_rotation_.highest_accepted_km_seq > prev_rx_km;
        }
        return out;
    }

    if (inner_type == ctrl_type_user_defined
        && inner_subtype == kmrsp_v2_control_subtype) {
        if (cif.size() != kmrsp_v2_cif_size) {
            return out;
        }
        const std::uint64_t km_seq = read_u64_be(cif, 0U);
        const std::uint32_t km_status = read_u32_be(cif, 8U);
        const auto kmrsp_mac = cif.last<48U>();
        const KmProcessingResult km_res =
            session_->tx_rotation_.on_kmrsp(session_->provider_,
                session_->keys_.k_session, session_->local_socket_id_, km_seq,
                km_status, kmrsp_mac, peer_role);
        if (km_res == KmProcessingResult::abort) {
            abort_session();
            out.aborted = true;
            return out;
        }
        if (km_res == KmProcessingResult::accepted) {
            if (has_pending_kmreq_ && pending_tx_slot_.valid
                && pending_tx_slot_.km_seq == km_seq) {
                const std::size_t slot_idx =
                    ((km_seq & 1ULL) != 0ULL) ? 0U : 1U;
                auto& dst_slot = session_->tx_slots_[slot_idx];
                session_->provider_.secure_erase(dst_slot.sek);
                session_->provider_.secure_erase(dst_slot.salt);
                dst_slot = pending_tx_slot_;
                session_->provider_.secure_erase(pending_tx_slot_.sek);
                session_->provider_.secure_erase(pending_tx_slot_.salt);
                pending_tx_slot_ = TxKeySlotV2 {};
                session_->provider_.secure_erase(pending_kmreq_cif_);
                has_pending_kmreq_ = false;
            }
            maybe_cleanse_drained_prev_tx_slot();
            out.accepted = true;
            out.km_rotated = true;
        }
        return out;
    }

    if (inner_type == ctrl_type_ack && cif.size() >= 4U) {
        const std::uint32_t old_una = session_->tx_rotation_.snd_una_seq;
        const std::uint32_t ack_seq = read_u32_be(cif, 0U) & 0x7fffffffU;
        const std::uint32_t adv = seq_dist_31(old_una, ack_seq);
        if (session_->tx_rotation_.on_authenticated_ack(ack_seq)) {
            evict_arq_range(old_una, adv);
            maybe_cleanse_drained_prev_tx_slot();
            (void)maybe_initiate_tx_rotation(now_ms, out.outgoing_controls);
            out.ack_advanced = true;
        }
        out.accepted = true;
        try {
            out.authenticated_inner_control.assign(inner.begin(), inner.end());
        } catch (...) {
            out.authenticated_inner_control.clear();
        }
        return out;
    }

    if (inner_type == ctrl_type_dropreq && cif.size() >= 8U) {
        const std::uint32_t first_seq = read_u32_be(cif, 0U) & 0x7fffffffU;
        const std::uint32_t last_seq = read_u32_be(cif, 4U) & 0x7fffffffU;
        try {
            out.accepted = rx_delivery_.on_authenticated_dropreq(
                first_seq, last_seq, out.delivered);
            if (out.accepted) {
                out.authenticated_inner_control.assign(
                    inner.begin(), inner.end());
            }
        } catch (...) {
            out.accepted = false;
            out.delivered.clear();
            out.authenticated_inner_control.clear();
        }
        return out;
    }

    // Any other authenticated inner control packet (NAK, KEEPALIVE, SHUTDOWN, etc.).
    try {
        out.authenticated_inner_control.assign(inner.begin(), inner.end());
        out.accepted = true;
    } catch (...) {
        out.accepted = false;
    }
    return out;
}

Error PeerAuthenticationV2Runtime::build_wrapped_ack(std::uint32_t timestamp,
    std::vector<std::byte>& wrapped_out,
    std::optional<std::uint32_t> available_packets) noexcept
{
    if (!initialized_ || aborted_ || session_ == nullptr) {
        return Error::invalid_state;
    }
    // A small SRT ACK adds RTT, RTT variance and available receive slots
    // to the cumulative sequence number. Keep the lite ACK for other users.
    std::array<std::byte, srt_header_size + 16U> inner {};
    std::span<std::byte> dst {inner};
    if (available_packets) {
        write_u32_be(dst, 20U,
            static_cast<std::uint32_t>(
                session_->smoothed_rtt().count() * 1000));
        write_u32_be(dst, 28U, *available_packets);
    } else {
        dst = dst.first(srt_header_size + 4U);
    }
    const std::uint32_t word0 =
        0x80000000U | (static_cast<std::uint32_t>(ctrl_type_ack) << 16U);
    write_u32_be(dst, 0U, word0);
    write_u32_be(dst, 4U, 0U);
    write_u32_be(dst, 8U, timestamp);
    write_u32_be(dst, 12U, session_->peer_socket_id_);
    write_u32_be(dst, 16U, rx_delivery_.rx_next_seq & 0x7fffffffU);
    return session_->seal_control(dst, wrapped_out);
}

Error PeerAuthenticationV2Runtime::tick(std::uint64_t now_ms,
    std::vector<std::vector<std::byte>>& outgoing_controls_out) noexcept
{
    if (!initialized_ || aborted_ || session_ == nullptr) {
        return Error::invalid_state;
    }
    session_->rx_rotation_.tick(session_->provider_, now_ms);
    if (has_pending_kmreq_ && session_->tx_rotation_.pending_km_seq != 0ULL
        && now_ms >= next_kmreq_retry_ms_) {
        std::vector<std::byte> kmreq_pkt;
        const Error err = emit_pending_kmreq(kmreq_pkt);
        if (err != Error::none) {
            return err;
        }
        try {
            outgoing_controls_out.push_back(std::move(kmreq_pkt));
        } catch (...) {
            return Error::cryptographic_failure;
        }
        next_kmreq_retry_ms_ = now_ms + runtime_retry_interval_ms(*session_);
    }
    return Error::none;
}

} // namespace robotweax::srt::peer_authentication_v2

#endif // ROBOTWEAX_SRT_PQC
