// SPDX-License-Identifier: MIT
#ifdef ROBOTWEAX_SRT_PQC

#include "peer_authentication_v2_handshake.hpp"

#include <algorithm>
#include <cstring>

namespace robotweax::srt::peer_authentication_v2 {
namespace {

constexpr std::size_t srt_ctrl_header_size = 16U;
constexpr std::size_t hsv5_cif_size = 48U;
constexpr std::int32_t hsv5_request_conclusion = -1;
constexpr std::int32_t hsv5_request_agreement = -2;
constexpr std::int32_t hsv5_rejection_min = 1000;
constexpr std::chrono::milliseconds hard_setup_deadline_max {5000};
constexpr std::chrono::milliseconds keys_deadline_min {1000};
constexpr std::chrono::milliseconds keys_deadline_max {5000};
constexpr std::chrono::milliseconds flight_retry_interval {250};
constexpr std::chrono::milliseconds kmreq_retry_min {100};
constexpr std::chrono::milliseconds kmreq_retry_max {250};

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

void write_u16_be(
    std::span<std::byte> out, std::size_t offset, std::uint16_t value) noexcept
{
    out[offset] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 1U] = static_cast<std::byte>(value & 0xffU);
}

void write_u32_be(
    std::span<std::byte> out, std::size_t offset, std::uint32_t value) noexcept
{
    out[offset] = static_cast<std::byte>((value >> 24U) & 0xffU);
    out[offset + 1U] = static_cast<std::byte>((value >> 16U) & 0xffU);
    out[offset + 2U] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 3U] = static_cast<std::byte>(value & 0xffU);
}

[[nodiscard]] bool is_all_zero(std::span<const std::byte> data) noexcept
{
    std::uint8_t acc = 0U;
    for (std::byte b : data) {
        acc |= std::to_integer<std::uint8_t>(b);
    }
    return acc == 0U;
}

[[nodiscard]] std::uint64_t steady_now_ms(TimePoint now) noexcept
{
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            now.time_since_epoch())
            .count());
}

[[nodiscard]] bool is_acp1_v2_envelope(
    std::span<const std::byte> datagram) noexcept
{
    if (datagram.size() < srt_ctrl_header_size + 12U + acp1_v2_tag_size) {
        return false;
    }
    const std::uint32_t word0 = read_u32_be(datagram, 0U);
    if ((word0 & 0x80000000U) == 0U) {
        return false;
    }
    const std::uint16_t ctrl_type =
        static_cast<std::uint16_t>((word0 >> 16U) & 0x7fffU);
    const std::uint16_t subtype = static_cast<std::uint16_t>(word0 & 0xffffU);
    return ctrl_type == 0x7fffU && subtype == acp1_control_subtype
        && read_u32_be(datagram, srt_ctrl_header_size)
        == acp1_v2_envelope_version;
}

[[nodiscard]] bool is_unverified_hsv5_rejection(
    std::span<const std::byte> datagram, std::int32_t& reason_out) noexcept
{
    reason_out = 0;
    if (datagram.size() < srt_ctrl_header_size + hsv5_cif_size) {
        return false;
    }
    const std::uint32_t word0 = read_u32_be(datagram, 0U);
    if ((word0 & 0x80000000U) == 0U) {
        return false;
    }
    const std::uint16_t ctrl_type =
        static_cast<std::uint16_t>((word0 >> 16U) & 0x7fffU);
    const std::uint16_t subtype = static_cast<std::uint16_t>(word0 & 0xffffU);
    if (ctrl_type != 0x0000U || subtype != 0x0000U) {
        return false;
    }
    const std::int32_t request = static_cast<std::int32_t>(
        read_u32_be(datagram, srt_ctrl_header_size + 20U));
    if (request >= hsv5_rejection_min) {
        reason_out = request;
        return true;
    }
    return false;
}

[[nodiscard]] Error generate_non_zero_nonce(
    CryptoProvider& provider, Nonce& out, const Nonce* avoid = nullptr) noexcept
{
    for (int attempt = 0; attempt < 8; ++attempt) {
        const Error err = provider.random_bytes(out);
        if (err != Error::none) {
            provider.secure_erase(out);
            return err;
        }
        if (!is_all_zero(out)
            && (avoid == nullptr || !constant_time_equal(out, *avoid))) {
            return Error::none;
        }
    }
    provider.secure_erase(out);
    return Error::cryptographic_failure;
}

[[nodiscard]] Error compute_group_context_for_m1(CryptoProvider& provider,
    bool group_profile, const Hsv5EnvelopeNegotiation& m1_neg,
    Digest384& out) noexcept
{
    if (!group_profile) {
        out.fill(std::byte {0});
        return Error::none;
    }
    if (!m1_neg.group.present) {
        return Error::invalid_extension;
    }
    return compute_group_ctx_hash(provider, m1_neg.group.group_id,
        m1_neg.group.group_type, m1_neg.group.group_flags,
        m1_neg.group.member_weight, m1_neg.group.coord_tlv_value, out);
}

[[nodiscard]] Error encapsulate_classical_and_pq(CryptoProvider& provider,
    SuiteId suite, KemPurpose purpose, std::span<const std::byte> peer_pk_t,
    std::span<const std::byte> peer_ek_pq, std::vector<std::byte>& ct_t_out,
    std::vector<std::byte>& ct_pq_out, Secret48& z_out) noexcept
{
    provider.secure_erase(z_out);
    const SuiteParameters params = suite_parameters(suite);
    if (peer_pk_t.size() != params.classical_pk_size
        || peer_ek_pq.size() != params.pq_ek_size) {
        return Error::invalid_key_material;
    }

    std::array<std::byte, 48> ss_t_buf {};
    std::array<std::byte, 32> ss_pq {};
    const std::span<std::byte> ss_t(ss_t_buf.data(), params.classical_ss_size);

    try {
        ct_t_out.assign(params.classical_pk_size, std::byte {0});
        ct_pq_out.assign(params.pq_ct_size, std::byte {0});
    } catch (...) {
        return Error::cryptographic_failure;
    }

    Error err = Error::none;
    if (suite == SuiteId::x25519_mlkem768_sha384) {
        err = provider.validate_x25519_public_key(
            std::span<const std::byte, 32>(peer_pk_t.data(), 32U));
        if (err != Error::none) {
            return err;
        }
        std::unique_ptr<X25519Key> eph;
        err = provider.generate_x25519_key(eph);
        if (err != Error::none || eph == nullptr) {
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        err = eph->public_key(std::span<std::byte, 32>(ct_t_out.data(), 32U));
        if (err == Error::none) {
            err = eph->agree(
                std::span<const std::byte, 32>(peer_pk_t.data(), 32U),
                std::span<std::byte, 32>(ss_t_buf.data(), 32U));
        }
        eph.reset();
    } else {
        err = provider.validate_p384_public_key(peer_pk_t);
        if (err != Error::none) {
            return err;
        }
        std::unique_ptr<P384Key> eph;
        err = provider.generate_p384_key(eph);
        if (err != Error::none || eph == nullptr) {
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        err = eph->public_key(std::span<std::byte, 97>(ct_t_out.data(), 97U));
        if (err == Error::none) {
            err = eph->agree(
                std::span<const std::byte, 97>(peer_pk_t.data(), 97U),
                std::span<std::byte, 48>(ss_t_buf.data(), 48U));
        }
        eph.reset();
    }
    if (err != Error::none) {
        provider.secure_erase(ss_t_buf);
        return err;
    }

    std::size_t ct_written = 0U;
    err = provider.encapsulate_mlkem(
        params.mlkem, peer_ek_pq, ct_pq_out, ct_written, ss_pq);
    if (err != Error::none || ct_written != params.pq_ct_size) {
        provider.secure_erase(ss_t_buf);
        provider.secure_erase(ss_pq);
        return err == Error::none ? Error::cryptographic_failure : err;
    }

    err = combine_pqt(provider, suite, purpose, ss_t, ct_t_out, peer_pk_t,
        ss_pq, ct_pq_out, peer_ek_pq, z_out);
    provider.secure_erase(ss_t_buf);
    provider.secure_erase(ss_pq);
    if (err != Error::none) {
        provider.secure_erase(z_out);
    }
    return err;
}

[[nodiscard]] Error validate_config_common(
    const HandshakeV2Config& config) noexcept
{
    // Draft-11 §1.5: Rendezvous mode MUST fail closed before any packet is sent.
    if (config.rendezvous) {
        return Error::unsupported;
    }
    if (!is_supported_suite(static_cast<std::uint16_t>(config.suite_id))) {
        return Error::invalid_extension;
    }
    if (!valid_mode_flags(config.mode_flags)) {
        return Error::invalid_handshake_value;
    }
    if (config.local_credentials == nullptr
        || config.local_credentials->suite_id() != config.suite_id) {
        return Error::invalid_key_material;
    }
    if (config.trusted_pins.empty()) {
        return Error::invalid_key_material;
    }
    for (const auto& pin : config.trusted_pins) {
        if (pin.suite_id != config.suite_id) {
            return Error::invalid_key_material;
        }
    }
    const bool psk_empty = (config.mode_flags & mode_flag_psk_empty) != 0U;
    if (psk_empty) {
        if (!config.passphrase.empty()) {
            return Error::invalid_handshake_value;
        }
    } else {
        if (config.passphrase.size() < 32U || config.passphrase.size() > 64U) {
            return Error::invalid_handshake_value;
        }
    }
    // Draft-11 §4.4: flow_window ∈ (0, 2^30) and refresh_rate ∈ [2^16, 2^29].
    if (config.flow_window_size == 0U
        || config.flow_window_size >= maximum_flow_window_exclusive) {
        return Error::invalid_handshake_value;
    }
    if (config.km_refresh_rate < minimum_refresh_rate
        || config.km_refresh_rate > maximum_refresh_rate) {
        return Error::invalid_handshake_value;
    }
    if ((config.initial_seq_31 & 0x80000000U) != 0U) {
        return Error::invalid_handshake_value;
    }
    if ((config.extra_companion_exts.size() % 4U) != 0U) {
        return Error::invalid_extension;
    }
    if (config.is_caller) {
        if (config.local_socket_id == 0U
            || config.listener_discovery_socket_id == 0U
            || config.local_socket_id == config.listener_discovery_socket_id) {
            return Error::invalid_handshake_value;
        }
    } else {
        if (config.listener_discovery_socket_id == 0U) {
            return Error::invalid_handshake_value;
        }
    }
    return Error::none;
}

} // namespace

// ---------------------------------------------------------------------------
// PeerAuthenticationV2Session
// ---------------------------------------------------------------------------

PeerAuthenticationV2Session::PeerAuthenticationV2Session(
    CryptoProvider& provider) noexcept
    : provider_(provider)
    , acp1_(provider)
{
}

PeerAuthenticationV2Session::~PeerAuthenticationV2Session()
{
    erase_secrets();
}

void PeerAuthenticationV2Session::erase_secrets() noexcept
{
    provider_.secure_erase(keys_.t_fin);
    provider_.secure_erase(keys_.k_session);
    provider_.secure_erase(keys_.k_kek_c);
    provider_.secure_erase(keys_.k_kek_l);
    provider_.secure_erase(keys_.k_acp1_c);
    provider_.secure_erase(keys_.k_acp1_l);
    provider_.secure_erase(keys_.k_exporter);
    acp1_.reset();
    for (auto& slot : tx_slots_) {
        provider_.secure_erase(slot.sek);
        provider_.secure_erase(slot.salt);
        slot = TxKeySlotV2 {};
    }
    rx_rotation_.erase_all(provider_);
}

const TxKeySlotV2* PeerAuthenticationV2Session::active_tx_slot() const noexcept
{
    if (!publication_gate_.data_path_allowed()
        || !publication_gate_.tx_enabled()
        || tx_rotation_.active_tx_km_seq == 0ULL) {
        return nullptr;
    }
    const std::size_t idx =
        ((tx_rotation_.active_tx_km_seq & 1ULL) != 0ULL) ? 0U : 1U;
    return tx_slots_[idx].valid ? &tx_slots_[idx] : nullptr;
}

Error PeerAuthenticationV2Session::export_keying_material(
    std::string_view label, bool has_context,
    std::span<const std::byte> context,
    std::span<std::byte> output) const noexcept
{
    if (!publication_gate_.exporter_allowed()) {
        provider_.secure_erase(output);
        return Error::invalid_state;
    }
    return export_keying_material_with_root(
        provider_, keys_.k_exporter, label, has_context, context, output);
}

Error PeerAuthenticationV2Session::seal_control(
    std::span<const std::byte> inner_control,
    std::vector<std::byte>& wrapped_out) noexcept
{
    try {
        wrapped_out.resize(inner_control.size() + acp1_v2_overhead);
    } catch (...) {
        return Error::cryptographic_failure;
    }
    std::size_t written = 0U;
    const Error err = acp1_.seal_control(inner_control, wrapped_out, written);
    if (err != Error::none) {
        wrapped_out.clear();
        return err;
    }
    wrapped_out.resize(written);
    return Error::none;
}

Error PeerAuthenticationV2Session::open_control(
    std::span<const std::byte> envelope,
    std::span<const std::byte>& inner_control_out,
    std::uint64_t* ctrl_seq_out) noexcept
{
    return acp1_.open_control(envelope, inner_control_out, ctrl_seq_out);
}

Error PeerAuthenticationV2Session::seal_data(
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> plaintext,
    std::vector<std::byte>& ciphertext_out,
    std::array<std::byte, 16>& gcm_tag_out) noexcept
{
    const TxKeySlotV2* slot = active_tx_slot();
    if (slot == nullptr) {
        return Error::invalid_state;
    }
    // Verify KK field in wire_data_hdr matches active TX slot.
    const std::uint32_t word1 = read_u32_be(wire_data_hdr, 4U);
    const std::uint8_t kk = static_cast<std::uint8_t>((word1 >> 27U) & 0x03U);
    if (kk != slot->kk_flag) {
        return Error::invalid_key_material;
    }
    try {
        ciphertext_out.resize(plaintext.size());
    } catch (...) {
        return Error::cryptographic_failure;
    }
    const Error err = seal_data_v2(provider_, slot->sek, slot->salt,
        wire_data_hdr, plaintext, ciphertext_out, gcm_tag_out);
    if (err != Error::none) {
        ciphertext_out.clear();
        provider_.secure_erase(gcm_tag_out);
    }
    return err;
}

bool PeerAuthenticationV2Session::open_data(std::uint64_t now_ms,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte, 16> gcm_tag,
    std::vector<std::byte>& plaintext_out) noexcept
{
    if (!publication_gate_.data_path_allowed()
        || !publication_gate_.rx_enabled()) {
        return false;
    }
    try {
        return rx_rotation_.on_data(provider_, now_ms, wire_data_hdr,
            ciphertext, gcm_tag, &plaintext_out);
    } catch (...) {
        plaintext_out.clear();
        return false;
    }
}

// ---------------------------------------------------------------------------
// PeerAuthenticationV2Handshake
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::PeerAuthenticationV2Handshake(
    CryptoProvider& provider) noexcept
    : provider_(provider)
    , key_schedule_(provider)
{
}

PeerAuthenticationV2Handshake::~PeerAuthenticationV2Handshake()
{
    abort();
}

void PeerAuthenticationV2Handshake::erase_caller_attempt_secrets() noexcept
{
    if (nonce_registered_ && config_.outbound_nonce_registry != nullptr) {
        config_.outbound_nonce_registry->unregister_nonce(nonce_c_);
        nonce_registered_ = false;
    }
    eph_x_c_.reset();
    eph_p_c_.reset();
    eph_pq_c_.reset();
    provider_.secure_erase(z_stat_l_);
    provider_.secure_erase(z_stat_c_);
}

void PeerAuthenticationV2Handshake::erase_ephemeral_and_secrets() noexcept
{
    erase_caller_attempt_secrets();
    if (!config_.passphrase.empty()) {
        provider_.secure_erase(config_.passphrase);
    }
}

void PeerAuthenticationV2Handshake::abort() noexcept
{
    erase_ephemeral_and_secrets();
    key_schedule_.reset();
    assembler_.reset();
    provider_.secure_erase(cached_initial_kmreq_cif_);
    has_cached_initial_kmreq_ = false;
    provider_.secure_erase(verified_m3_confirm_);
    has_verified_m3_confirm_ = false;
    cached_m1_slices_.clear();
    cached_m2_slices_.clear();
    cached_m3_datagram_.clear();
    caller_candidate_pins_.clear();
    caller_pin_index_ = 0U;
    caller_m1_retries_on_current_pin_ = 0U;
    caller_retries_before_rotate_ = 1U;
    caller_pin_rotations_ = 0U;
    caller_max_pin_rotations_ = 0U;
    if (session_ != nullptr && !session_released_) {
        session_->erase_secrets();
    }
    session_.reset();
    state_ = State::failed;
}

void PeerAuthenticationV2Handshake::fail(
    Error err, Result& result, std::int32_t rej) noexcept
{
    abort();
    result.error = err;
    result.failed = true;
    result.state_changed = true;
    result.rejection_reason = rej;
    result.outgoing.clear();
}

Error PeerAuthenticationV2Handshake::configure(
    const HandshakeV2Config& config) noexcept
{
    if (state_ != State::fresh) {
        return Error::invalid_state;
    }
    const Error err = validate_config_common(config);
    if (err != Error::none) {
        return err;
    }
    try {
        config_ = config;
    } catch (...) {
        return Error::cryptographic_failure;
    }
    local_socket_id_ = config_.local_socket_id;
    validated_cookie_ = config_.syn_cookie;
    configured_ = true;
    return Error::none;
}

Error PeerAuthenticationV2Handshake::build_slice0_companion_exts(
    bool is_m1, std::vector<std::byte>& out) const noexcept
{
    const std::uint16_t hs_type = is_m1 ? 0x0001U : 0x0002U;
    try {
        out.assign(16U + config_.extra_companion_exts.size(), std::byte {0});
        std::span<std::byte> dst {out};
        write_u16_be(dst, 0U, hs_type);
        write_u16_be(dst, 2U, 3U); // 12 bytes = 3 words
        write_u32_be(dst, 4U, config_.srt_version);
        write_u32_be(dst, 8U, config_.hs_flags);
        write_u16_be(dst, 12U, config_.recv_delay_ms);
        write_u16_be(dst, 14U, config_.send_delay_ms);
        if (!config_.extra_companion_exts.empty()) {
            std::copy(config_.extra_companion_exts.begin(),
                config_.extra_companion_exts.end(), out.begin() + 16);
        }
        return Error::none;
    } catch (...) {
        out.clear();
        return Error::cryptographic_failure;
    }
}

std::array<std::byte, 48> PeerAuthenticationV2Handshake::build_hsv5_cif(
    std::int32_t request, std::uint32_t socket_id,
    std::uint32_t syn_cookie) const noexcept
{
    std::array<std::byte, 48> cif {};
    std::span<std::byte> dst {cif};
    write_u32_be(dst, 0U, 5U); // HSv5
    write_u16_be(dst, 4U, 0U); // encryption_field = 0 in PEERAUTH v2
    const std::uint16_t ext_field =
        (request == hsv5_request_agreement) ? 0x0004U : 0x0005U;
    write_u16_be(dst, 6U, ext_field);
    write_u32_be(dst, 8U, config_.initial_seq_31 & 0x7fffffffU);
    write_u32_be(dst, 12U, config_.mtu);
    write_u32_be(dst, 16U, config_.flow_window_size);
    write_u32_be(dst, 20U, static_cast<std::uint32_t>(request));
    write_u32_be(dst, 24U, socket_id);
    write_u32_be(dst, 28U, syn_cookie);
    std::copy_n(config_.peer_ip_bytes.begin(), 16U, cif.begin() + 32);
    return cif;
}

bool PeerAuthenticationV2Handshake::try_emit_pre_auth(
    std::span<const std::byte> datagram, Result& result) noexcept
{
    if (!config_.is_caller) {
        if (!pre_auth_budget_.try_consume_send(datagram.size())) {
            return false;
        }
    }
    try {
        result.outgoing.emplace_back(datagram.begin(), datagram.end());
        return true;
    } catch (...) {
        return false;
    }
}

Error PeerAuthenticationV2Handshake::build_wrapped_kmreq_v2(
    std::vector<std::byte>& wrapped_out) noexcept
{
    if (session_ == nullptr || !has_cached_initial_kmreq_) {
        return Error::invalid_state;
    }
    std::array<std::byte, srt_ctrl_header_size + kmreq_v2_cif_size> inner {};
    std::span<std::byte> dst {inner};
    const std::uint32_t word0 =
        0x80000000U | (0x7fffU << 16U) | kmreq_v2_control_subtype;
    write_u32_be(dst, 0U, word0);
    write_u32_be(dst, 4U, 0U);
    write_u32_be(dst, 8U, session_->km_timestamp_seq_++);
    write_u32_be(dst, 12U, peer_socket_id_);
    std::copy_n(cached_initial_kmreq_cif_.begin(), kmreq_v2_cif_size,
        inner.begin() + srt_ctrl_header_size);
    return session_->seal_control(inner, wrapped_out);
}

KmProcessingResult PeerAuthenticationV2Session::process_kmreq(
    std::span<const std::byte, kmreq_v2_cif_size> cif, TimePoint now) noexcept
{
    const auto& peer_kek = is_caller_ ? keys_.k_kek_l : keys_.k_kek_c;
    return rx_rotation_.on_kmreq(provider_, steady_now_ms(now), keys_.k_session,
        peer_kek, local_socket_id_, read_u64_be(cif, 0U),
        cif.subspan<8U, haicrypt_km_msg_size>(), cif.last<48U>(),
        is_caller_ ? sender_role_listener : sender_role_caller);
}

Error PeerAuthenticationV2Session::build_wrapped_kmrsp_v2(std::uint64_t km_seq,
    std::uint32_t km_status, std::vector<std::byte>& wrapped_out) noexcept
{
    const std::uint8_t local_role =
        is_caller_ ? sender_role_caller : sender_role_listener;
    std::array<std::byte, kmrsp_v2_cif_size> cif {};
    const Error enc_err = encode_kmrsp_v2_cif(provider_, keys_.k_session,
        local_role, peer_socket_id_, km_seq, km_status, cif);
    if (enc_err != Error::none) {
        return enc_err;
    }
    std::array<std::byte, srt_ctrl_header_size + kmrsp_v2_cif_size> inner {};
    std::span<std::byte> dst {inner};
    const std::uint32_t word0 =
        0x80000000U | (0x7fffU << 16U) | kmrsp_v2_control_subtype;
    write_u32_be(dst, 0U, word0);
    write_u32_be(dst, 4U, 0U);
    write_u32_be(dst, 8U, km_timestamp_seq_++);
    write_u32_be(dst, 12U, peer_socket_id_);
    std::copy_n(
        cif.begin(), kmrsp_v2_cif_size, inner.begin() + srt_ctrl_header_size);
    return seal_control(inner, wrapped_out);
}

Error PeerAuthenticationV2Handshake::init_operational_session(
    const Hsv5EnvelopeNegotiation& m1_neg,
    const Hsv5EnvelopeNegotiation& m2_neg) noexcept
{
    if (!key_schedule_.ready()) {
        return Error::invalid_state;
    }
    std::shared_ptr<PeerAuthenticationV2Session> sess;
    try {
        sess = std::make_shared<PeerAuthenticationV2Session>(provider_);
    } catch (...) {
        return Error::cryptographic_failure;
    }
    sess->is_caller_ = config_.is_caller;
    sess->km_timestamp_seq_ = tx_timestamp_seq_;
    sess->suite_id_ = config_.suite_id;
    sess->mode_flags_ = config_.mode_flags;
    sess->local_socket_id_ = local_socket_id_;
    sess->peer_socket_id_ = peer_socket_id_;
    sess->negotiated_flow_window_ =
        std::min(m1_neg.flow_window_size, m2_neg.flow_window_size);
    sess->negotiated_mtu_ = std::min(m1_neg.mtu, m2_neg.mtu);
    sess->peer_srt_version_ =
        config_.is_caller ? m2_neg.srt_version : m1_neg.srt_version;
    try {
        sess->peer_stream_id_ = m1_neg.stream_id;
    } catch (...) {
        return Error::cryptographic_failure;
    }
    sess->local_initial_seq_31_ =
        config_.is_caller ? m1_neg.initial_seq_31 : m2_neg.initial_seq_31;
    sess->peer_initial_seq_31_ =
        config_.is_caller ? m2_neg.initial_seq_31 : m1_neg.initial_seq_31;
    sess->smoothed_rtt_ = config_.smoothed_rtt;
    sess->local_key_id_ = config_.local_credentials->key_id();
    sess->peer_key_id_ = peer_key_id_;
    sess->retirement_ = derive_direction_retirement_params(m1_neg.flags,
        m1_neg.recv_delay_ms, m1_neg.send_delay_ms, m2_neg.flags,
        m2_neg.recv_delay_ms, m2_neg.send_delay_ms);
    sess->keys_ = key_schedule_.keys();
    sess->publication_gate_ =
        EndpointPublicationGate(config_.is_caller, config_.mode_flags);
    sess->publication_gate_.on_handshake_confirmed();

    // Configure directional ACP1 v2 keys: Caller sends with k_acp1_c & receives
    // with k_acp1_l; Listener sends with k_acp1_l & receives with k_acp1_c.
    const Error acp1_err = config_.is_caller
        ? sess->acp1_.configure(sess->keys_.k_acp1_c, sess->keys_.k_acp1_l)
        : sess->acp1_.configure(sess->keys_.k_acp1_l, sess->keys_.k_acp1_c);
    if (acp1_err != Error::none) {
        return acp1_err;
    }

    // Configure per-direction TxKeyRotationV2 and RxKeyRotationV2.
    const bool tx_late_drop = config_.is_caller
        ? sess->retirement_.c2l_late_drop_active
        : sess->retirement_.l2c_late_drop_active;
    const bool rx_late_drop = config_.is_caller
        ? sess->retirement_.l2c_late_drop_active
        : sess->retirement_.c2l_late_drop_active;
    const std::uint16_t rx_eff_latency_ms = config_.is_caller
        ? sess->retirement_.l2c_eff_latency_ms
        : sess->retirement_.c2l_eff_latency_ms;

    sess->tx_rotation_.late_drop_active = tx_late_drop;
    sess->tx_rotation_.effective_refresh_rate = config_.km_refresh_rate;
    sess->tx_rotation_.effective_preannounce =
        std::clamp(config_.km_preannounce, minimum_preannounce,
            config_.km_refresh_rate / 2U);
    sess->tx_rotation_.ceiling_per_sek =
        std::min(2U * config_.km_refresh_rate, maximum_sequences_per_sek);
    sess->tx_rotation_.publication_gate = &sess->publication_gate_;
    sess->tx_rotation_.init_isn(config_.initial_seq_31);

    sess->rx_rotation_.late_drop_active = rx_late_drop;
    sess->rx_rotation_.retention_duration_ms =
        compute_live_retention_ms(rx_eff_latency_ms,
            static_cast<std::uint64_t>(
                std::max<std::int64_t>(0, config_.smoothed_rtt.count())));
    sess->rx_rotation_.publication_gate = &sess->publication_gate_;

    // Generate initial TX (SEK_1, salt_1) and cache KMREQ_V2(1) CIF if local
    // TX data is enabled.
    if (sess->publication_gate_.tx_enabled()) {
        Key32 sek1 {};
        Salt16 salt1 {};
        Error err = provider_.random_bytes(sek1);
        if (err == Error::none) {
            err = provider_.random_bytes(salt1);
        }
        if (err != Error::none) {
            provider_.secure_erase(sek1);
            provider_.secure_erase(salt1);
            return err;
        }
        std::array<std::byte, 40> wrapped_sek {};
        std::size_t wrapped_len = 0U;
        const auto& k_kek =
            config_.is_caller ? sess->keys_.k_kek_c : sess->keys_.k_kek_l;
        err = provider_.wrap_key(k_kek, sek1, wrapped_sek, wrapped_len);
        if (err != Error::none || wrapped_len != 40U) {
            provider_.secure_erase(sek1);
            provider_.secure_erase(salt1);
            provider_.secure_erase(wrapped_sek);
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        std::array<std::byte, haicrypt_km_msg_size> km_msg {};
        err = build_haicrypt_km_msg_v2(0x01U, salt1, wrapped_sek, km_msg);
        provider_.secure_erase(wrapped_sek);
        if (err != Error::none) {
            provider_.secure_erase(sek1);
            provider_.secure_erase(salt1);
            return err;
        }
        const std::uint8_t local_role =
            config_.is_caller ? sender_role_caller : sender_role_listener;
        err = encode_kmreq_v2_cif(provider_, sess->keys_.k_session, local_role,
            peer_socket_id_, 1ULL, km_msg, cached_initial_kmreq_cif_);
        if (err != Error::none) {
            provider_.secure_erase(sek1);
            provider_.secure_erase(salt1);
            provider_.secure_erase(cached_initial_kmreq_cif_);
            return err;
        }
        sess->tx_slots_[0].valid = true;
        sess->tx_slots_[0].kk_flag = 0x01U;
        sess->tx_slots_[0].km_seq = 1ULL;
        sess->tx_slots_[0].sek = sek1;
        sess->tx_slots_[0].salt = salt1;
        provider_.secure_erase(sek1);
        provider_.secure_erase(salt1);
        has_cached_initial_kmreq_ = true;
    } else {
        sess->tx_rotation_.pending_km_seq = 0ULL;
        sess->tx_rotation_.sent_km_seq = 0ULL;
    }

    session_ = std::move(sess);
    return Error::none;
}

// ---------------------------------------------------------------------------
// Caller: Fresh -> Proofs
// ---------------------------------------------------------------------------

bool PeerAuthenticationV2Handshake::build_caller_m1_for_current_pin(
    TimePoint /*now*/, Result& result, bool is_rotation) noexcept
{
    if (caller_pin_index_ >= caller_candidate_pins_.size()) {
        fail(Error::invalid_state, result);
        return false;
    }
    const Nonce previous_nonce = nonce_c_;
    if (is_rotation) {
        erase_caller_attempt_secrets();
        key_schedule_.reset();
        assembler_.reset();
        cached_m1_slices_.clear();
        peer_acked_bitmap_ = 0U;
        peer_socket_id_ = 0U;
        m1_neg_ = Hsv5EnvelopeNegotiation {};
    }

    const TrustedPinV2& target_pin =
        config_.trusted_pins[caller_candidate_pins_[caller_pin_index_]];
    if (!config_.allow_self_key
        && constant_time_equal(
            config_.local_credentials->key_id(), target_pin.key_id)) {
        fail(Error::invalid_key_material, result);
        return false;
    }
    matched_pin_ = &target_pin;
    peer_key_id_ = target_pin.key_id;

    // 1. Fresh non-zero caller nonce + anti-loopback registration.
    Error err = generate_non_zero_nonce(
        provider_, nonce_c_, is_rotation ? &previous_nonce : nullptr);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }
    if (config_.outbound_nonce_registry != nullptr) {
        config_.outbound_nonce_registry->register_nonce(nonce_c_);
        nonce_registered_ = true;
    }

    // 2. Generate fresh ephemeral classical + ML-KEM keys for Z_eph.
    const SuiteParameters params = suite_parameters(config_.suite_id);
    std::vector<std::byte> eph_pk_t_c;
    std::vector<std::byte> eph_ek_pq_c;
    try {
        eph_pk_t_c.assign(params.classical_pk_size, std::byte {0});
        eph_ek_pq_c.assign(params.pq_ek_size, std::byte {0});
    } catch (...) {
        fail(Error::cryptographic_failure, result);
        return false;
    }
    if (config_.suite_id == SuiteId::x25519_mlkem768_sha384) {
        err = provider_.generate_x25519_key(eph_x_c_);
        if (err == Error::none && eph_x_c_ != nullptr) {
            err = eph_x_c_->public_key(
                std::span<std::byte, 32>(eph_pk_t_c.data(), 32U));
        }
    } else {
        err = provider_.generate_p384_key(eph_p_c_);
        if (err == Error::none && eph_p_c_ != nullptr) {
            err = eph_p_c_->public_key(
                std::span<std::byte, 97>(eph_pk_t_c.data(), 97U));
        }
    }
    if (err != Error::none) {
        fail(err, result);
        return false;
    }
    err = provider_.generate_mlkem_key(params.mlkem, eph_pq_c_);
    if (err != Error::none || eph_pq_c_ == nullptr) {
        fail(err == Error::none ? Error::cryptographic_failure : err, result);
        return false;
    }
    std::size_t ek_written = 0U;
    err = eph_pq_c_->encapsulation_key(eph_ek_pq_c, ek_written);
    if (err != Error::none || ek_written != params.pq_ek_size) {
        fail(err == Error::none ? Error::cryptographic_failure : err, result);
        return false;
    }

    // 3. Static encapsulation to Listener's pinned key -> Z_statL.
    std::vector<std::byte> auth_pk_t_to_l;
    std::vector<std::byte> ct_pq_stat_l;
    err = encapsulate_classical_and_pq(provider_, config_.suite_id,
        KemPurpose::stat_l, target_pin.static_pk_t, target_pin.static_ek_pq,
        auth_pk_t_to_l, ct_pq_stat_l, z_stat_l_);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }

    // 4. Encode M1_body and fragment into 0x7f1a HSv5 CONCLUSION slices.
    M1Body m1 {};
    m1.suite_id = config_.suite_id;
    m1.mode_flags = config_.mode_flags;
    m1.nonce_c = nonce_c_;
    m1.key_id_c = config_.local_credentials->key_id();
    m1.key_id_l = target_pin.key_id;
    m1.eph_pk_t_c = std::move(eph_pk_t_c);
    m1.eph_ek_pq_c = std::move(eph_ek_pq_c);
    m1.auth_pk_t_to_l = std::move(auth_pk_t_to_l);
    m1.ct_pq_stat_l = std::move(ct_pq_stat_l);

    std::vector<std::byte> m1_wire;
    err = encode_m1_body(m1, m1_wire);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }

    std::vector<std::byte> companions;
    err = build_slice0_companion_exts(true, companions);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }
    const auto cif = build_hsv5_cif(
        hsv5_request_conclusion, local_socket_id_, validated_cookie_);
    FragmentedFlightV2 frag {};
    err = fragment_flight_v2(config_.suite_id, SliceMessageType::m1, m1_wire,
        cif, companions, config_.listener_discovery_socket_id,
        tx_timestamp_seq_++, config_.mtu, 0U, frag);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }

    // 5. Parse our own canonical Slice-0 hsv5_env_M1, build ctx_hdr & T_1.
    const bool group_profile =
        (config_.mode_flags & mode_flag_group_profile) != 0U;
    err = parse_hsv5_env_negotiation(
        frag.hsv5_env, 0x0001U, group_profile, m1_neg_);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }
    Digest384 group_ctx {};
    err = compute_group_context_for_m1(
        provider_, group_profile, m1_neg_, group_ctx);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }
    std::array<std::byte, context_header_size> ctx_hdr {};
    err = build_context_header(local_socket_id_,
        config_.listener_discovery_socket_id, config_.mode_flags, group_ctx,
        ctx_hdr);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }
    Digest384 t1 {};
    err = key_schedule_.compute_t1(ctx_hdr, frag.hsv5_env, m1_wire, t1);
    if (err != Error::none) {
        fail(err, result);
        return false;
    }

    cached_m1_slices_ = std::move(frag.datagrams);
    try {
        result.outgoing = cached_m1_slices_;
    } catch (...) {
        fail(Error::cryptographic_failure, result);
        return false;
    }
    return true;
}

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::start_caller(TimePoint now) noexcept
{
    Result result {};
    if (!configured_ || !config_.is_caller || state_ != State::fresh) {
        result.error = Error::invalid_state;
        return result;
    }

    caller_candidate_pins_.clear();
    try {
        caller_candidate_pins_.reserve(config_.trusted_pins.size());
        for (std::size_t i = 0U; i < config_.trusted_pins.size(); ++i) {
            const auto& pin = config_.trusted_pins[i];
            if (!config_.allow_self_key
                && constant_time_equal(
                    config_.local_credentials->key_id(), pin.key_id)) {
                continue;
            }
            bool duplicate = false;
            for (const std::size_t prev : caller_candidate_pins_) {
                if (constant_time_equal(
                        config_.trusted_pins[prev].key_id, pin.key_id)) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                caller_candidate_pins_.push_back(i);
            }
        }
    } catch (...) {
        fail(Error::cryptographic_failure, result);
        return result;
    }
    if (caller_candidate_pins_.empty()) {
        fail(Error::invalid_key_material, result);
        return result;
    }

    caller_pin_index_ = 0U;
    caller_m1_retries_on_current_pin_ = 0U;
    caller_pin_rotations_ = 0U;
    if (caller_candidate_pins_.size() > 1U) {
        const auto total_slots = std::max<std::int64_t>(
            1, config_.connect_timeout / flight_retry_interval);
        const auto pin_count =
            static_cast<std::int64_t>(caller_candidate_pins_.size());
        // Allow one cached M1 retransmission per pin when connect_timeout fits
        // two sends per pin; otherwise advance after one send so every pin is
        // tried before setup_deadline_.
        caller_retries_before_rotate_ =
            (total_slots >= pin_count * 2) ? 1U : 0U;
        caller_max_pin_rotations_ =
            std::min<std::size_t>(caller_candidate_pins_.size() * 2U - 1U,
                max_sim_binding_set_active_keys * 2U);
    } else {
        caller_retries_before_rotate_ = 0U;
        caller_max_pin_rotations_ = 0U;
    }

    if (!build_caller_m1_for_current_pin(now, result, false)) {
        return result;
    }

    state_ = State::proofs;
    last_progress_ = now;
    setup_deadline_ = now + config_.connect_timeout;
    next_flight_retry_ = now + flight_retry_interval;
    result.state_changed = true;
    result.made_progress = true;
    return result;
}

// ---------------------------------------------------------------------------
// Listener: Fresh -> ReassemblingM1 (or Proofs on 1-slice)
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::start_listener(
    std::span<const std::byte> m1_slice0,
    std::uint32_t accepted_listener_socket_id, TimePoint now) noexcept
{
    Result result {};
    if (!configured_ || config_.is_caller || state_ != State::fresh
        || accepted_listener_socket_id == 0U
        || accepted_listener_socket_id
            == config_.listener_discovery_socket_id) {
        result.error = Error::invalid_state;
        return result;
    }

    ParsedV2HandshakeDatagram parsed {};
    Error err = decode_v2_handshake_datagram(m1_slice0, parsed);
    if (err != Error::none) {
        result.error = err;
        return result;
    }
    if (parsed.slice_header.msg_type != SliceMessageType::m1
        || parsed.slice_header.slice_idx != 0U) {
        result.error = Error::invalid_handshake_value;
        return result;
    }
    if (parsed.sender_socket_id == 0U
        || parsed.sender_socket_id == config_.listener_discovery_socket_id
        || parsed.sender_socket_id == accepted_listener_socket_id) {
        result.error = Error::invalid_handshake_value;
        return result;
    }

    // Zero-asymmetric-op pre-admission gate (§3.5 item 2).
    M1Prefix prefix {};
    err = parse_m1_prefix(parsed.slice_body, prefix);
    if (err != Error::none) {
        result.error = err;
        return result;
    }
    std::vector<KeyId> pin_ids;
    std::vector<Nonce> active_nonces;
    try {
        pin_ids.reserve(config_.trusted_pins.size());
        for (const auto& pin : config_.trusted_pins) {
            pin_ids.push_back(pin.key_id);
        }
        if (config_.outbound_nonce_registry != nullptr
            && constant_time_equal(
                prefix.key_id_c, config_.local_credentials->key_id())) {
            active_nonces = config_.outbound_nonce_registry->snapshot();
        }
    } catch (...) {
        result.error = Error::cryptographic_failure;
        return result;
    }
    M1PreAdmissionPolicy policy {};
    policy.expected_suite = config_.suite_id;
    policy.expected_mode_flags = config_.mode_flags;
    policy.local_key_id = config_.local_credentials->key_id();
    policy.trusted_pins = pin_ids;
    policy.active_outbound_caller_nonces = active_nonces;
    policy.caller_socket_id = parsed.sender_socket_id;
    policy.listener_discovery_socket_id = config_.listener_discovery_socket_id;
    policy.allow_self_key = config_.allow_self_key;

    err =
        validate_m1_pre_admission(prefix, policy, parsed.slice_header.suite_id);
    if (err != Error::none) {
        result.error = err;
        return result;
    }

    // Same-principal group continuity (§4.2).
    if (config_.expected_group_peer_key_id.has_value()
        && !constant_time_equal(
            prefix.key_id_c, *config_.expected_group_peer_key_id)) {
        result.error = Error::authentication_failure;
        return result;
    }

    // Validate Slice-0 HSv5 envelope negotiation before admitting.
    const bool group_profile =
        (config_.mode_flags & mode_flag_group_profile) != 0U;
    err = parse_hsv5_env_negotiation(
        parsed.hsv5_env, 0x0001U, group_profile, m1_neg_);
    if (err != Error::none) {
        result.error = err;
        return result;
    }

    // Locate matched pin entry.
    matched_pin_ = nullptr;
    for (const auto& pin : config_.trusted_pins) {
        if (constant_time_equal(pin.key_id, prefix.key_id_c)) {
            matched_pin_ = &pin;
            break;
        }
    }
    if (matched_pin_ == nullptr) {
        result.error = Error::authentication_failure;
        return result;
    }

    // Admit SetupContext: pin cookie, child socket ID, hard <= 5s deadline,
    // and record exact UDP payload bytes received.
    local_socket_id_ = accepted_listener_socket_id;
    peer_socket_id_ = parsed.sender_socket_id;
    validated_cookie_ = parsed.syn_cookie;
    peer_key_id_ = prefix.key_id_c;
    nonce_c_ = prefix.nonce_c;
    pre_auth_budget_.record_received(m1_slice0.size());

    const auto ingest_status = assembler_.ingest(
        parsed.slice_header, parsed.slice_body, parsed.hsv5_env);
    if (ingest_status != FlightAssemblerV2::IngestResult::accepted_new
        && ingest_status != FlightAssemblerV2::IngestResult::completed) {
        fail(Error::invalid_handshake_value, result);
        return result;
    }

    last_progress_ = now;
    setup_deadline_ =
        now + std::min(config_.connect_timeout, hard_setup_deadline_max);
    state_ = State::reassembling_m1;
    result.state_changed = true;
    result.made_progress = true;

    if (ingest_status == FlightAssemblerV2::IngestResult::completed) {
        return complete_listener_m1_to_proofs(now, result);
    }

    // Partial M1: emit SLICE_ACK subject to 3.0x pre-auth UDP payload budget.
    const auto ack_cif = build_hsv5_cif(hsv5_request_conclusion,
        config_.listener_discovery_socket_id, validated_cookie_);
    std::vector<std::byte> ack_pkt;
    if (encode_slice_ack_datagram(config_.suite_id, 1U,
            assembler_.received_bitmap(), ack_cif, peer_socket_id_,
            tx_timestamp_seq_++, ack_pkt)
        == Error::none) {
        (void)try_emit_pre_auth(ack_pkt, result);
    }
    return result;
}

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::complete_listener_m1_to_proofs(
    TimePoint now, Result& result) noexcept
{
    M1Body m1 {};
    Error err = decode_m1_body(assembler_.assembled_body(), m1);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    if (m1.suite_id != config_.suite_id || m1.mode_flags != config_.mode_flags
        || !constant_time_equal(m1.nonce_c, nonce_c_)
        || !constant_time_equal(m1.key_id_c, peer_key_id_)
        || !constant_time_equal(
            m1.key_id_l, config_.local_credentials->key_id())) {
        fail(Error::authentication_failure, result);
        return result;
    }

    // 1. Compute group_ctx_hash, ctx_hdr, and T_1.
    const bool group_profile =
        (config_.mode_flags & mode_flag_group_profile) != 0U;
    Digest384 group_ctx {};
    err = compute_group_context_for_m1(
        provider_, group_profile, m1_neg_, group_ctx);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    std::array<std::byte, context_header_size> ctx_hdr {};
    err = build_context_header(peer_socket_id_,
        config_.listener_discovery_socket_id, config_.mode_flags, group_ctx,
        ctx_hdr);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    Digest384 t1 {};
    err = key_schedule_.compute_t1(
        ctx_hdr, assembler_.hsv5_env(), assembler_.assembled_body(), t1);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // 2. Validate Caller's ephemeral keys (ML-KEM modulus + canonical classical).
    const SuiteParameters params = suite_parameters(config_.suite_id);
    err = provider_.validate_mlkem_encapsulation_key(
        params.mlkem, m1.eph_ek_pq_c);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // 3. Static decapsulation via label-scoped PeerCredentialsV2 -> Z_statL.
    err = config_.local_credentials->decapsulate_combine(
        KemPurpose::stat_l, m1.auth_pk_t_to_l, m1.ct_pq_stat_l, z_stat_l_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // 4. Ephemeral encapsulation to Caller's (eph_pk_t_c, eph_ek_pq_c) -> Z_eph.
    std::vector<std::byte> eph_pk_t_l;
    std::vector<std::byte> ct_pq_eph;
    Secret48 z_eph {};
    err = encapsulate_classical_and_pq(provider_, config_.suite_id,
        KemPurpose::eph, m1.eph_pk_t_c, m1.eph_ek_pq_c, eph_pk_t_l, ct_pq_eph,
        z_eph);
    if (err != Error::none) {
        provider_.secure_erase(z_eph);
        fail(err, result);
        return result;
    }

    // 5. Static encapsulation to Caller's pinned key -> Z_statC.
    std::vector<std::byte> auth_pk_t_to_c;
    std::vector<std::byte> ct_pq_stat_c;
    err = encapsulate_classical_and_pq(provider_, config_.suite_id,
        KemPurpose::stat_c, matched_pin_->static_pk_t,
        matched_pin_->static_ek_pq, auth_pk_t_to_c, ct_pq_stat_c, z_stat_c_);
    if (err != Error::none) {
        provider_.secure_erase(z_eph);
        fail(err, result);
        return result;
    }

    // 6. Extract PRK_1 (erasing z_eph and z_stat_l immediately).
    Digest384 prk1 {};
    err = key_schedule_.extract_prk1(z_eph, z_stat_l_, prk1);
    provider_.secure_erase(z_eph);
    provider_.secure_erase(z_stat_l_);
    provider_.secure_erase(prk1);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // 7. Fresh non-zero nonce_L != nonce_C, build M2 Slice-0 hsv5_env_M2 & M2_confirm.
    err = generate_non_zero_nonce(provider_, nonce_l_, &nonce_c_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    M2Body m2 {};
    m2.suite_id = config_.suite_id;
    m2.nonce_l = nonce_l_;
    m2.eph_pk_t_l = std::move(eph_pk_t_l);
    m2.ct_pq_eph = std::move(ct_pq_eph);
    m2.auth_pk_t_to_c = std::move(auth_pk_t_to_c);
    m2.ct_pq_stat_c = std::move(ct_pq_stat_c);

    std::vector<std::byte> m2_no_confirm;
    err = encode_m2_body_without_confirm(m2, m2_no_confirm);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    std::vector<std::byte> companions;
    err = build_slice0_companion_exts(false, companions);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    const auto m2_cif = build_hsv5_cif(
        hsv5_request_conclusion, local_socket_id_, validated_cookie_);
    std::vector<std::byte> hsv5_env_m2;
    err = build_hsv5_env(m2_cif, companions, hsv5_env_m2);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    err = parse_hsv5_env_negotiation(
        hsv5_env_m2, 0x0002U, group_profile, m2_neg_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    if (group_profile && m2_neg_.group.group_type != m1_neg_.group.group_type) {
        fail(Error::invalid_extension, result);
        return result;
    }

    Digest384 t2 {}, k_confirm_l {}, m2_confirm {};
    err = key_schedule_.compute_m2_confirm(
        hsv5_env_m2, m2_no_confirm, t2, k_confirm_l, m2_confirm);
    provider_.secure_erase(k_confirm_l);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    m2.m2_confirm = m2_confirm;

    // Advance key schedule to PRK_master now so z_stat_c and passphrase can be
    // zeroized immediately before waiting for M3.
    const bool psk_empty = (config_.mode_flags & mode_flag_psk_empty) != 0U;
    err = key_schedule_.advance_to_master(
        z_stat_c_, psk_empty, config_.passphrase, nonce_c_, nonce_l_);
    provider_.secure_erase(z_stat_c_);
    if (!config_.passphrase.empty()) {
        provider_.secure_erase(config_.passphrase);
    }
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    std::vector<std::byte> m2_wire;
    err = encode_m2_body(m2, m2_wire);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    const std::size_t peer_mtu =
        (m1_neg_.mtu >= 512U && m1_neg_.mtu <= max_v2_handshake_datagram_bytes)
        ? std::min<std::size_t>(config_.mtu, m1_neg_.mtu)
        : config_.mtu;
    FragmentedFlightV2 frag {};
    err = fragment_flight_v2(config_.suite_id, SliceMessageType::m2, m2_wire,
        m2_cif, companions, peer_socket_id_, tx_timestamp_seq_++, peer_mtu,
        assembler_.received_bitmap(), frag);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    cached_m2_slices_ = std::move(frag.datagrams);
    state_ = State::proofs;
    last_progress_ = now;
    result.state_changed = true;
    result.made_progress = true;

    for (const auto& pkt : cached_m2_slices_) {
        if (!try_emit_pre_auth(pkt, result)) {
            break;
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// Receive dispatcher
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result PeerAuthenticationV2Handshake::receive(
    std::span<const std::byte> datagram, TimePoint now) noexcept
{
    Result result {};
    if (state_ == State::fresh || state_ == State::failed) {
        result.error = Error::invalid_state;
        return result;
    }
    // Enforce hard deadlines before processing.
    if ((state_ == State::reassembling_m1 || state_ == State::proofs)
        && now >= setup_deadline_) {
        result.timed_out = true;
        fail(Error::would_block, result);
        return result;
    }
    if (state_ == State::keys && now >= keys_deadline_) {
        result.timed_out = true;
        fail(Error::would_block, result);
        return result;
    }

    if (config_.is_caller) {
        if (state_ == State::proofs) {
            return handle_caller_in_proofs(datagram, now);
        }
        return handle_in_keys_or_connected(datagram, now);
    }

    if (state_ == State::reassembling_m1) {
        return handle_listener_reassembling_m1(datagram, now);
    }
    if (state_ == State::proofs) {
        return handle_listener_in_proofs(datagram, now);
    }
    return handle_in_keys_or_connected(datagram, now);
}

// ---------------------------------------------------------------------------
// Caller in Proofs: M2 reassembly, M2_confirm verification, -> Keys
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::handle_caller_in_proofs(
    std::span<const std::byte> datagram, TimePoint now) noexcept
{
    Result result {};

    // Draft-11 §3.6 item 1: tolerate up to 4 unauthenticated rejections or
    // malformed CONCLUSION packets; fail on the 5th.
    std::int32_t rej_reason = 0;
    if (is_unverified_hsv5_rejection(datagram, rej_reason)) {
        ++unverified_rejection_count_;
        if (unverified_rejection_count_ > max_unverified_rejections_tolerated) {
            fail(Error::invalid_handshake_value, result, rej_reason);
        }
        return result;
    }

    ParsedV2HandshakeDatagram parsed {};
    Error err = decode_v2_handshake_datagram(
        datagram, parsed, static_cast<std::uint8_t>(cached_m1_slices_.size()));
    if (err != Error::none) {
        // Strict v2 downgrade refusal (§3.3): a valid CONCLUSION lacking 0x7f1a
        // or carrying forbidden legacy extensions counts as an unverified
        // malformed/downgrade response (tolerated up to 4 times on Caller).
        ++unverified_rejection_count_;
        if (unverified_rejection_count_ > max_unverified_rejections_tolerated) {
            fail(err, result);
        }
        return result;
    }

    if (parsed.syn_cookie != validated_cookie_
        || parsed.dest_socket_id != local_socket_id_) {
        return result;
    }

    // Handle SLICE_ACK for M1.
    if (parsed.slice_header.msg_type == SliceMessageType::slice_ack) {
        if (parsed.slice_header.flight_seq != 1U
            || parsed.slice_header.suite_id
                != static_cast<std::uint16_t>(config_.suite_id)) {
            return result;
        }
        const std::uint8_t newly_acked = static_cast<std::uint8_t>(
            parsed.slice_header.ack_bitmap & ~peer_acked_bitmap_);
        if (newly_acked != 0U) {
            peer_acked_bitmap_ = static_cast<std::uint8_t>(
                peer_acked_bitmap_ | parsed.slice_header.ack_bitmap);
            last_progress_ = now;
            result.made_progress = true;
        }
        // Selectively retransmit only unacknowledged M1 slices immediately.
        for (std::size_t i = 0U; i < cached_m1_slices_.size(); ++i) {
            if ((peer_acked_bitmap_ & static_cast<std::uint8_t>(1U << i))
                == 0U) {
                try {
                    result.outgoing.push_back(cached_m1_slices_[i]);
                } catch (...) {
                    fail(Error::cryptographic_failure, result);
                    return result;
                }
            }
        }
        return result;
    }

    if (parsed.slice_header.msg_type != SliceMessageType::m2
        || parsed.slice_header.suite_id
            != static_cast<std::uint16_t>(config_.suite_id)) {
        ++unverified_rejection_count_;
        if (unverified_rejection_count_ > max_unverified_rejections_tolerated) {
            fail(Error::invalid_handshake_value, result);
        }
        return result;
    }

    if (parsed.sender_socket_id == 0U
        || parsed.sender_socket_id == local_socket_id_) {
        ++unverified_rejection_count_;
        if (unverified_rejection_count_ > max_unverified_rejections_tolerated) {
            fail(Error::invalid_handshake_value, result);
        }
        return result;
    }
    if (assembler_.initialized()
        && parsed.sender_socket_id != peer_socket_id_) {
        return result;
    }
    if (!assembler_.initialized()) {
        peer_socket_id_ = parsed.sender_socket_id;
    }

    const auto ingest_status = assembler_.ingest(
        parsed.slice_header, parsed.slice_body, parsed.hsv5_env);
    if (ingest_status == FlightAssemblerV2::IngestResult::abort_mismatch) {
        fail(Error::authentication_failure, result);
        return result;
    }
    if (ingest_status == FlightAssemblerV2::IngestResult::invalid) {
        ++unverified_rejection_count_;
        if (unverified_rejection_count_ > max_unverified_rejections_tolerated) {
            fail(Error::invalid_handshake_value, result);
        }
        return result;
    }
    if (ingest_status == FlightAssemblerV2::IngestResult::duplicate) {
        // Do NOT advance last_progress on duplicate slice.
        return result;
    }

    last_progress_ = now;
    result.made_progress = true;

    if (ingest_status == FlightAssemblerV2::IngestResult::accepted_new) {
        // Send SLICE_ACK for M2 so Listener knows which slices arrived.
        const auto ack_cif = build_hsv5_cif(
            hsv5_request_conclusion, local_socket_id_, validated_cookie_);
        std::vector<std::byte> ack_pkt;
        if (encode_slice_ack_datagram(config_.suite_id, 2U,
                assembler_.received_bitmap(), ack_cif, peer_socket_id_,
                tx_timestamp_seq_++, ack_pkt)
            == Error::none) {
            try {
                result.outgoing.push_back(std::move(ack_pkt));
            } catch (...) {
                fail(Error::cryptographic_failure, result);
            }
        }
        return result;
    }

    // M2 complete! Validate Slice-0 hsv5_env_M2 and decode M2Body.
    const bool group_profile =
        (config_.mode_flags & mode_flag_group_profile) != 0U;
    err = parse_hsv5_env_negotiation(
        assembler_.hsv5_env(), 0x0002U, group_profile, m2_neg_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    if (m2_neg_.socket_id == 0U || m2_neg_.socket_id == local_socket_id_) {
        fail(Error::invalid_handshake_value, result);
        return result;
    }
    if (group_profile && m2_neg_.group.group_type != m1_neg_.group.group_type) {
        fail(Error::invalid_extension, result);
        return result;
    }
    peer_socket_id_ = m2_neg_.socket_id;

    M2Body m2 {};
    err = decode_m2_body(assembler_.assembled_body(), m2);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    if (m2.suite_id != config_.suite_id || is_all_zero(m2.nonce_l)
        || constant_time_equal(m2.nonce_l, nonce_c_)) {
        fail(Error::authentication_failure, result);
        return result;
    }
    nonce_l_ = m2.nonce_l;

    // 1. Ephemeral decapsulation -> Z_eph, immediately erasing ephemeral private keys.
    const SuiteParameters params = suite_parameters(config_.suite_id);
    std::array<std::byte, 48> ss_t_buf {};
    std::array<std::byte, 32> ss_pq {};
    const std::span<std::byte> ss_t(ss_t_buf.data(), params.classical_ss_size);
    std::vector<std::byte> eph_pk_t_c;
    std::vector<std::byte> eph_ek_pq_c;
    try {
        eph_pk_t_c.resize(params.classical_pk_size);
        eph_ek_pq_c.resize(params.pq_ek_size);
    } catch (...) {
        fail(Error::cryptographic_failure, result);
        return result;
    }

    if (config_.suite_id == SuiteId::x25519_mlkem768_sha384) {
        if (eph_x_c_ == nullptr) {
            fail(Error::invalid_state, result);
            return result;
        }
        err = eph_x_c_->public_key(
            std::span<std::byte, 32>(eph_pk_t_c.data(), 32U));
        if (err == Error::none) {
            err = eph_x_c_->agree(
                std::span<const std::byte, 32>(m2.eph_pk_t_l.data(), 32U),
                std::span<std::byte, 32>(ss_t_buf.data(), 32U));
        }
        eph_x_c_.reset();
    } else {
        if (eph_p_c_ == nullptr) {
            fail(Error::invalid_state, result);
            return result;
        }
        err = eph_p_c_->public_key(
            std::span<std::byte, 97>(eph_pk_t_c.data(), 97U));
        if (err == Error::none) {
            err = eph_p_c_->agree(
                std::span<const std::byte, 97>(m2.eph_pk_t_l.data(), 97U),
                std::span<std::byte, 48>(ss_t_buf.data(), 48U));
        }
        eph_p_c_.reset();
    }
    if (err != Error::none || eph_pq_c_ == nullptr) {
        provider_.secure_erase(ss_t_buf);
        eph_pq_c_.reset();
        fail(err == Error::none ? Error::invalid_state : err, result);
        return result;
    }
    std::size_t ek_written = 0U;
    err = eph_pq_c_->encapsulation_key(eph_ek_pq_c, ek_written);
    if (err == Error::none && ek_written == params.pq_ek_size) {
        err = eph_pq_c_->decapsulate(m2.ct_pq_eph, ss_pq);
    }
    eph_pq_c_.reset();
    if (err != Error::none) {
        provider_.secure_erase(ss_t_buf);
        provider_.secure_erase(ss_pq);
        fail(err, result);
        return result;
    }

    Secret48 z_eph {};
    err = combine_pqt(provider_, config_.suite_id, KemPurpose::eph, ss_t,
        m2.eph_pk_t_l, eph_pk_t_c, ss_pq, m2.ct_pq_eph, eph_ek_pq_c, z_eph);
    provider_.secure_erase(ss_t_buf);
    provider_.secure_erase(ss_pq);
    if (err != Error::none) {
        provider_.secure_erase(z_eph);
        fail(err, result);
        return result;
    }

    // 2. Extract PRK_1 and verify M2_confirm BEFORE touching static_sk_C or PSK (§4.3 item 2)!
    Digest384 prk1 {};
    err = key_schedule_.extract_prk1(z_eph, z_stat_l_, prk1);
    provider_.secure_erase(z_eph);
    provider_.secure_erase(z_stat_l_);
    provider_.secure_erase(prk1);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    std::vector<std::byte> m2_no_confirm;
    err = encode_m2_body_without_confirm(m2, m2_no_confirm);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    err = key_schedule_.verify_m2_confirm(
        assembler_.hsv5_env(), m2_no_confirm, m2.m2_confirm);
    if (err != Error::none) {
        fail(Error::authentication_failure, result);
        return result;
    }

    // 3. M2_confirm verified! Now decapsulate Z_statC via PeerCredentialsV2.
    err = config_.local_credentials->decapsulate_combine(
        KemPurpose::stat_c, m2.auth_pk_t_to_c, m2.ct_pq_stat_c, z_stat_c_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    const bool psk_empty = (config_.mode_flags & mode_flag_psk_empty) != 0U;
    err = key_schedule_.advance_to_master(
        z_stat_c_, psk_empty, config_.passphrase, nonce_c_, nonce_l_);
    provider_.secure_erase(z_stat_c_);
    if (!config_.passphrase.empty()) {
        provider_.secure_erase(config_.passphrase);
    }
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // 4. Build M3 HSv5 AGREEMENT envelope, compute M3_confirm & operational keys.
    const auto m3_cif = build_hsv5_cif(
        hsv5_request_agreement, local_socket_id_, validated_cookie_);
    std::vector<std::byte> hsv5_env_m3;
    err = build_hsv5_env(m3_cif, {}, hsv5_env_m3);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    Digest384 t3 {}, k_confirm_c {}, m3_confirm {};
    err = key_schedule_.compute_m3_confirm(
        hsv5_env_m3, t3, k_confirm_c, m3_confirm);
    provider_.secure_erase(k_confirm_c);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }
    err = key_schedule_.finalize_operational_keys();
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    FragmentedFlightV2 m3_frag {};
    err = fragment_flight_v2(config_.suite_id, SliceMessageType::m3, m3_confirm,
        m3_cif, {}, peer_socket_id_, tx_timestamp_seq_++, config_.mtu,
        assembler_.received_bitmap(), m3_frag);
    if (err != Error::none || m3_frag.datagrams.size() != 1U) {
        fail(err == Error::none ? Error::cryptographic_failure : err, result);
        return result;
    }
    cached_m3_datagram_ = std::move(m3_frag.datagrams[0]);

    err = init_operational_session(m1_neg_, m2_neg_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // 5. Transition Proofs -> Keys, emit M3 (+ KMREQ_V2(1) back-to-back if CALLER_TX_DATA).
    state_ = State::keys;
    keys_deadline_ = setup_deadline_;
    next_flight_retry_ = now + flight_retry_interval;
    result.state_changed = true;
    try {
        result.outgoing.push_back(cached_m3_datagram_);
    } catch (...) {
        fail(Error::cryptographic_failure, result);
        return result;
    }

    if (session_->publication_gate_.tx_enabled()) {
        std::vector<std::byte> kmreq_pkt;
        err = build_wrapped_kmreq_v2(kmreq_pkt);
        if (err != Error::none) {
            fail(err, result);
            return result;
        }
        try {
            result.outgoing.push_back(std::move(kmreq_pkt));
        } catch (...) {
            fail(Error::cryptographic_failure, result);
            return result;
        }
        const auto retry_iv =
            std::clamp(config_.smoothed_rtt, kmreq_retry_min, kmreq_retry_max);
        next_kmreq_retry_ = now + retry_iv;
    }

    return result;
}

// ---------------------------------------------------------------------------
// Listener in ReassemblingM1
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::handle_listener_reassembling_m1(
    std::span<const std::byte> datagram, TimePoint now) noexcept
{
    Result result {};
    pre_auth_budget_.record_received(datagram.size());

    ParsedV2HandshakeDatagram parsed {};
    const Error err = decode_v2_handshake_datagram(datagram, parsed);
    if (err != Error::none) {
        return result;
    }
    if (parsed.slice_header.msg_type != SliceMessageType::m1
        || parsed.slice_header.suite_id
            != static_cast<std::uint16_t>(config_.suite_id)
        || parsed.sender_socket_id != peer_socket_id_
        || parsed.syn_cookie != validated_cookie_) {
        return result;
    }

    const auto ingest_status = assembler_.ingest(
        parsed.slice_header, parsed.slice_body, parsed.hsv5_env);
    if (ingest_status == FlightAssemblerV2::IngestResult::abort_mismatch) {
        fail(Error::authentication_failure, result);
        return result;
    }
    if (ingest_status == FlightAssemblerV2::IngestResult::invalid) {
        return result;
    }
    if (ingest_status == FlightAssemblerV2::IngestResult::duplicate) {
        // Draft-11 §3.5 RV-L-2: duplicate retransmissions MUST NOT advance
        // last_progress; still re-emit SLICE_ACK subject to 3.0x budget.
        const auto ack_cif = build_hsv5_cif(hsv5_request_conclusion,
            config_.listener_discovery_socket_id, validated_cookie_);
        std::vector<std::byte> ack_pkt;
        if (encode_slice_ack_datagram(config_.suite_id, 1U,
                assembler_.received_bitmap(), ack_cif, peer_socket_id_,
                tx_timestamp_seq_++, ack_pkt)
            == Error::none) {
            (void)try_emit_pre_auth(ack_pkt, result);
        }
        return result;
    }

    last_progress_ = now;
    result.made_progress = true;

    if (ingest_status == FlightAssemblerV2::IngestResult::completed) {
        return complete_listener_m1_to_proofs(now, result);
    }

    const auto ack_cif = build_hsv5_cif(hsv5_request_conclusion,
        config_.listener_discovery_socket_id, validated_cookie_);
    std::vector<std::byte> ack_pkt;
    if (encode_slice_ack_datagram(config_.suite_id, 1U,
            assembler_.received_bitmap(), ack_cif, peer_socket_id_,
            tx_timestamp_seq_++, ack_pkt)
        == Error::none) {
        (void)try_emit_pre_auth(ack_pkt, result);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Listener in Proofs: cached M2 retries, early 0x7f05 drop, M3 verification
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::handle_listener_in_proofs(
    std::span<const std::byte> datagram, TimePoint now) noexcept
{
    Result result {};

    // Draft-11 §3.6 item 3 (RV-L-4): If an 0x7f05 ACP1 v2 packet arrives at
    // Listener while still in Proofs (due to UDP reordering of back-to-back M3
    // and KMREQ_V2(1)), silently drop it WITHOUT incrementing malformed_m3_count_.
    if (is_acp1_v2_envelope(datagram)) {
        return result;
    }

    pre_auth_budget_.record_received(datagram.size());

    ParsedV2HandshakeDatagram parsed {};
    Error err = decode_v2_handshake_datagram(
        datagram, parsed, static_cast<std::uint8_t>(cached_m2_slices_.size()));
    if (err != Error::none) {
        ++malformed_m3_count_;
        if (malformed_m3_count_ > max_malformed_m3_tolerated) {
            fail(Error::authentication_failure, result);
        }
        return result;
    }

    if (parsed.sender_socket_id != peer_socket_id_
        || parsed.syn_cookie != validated_cookie_) {
        return result;
    }

    // Byte-identical M1 retransmission -> re-emit unacked cached M2 slices
    // (subject to 3.0x UDP budget); mismatched M1 slice aborts!
    if (parsed.slice_header.msg_type == SliceMessageType::m1) {
        const auto check = assembler_.ingest(
            parsed.slice_header, parsed.slice_body, parsed.hsv5_env);
        if (check == FlightAssemblerV2::IngestResult::abort_mismatch) {
            fail(Error::authentication_failure, result);
            return result;
        }
        if (check == FlightAssemblerV2::IngestResult::duplicate) {
            for (std::size_t i = 0U; i < cached_m2_slices_.size(); ++i) {
                if ((peer_acked_bitmap_ & static_cast<std::uint8_t>(1U << i))
                    == 0U) {
                    if (!try_emit_pre_auth(cached_m2_slices_[i], result)) {
                        break;
                    }
                }
            }
        }
        return result;
    }

    // Handle SLICE_ACK for M2 (advances last_progress ONLY on newly set bits).
    if (parsed.slice_header.msg_type == SliceMessageType::slice_ack) {
        if (parsed.slice_header.flight_seq != 2U
            || parsed.slice_header.suite_id
                != static_cast<std::uint16_t>(config_.suite_id)) {
            return result;
        }
        const std::uint8_t newly_acked = static_cast<std::uint8_t>(
            parsed.slice_header.ack_bitmap & ~peer_acked_bitmap_);
        if (newly_acked != 0U) {
            peer_acked_bitmap_ = static_cast<std::uint8_t>(
                peer_acked_bitmap_ | parsed.slice_header.ack_bitmap);
            last_progress_ = now;
            result.made_progress = true;
        }
        for (std::size_t i = 0U; i < cached_m2_slices_.size(); ++i) {
            if ((peer_acked_bitmap_ & static_cast<std::uint8_t>(1U << i))
                == 0U) {
                if (!try_emit_pre_auth(cached_m2_slices_[i], result)) {
                    break;
                }
            }
        }
        return result;
    }

    // Must be M3 (AGREEMENT carrying 48-byte M3_confirm).
    if (parsed.slice_header.msg_type != SliceMessageType::m3
        || parsed.slice_header.suite_id
            != static_cast<std::uint16_t>(config_.suite_id)
        || parsed.dest_socket_id != local_socket_id_
        || parsed.slice_body.size() != 48U) {
        ++malformed_m3_count_;
        if (malformed_m3_count_ > max_malformed_m3_tolerated) {
            fail(Error::authentication_failure, result);
        }
        return result;
    }

    // Syntactically valid M3: MAC mismatch aborts IMMEDIATELY with uniform error!
    err = key_schedule_.verify_m3_confirm(parsed.hsv5_env,
        std::span<const std::byte, 48>(parsed.slice_body.data(), 48U));
    if (err != Error::none) {
        fail(Error::authentication_failure, result);
        return result;
    }
    err = key_schedule_.finalize_operational_keys();
    if (err != Error::none) {
        fail(Error::authentication_failure, result);
        return result;
    }

    std::copy_n(parsed.slice_body.begin(), 48U, verified_m3_confirm_.begin());
    has_verified_m3_confirm_ = true;

    err = init_operational_session(m1_neg_, m2_neg_);
    if (err != Error::none) {
        fail(err, result);
        return result;
    }

    // Transition Proofs -> Keys with keys_deadline = min(setup_deadline, now + clamp(timeout, 1s, 5s)).
    state_ = State::keys;
    last_progress_ = now;
    const auto clamped_keys = std::clamp(
        config_.connect_timeout, keys_deadline_min, keys_deadline_max);
    keys_deadline_ = std::min(setup_deadline_, now + clamped_keys);
    result.state_changed = true;
    result.made_progress = true;

    // If LISTENER_TX_DATA == 1, immediately emit 0x7f05-wrapped KMREQ_V2(1) and
    // arm Listener's own independent KMREQ_V2 retry timer (§3.6 item 3).
    if (session_->publication_gate_.tx_enabled()) {
        std::vector<std::byte> kmreq_pkt;
        err = build_wrapped_kmreq_v2(kmreq_pkt);
        if (err != Error::none) {
            fail(err, result);
            return result;
        }
        try {
            result.outgoing.push_back(std::move(kmreq_pkt));
        } catch (...) {
            fail(Error::cryptographic_failure, result);
            return result;
        }
        const auto retry_iv =
            std::clamp(config_.smoothed_rtt, kmreq_retry_min, kmreq_retry_max);
        next_kmreq_retry_ = now + retry_iv;
    }

    return result;
}

// ---------------------------------------------------------------------------
// Keys & Connected: ACP1 v2 allow-list, KMREQ_V2/KMRSP_V2, publication gate
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result
PeerAuthenticationV2Handshake::handle_in_keys_or_connected(
    std::span<const std::byte> datagram, TimePoint now) noexcept
{
    Result result {};
    if (session_ == nullptr || datagram.size() < srt_ctrl_header_size) {
        return result;
    }

    const std::uint32_t word0 = read_u32_be(datagram, 0U);
    // Early DATA packet arriving while still in Keys: silently drop with zero
    // state mutation (§3.6 item 4).
    if ((word0 & 0x80000000U) == 0U) {
        return result;
    }

    // Strict allow-list stripping defense (§4.4 item 4): ONLY valid 0x7f05
    // ACP1 v2 envelopes or idempotent HSv5 Handshake carrying 0x7f1a are allowed.
    if (!Acp1V2Authenticator::is_allowed_unwrapped_control(datagram)) {
        return result;
    }

    // (b) Idempotent HSv5 Handshake carrying 0x7f1a.
    const std::uint16_t ctrl_type =
        static_cast<std::uint16_t>((word0 >> 16U) & 0x7fffU);
    if (ctrl_type == 0x0000U) {
        ParsedV2HandshakeDatagram parsed {};
        if (decode_v2_handshake_datagram(datagram, parsed) != Error::none) {
            return result;
        }
        if (config_.is_caller) {
            // Duplicate M2 while Caller is still in Keys -> retransmit cached M3.
            if (state_ == State::keys
                && parsed.slice_header.msg_type == SliceMessageType::m2
                && !cached_m3_datagram_.empty()) {
                try {
                    result.outgoing.push_back(cached_m3_datagram_);
                } catch (...) {
                    fail(Error::cryptographic_failure, result);
                }
            }
        } else {
            // Duplicate valid M3 on Listener in Keys or Connected -> idempotent
            // no-op (zero key/counter reset; never let a forged M3 tear down).
            if (parsed.slice_header.msg_type == SliceMessageType::m3
                && parsed.slice_body.size() == 48U && has_verified_m3_confirm_
                && constant_time_equal(
                    parsed.slice_body, verified_m3_confirm_)) {
                // Re-emit KMREQ_V2(1) under fresh ctrl_seq if still awaiting KMRSP.
                if (state_ == State::keys && has_cached_initial_kmreq_
                    && session_->tx_rotation_.pending_km_seq == 1ULL) {
                    std::vector<std::byte> kmreq_pkt;
                    if (build_wrapped_kmreq_v2(kmreq_pkt) == Error::none) {
                        try {
                            result.outgoing.push_back(std::move(kmreq_pkt));
                        } catch (...) {
                            fail(Error::cryptographic_failure, result);
                        }
                    }
                }
            }
        }
        return result;
    }

    // (a) 0x7f05 ACP1 v2 envelope.
    std::span<const std::byte> inner {};
    if (session_->acp1_.open_control(datagram, inner) != Error::none) {
        return result;
    }
    if (inner.size() < srt_ctrl_header_size) {
        return result;
    }
    const std::uint32_t inner_w0 = read_u32_be(inner, 0U);
    if ((inner_w0 & 0x80000000U) == 0U) {
        return result;
    }
    const std::uint16_t inner_type =
        static_cast<std::uint16_t>((inner_w0 >> 16U) & 0x7fffU);
    const std::uint16_t inner_subtype =
        static_cast<std::uint16_t>(inner_w0 & 0xffffU);
    const std::uint32_t inner_dest = read_u32_be(inner, 12U);
    if (inner_type != 0x7fffU || inner_dest != local_socket_id_) {
        return result;
    }

    const std::span<const std::byte> cif = inner.subspan(srt_ctrl_header_size);
    const std::uint8_t peer_role =
        config_.is_caller ? sender_role_listener : sender_role_caller;

    if (inner_subtype == kmreq_v2_control_subtype) {
        if (cif.size() != kmreq_v2_cif_size) {
            return result;
        }
        const std::uint64_t km_seq = read_u64_be(cif, 0U);
        const auto previous_seq =
            session_->rx_rotation_.highest_accepted_km_seq;
        const auto km_res =
            session_->process_kmreq(cif.first<kmreq_v2_cif_size>(), now);
        if (km_res == KmProcessingResult::abort) {
            fail(Error::authentication_failure, result);
            return result;
        }
        if (km_res == KmProcessingResult::accepted) {
            std::vector<std::byte> kmrsp_pkt;
            const Error enc_err = session_->build_wrapped_kmrsp_v2(
                km_seq, km_status_ok, kmrsp_pkt);
            if (enc_err != Error::none) {
                fail(enc_err, result);
                return result;
            }
            try {
                result.outgoing.push_back(std::move(kmrsp_pkt));
            } catch (...) {
                fail(Error::cryptographic_failure, result);
                return result;
            }
            // A retry still needs a fresh response, but installs no new key.
            if (km_seq == previous_seq) {
                return result;
            }
            last_progress_ = now;
            result.made_progress = true;
            if (state_ == State::keys
                && session_->publication_gate_.connected()) {
                state_ = State::connected;
                result.connected = true;
                result.state_changed = true;
                if (nonce_registered_
                    && config_.outbound_nonce_registry != nullptr) {
                    config_.outbound_nonce_registry->unregister_nonce(nonce_c_);
                    nonce_registered_ = false;
                }
            }
        }
        return result;
    }

    if (inner_subtype == kmrsp_v2_control_subtype) {
        if (cif.size() != kmrsp_v2_cif_size) {
            return result;
        }
        const std::uint64_t km_seq = read_u64_be(cif, 0U);
        const std::uint32_t km_status = read_u32_be(cif, 8U);
        const auto kmrsp_mac =
            std::span<const std::byte, 48>(cif.data() + 12U, 48U);
        const KmProcessingResult km_res = session_->tx_rotation_.on_kmrsp(
            provider_, session_->keys_.k_session, local_socket_id_, km_seq,
            km_status, kmrsp_mac, peer_role);
        if (km_res == KmProcessingResult::abort) {
            fail(Error::authentication_failure, result);
            return result;
        }
        if (km_res == KmProcessingResult::accepted) {
            if (km_seq == 1ULL) {
                provider_.secure_erase(cached_initial_kmreq_cif_);
                has_cached_initial_kmreq_ = false;
            }
            last_progress_ = now;
            result.made_progress = true;
            if (state_ == State::keys
                && session_->publication_gate_.connected()) {
                state_ = State::connected;
                result.connected = true;
                result.state_changed = true;
                if (nonce_registered_
                    && config_.outbound_nonce_registry != nullptr) {
                    config_.outbound_nonce_registry->unregister_nonce(nonce_c_);
                    nonce_registered_ = false;
                }
            }
        }
        return result;
    }

    return result;
}

// ---------------------------------------------------------------------------
// Periodic timer tick: deadlines and independent M1/M3/KMREQ_V2 retries
// ---------------------------------------------------------------------------

PeerAuthenticationV2Handshake::Result PeerAuthenticationV2Handshake::tick(
    TimePoint now) noexcept
{
    Result result {};
    if (state_ == State::fresh || state_ == State::failed
        || state_ == State::connected) {
        return result;
    }

    if ((state_ == State::reassembling_m1 || state_ == State::proofs)
        && now >= setup_deadline_) {
        result.timed_out = true;
        fail(Error::would_block, result);
        return result;
    }
    if (state_ == State::keys && now >= keys_deadline_) {
        result.timed_out = true;
        fail(Error::would_block, result);
        return result;
    }

    // Caller Proofs: retransmit unacked cached M1 slices, or advance to the
    // next eligible trusted pin with a fresh nonce and ephemeral keys once
    // the current pin's silent-drop retry budget expires before any SLICE_ACK
    // or M2 arrives.
    if (config_.is_caller && state_ == State::proofs
        && now >= next_flight_retry_) {
        if (caller_candidate_pins_.size() > 1U && peer_acked_bitmap_ == 0U
            && !assembler_.initialized()
            && caller_pin_rotations_ < caller_max_pin_rotations_
            && caller_m1_retries_on_current_pin_
                >= caller_retries_before_rotate_) {
            caller_pin_index_ =
                (caller_pin_index_ + 1U) % caller_candidate_pins_.size();
            ++caller_pin_rotations_;
            caller_m1_retries_on_current_pin_ = 0U;
            if (!build_caller_m1_for_current_pin(now, result, true)) {
                return result;
            }
            next_flight_retry_ = now + flight_retry_interval;
            return result;
        }
        for (std::size_t i = 0U; i < cached_m1_slices_.size(); ++i) {
            if ((peer_acked_bitmap_ & static_cast<std::uint8_t>(1U << i))
                == 0U) {
                try {
                    result.outgoing.push_back(cached_m1_slices_[i]);
                } catch (...) {
                    fail(Error::cryptographic_failure, result);
                    return result;
                }
            }
        }
        ++caller_m1_retries_on_current_pin_;
        next_flight_retry_ = now + flight_retry_interval;
        return result;
    }

    // Keys state: Caller retries cached M3; BOTH Caller and Listener run their
    // own independent KMREQ_V2(1) retry timers under fresh ++tx_ctrl_seq (§3.6).
    if (state_ == State::keys && session_ != nullptr) {
        if (config_.is_caller && now >= next_flight_retry_
            && !cached_m3_datagram_.empty()) {
            try {
                result.outgoing.push_back(cached_m3_datagram_);
            } catch (...) {
                fail(Error::cryptographic_failure, result);
                return result;
            }
            next_flight_retry_ = now + flight_retry_interval;
        }
        if (has_cached_initial_kmreq_
            && session_->tx_rotation_.pending_km_seq == 1ULL
            && now >= next_kmreq_retry_) {
            std::vector<std::byte> kmreq_pkt;
            const Error err = build_wrapped_kmreq_v2(kmreq_pkt);
            if (err != Error::none) {
                fail(err, result);
                return result;
            }
            try {
                result.outgoing.push_back(std::move(kmreq_pkt));
            } catch (...) {
                fail(Error::cryptographic_failure, result);
                return result;
            }
            const auto retry_iv = std::clamp(
                config_.smoothed_rtt, kmreq_retry_min, kmreq_retry_max);
            next_kmreq_retry_ = now + retry_iv;
        }
    }

    return result;
}

std::shared_ptr<PeerAuthenticationV2Session>
PeerAuthenticationV2Handshake::release_session() noexcept
{
    if (state_ != State::connected || session_ == nullptr
        || session_released_) {
        return nullptr;
    }
    session_released_ = true;
    return session_;
}

std::shared_ptr<PeerAuthenticationV2Session>
PeerAuthenticationV2Handshake::session() const noexcept
{
    return (state_ == State::connected) ? session_ : nullptr;
}

// ---------------------------------------------------------------------------
// Bounded 64-slot Listener SetupContextPoolV2 (Draft-11 §3.5)
// ---------------------------------------------------------------------------

SetupContextPoolV2::SetupContextPoolV2(CryptoProvider& provider) noexcept
    : provider_(provider)
{
}

Error SetupContextPoolV2::configure(const SetupPoolConfigV2& config) noexcept
{
    if (config.listener_template.is_caller) {
        return Error::invalid_handshake_value;
    }
    if (config.max_concurrent == 0U
        || config.max_concurrent > max_concurrent_setups
        || config.max_per_ip == 0U || config.max_per_ip > config.max_concurrent
        || config.ipv6_prefix_bits < min_ipv6_prefix_bits
        || config.ipv6_prefix_bits > max_ipv6_prefix_bits) {
        return Error::invalid_handshake_value;
    }
    const Error err = validate_config_common(config.listener_template);
    if (err != Error::none) {
        return err;
    }
    try {
        config_ = config;
        trusted_pin_ids_.clear();
        trusted_pin_ids_.reserve(config_.listener_template.trusted_pins.size());
        for (const auto& pin : config_.listener_template.trusted_pins) {
            trusted_pin_ids_.push_back(pin.key_id);
        }
        slots_.clear();
        slots_.reserve(config_.max_concurrent);
        retry_routes_.fill({});
    } catch (...) {
        return Error::cryptographic_failure;
    }
    configured_ = true;
    return Error::none;
}

NormalizedPeerAddress SetupContextPoolV2::normalize_endpoint(
    const PeerEndpointKey& endpoint) const noexcept
{
    if (!endpoint.raw_address.is_ipv6) {
        return endpoint.raw_address;
    }
    return NormalizedPeerAddress::from_ipv6(
        endpoint.raw_address.bytes, config_.ipv6_prefix_bits);
}

std::uint32_t SetupContextPoolV2::allocate_child_socket_id(
    std::uint32_t caller_socket_id) noexcept
{
    for (std::size_t attempt = 0U; attempt < 1024U; ++attempt) {
        const std::uint32_t candidate = next_child_socket_id_++;
        if (next_child_socket_id_ == 0U) {
            next_child_socket_id_ = 0x20000001U;
        }
        if (candidate == 0U || candidate == caller_socket_id
            || candidate
                == config_.listener_template.listener_discovery_socket_id) {
            continue;
        }
        bool in_use = false;
        for (const auto& entry : slots_) {
            if (entry.accepted_socket_id == candidate) {
                in_use = true;
                break;
            }
        }
        if (!in_use
            && std::none_of(retry_routes_.begin(), retry_routes_.end(),
                [candidate](const RetryRoute& route) {
                    return route.socket_id == candidate
                        && !route.session.expired();
                })) {
            return candidate;
        }
    }
    return 0U;
}

std::optional<std::size_t> SetupContextPoolV2::find_slot(
    const LookupKey& key) const noexcept
{
    for (std::size_t i = 0U; i < slots_.size(); ++i) {
        if (slots_[i].key == key) {
            return i;
        }
    }
    return std::nullopt;
}

std::optional<std::size_t> SetupContextPoolV2::find_slot_by_dest_socket(
    const PeerEndpointKey& endpoint,
    std::uint32_t dest_socket_id) const noexcept
{
    if (dest_socket_id == 0U) {
        return std::nullopt;
    }
    for (std::size_t i = 0U; i < slots_.size(); ++i) {
        if (slots_[i].key.endpoint == endpoint
            && slots_[i].accepted_socket_id == dest_socket_id) {
            return i;
        }
    }
    return std::nullopt;
}

std::size_t SetupContextPoolV2::count_for_address(
    const NormalizedPeerAddress& normalized) const noexcept
{
    std::size_t count = 0U;
    for (const auto& entry : slots_) {
        if (entry.normalized_ip == normalized) {
            ++count;
        }
    }
    return count;
}

void SetupContextPoolV2::publish(DispatchResult& out,
    PeerAuthenticationV2Handshake& handshake, const PeerEndpointKey& endpoint,
    TimePoint now) noexcept
{
    out.session = handshake.release_session();
    out.connected = out.session != nullptr;
    if (!out.connected || !out.session->publication_gate().rx_enabled()) {
        return;
    }

    // Keep an endpoint-bound route for a lost final response. Reuse an
    // expired entry first, then replace the one closest to expiry.
    auto* target = &retry_routes_.front();
    for (auto& route : retry_routes_) {
        if (route.expires <= now || route.session.expired()) {
            target = &route;
            break;
        }
        if (route.expires < target->expires) {
            target = &route;
        }
    }
    *target = RetryRoute {endpoint, out.session->local_socket_id(),
        now + keys_deadline_max, out.session};
}

bool SetupContextPoolV2::handle_initial_retry(DispatchResult& out,
    const PeerEndpointKey& endpoint, std::uint32_t dest_socket_id,
    std::span<const std::byte> datagram, TimePoint now) noexcept
{
    // Only classify here. Authenticate the envelope and the KM request below
    // using the live session, without consuming unrelated control packets.
    if (datagram.size()
            != acp1_v2_overhead + srt_ctrl_header_size + kmreq_v2_cif_size
        || !is_acp1_v2_envelope(datagram)
        || read_u32_be(datagram, acp1_v2_inner_offset)
            != (0xffff0000U | kmreq_v2_control_subtype)
        || read_u64_be(datagram, acp1_v2_inner_offset + srt_ctrl_header_size)
            != 1U) {
        return false;
    }
    for (const auto& route : retry_routes_) {
        if (route.socket_id != dest_socket_id || route.endpoint != endpoint
            || now >= route.expires) {
            continue;
        }
        auto session = route.session.lock();
        if (!session || session->rx_rotation_.highest_accepted_km_seq != 1U) {
            return false;
        }
        std::span<const std::byte> inner;
        if (session->open_control(datagram, inner) != Error::none
            || inner.size() != srt_ctrl_header_size + kmreq_v2_cif_size
            || read_u32_be(inner, 12U) != dest_socket_id
            || session->process_kmreq(inner.last<kmreq_v2_cif_size>(), now)
                != KmProcessingResult::accepted) {
            return true;
        }
        std::vector<std::byte> response;
        out.error = session->build_wrapped_kmrsp_v2(1U, km_status_ok, response);
        if (out.error == Error::none) {
            try {
                out.outgoing.push_back(std::move(response));
            } catch (...) {
                out.error = Error::cryptographic_failure;
            }
        }
        out.accepted_listener_socket_id = dest_socket_id;
        return true;
    }
    return false;
}

SetupContextPoolV2::DispatchResult SetupContextPoolV2::dispatch(
    const PeerEndpointKey& endpoint, std::span<const std::byte> datagram,
    TimePoint now, NewSetup new_setup) noexcept
{
    DispatchResult out {};
    if (!configured_ || datagram.size() < srt_ctrl_header_size) {
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    const std::uint32_t word0 = read_u32_be(datagram, 0U);
    if ((word0 & 0x80000000U) == 0U) {
        // Early DATA or unknown data packet: drop with zero work.
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }
    const std::uint16_t ctrl_type =
        static_cast<std::uint16_t>((word0 >> 16U) & 0x7fffU);
    const std::uint32_t dest_socket_id = read_u32_be(datagram, 12U);

    // 0x7f05 ACP1 v2 packets route strictly by (endpoint, accepted_socket_id).
    if (ctrl_type != 0x0000U) {
        const auto slot_idx =
            find_slot_by_dest_socket(endpoint, dest_socket_id);
        if (!slot_idx.has_value()) {
            if (handle_initial_retry(
                    out, endpoint, dest_socket_id, datagram, now)) {
                return out;
            }
            out.dropped_zero_work = true;
            ++total_zero_work_drops_;
            return out;
        }
        auto& entry = slots_[*slot_idx];
        auto res = entry.handshake->receive(datagram, now);
        out.error = res.error;
        out.outgoing = std::move(res.outgoing);
        out.accepted_listener_socket_id = entry.accepted_socket_id;
        if (res.connected) {
            publish(out, *entry.handshake, endpoint, now);
            slots_.erase(
                slots_.begin() + static_cast<std::ptrdiff_t>(*slot_idx));
        } else if (res.failed) {
            slots_.erase(
                slots_.begin() + static_cast<std::ptrdiff_t>(*slot_idx));
        }
        return out;
    }

    // Inspect borrowed bytes before allocating a setup or copying any payload.
    HandshakeDatagramViewV2 parsed {};
    const Error dec_err = inspect_v2_handshake_datagram(datagram, parsed);
    if (dec_err != Error::none) {
        // Route malformed M3 to existing slot by dest_socket_id if present so
        // its malformed_m3_count_ tracks it cleanly; otherwise drop zero-work.
        const auto slot_idx =
            find_slot_by_dest_socket(endpoint, dest_socket_id);
        if (!slot_idx.has_value()) {
            out.error = dec_err;
            out.dropped_zero_work = true;
            ++total_zero_work_drops_;
            return out;
        }
        auto& entry = slots_[*slot_idx];
        auto res = entry.handshake->receive(datagram, now);
        out.error = res.error;
        out.outgoing = std::move(res.outgoing);
        if (res.failed) {
            slots_.erase(
                slots_.begin() + static_cast<std::ptrdiff_t>(*slot_idx));
        }
        return out;
    }

    const LookupKey key {
        .endpoint = endpoint,
        .caller_socket_id = parsed.sender_socket_id,
        .syn_cookie = parsed.syn_cookie,
    };
    const auto existing = find_slot(key);
    if (existing.has_value()) {
        auto& entry = slots_[*existing];
        auto res = entry.handshake->receive(datagram, now);
        out.error = res.error;
        out.outgoing = std::move(res.outgoing);
        out.accepted_listener_socket_id = entry.accepted_socket_id;
        if (res.connected) {
            publish(out, *entry.handshake, endpoint, now);
            slots_.erase(
                slots_.begin() + static_cast<std::ptrdiff_t>(*existing));
        } else if (res.failed) {
            slots_.erase(
                slots_.begin() + static_cast<std::ptrdiff_t>(*existing));
        }
        return out;
    }

    // Draft-11 §3.5 item 4: M1 slice_idx > 0 (or SLICE_ACK / M3) without an
    // existing SetupContext MUST be dropped with 0 B allocation & 0 crypto ops.
    if (parsed.slice_header.msg_type != SliceMessageType::m1
        || parsed.slice_header.slice_idx != 0U) {
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    // The caller has not shown that this source can receive replies. Drop
    // before the slot quota is consulted, so it can neither take a slot nor
    // evict one.
    if (new_setup != NewSetup::allowed) {
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    // Zero-asymmetric-op pre-admission gate BEFORE checking/evicting slots!
    M1Prefix prefix {};
    const Error pfx_err = parse_m1_prefix(parsed.slice_body, prefix);
    if (pfx_err != Error::none) {
        out.error = pfx_err;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }
    M1PreAdmissionPolicy policy {};
    policy.expected_suite = config_.listener_template.suite_id;
    policy.expected_mode_flags = config_.listener_template.mode_flags;
    policy.local_key_id = config_.listener_template.local_credentials->key_id();
    policy.trusted_pins = trusted_pin_ids_;
    const auto* registry = config_.listener_template.outbound_nonce_registry;
    if (registry != nullptr
        && constant_time_equal(prefix.key_id_c, policy.local_key_id)
        && registry->contains(prefix.nonce_c)) {
        out.error = Error::authentication_failure;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }
    policy.caller_socket_id = parsed.sender_socket_id;
    policy.listener_discovery_socket_id =
        config_.listener_template.listener_discovery_socket_id;
    policy.allow_self_key = config_.listener_template.allow_self_key;

    const Error pre_err =
        validate_m1_pre_admission(prefix, policy, parsed.slice_header.suite_id);
    if (pre_err != Error::none) {
        out.error = pre_err;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }
    if (config_.listener_template.expected_group_peer_key_id.has_value()
        && !constant_time_equal(prefix.key_id_c,
            *config_.listener_template.expected_group_peer_key_id)) {
        out.error = Error::authentication_failure;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    // Check per-IP quota and global 64-slot pool eviction (§3.5 item 3).
    const NormalizedPeerAddress norm_ip = normalize_endpoint(endpoint);
    const std::size_t per_ip_count = count_for_address(norm_ip);
    std::optional<std::size_t> evict_idx;

    if (per_ip_count >= config_.max_per_ip) {
        // Evict oldest incomplete SetupContext from THIS normalized source iff
        // now - last_progress >= 1 s; otherwise drop with 0 allocs & 0 crypto ops.
        for (std::size_t i = 0U; i < slots_.size(); ++i) {
            if (slots_[i].normalized_ip != norm_ip
                || slots_[i].handshake->connected()) {
                continue;
            }
            if (now - slots_[i].handshake->last_progress()
                >= config_.stale_eviction_age) {
                if (!evict_idx.has_value()
                    || slots_[i].handshake->last_progress()
                        < slots_[*evict_idx].handshake->last_progress()) {
                    evict_idx = i;
                }
            }
        }
        if (!evict_idx.has_value()) {
            out.dropped_zero_work = true;
            ++total_zero_work_drops_;
            return out;
        }
    } else if (slots_.size() >= config_.max_concurrent) {
        // Global pool full: evict globally oldest incomplete SetupContext with
        // now - last_progress >= 1 s; if all made progress < 1 s, drop zero-work.
        for (std::size_t i = 0U; i < slots_.size(); ++i) {
            if (slots_[i].handshake->connected()) {
                continue;
            }
            if (now - slots_[i].handshake->last_progress()
                >= config_.stale_eviction_age) {
                if (!evict_idx.has_value()
                    || slots_[i].handshake->last_progress()
                        < slots_[*evict_idx].handshake->last_progress()) {
                    evict_idx = i;
                }
            }
        }
        if (!evict_idx.has_value()) {
            out.dropped_zero_work = true;
            ++total_zero_work_drops_;
            return out;
        }
    }

    // Allocate child socket ID & instantiate handshake before evicting old slot.
    const std::uint32_t child_id =
        allocate_child_socket_id(parsed.sender_socket_id);
    if (child_id == 0U) {
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    std::unique_ptr<PeerAuthenticationV2Handshake> hs;
    try {
        hs = std::make_unique<PeerAuthenticationV2Handshake>(provider_);
    } catch (...) {
        out.error = Error::cryptographic_failure;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }
    const Error cfg_err = hs->configure(config_.listener_template);
    if (cfg_err != Error::none) {
        out.error = cfg_err;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    auto res = hs->start_listener(datagram, child_id, now);
    if (res.error != Error::none || res.failed) {
        out.error = res.error;
        out.dropped_zero_work = true;
        ++total_zero_work_drops_;
        return out;
    }

    if (evict_idx.has_value()) {
        slots_[*evict_idx].handshake->abort();
        slots_.erase(slots_.begin() + static_cast<std::ptrdiff_t>(*evict_idx));
        out.evicted_stale = true;
        ++total_evictions_;
    }

    out.admitted_new = true;
    out.accepted_listener_socket_id = child_id;
    out.outgoing = std::move(res.outgoing);

    if (res.connected) {
        publish(out, *hs, endpoint, now);
        return out;
    }

    Entry entry {};
    entry.key = key;
    entry.normalized_ip = norm_ip;
    entry.accepted_socket_id = child_id;
    entry.handshake = std::move(hs);
    slots_.push_back(std::move(entry));
    return out;
}

std::vector<std::pair<PeerEndpointKey, std::vector<std::vector<std::byte>>>>
SetupContextPoolV2::tick(TimePoint now) noexcept
{
    for (auto& route : retry_routes_) {
        if (route.socket_id != 0U
            && (route.expires <= now || route.session.expired())) {
            route = {};
        }
    }
    std::vector<std::pair<PeerEndpointKey, std::vector<std::vector<std::byte>>>>
        emitted;
    std::size_t i = 0U;
    while (i < slots_.size()) {
        auto res = slots_[i].handshake->tick(now);
        if (!res.outgoing.empty()) {
            try {
                emitted.emplace_back(
                    slots_[i].key.endpoint, std::move(res.outgoing));
            } catch (...) {
                // Best-effort retry emission.
            }
        }
        if (res.failed || slots_[i].handshake->failed()) {
            slots_.erase(slots_.begin() + static_cast<std::ptrdiff_t>(i));
        } else {
            ++i;
        }
    }
    return emitted;
}

} // namespace robotweax::srt::peer_authentication_v2

#endif // ROBOTWEAX_SRT_PQC
