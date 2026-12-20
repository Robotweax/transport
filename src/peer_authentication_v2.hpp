// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_PQC

#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/error.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace robotweax::srt::peer_authentication_v2 {

inline constexpr std::uint16_t extension_type = 0x7f1aU;
inline constexpr std::uint16_t kmreq_v2_control_subtype = 0x7f18U;
inline constexpr std::uint16_t kmrsp_v2_control_subtype = 0x7f19U;
inline constexpr std::uint16_t acp1_control_subtype = 0x7f05U;
inline constexpr std::uint32_t acp1_v2_envelope_version = 2U;

inline constexpr std::uint8_t slice_magic_v2 = 0x20U;
inline constexpr std::size_t slice_header_size = 16U;
inline constexpr std::size_t max_slices = 8U;
inline constexpr std::size_t m1_prefix_size = 102U;
inline constexpr std::size_t context_header_size = 60U;
inline constexpr std::size_t haicrypt_km_msg_size = 72U;
inline constexpr std::size_t kmreq_v2_cif_size = 128U;
inline constexpr std::size_t kmrsp_v2_cif_size = 60U;
inline constexpr std::size_t acp1_v2_inner_offset = 28U;
inline constexpr std::size_t acp1_v2_tag_size = 32U;
inline constexpr std::size_t acp1_v2_overhead =
    acp1_v2_inner_offset + acp1_v2_tag_size;
inline constexpr std::size_t fec_mac_v2_tag_size = 32U;

inline constexpr std::uint32_t mode_flag_peerauth_required = 0x00000001U;
inline constexpr std::uint32_t mode_flag_acp1_required = 0x00000002U;
inline constexpr std::uint32_t mode_flag_psk_empty = 0x00000004U;
inline constexpr std::uint32_t mode_flag_group_profile = 0x00000008U;
inline constexpr std::uint32_t mode_flag_caller_tx_data = 0x00000010U;
inline constexpr std::uint32_t mode_flag_listener_tx_data = 0x00000020U;
inline constexpr std::uint32_t mode_flag_known_mask = 0x0000003fU;

inline constexpr std::uint32_t km_status_ok = 0x00000000U;
inline constexpr std::uint32_t km_status_unwrap_failed = 0x00000001U;
inline constexpr std::uint32_t km_status_policy_rejected = 0x00000002U;

inline constexpr std::uint8_t sender_role_caller = 0x01U;
inline constexpr std::uint8_t sender_role_listener = 0x02U;

inline constexpr std::uint64_t minimum_refresh_rate = 1ULL << 16U;
inline constexpr std::uint64_t default_refresh_rate = 1ULL << 24U;
inline constexpr std::uint64_t maximum_refresh_rate = 1ULL << 29U;
inline constexpr std::uint64_t minimum_preannounce = 4096ULL;
inline constexpr std::uint64_t maximum_sequences_per_sek = 1ULL << 30U;
inline constexpr std::uint32_t maximum_flow_window_exclusive = 1U << 30U;

inline constexpr std::size_t max_sim_binding_set_active_keys = 4U;
inline constexpr std::size_t max_sim_binding_set_tracked_entries = 64U;

using KeyId = std::array<std::byte, 32>;
using Nonce = std::array<std::byte, 32>;
using Digest384 = std::array<std::byte, 48>;
using Secret48 = std::array<std::byte, 48>;
using Key32 = std::array<std::byte, 32>;
using Salt16 = std::array<std::byte, 16>;
using Tag32 = std::array<std::byte, 32>;

enum class SuiteId : std::uint16_t {
    x25519_mlkem768_sha384 = 0x0002U,
    p384_mlkem1024_sha384 = 0x0003U,
};

struct SuiteParameters {
    SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
    MlKemParameterSet mlkem = MlKemParameterSet::ml_kem_768;
    std::size_t classical_pk_size = 0U;
    std::size_t classical_sk_size = 0U;
    std::size_t classical_ss_size = 0U;
    std::size_t pq_ek_size = 0U;
    std::size_t pq_ct_size = 0U;
    std::size_t m1_body_size = 0U;
    std::size_t m2_body_size = 0U;
    std::size_t m3_body_size = 48U;
    std::size_t sim_inner_blob_size = 0U;
    std::size_t sim_full_entry_size = 0U;
};

[[nodiscard]] constexpr bool is_supported_suite(std::uint32_t raw) noexcept
{
    return raw == static_cast<std::uint16_t>(SuiteId::x25519_mlkem768_sha384)
        || raw == static_cast<std::uint16_t>(SuiteId::p384_mlkem1024_sha384);
}

[[nodiscard]] constexpr SuiteParameters suite_parameters(SuiteId suite) noexcept
{
    switch (suite) {
    case SuiteId::x25519_mlkem768_sha384:
        return SuiteParameters {
            .suite_id = SuiteId::x25519_mlkem768_sha384,
            .mlkem = MlKemParameterSet::ml_kem_768,
            .classical_pk_size = 32U,
            .classical_sk_size = 32U,
            .classical_ss_size = 32U,
            .pq_ek_size = 1184U,
            .pq_ct_size = 1088U,
            .m1_body_size = 2446U,
            .m2_body_size = 2330U,
            .m3_body_size = 48U,
            .sim_inner_blob_size = 1220U,
            .sim_full_entry_size = 1256U,
        };
    case SuiteId::p384_mlkem1024_sha384:
        return SuiteParameters {
            .suite_id = SuiteId::p384_mlkem1024_sha384,
            .mlkem = MlKemParameterSet::ml_kem_1024,
            .classical_pk_size = 97U,
            .classical_sk_size = 48U,
            .classical_ss_size = 48U,
            .pq_ek_size = 1568U,
            .pq_ct_size = 1568U,
            .m1_body_size = 3440U,
            .m2_body_size = 3420U,
            .m3_body_size = 48U,
            .sim_inner_blob_size = 1669U,
            .sim_full_entry_size = 1705U,
        };
    }
    return SuiteParameters {};
}

enum class KemPurpose : std::uint8_t {
    eph = 0,
    stat_l = 1,
    stat_c = 2,
    sim_proof_2 = 3,
};

[[nodiscard]] constexpr std::string_view kem_purpose_label(
    KemPurpose purpose) noexcept
{
    switch (purpose) {
    case KemPurpose::eph:
        return "EPH";
    case KemPurpose::stat_l:
        return "STAT-L";
    case KemPurpose::stat_c:
        return "STAT-C";
    case KemPurpose::sim_proof_2:
        return "SIM-PROOF-2";
    }
    return {};
}

[[nodiscard]] bool constant_time_equal(
    std::span<const std::byte> left, std::span<const std::byte> right) noexcept;

[[nodiscard]] bool constant_time_is_zero(
    std::span<const std::byte> bytes) noexcept;

// Canonical public-key validation & identity/component-equivalence hashes.
[[nodiscard]] Error validate_ephemeral_classical_public_key(
    CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> public_key) noexcept;

[[nodiscard]] Error validate_static_public_keys(CryptoProvider& provider,
    SuiteId suite, std::span<const std::byte> static_pk_t,
    std::span<const std::byte> static_ek_pq) noexcept;

[[nodiscard]] Error compute_key_id(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_pk_t,
    std::span<const std::byte> static_ek_pq, KeyId& output) noexcept;

[[nodiscard]] Error compute_classical_equiv_id(CryptoProvider& provider,
    SuiteId suite, std::span<const std::byte> static_pk_t,
    KeyId& output) noexcept;

[[nodiscard]] Error compute_pq_comp_id(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_ek_pq, KeyId& output) noexcept;

// Two-step SP 800-56C Rev. 2 / SP 800-227 HKDF-SHA384 PQ/T combiner.
[[nodiscard]] Error combine_pqt(CryptoProvider& provider, SuiteId suite,
    KemPurpose purpose, std::span<const std::byte> ss_t,
    std::span<const std::byte> ct_t, std::span<const std::byte> pk_t,
    std::span<const std::byte> ss_pq, std::span<const std::byte> ct_pq,
    std::span<const std::byte> ek_pq, Secret48& output) noexcept;

// Canonical group context hash and 60-byte handshake context header.
[[nodiscard]] Error compute_group_ctx_hash(CryptoProvider& provider,
    std::uint32_t caller_group_id, std::uint8_t group_type,
    std::uint8_t group_flags, std::uint16_t member_weight,
    std::span<const std::byte> group_coord_tlv_value,
    Digest384& output) noexcept;

[[nodiscard]] Error build_context_header(std::uint32_t caller_socket_id,
    std::uint32_t listener_discovery_socket_id, std::uint32_t mode_flags,
    std::span<const std::byte, 48> group_ctx_hash,
    std::span<std::byte, context_header_size> output) noexcept;

// 0x7f1a 16-byte slice header codec.
enum class SliceMessageType : std::uint8_t {
    m1 = 1,
    m2 = 2,
    m3 = 3,
    slice_ack = 4,
};

struct SliceHeader {
    std::uint8_t magic = slice_magic_v2;
    SliceMessageType msg_type = SliceMessageType::m1;
    std::uint16_t suite_id = 0U;
    std::uint16_t flight_seq = 0U;
    std::uint8_t slice_idx = 0U;
    std::uint8_t slice_total = 0U;
    std::uint16_t total_body_len = 0U;
    std::uint16_t slice_offset = 0U;
    std::uint8_t ack_bitmap = 0U;
    std::uint8_t flags = 0U;
    std::uint16_t reserved = 0U;
};

[[nodiscard]] std::size_t expected_flight_body_size(
    SliceMessageType msg_type, SuiteId suite) noexcept;

[[nodiscard]] Error encode_slice_header(const SliceHeader& header,
    std::span<std::byte, slice_header_size> output) noexcept;

[[nodiscard]] Error decode_and_validate_slice_header(
    std::span<const std::byte> input, SliceHeader& output,
    std::uint8_t peer_slice_total = 0U) noexcept;

// M1 pre-assembly 102-byte prefix & zero-asymmetric-op admission gate.
struct M1Prefix {
    std::uint16_t suite_id = 0U;
    std::uint32_t mode_flags = 0U;
    Nonce nonce_c {};
    KeyId key_id_c {};
    KeyId key_id_l {};
};

[[nodiscard]] Error parse_m1_prefix(
    std::span<const std::byte> m1_bytes, M1Prefix& output) noexcept;

[[nodiscard]] constexpr bool valid_mode_flags(std::uint32_t mode_flags) noexcept
{
    if ((mode_flags & ~mode_flag_known_mask) != 0U) {
        return false;
    }
    if ((mode_flags & (mode_flag_peerauth_required | mode_flag_acp1_required))
        != (mode_flag_peerauth_required | mode_flag_acp1_required)) {
        return false;
    }
    return (mode_flags
               & (mode_flag_caller_tx_data | mode_flag_listener_tx_data))
        != 0U;
}

struct M1PreAdmissionPolicy {
    SuiteId expected_suite = SuiteId::x25519_mlkem768_sha384;
    std::uint32_t expected_mode_flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_caller_tx_data
        | mode_flag_listener_tx_data;
    KeyId local_key_id {};
    std::span<const KeyId> trusted_pins {};
    std::span<const Nonce> active_outbound_caller_nonces {};
    std::uint32_t caller_socket_id = 0U;
    std::uint32_t listener_discovery_socket_id = 0U;
    bool allow_self_key = false;
};

[[nodiscard]] Error validate_m1_pre_admission(const M1Prefix& prefix,
    const M1PreAdmissionPolicy& policy,
    std::uint16_t slice_header_suite_id) noexcept;

// Reassembled M1, M2, and M3 bodies.
struct M1Body {
    SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
    std::uint32_t mode_flags = 0U;
    Nonce nonce_c {};
    KeyId key_id_c {};
    KeyId key_id_l {};
    std::vector<std::byte> eph_pk_t_c;
    std::vector<std::byte> eph_ek_pq_c;
    std::vector<std::byte> auth_pk_t_to_l;
    std::vector<std::byte> ct_pq_stat_l;
};

struct M2Body {
    SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
    Nonce nonce_l {};
    std::vector<std::byte> eph_pk_t_l;
    std::vector<std::byte> ct_pq_eph;
    std::vector<std::byte> auth_pk_t_to_c;
    std::vector<std::byte> ct_pq_stat_c;
    Digest384 m2_confirm {};
};

[[nodiscard]] Error encode_m1_body(
    const M1Body& body, std::vector<std::byte>& output) noexcept;
[[nodiscard]] Error decode_m1_body(
    std::span<const std::byte> input, M1Body& output) noexcept;

[[nodiscard]] Error encode_m2_body_without_confirm(
    const M2Body& body, std::vector<std::byte>& output) noexcept;
[[nodiscard]] Error encode_m2_body(
    const M2Body& body, std::vector<std::byte>& output) noexcept;
[[nodiscard]] Error decode_m2_body(
    std::span<const std::byte> input, M2Body& output) noexcept;

// Canonical Slice-0 HSv5 envelope negotiation parser & per-direction retirement.
struct GroupExtensionFields {
    bool present = false;
    std::uint32_t group_id = 0U;
    std::uint8_t group_type = 0U;
    std::uint8_t group_flags = 0U;
    std::uint16_t member_weight = 0U;
    bool has_coord_tlv = false;
    std::vector<std::byte> coord_tlv_value;
};

struct Hsv5EnvelopeNegotiation {
    std::uint32_t initial_seq_31 = 0U;
    std::uint32_t mtu = 0U;
    std::uint32_t flow_window_size = 0U;
    std::uint32_t socket_id = 0U;
    std::uint32_t syn_cookie = 0U;
    std::uint32_t srt_version = 0U;
    std::uint32_t flags = 0U;
    std::uint16_t recv_delay_ms = 0U;
    std::uint16_t send_delay_ms = 0U;
    GroupExtensionFields group {};
    std::string stream_id;
};

[[nodiscard]] Error parse_hsv5_env_negotiation(
    std::span<const std::byte> hsv5_env, std::uint16_t expected_hs_ext_type,
    bool group_profile, Hsv5EnvelopeNegotiation& output) noexcept;

struct DirectionRetirementParams {
    bool c2l_tsbpd = false;
    bool c2l_late_drop_active = false;
    std::uint16_t c2l_eff_latency_ms = 0U;
    bool l2c_tsbpd = false;
    bool l2c_late_drop_active = false;
    std::uint16_t l2c_eff_latency_ms = 0U;
};

[[nodiscard]] DirectionRetirementParams derive_direction_retirement_params(
    std::uint32_t flags_c, std::uint16_t recv_delay_c,
    std::uint16_t send_delay_c, std::uint32_t flags_l,
    std::uint16_t recv_delay_l, std::uint16_t send_delay_l) noexcept;

[[nodiscard]] std::uint64_t compute_live_retention_ms(
    std::uint64_t eff_latency_ms, std::uint64_t smoothed_rtt_ms) noexcept;

// Single-purpose-PRK RFC 5869 HKDF-SHA384 key schedule and exporter.
struct OperationalKeysV2 {
    Digest384 t_fin {};
    Secret48 k_session {};
    Key32 k_kek_c {};
    Key32 k_kek_l {};
    Secret48 k_acp1_c {};
    Secret48 k_acp1_l {};
    Secret48 k_exporter {};
};

class KeyScheduleV2 {
public:
    explicit KeyScheduleV2(CryptoProvider& provider) noexcept
        : provider_(provider)
    {
    }
    ~KeyScheduleV2();

    KeyScheduleV2(const KeyScheduleV2&) = delete;
    KeyScheduleV2& operator=(const KeyScheduleV2&) = delete;
    KeyScheduleV2(KeyScheduleV2&&) = delete;
    KeyScheduleV2& operator=(KeyScheduleV2&&) = delete;

    void reset() noexcept;

    [[nodiscard]] Error compute_t1(
        std::span<const std::byte, context_header_size> ctx_hdr,
        std::span<const std::byte> hsv5_env_m1,
        std::span<const std::byte> m1_body, Digest384& t1_out) noexcept;

    [[nodiscard]] Error extract_prk1(std::span<const std::byte, 48> z_eph,
        std::span<const std::byte, 48> z_stat_l, Digest384& prk1_out) noexcept;

    [[nodiscard]] Error compute_m2_confirm(
        std::span<const std::byte> hsv5_env_m2,
        std::span<const std::byte> m2_body_without_confirm, Digest384& t2_out,
        Digest384& k_confirm_l_out, Digest384& m2_confirm_out) noexcept;

    [[nodiscard]] Error verify_m2_confirm(
        std::span<const std::byte> hsv5_env_m2,
        std::span<const std::byte> m2_body_without_confirm,
        std::span<const std::byte, 48> peer_m2_confirm) noexcept;

    struct MasterIntermediates {
        Digest384 d_secret_1 {};
        Digest384 prk2 {};
        Digest384 d_secret_2 {};
        Digest384 psk_extract {};
        Digest384 prk_master {};
    };

    [[nodiscard]] Error advance_to_master(
        std::span<const std::byte, 48> z_stat_c, bool psk_empty,
        std::span<const std::byte> passphrase,
        std::span<const std::byte, 32> nonce_c,
        std::span<const std::byte, 32> nonce_l,
        MasterIntermediates* intermediates_out = nullptr) noexcept;

    [[nodiscard]] Error compute_m3_confirm(
        std::span<const std::byte> hsv5_env_m3, Digest384& t3_out,
        Digest384& k_confirm_c_out, Digest384& m3_confirm_out) noexcept;

    [[nodiscard]] Error verify_m3_confirm(
        std::span<const std::byte> hsv5_env_m3,
        std::span<const std::byte, 48> peer_m3_confirm) noexcept;

    [[nodiscard]] Error finalize_operational_keys() noexcept;

    [[nodiscard]] bool ready() const noexcept
    {
        return state_ == State::ready;
    }

    [[nodiscard]] const OperationalKeysV2& keys() const noexcept
    {
        return keys_;
    }

    [[nodiscard]] Error export_keying_material(std::string_view label,
        bool has_context, std::span<const std::byte> context,
        std::span<std::byte> output) const noexcept;

private:
    enum class State : std::uint8_t {
        empty = 0,
        has_t1,
        has_prk1,
        has_m2_confirm,
        has_master,
        has_m3_confirm,
        ready,
        failed,
    };

    [[nodiscard]] Error expand_labeled(std::span<const std::byte, 48> prk,
        std::string_view label, std::span<const std::byte> context,
        std::span<std::byte> output) const noexcept;

    void erase_intermediates() noexcept;

    CryptoProvider& provider_;
    State state_ = State::empty;
    Digest384 t1_ {};
    Digest384 prk1_ {};
    Digest384 t2_ {};
    Digest384 k_confirm_l_ {};
    Digest384 m2_confirm_ {};
    Digest384 d_secret_1_ {};
    Digest384 prk2_ {};
    Digest384 d_secret_2_ {};
    Digest384 psk_extract_ {};
    Digest384 prk_master_ {};
    Digest384 t3_ {};
    Digest384 k_confirm_c_ {};
    Digest384 m3_confirm_ {};
    OperationalKeysV2 keys_ {};
};

[[nodiscard]] Error export_keying_material_with_root(CryptoProvider& provider,
    std::span<const std::byte, 48> k_exporter, std::string_view label,
    bool has_context, std::span<const std::byte> context,
    std::span<std::byte> output) noexcept;

// Runtime HaiCrypt AES-256-KW KM message, KMREQ_V2 (0x7f18), KMRSP_V2 (0x7f19),
// FEC_MAC_V2, ACP1 v2 (0x7f05 v2), and HaiCrypt AES-256-GCM data plane.
struct HaiCryptKmV2 {
    std::uint8_t kk_flag = 0U; // 0x01 even, 0x02 odd
    Salt16 salt {};
    std::array<std::byte, 40> wrapped_sek {};
};

[[nodiscard]] Error build_haicrypt_km_msg_v2(std::uint8_t kk_flag,
    std::span<const std::byte, 16> salt,
    std::span<const std::byte, 40> wrapped_sek,
    std::span<std::byte, haicrypt_km_msg_size> output) noexcept;

[[nodiscard]] Error parse_haicrypt_km_msg_v2(
    std::span<const std::byte> input, HaiCryptKmV2& output) noexcept;

[[nodiscard]] Error compute_kmreq_v2_mac(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq,
    std::span<const std::byte, haicrypt_km_msg_size> haicrypt_km_msg,
    Digest384& output) noexcept;

[[nodiscard]] Error compute_kmrsp_v2_mac(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq, std::uint32_t km_status,
    Digest384& output) noexcept;

[[nodiscard]] Error encode_kmreq_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq,
    std::span<const std::byte, haicrypt_km_msg_size> haicrypt_km_msg,
    std::span<std::byte, kmreq_v2_cif_size> output) noexcept;

[[nodiscard]] Error decode_and_verify_kmreq_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t expected_sender_role,
    std::uint32_t local_socket_id, std::span<const std::byte> cif,
    std::uint64_t& km_seq_out,
    std::array<std::byte, haicrypt_km_msg_size>& haicrypt_km_msg_out) noexcept;

[[nodiscard]] Error encode_kmrsp_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq, std::uint32_t km_status,
    std::span<std::byte, kmrsp_v2_cif_size> output) noexcept;

[[nodiscard]] Error decode_and_verify_kmrsp_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t expected_sender_role,
    std::uint32_t local_socket_id, std::span<const std::byte> cif,
    std::uint64_t& km_seq_out, std::uint32_t& km_status_out) noexcept;

[[nodiscard]] Error compute_fec_mac_v2(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::span<const std::byte, 16> data_header_16b, std::uint64_t fec_seq,
    std::span<const std::byte> parity_bytes, Tag32& output) noexcept;

// ACP1 v2 (0x7f05, envelope_version = 2) authenticated control wrapper.
class Acp1V2Authenticator {
public:
    explicit Acp1V2Authenticator(CryptoProvider& provider) noexcept
        : provider_(provider)
    {
    }
    ~Acp1V2Authenticator();

    Acp1V2Authenticator(const Acp1V2Authenticator&) = delete;
    Acp1V2Authenticator& operator=(const Acp1V2Authenticator&) = delete;

    [[nodiscard]] Error configure(std::span<const std::byte, 48> tx_key,
        std::span<const std::byte, 48> rx_key) noexcept;
    void reset() noexcept;

    [[nodiscard]] Error compute_tag_for_wire_prefix(bool for_tx,
        std::span<const std::byte> outer_wire_before_tag,
        Tag32& output) const noexcept;

    [[nodiscard]] Error seal_control(std::span<const std::byte> inner_control,
        std::span<std::byte> output, std::size_t& bytes_written) noexcept;

    [[nodiscard]] Error open_control(std::span<const std::byte> envelope,
        std::span<const std::byte>& inner_control_out,
        std::uint64_t* ctrl_seq_out = nullptr) noexcept;

    [[nodiscard]] std::uint64_t tx_ctrl_seq() const noexcept
    {
        return tx_ctrl_seq_;
    }

    [[nodiscard]] std::uint64_t rx_highest_ctrl_seq() const noexcept
    {
        return rx_highest_seq_;
    }

    // In Keys or Connected, ONLY (a) 0x7f05 ACP1 v2 envelopes or (b) HSv5
    // Handshake packets carrying 0x7f1a are accepted unwrapped.
    [[nodiscard]] static bool is_allowed_unwrapped_control(
        std::span<const std::byte> raw_control_packet) noexcept;

private:
    [[nodiscard]] Error compute_mac_chunks(MessageAuthenticator384* prepared,
        std::span<const std::byte, 48> raw_key,
        std::span<const std::span<const std::byte>> chunks,
        Tag32& output) const noexcept;

    CryptoProvider& provider_;
    bool configured_ = false;
    Secret48 tx_key_ {};
    Secret48 rx_key_ {};
    std::unique_ptr<MessageAuthenticator384> tx_mac_;
    std::unique_ptr<MessageAuthenticator384> rx_mac_;
    std::uint64_t tx_ctrl_seq_ = 0U;
    std::uint64_t rx_highest_seq_ = 0U;
    std::uint64_t rx_replay_bitmap_ = 0U;
};

// HaiCrypt AES-256-GCM data-plane framing helpers (Draft-11 §4.5).
[[nodiscard]] Error make_srt_gcm_iv_v2(std::uint32_t seq_31,
    std::span<const std::byte, 16> salt,
    std::span<std::byte, 12> iv_out) noexcept;

[[nodiscard]] Error make_srt_gcm_aad_v2(
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<std::byte, 16> aad_out) noexcept;

[[nodiscard]] Error seal_data_v2(CryptoProvider& provider,
    std::span<const std::byte, 32> sek, std::span<const std::byte, 16> salt,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> plaintext, std::span<std::byte> ciphertext,
    std::span<std::byte, 16> gcm_tag) noexcept;

[[nodiscard]] Error open_data_v2(CryptoProvider& provider,
    std::span<const std::byte, 32> sek, std::span<const std::byte, 16> salt,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte, 16> gcm_tag,
    std::span<std::byte> plaintext) noexcept;

// Wrap-aware 31-bit sequence arithmetic and per-direction rotation / delivery /
// publication state machines (Draft-11 §3.6, §4.4).
[[nodiscard]] constexpr std::uint32_t seq_dist_31(
    std::uint32_t a, std::uint32_t b) noexcept
{
    return (b - a) & 0x7fffffffU;
}

class EndpointPublicationGate {
public:
    EndpointPublicationGate() = default;
    EndpointPublicationGate(bool is_caller, std::uint32_t mode_flags) noexcept
        : is_caller_(is_caller)
        , mode_flags_(mode_flags)
    {
    }

    [[nodiscard]] bool tx_enabled() const noexcept
    {
        return is_caller_ ? ((mode_flags_ & mode_flag_caller_tx_data) != 0U)
                          : ((mode_flags_ & mode_flag_listener_tx_data) != 0U);
    }

    [[nodiscard]] bool rx_enabled() const noexcept
    {
        return is_caller_ ? ((mode_flags_ & mode_flag_listener_tx_data) != 0U)
                          : ((mode_flags_ & mode_flag_caller_tx_data) != 0U);
    }

    void on_handshake_confirmed() noexcept
    {
        handshake_confirmed_ = true;
        reevaluate();
    }

    void on_initial_kmrsp_ok() noexcept
    {
        sender_secured_ = true;
        reevaluate();
    }

    void on_initial_peer_kmreq_installed() noexcept
    {
        receiver_secured_ = true;
        reevaluate();
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return connected_;
    }
    [[nodiscard]] bool exporter_allowed() const noexcept
    {
        return connected_;
    }
    [[nodiscard]] bool data_path_allowed() const noexcept
    {
        return connected_;
    }

private:
    void reevaluate() noexcept
    {
        connected_ = handshake_confirmed_ && (!tx_enabled() || sender_secured_)
            && (!rx_enabled() || receiver_secured_);
    }

    bool is_caller_ = true;
    std::uint32_t mode_flags_ = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_caller_tx_data
        | mode_flag_listener_tx_data;
    bool handshake_confirmed_ = false;
    bool sender_secured_ = false;
    bool receiver_secured_ = false;
    bool connected_ = false;
};

enum class KmProcessingResult : std::int8_t {
    abort = -1,
    ignored = 0,
    accepted = 1,
};

struct TxKeyRotationV2 {
    bool late_drop_active = true;
    std::uint64_t effective_refresh_rate = minimum_refresh_rate;
    std::uint64_t effective_preannounce = minimum_preannounce;
    std::uint64_t ceiling_per_sek = 2ULL * minimum_refresh_rate;
    std::uint64_t active_tx_km_seq = 0U;
    std::uint64_t pending_km_seq = 1U;
    std::uint64_t sent_km_seq = 1U;
    std::uint64_t consumed_sequences_current_sek = 0U;
    bool sender_secured = false;
    std::uint32_t snd_una_seq = 0U;
    std::uint32_t next_tx_seq = 0U;
    std::set<std::uint32_t> unacked_prev_gen_seqs;
    std::set<std::uint32_t> unacked_cur_gen_seqs;
    EndpointPublicationGate* publication_gate = nullptr;

    void init_isn(std::uint32_t isn) noexcept;
    [[nodiscard]] bool can_queue_message(
        std::int32_t msg_ttl_ms) const noexcept;
    [[nodiscard]] bool old_gen_drained() const noexcept;
    [[nodiscard]] bool can_emit_next_kmreq() const noexcept;
    [[nodiscard]] bool start_next_kmreq() noexcept;
    [[nodiscard]] bool consume_positions(
        std::uint64_t count, bool track_arq = false);
    [[nodiscard]] bool on_authenticated_ack(
        std::uint32_t cumulative_ack_seq) noexcept;
    [[nodiscard]] KmProcessingResult on_kmrsp(CryptoProvider& provider,
        std::span<const std::byte, 48> k_session, std::uint32_t local_socket_id,
        std::uint64_t km_seq, std::uint32_t km_status,
        std::span<const std::byte, 48> kmrsp_mac,
        std::uint8_t peer_sender_role = sender_role_listener) noexcept;
};

struct RxKeySlotV2 {
    bool valid = false;
    Key32 sek {};
    Salt16 salt {};
    std::uint64_t km_seq = 0U;
    bool retiring = false;
    std::uint64_t retire_at_ms = 0U;
};

struct RxKeyRotationV2 {
    bool late_drop_active = true;
    std::array<RxKeySlotV2, 2> slots {};
    std::uint64_t highest_accepted_km_seq = 0U;
    std::array<std::byte, haicrypt_km_msg_size> last_accepted_km_msg {};
    std::uint64_t retention_duration_ms = 370U;
    EndpointPublicationGate* publication_gate = nullptr;

    void erase_all(CryptoProvider& provider) noexcept;
    void tick(CryptoProvider& provider, std::uint64_t now_ms) noexcept;
    [[nodiscard]] KmProcessingResult on_kmreq(CryptoProvider& provider,
        std::uint64_t now_ms, std::span<const std::byte, 48> k_session,
        std::span<const std::byte, 32> k_kek, std::uint32_t local_socket_id,
        std::uint64_t km_seq,
        std::span<const std::byte, haicrypt_km_msg_size> haicrypt_km_msg,
        std::span<const std::byte, 48> km_mac,
        std::uint8_t peer_sender_role = sender_role_caller) noexcept;
    [[nodiscard]] bool on_data(CryptoProvider& provider, std::uint64_t now_ms,
        std::span<const std::byte, 16> wire_data_hdr,
        std::span<const std::byte> ciphertext,
        std::span<const std::byte, 16> gcm_tag,
        std::vector<std::byte>* plaintext_out = nullptr);
};

struct RxDeliveryWindowV2 {
    struct DeliveredPacket {
        std::uint32_t seq = 0U;
        std::vector<std::byte> payload;
        std::uint8_t pp = 3U;
        std::uint32_t msg_no = 0U;
        std::uint32_t timestamp = 0U;
    };
    struct BufferedPacket {
        std::vector<std::byte> payload;
        std::uint8_t pp = 3U;
        std::uint32_t msg_no = 0U;
        std::uint32_t timestamp = 0U;
    };
    using DeliveryBatch = std::vector<DeliveredPacket>;

    bool late_drop_active = false;
    std::uint32_t window_size = 25600U;
    std::uint32_t rx_next_seq = 0U;
    std::uint32_t highest_seen_seq = 0U;
    bool has_ahead = false;
    std::map<std::uint32_t, BufferedPacket> rx_buf;
    std::set<std::uint32_t> dropped_seqs;
    std::set<std::uint32_t> loss_list;
    EndpointPublicationGate* publication_gate = nullptr;

    [[nodiscard]] Error init(std::uint32_t isn, std::uint32_t flow_window,
        bool late_drop, EndpointPublicationGate* gate = nullptr) noexcept;
    // Both operations replace the caller's batch with only the newly contiguous
    // packets, in sequence order. A successful operation can leave it empty.
    [[nodiscard]] bool on_wire_data(CryptoProvider& provider,
        RxKeyRotationV2& rx_rot, std::uint64_t now_ms,
        std::span<const std::byte, 16> wire_data_hdr,
        std::span<const std::byte> ciphertext,
        std::span<const std::byte, 16> gcm_tag, DeliveryBatch& delivered);
    [[nodiscard]] bool on_authenticated_dropreq(std::uint32_t first_seq,
        std::uint32_t last_seq, DeliveryBatch& delivered);

private:
    void note_frontier(std::uint32_t target_dist);
    void advance_contiguous(DeliveryBatch& delivered);
};

// sim-binding-set-2 canonical binary codec, monotonicity/component-reuse
// transition validator, and SIM-PROOF-2 MAC helper (Draft-11 §6.1, §6.2).
struct SimBindingKeyEntry2 {
    KeyId key_id {};
    SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
    std::vector<std::byte> static_pk_t;
    std::vector<std::byte> static_ek_pq;
};

inline constexpr std::uint8_t sim_binding_set_state_active = 1U;

struct SimBindingSet2 {
    std::string workspace_id;
    std::string binding_set_id;
    std::uint64_t binding_generation = 0U;
    std::uint8_t state = 0U;
    std::uint64_t not_after_unix_sec = 0U;
    std::vector<SimBindingKeyEntry2> keys;
    std::vector<KeyId> revoked_key_ids;
    std::vector<KeyId> retired_key_ids;
};

[[nodiscard]] Error validate_sim_binding_set_2_policy(
    const SimBindingSet2& binding_set, std::uint64_t now_unix_sec) noexcept;

[[nodiscard]] Error serialize_sim_binding_set_2(CryptoProvider& provider,
    const SimBindingSet2& binding_set, std::vector<std::byte>& output,
    Digest384* canonical_sha384_out = nullptr) noexcept;

[[nodiscard]] Error parse_and_validate_sim_binding_set_2(
    CryptoProvider& provider, std::span<const std::byte> encoded,
    SimBindingSet2& output, Digest384* canonical_sha384_out = nullptr) noexcept;

[[nodiscard]] Error validate_sim_binding_set_2_transition(
    CryptoProvider& provider, const SimBindingSet2& previous,
    const SimBindingSet2& next,
    std::span<const KeyId> workspace_forbidden_classical_equiv_ids = {},
    std::span<const KeyId> workspace_forbidden_pq_comp_ids = {}) noexcept;

[[nodiscard]] Error compute_sim_possession_proof_2_mac(CryptoProvider& provider,
    std::span<const std::byte, 48> z_chal,
    std::span<const std::byte> challenge_bytes, Digest384& output) noexcept;

} // namespace robotweax::srt::peer_authentication_v2
#endif
