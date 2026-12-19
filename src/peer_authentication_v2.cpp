// SPDX-License-Identifier: MIT

#include "peer_authentication_v2.hpp"

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <vector>

namespace robotweax::srt::peer_authentication_v2 {
namespace {

inline void append_u8(std::vector<std::byte>& out, std::uint8_t value)
{
    out.push_back(static_cast<std::byte>(value));
}

inline void append_u16_be(std::vector<std::byte>& out, std::uint16_t value)
{
    append_u8(out, static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    append_u8(out, static_cast<std::uint8_t>(value & 0xffU));
}

inline void append_u32_be(std::vector<std::byte>& out, std::uint32_t value)
{
    append_u8(out, static_cast<std::uint8_t>((value >> 24U) & 0xffU));
    append_u8(out, static_cast<std::uint8_t>((value >> 16U) & 0xffU));
    append_u8(out, static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    append_u8(out, static_cast<std::uint8_t>(value & 0xffU));
}

inline void append_u64_be(std::vector<std::byte>& out, std::uint64_t value)
{
    append_u32_be(out, static_cast<std::uint32_t>(value >> 32U));
    append_u32_be(out, static_cast<std::uint32_t>(value & 0xffffffffULL));
}

inline void append_bytes(
    std::vector<std::byte>& out, std::span<const std::byte> data)
{
    out.insert(out.end(), data.begin(), data.end());
}

inline void append_str(
    std::vector<std::byte>& out, std::string_view text, bool with_nul = false)
{
    for (const char ch : text) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
    }
    if (with_nul) {
        out.push_back(std::byte {0});
    }
}

[[nodiscard]] bool append_lp16(
    std::vector<std::byte>& out, std::span<const std::byte> data)
{
    if (data.size() > 0xffffU) {
        return false;
    }
    append_u16_be(out, static_cast<std::uint16_t>(data.size()));
    append_bytes(out, data);
    return true;
}

[[nodiscard]] bool append_lp16_str(
    std::vector<std::byte>& out, std::string_view text)
{
    if (text.size() > 0xffffU) {
        return false;
    }
    append_u16_be(out, static_cast<std::uint16_t>(text.size()));
    append_str(out, text, false);
    return true;
}

[[nodiscard]] std::uint16_t read_u16_be(
    std::span<const std::byte> data, std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(static_cast<std::uint8_t>(data[offset]))
            << 8U)
        | static_cast<std::uint16_t>(
            static_cast<std::uint8_t>(data[offset + 1U])));
}

[[nodiscard]] std::uint32_t read_u32_be(
    std::span<const std::byte> data, std::size_t offset) noexcept
{
    return (static_cast<std::uint32_t>(static_cast<std::uint8_t>(data[offset]))
               << 24U)
        | (static_cast<std::uint32_t>(
               static_cast<std::uint8_t>(data[offset + 1U]))
            << 16U)
        | (static_cast<std::uint32_t>(
               static_cast<std::uint8_t>(data[offset + 2U]))
            << 8U)
        | static_cast<std::uint32_t>(
            static_cast<std::uint8_t>(data[offset + 3U]));
}

[[nodiscard]] std::uint64_t read_u64_be(
    std::span<const std::byte> data, std::size_t offset) noexcept
{
    return (static_cast<std::uint64_t>(read_u32_be(data, offset)) << 32U)
        | static_cast<std::uint64_t>(read_u32_be(data, offset + 4U));
}

inline void write_u16_be(
    std::span<std::byte> out, std::size_t offset, std::uint16_t value) noexcept
{
    out[offset] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 1U] = static_cast<std::byte>(value & 0xffU);
}

inline void write_u32_be(
    std::span<std::byte> out, std::size_t offset, std::uint32_t value) noexcept
{
    out[offset] = static_cast<std::byte>((value >> 24U) & 0xffU);
    out[offset + 1U] = static_cast<std::byte>((value >> 16U) & 0xffU);
    out[offset + 2U] = static_cast<std::byte>((value >> 8U) & 0xffU);
    out[offset + 3U] = static_cast<std::byte>(value & 0xffU);
}

inline void write_u64_be(
    std::span<std::byte> out, std::size_t offset, std::uint64_t value) noexcept
{
    write_u32_be(out, offset, static_cast<std::uint32_t>(value >> 32U));
    write_u32_be(
        out, offset + 4U, static_cast<std::uint32_t>(value & 0xffffffffULL));
}

struct VectorEraseGuard {
    CryptoProvider& provider;
    std::vector<std::byte>& buffer;
    ~VectorEraseGuard()
    {
        if (!buffer.empty()) {
            provider.secure_erase(buffer);
        }
    }
};

} // namespace

bool constant_time_equal(
    std::span<const std::byte> left, std::span<const std::byte> right) noexcept
{
    if (left.size() != right.size()) {
        return false;
    }
    volatile std::uint8_t diff = 0U;
    for (std::size_t index = 0U; index < left.size(); ++index) {
        diff = static_cast<std::uint8_t>(
            diff | static_cast<std::uint8_t>(left[index] ^ right[index]));
    }
    return diff == 0U;
}

bool constant_time_is_zero(std::span<const std::byte> bytes) noexcept
{
    volatile std::uint8_t acc = 0U;
    for (const std::byte value : bytes) {
        acc = static_cast<std::uint8_t>(acc | static_cast<std::uint8_t>(value));
    }
    return acc == 0U;
}

Error validate_ephemeral_classical_public_key(CryptoProvider& provider,
    SuiteId suite, std::span<const std::byte> public_key) noexcept
{
    switch (suite) {
    case SuiteId::x25519_mlkem768_sha384:
        if (public_key.size() != 32U) {
            return Error::invalid_key_material;
        }
        return provider.validate_x25519_public_key(public_key.first<32>());
    case SuiteId::p384_mlkem1024_sha384:
        return provider.validate_p384_public_key(public_key);
    }
    return Error::invalid_key_material;
}

Error validate_static_public_keys(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_pk_t,
    std::span<const std::byte> static_ek_pq) noexcept
{
    const SuiteParameters params = suite_parameters(suite);
    if (params.classical_pk_size == 0U) {
        return Error::invalid_key_material;
    }
    if (suite == SuiteId::x25519_mlkem768_sha384) {
        if (static_pk_t.size() != 32U) {
            return Error::invalid_key_material;
        }
        const Error t_err =
            provider.validate_x25519_static_public_key(static_pk_t.first<32>());
        if (t_err != Error::none) {
            return t_err;
        }
    } else {
        const Error t_err = provider.validate_p384_public_key(static_pk_t);
        if (t_err != Error::none) {
            return t_err;
        }
    }
    return provider.validate_mlkem_encapsulation_key(
        params.mlkem, static_ek_pq);
}

Error compute_key_id(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_pk_t,
    std::span<const std::byte> static_ek_pq, KeyId& output) noexcept
{
    const Error validation =
        validate_static_public_keys(provider, suite, static_pk_t, static_ek_pq);
    if (validation != Error::none) {
        provider.secure_erase(output);
        return validation;
    }
    try {
        std::vector<std::byte> buf;
        buf.reserve(32U + static_pk_t.size() + static_ek_pq.size());
        append_str(buf, "RWSRT-PEERAUTH-V2-KEYID", true);
        append_u16_be(buf, static_cast<std::uint16_t>(suite));
        if (!append_lp16(buf, static_pk_t) || !append_lp16(buf, static_ek_pq)) {
            provider.secure_erase(output);
            return Error::invalid_key_material;
        }
        Digest384 digest {};
        const Error hash_err = provider.sha384(buf, digest);
        if (hash_err != Error::none) {
            provider.secure_erase(digest);
            provider.secure_erase(output);
            return hash_err;
        }
        std::copy_n(digest.begin(), output.size(), output.begin());
        provider.secure_erase(digest);
        return Error::none;
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error compute_classical_equiv_id(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_pk_t, KeyId& output) noexcept
{
    try {
        std::vector<std::byte> buf;
        if (suite == SuiteId::x25519_mlkem768_sha384) {
            if (static_pk_t.size() != 32U) {
                provider.secure_erase(output);
                return Error::invalid_key_material;
            }
            const Error err = provider.validate_x25519_static_public_key(
                static_pk_t.first<32>());
            if (err != Error::none) {
                provider.secure_erase(output);
                return err;
            }
            append_str(buf, "RWSRT-SIM-COMP-T-X25519", true);
            append_bytes(buf, static_pk_t);
        } else if (suite == SuiteId::p384_mlkem1024_sha384) {
            const Error err = provider.validate_p384_public_key(static_pk_t);
            if (err != Error::none) {
                provider.secure_erase(output);
                return err;
            }
            append_str(buf, "RWSRT-SIM-COMP-T-P384-X", true);
            // Option A: 48-byte big-endian X-coordinate only (matches P and -P).
            append_bytes(buf, static_pk_t.subspan(1U, 48U));
        } else {
            provider.secure_erase(output);
            return Error::invalid_key_material;
        }
        Digest384 digest {};
        const Error hash_err = provider.sha384(buf, digest);
        if (hash_err != Error::none) {
            provider.secure_erase(digest);
            provider.secure_erase(output);
            return hash_err;
        }
        std::copy_n(digest.begin(), output.size(), output.begin());
        provider.secure_erase(digest);
        return Error::none;
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error compute_pq_comp_id(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_ek_pq, KeyId& output) noexcept
{
    const SuiteParameters params = suite_parameters(suite);
    if (params.pq_ek_size == 0U || static_ek_pq.size() != params.pq_ek_size) {
        provider.secure_erase(output);
        return Error::invalid_key_material;
    }
    const Error err =
        provider.validate_mlkem_encapsulation_key(params.mlkem, static_ek_pq);
    if (err != Error::none) {
        provider.secure_erase(output);
        return err;
    }
    try {
        std::vector<std::byte> buf;
        buf.reserve(24U + static_ek_pq.size());
        append_str(buf, "RWSRT-SIM-COMP-PQ", true);
        append_u16_be(buf, static_cast<std::uint16_t>(suite));
        append_bytes(buf, static_ek_pq);
        Digest384 digest {};
        const Error hash_err = provider.sha384(buf, digest);
        if (hash_err != Error::none) {
            provider.secure_erase(digest);
            provider.secure_erase(output);
            return hash_err;
        }
        std::copy_n(digest.begin(), output.size(), output.begin());
        provider.secure_erase(digest);
        return Error::none;
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error combine_pqt(CryptoProvider& provider, SuiteId suite, KemPurpose purpose,
    std::span<const std::byte> ss_t, std::span<const std::byte> ct_t,
    std::span<const std::byte> pk_t, std::span<const std::byte> ss_pq,
    std::span<const std::byte> ct_pq, std::span<const std::byte> ek_pq,
    Secret48& output) noexcept
{
    const SuiteParameters params = suite_parameters(suite);
    const std::string_view label = kem_purpose_label(purpose);
    if (params.classical_ss_size == 0U || label.empty()
        || ss_t.size() != params.classical_ss_size
        || ct_t.size() != params.classical_pk_size
        || pk_t.size() != params.classical_pk_size || ss_pq.size() != 32U
        || ct_pq.size() != params.pq_ct_size
        || ek_pq.size() != params.pq_ek_size) {
        provider.secure_erase(output);
        return Error::invalid_key_material;
    }
    try {
        std::vector<std::byte> comb_salt;
        comb_salt.reserve(32U + label.size());
        append_str(comb_salt, "RWSRT-V2-KEM-SALT-1", true);
        append_u16_be(comb_salt, static_cast<std::uint16_t>(suite));
        if (!append_lp16_str(comb_salt, label)) {
            provider.secure_erase(output);
            return Error::invalid_key_material;
        }

        std::vector<std::byte> ikm;
        ikm.reserve(ss_t.size() + ss_pq.size());
        VectorEraseGuard erase_ikm {provider, ikm};
        append_bytes(ikm, ss_t);
        append_bytes(ikm, ss_pq);

        std::vector<std::byte> fixed_info;
        fixed_info.reserve(64U + label.size() + ct_t.size() + pk_t.size()
            + ct_pq.size() + ek_pq.size());
        append_str(fixed_info, "RWSRT-V2-KEM-INFO-1", true);
        append_u16_be(fixed_info, static_cast<std::uint16_t>(suite));
        if (!append_lp16_str(fixed_info, label)
            || !append_lp16(fixed_info, ct_t) || !append_lp16(fixed_info, pk_t)
            || !append_lp16(fixed_info, ct_pq)
            || !append_lp16(fixed_info, ek_pq)) {
            provider.secure_erase(output);
            return Error::invalid_key_material;
        }
        return provider.hkdf_extract_and_expand_sha384(
            comb_salt, ikm, fixed_info, output);
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error compute_group_ctx_hash(CryptoProvider& provider,
    std::uint32_t caller_group_id, std::uint8_t group_type,
    std::uint8_t group_flags, std::uint16_t member_weight,
    std::span<const std::byte> group_coord_tlv_value,
    Digest384& output) noexcept
{
    if (caller_group_id == 0U || (group_type != 1U && group_type != 2U)
        || group_coord_tlv_value.size() > 256U
        || (group_coord_tlv_value.size() % 4U) != 0U) {
        provider.secure_erase(output);
        return Error::invalid_extension;
    }
    try {
        std::vector<std::byte> input;
        input.reserve(40U + group_coord_tlv_value.size());
        append_str(input, "RWSRT-PEERAUTH-V2-GROUP-CTX-1", true);
        append_u32_be(input, caller_group_id);
        append_u8(input, group_type);
        append_u8(input, group_flags);
        append_u16_be(input, member_weight);
        if (!append_lp16(input, group_coord_tlv_value)) {
            provider.secure_erase(output);
            return Error::invalid_extension;
        }
        return provider.sha384(input, output);
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

KeyScheduleV2::~KeyScheduleV2()
{
    reset();
}

void KeyScheduleV2::erase_intermediates() noexcept
{
    provider_.secure_erase(prk1_);
    provider_.secure_erase(k_confirm_l_);
    provider_.secure_erase(d_secret_1_);
    provider_.secure_erase(prk2_);
    provider_.secure_erase(d_secret_2_);
    provider_.secure_erase(psk_extract_);
    provider_.secure_erase(prk_master_);
    provider_.secure_erase(k_confirm_c_);
}

void KeyScheduleV2::reset() noexcept
{
    state_ = State::empty;
    provider_.secure_erase(t1_);
    provider_.secure_erase(t2_);
    provider_.secure_erase(m2_confirm_);
    provider_.secure_erase(t3_);
    provider_.secure_erase(m3_confirm_);
    erase_intermediates();
    provider_.secure_erase(keys_.t_fin);
    provider_.secure_erase(keys_.k_session);
    provider_.secure_erase(keys_.k_kek_c);
    provider_.secure_erase(keys_.k_kek_l);
    provider_.secure_erase(keys_.k_acp1_c);
    provider_.secure_erase(keys_.k_acp1_l);
    provider_.secure_erase(keys_.k_exporter);
}

Error KeyScheduleV2::expand_labeled(std::span<const std::byte, 48> prk,
    std::string_view label, std::span<const std::byte> context,
    std::span<std::byte> output) const noexcept
{
    try {
        std::vector<std::byte> info;
        info.reserve(label.size() + 1U + context.size());
        append_str(info, label, true);
        append_bytes(info, context);
        return provider_.hkdf_expand_sha384(prk, info, output);
    } catch (...) {
        provider_.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error KeyScheduleV2::compute_t1(
    std::span<const std::byte, context_header_size> ctx_hdr,
    std::span<const std::byte> hsv5_env_m1, std::span<const std::byte> m1_body,
    Digest384& t1_out) noexcept
{
    if (state_ != State::empty) {
        provider_.secure_erase(t1_out);
        return Error::invalid_state;
    }
    try {
        std::vector<std::byte> input;
        input.reserve(24U + ctx_hdr.size() + 2U + hsv5_env_m1.size() + 2U
            + m1_body.size());
        append_str(input, "RWSRT-PEERAUTH-V2-M1", true);
        append_bytes(input, ctx_hdr);
        if (!append_lp16(input, hsv5_env_m1) || !append_lp16(input, m1_body)) {
            provider_.secure_erase(t1_out);
            state_ = State::failed;
            return Error::invalid_handshake_size;
        }
        const Error err = provider_.sha384(input, t1_);
        if (err != Error::none) {
            provider_.secure_erase(t1_out);
            state_ = State::failed;
            return err;
        }
        t1_out = t1_;
        state_ = State::has_t1;
        return Error::none;
    } catch (...) {
        provider_.secure_erase(t1_out);
        state_ = State::failed;
        return Error::cryptographic_failure;
    }
}

Error KeyScheduleV2::extract_prk1(std::span<const std::byte, 48> z_eph,
    std::span<const std::byte, 48> z_stat_l, Digest384& prk1_out) noexcept
{
    if (state_ != State::has_t1) {
        provider_.secure_erase(prk1_out);
        return Error::invalid_state;
    }
    std::array<std::byte, 96> ikm {};
    std::copy_n(z_eph.begin(), 48U, ikm.begin());
    std::copy_n(z_stat_l.begin(), 48U, ikm.begin() + 48U);
    const Error err = provider_.hkdf_extract_sha384(t1_, ikm, prk1_);
    provider_.secure_erase(ikm);
    if (err != Error::none) {
        provider_.secure_erase(prk1_out);
        state_ = State::failed;
        return err;
    }
    prk1_out = prk1_;
    state_ = State::has_prk1;
    return Error::none;
}

Error KeyScheduleV2::compute_m2_confirm(std::span<const std::byte> hsv5_env_m2,
    std::span<const std::byte> m2_body_without_confirm, Digest384& t2_out,
    Digest384& k_confirm_l_out, Digest384& m2_confirm_out) noexcept
{
    if (state_ != State::has_prk1) {
        provider_.secure_erase(t2_out);
        provider_.secure_erase(k_confirm_l_out);
        provider_.secure_erase(m2_confirm_out);
        return Error::invalid_state;
    }
    try {
        std::vector<std::byte> input;
        input.reserve(24U + t1_.size() + 2U + hsv5_env_m2.size() + 2U
            + m2_body_without_confirm.size());
        append_str(input, "RWSRT-PEERAUTH-V2-M2", true);
        append_bytes(input, t1_);
        if (!append_lp16(input, hsv5_env_m2)
            || !append_lp16(input, m2_body_without_confirm)) {
            state_ = State::failed;
            return Error::invalid_handshake_size;
        }
        Error err = provider_.sha384(input, t2_);
        if (err != Error::none) {
            state_ = State::failed;
            return err;
        }
        err = expand_labeled(prk1_, "RWSRT-V2-CONFIRM-L", t2_, k_confirm_l_);
        if (err != Error::none) {
            state_ = State::failed;
            return err;
        }
        err = provider_.hmac_sha384(k_confirm_l_, t2_, m2_confirm_);
        if (err != Error::none) {
            state_ = State::failed;
            return err;
        }
        t2_out = t2_;
        k_confirm_l_out = k_confirm_l_;
        m2_confirm_out = m2_confirm_;
        state_ = State::has_m2_confirm;
        return Error::none;
    } catch (...) {
        state_ = State::failed;
        return Error::cryptographic_failure;
    }
}

Error KeyScheduleV2::verify_m2_confirm(std::span<const std::byte> hsv5_env_m2,
    std::span<const std::byte> m2_body_without_confirm,
    std::span<const std::byte, 48> peer_m2_confirm) noexcept
{
    Digest384 t2 {};
    Digest384 k_confirm_l {};
    Digest384 expected {};
    const Error err = compute_m2_confirm(
        hsv5_env_m2, m2_body_without_confirm, t2, k_confirm_l, expected);
    provider_.secure_erase(k_confirm_l);
    if (err != Error::none) {
        provider_.secure_erase(expected);
        return err;
    }
    const bool matches = constant_time_equal(expected, peer_m2_confirm);
    provider_.secure_erase(expected);
    if (!matches) {
        reset();
        state_ = State::failed;
        return Error::authentication_failure;
    }
    return Error::none;
}

Error KeyScheduleV2::advance_to_master(std::span<const std::byte, 48> z_stat_c,
    bool psk_empty, std::span<const std::byte> passphrase,
    std::span<const std::byte, 32> nonce_c,
    std::span<const std::byte, 32> nonce_l,
    MasterIntermediates* intermediates_out) noexcept
{
    if (state_ != State::has_m2_confirm) {
        return Error::invalid_state;
    }
    if (constant_time_is_zero(nonce_c) || constant_time_is_zero(nonce_l)
        || constant_time_equal(nonce_c, nonce_l)) {
        state_ = State::failed;
        return Error::invalid_handshake_value;
    }
    if (psk_empty) {
        if (!passphrase.empty()) {
            state_ = State::failed;
            return Error::invalid_key_material;
        }
    } else {
        if (passphrase.size() < 32U || passphrase.size() > 64U) {
            state_ = State::failed;
            return Error::invalid_key_material;
        }
    }

    Digest384 empty_hash {};
    Error err = provider_.sha384({}, empty_hash);
    if (err != Error::none) {
        state_ = State::failed;
        return err;
    }
    err = expand_labeled(prk1_, "RWSRT-V2-DERIVED", empty_hash, d_secret_1_);
    if (err != Error::none) {
        state_ = State::failed;
        return err;
    }
    err = provider_.hkdf_extract_sha384(d_secret_1_, z_stat_c, prk2_);
    if (err != Error::none) {
        state_ = State::failed;
        return err;
    }
    err = expand_labeled(prk2_, "RWSRT-V2-DERIVED", empty_hash, d_secret_2_);
    if (err != Error::none) {
        state_ = State::failed;
        return err;
    }

    std::array<std::byte, 13U + 32U + 32U> psk_salt {};
    static constexpr char kPskLabel[] = "RWSRT-V2-PSK";
    std::memcpy(psk_salt.data(), kPskLabel, sizeof(kPskLabel));
    std::copy_n(nonce_c.begin(), 32U, psk_salt.begin() + sizeof(kPskLabel));
    std::copy_n(
        nonce_l.begin(), 32U, psk_salt.begin() + sizeof(kPskLabel) + 32U);

    std::array<std::byte, 48> zero_psk {};
    const std::span<const std::byte> psk_ikm =
        psk_empty ? std::span<const std::byte> {zero_psk} : passphrase;
    err = provider_.hkdf_extract_sha384(psk_salt, psk_ikm, psk_extract_);
    if (err != Error::none) {
        state_ = State::failed;
        return err;
    }
    err = provider_.hkdf_extract_sha384(d_secret_2_, psk_extract_, prk_master_);
    if (err != Error::none) {
        state_ = State::failed;
        return err;
    }
    if (intermediates_out != nullptr) {
        intermediates_out->d_secret_1 = d_secret_1_;
        intermediates_out->prk2 = prk2_;
        intermediates_out->d_secret_2 = d_secret_2_;
        intermediates_out->psk_extract = psk_extract_;
        intermediates_out->prk_master = prk_master_;
    }
    state_ = State::has_master;
    return Error::none;
}

Error KeyScheduleV2::compute_m3_confirm(std::span<const std::byte> hsv5_env_m3,
    Digest384& t3_out, Digest384& k_confirm_c_out,
    Digest384& m3_confirm_out) noexcept
{
    if (state_ != State::has_master) {
        provider_.secure_erase(t3_out);
        provider_.secure_erase(k_confirm_c_out);
        provider_.secure_erase(m3_confirm_out);
        return Error::invalid_state;
    }
    try {
        std::vector<std::byte> input;
        input.reserve(
            24U + t2_.size() + m2_confirm_.size() + 2U + hsv5_env_m3.size());
        append_str(input, "RWSRT-PEERAUTH-V2-M3", true);
        append_bytes(input, t2_);
        append_bytes(input, m2_confirm_);
        if (!append_lp16(input, hsv5_env_m3)) {
            state_ = State::failed;
            return Error::invalid_handshake_size;
        }
        Error err = provider_.sha384(input, t3_);
        if (err != Error::none) {
            state_ = State::failed;
            return err;
        }
        err = expand_labeled(
            prk_master_, "RWSRT-V2-CONFIRM-C", t3_, k_confirm_c_);
        if (err != Error::none) {
            state_ = State::failed;
            return err;
        }
        err = provider_.hmac_sha384(k_confirm_c_, t3_, m3_confirm_);
        if (err != Error::none) {
            state_ = State::failed;
            return err;
        }
        t3_out = t3_;
        k_confirm_c_out = k_confirm_c_;
        m3_confirm_out = m3_confirm_;
        state_ = State::has_m3_confirm;
        return Error::none;
    } catch (...) {
        state_ = State::failed;
        return Error::cryptographic_failure;
    }
}

Error KeyScheduleV2::verify_m3_confirm(std::span<const std::byte> hsv5_env_m3,
    std::span<const std::byte, 48> peer_m3_confirm) noexcept
{
    Digest384 t3 {};
    Digest384 k_confirm_c {};
    Digest384 expected {};
    const Error err =
        compute_m3_confirm(hsv5_env_m3, t3, k_confirm_c, expected);
    provider_.secure_erase(k_confirm_c);
    if (err != Error::none) {
        provider_.secure_erase(expected);
        return err;
    }
    const bool matches = constant_time_equal(expected, peer_m3_confirm);
    provider_.secure_erase(expected);
    if (!matches) {
        reset();
        state_ = State::failed;
        return Error::authentication_failure;
    }
    return Error::none;
}

Error KeyScheduleV2::finalize_operational_keys() noexcept
{
    if (state_ != State::has_m3_confirm) {
        return Error::invalid_state;
    }
    std::array<std::byte, 22U + 48U + 48U> tfin_input {};
    static constexpr char kFinLabel[] = "RWSRT-PEERAUTH-V2-FIN";
    std::memcpy(tfin_input.data(), kFinLabel, sizeof(kFinLabel));
    std::copy_n(t3_.begin(), 48U, tfin_input.begin() + sizeof(kFinLabel));
    std::copy_n(
        m3_confirm_.begin(), 48U, tfin_input.begin() + sizeof(kFinLabel) + 48U);

    Error err = provider_.sha384(tfin_input, keys_.t_fin);
    if (err == Error::none) {
        err = expand_labeled(
            prk_master_, "RWSRT-V2-KM-MAC", keys_.t_fin, keys_.k_session);
    }
    if (err == Error::none) {
        err = expand_labeled(
            prk_master_, "RWSRT-V2-KEK-C", keys_.t_fin, keys_.k_kek_c);
    }
    if (err == Error::none) {
        err = expand_labeled(
            prk_master_, "RWSRT-V2-KEK-L", keys_.t_fin, keys_.k_kek_l);
    }
    if (err == Error::none) {
        err = expand_labeled(
            prk_master_, "RWSRT-V2-ACP1-C", keys_.t_fin, keys_.k_acp1_c);
    }
    if (err == Error::none) {
        err = expand_labeled(
            prk_master_, "RWSRT-V2-ACP1-L", keys_.t_fin, keys_.k_acp1_l);
    }
    if (err == Error::none) {
        err = expand_labeled(
            prk_master_, "RWSRT-V2-EXPORT", keys_.t_fin, keys_.k_exporter);
    }

    // Draft-11 §4.3: zeroize all intermediate PRKs and confirm keys immediately.
    erase_intermediates();

    if (err != Error::none) {
        reset();
        state_ = State::failed;
        return err;
    }
    state_ = State::ready;
    return Error::none;
}

Error KeyScheduleV2::export_keying_material(std::string_view label,
    bool has_context, std::span<const std::byte> context,
    std::span<std::byte> output) const noexcept
{
    if (state_ != State::ready) {
        provider_.secure_erase(output);
        return Error::invalid_state;
    }
    return export_keying_material_with_root(
        provider_, keys_.k_exporter, label, has_context, context, output);
}

Error export_keying_material_with_root(CryptoProvider& provider,
    std::span<const std::byte, 48> k_exporter, std::string_view label,
    bool has_context, std::span<const std::byte> context,
    std::span<std::byte> output) noexcept
{
    if (label.empty() || label.size() > 245U || output.empty()
        || output.size() > 64U || (!has_context && !context.empty())) {
        provider.secure_erase(output);
        return Error::invalid_key_material;
    }
    try {
        Digest384 ctx_digest {};
        if (has_context) {
            const Error hash_err = provider.sha384(context, ctx_digest);
            if (hash_err != Error::none) {
                provider.secure_erase(output);
                return hash_err;
            }
        }
        const std::string full_label = "RWSRT-EXP:" + std::string(label);
        std::vector<std::byte> info;
        info.reserve(2U + full_label.size() + 1U + 48U + 2U);
        if (!append_lp16_str(info, full_label)) {
            provider.secure_erase(output);
            return Error::invalid_key_material;
        }
        append_u8(info, has_context ? 0x01U : 0x00U);
        append_bytes(info, ctx_digest);
        append_u16_be(info, static_cast<std::uint16_t>(output.size()));
        return provider.hkdf_expand_sha384(k_exporter, info, output);
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error compute_kmreq_v2_mac(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq,
    std::span<const std::byte, haicrypt_km_msg_size> haicrypt_km_msg,
    Digest384& output) noexcept
{
    if (sender_role != sender_role_caller
        && sender_role != sender_role_listener) {
        provider.secure_erase(output);
        return Error::invalid_control_payload;
    }
    std::array<std::byte, 12U + 1U + 1U + 4U + 8U + 2U + haicrypt_km_msg_size>
        input {};
    static constexpr char kLabel[] = "RWSRT-V2-KM";
    std::size_t pos = 0U;
    std::memcpy(input.data() + pos, kLabel, sizeof(kLabel));
    pos += sizeof(kLabel);
    input[pos++] = std::byte {0x02};
    input[pos++] = static_cast<std::byte>(sender_role);
    write_u32_be(input, pos, dest_socket_id);
    pos += 4U;
    write_u64_be(input, pos, km_seq);
    pos += 8U;
    write_u16_be(input, pos, static_cast<std::uint16_t>(haicrypt_km_msg_size));
    pos += 2U;
    std::copy_n(haicrypt_km_msg.begin(), haicrypt_km_msg_size,
        input.begin() + static_cast<std::ptrdiff_t>(pos));
    return provider.hmac_sha384(k_session, input, output);
}

Error compute_kmrsp_v2_mac(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq, std::uint32_t km_status,
    Digest384& output) noexcept
{
    if (sender_role != sender_role_caller
        && sender_role != sender_role_listener) {
        provider.secure_erase(output);
        return Error::invalid_control_payload;
    }
    std::array<std::byte, 12U + 1U + 1U + 4U + 8U + 4U> input {};
    static constexpr char kLabel[] = "RWSRT-V2-KM";
    std::size_t pos = 0U;
    std::memcpy(input.data() + pos, kLabel, sizeof(kLabel));
    pos += sizeof(kLabel);
    input[pos++] = std::byte {0x03};
    input[pos++] = static_cast<std::byte>(sender_role);
    write_u32_be(input, pos, dest_socket_id);
    pos += 4U;
    write_u64_be(input, pos, km_seq);
    pos += 8U;
    write_u32_be(input, pos, km_status);
    return provider.hmac_sha384(k_session, input, output);
}

Error compute_fec_mac_v2(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::span<const std::byte, 16> data_header_16b, std::uint64_t fec_seq,
    std::span<const std::byte> parity_bytes, Tag32& output) noexcept
{
    if ((sender_role != sender_role_caller
            && sender_role != sender_role_listener)
        || parity_bytes.size() > 0xffffU) {
        provider.secure_erase(output);
        return Error::invalid_payload_size;
    }
    try {
        std::vector<std::byte> input;
        input.reserve(40U + parity_bytes.size());
        append_str(input, "RWSRT-V2-KM", true);
        append_u8(input, 0x04U);
        append_u8(input, sender_role);
        append_bytes(input, data_header_16b);
        append_u64_be(input, fec_seq);
        if (!append_lp16(input, parity_bytes)) {
            provider.secure_erase(output);
            return Error::invalid_payload_size;
        }
        Digest384 full_tag {};
        const Error err = provider.hmac_sha384(k_session, input, full_tag);
        if (err != Error::none) {
            provider.secure_erase(full_tag);
            provider.secure_erase(output);
            return err;
        }
        std::copy_n(full_tag.begin(), output.size(), output.begin());
        provider.secure_erase(full_tag);
        return Error::none;
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Acp1V2Authenticator::~Acp1V2Authenticator()
{
    reset();
}

Error Acp1V2Authenticator::configure(std::span<const std::byte, 48> tx_key,
    std::span<const std::byte, 48> rx_key) noexcept
{
    reset();
    std::copy_n(tx_key.begin(), 48U, tx_key_.begin());
    std::copy_n(rx_key.begin(), 48U, rx_key_.begin());

    const Error tx_err = provider_.make_hmac_sha384(tx_key_, tx_mac_);
    if (tx_err != Error::none && tx_err != Error::unsupported) {
        reset();
        return tx_err;
    }
    const Error rx_err = provider_.make_hmac_sha384(rx_key_, rx_mac_);
    if (rx_err != Error::none && rx_err != Error::unsupported) {
        reset();
        return rx_err;
    }
    configured_ = true;
    return Error::none;
}

void Acp1V2Authenticator::reset() noexcept
{
    configured_ = false;
    tx_mac_.reset();
    rx_mac_.reset();
    provider_.secure_erase(tx_key_);
    provider_.secure_erase(rx_key_);
    tx_ctrl_seq_ = 0U;
    rx_highest_seq_ = 0U;
    rx_replay_bitmap_ = 0U;
}

Error Acp1V2Authenticator::compute_mac_chunks(MessageAuthenticator384* prepared,
    std::span<const std::byte, 48> raw_key,
    std::span<const std::span<const std::byte>> chunks,
    Tag32& output) const noexcept
{
    Digest384 full_tag {};
    if (prepared != nullptr) {
        const Error err = prepared->compute(chunks, full_tag);
        if (err != Error::none) {
            provider_.secure_erase(full_tag);
            provider_.secure_erase(output);
            return err;
        }
        std::copy_n(full_tag.begin(), output.size(), output.begin());
        provider_.secure_erase(full_tag);
        return Error::none;
    }
    try {
        std::size_t total = 0U;
        for (const auto chunk : chunks) {
            total += chunk.size();
        }
        std::vector<std::byte> combined;
        combined.reserve(total);
        for (const auto chunk : chunks) {
            append_bytes(combined, chunk);
        }
        const Error err = provider_.hmac_sha384(raw_key, combined, full_tag);
        if (err != Error::none) {
            provider_.secure_erase(full_tag);
            provider_.secure_erase(output);
            return err;
        }
        std::copy_n(full_tag.begin(), output.size(), output.begin());
        provider_.secure_erase(full_tag);
        return Error::none;
    } catch (...) {
        provider_.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

Error Acp1V2Authenticator::compute_tag_for_wire_prefix(bool for_tx,
    std::span<const std::byte> outer_wire_before_tag,
    Tag32& output) const noexcept
{
    if (!configured_) {
        provider_.secure_erase(output);
        return Error::invalid_state;
    }
    static constexpr std::array<std::byte, 18> kAcp1Label = {
        std::byte {'R'},
        std::byte {'W'},
        std::byte {'S'},
        std::byte {'R'},
        std::byte {'T'},
        std::byte {'-'},
        std::byte {'A'},
        std::byte {'C'},
        std::byte {'P'},
        std::byte {'1'},
        std::byte {'-'},
        std::byte {'V'},
        std::byte {'2'},
        std::byte {'-'},
        std::byte {'M'},
        std::byte {'A'},
        std::byte {'C'},
        std::byte {0},
    };
    const std::array<std::span<const std::byte>, 2> chunks {
        std::span<const std::byte> {kAcp1Label},
        outer_wire_before_tag,
    };
    return compute_mac_chunks(for_tx ? tx_mac_.get() : rx_mac_.get(),
        for_tx ? tx_key_ : rx_key_, chunks, output);
}

Error Acp1V2Authenticator::seal_control(
    std::span<const std::byte> inner_control, std::span<std::byte> output,
    std::size_t& bytes_written) noexcept
{
    bytes_written = 0U;
    if (!configured_) {
        return Error::invalid_state;
    }
    if (inner_control.size() < 16U || inner_control.size() > 1500U
        || (static_cast<std::uint8_t>(inner_control[0]) & 0x80U) == 0U) {
        return Error::invalid_control_payload;
    }
    const std::size_t required = inner_control.size() + acp1_v2_overhead;
    if (output.size() < required) {
        return Error::buffer_too_small;
    }
    if (tx_ctrl_seq_ == std::numeric_limits<std::uint64_t>::max()) {
        return Error::invalid_state;
    }
    const std::uint64_t next_seq = tx_ctrl_seq_ + 1U;

    const std::uint32_t inner_timestamp = read_u32_be(inner_control, 8U);
    const std::uint32_t inner_dest_sock = read_u32_be(inner_control, 12U);

    write_u16_be(output, 0U, 0xffffU);
    write_u16_be(output, 2U, acp1_control_subtype);
    write_u32_be(output, 4U, 0x00000000U);
    write_u32_be(output, 8U, inner_timestamp);
    write_u32_be(output, 12U, inner_dest_sock);
    write_u32_be(output, 16U, acp1_v2_envelope_version);
    write_u64_be(output, 20U, next_seq);
    std::copy(inner_control.begin(), inner_control.end(),
        output.begin() + static_cast<std::ptrdiff_t>(acp1_v2_inner_offset));

    const std::size_t prefix_len = acp1_v2_inner_offset + inner_control.size();
    Tag32 tag {};
    const Error err =
        compute_tag_for_wire_prefix(true, output.first(prefix_len), tag);
    if (err != Error::none) {
        provider_.secure_erase(output.first(required));
        return err;
    }
    std::copy_n(tag.begin(), acp1_v2_tag_size,
        output.begin() + static_cast<std::ptrdiff_t>(prefix_len));
    tx_ctrl_seq_ = next_seq;
    bytes_written = required;
    return Error::none;
}

Error Acp1V2Authenticator::open_control(std::span<const std::byte> envelope,
    std::span<const std::byte>& inner_control_out,
    std::uint64_t* ctrl_seq_out) noexcept
{
    inner_control_out = {};
    if (ctrl_seq_out != nullptr) {
        *ctrl_seq_out = 0U;
    }
    if (!configured_) {
        return Error::invalid_state;
    }
    if (envelope.size() < acp1_v2_overhead + 16U) {
        return Error::packet_too_short;
    }
    if (read_u16_be(envelope, 0U) != 0xffffU
        || read_u16_be(envelope, 2U) != acp1_control_subtype
        || read_u32_be(envelope, 4U) != 0x00000000U
        || read_u32_be(envelope, 16U) != acp1_v2_envelope_version) {
        return Error::invalid_control_type;
    }

    const std::uint64_t ctrl_seq = read_u64_be(envelope, 20U);
    if (ctrl_seq == 0U) {
        return Error::authentication_failure;
    }
    if (ctrl_seq <= rx_highest_seq_) {
        const std::uint64_t delta = rx_highest_seq_ - ctrl_seq;
        if (delta >= 64U || ((rx_replay_bitmap_ >> delta) & 1ULL) != 0U) {
            return Error::authentication_failure;
        }
    }

    const std::size_t prefix_len = envelope.size() - acp1_v2_tag_size;
    const auto wire_tag = envelope.subspan(prefix_len, acp1_v2_tag_size);
    Tag32 expected_tag {};
    const Error mac_err = compute_tag_for_wire_prefix(
        false, envelope.first(prefix_len), expected_tag);
    if (mac_err != Error::none) {
        provider_.secure_erase(expected_tag);
        return mac_err;
    }
    const bool mac_ok = constant_time_equal(expected_tag, wire_tag);
    provider_.secure_erase(expected_tag);
    if (!mac_ok) {
        return Error::authentication_failure;
    }

    const auto inner = envelope.subspan(
        acp1_v2_inner_offset, prefix_len - acp1_v2_inner_offset);
    if (inner.size() < 16U
        || (static_cast<std::uint8_t>(inner[0]) & 0x80U) == 0U) {
        return Error::invalid_control_payload;
    }
    const std::uint32_t outer_ts = read_u32_be(envelope, 8U);
    const std::uint32_t outer_dest = read_u32_be(envelope, 12U);
    const std::uint32_t inner_ts = read_u32_be(inner, 8U);
    const std::uint32_t inner_dest = read_u32_be(inner, 12U);
    if (outer_ts != inner_ts || outer_dest != inner_dest) {
        return Error::authentication_failure;
    }

    // Update 64-packet sliding replay window ONLY after full authentication.
    if (ctrl_seq > rx_highest_seq_) {
        const std::uint64_t shift = ctrl_seq - rx_highest_seq_;
        if (shift >= 64U) {
            rx_replay_bitmap_ = 1ULL;
        } else {
            rx_replay_bitmap_ = (rx_replay_bitmap_ << shift) | 1ULL;
        }
        rx_highest_seq_ = ctrl_seq;
    } else {
        const std::uint64_t delta = rx_highest_seq_ - ctrl_seq;
        rx_replay_bitmap_ |= (1ULL << delta);
    }

    inner_control_out = inner;
    if (ctrl_seq_out != nullptr) {
        *ctrl_seq_out = ctrl_seq;
    }
    return Error::none;
}

bool Acp1V2Authenticator::is_allowed_unwrapped_control(
    std::span<const std::byte> raw_control_packet) noexcept
{
    if (raw_control_packet.size() < 16U) {
        return false;
    }
    const std::uint16_t type_word = read_u16_be(raw_control_packet, 0U);
    if ((type_word & 0x8000U) == 0U) {
        return false;
    }
    const std::uint16_t ctrl_type =
        static_cast<std::uint16_t>(type_word & 0x7fffU);
    const std::uint16_t subtype = read_u16_be(raw_control_packet, 2U);

    // (a) 0x7f05 ACP1 v2 envelope (envelope_version == 2)
    if (ctrl_type == 0x7fffU && subtype == acp1_control_subtype) {
        return raw_control_packet.size() >= acp1_v2_overhead + 16U
            && read_u32_be(raw_control_packet, 16U) == acp1_v2_envelope_version;
    }

    // (b) Idempotent HSv5 Handshake (type 0x0000) carrying extension 0x7f1a
    if (ctrl_type == 0x0000U && raw_control_packet.size() >= 16U + 48U + 4U) {
        if (read_u32_be(raw_control_packet, 16U) != 5U) {
            return false;
        }
        std::size_t pos = 16U + 48U;
        while (pos + 4U <= raw_control_packet.size()) {
            const std::uint16_t ext_type = read_u16_be(raw_control_packet, pos);
            const std::size_t ext_len = static_cast<std::size_t>(read_u16_be(
                                            raw_control_packet, pos + 2U))
                * 4U;
            pos += 4U;
            if (pos + ext_len > raw_control_packet.size()) {
                return false;
            }
            if (ext_type == extension_type) {
                return true;
            }
            pos += ext_len;
        }
    }
    return false;
}

Error make_srt_gcm_iv_v2(std::uint32_t seq_31,
    std::span<const std::byte, 16> salt,
    std::span<std::byte, 12> iv_out) noexcept
{
    if ((seq_31 & 0x80000000U) != 0U) {
        return Error::invalid_key_material;
    }
    std::copy_n(salt.begin(), 12U, iv_out.begin());
    iv_out[8] ^= static_cast<std::byte>((seq_31 >> 24U) & 0xffU);
    iv_out[9] ^= static_cast<std::byte>((seq_31 >> 16U) & 0xffU);
    iv_out[10] ^= static_cast<std::byte>((seq_31 >> 8U) & 0xffU);
    iv_out[11] ^= static_cast<std::byte>(seq_31 & 0xffU);
    return Error::none;
}

Error make_srt_gcm_aad_v2(std::span<const std::byte, 16> wire_data_hdr,
    std::span<std::byte, 16> aad_out) noexcept
{
    if ((static_cast<std::uint8_t>(wire_data_hdr[0]) & 0x80U) != 0U) {
        return Error::invalid_packet_type;
    }
    std::copy_n(wire_data_hdr.begin(), 16U, aad_out.begin());
    // Clear R (retransmission, bit 26 of word 1 = bit 2 of byte 4) in AAD.
    aad_out[4] &= ~std::byte {0x04};
    return Error::none;
}

Error seal_data_v2(CryptoProvider& provider, std::span<const std::byte, 32> sek,
    std::span<const std::byte, 16> salt,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> plaintext, std::span<std::byte> ciphertext,
    std::span<std::byte, 16> gcm_tag) noexcept
{
    if (ciphertext.size() < plaintext.size()) {
        return Error::buffer_too_small;
    }
    const std::uint32_t seq_31 = read_u32_be(wire_data_hdr, 0U);
    std::array<std::byte, 12> iv {};
    std::array<std::byte, 16> aad {};
    Error err = make_srt_gcm_iv_v2(seq_31, salt, iv);
    if (err != Error::none) {
        return err;
    }
    err = make_srt_gcm_aad_v2(wire_data_hdr, aad);
    if (err != Error::none) {
        return err;
    }
    std::unique_ptr<AuthenticatedPayloadCipher> cipher;
    err = provider.make_aes_gcm_cipher(sek, cipher);
    if (err != Error::none || cipher == nullptr) {
        provider.secure_erase(gcm_tag);
        return err == Error::none ? Error::cryptographic_failure : err;
    }
    return cipher->seal(
        iv, aad, plaintext, ciphertext.first(plaintext.size()), gcm_tag);
}

Error open_data_v2(CryptoProvider& provider, std::span<const std::byte, 32> sek,
    std::span<const std::byte, 16> salt,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte, 16> gcm_tag,
    std::span<std::byte> plaintext) noexcept
{
    if (plaintext.size() < ciphertext.size()) {
        return Error::buffer_too_small;
    }
    const std::uint32_t seq_31 = read_u32_be(wire_data_hdr, 0U);
    std::array<std::byte, 12> iv {};
    std::array<std::byte, 16> aad {};
    Error err = make_srt_gcm_iv_v2(seq_31, salt, iv);
    if (err != Error::none) {
        provider.secure_erase(plaintext.first(ciphertext.size()));
        return err;
    }
    err = make_srt_gcm_aad_v2(wire_data_hdr, aad);
    if (err != Error::none) {
        provider.secure_erase(plaintext.first(ciphertext.size()));
        return err;
    }
    std::unique_ptr<AuthenticatedPayloadCipher> cipher;
    err = provider.make_aes_gcm_cipher(sek, cipher);
    if (err != Error::none || cipher == nullptr) {
        provider.secure_erase(plaintext.first(ciphertext.size()));
        return err == Error::none ? Error::cryptographic_failure : err;
    }
    return cipher->open(
        iv, aad, ciphertext, gcm_tag, plaintext.first(ciphertext.size()));
}

void TxKeyRotationV2::init_isn(std::uint32_t isn) noexcept
{
    snd_una_seq = isn & 0x7fffffffU;
    next_tx_seq = snd_una_seq;
}

bool TxKeyRotationV2::can_queue_message(std::int32_t msg_ttl_ms) const noexcept
{
    // Draft-11 D10-L-1: Mode 1 (!late_drop_active) rejects ALL finite TTLs
    // (msg_ttl_ms >= 0, including 0); only SRT_MSGTTL_INF (-1 / < 0) allowed.
    return late_drop_active || (msg_ttl_ms < 0);
}

bool TxKeyRotationV2::old_gen_drained() const noexcept
{
    return unacked_prev_gen_seqs.empty();
}

bool TxKeyRotationV2::can_emit_next_kmreq() const noexcept
{
    if (active_tx_km_seq == 0U || pending_km_seq != 0U) {
        return false;
    }
    if (consumed_sequences_current_sek
        < effective_refresh_rate - effective_preannounce) {
        return false;
    }
    if (!late_drop_active && active_tx_km_seq >= 2U && !old_gen_drained()) {
        return false;
    }
    return true;
}

bool TxKeyRotationV2::start_next_kmreq() noexcept
{
    if (!can_emit_next_kmreq()) {
        return false;
    }
    pending_km_seq = active_tx_km_seq + 1U;
    sent_km_seq = pending_km_seq;
    return true;
}

bool TxKeyRotationV2::consume_positions(std::uint64_t count, bool track_arq)
{
    if (count == 0ULL || active_tx_km_seq == 0ULL) {
        return false;
    }
    if (publication_gate != nullptr && !publication_gate->data_path_allowed()) {
        return false;
    }
    if (consumed_sequences_current_sek > ceiling_per_sek
        || count > ceiling_per_sek - consumed_sequences_current_sek) {
        return false;
    }
    const std::uint64_t cur_span = seq_dist_31(snd_una_seq, next_tx_seq);
    if (cur_span >= maximum_sequences_per_sek
        || count >= maximum_sequences_per_sek - cur_span) {
        return false;
    }
    if (track_arq) {
        for (std::uint64_t i = 0U; i < count; ++i) {
            unacked_cur_gen_seqs.insert(
                static_cast<std::uint32_t>((next_tx_seq + i) & 0x7fffffffU));
        }
    }
    next_tx_seq = static_cast<std::uint32_t>(
        (static_cast<std::uint64_t>(next_tx_seq) + count) & 0x7fffffffULL);
    consumed_sequences_current_sek += count;
    return true;
}

bool TxKeyRotationV2::on_authenticated_ack(
    std::uint32_t cumulative_ack_seq) noexcept
{
    cumulative_ack_seq &= 0x7fffffffU;
    const std::uint32_t adv = seq_dist_31(snd_una_seq, cumulative_ack_seq);
    const std::uint32_t span = seq_dist_31(snd_una_seq, next_tx_seq);
    if (adv == 0U || adv > span) {
        return false;
    }
    for (auto it = unacked_prev_gen_seqs.begin();
        it != unacked_prev_gen_seqs.end();) {
        if (seq_dist_31(snd_una_seq, *it) < adv) {
            it = unacked_prev_gen_seqs.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = unacked_cur_gen_seqs.begin();
        it != unacked_cur_gen_seqs.end();) {
        if (seq_dist_31(snd_una_seq, *it) < adv) {
            it = unacked_cur_gen_seqs.erase(it);
        } else {
            ++it;
        }
    }
    snd_una_seq = cumulative_ack_seq;
    return true;
}

KmProcessingResult TxKeyRotationV2::on_kmrsp(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint32_t local_socket_id,
    std::uint64_t km_seq, std::uint32_t km_status,
    std::span<const std::byte, 48> kmrsp_mac,
    std::uint8_t peer_sender_role) noexcept
{
    Digest384 expected {};
    if (compute_kmrsp_v2_mac(provider, k_session, peer_sender_role,
            local_socket_id, km_seq, km_status, expected)
        != Error::none) {
        provider.secure_erase(expected);
        return KmProcessingResult::ignored;
    }
    const bool mac_ok = constant_time_equal(expected, kmrsp_mac);
    provider.secure_erase(expected);
    if (!mac_ok) {
        return KmProcessingResult::ignored;
    }
    if (publication_gate != nullptr && !publication_gate->tx_enabled()) {
        return KmProcessingResult::abort;
    }
    if (km_status != km_status_ok || km_seq == 0ULL || km_seq > sent_km_seq) {
        return KmProcessingResult::abort;
    }
    // Idempotent duplicate ACK: do not reset consumed_sequences_current_sek.
    if (pending_km_seq == 0ULL || km_seq <= active_tx_km_seq
        || km_seq != pending_km_seq) {
        return KmProcessingResult::ignored;
    }
    if (active_tx_km_seq >= 1ULL) {
        unacked_prev_gen_seqs = std::move(unacked_cur_gen_seqs);
        unacked_cur_gen_seqs.clear();
    }
    active_tx_km_seq = km_seq;
    pending_km_seq = 0ULL;
    consumed_sequences_current_sek = 0ULL;
    if (km_seq == 1ULL) {
        sender_secured = true;
        if (publication_gate != nullptr) {
            publication_gate->on_initial_kmrsp_ok();
        }
    }
    return KmProcessingResult::accepted;
}

void RxKeyRotationV2::erase_all(CryptoProvider& provider) noexcept
{
    for (auto& slot : slots) {
        provider.secure_erase(slot.sek);
        provider.secure_erase(slot.salt);
        slot = RxKeySlotV2 {};
    }
    provider.secure_erase(last_accepted_km_msg);
    highest_accepted_km_seq = 0ULL;
}

void RxKeyRotationV2::tick(
    CryptoProvider& provider, std::uint64_t now_ms) noexcept
{
    if (!late_drop_active) {
        return;
    }
    for (auto& slot : slots) {
        if (slot.valid && slot.retiring && now_ms >= slot.retire_at_ms) {
            provider.secure_erase(slot.sek);
            provider.secure_erase(slot.salt);
            slot = RxKeySlotV2 {};
        }
    }
}

KmProcessingResult RxKeyRotationV2::on_kmreq(CryptoProvider& provider,
    std::uint64_t now_ms, std::span<const std::byte, 48> k_session,
    std::span<const std::byte, 32> k_kek, std::uint32_t local_socket_id,
    std::uint64_t km_seq,
    std::span<const std::byte, haicrypt_km_msg_size> haicrypt_km_msg,
    std::span<const std::byte, 48> km_mac,
    std::uint8_t peer_sender_role) noexcept
{
    tick(provider, now_ms);
    Digest384 expected {};
    if (compute_kmreq_v2_mac(provider, k_session, peer_sender_role,
            local_socket_id, km_seq, haicrypt_km_msg, expected)
        != Error::none) {
        provider.secure_erase(expected);
        return KmProcessingResult::ignored;
    }
    const bool mac_ok = constant_time_equal(expected, km_mac);
    provider.secure_erase(expected);
    if (!mac_ok) {
        return KmProcessingResult::ignored;
    }
    if (publication_gate != nullptr && !publication_gate->rx_enabled()) {
        return KmProcessingResult::abort;
    }
    if (km_seq == 0ULL || km_seq < highest_accepted_km_seq) {
        return KmProcessingResult::ignored;
    }
    if (km_seq == highest_accepted_km_seq) {
        return constant_time_equal(haicrypt_km_msg, last_accepted_km_msg)
            ? KmProcessingResult::accepted
            : KmProcessingResult::abort;
    }
    if (km_seq > highest_accepted_km_seq + 1ULL) {
        return KmProcessingResult::abort;
    }

    HaiCryptKmV2 parsed {};
    if (parse_haicrypt_km_msg_v2(haicrypt_km_msg, parsed) != Error::none) {
        return KmProcessingResult::abort;
    }
    const std::uint8_t expected_kk = (km_seq & 1ULL) != 0ULL ? 0x01U : 0x02U;
    if (parsed.kk_flag != expected_kk) {
        return KmProcessingResult::abort;
    }
    const std::size_t idx = parsed.kk_flag == 0x01U ? 0U : 1U;
    auto& target = slots[idx];
    if (target.valid) {
        if (!late_drop_active) {
            provider.secure_erase(target.sek);
            provider.secure_erase(target.salt);
            target = RxKeySlotV2 {};
        } else {
            if (!target.retiring) {
                target.retiring = true;
                target.retire_at_ms = now_ms + retention_duration_ms;
            }
            return KmProcessingResult::ignored;
        }
    }

    Key32 sek {};
    std::size_t written = 0U;
    if (provider.unwrap_key(k_kek, parsed.wrapped_sek, sek, written)
            != Error::none
        || written != 32U) {
        provider.secure_erase(sek);
        return KmProcessingResult::abort;
    }
    const auto& opposite = slots[1U - idx];
    if (opposite.valid && constant_time_equal(sek, opposite.sek)
        && constant_time_equal(parsed.salt, opposite.salt)) {
        provider.secure_erase(sek);
        return KmProcessingResult::abort;
    }

    target.valid = true;
    target.sek = sek;
    target.salt = parsed.salt;
    target.km_seq = km_seq;
    target.retiring = false;
    target.retire_at_ms = 0ULL;
    provider.secure_erase(sek);

    highest_accepted_km_seq = km_seq;
    std::copy_n(haicrypt_km_msg.begin(), haicrypt_km_msg_size,
        last_accepted_km_msg.begin());
    if (km_seq == 1ULL && publication_gate != nullptr) {
        publication_gate->on_initial_peer_kmreq_installed();
    }
    return KmProcessingResult::accepted;
}

bool RxKeyRotationV2::on_data(CryptoProvider& provider, std::uint64_t now_ms,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte, 16> gcm_tag,
    std::vector<std::byte>* plaintext_out)
{
    if (publication_gate != nullptr && !publication_gate->data_path_allowed()) {
        return false;
    }
    tick(provider, now_ms);
    const std::uint8_t kk = static_cast<std::uint8_t>(
        (static_cast<std::uint8_t>(wire_data_hdr[4]) >> 3U) & 0x03U);
    if (kk != 0x01U && kk != 0x02U) {
        return false;
    }
    const std::size_t idx = kk == 0x01U ? 0U : 1U;
    const auto& slot = slots[idx];
    if (!slot.valid) {
        return false;
    }
    std::vector<std::byte> scratch(ciphertext.size());
    const Error err = open_data_v2(provider, slot.sek, slot.salt, wire_data_hdr,
        ciphertext, gcm_tag, scratch);
    if (err != Error::none) {
        if (!scratch.empty()) {
            provider.secure_erase(scratch);
        }
        return false;
    }
    if (plaintext_out != nullptr) {
        *plaintext_out = std::move(scratch);
    }
    if (late_drop_active && slot.km_seq == highest_accepted_km_seq
        && slot.km_seq >= 2ULL) {
        auto& prev = slots[1U - idx];
        if (prev.valid && prev.km_seq == slot.km_seq - 1ULL && !prev.retiring) {
            prev.retiring = true;
            prev.retire_at_ms = now_ms + retention_duration_ms;
        }
    }
    return true;
}

Error RxDeliveryWindowV2::init(std::uint32_t isn, std::uint32_t flow_window,
    bool late_drop, EndpointPublicationGate* gate) noexcept
{
    if (flow_window == 0U || flow_window >= maximum_flow_window_exclusive) {
        return Error::invalid_handshake_value;
    }
    late_drop_active = late_drop;
    window_size = flow_window;
    rx_next_seq = isn & 0x7fffffffU;
    highest_seen_seq = rx_next_seq;
    has_ahead = false;
    rx_buf.clear();
    dropped_seqs.clear();
    loss_list.clear();
    publication_gate = gate;
    return Error::none;
}

void RxDeliveryWindowV2::note_frontier(std::uint32_t target_dist)
{
    const std::uint32_t start_d =
        has_ahead ? (seq_dist_31(rx_next_seq, highest_seen_seq) + 1U) : 0U;
    for (std::uint32_t d = start_d; d < target_dist; ++d) {
        const std::uint32_t gap = (rx_next_seq + d) & 0x7fffffffU;
        if (rx_buf.count(gap) == 0U && dropped_seqs.count(gap) == 0U) {
            loss_list.insert(gap);
        }
    }
    if (!has_ahead
        || target_dist > seq_dist_31(rx_next_seq, highest_seen_seq)) {
        highest_seen_seq = (rx_next_seq + target_dist) & 0x7fffffffU;
        has_ahead = true;
    }
}

void RxDeliveryWindowV2::advance_contiguous(DeliveryBatch& delivered)
{
    while (true) {
        auto it_buf = rx_buf.find(rx_next_seq);
        if (it_buf != rx_buf.end()) {
            auto& packet = delivered.emplace_back();
            packet.seq = rx_next_seq;
            packet.payload = std::move(it_buf->second.payload);
            packet.pp = it_buf->second.pp;
            packet.msg_no = it_buf->second.msg_no;
            packet.timestamp = it_buf->second.timestamp;
            rx_buf.erase(it_buf);
            dropped_seqs.erase(rx_next_seq);
            loss_list.erase(rx_next_seq);
            rx_next_seq = (rx_next_seq + 1U) & 0x7fffffffU;
            continue;
        }
        auto it_drop = dropped_seqs.find(rx_next_seq);
        if (it_drop != dropped_seqs.end()) {
            dropped_seqs.erase(it_drop);
            loss_list.erase(rx_next_seq);
            rx_next_seq = (rx_next_seq + 1U) & 0x7fffffffU;
            continue;
        }
        break;
    }
    if (has_ahead
        && seq_dist_31(rx_next_seq, highest_seen_seq) >= window_size) {
        has_ahead = false;
        highest_seen_seq = rx_next_seq;
    }
}

bool RxDeliveryWindowV2::on_wire_data(CryptoProvider& provider,
    RxKeyRotationV2& rx_rot, std::uint64_t now_ms,
    std::span<const std::byte, 16> wire_data_hdr,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte, 16> gcm_tag, DeliveryBatch& delivered)
{
    delivered.clear();
    if (publication_gate != nullptr && !publication_gate->data_path_allowed()) {
        return false;
    }
    const std::uint32_t seq_31 = read_u32_be(wire_data_hdr, 0U) & 0x7fffffffU;
    const std::uint32_t dist = seq_dist_31(rx_next_seq, seq_31);
    if (dist >= window_size) {
        return false;
    }
    std::vector<std::byte> plain;
    if (!rx_rot.on_data(
            provider, now_ms, wire_data_hdr, ciphertext, gcm_tag, &plain)) {
        return false;
    }
    if (dropped_seqs.count(seq_31) != 0U || rx_buf.count(seq_31) != 0U) {
        return true;
    }
    note_frontier(dist);
    loss_list.erase(seq_31);
    const std::uint32_t word1 = read_u32_be(wire_data_hdr, 4U);
    BufferedPacket buffered {};
    buffered.payload = std::move(plain);
    buffered.pp = static_cast<std::uint8_t>((word1 >> 30U) & 0x03U);
    buffered.msg_no = word1 & 0x03ffffffU;
    buffered.timestamp = read_u32_be(wire_data_hdr, 8U);
    rx_buf[seq_31] = std::move(buffered);
    advance_contiguous(delivered);
    return true;
}

bool RxDeliveryWindowV2::on_authenticated_dropreq(
    std::uint32_t first_seq, std::uint32_t last_seq, DeliveryBatch& delivered)
{
    delivered.clear();
    if (publication_gate != nullptr && !publication_gate->data_path_allowed()) {
        return false;
    }
    if (!late_drop_active) {
        return false;
    }
    first_seq &= 0x7fffffffU;
    last_seq &= 0x7fffffffU;
    const std::uint32_t range_span = seq_dist_31(first_seq, last_seq);
    const std::uint32_t d_last = seq_dist_31(rx_next_seq, last_seq);
    if (range_span >= window_size || d_last >= window_size) {
        return false;
    }
    const std::uint32_t d_first = seq_dist_31(rx_next_seq, first_seq);
    const std::uint32_t pre_cursor = seq_dist_31(first_seq, rx_next_seq);
    std::uint32_t start_off = 0U;
    if (d_first + range_span == d_last) {
        start_off = d_first;
    } else if (pre_cursor + d_last == range_span) {
        start_off = 0U;
    } else {
        return false;
    }
    note_frontier(d_last);
    for (std::uint32_t off = start_off; off <= d_last; ++off) {
        const std::uint32_t seq = (rx_next_seq + off) & 0x7fffffffU;
        loss_list.erase(seq);
        if (rx_buf.count(seq) == 0U) {
            dropped_seqs.insert(seq);
        }
    }
    advance_contiguous(delivered);
    return true;
}

Error compute_sim_possession_proof_2_mac(CryptoProvider& provider,
    std::span<const std::byte, 48> z_chal,
    std::span<const std::byte> challenge_bytes, Digest384& output) noexcept
{
    try {
        std::vector<std::byte> input;
        input.reserve(40U + challenge_bytes.size());
        append_str(input, "SRT Identity Manager possession proof 2", true);
        append_bytes(input, challenge_bytes);
        return provider.hmac_sha384(z_chal, input, output);
    } catch (...) {
        provider.secure_erase(output);
        return Error::cryptographic_failure;
    }
}

} // namespace robotweax::srt::peer_authentication_v2
#endif
