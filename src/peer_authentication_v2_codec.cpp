// SPDX-License-Identifier: MIT

#include "peer_authentication_v2.hpp"

#ifdef ROBOTWEAX_SRT_PQC

#include <algorithm>
#include <array>
#include <cstring>
#include <set>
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

[[nodiscard]] bool read_lp16_view(std::span<const std::byte> input,
    std::size_t& pos, std::span<const std::byte>& slice_out) noexcept
{
    if (pos + 2U > input.size()) {
        return false;
    }
    const std::size_t len = read_u16_be(input, pos);
    pos += 2U;
    if (pos + len > input.size()) {
        return false;
    }
    slice_out = input.subspan(pos, len);
    pos += len;
    return true;
}

[[nodiscard]] bool read_lp16_string(
    std::span<const std::byte> input, std::size_t& pos, std::string& string_out)
{
    std::span<const std::byte> view {};
    if (!read_lp16_view(input, pos, view)) {
        return false;
    }
    string_out.assign(reinterpret_cast<const char*>(view.data()), view.size());
    return true;
}

[[nodiscard]] bool key_id_less(const KeyId& left, const KeyId& right) noexcept
{
    return std::memcmp(left.data(), right.data(), left.size()) < 0;
}

} // namespace

Error build_context_header(std::uint32_t caller_socket_id,
    std::uint32_t listener_discovery_socket_id, std::uint32_t mode_flags,
    std::span<const std::byte, 48> group_ctx_hash,
    std::span<std::byte, context_header_size> output) noexcept
{
    if (caller_socket_id == 0U || listener_discovery_socket_id == 0U
        || caller_socket_id == listener_discovery_socket_id
        || !valid_mode_flags(mode_flags)) {
        return Error::invalid_handshake_value;
    }
    const bool group_profile = (mode_flags & mode_flag_group_profile) != 0U;
    if (!group_profile && !constant_time_is_zero(group_ctx_hash)) {
        return Error::invalid_handshake_value;
    }
    if (group_profile && constant_time_is_zero(group_ctx_hash)) {
        return Error::invalid_handshake_value;
    }
    write_u32_be(output, 0U, caller_socket_id);
    write_u32_be(output, 4U, listener_discovery_socket_id);
    write_u32_be(output, 8U, mode_flags);
    std::copy_n(group_ctx_hash.begin(), 48U, output.begin() + 12);
    return Error::none;
}

std::size_t expected_flight_body_size(
    SliceMessageType msg_type, SuiteId suite) noexcept
{
    const SuiteParameters params = suite_parameters(suite);
    switch (msg_type) {
    case SliceMessageType::m1:
        return params.m1_body_size;
    case SliceMessageType::m2:
        return params.m2_body_size;
    case SliceMessageType::m3:
        return params.m3_body_size;
    case SliceMessageType::slice_ack:
        return 0U;
    }
    return 0U;
}

Error encode_slice_header(const SliceHeader& header,
    std::span<std::byte, slice_header_size> output) noexcept
{
    if (header.magic != slice_magic_v2 || !is_supported_suite(header.suite_id)
        || header.flags != 0U || header.reserved != 0U) {
        return Error::invalid_extension;
    }
    output[0] = static_cast<std::byte>(header.magic);
    output[1] = static_cast<std::byte>(header.msg_type);
    write_u16_be(output, 2U, header.suite_id);
    write_u16_be(output, 4U, header.flight_seq);
    output[6] = static_cast<std::byte>(header.slice_idx);
    output[7] = static_cast<std::byte>(header.slice_total);
    write_u16_be(output, 8U, header.total_body_len);
    write_u16_be(output, 10U, header.slice_offset);
    output[12] = static_cast<std::byte>(header.ack_bitmap);
    output[13] = static_cast<std::byte>(header.flags);
    write_u16_be(output, 14U, header.reserved);
    return Error::none;
}

Error decode_and_validate_slice_header(std::span<const std::byte> input,
    SliceHeader& output, std::uint8_t peer_slice_total) noexcept
{
    output = SliceHeader {};
    if (input.size() < slice_header_size) {
        return Error::invalid_extension;
    }
    const std::uint8_t magic = static_cast<std::uint8_t>(input[0]);
    const std::uint8_t raw_msg_type = static_cast<std::uint8_t>(input[1]);
    const std::uint16_t suite_raw = read_u16_be(input, 2U);
    const std::uint16_t flight_seq = read_u16_be(input, 4U);
    const std::uint8_t slice_idx = static_cast<std::uint8_t>(input[6]);
    const std::uint8_t slice_total = static_cast<std::uint8_t>(input[7]);
    const std::uint16_t total_body_len = read_u16_be(input, 8U);
    const std::uint16_t slice_offset = read_u16_be(input, 10U);
    const std::uint8_t ack_bitmap = static_cast<std::uint8_t>(input[12]);
    const std::uint8_t flags = static_cast<std::uint8_t>(input[13]);
    const std::uint16_t reserved = read_u16_be(input, 14U);

    if (magic != slice_magic_v2 || !is_supported_suite(suite_raw) || flags != 0U
        || reserved != 0U) {
        return Error::invalid_extension;
    }
    if (raw_msg_type < 1U || raw_msg_type > 4U) {
        return Error::invalid_extension;
    }
    const auto msg_type = static_cast<SliceMessageType>(raw_msg_type);
    const auto suite = static_cast<SuiteId>(suite_raw);

    if (peer_slice_total > 0U && peer_slice_total <= max_slices) {
        const std::uint8_t valid_mask = static_cast<std::uint8_t>(
            peer_slice_total == max_slices ? 0xffU
                                           : ((1U << peer_slice_total) - 1U));
        if ((ack_bitmap & static_cast<std::uint8_t>(~valid_mask)) != 0U) {
            return Error::invalid_extension;
        }
    }

    if (msg_type == SliceMessageType::slice_ack) {
        if ((flight_seq != 1U && flight_seq != 2U) || slice_idx != 0U
            || slice_total != 0U || total_body_len != 0U
            || slice_offset != 0U) {
            return Error::invalid_extension;
        }
    } else {
        const std::uint16_t expected_flight =
            static_cast<std::uint16_t>(raw_msg_type);
        const std::size_t expected_len =
            expected_flight_body_size(msg_type, suite);
        if (flight_seq != expected_flight || slice_total == 0U
            || slice_total > max_slices || slice_idx >= slice_total
            || total_body_len != expected_len || (slice_offset % 4U) != 0U
            || (slice_idx == 0U && slice_offset != 0U)
            || slice_offset >= total_body_len) {
            return Error::invalid_extension;
        }
        if (msg_type == SliceMessageType::m3 && slice_total != 1U) {
            return Error::invalid_extension;
        }
    }

    output.magic = magic;
    output.msg_type = msg_type;
    output.suite_id = suite_raw;
    output.flight_seq = flight_seq;
    output.slice_idx = slice_idx;
    output.slice_total = slice_total;
    output.total_body_len = total_body_len;
    output.slice_offset = slice_offset;
    output.ack_bitmap = ack_bitmap;
    output.flags = flags;
    output.reserved = reserved;
    return Error::none;
}

Error parse_m1_prefix(
    std::span<const std::byte> m1_bytes, M1Prefix& output) noexcept
{
    output = M1Prefix {};
    if (m1_bytes.size() < m1_prefix_size) {
        return Error::invalid_handshake_size;
    }
    output.suite_id = read_u16_be(m1_bytes, 0U);
    output.mode_flags = read_u32_be(m1_bytes, 2U);
    std::copy_n(m1_bytes.begin() + 6, 32U, output.nonce_c.begin());
    std::copy_n(m1_bytes.begin() + 38, 32U, output.key_id_c.begin());
    std::copy_n(m1_bytes.begin() + 70, 32U, output.key_id_l.begin());
    return Error::none;
}

Error validate_m1_pre_admission(const M1Prefix& prefix,
    const M1PreAdmissionPolicy& policy,
    std::uint16_t slice_header_suite_id) noexcept
{
    if (!is_supported_suite(prefix.suite_id)
        || prefix.suite_id != slice_header_suite_id
        || prefix.suite_id
            != static_cast<std::uint16_t>(policy.expected_suite)) {
        return Error::invalid_extension;
    }
    if (!valid_mode_flags(prefix.mode_flags)
        || prefix.mode_flags != policy.expected_mode_flags) {
        return Error::authentication_failure;
    }
    if (policy.caller_socket_id == 0U
        || policy.listener_discovery_socket_id == 0U
        || policy.caller_socket_id == policy.listener_discovery_socket_id) {
        return Error::invalid_handshake_value;
    }
    if (constant_time_is_zero(prefix.nonce_c)) {
        return Error::authentication_failure;
    }
    for (const auto& active_nonce : policy.active_outbound_caller_nonces) {
        if (constant_time_equal(prefix.nonce_c, active_nonce)) {
            return Error::authentication_failure;
        }
    }
    if (!constant_time_equal(prefix.key_id_l, policy.local_key_id)) {
        return Error::authentication_failure;
    }
    if (!policy.allow_self_key
        && constant_time_equal(prefix.key_id_c, policy.local_key_id)) {
        return Error::authentication_failure;
    }
    bool pinned = false;
    for (const auto& pin : policy.trusted_pins) {
        if (constant_time_equal(prefix.key_id_c, pin)) {
            pinned = true;
            break;
        }
    }
    if (!pinned) {
        return Error::authentication_failure;
    }
    return Error::none;
}

Error encode_m1_body(
    const M1Body& body, std::vector<std::byte>& output) noexcept
{
    output.clear();
    const SuiteParameters params = suite_parameters(body.suite_id);
    if (params.m1_body_size == 0U || !valid_mode_flags(body.mode_flags)
        || body.eph_pk_t_c.size() != params.classical_pk_size
        || body.eph_ek_pq_c.size() != params.pq_ek_size
        || body.auth_pk_t_to_l.size() != params.classical_pk_size
        || body.ct_pq_stat_l.size() != params.pq_ct_size) {
        return Error::invalid_handshake_value;
    }
    try {
        output.reserve(params.m1_body_size);
        append_u16_be(output, static_cast<std::uint16_t>(body.suite_id));
        append_u32_be(output, body.mode_flags);
        append_bytes(output, body.nonce_c);
        append_bytes(output, body.key_id_c);
        append_bytes(output, body.key_id_l);
        if (!append_lp16(output, body.eph_pk_t_c)
            || !append_lp16(output, body.eph_ek_pq_c)
            || !append_lp16(output, body.auth_pk_t_to_l)
            || !append_lp16(output, body.ct_pq_stat_l)
            || output.size() != params.m1_body_size) {
            output.clear();
            return Error::invalid_handshake_size;
        }
        return Error::none;
    } catch (...) {
        output.clear();
        return Error::cryptographic_failure;
    }
}

Error decode_m1_body(std::span<const std::byte> input, M1Body& output) noexcept
{
    output = M1Body {};
    M1Prefix prefix {};
    const Error pfx_err = parse_m1_prefix(input, prefix);
    if (pfx_err != Error::none) {
        return pfx_err;
    }
    if (!is_supported_suite(prefix.suite_id)) {
        return Error::invalid_extension;
    }
    // encode_m1_body refuses invalid mode flags, so the decoder must as well:
    // every body that decodes re-encodes to the same bytes.
    if (!valid_mode_flags(prefix.mode_flags)) {
        return Error::invalid_handshake_value;
    }
    const auto suite = static_cast<SuiteId>(prefix.suite_id);
    const SuiteParameters params = suite_parameters(suite);
    if (input.size() != params.m1_body_size) {
        return Error::invalid_handshake_size;
    }
    std::size_t pos = m1_prefix_size;
    std::span<const std::byte> eph_t {}, eph_pq {}, auth_t {}, ct_stat_l {};
    if (!read_lp16_view(input, pos, eph_t)
        || !read_lp16_view(input, pos, eph_pq)
        || !read_lp16_view(input, pos, auth_t)
        || !read_lp16_view(input, pos, ct_stat_l) || pos != input.size()
        || eph_t.size() != params.classical_pk_size
        || eph_pq.size() != params.pq_ek_size
        || auth_t.size() != params.classical_pk_size
        || ct_stat_l.size() != params.pq_ct_size) {
        return Error::invalid_handshake_size;
    }
    try {
        output.suite_id = suite;
        output.mode_flags = prefix.mode_flags;
        output.nonce_c = prefix.nonce_c;
        output.key_id_c = prefix.key_id_c;
        output.key_id_l = prefix.key_id_l;
        output.eph_pk_t_c.assign(eph_t.begin(), eph_t.end());
        output.eph_ek_pq_c.assign(eph_pq.begin(), eph_pq.end());
        output.auth_pk_t_to_l.assign(auth_t.begin(), auth_t.end());
        output.ct_pq_stat_l.assign(ct_stat_l.begin(), ct_stat_l.end());
        return Error::none;
    } catch (...) {
        output = M1Body {};
        return Error::cryptographic_failure;
    }
}

Error encode_m2_body_without_confirm(
    const M2Body& body, std::vector<std::byte>& output) noexcept
{
    output.clear();
    const SuiteParameters params = suite_parameters(body.suite_id);
    if (params.m2_body_size < 48U
        || body.eph_pk_t_l.size() != params.classical_pk_size
        || body.ct_pq_eph.size() != params.pq_ct_size
        || body.auth_pk_t_to_c.size() != params.classical_pk_size
        || body.ct_pq_stat_c.size() != params.pq_ct_size) {
        return Error::invalid_handshake_value;
    }
    try {
        output.reserve(params.m2_body_size - 48U);
        append_u16_be(output, static_cast<std::uint16_t>(body.suite_id));
        append_bytes(output, body.nonce_l);
        if (!append_lp16(output, body.eph_pk_t_l)
            || !append_lp16(output, body.ct_pq_eph)
            || !append_lp16(output, body.auth_pk_t_to_c)
            || !append_lp16(output, body.ct_pq_stat_c)
            || output.size() != params.m2_body_size - 48U) {
            output.clear();
            return Error::invalid_handshake_size;
        }
        return Error::none;
    } catch (...) {
        output.clear();
        return Error::cryptographic_failure;
    }
}

Error encode_m2_body(
    const M2Body& body, std::vector<std::byte>& output) noexcept
{
    const Error err = encode_m2_body_without_confirm(body, output);
    if (err != Error::none) {
        return err;
    }
    try {
        append_bytes(output, body.m2_confirm);
        return Error::none;
    } catch (...) {
        output.clear();
        return Error::cryptographic_failure;
    }
}

Error decode_m2_body(std::span<const std::byte> input, M2Body& output) noexcept
{
    output = M2Body {};
    if (input.size() < 2U + 32U + 48U) {
        return Error::invalid_handshake_size;
    }
    const std::uint16_t suite_raw = read_u16_be(input, 0U);
    if (!is_supported_suite(suite_raw)) {
        return Error::invalid_extension;
    }
    const auto suite = static_cast<SuiteId>(suite_raw);
    const SuiteParameters params = suite_parameters(suite);
    if (input.size() != params.m2_body_size) {
        return Error::invalid_handshake_size;
    }
    std::size_t pos = 34U;
    std::span<const std::byte> eph_t {}, ct_eph {}, auth_t {}, ct_stat_c {};
    if (!read_lp16_view(input, pos, eph_t)
        || !read_lp16_view(input, pos, ct_eph)
        || !read_lp16_view(input, pos, auth_t)
        || !read_lp16_view(input, pos, ct_stat_c) || pos + 48U != input.size()
        || eph_t.size() != params.classical_pk_size
        || ct_eph.size() != params.pq_ct_size
        || auth_t.size() != params.classical_pk_size
        || ct_stat_c.size() != params.pq_ct_size) {
        return Error::invalid_handshake_size;
    }
    try {
        output.suite_id = suite;
        std::copy_n(input.begin() + 2, 32U, output.nonce_l.begin());
        output.eph_pk_t_l.assign(eph_t.begin(), eph_t.end());
        output.ct_pq_eph.assign(ct_eph.begin(), ct_eph.end());
        output.auth_pk_t_to_c.assign(auth_t.begin(), auth_t.end());
        output.ct_pq_stat_c.assign(ct_stat_c.begin(), ct_stat_c.end());
        std::copy_n(input.begin() + static_cast<std::ptrdiff_t>(pos), 48U,
            output.m2_confirm.begin());
        return Error::none;
    } catch (...) {
        output = M2Body {};
        return Error::cryptographic_failure;
    }
}

Error parse_hsv5_env_negotiation(std::span<const std::byte> hsv5_env,
    std::uint16_t expected_hs_ext_type, bool group_profile,
    Hsv5EnvelopeNegotiation& output) noexcept
{
    output = Hsv5EnvelopeNegotiation {};
    if (expected_hs_ext_type != 0x0001U && expected_hs_ext_type != 0x0002U) {
        return Error::invalid_extension;
    }
    if (hsv5_env.size() < 50U) {
        return Error::invalid_handshake_size;
    }
    const std::size_t ext_len = read_u16_be(hsv5_env, 48U);
    if (50U + ext_len != hsv5_env.size() || (ext_len % 4U) != 0U) {
        return Error::invalid_handshake_size;
    }
    const std::uint32_t raw_isn = read_u32_be(hsv5_env, 8U);
    if ((raw_isn & 0x80000000U) != 0U) {
        return Error::invalid_handshake_value;
    }
    const std::uint32_t mtu = read_u32_be(hsv5_env, 12U);
    const std::uint32_t flow_win = read_u32_be(hsv5_env, 16U);
    if (flow_win == 0U || flow_win >= maximum_flow_window_exclusive) {
        return Error::invalid_handshake_value;
    }

    Hsv5EnvelopeNegotiation parsed {};
    parsed.initial_seq_31 = raw_isn & 0x7fffffffU;
    parsed.mtu = mtu;
    parsed.flow_window_size = flow_win;
    parsed.socket_id = read_u32_be(hsv5_env, 24U);
    parsed.syn_cookie = read_u32_be(hsv5_env, 28U);

    std::size_t pos = 50U;
    std::size_t hs_count = 0U;
    std::size_t group_count = 0U;
    std::size_t coord_count = 0U;

    while (pos < hsv5_env.size()) {
        if (pos + 4U > hsv5_env.size()) {
            return Error::invalid_extension;
        }
        const std::uint16_t ext_type = read_u16_be(hsv5_env, pos);
        const std::uint16_t ext_words = read_u16_be(hsv5_env, pos + 2U);
        const std::size_t content_bytes =
            static_cast<std::size_t>(ext_words) * 4U;
        pos += 4U;
        if (pos + content_bytes > hsv5_env.size()) {
            return Error::invalid_extension;
        }
        // Draft-11 §3.3: forbidden legacy KM / SESSIONAUTH / PEERAUTH v1 / 0x7f1a inside companion_exts.
        if (ext_type == 0x0003U || ext_type == 0x0004U || ext_type == 0x7f10U
            || ext_type == 0x7f16U || ext_type == extension_type) {
            return Error::invalid_extension;
        }
        if (ext_type == expected_hs_ext_type) {
            if (content_bytes < 12U) {
                return Error::invalid_extension;
            }
            ++hs_count;
            parsed.srt_version = read_u32_be(hsv5_env, pos);
            parsed.flags = read_u32_be(hsv5_env, pos + 4U);
            parsed.recv_delay_ms = read_u16_be(hsv5_env, pos + 8U);
            parsed.send_delay_ms = read_u16_be(hsv5_env, pos + 10U);
        } else if (ext_type == 0x0001U || ext_type == 0x0002U) {
            return Error::invalid_extension;
        } else if (ext_type == 0x0005U) {
            if (content_bytes > 512U) {
                return Error::invalid_extension;
            }
            std::string sid;
            try {
                sid.reserve(content_bytes);
                for (std::size_t idx = 0U; idx < content_bytes; ++idx) {
                    const std::size_t word = idx / 4U;
                    const std::size_t byte_in_word = idx % 4U;
                    const std::size_t wire_idx =
                        pos + word * 4U + (3U - byte_in_word);
                    const char ch = static_cast<char>(
                        std::to_integer<unsigned char>(hsv5_env[wire_idx]));
                    if (ch == '\0') {
                        break;
                    }
                    sid.push_back(ch);
                }
                parsed.stream_id = std::move(sid);
            } catch (...) {
                return Error::cryptographic_failure;
            }
        } else if (ext_type == 0x0008U) {
            if (!group_profile || content_bytes != 8U) {
                return Error::invalid_extension;
            }
            ++group_count;
            parsed.group.present = true;
            parsed.group.group_id = read_u32_be(hsv5_env, pos);
            parsed.group.group_type =
                static_cast<std::uint8_t>(hsv5_env[pos + 4U]);
            parsed.group.group_flags =
                static_cast<std::uint8_t>(hsv5_env[pos + 5U]);
            parsed.group.member_weight = read_u16_be(hsv5_env, pos + 6U);
            if (parsed.group.group_id == 0U
                || (parsed.group.group_type != 1U
                    && parsed.group.group_type != 2U)) {
                return Error::invalid_extension;
            }
        } else if (ext_type == 0x7f17U) {
            if (!group_profile || content_bytes > 256U) {
                return Error::invalid_extension;
            }
            ++coord_count;
            try {
                parsed.group.has_coord_tlv = true;
                parsed.group.coord_tlv_value.assign(
                    hsv5_env.begin() + static_cast<std::ptrdiff_t>(pos),
                    hsv5_env.begin()
                        + static_cast<std::ptrdiff_t>(pos + content_bytes));
            } catch (...) {
                return Error::cryptographic_failure;
            }
        }
        pos += content_bytes;
    }

    if (hs_count != 1U) {
        return Error::invalid_extension;
    }
    if (group_profile && group_count != 1U) {
        return Error::invalid_extension;
    }
    if (!group_profile && (group_count != 0U || coord_count != 0U)) {
        return Error::invalid_extension;
    }
    if (coord_count > 1U) {
        return Error::invalid_extension;
    }
    output = std::move(parsed);
    return Error::none;
}

DirectionRetirementParams derive_direction_retirement_params(
    std::uint32_t flags_c, std::uint16_t recv_delay_c,
    std::uint16_t send_delay_c, std::uint32_t flags_l,
    std::uint16_t recv_delay_l, std::uint16_t send_delay_l) noexcept
{
    DirectionRetirementParams params {};
    params.c2l_tsbpd = ((flags_c & 0x01U) != 0U) && ((flags_l & 0x02U) != 0U);
    params.c2l_late_drop_active = params.c2l_tsbpd && ((flags_l & 0x08U) != 0U);
    params.c2l_eff_latency_ms =
        params.c2l_tsbpd ? std::max(send_delay_c, recv_delay_l) : 0U;

    params.l2c_tsbpd = ((flags_l & 0x01U) != 0U) && ((flags_c & 0x02U) != 0U);
    params.l2c_late_drop_active = params.l2c_tsbpd && ((flags_c & 0x08U) != 0U);
    params.l2c_eff_latency_ms =
        params.l2c_tsbpd ? std::max(send_delay_l, recv_delay_c) : 0U;
    return params;
}

std::uint64_t compute_live_retention_ms(
    std::uint64_t eff_latency_ms, std::uint64_t smoothed_rtt_ms) noexcept
{
    std::uint64_t margin = 4ULL * smoothed_rtt_ms;
    if (margin < 250ULL) {
        margin = 250ULL;
    }
    if (margin > 10000ULL) {
        margin = 10000ULL;
    }
    return eff_latency_ms + margin;
}

Error build_haicrypt_km_msg_v2(std::uint8_t kk_flag,
    std::span<const std::byte, 16> salt,
    std::span<const std::byte, 40> wrapped_sek,
    std::span<std::byte, haicrypt_km_msg_size> output) noexcept
{
    if (kk_flag != 0x01U && kk_flag != 0x02U) {
        return Error::invalid_key_material;
    }
    output[0] = std::byte {0x12};
    write_u16_be(output, 1U, 0x2029U);
    output[3] = static_cast<std::byte>(kk_flag & 0x03U);
    write_u32_be(output, 4U, 0x00000000U);
    output[8] = std::byte {0x04}; // Cipher = AES-GCM
    output[9] = std::byte {0x01}; // Auth = GCM tag
    output[10] = std::byte {0x02}; // SE = SRT stream
    output[11] = std::byte {0x00};
    write_u16_be(output, 12U, 0x0000U);
    output[14] = std::byte {0x04}; // Slen/4 = 16 B salt
    output[15] = std::byte {0x08}; // Klen/4 = 32 B SEK
    std::copy_n(salt.begin(), 16U, output.begin() + 16);
    std::copy_n(wrapped_sek.begin(), 40U, output.begin() + 32);
    return Error::none;
}

Error parse_haicrypt_km_msg_v2(
    std::span<const std::byte> input, HaiCryptKmV2& output) noexcept
{
    output = HaiCryptKmV2 {};
    if (input.size() != haicrypt_km_msg_size) {
        return Error::invalid_key_material;
    }
    const std::uint8_t kk_byte = static_cast<std::uint8_t>(input[3]);
    if (input[0] != std::byte {0x12} || read_u16_be(input, 1U) != 0x2029U
        || (kk_byte != 0x01U && kk_byte != 0x02U)
        || read_u32_be(input, 4U) != 0x00000000U || input[8] != std::byte {0x04}
        || input[9] != std::byte {0x01} || input[10] != std::byte {0x02}
        || input[11] != std::byte {0x00} || read_u16_be(input, 12U) != 0x0000U
        || input[14] != std::byte {0x04} || input[15] != std::byte {0x08}) {
        return Error::invalid_key_material;
    }
    output.kk_flag = kk_byte;
    std::copy_n(input.begin() + 16, 16U, output.salt.begin());
    std::copy_n(input.begin() + 32, 40U, output.wrapped_sek.begin());
    return Error::none;
}

Error encode_kmreq_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq,
    std::span<const std::byte, haicrypt_km_msg_size> haicrypt_km_msg,
    std::span<std::byte, kmreq_v2_cif_size> output) noexcept
{
    if (km_seq == 0ULL) {
        provider.secure_erase(output);
        return Error::invalid_control_payload;
    }
    Digest384 mac {};
    const Error err = compute_kmreq_v2_mac(provider, k_session, sender_role,
        dest_socket_id, km_seq, haicrypt_km_msg, mac);
    if (err != Error::none) {
        provider.secure_erase(mac);
        provider.secure_erase(output);
        return err;
    }
    write_u64_be(output, 0U, km_seq);
    std::copy_n(
        haicrypt_km_msg.begin(), haicrypt_km_msg_size, output.begin() + 8);
    std::copy_n(mac.begin(), 48U, output.begin() + 8 + haicrypt_km_msg_size);
    provider.secure_erase(mac);
    return Error::none;
}

Error decode_and_verify_kmreq_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t expected_sender_role,
    std::uint32_t local_socket_id, std::span<const std::byte> cif,
    std::uint64_t& km_seq_out,
    std::array<std::byte, haicrypt_km_msg_size>& haicrypt_km_msg_out) noexcept
{
    km_seq_out = 0ULL;
    provider.secure_erase(haicrypt_km_msg_out);
    if (cif.size() != kmreq_v2_cif_size) {
        return Error::invalid_control_payload;
    }
    const std::uint64_t km_seq = read_u64_be(cif, 0U);
    const auto km_msg_span = cif.subspan<8U, haicrypt_km_msg_size>();
    const auto mac_span = cif.subspan<8U + haicrypt_km_msg_size, 48U>();

    Digest384 expected_mac {};
    const Error err =
        compute_kmreq_v2_mac(provider, k_session, expected_sender_role,
            local_socket_id, km_seq, km_msg_span, expected_mac);
    if (err != Error::none) {
        provider.secure_erase(expected_mac);
        return err;
    }
    const bool ok = constant_time_equal(expected_mac, mac_span);
    provider.secure_erase(expected_mac);
    if (!ok) {
        return Error::authentication_failure;
    }
    km_seq_out = km_seq;
    std::copy_n(
        km_msg_span.begin(), haicrypt_km_msg_size, haicrypt_km_msg_out.begin());
    return Error::none;
}

Error encode_kmrsp_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t sender_role,
    std::uint32_t dest_socket_id, std::uint64_t km_seq, std::uint32_t km_status,
    std::span<std::byte, kmrsp_v2_cif_size> output) noexcept
{
    Digest384 mac {};
    const Error err = compute_kmrsp_v2_mac(provider, k_session, sender_role,
        dest_socket_id, km_seq, km_status, mac);
    if (err != Error::none) {
        provider.secure_erase(mac);
        provider.secure_erase(output);
        return err;
    }
    write_u64_be(output, 0U, km_seq);
    write_u32_be(output, 8U, km_status);
    std::copy_n(mac.begin(), 48U, output.begin() + 12);
    provider.secure_erase(mac);
    return Error::none;
}

Error decode_and_verify_kmrsp_v2_cif(CryptoProvider& provider,
    std::span<const std::byte, 48> k_session, std::uint8_t expected_sender_role,
    std::uint32_t local_socket_id, std::span<const std::byte> cif,
    std::uint64_t& km_seq_out, std::uint32_t& km_status_out) noexcept
{
    km_seq_out = 0ULL;
    km_status_out = 0U;
    if (cif.size() != kmrsp_v2_cif_size) {
        return Error::invalid_control_payload;
    }
    const std::uint64_t km_seq = read_u64_be(cif, 0U);
    const std::uint32_t km_status = read_u32_be(cif, 8U);
    const auto mac_span = cif.subspan<12U, 48U>();

    Digest384 expected_mac {};
    const Error err = compute_kmrsp_v2_mac(provider, k_session,
        expected_sender_role, local_socket_id, km_seq, km_status, expected_mac);
    if (err != Error::none) {
        provider.secure_erase(expected_mac);
        return err;
    }
    const bool ok = constant_time_equal(expected_mac, mac_span);
    provider.secure_erase(expected_mac);
    if (!ok) {
        return Error::authentication_failure;
    }
    km_seq_out = km_seq;
    km_status_out = km_status;
    return Error::none;
}

Error serialize_sim_binding_set_2(CryptoProvider& provider,
    const SimBindingSet2& binding_set, std::vector<std::byte>& output,
    Digest384* canonical_sha384_out) noexcept
{
    output.clear();
    if (binding_set.keys.size() > max_sim_binding_set_active_keys
        || binding_set.revoked_key_ids.size() + binding_set.keys.size()
            > max_sim_binding_set_tracked_entries
        || binding_set.retired_key_ids.size() + binding_set.keys.size()
            > max_sim_binding_set_tracked_entries
        || binding_set.workspace_id.empty()
        || binding_set.binding_set_id.empty()) {
        return Error::invalid_key_material;
    }
    try {
        struct PreparedEntry {
            KeyId key_id {};
            SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
            std::vector<std::byte> blob;
        };
        std::vector<PreparedEntry> entries;
        entries.reserve(binding_set.keys.size());
        for (const auto& entry : binding_set.keys) {
            KeyId derived_id {};
            const Error err = compute_key_id(provider, entry.suite_id,
                entry.static_pk_t, entry.static_ek_pq, derived_id);
            if (err != Error::none) {
                return err;
            }
            if (!constant_time_equal(derived_id, entry.key_id)) {
                return Error::invalid_key_material;
            }
            PreparedEntry prepared {};
            prepared.key_id = derived_id;
            prepared.suite_id = entry.suite_id;
            if (!append_lp16(prepared.blob, entry.static_pk_t)
                || !append_lp16(prepared.blob, entry.static_ek_pq)) {
                return Error::invalid_key_material;
            }
            entries.push_back(std::move(prepared));
        }
        std::sort(entries.begin(), entries.end(),
            [](const PreparedEntry& a, const PreparedEntry& b) {
                return key_id_less(a.key_id, b.key_id);
            });
        for (std::size_t i = 1U; i < entries.size(); ++i) {
            if (!key_id_less(entries[i - 1U].key_id, entries[i].key_id)) {
                return Error::invalid_key_material;
            }
        }

        std::vector<KeyId> revoked = binding_set.revoked_key_ids;
        std::sort(revoked.begin(), revoked.end(), key_id_less);
        for (std::size_t i = 1U; i < revoked.size(); ++i) {
            if (!key_id_less(revoked[i - 1U], revoked[i])) {
                return Error::invalid_key_material;
            }
        }

        std::vector<KeyId> retired = binding_set.retired_key_ids;
        std::sort(retired.begin(), retired.end(), key_id_less);
        for (std::size_t i = 1U; i < retired.size(); ++i) {
            if (!key_id_less(retired[i - 1U], retired[i])) {
                return Error::invalid_key_material;
            }
        }

        // Reject any overlap between active keys and revoked/retired lists.
        for (const auto& entry : entries) {
            if (std::binary_search(
                    revoked.begin(), revoked.end(), entry.key_id, key_id_less)
                || std::binary_search(retired.begin(), retired.end(),
                    entry.key_id, key_id_less)) {
                return Error::invalid_key_material;
            }
        }

        append_str(output, "SIM binding set 2", true);
        if (!append_lp16_str(output, "sim-binding-set-2")
            || !append_lp16_str(output, binding_set.workspace_id)
            || !append_lp16_str(output, binding_set.binding_set_id)) {
            output.clear();
            return Error::invalid_key_material;
        }
        append_u64_be(output, binding_set.binding_generation);
        append_u8(output, binding_set.state);
        append_u64_be(output, binding_set.not_after_unix_sec);
        append_u16_be(output, static_cast<std::uint16_t>(entries.size()));
        for (const auto& entry : entries) {
            append_bytes(output, entry.key_id);
            append_u16_be(output, static_cast<std::uint16_t>(entry.suite_id));
            if (!append_lp16(output, entry.blob)) {
                output.clear();
                return Error::invalid_key_material;
            }
        }
        append_u16_be(output, static_cast<std::uint16_t>(revoked.size()));
        for (const auto& id : revoked) {
            append_bytes(output, id);
        }
        append_u16_be(output, static_cast<std::uint16_t>(retired.size()));
        for (const auto& id : retired) {
            append_bytes(output, id);
        }
        if (canonical_sha384_out != nullptr) {
            const Error hash_err =
                provider.sha384(output, *canonical_sha384_out);
            if (hash_err != Error::none) {
                output.clear();
                return hash_err;
            }
        }
        return Error::none;
    } catch (...) {
        output.clear();
        return Error::cryptographic_failure;
    }
}

static void clear_sim_binding_set_2(SimBindingSet2& output) noexcept
{
    output.workspace_id.clear();
    output.binding_set_id.clear();
    output.binding_generation = 0U;
    output.state = 0U;
    output.not_after_unix_sec = 0U;
    output.keys.clear();
    output.revoked_key_ids.clear();
    output.retired_key_ids.clear();
}

Error parse_and_validate_sim_binding_set_2(CryptoProvider& provider,
    std::span<const std::byte> encoded, SimBindingSet2& output,
    Digest384* canonical_sha384_out) noexcept
{
    clear_sim_binding_set_2(output);
    static constexpr char kDomainPrefix[] = "SIM binding set 2";
    constexpr std::size_t prefix_len = sizeof(kDomainPrefix); // includes NUL
    if (encoded.size() < prefix_len) {
        return Error::invalid_key_material;
    }
    if (std::memcmp(encoded.data(), kDomainPrefix, prefix_len) != 0) {
        return Error::invalid_key_material;
    }
    try {
        std::size_t pos = prefix_len;
        std::string format_version;
        SimBindingSet2 parsed {};
        if (!read_lp16_string(encoded, pos, format_version)
            || format_version != "sim-binding-set-2"
            || !read_lp16_string(encoded, pos, parsed.workspace_id)
            || parsed.workspace_id.empty()
            || !read_lp16_string(encoded, pos, parsed.binding_set_id)
            || parsed.binding_set_id.empty()) {
            return Error::invalid_key_material;
        }
        if (pos + 8U + 1U + 8U + 2U > encoded.size()) {
            return Error::invalid_key_material;
        }
        parsed.binding_generation = read_u64_be(encoded, pos);
        pos += 8U;
        parsed.state = static_cast<std::uint8_t>(encoded[pos++]);
        parsed.not_after_unix_sec = read_u64_be(encoded, pos);
        pos += 8U;

        const std::uint16_t key_count = read_u16_be(encoded, pos);
        pos += 2U;
        if (key_count > max_sim_binding_set_active_keys) {
            return Error::invalid_key_material;
        }
        parsed.keys.reserve(key_count);
        for (std::uint16_t i = 0U; i < key_count; ++i) {
            if (pos + 32U + 2U > encoded.size()) {
                return Error::invalid_key_material;
            }
            SimBindingKeyEntry2 entry {};
            std::copy_n(encoded.begin() + static_cast<std::ptrdiff_t>(pos), 32U,
                entry.key_id.begin());
            pos += 32U;
            const std::uint16_t raw_suite = read_u16_be(encoded, pos);
            pos += 2U;
            if (!is_supported_suite(raw_suite)) {
                return Error::invalid_key_material;
            }
            entry.suite_id = static_cast<SuiteId>(raw_suite);
            const SuiteParameters params = suite_parameters(entry.suite_id);

            std::span<const std::byte> blob {};
            if (!read_lp16_view(encoded, pos, blob)
                || blob.size() != params.sim_inner_blob_size) {
                return Error::invalid_key_material;
            }
            std::size_t blob_pos = 0U;
            std::span<const std::byte> pk_t {}, ek_pq {};
            if (!read_lp16_view(blob, blob_pos, pk_t)
                || !read_lp16_view(blob, blob_pos, ek_pq)
                || blob_pos != blob.size()
                || pk_t.size() != params.classical_pk_size
                || ek_pq.size() != params.pq_ek_size) {
                return Error::invalid_key_material;
            }
            // Enforce canonical + subgroup validation and exact key_id match.
            KeyId derived_id {};
            const Error id_err = compute_key_id(
                provider, entry.suite_id, pk_t, ek_pq, derived_id);
            if (id_err != Error::none) {
                return id_err;
            }
            if (!constant_time_equal(derived_id, entry.key_id)) {
                return Error::invalid_key_material;
            }
            if (i > 0U
                && !key_id_less(parsed.keys[i - 1U].key_id, entry.key_id)) {
                return Error::invalid_key_material;
            }
            entry.static_pk_t.assign(pk_t.begin(), pk_t.end());
            entry.static_ek_pq.assign(ek_pq.begin(), ek_pq.end());
            parsed.keys.push_back(std::move(entry));
        }

        if (pos + 2U > encoded.size()) {
            return Error::invalid_key_material;
        }
        const std::uint16_t revoked_count = read_u16_be(encoded, pos);
        pos += 2U;
        if (static_cast<std::size_t>(revoked_count) + parsed.keys.size()
                > max_sim_binding_set_tracked_entries
            || pos + static_cast<std::size_t>(revoked_count) * 32U
                > encoded.size()) {
            return Error::invalid_key_material;
        }
        parsed.revoked_key_ids.reserve(revoked_count);
        for (std::uint16_t i = 0U; i < revoked_count; ++i) {
            KeyId id {};
            std::copy_n(encoded.begin() + static_cast<std::ptrdiff_t>(pos), 32U,
                id.begin());
            pos += 32U;
            if (i > 0U && !key_id_less(parsed.revoked_key_ids[i - 1U], id)) {
                return Error::invalid_key_material;
            }
            parsed.revoked_key_ids.push_back(id);
        }

        if (pos + 2U > encoded.size()) {
            return Error::invalid_key_material;
        }
        const std::uint16_t retired_count = read_u16_be(encoded, pos);
        pos += 2U;
        if (static_cast<std::size_t>(retired_count) + parsed.keys.size()
                > max_sim_binding_set_tracked_entries
            || pos + static_cast<std::size_t>(retired_count) * 32U
                != encoded.size()) {
            return Error::invalid_key_material;
        }
        parsed.retired_key_ids.reserve(retired_count);
        for (std::uint16_t i = 0U; i < retired_count; ++i) {
            KeyId id {};
            std::copy_n(encoded.begin() + static_cast<std::ptrdiff_t>(pos), 32U,
                id.begin());
            pos += 32U;
            if (i > 0U && !key_id_less(parsed.retired_key_ids[i - 1U], id)) {
                return Error::invalid_key_material;
            }
            parsed.retired_key_ids.push_back(id);
        }

        for (const auto& entry : parsed.keys) {
            if (std::binary_search(parsed.revoked_key_ids.begin(),
                    parsed.revoked_key_ids.end(), entry.key_id, key_id_less)
                || std::binary_search(parsed.retired_key_ids.begin(),
                    parsed.retired_key_ids.end(), entry.key_id, key_id_less)) {
                return Error::invalid_key_material;
            }
        }

        if (canonical_sha384_out != nullptr) {
            const Error hash_err =
                provider.sha384(encoded, *canonical_sha384_out);
            if (hash_err != Error::none) {
                return hash_err;
            }
        }
        output = std::move(parsed);
        return Error::none;
    } catch (...) {
        clear_sim_binding_set_2(output);
        return Error::cryptographic_failure;
    }
}

Error validate_sim_binding_set_2_policy(
    const SimBindingSet2& binding_set, std::uint64_t now_unix_sec) noexcept
{
    if (binding_set.state != sim_binding_set_state_active) {
        return Error::invalid_key_material;
    }
    if (binding_set.not_after_unix_sec == 0U || now_unix_sec == 0U
        || now_unix_sec >= binding_set.not_after_unix_sec) {
        return Error::invalid_key_material;
    }
    return Error::none;
}

Error validate_sim_binding_set_2_transition(CryptoProvider& provider,
    const SimBindingSet2& previous, const SimBindingSet2& next,
    std::span<const KeyId> workspace_forbidden_classical_equiv_ids,
    std::span<const KeyId> workspace_forbidden_pq_comp_ids) noexcept
{
    if (previous.workspace_id != next.workspace_id
        || previous.binding_set_id != next.binding_set_id
        || next.binding_generation <= previous.binding_generation) {
        return Error::invalid_key_material;
    }

    auto contains = [](std::span<const KeyId> list, const KeyId& target) {
        for (const auto& item : list) {
            if (constant_time_equal(item, target)) {
                return true;
            }
        }
        return false;
    };

    // Revoked and retired sets are monotonic (no ID may disappear from
    // revoked, and no previously revoked or retired ID may be re-introduced).
    for (const auto& prev_rev : previous.revoked_key_ids) {
        if (!contains(next.revoked_key_ids, prev_rev)) {
            return Error::invalid_key_material;
        }
    }
    for (const auto& prev_ret : previous.retired_key_ids) {
        if (!contains(next.retired_key_ids, prev_ret)
            && !contains(next.revoked_key_ids, prev_ret)) {
            return Error::invalid_key_material;
        }
    }

    auto was_active_in_previous = [&](const KeyId& kid) {
        for (const auto& prev_entry : previous.keys) {
            if (constant_time_equal(prev_entry.key_id, kid)) {
                return true;
            }
        }
        return false;
    };

    for (const auto& next_entry : next.keys) {
        if (contains(previous.revoked_key_ids, next_entry.key_id)
            || contains(previous.retired_key_ids, next_entry.key_id)
            || contains(next.revoked_key_ids, next_entry.key_id)
            || contains(next.retired_key_ids, next_entry.key_id)) {
            return Error::invalid_key_material;
        }
        if (!was_active_in_previous(next_entry.key_id)) {
            KeyId classical_eq {};
            KeyId pq_id {};
            const Error c_err = compute_classical_equiv_id(provider,
                next_entry.suite_id, next_entry.static_pk_t, classical_eq);
            if (c_err != Error::none) {
                return c_err;
            }
            const Error pq_err = compute_pq_comp_id(
                provider, next_entry.suite_id, next_entry.static_ek_pq, pq_id);
            if (pq_err != Error::none) {
                return pq_err;
            }
            if (contains(workspace_forbidden_classical_equiv_ids, classical_eq)
                || contains(workspace_forbidden_pq_comp_ids, pq_id)) {
                return Error::invalid_key_material;
            }
        }
    }
    return Error::none;
}

} // namespace robotweax::srt::peer_authentication_v2
#endif
