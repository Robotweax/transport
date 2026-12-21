// SPDX-License-Identifier: MIT
#ifdef ROBOTWEAX_SRT_PQC

#include "peer_authentication_v2_handshake.hpp"

#include <algorithm>
#include <cstring>

namespace robotweax::srt::peer_authentication_v2 {
namespace {

constexpr std::size_t srt_ctrl_header_size = 16U;
constexpr std::size_t hsv5_cif_size = 48U;
constexpr std::size_t hsv5_ext_header_size = 4U;
constexpr std::int32_t hsv5_request_conclusion = -1;
constexpr std::int32_t hsv5_request_agreement = -2;

[[nodiscard]] std::uint16_t read_u16_be(
    std::span<const std::byte> data, std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(data[offset]))
            << 8U)
        | static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1U])));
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

[[nodiscard]] bool is_static_kem_purpose(KemPurpose purpose) noexcept
{
    return purpose == KemPurpose::stat_l || purpose == KemPurpose::stat_c
        || purpose == KemPurpose::sim_proof_2;
}

[[nodiscard]] std::uint8_t static_purpose_wire_code(KemPurpose purpose) noexcept
{
    switch (purpose) {
    case KemPurpose::stat_l:
        return 1U;
    case KemPurpose::stat_c:
        return 2U;
    case KemPurpose::sim_proof_2:
        return 3U;
    case KemPurpose::eph:
        return 0U;
    }
    return 0U;
}

[[nodiscard]] Error validate_static_public_keys(CryptoProvider& provider,
    SuiteId suite, std::span<const std::byte> static_pk_t,
    std::span<const std::byte> static_ek_pq, KeyId& key_id_out,
    KeyId& equiv_id_out, KeyId& pq_id_out) noexcept
{
    const SuiteParameters params = suite_parameters(suite);
    if (static_pk_t.size() != params.classical_pk_size
        || static_ek_pq.size() != params.pq_ek_size) {
        return Error::invalid_key_material;
    }
    if (suite == SuiteId::x25519_mlkem768_sha384) {
        const Error err = provider.validate_x25519_static_public_key(
            std::span<const std::byte, 32>(static_pk_t.data(), 32U));
        if (err != Error::none) {
            return err;
        }
    } else {
        const Error err = provider.validate_p384_public_key(static_pk_t);
        if (err != Error::none) {
            return err;
        }
    }
    Error err =
        provider.validate_mlkem_encapsulation_key(params.mlkem, static_ek_pq);
    if (err != Error::none) {
        return err;
    }
    err =
        compute_key_id(provider, suite, static_pk_t, static_ek_pq, key_id_out);
    if (err != Error::none) {
        return err;
    }
    err =
        compute_classical_equiv_id(provider, suite, static_pk_t, equiv_id_out);
    if (err != Error::none) {
        return err;
    }
    return compute_pq_comp_id(provider, suite, static_ek_pq, pq_id_out);
}

[[nodiscard]] Error validate_ephemeral_classical_ct(CryptoProvider& provider,
    SuiteId suite, std::span<const std::byte> ct_t) noexcept
{
    const SuiteParameters params = suite_parameters(suite);
    if (ct_t.size() != params.classical_pk_size) {
        return Error::invalid_key_material;
    }
    if (suite == SuiteId::x25519_mlkem768_sha384) {
        return provider.validate_x25519_public_key(
            std::span<const std::byte, 32>(ct_t.data(), 32U));
    }
    return provider.validate_p384_public_key(ct_t);
}

[[nodiscard]] bool is_forbidden_legacy_extension(
    std::uint16_t ext_type) noexcept
{
    return ext_type == 0x0003U || ext_type == 0x0004U || ext_type == 0x7f10U
        || ext_type == 0x7f16U;
}

[[nodiscard]] Error encode_single_v2_datagram(
    std::span<const std::byte, 48> hsv5_cif_48,
    std::span<const std::byte> companion_exts, const SliceHeader& slice_header,
    std::span<const std::byte> slice_body, std::uint32_t dest_socket_id,
    std::uint32_t timestamp, std::vector<std::byte>& out) noexcept
{
    if ((companion_exts.size() % 4U) != 0U) {
        return Error::invalid_extension;
    }
    const std::size_t pad = (4U - (slice_body.size() % 4U)) % 4U;
    const std::size_t v2_content_bytes =
        slice_header_size + slice_body.size() + pad;
    if ((v2_content_bytes % 4U) != 0U || (v2_content_bytes / 4U) > 0xffffU) {
        return Error::invalid_handshake_size;
    }
    const std::size_t total_len = srt_ctrl_header_size + hsv5_cif_size
        + companion_exts.size() + hsv5_ext_header_size + v2_content_bytes;
    if (total_len > max_v2_handshake_datagram_bytes) {
        return Error::buffer_too_small;
    }
    std::array<std::byte, slice_header_size> hdr_bytes {};
    const Error hdr_err = encode_slice_header(slice_header, hdr_bytes);
    if (hdr_err != Error::none) {
        return hdr_err;
    }

    try {
        out.assign(total_len, std::byte {0});
    } catch (...) {
        return Error::cryptographic_failure;
    }

    std::span<std::byte> dst {out};
    // 16-byte SRT control header: F=1, type=0x0000 (Handshake), subtype=0.
    write_u32_be(dst, 0U, 0x80000000U);
    write_u32_be(dst, 4U, 0U);
    write_u32_be(dst, 8U, timestamp);
    write_u32_be(dst, 12U, dest_socket_id);

    // 48-byte HSv5 CIF.
    std::copy_n(hsv5_cif_48.begin(), hsv5_cif_size,
        out.begin() + static_cast<std::ptrdiff_t>(srt_ctrl_header_size));

    std::size_t pos = srt_ctrl_header_size + hsv5_cif_size;
    if (!companion_exts.empty()) {
        std::copy(companion_exts.begin(), companion_exts.end(),
            out.begin() + static_cast<std::ptrdiff_t>(pos));
        pos += companion_exts.size();
    }

    // 0x7f1a TLV header + 16-byte slice header + slice body + zero pad.
    write_u16_be(dst, pos, extension_type);
    write_u16_be(
        dst, pos + 2U, static_cast<std::uint16_t>(v2_content_bytes / 4U));
    pos += hsv5_ext_header_size;
    std::copy_n(hdr_bytes.begin(), slice_header_size,
        out.begin() + static_cast<std::ptrdiff_t>(pos));
    pos += slice_header_size;
    if (!slice_body.empty()) {
        std::copy(slice_body.begin(), slice_body.end(),
            out.begin() + static_cast<std::ptrdiff_t>(pos));
    }
    return Error::none;
}

} // namespace

// ---------------------------------------------------------------------------
// MemoryPeerCredentialsV2
// ---------------------------------------------------------------------------

MemoryPeerCredentialsV2::MemoryPeerCredentialsV2(CryptoProvider& provider,
    SuiteId suite, std::unique_ptr<X25519Key> x25519_key,
    std::unique_ptr<P384Key> p384_key, std::unique_ptr<MlKemKey> mlkem_key,
    std::vector<std::byte> static_pk_t, std::vector<std::byte> static_ek_pq,
    const KeyId& kid, const KeyId& equiv_id, const KeyId& pq_id) noexcept
    : provider_(provider)
    , suite_(suite)
    , x25519_key_(std::move(x25519_key))
    , p384_key_(std::move(p384_key))
    , mlkem_key_(std::move(mlkem_key))
    , static_pk_t_(std::move(static_pk_t))
    , static_ek_pq_(std::move(static_ek_pq))
    , key_id_(kid)
    , classical_equiv_id_(equiv_id)
    , pq_comp_id_(pq_id)
{
}

MemoryPeerCredentialsV2::~MemoryPeerCredentialsV2()
{
    std::lock_guard lock(mutex_);
    x25519_key_.reset();
    p384_key_.reset();
    mlkem_key_.reset();
}

Error MemoryPeerCredentialsV2::generate(CryptoProvider& provider, SuiteId suite,
    std::shared_ptr<const PeerCredentialsV2>& output) noexcept
{
    output.reset();
    if (!is_supported_suite(static_cast<std::uint16_t>(suite))) {
        return Error::invalid_extension;
    }
    const SuiteParameters params = suite_parameters(suite);
    std::unique_ptr<X25519Key> x_key;
    std::unique_ptr<P384Key> p_key;
    std::unique_ptr<MlKemKey> pq_key;
    std::vector<std::byte> pk_t;
    std::vector<std::byte> ek_pq;

    try {
        pk_t.assign(params.classical_pk_size, std::byte {0});
        ek_pq.assign(params.pq_ek_size, std::byte {0});
    } catch (...) {
        return Error::cryptographic_failure;
    }

    if (suite == SuiteId::x25519_mlkem768_sha384) {
        Error err = provider.generate_x25519_key(x_key);
        if (err != Error::none || x_key == nullptr) {
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        err = x_key->public_key(std::span<std::byte, 32>(pk_t.data(), 32U));
        if (err != Error::none) {
            return err;
        }
    } else {
        Error err = provider.generate_p384_key(p_key);
        if (err != Error::none || p_key == nullptr) {
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        err = p_key->public_key(std::span<std::byte, 97>(pk_t.data(), 97U));
        if (err != Error::none) {
            return err;
        }
    }

    Error err = provider.generate_mlkem_key(params.mlkem, pq_key);
    if (err != Error::none || pq_key == nullptr) {
        return err == Error::none ? Error::cryptographic_failure : err;
    }
    std::size_t ek_written = 0U;
    err = pq_key->encapsulation_key(ek_pq, ek_written);
    if (err != Error::none || ek_written != params.pq_ek_size) {
        return err == Error::none ? Error::invalid_key_material : err;
    }

    KeyId kid {}, equiv_id {}, pq_id {};
    err = validate_static_public_keys(
        provider, suite, pk_t, ek_pq, kid, equiv_id, pq_id);
    if (err != Error::none) {
        return err;
    }

    try {
        output = std::shared_ptr<const PeerCredentialsV2>(
            new MemoryPeerCredentialsV2(provider, suite, std::move(x_key),
                std::move(p_key), std::move(pq_key), std::move(pk_t),
                std::move(ek_pq), kid, equiv_id, pq_id));
        return Error::none;
    } catch (...) {
        return Error::cryptographic_failure;
    }
}

Error MemoryPeerCredentialsV2::import_from_seeds(CryptoProvider& provider,
    SuiteId suite, std::span<const std::byte> classical_private_key,
    std::span<const std::byte, 64> mlkem_seed,
    std::shared_ptr<const PeerCredentialsV2>& output) noexcept
{
    output.reset();
    if (!is_supported_suite(static_cast<std::uint16_t>(suite))) {
        return Error::invalid_extension;
    }
    const SuiteParameters params = suite_parameters(suite);
    if (classical_private_key.size() != params.classical_sk_size) {
        return Error::invalid_key_material;
    }
    std::unique_ptr<X25519Key> x_key;
    std::unique_ptr<P384Key> p_key;
    std::unique_ptr<MlKemKey> pq_key;
    std::vector<std::byte> pk_t;
    std::vector<std::byte> ek_pq;

    try {
        pk_t.assign(params.classical_pk_size, std::byte {0});
        ek_pq.assign(params.pq_ek_size, std::byte {0});
    } catch (...) {
        return Error::cryptographic_failure;
    }

    if (suite == SuiteId::x25519_mlkem768_sha384) {
        Error err = provider.import_x25519_key(
            std::span<const std::byte, 32>(classical_private_key.data(), 32U),
            x_key);
        if (err != Error::none || x_key == nullptr) {
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        err = x_key->public_key(std::span<std::byte, 32>(pk_t.data(), 32U));
        if (err != Error::none) {
            return err;
        }
    } else {
        Error err = provider.import_p384_key(
            std::span<const std::byte, 48>(classical_private_key.data(), 48U),
            p_key);
        if (err != Error::none || p_key == nullptr) {
            return err == Error::none ? Error::cryptographic_failure : err;
        }
        err = p_key->public_key(std::span<std::byte, 97>(pk_t.data(), 97U));
        if (err != Error::none) {
            return err;
        }
    }

    Error err = provider.import_mlkem_seed(params.mlkem, mlkem_seed, pq_key);
    if (err != Error::none || pq_key == nullptr) {
        return err == Error::none ? Error::cryptographic_failure : err;
    }
    std::size_t ek_written = 0U;
    err = pq_key->encapsulation_key(ek_pq, ek_written);
    if (err != Error::none || ek_written != params.pq_ek_size) {
        return err == Error::none ? Error::invalid_key_material : err;
    }

    KeyId kid {}, equiv_id {}, pq_id {};
    err = validate_static_public_keys(
        provider, suite, pk_t, ek_pq, kid, equiv_id, pq_id);
    if (err != Error::none) {
        return err;
    }

    try {
        output = std::shared_ptr<const PeerCredentialsV2>(
            new MemoryPeerCredentialsV2(provider, suite, std::move(x_key),
                std::move(p_key), std::move(pq_key), std::move(pk_t),
                std::move(ek_pq), kid, equiv_id, pq_id));
        return Error::none;
    } catch (...) {
        return Error::cryptographic_failure;
    }
}

Error MemoryPeerCredentialsV2::decapsulate_combine(KemPurpose purpose,
    std::span<const std::byte> ct_t, std::span<const std::byte> ct_pq,
    Secret48& out_z) const noexcept
{
    provider_.secure_erase(out_z);
    if (!is_static_kem_purpose(purpose)) {
        return Error::invalid_key_material;
    }
    const SuiteParameters params = suite_parameters(suite_);
    if (ct_pq.size() != params.pq_ct_size) {
        return Error::invalid_key_material;
    }
    Error err = validate_ephemeral_classical_ct(provider_, suite_, ct_t);
    if (err != Error::none) {
        return err;
    }

    std::array<std::byte, 48> ss_t_buf {};
    std::array<std::byte, 32> ss_pq {};
    const std::span<std::byte> ss_t(ss_t_buf.data(), params.classical_ss_size);

    {
        std::lock_guard lock(mutex_);
        if (mlkem_key_ == nullptr) {
            return Error::invalid_state;
        }
        if (suite_ == SuiteId::x25519_mlkem768_sha384) {
            if (x25519_key_ == nullptr) {
                return Error::invalid_state;
            }
            err = x25519_key_->agree(
                std::span<const std::byte, 32>(ct_t.data(), 32U),
                std::span<std::byte, 32>(ss_t_buf.data(), 32U));
        } else {
            if (p384_key_ == nullptr) {
                return Error::invalid_state;
            }
            err = p384_key_->agree(
                std::span<const std::byte, 97>(ct_t.data(), 97U),
                std::span<std::byte, 48>(ss_t_buf.data(), 48U));
        }
        if (err != Error::none) {
            provider_.secure_erase(ss_t_buf);
            return err;
        }
        err = mlkem_key_->decapsulate(ct_pq, ss_pq);
        if (err != Error::none) {
            provider_.secure_erase(ss_t_buf);
            provider_.secure_erase(ss_pq);
            return err;
        }
    }

    err = combine_pqt(provider_, suite_, purpose, ss_t, ct_t, static_pk_t_,
        ss_pq, ct_pq, static_ek_pq_, out_z);
    provider_.secure_erase(ss_t_buf);
    provider_.secure_erase(ss_pq);
    if (err != Error::none) {
        provider_.secure_erase(out_z);
    }
    return err;
}

// ---------------------------------------------------------------------------
// CallbackPeerCredentialsV2
// ---------------------------------------------------------------------------

CallbackPeerCredentialsV2::CallbackPeerCredentialsV2(CryptoProvider& provider,
    SuiteId suite, std::vector<std::byte> static_pk_t,
    std::vector<std::byte> static_ek_pq, const KeyId& kid,
    const KeyId& equiv_id, const KeyId& pq_id,
    DecapsulateCombineCallback callback, void* userdata) noexcept
    : provider_(provider)
    , suite_(suite)
    , static_pk_t_(std::move(static_pk_t))
    , static_ek_pq_(std::move(static_ek_pq))
    , key_id_(kid)
    , classical_equiv_id_(equiv_id)
    , pq_comp_id_(pq_id)
    , callback_(callback)
    , userdata_(userdata)
{
}

CallbackPeerCredentialsV2::~CallbackPeerCredentialsV2()
{
    if (release_ != nullptr) {
        release_(userdata_);
    }
}

Error CallbackPeerCredentialsV2::create(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_pk_t,
    std::span<const std::byte> static_ek_pq,
    DecapsulateCombineCallback callback, void* userdata,
    std::shared_ptr<const PeerCredentialsV2>& output,
    CredentialsReleaseCallback release) noexcept
{
    output.reset();
    if (callback == nullptr
        || !is_supported_suite(static_cast<std::uint16_t>(suite))) {
        return Error::invalid_key_material;
    }
    KeyId kid {}, equiv_id {}, pq_id {};
    const Error err = validate_static_public_keys(
        provider, suite, static_pk_t, static_ek_pq, kid, equiv_id, pq_id);
    if (err != Error::none) {
        return err;
    }
    try {
        std::vector<std::byte> pk_copy(static_pk_t.begin(), static_pk_t.end());
        std::vector<std::byte> ek_copy(
            static_ek_pq.begin(), static_ek_pq.end());
        // Arm release only after the control block exists. On allocation
        // failure the caller still owns userdata and may hold socket locks.
        auto credentials = std::shared_ptr<CallbackPeerCredentialsV2>(
            new CallbackPeerCredentialsV2(provider, suite, std::move(pk_copy),
                std::move(ek_copy), kid, equiv_id, pq_id, callback, userdata));
        credentials->release_ = release;
        output = std::move(credentials);
        return Error::none;
    } catch (...) {
        return Error::cryptographic_failure;
    }
}

Error CallbackPeerCredentialsV2::decapsulate_combine(KemPurpose purpose,
    std::span<const std::byte> ct_t, std::span<const std::byte> ct_pq,
    Secret48& out_z) const noexcept
{
    provider_.secure_erase(out_z);
    if (callback_ == nullptr || !is_static_kem_purpose(purpose)) {
        return Error::invalid_key_material;
    }
    const SuiteParameters params = suite_parameters(suite_);
    if (ct_pq.size() != params.pq_ct_size) {
        return Error::invalid_key_material;
    }
    const Error err = validate_ephemeral_classical_ct(provider_, suite_, ct_t);
    if (err != Error::none) {
        return err;
    }
    std::array<std::uint8_t, 48> raw_out {};
    const int rc = callback_(userdata_, static_cast<std::uint16_t>(suite_),
        static_purpose_wire_code(purpose),
        reinterpret_cast<const std::uint8_t*>(ct_t.data()), ct_t.size(),
        reinterpret_cast<const std::uint8_t*>(ct_pq.data()), ct_pq.size(),
        raw_out.data());
    if (rc != 0) {
        provider_.secure_erase(std::as_writable_bytes(std::span {raw_out}));
        provider_.secure_erase(out_z);
        return Error::authentication_failure;
    }
    std::memcpy(out_z.data(), raw_out.data(), 48U);
    provider_.secure_erase(std::as_writable_bytes(std::span {raw_out}));
    return Error::none;
}

// ---------------------------------------------------------------------------
// TrustedPinV2
// ---------------------------------------------------------------------------

static void clear_trusted_pin_v2(TrustedPinV2& output) noexcept
{
    output.suite_id = SuiteId::x25519_mlkem768_sha384;
    output.key_id = {};
    output.classical_equiv_id = {};
    output.pq_comp_id = {};
    output.static_pk_t.clear();
    output.static_ek_pq.clear();
}

Error TrustedPinV2::create(CryptoProvider& provider, SuiteId suite,
    std::span<const std::byte> static_pk_t_in,
    std::span<const std::byte> static_ek_pq_in, TrustedPinV2& output) noexcept
{
    clear_trusted_pin_v2(output);
    if (!is_supported_suite(static_cast<std::uint16_t>(suite))) {
        return Error::invalid_extension;
    }
    KeyId kid {}, equiv_id {}, pq_id {};
    const Error err = validate_static_public_keys(
        provider, suite, static_pk_t_in, static_ek_pq_in, kid, equiv_id, pq_id);
    if (err != Error::none) {
        return err;
    }
    try {
        output.suite_id = suite;
        output.key_id = kid;
        output.classical_equiv_id = equiv_id;
        output.pq_comp_id = pq_id;
        output.static_pk_t.assign(static_pk_t_in.begin(), static_pk_t_in.end());
        output.static_ek_pq.assign(
            static_ek_pq_in.begin(), static_ek_pq_in.end());
        return Error::none;
    } catch (...) {
        clear_trusted_pin_v2(output);
        return Error::cryptographic_failure;
    }
}

// ---------------------------------------------------------------------------
// 0x7f1a multi-slice framing & FlightAssemblerV2
// ---------------------------------------------------------------------------

static Error build_hsv5_env(std::span<const std::byte, 48> hsv5_cif_48,
    std::span<const std::byte> before, std::span<const std::byte> after,
    std::vector<std::byte>& output) noexcept
{
    if (before.size() > 0xffffU || after.size() > 0xffffU - before.size()
        || (before.size() % 4U) != 0U || (after.size() % 4U) != 0U) {
        return Error::invalid_extension;
    }
    const auto length = before.size() + after.size();
    try {
        output.resize(50U + length);
        std::copy_n(hsv5_cif_48.begin(), 48U, output.begin());
        write_u16_be(output, 48U, static_cast<std::uint16_t>(length));
        auto next =
            std::copy(before.begin(), before.end(), output.begin() + 50);
        std::copy(after.begin(), after.end(), next);
        return Error::none;
    } catch (...) {
        output.clear();
        return Error::cryptographic_failure;
    }
}

Error build_hsv5_env(std::span<const std::byte, 48> hsv5_cif_48,
    std::span<const std::byte> companion_exts,
    std::vector<std::byte>& output) noexcept
{
    return build_hsv5_env(hsv5_cif_48, companion_exts, {}, output);
}

Error fragment_flight_v2(SuiteId suite, SliceMessageType msg_type,
    std::span<const std::byte> flight_body,
    std::span<const std::byte, 48> hsv5_cif_48,
    std::span<const std::byte> companion_exts, std::uint32_t dest_socket_id,
    std::uint32_t timestamp, std::size_t mtu, std::uint8_t ack_bitmap,
    FragmentedFlightV2& output) noexcept
{
    output = FragmentedFlightV2 {};
    if (!is_supported_suite(static_cast<std::uint16_t>(suite))
        || msg_type == SliceMessageType::slice_ack) {
        return Error::invalid_extension;
    }
    const std::size_t expected_len = expected_flight_body_size(msg_type, suite);
    if (expected_len == 0U || flight_body.size() != expected_len) {
        return Error::invalid_handshake_size;
    }
    if ((companion_exts.size() % 4U) != 0U) {
        return Error::invalid_extension;
    }
    if (msg_type == SliceMessageType::m3 && !companion_exts.empty()) {
        return Error::invalid_extension;
    }

    const std::size_t capped_mtu =
        std::min(mtu, max_v2_handshake_datagram_bytes);
    const std::size_t fixed_overhead = srt_ctrl_header_size + hsv5_cif_size
        + hsv5_ext_header_size + slice_header_size;
    if (capped_mtu <= fixed_overhead + companion_exts.size()) {
        return Error::buffer_too_small;
    }

    std::size_t cap0 =
        std::min(capped_mtu - fixed_overhead - companion_exts.size(),
            max_slice_payload_bytes);
    std::size_t cap_next =
        std::min(capped_mtu - fixed_overhead, max_slice_payload_bytes);
    // Align capacities down to 4-byte multiples so non-final slices satisfy % 4.
    cap0 &= ~std::size_t {3U};
    cap_next &= ~std::size_t {3U};
    if (cap0 == 0U || cap_next == 0U) {
        return Error::buffer_too_small;
    }

    // Plan slice boundaries.
    std::vector<std::pair<std::size_t, std::size_t>> slices;
    try {
        if (flight_body.size() <= cap0) {
            // Single slice fits completely (e.g., M3 = 48 B).
            const std::size_t pad = (4U - (flight_body.size() % 4U)) % 4U;
            if (fixed_overhead + companion_exts.size() + flight_body.size()
                    + pad
                > capped_mtu) {
                return Error::buffer_too_small;
            }
            slices.emplace_back(0U, flight_body.size());
        } else {
            if (cap0 < min_non_final_slice_bytes
                || cap_next < min_non_final_slice_bytes) {
                return Error::buffer_too_small;
            }
            std::size_t offset = 0U;
            // First slice (idx 0).
            std::size_t first_len = std::min(cap0, flight_body.size());
            first_len &= ~std::size_t {3U};
            if (first_len < min_non_final_slice_bytes) {
                return Error::buffer_too_small;
            }
            slices.emplace_back(offset, first_len);
            offset += first_len;

            while (offset < flight_body.size()) {
                const std::size_t remaining = flight_body.size() - offset;
                const std::size_t pad = (4U - (remaining % 4U)) % 4U;
                if (remaining + pad <= cap_next) {
                    slices.emplace_back(offset, remaining);
                    offset += remaining;
                } else {
                    std::size_t chunk = cap_next;
                    // Avoid leaving a tiny non-final or empty remainder, though
                    // final slice has no 256-byte minimum per §3.2.
                    if (chunk < min_non_final_slice_bytes) {
                        return Error::buffer_too_small;
                    }
                    slices.emplace_back(offset, chunk);
                    offset += chunk;
                }
            }
        }
    } catch (...) {
        return Error::cryptographic_failure;
    }

    if (slices.empty() || slices.size() > max_slices) {
        return Error::buffer_too_small;
    }
    if (msg_type == SliceMessageType::m3 && slices.size() != 1U) {
        return Error::buffer_too_small;
    }

    const Error env_err =
        build_hsv5_env(hsv5_cif_48, companion_exts, output.hsv5_env);
    if (env_err != Error::none) {
        return env_err;
    }

    const std::uint16_t flight_seq = static_cast<std::uint16_t>(msg_type);
    const std::uint8_t slice_total = static_cast<std::uint8_t>(slices.size());
    try {
        output.datagrams.resize(slices.size());
    } catch (...) {
        output = FragmentedFlightV2 {};
        return Error::cryptographic_failure;
    }

    for (std::size_t i = 0U; i < slices.size(); ++i) {
        SliceHeader hdr {};
        hdr.magic = slice_magic_v2;
        hdr.msg_type = msg_type;
        hdr.suite_id = static_cast<std::uint16_t>(suite);
        hdr.flight_seq = flight_seq;
        hdr.slice_idx = static_cast<std::uint8_t>(i);
        hdr.slice_total = slice_total;
        hdr.total_body_len = static_cast<std::uint16_t>(flight_body.size());
        hdr.slice_offset = static_cast<std::uint16_t>(slices[i].first);
        hdr.ack_bitmap = (i == 0U) ? ack_bitmap : 0U;
        hdr.flags = 0U;
        hdr.reserved = 0U;

        const std::span<const std::byte> comps =
            (i == 0U) ? companion_exts : std::span<const std::byte> {};
        const std::span<const std::byte> body_part =
            flight_body.subspan(slices[i].first, slices[i].second);
        const Error enc_err = encode_single_v2_datagram(hsv5_cif_48, comps, hdr,
            body_part, dest_socket_id, timestamp, output.datagrams[i]);
        if (enc_err != Error::none) {
            output = FragmentedFlightV2 {};
            return enc_err;
        }
    }
    return Error::none;
}

Error encode_slice_ack_datagram(SuiteId suite, std::uint16_t flight_seq,
    std::uint8_t ack_bitmap, std::span<const std::byte, 48> hsv5_cif_48,
    std::uint32_t dest_socket_id, std::uint32_t timestamp,
    std::vector<std::byte>& output) noexcept
{
    if (!is_supported_suite(static_cast<std::uint16_t>(suite))
        || (flight_seq != 1U && flight_seq != 2U)) {
        return Error::invalid_extension;
    }
    SliceHeader hdr {};
    hdr.magic = slice_magic_v2;
    hdr.msg_type = SliceMessageType::slice_ack;
    hdr.suite_id = static_cast<std::uint16_t>(suite);
    hdr.flight_seq = flight_seq;
    hdr.slice_idx = 0U;
    hdr.slice_total = 0U;
    hdr.total_body_len = 0U;
    hdr.slice_offset = 0U;
    hdr.ack_bitmap = ack_bitmap;
    hdr.flags = 0U;
    hdr.reserved = 0U;
    return encode_single_v2_datagram(
        hsv5_cif_48, {}, hdr, {}, dest_socket_id, timestamp, output);
}

Error inspect_v2_handshake_datagram(std::span<const std::byte> datagram,
    HandshakeDatagramViewV2& output,
    std::uint8_t expected_peer_slice_total) noexcept
{
    output = {};
    if (datagram.size() < srt_ctrl_header_size + hsv5_cif_size
        || datagram.size() > max_v2_handshake_datagram_bytes) {
        return Error::invalid_handshake_size;
    }
    const std::uint32_t word0 = read_u32_be(datagram, 0U);
    if ((word0 & 0x80000000U) == 0U) {
        return Error::invalid_packet_type;
    }
    const std::uint16_t ctrl_type =
        static_cast<std::uint16_t>((word0 >> 16U) & 0x7fffU);
    const std::uint16_t subtype = static_cast<std::uint16_t>(word0 & 0xffffU);
    if (ctrl_type != 0x0000U || subtype != 0x0000U) {
        return Error::invalid_packet_type;
    }

    const std::span<const std::byte> cif =
        datagram.subspan(srt_ctrl_header_size, hsv5_cif_size);
    const std::uint32_t version = read_u32_be(cif, 0U);
    if (version != 5U) {
        return Error::invalid_handshake_value;
    }
    const std::int32_t request =
        static_cast<std::int32_t>(read_u32_be(cif, 20U));
    if (request != hsv5_request_conclusion
        && request != hsv5_request_agreement) {
        return Error::invalid_handshake_value;
    }

    const std::span<const std::byte> exts =
        datagram.subspan(srt_ctrl_header_size + hsv5_cif_size);
    if ((exts.size() % 4U) != 0U) {
        return Error::invalid_extension;
    }

    bool saw_v2 = false;
    std::span<const std::byte> v2_content {};
    HandshakeDatagramViewV2 parsed {};
    std::size_t pos = 0U;
    while (pos < exts.size()) {
        if (pos + hsv5_ext_header_size > exts.size()) {
            return Error::invalid_extension;
        }
        const std::uint16_t ext_type = read_u16_be(exts, pos);
        const std::uint16_t ext_words = read_u16_be(exts, pos + 2U);
        const std::size_t content_bytes =
            static_cast<std::size_t>(ext_words) * 4U;
        if (pos + hsv5_ext_header_size + content_bytes > exts.size()) {
            return Error::invalid_extension;
        }
        if (is_forbidden_legacy_extension(ext_type)) {
            return Error::invalid_extension;
        }
        if (ext_type == extension_type) {
            if (saw_v2) {
                return Error::invalid_extension;
            }
            saw_v2 = true;
            parsed.companions_before = exts.first(pos);
            parsed.companions_after =
                exts.subspan(pos + hsv5_ext_header_size + content_bytes);
            v2_content =
                exts.subspan(pos + hsv5_ext_header_size, content_bytes);
        }
        pos += hsv5_ext_header_size + content_bytes;
    }

    // Strict v2 downgrade refusal (§3.3): 0x7f1a MUST be present.
    if (!saw_v2) {
        return Error::authentication_failure;
    }
    if (v2_content.size() < slice_header_size) {
        return Error::invalid_handshake_size;
    }

    SliceHeader hdr {};
    const Error hdr_err = decode_and_validate_slice_header(
        v2_content.first(slice_header_size), hdr, expected_peer_slice_total);
    if (hdr_err != Error::none) {
        return hdr_err;
    }

    // Enforce HSv5 request type vs msg_type (§3.1, §3.2).
    if (hdr.msg_type == SliceMessageType::m3) {
        if (request != hsv5_request_agreement) {
            return Error::invalid_handshake_value;
        }
    } else {
        if (request != hsv5_request_conclusion) {
            return Error::invalid_handshake_value;
        }
        if (hdr.msg_type == SliceMessageType::m1 && hdr.ack_bitmap != 0U) {
            return Error::invalid_extension;
        }
    }

    // Enforce Slice-0 vs non-Slice-0 companion extension rules (§3.3).
    const bool allows_companions = (hdr.msg_type == SliceMessageType::m1
                                       || hdr.msg_type == SliceMessageType::m2)
        && hdr.slice_idx == 0U;
    if (!allows_companions
        && (!parsed.companions_before.empty()
            || !parsed.companions_after.empty())) {
        return Error::invalid_extension;
    }

    const std::span<const std::byte> raw_slice_body =
        v2_content.subspan(slice_header_size);
    std::size_t unpadded_len = 0U;
    if (hdr.msg_type == SliceMessageType::slice_ack) {
        if (!raw_slice_body.empty()) {
            return Error::invalid_handshake_size;
        }
    } else {
        if ((hdr.slice_offset % 4U) != 0U) {
            return Error::invalid_handshake_size;
        }
        const bool is_final = (hdr.slice_idx + 1U == hdr.slice_total);
        if (!is_final) {
            unpadded_len = raw_slice_body.size();
            if (unpadded_len < min_non_final_slice_bytes
                || (unpadded_len % 4U) != 0U
                || unpadded_len > max_slice_payload_bytes) {
                return Error::invalid_handshake_size;
            }
        } else {
            const std::size_t expected_pad =
                (4U - (static_cast<std::size_t>(hdr.total_body_len) % 4U)) % 4U;
            if (raw_slice_body.size() <= expected_pad) {
                return Error::invalid_handshake_size;
            }
            unpadded_len = raw_slice_body.size() - expected_pad;
            if (unpadded_len == 0U || unpadded_len > max_slice_payload_bytes) {
                return Error::invalid_handshake_size;
            }
            // Reject non-zero trailing pad bytes fail-closed.
            for (std::size_t i = unpadded_len; i < raw_slice_body.size(); ++i) {
                if (raw_slice_body[i] != std::byte {0}) {
                    return Error::invalid_handshake_size;
                }
            }
        }
        if (static_cast<std::size_t>(hdr.slice_offset) + unpadded_len
            > static_cast<std::size_t>(hdr.total_body_len)) {
            return Error::invalid_handshake_size;
        }
    }

    parsed.packet_timestamp = read_u32_be(datagram, 8U);
    parsed.dest_socket_id = read_u32_be(datagram, 12U);
    parsed.hsv5_version = version;
    parsed.handshake_request = request;
    parsed.sender_socket_id = read_u32_be(cif, 24U);
    parsed.syn_cookie = read_u32_be(cif, 28U);
    std::copy_n(cif.begin(), hsv5_cif_size, parsed.hsv5_cif_48.begin());
    parsed.slice_header = hdr;
    parsed.slice_body = raw_slice_body.first(unpadded_len);
    output = parsed;
    return Error::none;
}

Error decode_v2_handshake_datagram(std::span<const std::byte> datagram,
    ParsedV2HandshakeDatagram& output,
    std::uint8_t expected_peer_slice_total) noexcept
{
    output = {};
    HandshakeDatagramViewV2 view {};
    const Error err = inspect_v2_handshake_datagram(
        datagram, view, expected_peer_slice_total);
    if (err != Error::none) {
        return err;
    }
    ParsedV2HandshakeDatagram parsed {};
    static_cast<HandshakeHeaderV2&>(parsed) = view;
    try {
        parsed.slice_body.assign(
            view.slice_body.begin(), view.slice_body.end());
        if (view.slice_header.slice_idx == 0U
            && view.slice_header.msg_type != SliceMessageType::slice_ack) {
            const Error env_err = build_hsv5_env(parsed.hsv5_cif_48,
                view.companions_before, view.companions_after, parsed.hsv5_env);
            if (env_err != Error::none) {
                return env_err;
            }
        }
    } catch (...) {
        return Error::cryptographic_failure;
    }

    output = std::move(parsed);
    return Error::none;
}

// ---------------------------------------------------------------------------
// FlightAssemblerV2
// ---------------------------------------------------------------------------

void FlightAssemblerV2::reset() noexcept
{
    initialized_ = false;
    complete_ = false;
    suite_id_ = SuiteId::x25519_mlkem768_sha384;
    msg_type_ = SliceMessageType::m1;
    slice_total_ = 0U;
    total_body_len_ = 0U;
    received_bitmap_ = 0U;
    descriptors_ = {};
    body_.clear();
    hsv5_env_.clear();
}

FlightAssemblerV2::IngestResult FlightAssemblerV2::ingest(
    const SliceHeader& header, std::span<const std::byte> slice_body,
    std::span<const std::byte> hsv5_env) noexcept
{
    if (header.magic != slice_magic_v2
        || header.msg_type == SliceMessageType::slice_ack
        || !is_supported_suite(header.suite_id) || header.slice_total == 0U
        || header.slice_total > max_slices
        || header.slice_idx >= header.slice_total || slice_body.empty()
        || slice_body.size() > max_slice_payload_bytes
        || (header.slice_offset % 4U) != 0U) {
        return IngestResult::invalid;
    }
    const auto suite = static_cast<SuiteId>(header.suite_id);
    const std::size_t expected_total =
        expected_flight_body_size(header.msg_type, suite);
    if (expected_total == 0U
        || static_cast<std::size_t>(header.total_body_len) != expected_total) {
        return IngestResult::invalid;
    }
    if (header.slice_idx == 0U && header.slice_offset != 0U) {
        return IngestResult::invalid;
    }
    if (header.slice_idx + 1U < header.slice_total) {
        if (slice_body.size() < min_non_final_slice_bytes
            || (slice_body.size() % 4U) != 0U) {
            return IngestResult::invalid;
        }
    }
    const std::size_t end_offset =
        static_cast<std::size_t>(header.slice_offset) + slice_body.size();
    if (end_offset > static_cast<std::size_t>(header.total_body_len)) {
        return IngestResult::invalid;
    }
    if (header.slice_idx != 0U && !hsv5_env.empty()) {
        return IngestResult::invalid;
    }
    if (header.slice_idx == 0U && hsv5_env.empty()) {
        return IngestResult::invalid;
    }

    if (!initialized_) {
        try {
            body_.assign(header.total_body_len, std::byte {0});
        } catch (...) {
            return IngestResult::invalid;
        }
        initialized_ = true;
        suite_id_ = suite;
        msg_type_ = header.msg_type;
        slice_total_ = header.slice_total;
        total_body_len_ = header.total_body_len;
    } else {
        if (suite != suite_id_ || header.msg_type != msg_type_
            || header.slice_total != slice_total_
            || header.total_body_len != total_body_len_) {
            return IngestResult::abort_mismatch;
        }
    }

    const std::uint8_t bit = static_cast<std::uint8_t>(1U << header.slice_idx);
    if ((received_bitmap_ & bit) != 0U) {
        const SliceDescriptorV2& prior = descriptors_[header.slice_idx];
        if (prior.offset != header.slice_offset
            || prior.length != slice_body.size()) {
            return IngestResult::abort_mismatch;
        }
        if (std::memcmp(body_.data() + prior.offset, slice_body.data(),
                slice_body.size())
            != 0) {
            return IngestResult::abort_mismatch;
        }
        if (header.slice_idx == 0U) {
            if (hsv5_env.size() != hsv5_env_.size()
                || std::memcmp(
                       hsv5_env_.data(), hsv5_env.data(), hsv5_env.size())
                    != 0) {
                return IngestResult::abort_mismatch;
            }
        }
        return IngestResult::duplicate;
    }

    // Reject any overlap with already-received slices (§3.2 -> abort SetupContext).
    for (std::size_t i = 0U; i < slice_total_; ++i) {
        if ((received_bitmap_ & static_cast<std::uint8_t>(1U << i)) == 0U) {
            continue;
        }
        const std::size_t other_start = descriptors_[i].offset;
        const std::size_t other_end = other_start + descriptors_[i].length;
        if (header.slice_offset < other_end && other_start < end_offset) {
            return IngestResult::abort_mismatch;
        }
    }

    if (header.slice_idx == 0U) {
        try {
            hsv5_env_.assign(hsv5_env.begin(), hsv5_env.end());
        } catch (...) {
            return IngestResult::invalid;
        }
    }

    std::memcpy(body_.data() + header.slice_offset, slice_body.data(),
        slice_body.size());
    descriptors_[header.slice_idx] = {
        .offset = header.slice_offset,
        .length = static_cast<std::uint16_t>(slice_body.size()),
    };
    received_bitmap_ = static_cast<std::uint8_t>(received_bitmap_ | bit);

    const std::uint8_t full_mask = static_cast<std::uint8_t>(
        slice_total_ == max_slices ? 0xffU : ((1U << slice_total_) - 1U));
    if (received_bitmap_ != full_mask) {
        return IngestResult::accepted_new;
    }

    // Verify exact contiguous zero-gap zero-overlap partition of [0, total_body_len_).
    const std::size_t count = std::min<std::size_t>(slice_total_, max_slices);
    std::array<SliceDescriptorV2, max_slices> sorted {};
    for (std::size_t i = 0U; i < count; ++i) {
        sorted[i] = descriptors_[i];
    }
    for (std::size_t i = 1U; i < count; ++i) {
        const SliceDescriptorV2 key = sorted[i];
        std::size_t j = i;
        while (j > 0U && sorted[j - 1U].offset > key.offset) {
            sorted[j] = sorted[j - 1U];
            --j;
        }
        sorted[j] = key;
    }
    std::size_t cursor = 0U;
    for (std::size_t i = 0U; i < count; ++i) {
        if (sorted[i].offset != cursor) {
            return IngestResult::abort_mismatch;
        }
        cursor += sorted[i].length;
    }
    if (cursor != total_body_len_) {
        return IngestResult::abort_mismatch;
    }

    complete_ = true;
    return IngestResult::completed;
}

// ---------------------------------------------------------------------------
// NormalizedPeerAddress, PeerEndpointKey & ActiveOutboundNonceRegistry
// ---------------------------------------------------------------------------

NormalizedPeerAddress NormalizedPeerAddress::from_ipv4(
    std::array<std::uint8_t, 4> addr) noexcept
{
    NormalizedPeerAddress out {};
    out.is_ipv6 = false;
    out.prefix_bits = 32U;
    std::copy_n(addr.begin(), 4U, out.bytes.begin());
    return out;
}

NormalizedPeerAddress NormalizedPeerAddress::from_ipv6(
    std::array<std::uint8_t, 16> addr, std::uint8_t ipv6_prefix_bits) noexcept
{
    // Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 /32 per Draft-11 §3.5.
    bool v4_mapped = true;
    for (std::size_t i = 0U; i < 10U; ++i) {
        if (addr[i] != 0U) {
            v4_mapped = false;
            break;
        }
    }
    if (v4_mapped && addr[10] == 0xffU && addr[11] == 0xffU) {
        return from_ipv4({addr[12], addr[13], addr[14], addr[15]});
    }

    const std::uint8_t clamped = std::clamp(
        ipv6_prefix_bits, min_ipv6_prefix_bits, max_ipv6_prefix_bits);
    NormalizedPeerAddress out {};
    out.is_ipv6 = true;
    out.prefix_bits = clamped;
    out.bytes = addr;
    const std::size_t full_bytes = static_cast<std::size_t>(clamped) / 8U;
    const std::size_t rem_bits = static_cast<std::size_t>(clamped) % 8U;
    if (full_bytes < 16U) {
        if (rem_bits > 0U) {
            const std::uint8_t mask =
                static_cast<std::uint8_t>(0xffU << (8U - rem_bits));
            out.bytes[full_bytes] &= mask;
            for (std::size_t i = full_bytes + 1U; i < 16U; ++i) {
                out.bytes[i] = 0U;
            }
        } else {
            for (std::size_t i = full_bytes; i < 16U; ++i) {
                out.bytes[i] = 0U;
            }
        }
    }
    return out;
}

bool operator<(
    const NormalizedPeerAddress& lhs, const NormalizedPeerAddress& rhs) noexcept
{
    if (lhs.is_ipv6 != rhs.is_ipv6) {
        return !lhs.is_ipv6 && rhs.is_ipv6;
    }
    if (lhs.prefix_bits != rhs.prefix_bits) {
        return lhs.prefix_bits < rhs.prefix_bits;
    }
    return lhs.bytes < rhs.bytes;
}

bool operator<(const PeerEndpointKey& lhs, const PeerEndpointKey& rhs) noexcept
{
    if (lhs.raw_address != rhs.raw_address) {
        return lhs.raw_address < rhs.raw_address;
    }
    return lhs.port < rhs.port;
}

ActiveOutboundNonceRegistry& ActiveOutboundNonceRegistry::global() noexcept
{
    static ActiveOutboundNonceRegistry instance;
    return instance;
}

void ActiveOutboundNonceRegistry::register_nonce(const Nonce& nonce) noexcept
{
    try {
        std::lock_guard lock(mutex_);
        active_.push_back(nonce);
    } catch (...) {
        // Best-effort registration; callers still enforce key_id_C != local_key_id.
    }
}

void ActiveOutboundNonceRegistry::unregister_nonce(const Nonce& nonce) noexcept
{
    std::lock_guard lock(mutex_);
    for (auto it = active_.begin(); it != active_.end(); ++it) {
        if (constant_time_equal(*it, nonce)) {
            active_.erase(it);
            return;
        }
    }
}

bool ActiveOutboundNonceRegistry::contains(const Nonce& nonce) const noexcept
{
    std::lock_guard lock(mutex_);
    for (const auto& entry : active_) {
        if (constant_time_equal(entry, nonce)) {
            return true;
        }
    }
    return false;
}

std::vector<Nonce> ActiveOutboundNonceRegistry::snapshot() const
{
    std::lock_guard lock(mutex_);
    return active_;
}

} // namespace robotweax::srt::peer_authentication_v2

#endif // ROBOTWEAX_SRT_PQC
