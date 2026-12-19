// SPDX-License-Identifier: MIT
#include "peer_authentication_v2.hpp"
#include "peer_authentication_v2_handshake.hpp"
#include "peer_authentication_v2_runtime.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>
#include <vector>

namespace {

using robotweax::srt::CryptoProvider;
using robotweax::srt::Error;
namespace pa2 = robotweax::srt::peer_authentication_v2;

[[noreturn]] void invariant_failed() noexcept
{
    std::abort();
}

struct FuzzV2Keys {
    bool ready = false;
    std::shared_ptr<const pa2::PeerCredentialsV2> caller_x25519;
    std::shared_ptr<const pa2::PeerCredentialsV2> listener_x25519;
    pa2::TrustedPinV2 caller_pin_x25519 {};
    pa2::TrustedPinV2 listener_pin_x25519 {};
    std::shared_ptr<const pa2::PeerCredentialsV2> caller_p384;
    std::shared_ptr<const pa2::PeerCredentialsV2> listener_p384;
    pa2::TrustedPinV2 caller_pin_p384 {};
    pa2::TrustedPinV2 listener_pin_p384 {};

    explicit FuzzV2Keys(CryptoProvider& provider) noexcept
    {
        std::array<std::byte, 32> c_x {};
        std::array<std::byte, 32> l_x {};
        std::array<std::byte, 48> c_p {};
        std::array<std::byte, 48> l_p {};
        std::array<std::byte, 64> c_pq {};
        std::array<std::byte, 64> l_pq {};
        c_x.fill(std::byte {0x11});
        l_x.fill(std::byte {0x22});
        c_p[47] = std::byte {0x03};
        l_p[47] = std::byte {0x04};
        c_pq.fill(std::byte {0x33});
        l_pq.fill(std::byte {0x44});

        if (pa2::MemoryPeerCredentialsV2::import_from_seeds(provider,
                pa2::SuiteId::x25519_mlkem768_sha384, c_x, c_pq, caller_x25519)
                != Error::none
            || pa2::MemoryPeerCredentialsV2::import_from_seeds(provider,
                   pa2::SuiteId::x25519_mlkem768_sha384, l_x, l_pq,
                   listener_x25519)
                != Error::none
            || pa2::TrustedPinV2::create(provider,
                   pa2::SuiteId::x25519_mlkem768_sha384,
                   caller_x25519->static_public_key_t(),
                   caller_x25519->static_encapsulation_key_pq(),
                   caller_pin_x25519)
                != Error::none
            || pa2::TrustedPinV2::create(provider,
                   pa2::SuiteId::x25519_mlkem768_sha384,
                   listener_x25519->static_public_key_t(),
                   listener_x25519->static_encapsulation_key_pq(),
                   listener_pin_x25519)
                != Error::none) {
            return;
        }

        if (pa2::MemoryPeerCredentialsV2::import_from_seeds(provider,
                pa2::SuiteId::p384_mlkem1024_sha384, c_p, c_pq, caller_p384)
                != Error::none
            || pa2::MemoryPeerCredentialsV2::import_from_seeds(provider,
                   pa2::SuiteId::p384_mlkem1024_sha384, l_p, l_pq,
                   listener_p384)
                != Error::none
            || pa2::TrustedPinV2::create(provider,
                   pa2::SuiteId::p384_mlkem1024_sha384,
                   caller_p384->static_public_key_t(),
                   caller_p384->static_encapsulation_key_pq(), caller_pin_p384)
                != Error::none
            || pa2::TrustedPinV2::create(provider,
                   pa2::SuiteId::p384_mlkem1024_sha384,
                   listener_p384->static_public_key_t(),
                   listener_p384->static_encapsulation_key_pq(),
                   listener_pin_p384)
                != Error::none) {
            return;
        }
        ready = true;
    }
};

[[nodiscard]] pa2::HandshakeV2Config make_config(
    const FuzzV2Keys& keys, bool is_caller, bool use_p384) noexcept
{
    pa2::HandshakeV2Config cfg {};
    cfg.is_caller = is_caller;
    cfg.suite_id = use_p384 ? pa2::SuiteId::p384_mlkem1024_sha384
                            : pa2::SuiteId::x25519_mlkem768_sha384;
    if (use_p384) {
        cfg.local_credentials =
            is_caller ? keys.caller_p384 : keys.listener_p384;
        cfg.trusted_pins = {
            is_caller ? keys.listener_pin_p384 : keys.caller_pin_p384};
    } else {
        cfg.local_credentials =
            is_caller ? keys.caller_x25519 : keys.listener_x25519;
        cfg.trusted_pins = {
            is_caller ? keys.listener_pin_x25519 : keys.caller_pin_x25519};
    }
    cfg.local_socket_id = is_caller ? 0x10000011U : 0x20000022U;
    cfg.listener_discovery_socket_id = 0x20000022U;
    cfg.initial_seq_31 = is_caller ? 100U : 200U;
    cfg.syn_cookie = 0x12345678U;
    return cfg;
}

void fuzz_m1_codecs(
    const FuzzV2Keys& keys, std::span<const std::byte> body) noexcept
{
    pa2::M1Prefix prefix {};
    if (pa2::parse_m1_prefix(body, prefix) == Error::none) {
        pa2::M1PreAdmissionPolicy policy {};
        policy.local_key_id = keys.listener_x25519->key_id();
        const pa2::KeyId pin_id = keys.caller_x25519->key_id();
        policy.trusted_pins = std::span {&pin_id, 1};
        policy.caller_socket_id = 0x10000011U;
        policy.listener_discovery_socket_id = 0x20000022U;
        (void)pa2::validate_m1_pre_admission(prefix, policy, prefix.suite_id);
    }

    pa2::M1Body m1 {};
    if (pa2::decode_m1_body(body, m1) == Error::none) {
        std::vector<std::byte> reencoded;
        if (pa2::encode_m1_body(m1, reencoded) != Error::none
            || reencoded.size() != body.size()
            || !std::equal(body.begin(), body.end(), reencoded.begin())) {
            invariant_failed();
        }
    }
}

void fuzz_m2_codecs(std::span<const std::byte> body) noexcept
{
    pa2::M2Body m2 {};
    if (pa2::decode_m2_body(body, m2) == Error::none) {
        std::vector<std::byte> reencoded;
        if (pa2::encode_m2_body(m2, reencoded) != Error::none
            || reencoded.size() != body.size()
            || !std::equal(body.begin(), body.end(), reencoded.begin())) {
            invariant_failed();
        }
    }
}

void fuzz_sim_binding_set(
    CryptoProvider& provider, std::span<const std::byte> body) noexcept
{
    pa2::SimBindingSet2 parsed {};
    pa2::Digest384 hash1 {};
    if (pa2::parse_and_validate_sim_binding_set_2(
            provider, body, parsed, &hash1)
        == Error::none) {
        std::vector<std::byte> reencoded;
        pa2::Digest384 hash2 {};
        if (pa2::serialize_sim_binding_set_2(
                provider, parsed, reencoded, &hash2)
                != Error::none
            || reencoded.size() != body.size()
            || !std::equal(body.begin(), body.end(), reencoded.begin())
            || hash1 != hash2) {
            invariant_failed();
        }
    }
}

void fuzz_env_and_key_validation(
    CryptoProvider& provider, std::span<const std::byte> body) noexcept
{
    pa2::Hsv5EnvelopeNegotiation neg {};
    (void)pa2::parse_hsv5_env_negotiation(body, 0x0001U, false, neg);
    (void)pa2::parse_hsv5_env_negotiation(body, 0x0001U, true, neg);
    (void)pa2::parse_hsv5_env_negotiation(body, 0x0002U, false, neg);
    (void)pa2::parse_hsv5_env_negotiation(body, 0x0002U, true, neg);

    if (body.size() >= 32U) {
        (void)pa2::validate_ephemeral_classical_public_key(
            provider, pa2::SuiteId::x25519_mlkem768_sha384, body.first(32U));
    }
    if (body.size() >= 97U) {
        (void)pa2::validate_ephemeral_classical_public_key(
            provider, pa2::SuiteId::p384_mlkem1024_sha384, body.first(97U));
    }
    if (body.size() >= 32U + 1184U) {
        (void)pa2::validate_static_public_keys(provider,
            pa2::SuiteId::x25519_mlkem768_sha384, body.first(32U),
            body.subspan(32U, 1184U));
    }
    if (body.size() >= 97U + 1568U) {
        (void)pa2::validate_static_public_keys(provider,
            pa2::SuiteId::p384_mlkem1024_sha384, body.first(97U),
            body.subspan(97U, 1568U));
    }
}

void fuzz_km_and_acp1_v2(
    CryptoProvider& provider, std::span<const std::byte> body) noexcept
{
    pa2::HaiCryptKmV2 km {};
    if (pa2::parse_haicrypt_km_msg_v2(body, km) == Error::none) {
        std::array<std::byte, pa2::haicrypt_km_msg_size> reencoded {};
        if (pa2::build_haicrypt_km_msg_v2(
                km.kk_flag, km.salt, km.wrapped_sek, reencoded)
                != Error::none
            || body.size() != reencoded.size()
            || !std::equal(body.begin(), body.end(), reencoded.begin())) {
            invariant_failed();
        }
    }

    pa2::Secret48 k_session {};
    k_session.fill(std::byte {0x5A});
    std::uint64_t km_seq = 0U;
    std::uint32_t km_status = 0U;
    std::array<std::byte, pa2::haicrypt_km_msg_size> km_msg {};
    (void)pa2::decode_and_verify_kmreq_v2_cif(provider, k_session,
        pa2::sender_role_caller, 0x20000022U, body, km_seq, km_msg);
    (void)pa2::decode_and_verify_kmrsp_v2_cif(provider, k_session,
        pa2::sender_role_listener, 0x10000011U, body, km_seq, km_status);

    (void)pa2::Acp1V2Authenticator::is_allowed_unwrapped_control(body);
    pa2::Acp1V2Authenticator auth(provider);
    pa2::Secret48 tx_key {};
    pa2::Secret48 rx_key {};
    tx_key.fill(std::byte {0xA1});
    rx_key.fill(std::byte {0xB2});
    if (auth.configure(tx_key, rx_key) == Error::none) {
        std::span<const std::byte> inner;
        std::uint64_t ctrl_seq = 0U;
        (void)auth.open_control(body, inner, &ctrl_seq);
    }
}

void fuzz_handshake_and_runtime(CryptoProvider& provider,
    const FuzzV2Keys& keys, std::uint8_t mode,
    std::span<const std::byte> body) noexcept
{
    const auto now = pa2::SteadyClock::now();
    const bool use_p384 =
        !body.empty() && ((std::to_integer<std::uint8_t>(body[0]) & 1U) != 0U);
    const auto payload = body.empty() ? body : body.subspan(1U);

    if (mode == 5U) {
        pa2::PeerAuthenticationV2Handshake caller(provider);
        if (caller.configure(make_config(keys, true, use_p384))
            != Error::none) {
            invariant_failed();
        }
        auto started = caller.start_caller(now);
        if (started.error != Error::none) {
            invariant_failed();
        }
        (void)caller.receive(payload, now);
        (void)caller.tick(now + std::chrono::milliseconds {250});
        return;
    }

    if (mode == 6U) {
        pa2::PeerAuthenticationV2Handshake listener(provider);
        if (listener.configure(make_config(keys, false, use_p384))
            != Error::none) {
            invariant_failed();
        }
        auto started = listener.start_listener(payload, 0x20000099U, now);
        if (started.error == Error::none && !listener.failed()) {
            (void)listener.receive(payload, now);
            (void)listener.tick(now + std::chrono::milliseconds {250});
        }
        return;
    }

    // Mode 7: Complete genuine X25519+ML-KEM-768 handshake, assert tampered M3
    // is rejected, then fuzz PeerAuthenticationV2Runtime data & control paths.
    pa2::PeerAuthenticationV2Handshake caller(provider);
    pa2::PeerAuthenticationV2Handshake listener(provider);
    if (caller.configure(make_config(keys, true, false)) != Error::none
        || listener.configure(make_config(keys, false, false)) != Error::none) {
        invariant_failed();
    }
    auto m1 = caller.start_caller(now);
    if (m1.error != Error::none || m1.outgoing.empty()) {
        invariant_failed();
    }
    auto m2 = listener.start_listener(m1.outgoing[0], 0x20000099U, now);
    for (std::size_t i = 1U; i < m1.outgoing.size(); ++i) {
        m2 = listener.receive(m1.outgoing[i], now);
    }
    if (m2.error != Error::none || m2.outgoing.empty()) {
        invariant_failed();
    }
    pa2::PeerAuthenticationV2Handshake::Result m3 {};
    for (const auto& dgram : m2.outgoing) {
        m3 = caller.receive(dgram, now);
    }
    if (m3.error != Error::none || m3.outgoing.size() < 2U) {
        invariant_failed();
    }
    // Tampering any byte of the 48-byte M3_confirm trailer must abort the
    // listener immediately with Error::authentication_failure.
    if (!payload.empty() && m3.outgoing[0].size() >= 48U) {
        const auto mask = payload[0];
        if (mask != std::byte {0}) {
            auto bad_m3 = m3.outgoing[0];
            const std::size_t pos = bad_m3.size() - 48U
                + (std::to_integer<std::size_t>(payload[0]) % 48U);
            bad_m3[pos] ^= mask;
            auto rejected = listener.receive(bad_m3, now);
            if (!rejected.failed || rejected.made_progress
                || rejected.error != Error::authentication_failure) {
                invariant_failed();
            }
            return;
        }
    }
    pa2::PeerAuthenticationV2Handshake::Result l_keys {};
    for (const auto& dgram : m3.outgoing) {
        l_keys = listener.receive(dgram, now);
    }
    if (l_keys.error != Error::none) {
        invariant_failed();
    }
    for (const auto& dgram : l_keys.outgoing) {
        (void)caller.receive(dgram, now);
    }
    auto c_sess = caller.release_session();
    if (!c_sess) {
        return;
    }
    pa2::PeerAuthenticationV2Runtime rt(c_sess, true);
    if (rt.initialize() != Error::none) {
        invariant_failed();
    }
    (void)rt.on_wire_data_packet(payload, 1000ULL);
    (void)rt.on_runtime_control(payload, 1000ULL);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size == 0U || size > 65536U) {
        return 0;
    }
    auto& provider = robotweax::srt::default_crypto_provider();
    static const FuzzV2Keys keys(provider);
    if (!keys.ready) {
        return 0;
    }

    const auto input = std::as_bytes(std::span {data, size});
    const std::uint8_t mode = static_cast<std::uint8_t>(data[0] % 8U);
    const auto body = input.subspan(1U);

    switch (mode) {
    case 0U:
        fuzz_m1_codecs(keys, body);
        break;
    case 1U:
        fuzz_m2_codecs(body);
        break;
    case 2U:
        fuzz_sim_binding_set(provider, body);
        break;
    case 3U:
        fuzz_env_and_key_validation(provider, body);
        break;
    case 4U:
        fuzz_km_and_acp1_v2(provider, body);
        break;
    default:
        fuzz_handshake_and_runtime(provider, keys, mode, body);
        break;
    }
    return 0;
}
