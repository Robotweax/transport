// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "peer_authentication_v2_handshake.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <vector>

using namespace robotweax::srt;
using namespace robotweax::srt::peer_authentication_v2;

namespace {

void write_u16_be(
    std::span<std::byte> out, std::size_t off, std::uint16_t v) noexcept
{
    out[off] = static_cast<std::byte>((v >> 8U) & 0xffU);
    out[off + 1U] = static_cast<std::byte>(v & 0xffU);
}

void write_u32_be(
    std::span<std::byte> out, std::size_t off, std::uint32_t v) noexcept
{
    out[off] = static_cast<std::byte>((v >> 24U) & 0xffU);
    out[off + 1U] = static_cast<std::byte>((v >> 16U) & 0xffU);
    out[off + 2U] = static_cast<std::byte>((v >> 8U) & 0xffU);
    out[off + 3U] = static_cast<std::byte>(v & 0xffU);
}

[[nodiscard]] std::vector<std::byte> make_tlv(
    std::uint16_t type, std::span<const std::byte> value)
{
    REQUIRE_EQ(value.size() % 4U, 0U);
    std::vector<std::byte> out(4U + value.size(), std::byte {0});
    write_u16_be(out, 0U, type);
    write_u16_be(out, 2U, static_cast<std::uint16_t>(value.size() / 4U));
    std::copy(value.begin(), value.end(), out.begin() + 4);
    return out;
}

[[nodiscard]] std::vector<std::byte> make_group_tlv(std::uint32_t group_id,
    std::uint8_t group_type, std::uint8_t group_flags, std::uint16_t weight)
{
    std::array<std::byte, 8> val {};
    write_u32_be(val, 0U, group_id);
    val[4] = static_cast<std::byte>(group_type);
    val[5] = static_cast<std::byte>(group_flags);
    write_u16_be(val, 6U, weight);
    return make_tlv(0x0008U, val);
}

[[nodiscard]] std::array<std::byte, 16> make_data_hdr(std::uint32_t seq_31,
    std::uint8_t kk, bool rexmit, std::uint32_t msg_no, std::uint32_t ts,
    std::uint32_t dest_sock_id)
{
    std::array<std::byte, 16> hdr {};
    const std::uint32_t word1 = (3U << 30U) | (1U << 29U)
        | (static_cast<std::uint32_t>(kk) << 27U) | (rexmit ? (1U << 26U) : 0U)
        | msg_no;
    write_u32_be(hdr, 0U, seq_31 & 0x7fffffffU);
    write_u32_be(hdr, 4U, word1);
    write_u32_be(hdr, 8U, ts);
    write_u32_be(hdr, 12U, dest_sock_id);
    return hdr;
}

[[nodiscard]] std::vector<std::byte> make_unauth_rejection(
    std::uint32_t dest_socket_id, std::uint32_t cookie, std::int32_t reason)
{
    std::vector<std::byte> pkt(64U, std::byte {0});
    write_u32_be(pkt, 0U, 0x80000000U);
    write_u32_be(pkt, 12U, dest_socket_id);
    write_u32_be(pkt, 16U, 5U);
    write_u32_be(pkt, 36U, static_cast<std::uint32_t>(reason));
    write_u32_be(pkt, 44U, cookie);
    return pkt;
}

struct CountingCallbackCtx {
    std::shared_ptr<const PeerCredentialsV2> inner;
    std::size_t calls = 0U;
    bool fail_next = false;
};

int counting_decaps_callback(void* userdata, std::uint16_t suite_id,
    std::uint8_t purpose_code, const std::uint8_t* ct_t, std::size_t ct_t_len,
    const std::uint8_t* ct_pq, std::size_t ct_pq_len, std::uint8_t out_z[48])
{
    auto* ctx = static_cast<CountingCallbackCtx*>(userdata);
    if (ctx == nullptr || ctx->inner == nullptr || ctx->fail_next) {
        return -1;
    }
    ++ctx->calls;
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
    const Error err = ctx->inner->decapsulate_combine(purpose,
        std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(ct_t), ct_t_len),
        std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(ct_pq), ct_pq_len),
        z);
    if (err != Error::none) {
        return -1;
    }
    std::memcpy(out_z, z.data(), 48U);
    return 0;
}

struct PeerPair {
    std::shared_ptr<const PeerCredentialsV2> caller_creds;
    std::shared_ptr<const PeerCredentialsV2> listener_creds;
    TrustedPinV2 caller_pin;
    TrustedPinV2 listener_pin;
};

PeerPair make_peer_pair(CryptoProvider& provider, SuiteId suite)
{
    PeerPair pair {};
    REQUIRE_EQ(
        MemoryPeerCredentialsV2::generate(provider, suite, pair.caller_creds),
        Error::none);
    REQUIRE_EQ(
        MemoryPeerCredentialsV2::generate(provider, suite, pair.listener_creds),
        Error::none);
    REQUIRE_EQ(
        TrustedPinV2::create(provider, suite,
            pair.caller_creds->static_public_key_t(),
            pair.caller_creds->static_encapsulation_key_pq(), pair.caller_pin),
        Error::none);
    REQUIRE_EQ(TrustedPinV2::create(provider, suite,
                   pair.listener_creds->static_public_key_t(),
                   pair.listener_creds->static_encapsulation_key_pq(),
                   pair.listener_pin),
        Error::none);
    return pair;
}

HandshakeV2Config make_caller_cfg(const PeerPair& pair, SuiteId suite,
    std::uint32_t mode_flags, std::vector<std::byte> psk = {},
    std::uint32_t caller_id = 0x10001001U, std::uint32_t disc_id = 0x50005001U,
    std::uint32_t cookie = 0x99aabbccU)
{
    HandshakeV2Config cfg {};
    cfg.is_caller = true;
    cfg.suite_id = suite;
    cfg.mode_flags = mode_flags;
    cfg.local_credentials = pair.caller_creds;
    cfg.trusted_pins = {pair.listener_pin};
    cfg.passphrase = std::move(psk);
    cfg.local_socket_id = caller_id;
    cfg.listener_discovery_socket_id = disc_id;
    cfg.initial_seq_31 = 0x00100001U;
    cfg.mtu = 1400U;
    cfg.flow_window_size = 25600U;
    cfg.syn_cookie = cookie;
    return cfg;
}

HandshakeV2Config make_listener_cfg(const PeerPair& pair, SuiteId suite,
    std::uint32_t mode_flags, std::vector<std::byte> psk = {},
    std::uint32_t disc_id = 0x50005001U)
{
    HandshakeV2Config cfg {};
    cfg.is_caller = false;
    cfg.suite_id = suite;
    cfg.mode_flags = mode_flags;
    cfg.local_credentials = pair.listener_creds;
    cfg.trusted_pins = {pair.caller_pin};
    cfg.passphrase = std::move(psk);
    cfg.listener_discovery_socket_id = disc_id;
    cfg.initial_seq_31 = 0x00200001U;
    cfg.mtu = 1400U;
    cfg.flow_window_size = 25600U;
    return cfg;
}

void pump_packets(PeerAuthenticationV2Handshake& caller,
    PeerAuthenticationV2Handshake& listener,
    std::vector<std::vector<std::byte>> c_to_l,
    std::vector<std::vector<std::byte>> l_to_c, TimePoint t0,
    std::uint32_t accepted_listener_id = 0x20002001U)
{
    bool listener_started =
        (listener.state() != PeerAuthenticationV2Handshake::State::fresh);
    TimePoint now = t0;
    for (int round = 0; round < 32; ++round) {
        if (c_to_l.empty() && l_to_c.empty()) {
            break;
        }
        std::vector<std::vector<std::byte>> next_l_to_c;
        for (const auto& pkt : c_to_l) {
            PeerAuthenticationV2Handshake::Result res {};
            if (!listener_started) {
                res = listener.start_listener(pkt, accepted_listener_id, now);
                listener_started = true;
            } else {
                res = listener.receive(pkt, now);
            }
            REQUIRE(!res.failed);
            for (auto& out : res.outgoing) {
                next_l_to_c.push_back(std::move(out));
            }
        }
        c_to_l.clear();
        for (auto& p : next_l_to_c) {
            l_to_c.push_back(std::move(p));
        }

        std::vector<std::vector<std::byte>> next_c_to_l;
        for (const auto& pkt : l_to_c) {
            auto res = caller.receive(pkt, now);
            REQUIRE(!res.failed);
            for (auto& out : res.outgoing) {
                next_c_to_l.push_back(std::move(out));
            }
        }
        l_to_c.clear();
        for (auto& p : next_c_to_l) {
            c_to_l.push_back(std::move(p));
        }
        now += std::chrono::milliseconds(5);
    }
}

} // namespace

TEST(peerauth_v2_credentials_and_pin_boundaries)
{
    CryptoProvider& provider = default_crypto_provider();

    for (SuiteId suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        std::shared_ptr<const PeerCredentialsV2> mem;
        REQUIRE_EQ(MemoryPeerCredentialsV2::generate(provider, suite, mem),
            Error::none);
        REQUIRE(mem != nullptr);
        REQUIRE_EQ(mem->suite_id(), suite);

        // Callback credential wrapper delegating to mem.
        CountingCallbackCtx ctx {mem, 0U, false};
        std::shared_ptr<const PeerCredentialsV2> cb;
        REQUIRE_EQ(
            CallbackPeerCredentialsV2::create(provider, suite,
                mem->static_public_key_t(), mem->static_encapsulation_key_pq(),
                &counting_decaps_callback, &ctx, cb),
            Error::none);
        REQUIRE_EQ(cb->key_id(), mem->key_id());
        REQUIRE_EQ(cb->classical_equiv_id(), mem->classical_equiv_id());
        REQUIRE_EQ(cb->pq_comp_id(), mem->pq_comp_id());

        // KemPurpose::eph MUST be rejected on static credential boundary.
        const SuiteParameters params = suite_parameters(suite);
        std::vector<std::byte> dummy_ct_t(
            params.classical_pk_size, std::byte {0});
        std::vector<std::byte> dummy_ct_pq(params.pq_ct_size, std::byte {0});
        Secret48 z {};
        REQUIRE_EQ(mem->decapsulate_combine(
                       KemPurpose::eph, dummy_ct_t, dummy_ct_pq, z),
            Error::invalid_key_material);
        REQUIRE_EQ(cb->decapsulate_combine(
                       KemPurpose::eph, dummy_ct_t, dummy_ct_pq, z),
            Error::invalid_key_material);
        REQUIRE_EQ(ctx.calls, 0U);

        // Non-canonical ct_t rejected BEFORE invoking callback!
        if (suite == SuiteId::x25519_mlkem768_sha384) {
            std::vector<std::byte> bad_x(32U, std::byte {0});
            bad_x[31] = std::byte {0x80}; // bit 255 set
            REQUIRE_EQ(cb->decapsulate_combine(
                           KemPurpose::stat_l, bad_x, dummy_ct_pq, z),
                Error::invalid_key_material);
            REQUIRE_EQ(ctx.calls, 0U);

            TrustedPinV2 bad_pin {};
            REQUIRE_EQ(TrustedPinV2::create(provider, suite, bad_x,
                           mem->static_encapsulation_key_pq(), bad_pin),
                Error::invalid_key_material);
        } else {
            std::vector<std::byte> bad_p(97U, std::byte {0});
            bad_p[0] = std::byte {0x06}; // hybrid prefix forbidden
            REQUIRE_EQ(cb->decapsulate_combine(
                           KemPurpose::stat_l, bad_p, dummy_ct_pq, z),
                Error::invalid_key_material);
            REQUIRE_EQ(ctx.calls, 0U);

            TrustedPinV2 bad_pin {};
            REQUIRE_EQ(TrustedPinV2::create(provider, suite, bad_p,
                           mem->static_encapsulation_key_pq(), bad_pin),
                Error::invalid_key_material);
        }
    }
}

TEST(peerauth_v2_flight_assembler_and_framing_rules)
{
    // Test fragmentation & out-of-order reassembly at 1400 and 1280 MTU,
    // including a full 512-byte SRT_CMD_SID companion extension!
    std::array<std::byte, 48> cif {};
    write_u32_be(cif, 0U, 5U);
    write_u16_be(cif, 6U, 0x0005U);
    write_u32_be(cif, 8U, 100U);
    write_u32_be(cif, 12U, 1280U);
    write_u32_be(cif, 16U, 25600U);
    write_u32_be(cif, 20U, static_cast<std::uint32_t>(-1));
    write_u32_be(cif, 24U, 0x11112222U);
    write_u32_be(cif, 28U, 0x33334444U);

    std::array<std::byte, 12> hsreq_val {};
    write_u32_be(hsreq_val, 0U, 0x00010500U);
    write_u32_be(hsreq_val, 4U, 0x0000003fU);
    write_u16_be(hsreq_val, 8U, 120U);
    write_u16_be(hsreq_val, 10U, 120U);
    std::vector<std::byte> sid_val(512U, std::byte {0x41});
    std::vector<std::byte> companions = make_tlv(0x0001U, hsreq_val);
    const auto sid_tlv = make_tlv(0x0005U, sid_val);
    companions.insert(companions.end(), sid_tlv.begin(), sid_tlv.end());

    for (SuiteId suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        const std::size_t body_len =
            expected_flight_body_size(SliceMessageType::m1, suite);
        std::vector<std::byte> body(body_len);
        for (std::size_t i = 0U; i < body_len; ++i) {
            body[i] = static_cast<std::byte>((i * 37U + 11U) & 0xffU);
        }

        for (std::size_t mtu : {std::size_t {1400U}, std::size_t {1280U}}) {
            FragmentedFlightV2 frag {};
            REQUIRE_EQ(fragment_flight_v2(suite, SliceMessageType::m1, body,
                           cif, companions, 0x55556666U, 42U, mtu, 0U, frag),
                Error::none);
            REQUIRE(frag.datagrams.size() >= 3U);
            REQUIRE(frag.datagrams.size() <= max_slices);
            for (const auto& d : frag.datagrams) {
                REQUIRE(d.size() <= mtu);
            }

            // Reassemble in REVERSE order (final slice first, Slice 0 last)
            // while also mutating non-Slice-0 outer CIF fields (MTU/flow_window)
            // to verify §3.3 non-Slice-0 CIF ignore rule!
            FlightAssemblerV2 assembler;
            for (std::size_t r = frag.datagrams.size(); r-- > 0U;) {
                auto pkt = frag.datagrams[r];
                REQUIRE(pkt.size() >= 64U);
                if (r > 0U) {
                    write_u32_be(
                        pkt, 16U + 12U, 9999U); // bogus MTU on slice > 0
                    write_u32_be(pkt, 16U + 16U, 0xffffffffU); // bogus flow win
                }
                ParsedV2HandshakeDatagram parsed {};
                REQUIRE_EQ(
                    decode_v2_handshake_datagram(pkt, parsed), Error::none);
                const auto st = assembler.ingest(
                    parsed.slice_header, parsed.slice_body, parsed.hsv5_env);
                if (r == 0U) {
                    REQUIRE_EQ(st, FlightAssemblerV2::IngestResult::completed);
                } else {
                    REQUIRE_EQ(
                        st, FlightAssemblerV2::IngestResult::accepted_new);
                }
            }
            REQUIRE(assembler.complete());
            REQUIRE_EQ(
                std::vector<std::byte>(assembler.assembled_body().begin(),
                    assembler.assembled_body().end()),
                body);
            REQUIRE_EQ(std::vector<std::byte>(assembler.hsv5_env().begin(),
                           assembler.hsv5_env().end()),
                frag.hsv5_env);

            // Duplicate byte-identical Slice 0 -> duplicate; mutated Slice 0 -> abort_mismatch.
            ParsedV2HandshakeDatagram p0 {};
            REQUIRE_EQ(decode_v2_handshake_datagram(frag.datagrams[0], p0),
                Error::none);
            REQUIRE_EQ(
                assembler.ingest(p0.slice_header, p0.slice_body, p0.hsv5_env),
                FlightAssemblerV2::IngestResult::duplicate);

            auto bad_env = p0.hsv5_env;
            REQUIRE(bad_env.size() > 54U);
            bad_env.at(54U) ^= std::byte {0x01};
            REQUIRE_EQ(
                assembler.ingest(p0.slice_header, p0.slice_body, bad_env),
                FlightAssemblerV2::IngestResult::abort_mismatch);

            auto bad_body = p0.slice_body;
            REQUIRE(!bad_body.empty());
            bad_body.at(0U) ^= std::byte {0x01};
            REQUIRE_EQ(assembler.ingest(p0.slice_header, bad_body, p0.hsv5_env),
                FlightAssemblerV2::IngestResult::abort_mismatch);
        }
    }

    // Check negative framing rules on Suite 0x0002 (2446 B -> 2 trailing zero pad bytes).
    const std::size_t m1_len = expected_flight_body_size(
        SliceMessageType::m1, SuiteId::x25519_mlkem768_sha384);
    std::vector<std::byte> m1_body(m1_len, std::byte {0x5a});
    FragmentedFlightV2 frag {};
    REQUIRE_EQ(
        fragment_flight_v2(SuiteId::x25519_mlkem768_sha384,
            SliceMessageType::m1, m1_body, cif, make_tlv(0x0001U, hsreq_val),
            0x55556666U, 1U, 1400U, 0U, frag),
        Error::none);
    REQUIRE_EQ(frag.datagrams.size(), 2U);

    // Non-zero trailing pad byte on final slice MUST fail closed.
    auto bad_pad = frag.datagrams.back();
    REQUIRE(!bad_pad.empty());
    bad_pad.at(bad_pad.size() - 1U) = std::byte {0x01};
    ParsedV2HandshakeDatagram parsed {};
    REQUIRE_EQ(decode_v2_handshake_datagram(bad_pad, parsed),
        Error::invalid_handshake_size);

    // Non-zero ack_bitmap on M1 MUST fail closed.
    auto bad_ack = frag.datagrams[0];
    // Locate 0x7f1a payload: 16 hdr + 48 cif + 16 hsreq_tlv + 4 tlv_hdr = 84; ack_bitmap at +12 = 96.
    bad_ack.at(96U) = std::byte {0x01};
    REQUIRE_EQ(decode_v2_handshake_datagram(bad_ack, parsed),
        Error::invalid_extension);

    // Downgrade refusal: CONCLUSION lacking 0x7f1a -> authentication_failure.
    std::vector<std::byte> no_v2(16U + 48U + 16U, std::byte {0});
    write_u32_be(no_v2, 0U, 0x80000000U);
    std::copy_n(cif.begin(), 48U, no_v2.begin() + 16);
    const auto hsreq_only = make_tlv(0x0001U, hsreq_val);
    std::copy(hsreq_only.begin(), hsreq_only.end(), no_v2.begin() + 64);
    REQUIRE_EQ(decode_v2_handshake_datagram(no_v2, parsed),
        Error::authentication_failure);

    // Forbidden legacy extension (0x7f16 PEERAUTH v1) alongside 0x7f1a -> invalid_extension.
    auto with_legacy = frag.datagrams[0];
    std::array<std::byte, 4> dummy4 {};
    const auto v1_tlv = make_tlv(0x7f16U, dummy4);
    with_legacy.insert(with_legacy.end(), v1_tlv.begin(), v1_tlv.end());
    REQUIRE_EQ(decode_v2_handshake_datagram(with_legacy, parsed),
        Error::invalid_extension);

    // Companion TLV on slice_idx > 0 -> invalid_extension.
    auto slice1_with_comp = frag.datagrams[1];
    slice1_with_comp.insert(
        slice1_with_comp.end(), hsreq_only.begin(), hsreq_only.end());
    REQUIRE_EQ(decode_v2_handshake_datagram(slice1_with_comp, parsed),
        Error::invalid_extension);

    // Overlapping slice offsets -> abort_mismatch.
    FlightAssemblerV2 ov_asm;
    ParsedV2HandshakeDatagram p0 {}, p1 {};
    REQUIRE_EQ(
        decode_v2_handshake_datagram(frag.datagrams[0], p0), Error::none);
    REQUIRE_EQ(
        decode_v2_handshake_datagram(frag.datagrams[1], p1), Error::none);
    REQUIRE_EQ(ov_asm.ingest(p0.slice_header, p0.slice_body, p0.hsv5_env),
        FlightAssemblerV2::IngestResult::accepted_new);
    auto ov_hdr = p1.slice_header;
    ov_hdr.slice_offset = static_cast<std::uint16_t>(p0.slice_body.size() - 4U);
    REQUIRE_EQ(ov_asm.ingest(ov_hdr, p1.slice_body),
        FlightAssemblerV2::IngestResult::abort_mismatch);
}

TEST(peerauth_v2_handshake_full_duplex_cat3_and_cat5_and_data_plane)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();

    for (SuiteId suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        for (bool use_psk : {false, true}) {
            const auto pair = make_peer_pair(provider, suite);
            const std::uint32_t flags = mode_flag_peerauth_required
                | mode_flag_acp1_required | mode_flag_caller_tx_data
                | mode_flag_listener_tx_data
                | (use_psk ? 0U : mode_flag_psk_empty);
            std::vector<std::byte> psk;
            if (use_psk) {
                psk.assign(32U, std::byte {0xa5});
            }

            PeerAuthenticationV2Handshake caller(provider);
            PeerAuthenticationV2Handshake listener(provider);
            REQUIRE_EQ(
                caller.configure(make_caller_cfg(pair, suite, flags, psk)),
                Error::none);
            REQUIRE_EQ(
                listener.configure(make_listener_cfg(pair, suite, flags, psk)),
                Error::none);

            auto start_res = caller.start_caller(t0);
            REQUIRE_EQ(start_res.error, Error::none);
            REQUIRE(!start_res.outgoing.empty());
            REQUIRE_EQ(
                caller.state(), PeerAuthenticationV2Handshake::State::proofs);

            // Pump M1 -> M2 -> M3 + Caller KMREQ_V2(1), then verify D8-M-3
            // publication gate under BOTH arrival orders!
            pump_packets(
                caller, listener, std::move(start_res.outgoing), {}, t0);

            REQUIRE(caller.connected());
            REQUIRE(listener.connected());

            auto c_sess = caller.release_session();
            auto l_sess = listener.release_session();
            REQUIRE(c_sess != nullptr);
            REQUIRE(l_sess != nullptr);
            // Second release_session() is idempotent nullptr.
            REQUIRE(caller.release_session() == nullptr);
            REQUIRE(listener.release_session() == nullptr);

            // Exporter equality across both endpoints (with & without context).
            std::array<std::byte, 32> c_exp0 {}, l_exp0 {}, c_exp1 {},
                l_exp1 {};
            const std::array<std::byte, 4> ctx_bytes {
                std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
            REQUIRE_EQ(
                c_sess->export_keying_material("app-key", false, {}, c_exp0),
                Error::none);
            REQUIRE_EQ(
                l_sess->export_keying_material("app-key", false, {}, l_exp0),
                Error::none);
            REQUIRE_EQ(c_exp0, l_exp0);

            REQUIRE_EQ(c_sess->export_keying_material(
                           "app-key", true, ctx_bytes, c_exp1),
                Error::none);
            REQUIRE_EQ(l_sess->export_keying_material(
                           "app-key", true, ctx_bytes, l_exp1),
                Error::none);
            REQUIRE_EQ(c_exp1, l_exp1);
            REQUIRE(!constant_time_equal(c_exp0, c_exp1));

            // Bidirectional AES-256-GCM data plane check (C->L and L->C).
            const std::array<std::byte, 12> payload {std::byte {'h'},
                std::byte {'e'}, std::byte {'l'}, std::byte {'l'},
                std::byte {'o'}, std::byte {'-'}, std::byte {'p'},
                std::byte {'q'}, std::byte {'-'}, std::byte {'s'},
                std::byte {'r'}, std::byte {'t'}};
            const auto c2l_hdr = make_data_hdr(
                10U, 0x01U, false, 1U, 1000U, l_sess->local_socket_id());
            std::vector<std::byte> ct, pt;
            std::array<std::byte, 16> tag {};
            REQUIRE_EQ(
                c_sess->seal_data(c2l_hdr, payload, ct, tag), Error::none);
            REQUIRE(l_sess->open_data(1000U, c2l_hdr, ct, tag, pt));
            REQUIRE_EQ(
                pt, std::vector<std::byte>(payload.begin(), payload.end()));
            // Retransmission with R=1 decrypts identically under cached ciphertext!
            auto c2l_rexmit = c2l_hdr;
            c2l_rexmit[4] |= std::byte {0x04};
            REQUIRE(l_sess->open_data(1010U, c2l_rexmit, ct, tag, pt));
            REQUIRE_EQ(
                pt, std::vector<std::byte>(payload.begin(), payload.end()));

            // L -> C direction.
            const auto l2c_hdr = make_data_hdr(
                20U, 0x01U, false, 2U, 2000U, c_sess->local_socket_id());
            REQUIRE_EQ(
                l_sess->seal_data(l2c_hdr, payload, ct, tag), Error::none);
            REQUIRE(c_sess->open_data(2000U, l2c_hdr, ct, tag, pt));
            REQUIRE_EQ(
                pt, std::vector<std::byte>(payload.begin(), payload.end()));

            // ACP1 v2 control channel round-trip.
            std::array<std::byte, 20> inner_ctrl {};
            write_u32_be(inner_ctrl, 0U, 0x80020000U); // ACK
            write_u32_be(inner_ctrl, 8U, 555U);
            write_u32_be(inner_ctrl, 12U, l_sess->local_socket_id());
            std::vector<std::byte> wrapped;
            REQUIRE_EQ(c_sess->seal_control(inner_ctrl, wrapped), Error::none);
            std::span<const std::byte> opened {};
            REQUIRE_EQ(l_sess->open_control(wrapped, opened), Error::none);
            REQUIRE_EQ(opened.size(), inner_ctrl.size());
            REQUIRE(constant_time_equal(opened, inner_ctrl));
        }
    }
}

TEST(peerauth_v2_handshake_unidirectional_ingest_and_playout_modes)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();

    // 1. Caller->Listener ingest only (0x10): Listener emits NO KMREQ_V2.
    {
        const auto pair =
            make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
        const std::uint32_t flags = mode_flag_peerauth_required
            | mode_flag_acp1_required | mode_flag_psk_empty
            | mode_flag_caller_tx_data;

        PeerAuthenticationV2Handshake caller(provider);
        PeerAuthenticationV2Handshake listener(provider);
        REQUIRE_EQ(caller.configure(make_caller_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags)),
            Error::none);
        REQUIRE_EQ(listener.configure(make_listener_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags)),
            Error::none);

        auto s = caller.start_caller(t0);
        REQUIRE_EQ(s.error, Error::none);
        pump_packets(caller, listener, std::move(s.outgoing), {}, t0);
        REQUIRE(caller.connected());
        REQUIRE(listener.connected());

        // Injecting an unauthorized L->C KMREQ_V2 MUST abort Caller!
        auto l_sess = listener.session();
        REQUIRE(l_sess != nullptr);
        std::array<std::byte, haicrypt_km_msg_size> dummy_km {};
        std::array<std::byte, kmreq_v2_cif_size> km_cif {};
        REQUIRE_EQ(
            encode_kmreq_v2_cif(provider, l_sess->operational_keys().k_session,
                sender_role_listener, caller.local_socket_id(), 1ULL, dummy_km,
                km_cif),
            Error::none);
        std::array<std::byte, 16U + kmreq_v2_cif_size> inner {};
        write_u32_be(inner, 0U,
            0x80000000U | (0x7fffU << 16U) | kmreq_v2_control_subtype);
        write_u32_be(inner, 8U, 999U);
        write_u32_be(inner, 12U, caller.local_socket_id());
        std::copy(km_cif.begin(), km_cif.end(), inner.begin() + 16);
        std::vector<std::byte> wrapped;
        REQUIRE_EQ(l_sess->seal_control(inner, wrapped), Error::none);
        auto bad_res =
            caller.receive(wrapped, t0 + std::chrono::milliseconds(50));
        REQUIRE(bad_res.failed);
        REQUIRE_EQ(bad_res.error, Error::authentication_failure);
    }

    // 2. Listener->Caller playout only (0x20): Caller emits NO KMREQ_V2;
    //    Listener drives KMREQ_V2(1) independently.
    {
        const auto pair =
            make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
        const std::uint32_t flags = mode_flag_peerauth_required
            | mode_flag_acp1_required | mode_flag_psk_empty
            | mode_flag_listener_tx_data;

        PeerAuthenticationV2Handshake caller(provider);
        PeerAuthenticationV2Handshake listener(provider);
        REQUIRE_EQ(caller.configure(make_caller_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags)),
            Error::none);
        REQUIRE_EQ(listener.configure(make_listener_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags)),
            Error::none);

        auto s = caller.start_caller(t0);
        REQUIRE_EQ(s.error, Error::none);
        pump_packets(caller, listener, std::move(s.outgoing), {}, t0);
        REQUIRE(caller.connected());
        REQUIRE(listener.connected());

        // Injecting an unauthorized C->L KMREQ_V2 MUST abort Listener!
        auto c_sess = caller.session();
        REQUIRE(c_sess != nullptr);
        std::array<std::byte, haicrypt_km_msg_size> dummy_km {};
        std::array<std::byte, kmreq_v2_cif_size> km_cif {};
        REQUIRE_EQ(encode_kmreq_v2_cif(provider,
                       c_sess->operational_keys().k_session, sender_role_caller,
                       listener.local_socket_id(), 1ULL, dummy_km, km_cif),
            Error::none);
        std::array<std::byte, 16U + kmreq_v2_cif_size> inner {};
        write_u32_be(inner, 0U,
            0x80000000U | (0x7fffU << 16U) | kmreq_v2_control_subtype);
        write_u32_be(inner, 8U, 999U);
        write_u32_be(inner, 12U, listener.local_socket_id());
        std::copy(km_cif.begin(), km_cif.end(), inner.begin() + 16);
        std::vector<std::byte> wrapped;
        REQUIRE_EQ(c_sess->seal_control(inner, wrapped), Error::none);
        auto bad_res =
            listener.receive(wrapped, t0 + std::chrono::milliseconds(50));
        REQUIRE(bad_res.failed);
        REQUIRE_EQ(bad_res.error, Error::authentication_failure);
    }
}

TEST(peerauth_v2_handshake_group_backup_with_and_without_coord_and_continuity)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();

    // Rendezvous MUST fail closed with Error::unsupported (§1.5).
    {
        const auto pair =
            make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
        auto cfg = make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384,
            mode_flag_peerauth_required | mode_flag_acp1_required
                | mode_flag_psk_empty | mode_flag_caller_tx_data);
        cfg.rendezvous = true;
        PeerAuthenticationV2Handshake hs(provider);
        REQUIRE_EQ(hs.configure(cfg), Error::unsupported);

        // flow_window == 0 or >= 2^30 MUST fail closed.
        cfg.rendezvous = false;
        cfg.flow_window_size = 0U;
        REQUIRE_EQ(hs.configure(cfg), Error::invalid_handshake_value);
        cfg.flow_window_size = maximum_flow_window_exclusive;
        REQUIRE_EQ(hs.configure(cfg), Error::invalid_handshake_value);
    }

    // Group Backup handshake with and without 0x7f17 coord TLV.
    for (bool with_coord : {false, true}) {
        const auto pair =
            make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
        const std::uint32_t flags = mode_flag_peerauth_required
            | mode_flag_acp1_required | mode_flag_psk_empty
            | mode_flag_group_profile | mode_flag_caller_tx_data
            | mode_flag_listener_tx_data;

        auto c_cfg =
            make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags);
        auto l_cfg =
            make_listener_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags);
        c_cfg.extra_companion_exts = make_group_tlv(0x01020304U, 2U, 0U, 100U);
        if (with_coord) {
            std::array<std::byte, 16> coord {};
            for (std::size_t i = 0U; i < coord.size(); ++i) {
                coord[i] = static_cast<std::byte>(0xc0U + i);
            }
            const auto coord_tlv = make_tlv(0x7f17U, coord);
            c_cfg.extra_companion_exts.insert(c_cfg.extra_companion_exts.end(),
                coord_tlv.begin(), coord_tlv.end());
        }
        l_cfg.extra_companion_exts = make_group_tlv(0x05060708U, 2U, 0U, 100U);
        l_cfg.expected_group_peer_key_id = pair.caller_pin.key_id;

        PeerAuthenticationV2Handshake caller(provider);
        PeerAuthenticationV2Handshake listener(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);
        REQUIRE_EQ(listener.configure(l_cfg), Error::none);

        auto s = caller.start_caller(t0);
        REQUIRE_EQ(s.error, Error::none);
        pump_packets(caller, listener, std::move(s.outgoing), {}, t0);
        REQUIRE(caller.connected());
        REQUIRE(listener.connected());

        // Same-principal group continuity: a DIFFERENT pinned caller key MUST be
        // rejected before any asymmetric work when expected_group_peer_key_id is set!
        std::shared_ptr<const PeerCredentialsV2> other_caller_creds;
        REQUIRE_EQ(MemoryPeerCredentialsV2::generate(provider,
                       SuiteId::x25519_mlkem768_sha384, other_caller_creds),
            Error::none);
        TrustedPinV2 other_pin {};
        REQUIRE_EQ(
            TrustedPinV2::create(provider, SuiteId::x25519_mlkem768_sha384,
                other_caller_creds->static_public_key_t(),
                other_caller_creds->static_encapsulation_key_pq(), other_pin),
            Error::none);
        l_cfg.trusted_pins.push_back(other_pin);

        auto other_c_cfg = c_cfg;
        other_c_cfg.local_credentials = other_caller_creds;
        PeerAuthenticationV2Handshake other_caller(provider);
        REQUIRE_EQ(other_caller.configure(other_c_cfg), Error::none);
        auto os = other_caller.start_caller(t0);
        REQUIRE_EQ(os.error, Error::none);

        PeerAuthenticationV2Handshake listener2(provider);
        REQUIRE_EQ(listener2.configure(l_cfg), Error::none);
        auto l2_res = listener2.start_listener(os.outgoing[0], 0x20009999U, t0);
        REQUIRE_EQ(l2_res.error, Error::authentication_failure);
        REQUIRE_EQ(
            listener2.state(), PeerAuthenticationV2Handshake::State::fresh);
    }
}

TEST(peerauth_v2_handshake_loss_reordering_retries_and_idempotency)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();
    const auto pair = make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
    const std::uint32_t flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_psk_empty
        | mode_flag_caller_tx_data | mode_flag_listener_tx_data;

    PeerAuthenticationV2Handshake caller(provider);
    PeerAuthenticationV2Handshake listener(provider);
    REQUIRE_EQ(caller.configure(make_caller_cfg(
                   pair, SuiteId::x25519_mlkem768_sha384, flags)),
        Error::none);
    REQUIRE_EQ(listener.configure(make_listener_cfg(
                   pair, SuiteId::x25519_mlkem768_sha384, flags)),
        Error::none);

    auto m1 = caller.start_caller(t0);
    REQUIRE_EQ(m1.outgoing.size(), 2U);

    // 1. Drop M1 Slice 1: deliver only Slice 0 -> Listener emits SLICE_ACK(0x01)
    //    -> Caller selectively retransmits ONLY Slice 1!
    auto l0 = listener.start_listener(m1.outgoing[0], 0x20002001U, t0);
    REQUIRE_EQ(l0.error, Error::none);
    REQUIRE_EQ(listener.state(),
        PeerAuthenticationV2Handshake::State::reassembling_m1);
    REQUIRE_EQ(l0.outgoing.size(), 1U); // SLICE_ACK

    auto c_ack =
        caller.receive(l0.outgoing[0], t0 + std::chrono::milliseconds(10));
    REQUIRE_EQ(c_ack.outgoing.size(), 1U); // ONLY unacked Slice 1!
    REQUIRE(c_ack.made_progress);

    // Deliver Slice 1 -> Listener completes M1 and emits M2 (2 slices).
    auto l_m2 =
        listener.receive(c_ack.outgoing[0], t0 + std::chrono::milliseconds(20));
    REQUIRE_EQ(listener.state(), PeerAuthenticationV2Handshake::State::proofs);
    REQUIRE_EQ(l_m2.outgoing.size(), 2U);

    // 2. Drop M2 Slice 1: deliver only M2 Slice 0 -> Caller sends SLICE_ACK(2, 0x01)
    //    -> Listener selectively retransmits ONLY M2 Slice 1!
    auto c_m2_0 =
        caller.receive(l_m2.outgoing[0], t0 + std::chrono::milliseconds(30));
    REQUIRE_EQ(caller.state(), PeerAuthenticationV2Handshake::State::proofs);
    REQUIRE_EQ(c_m2_0.outgoing.size(), 1U); // SLICE_ACK for M2

    auto l_re_m2 = listener.receive(
        c_m2_0.outgoing[0], t0 + std::chrono::milliseconds(40));
    REQUIRE_EQ(l_re_m2.outgoing.size(), 1U); // ONLY M2 Slice 1!
    REQUIRE(l_re_m2.made_progress);

    // Deliver M2 Slice 1 -> Caller enters Keys and emits [M3, KMREQ_V2(1)].
    auto c_keys =
        caller.receive(l_re_m2.outgoing[0], t0 + std::chrono::milliseconds(50));
    REQUIRE_EQ(caller.state(), PeerAuthenticationV2Handshake::State::keys);
    REQUIRE_EQ(c_keys.outgoing.size(), 2U);
    const auto m3_pkt = c_keys.outgoing[0];
    const auto caller_kmreq_1 = c_keys.outgoing[1];

    // 3. UDP Reordering (RV-L-4): deliver Caller's 0x7f05 KMREQ_V2(1) to Listener
    //    BEFORE M3 -> silently dropped WITHOUT incrementing malformed_m3_count!
    auto l_early_acp1 =
        listener.receive(caller_kmreq_1, t0 + std::chrono::milliseconds(55));
    REQUIRE(!l_early_acp1.failed);
    REQUIRE_EQ(listener.malformed_m3_count(), 0U);
    REQUIRE_EQ(listener.state(), PeerAuthenticationV2Handshake::State::proofs);

    // Deliver M3 -> Listener enters Keys and emits Listener's KMREQ_V2(1).
    auto l_keys = listener.receive(m3_pkt, t0 + std::chrono::milliseconds(60));
    REQUIRE_EQ(listener.state(), PeerAuthenticationV2Handshake::State::keys);
    REQUIRE_EQ(l_keys.outgoing.size(), 1U); // Listener KMREQ_V2(1)

    // 4. Drop Listener's initial KMREQ_V2(1) AND verify early DATA in Keys is dropped!
    std::vector<std::byte> early_data(32U, std::byte {0});
    write_u32_be(early_data, 0U, 0x00000001U); // F=0 DATA
    auto c_early_data =
        caller.receive(early_data, t0 + std::chrono::milliseconds(65));
    REQUIRE(!c_early_data.failed);
    REQUIRE_EQ(caller.state(), PeerAuthenticationV2Handshake::State::keys);

    // 5. Listener's independent KMREQ_V2 retry timer fires at +165ms (without
    //    any duplicate M3!) and Caller's retry timer emits fresh-ctrl_seq KMREQ_V2(1).
    const TimePoint t_retry = t0 + std::chrono::milliseconds(320);
    auto l_tick = listener.tick(t_retry);
    REQUIRE_EQ(l_tick.outgoing.size(), 1U); // Listener retried KMREQ_V2(1)
    auto c_tick = caller.tick(t_retry);
    REQUIRE_EQ(c_tick.outgoing.size(), 2U); // [M3, fresh-ctrl_seq KMREQ_V2(1)]

    // Verify D8-M-3 single publication gate: Caller receiving Listener's KMREQ_V2(1)
    // alone MUST NOT publish Connected until Listener's KMRSP_V2(1, 0) also arrives!
    auto c_got_l_km = caller.receive(l_tick.outgoing[0], t_retry);
    REQUIRE(!c_got_l_km.connected);
    REQUIRE_EQ(caller.state(), PeerAuthenticationV2Handshake::State::keys);
    REQUIRE_EQ(c_got_l_km.outgoing.size(), 1U); // Caller's KMRSP_V2(1, 0)
    REQUIRE(caller.session() == nullptr);

    // A fresh control sequence must elicit another response without
    // extending the lifetime of a setup waiting for its own KMRSP.
    const auto t_finish = t_retry + std::chrono::milliseconds(110);
    auto retry_again = listener.tick(t_finish);
    REQUIRE_EQ(retry_again.outgoing.size(), 1U);
    auto repeated = caller.receive(retry_again.outgoing.front(), t_finish);
    REQUIRE(!repeated.failed && !repeated.connected && !repeated.made_progress);
    REQUIRE_EQ(repeated.outgoing.size(), 1U);
    REQUIRE_EQ(caller.last_progress(), t_retry);

    // Deliver Caller's KMRSP_V2(1, 0) to Listener (Listener still awaits Caller KMREQ_V2(1)).
    auto l_got_c_rsp = listener.receive(c_got_l_km.outgoing[0], t_finish);
    REQUIRE(!l_got_c_rsp.connected);
    REQUIRE_EQ(listener.state(), PeerAuthenticationV2Handshake::State::keys);

    // Now deliver Caller's retried KMREQ_V2(1) to Listener -> Listener publishes Connected!
    auto l_got_c_km = listener.receive(c_tick.outgoing[1], t_finish);
    REQUIRE(l_got_c_km.connected);
    REQUIRE_EQ(
        listener.state(), PeerAuthenticationV2Handshake::State::connected);
    REQUIRE_EQ(l_got_c_km.outgoing.size(), 1U); // Listener's KMRSP_V2(1, 0)

    // Deliver Listener's KMRSP_V2(1, 0) to Caller -> Caller publishes Connected!
    auto c_done =
        caller.receive(l_got_c_rsp.outgoing.empty() ? l_got_c_km.outgoing[0]
                                                    : l_got_c_rsp.outgoing[0],
            t_finish);
    REQUIRE(c_done.connected);
    REQUIRE_EQ(caller.state(), PeerAuthenticationV2Handshake::State::connected);

    // 6. Post-Connected idempotency: duplicate M3 is a no-op; byte-identical
    //    KMREQ_V2(1) under a fresh ctrl_seq re-emits KMRSP_V2(1, 0) with fresh
    //    tx_ctrl_seq and zero key reset!
    const std::uint64_t l_tx_before = listener.session()->acp1().tx_ctrl_seq();
    auto dup_m3 =
        listener.receive(m3_pkt, t_finish + std::chrono::milliseconds(10));
    REQUIRE(!dup_m3.failed);
    REQUIRE_EQ(
        listener.state(), PeerAuthenticationV2Handshake::State::connected);

    // Craft a fresh-ctrl_seq byte-identical KMREQ_V2(1) from Caller's inner payload.
    std::span<const std::byte> inner_c_km {};
    // Extract inner KMREQ_V2 from c_tick.outgoing[1] (offset 28 .. size-32).
    const auto inner_len = c_tick.outgoing[1].size() - acp1_v2_overhead;
    inner_c_km = std::span<const std::byte>(
        c_tick.outgoing[1].data() + acp1_v2_inner_offset, inner_len);
    std::vector<std::byte> rewrapped_km;
    REQUIRE_EQ(
        caller.session()->seal_control(inner_c_km, rewrapped_km), Error::none);
    auto dup_km = listener.receive(
        rewrapped_km, t_finish + std::chrono::milliseconds(20));
    REQUIRE(!dup_km.failed);
    REQUIRE(!dup_km.made_progress);
    REQUIRE_EQ(listener.last_progress(), t_finish);
    REQUIRE_EQ(dup_km.outgoing.size(), 1U);
    REQUIRE(listener.session()->acp1().tx_ctrl_seq() > l_tx_before);
}

TEST(peerauth_v2_pool_recovers_lost_final_kmrsp)
{
    auto& provider = default_crypto_provider();
    const auto suite = SuiteId::x25519_mlkem768_sha384;
    const auto pair = make_peer_pair(provider, suite);
    const auto flags = mode_flag_peerauth_required | mode_flag_acp1_required
        | mode_flag_psk_empty | mode_flag_caller_tx_data;
    const PeerEndpointKey ep {
        NormalizedPeerAddress::from_ipv4({127, 0, 0, 1}), 9000U};
    SetupPoolConfigV2 cfg {};
    cfg.listener_template = make_listener_cfg(pair, suite, flags);
    SetupContextPoolV2 pool(provider);
    REQUIRE_EQ(pool.configure(cfg), Error::none);
    PeerAuthenticationV2Handshake caller(provider);
    REQUIRE_EQ(
        caller.configure(make_caller_cfg(pair, suite, flags)), Error::none);

    const auto t0 = SteadyClock::now();
    auto m1 = caller.start_caller(t0);
    auto ack = pool.dispatch(ep, m1.outgoing.at(0), t0);
    auto more = caller.receive(ack.outgoing.at(0), t0);
    auto m2 = pool.dispatch(ep, more.outgoing.at(0), t0);
    auto ack2 = caller.receive(m2.outgoing.at(0), t0);
    auto more2 = pool.dispatch(ep, ack2.outgoing.at(0), t0);
    auto keys = caller.receive(more2.outgoing.at(0), t0);
    REQUIRE_EQ(keys.outgoing.size(), 2U);
    auto m3 = pool.dispatch(ep, keys.outgoing.at(0), t0);
    REQUIRE(!m3.connected && m3.outgoing.empty());
    auto connected = pool.dispatch(ep, keys.outgoing.at(1), t0);
    REQUIRE(connected.connected && connected.session);
    REQUIRE_EQ(connected.outgoing.size(), 1U);
    REQUIRE_EQ(pool.active_count(), 0U);

    // Drop the only KMRSP. The caller retries after the listener released its slot.
    const auto t1 = t0 + std::chrono::milliseconds(150);
    auto retry = caller.tick(t1);
    REQUIRE_EQ(retry.outgoing.size(), 1U);
    const auto before = connected.session->acp1().tx_ctrl_seq();
    const PeerEndpointKey other {ep.raw_address, 9001U};
    REQUIRE(pool.dispatch(other, retry.outgoing.front(), t1).dropped_zero_work);
    auto recovered = pool.dispatch(ep, retry.outgoing.front(), t1);
    REQUIRE(!recovered.connected && !recovered.session);
    REQUIRE_EQ(recovered.outgoing.size(), 1U);
    REQUIRE_EQ(connected.session->acp1().tx_ctrl_seq(), before + 1U);
    REQUIRE_EQ(pool.active_count(), 0U);

    // Hold one more fresh retry in transit until the route has expired.
    const auto t2 = t0 + std::chrono::milliseconds(300);
    auto late = caller.tick(t2);
    REQUIRE(!late.outgoing.empty());
    REQUIRE(caller.receive(recovered.outgoing.front(), t2).connected);
    REQUIRE(
        pool.dispatch(ep, late.outgoing.back(), t0 + std::chrono::seconds(6))
            .dropped_zero_work);
    std::weak_ptr<PeerAuthenticationV2Session> observed = connected.session;
    connected.session.reset();
    REQUIRE(observed.expired());
}

TEST(peerauth_v2_handshake_adversarial_defenses_and_no_psk_oracle)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();
    const auto pair = make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
    const std::uint32_t flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_caller_tx_data
        | mode_flag_listener_tx_data; // PSK_EMPTY == 0
    const std::vector<std::byte> good_psk(32U, std::byte {0x77});
    const std::vector<std::byte> wrong_psk(32U, std::byte {0x88});

    // 1. Tampered M2_confirm MUST abort Caller BEFORE invoking static_sk_C
    //    (verified via call counter on CallbackPeerCredentialsV2 -> 0 calls!).
    {
        CountingCallbackCtx cb_ctx {pair.caller_creds, 0U, false};
        std::shared_ptr<const PeerCredentialsV2> cb_caller_creds;
        REQUIRE_EQ(CallbackPeerCredentialsV2::create(provider,
                       SuiteId::x25519_mlkem768_sha384,
                       pair.caller_creds->static_public_key_t(),
                       pair.caller_creds->static_encapsulation_key_pq(),
                       &counting_decaps_callback, &cb_ctx, cb_caller_creds),
            Error::none);

        auto c_cfg = make_caller_cfg(
            pair, SuiteId::x25519_mlkem768_sha384, flags, good_psk);
        c_cfg.local_credentials = cb_caller_creds;

        PeerAuthenticationV2Handshake caller(provider);
        PeerAuthenticationV2Handshake listener(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);
        REQUIRE_EQ(listener.configure(make_listener_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags, good_psk)),
            Error::none);

        auto m1 = caller.start_caller(t0);
        auto l0 = listener.start_listener(m1.outgoing[0], 0x20002001U, t0);
        auto l1 = listener.receive(m1.outgoing[1], t0);
        REQUIRE_EQ(l1.outgoing.size(), 2U);

        // Corrupt the last byte of M2_confirm inside M2 Slice 1 (before the 2 zero pad bytes).
        auto bad_m2_s1 = l1.outgoing[1];
        bad_m2_s1[bad_m2_s1.size() - 3U] ^= std::byte {0x01};
        auto c0 = caller.receive(l1.outgoing[0], t0);
        REQUIRE(!c0.failed);
        auto c1 = caller.receive(bad_m2_s1, t0);
        REQUIRE(c1.failed);
        REQUIRE_EQ(c1.error, Error::authentication_failure);
        REQUIRE_EQ(cb_ctx.calls, 0U); // Static key NEVER touched!
    }

    // 2. Wrong PSK -> Listener aborts immediately on 1st valid-framed M3.
    {
        PeerAuthenticationV2Handshake caller(provider);
        PeerAuthenticationV2Handshake listener(provider);
        REQUIRE_EQ(caller.configure(make_caller_cfg(pair,
                       SuiteId::x25519_mlkem768_sha384, flags, wrong_psk)),
            Error::none);
        REQUIRE_EQ(listener.configure(make_listener_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags, good_psk)),
            Error::none);

        auto m1 = caller.start_caller(t0);
        (void)listener.start_listener(m1.outgoing[0], 0x20002001U, t0);
        auto m2 = listener.receive(m1.outgoing[1], t0);
        (void)caller.receive(m2.outgoing[0], t0);
        auto m3 = caller.receive(m2.outgoing[1], t0);
        REQUIRE_EQ(caller.state(), PeerAuthenticationV2Handshake::State::keys);
        auto l_m3 = listener.receive(m3.outgoing[0], t0);
        REQUIRE(l_m3.failed);
        REQUIRE_EQ(l_m3.error, Error::authentication_failure);
    }

    // 3. Off-path unauthenticated rejection tolerance (4 tolerated, 5th fails).
    {
        PeerAuthenticationV2Handshake caller(provider);
        REQUIRE_EQ(caller.configure(make_caller_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags, good_psk)),
            Error::none);
        auto m1 = caller.start_caller(t0);
        REQUIRE_EQ(m1.error, Error::none);
        const auto rej =
            make_unauth_rejection(caller.local_socket_id(), 0x99aabbccU, 1011);
        for (std::size_t i = 0U; i < 4U; ++i) {
            auto r = caller.receive(rej, t0);
            REQUIRE(!r.failed);
            REQUIRE_EQ(caller.unverified_rejection_count(), i + 1U);
        }
        auto r5 = caller.receive(rej, t0);
        REQUIRE(r5.failed);
        REQUIRE_EQ(r5.error, Error::invalid_handshake_value);
        REQUIRE_EQ(r5.rejection_reason, 1011);
    }

    // 4. Malformed M3 framing tolerated 4 times on Listener, 5th aborts;
    //    and 3.0x pre-auth UDP payload amplification cap enforced on replays!
    {
        PeerAuthenticationV2Handshake caller(provider);
        PeerAuthenticationV2Handshake listener(provider);
        REQUIRE_EQ(caller.configure(make_caller_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags, good_psk)),
            Error::none);
        REQUIRE_EQ(listener.configure(make_listener_cfg(
                       pair, SuiteId::x25519_mlkem768_sha384, flags, good_psk)),
            Error::none);
        auto m1 = caller.start_caller(t0);
        (void)listener.start_listener(m1.outgoing[0], 0x20002001U, t0);
        auto m2 = listener.receive(m1.outgoing[1], t0);
        REQUIRE_EQ(m2.outgoing.size(), 2U);

        // Enforce 3.0x amplification ceiling on repeated tiny SLICE_ACK replays.
        std::array<std::byte, 48> dummy_cif {};
        write_u32_be(dummy_cif, 0U, 5U);
        write_u32_be(dummy_cif, 20U, static_cast<std::uint32_t>(-1));
        write_u32_be(dummy_cif, 24U, caller.local_socket_id());
        write_u32_be(dummy_cif, 28U, 0x99aabbccU);
        std::vector<std::byte> ack0;
        REQUIRE_EQ(
            encode_slice_ack_datagram(SuiteId::x25519_mlkem768_sha384, 2U,
                0x00U, dummy_cif, listener.local_socket_id(), 1U, ack0),
            Error::none);
        bool budget_blocked = false;
        for (int i = 0; i < 10; ++i) {
            auto r = listener.receive(ack0, t0);
            REQUIRE(listener.pre_auth_budget().bytes_sent()
                <= 3ULL * listener.pre_auth_budget().bytes_received());
            if (r.outgoing.size() < 2U) {
                budget_blocked = true;
            }
        }
        REQUIRE(budget_blocked);

        // 4 malformed M3 packets tolerated; 5th aborts.
        std::vector<std::byte> bad_m3(64U, std::byte {0});
        write_u32_be(bad_m3, 0U, 0x80000000U);
        write_u32_be(bad_m3, 12U, listener.local_socket_id());
        for (std::size_t i = 0U; i < 4U; ++i) {
            auto r = listener.receive(bad_m3, t0);
            REQUIRE(!r.failed);
            REQUIRE_EQ(listener.malformed_m3_count(), i + 1U);
        }
        auto r5 = listener.receive(bad_m3, t0);
        REQUIRE(r5.failed);
    }
}

TEST(peerauth_v2_setup_context_pool_quotas_eviction_and_loopback)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();
    const auto pair = make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
    const std::uint32_t flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_psk_empty
        | mode_flag_caller_tx_data | mode_flag_listener_tx_data;

    // 1. Dual-role self-reflection loopback blocked via ActiveOutboundNonceRegistry
    //    even when allow_self_key == true!
    {
        ActiveOutboundNonceRegistry node_nonces;
        TrustedPinV2 self_pin {};
        REQUIRE_EQ(
            TrustedPinV2::create(provider, SuiteId::x25519_mlkem768_sha384,
                pair.caller_creds->static_public_key_t(),
                pair.caller_creds->static_encapsulation_key_pq(), self_pin),
            Error::none);

        HandshakeV2Config c_cfg =
            make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags, {},
                0x10000001U, 0x50000001U, 0x11111111U);
        c_cfg.allow_self_key = true;
        c_cfg.trusted_pins = {self_pin};
        c_cfg.outbound_nonce_registry = &node_nonces;

        SetupPoolConfigV2 pool_cfg {};
        pool_cfg.listener_template = make_listener_cfg(
            pair, SuiteId::x25519_mlkem768_sha384, flags, {}, 0x50000001U);
        pool_cfg.listener_template.local_credentials = pair.caller_creds;
        pool_cfg.listener_template.trusted_pins = {self_pin};
        pool_cfg.listener_template.allow_self_key = true;
        pool_cfg.listener_template.outbound_nonce_registry = &node_nonces;

        SetupContextPoolV2 pool(provider);
        REQUIRE_EQ(pool.configure(pool_cfg), Error::none);

        PeerAuthenticationV2Handshake caller(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);
        auto m1 = caller.start_caller(t0);
        REQUIRE_EQ(m1.error, Error::none);

        const PeerEndpointKey ep {
            NormalizedPeerAddress::from_ipv4({127, 0, 0, 1}), 9000U};
        auto d = pool.dispatch(ep, m1.outgoing[0], t0);
        REQUIRE(d.dropped_zero_work);
        REQUIRE_EQ(pool.active_count(), 0U);
    }

    // 2. Per-IP quota (with IPv4-mapped IPv6 normalization), RV-L-2 duplicate
    //    non-advancement of last_progress, 1s stale eviction, and 64-slot global cap!
    SetupPoolConfigV2 pool_cfg {};
    pool_cfg.listener_template = make_listener_cfg(
        pair, SuiteId::x25519_mlkem768_sha384, flags, {}, 0x50005001U);
    pool_cfg.max_concurrent = max_concurrent_setups;
    pool_cfg.max_per_ip = 2U;
    pool_cfg.ipv6_prefix_bits = 64U;
    pool_cfg.stale_eviction_age = std::chrono::milliseconds(1000);

    SetupContextPoolV2 pool(provider);
    REQUIRE_EQ(pool.configure(pool_cfg), Error::none);

    auto make_m1 = [&](std::uint32_t sock_id, std::uint32_t cookie) {
        PeerAuthenticationV2Handshake c(provider);
        REQUIRE_EQ(
            c.configure(make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384,
                flags, {}, sock_id, 0x50005001U, cookie)),
            Error::none);
        auto res = c.start_caller(t0);
        REQUIRE_EQ(res.error, Error::none);
        return res.outgoing;
    };

    const PeerEndpointKey ep_v4 {
        NormalizedPeerAddress::from_ipv4({192, 0, 2, 10}), 5000U};
    // IPv4-mapped IPv6 ::ffff:192.0.2.10 MUST normalize to the exact same /32!
    const std::array<std::uint8_t, 16> v4_mapped_bytes {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 10};
    const PeerEndpointKey ep_v4_mapped {
        NormalizedPeerAddress::from_ipv6(v4_mapped_bytes, 64U), 5001U};
    REQUIRE_EQ(ep_v4.raw_address, ep_v4_mapped.raw_address);

    // M1 slice_idx > 0 without existing context -> dropped zero-work (0 allocs).
    const auto m1_a = make_m1(0x10000001U, 0xaa000001U);
    auto d_orphan = pool.dispatch(ep_v4, m1_a[1], t0);
    REQUIRE(d_orphan.dropped_zero_work);
    REQUIRE_EQ(pool.active_count(), 0U);

    // Admit slot 1 (via IPv4) and slot 2 (via IPv4-mapped IPv6 -> same IP!).
    const auto m1_b = make_m1(0x10000002U, 0xaa000002U);
    const auto m1_c = make_m1(0x10000003U, 0xaa000003U);
    auto d1 = pool.dispatch(ep_v4, m1_a[0], t0);
    REQUIRE(d1.admitted_new);
    auto d2 = pool.dispatch(
        ep_v4_mapped, m1_b[0], t0 + std::chrono::milliseconds(100));
    REQUIRE(d2.admitted_new);
    REQUIRE_EQ(pool.active_count(), 2U);

    // RV-L-2: Duplicate M1 Slice 0 at +900ms MUST NOT advance last_progress!
    auto d1_dup =
        pool.dispatch(ep_v4, m1_a[0], t0 + std::chrono::milliseconds(900));
    REQUIRE(!d1_dup.admitted_new);
    REQUIRE(!d1_dup.dropped_zero_work);

    // 3rd connection from same IP at +950ms (< 1s since t0) -> dropped zero-work!
    auto d3_early =
        pool.dispatch(ep_v4, m1_c[0], t0 + std::chrono::milliseconds(950));
    REQUIRE(d3_early.dropped_zero_work);
    REQUIRE_EQ(pool.active_count(), 2U);

    // 3rd connection at +1000ms (>= 1s since t0 despite +900ms duplicate!) -> evicts slot 1!
    auto d3_evict =
        pool.dispatch(ep_v4, m1_c[0], t0 + std::chrono::milliseconds(1000));
    REQUIRE(d3_evict.admitted_new);
    REQUIRE(d3_evict.evicted_stale);
    REQUIRE_EQ(pool.active_count(), 2U);

    // Fill global 64-slot pool across distinct /64 IPv6 prefixes.
    const TimePoint t_fill = t0 + std::chrono::milliseconds(2000);
    // Clear previous 2 slots by setting fresh pool for clean 64-slot boundary test.
    SetupContextPoolV2 full_pool(provider);
    REQUIRE_EQ(full_pool.configure(pool_cfg), Error::none);
    for (std::uint32_t i = 0U; i < max_concurrent_setups; ++i) {
        std::array<std::uint8_t, 16> v6 {};
        v6[0] = 0x20U;
        v6[1] = 0x01U;
        v6[2] = 0x0dU;
        v6[3] = 0xb8U;
        v6[6] = static_cast<std::uint8_t>((i >> 8U) & 0xffU);
        v6[7] = static_cast<std::uint8_t>(i & 0xffU);
        v6[15] = 0x01U;
        const PeerEndpointKey ep {
            NormalizedPeerAddress::from_ipv6(v6, 64U), 6000U};
        const auto m1_i = make_m1(0x30000001U + i, 0xbb000001U + i);
        auto di = full_pool.dispatch(
            ep, m1_i[0], t_fill + std::chrono::milliseconds(i));
        REQUIRE(di.admitted_new);
    }
    REQUIRE_EQ(full_pool.active_count(), max_concurrent_setups);

    // 65th distinct source at +500ms (all 64 made progress < 1s ago) -> dropped zero-work!
    const PeerEndpointKey ep65 {
        NormalizedPeerAddress::from_ipv4({198, 51, 100, 65}), 7000U};
    const auto m1_65 = make_m1(0x40000065U, 0xcc000065U);
    auto d65_drop = full_pool.dispatch(
        ep65, m1_65[0], t_fill + std::chrono::milliseconds(500));
    REQUIRE(d65_drop.dropped_zero_work);
    REQUIRE_EQ(full_pool.active_count(), max_concurrent_setups);

    // 65th distinct source at +1000ms -> evicts globally oldest stale slot (slot 0)!
    auto d65_ok = full_pool.dispatch(
        ep65, m1_65[0], t_fill + std::chrono::milliseconds(1000));
    REQUIRE(d65_ok.admitted_new);
    REQUIRE(d65_ok.evicted_stale);
    REQUIRE_EQ(full_pool.active_count(), max_concurrent_setups);

    // End-to-end handshake through SetupContextPoolV2 completes cleanly and
    // removes the completed SetupContext from the pool!
    const PeerEndpointKey ep_full {
        NormalizedPeerAddress::from_ipv4({203, 0, 113, 7}), 8000U};
    PeerAuthenticationV2Handshake c_end(provider);
    REQUIRE_EQ(
        c_end.configure(make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384,
            flags, {}, 0x60000001U, 0x50005001U, 0xdd000001U)),
        Error::none);
    const TimePoint t_end = t_fill + std::chrono::milliseconds(2500);
    auto c_start = c_end.start_caller(t_end);
    std::vector<std::vector<std::byte>> to_pool = std::move(c_start.outgoing);
    std::shared_ptr<PeerAuthenticationV2Session> pool_session;
    for (int round = 0; round < 16 && !to_pool.empty(); ++round) {
        std::vector<std::vector<std::byte>> to_caller;
        for (const auto& pkt : to_pool) {
            if (pool_session != nullptr) {
                break;
            }
            auto dr = full_pool.dispatch(ep_full, pkt, t_end);
            REQUIRE(!dr.dropped_zero_work);
            if (dr.connected) {
                pool_session = dr.session;
            }
            for (auto& o : dr.outgoing) {
                to_caller.push_back(std::move(o));
            }
        }
        to_pool.clear();
        for (const auto& pkt : to_caller) {
            auto cr = c_end.receive(pkt, t_end);
            REQUIRE(!cr.failed);
            for (auto& o : cr.outgoing) {
                to_pool.push_back(std::move(o));
            }
        }
        if (c_end.connected() && pool_session != nullptr) {
            break;
        }
    }
    REQUIRE(c_end.connected());
    REQUIRE(pool_session != nullptr);
    REQUIRE_EQ(full_pool.active_count(), max_concurrent_setups - 1U);
}

TEST(peerauth_v2_setup_context_pool_opens_no_slot_when_new_setup_is_refused)
{
    // The transport passes NewSetup::refused for any datagram whose SYN
    // cookie it has not just verified. Such a datagram must not open a setup
    // slot, however well formed its M1 is, but must still reach the setup it
    // already belongs to.
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();
    const auto pair = make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
    const std::uint32_t flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_psk_empty
        | mode_flag_caller_tx_data | mode_flag_listener_tx_data;

    SetupPoolConfigV2 pool_cfg {};
    pool_cfg.listener_template = make_listener_cfg(
        pair, SuiteId::x25519_mlkem768_sha384, flags, {}, 0x50005001U);
    SetupContextPoolV2 pool(provider);
    REQUIRE_EQ(pool.configure(pool_cfg), Error::none);

    PeerAuthenticationV2Handshake caller(provider);
    REQUIRE_EQ(
        caller.configure(make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384,
            flags, {}, 0x10000001U, 0x50005001U, 0xaa000001U)),
        Error::none);
    const auto m1 = caller.start_caller(t0);
    REQUIRE_EQ(m1.error, Error::none);
    REQUIRE(m1.outgoing.size() >= 2U);

    const PeerEndpointKey endpoint {
        NormalizedPeerAddress::from_ipv4({192, 0, 2, 20}), 5000U};
    const auto refused = pool.dispatch(
        endpoint, m1.outgoing[0], t0, SetupContextPoolV2::NewSetup::refused);
    REQUIRE(refused.dropped_zero_work);
    REQUIRE(refused.outgoing.empty());
    REQUIRE_EQ(pool.active_count(), 0U);

    const auto admitted = pool.dispatch(
        endpoint, m1.outgoing[0], t0, SetupContextPoolV2::NewSetup::allowed);
    REQUIRE(!admitted.dropped_zero_work);
    REQUIRE_EQ(pool.active_count(), 1U);

    const auto continued = pool.dispatch(
        endpoint, m1.outgoing[1], t0, SetupContextPoolV2::NewSetup::refused);
    REQUIRE(!continued.dropped_zero_work);
    REQUIRE_EQ(pool.active_count(), 1U);
}

TEST(peerauth_v2_caller_multi_pin_rollover_and_self_key_filtering)
{
    CryptoProvider& provider = default_crypto_provider();
    const TimePoint t0 = SteadyClock::now();
    const auto pair = make_peer_pair(provider, SuiteId::x25519_mlkem768_sha384);
    const std::uint32_t flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_psk_empty
        | mode_flag_caller_tx_data | mode_flag_listener_tx_data;

    std::shared_ptr<const PeerCredentialsV2> old_listener_creds;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(provider,
                   SuiteId::x25519_mlkem768_sha384, old_listener_creds),
        Error::none);
    TrustedPinV2 old_listener_pin {};
    REQUIRE_EQ(TrustedPinV2::create(provider, SuiteId::x25519_mlkem768_sha384,
                   old_listener_creds->static_public_key_t(),
                   old_listener_creds->static_encapsulation_key_pq(),
                   old_listener_pin),
        Error::none);

    auto decode_m1_prefix = [](std::span<const std::byte> slice0) {
        ParsedV2HandshakeDatagram parsed {};
        REQUIRE_EQ(decode_v2_handshake_datagram(slice0, parsed), Error::none);
        REQUIRE_EQ(parsed.slice_header.msg_type, SliceMessageType::m1);
        REQUIRE_EQ(parsed.slice_header.slice_idx, 0U);
        M1Prefix prefix {};
        REQUIRE_EQ(parse_m1_prefix(parsed.slice_body, prefix), Error::none);
        return prefix;
    };

    const PeerEndpointKey endpoint {
        NormalizedPeerAddress::from_ipv4({192, 0, 2, 55}), 5500U};

    // 1. Key rollover: caller trusts {old_listener_pin, active_listener_pin}
    //    while listener holds active_listener_creds. Caller retries old pin
    //    once (250ms), then rotates at 500ms with fresh nonce and ephemeral
    //    keys and completes the handshake.
    {
        SetupPoolConfigV2 pool_cfg {};
        pool_cfg.listener_template = make_listener_cfg(
            pair, SuiteId::x25519_mlkem768_sha384, flags, {}, 0x50006001U);
        SetupContextPoolV2 pool(provider);
        REQUIRE_EQ(pool.configure(pool_cfg), Error::none);

        HandshakeV2Config c_cfg =
            make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags, {},
                0x10006001U, 0x50006001U, 0xbb000001U);
        c_cfg.trusted_pins = {old_listener_pin, pair.listener_pin};

        PeerAuthenticationV2Handshake caller(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);

        const auto attempt0 = caller.start_caller(t0);
        REQUIRE_EQ(attempt0.error, Error::none);
        REQUIRE(attempt0.outgoing.size() >= 2U);
        const auto p0 = decode_m1_prefix(attempt0.outgoing[0]);
        REQUIRE_EQ(p0.key_id_l, old_listener_pin.key_id);

        // Listener drops attempt 0 with zero asymmetric work.
        const auto d0 = pool.dispatch(endpoint, attempt0.outgoing[0], t0,
            SetupContextPoolV2::NewSetup::allowed);
        REQUIRE(d0.dropped_zero_work);
        REQUIRE_EQ(pool.active_count(), 0U);

        // First retry at +250ms re-sends the cached M1 for old_listener_pin.
        const auto retry0 = caller.tick(t0 + std::chrono::milliseconds(250));
        REQUIRE_EQ(retry0.error, Error::none);
        REQUIRE_EQ(retry0.outgoing.size(), attempt0.outgoing.size());
        const auto p0_retry = decode_m1_prefix(retry0.outgoing[0]);
        REQUIRE_EQ(p0_retry.key_id_l, old_listener_pin.key_id);
        REQUIRE_EQ(p0_retry.nonce_c, p0.nonce_c);

        // Second retry at +500ms rotates to pair.listener_pin with a fresh
        // nonce and fresh M1 ciphertext/ephemeral keys.
        const auto attempt1 = caller.tick(t0 + std::chrono::milliseconds(500));
        REQUIRE_EQ(attempt1.error, Error::none);
        REQUIRE(attempt1.outgoing.size() >= 2U);
        const auto p1 = decode_m1_prefix(attempt1.outgoing[0]);
        REQUIRE_EQ(p1.key_id_l, pair.listener_pin.key_id);
        REQUIRE(p1.nonce_c != p0.nonce_c);
        REQUIRE(attempt1.outgoing[0] != attempt0.outgoing[0]);

        // Drive rotated M1 through the listener pool to full Connected state.
        TimePoint t = t0 + std::chrono::milliseconds(500);
        std::vector<std::vector<std::byte>> to_pool = attempt1.outgoing;
        std::shared_ptr<PeerAuthenticationV2Session> listener_session;
        for (int round = 0; round < 16; ++round) {
            t += std::chrono::milliseconds(5);
            std::vector<std::vector<std::byte>> to_caller;
            for (const auto& pkt : to_pool) {
                auto dr = pool.dispatch(
                    endpoint, pkt, t, SetupContextPoolV2::NewSetup::allowed);
                REQUIRE(!dr.dropped_zero_work);
                if (dr.connected) {
                    listener_session = dr.session;
                }
                for (auto& out : dr.outgoing) {
                    to_caller.push_back(std::move(out));
                }
            }
            to_pool.clear();
            for (const auto& pkt : to_caller) {
                auto cr = caller.receive(pkt, t);
                REQUIRE(!cr.failed);
                for (auto& out : cr.outgoing) {
                    to_pool.push_back(std::move(out));
                }
            }
            if (caller.connected() && listener_session != nullptr) {
                break;
            }
        }
        REQUIRE(caller.connected());
        REQUIRE(listener_session != nullptr);
        REQUIRE_EQ(caller.peer_key_id(), pair.listener_pin.key_id);
        REQUIRE_EQ(listener_session->peer_key_id(), pair.caller_pin.key_id);
    }

    // 2. Shared fleet binding set containing caller's own key first: with
    //    allow_self_key == false, caller skips its own key and immediately
    //    targets pair.listener_pin on attempt 0.
    {
        HandshakeV2Config c_cfg =
            make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags, {},
                0x10006002U, 0x50006002U, 0xbb000002U);
        c_cfg.allow_self_key = false;
        c_cfg.trusted_pins = {pair.caller_pin, pair.listener_pin};

        PeerAuthenticationV2Handshake caller(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);
        const auto m1 = caller.start_caller(t0);
        REQUIRE_EQ(m1.error, Error::none);
        REQUIRE(!m1.outgoing.empty());
        const auto p = decode_m1_prefix(m1.outgoing[0]);
        REQUIRE_EQ(p.key_id_l, pair.listener_pin.key_id);
    }

    // 3. Short connect_timeout (500ms) with 2 pins: rotates after 1 send
    //    (+250ms) so the second pin is tried before setup_deadline_.
    {
        HandshakeV2Config c_cfg =
            make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags, {},
                0x10006003U, 0x50006003U, 0xbb000003U);
        c_cfg.connect_timeout = std::chrono::milliseconds(500);
        c_cfg.trusted_pins = {old_listener_pin, pair.listener_pin};

        PeerAuthenticationV2Handshake caller(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);
        const auto m1 = caller.start_caller(t0);
        REQUIRE_EQ(m1.error, Error::none);
        REQUIRE_EQ(
            decode_m1_prefix(m1.outgoing[0]).key_id_l, old_listener_pin.key_id);

        const auto rotated = caller.tick(t0 + std::chrono::milliseconds(250));
        REQUIRE_EQ(rotated.error, Error::none);
        REQUIRE(!rotated.outgoing.empty());
        REQUIRE_EQ(decode_m1_prefix(rotated.outgoing[0]).key_id_l,
            pair.listener_pin.key_id);
    }

    // 4. Once SLICE_ACK arrives for pin 0, caller stays locked on pin 0 and
    //    retransmits only unacked slices instead of rotating to pin 1.
    {
        SetupPoolConfigV2 pool_cfg {};
        pool_cfg.listener_template = make_listener_cfg(
            pair, SuiteId::x25519_mlkem768_sha384, flags, {}, 0x50006004U);
        SetupContextPoolV2 pool(provider);
        REQUIRE_EQ(pool.configure(pool_cfg), Error::none);

        HandshakeV2Config c_cfg =
            make_caller_cfg(pair, SuiteId::x25519_mlkem768_sha384, flags, {},
                0x10006004U, 0x50006004U, 0xbb000004U);
        c_cfg.trusted_pins = {pair.listener_pin, old_listener_pin};

        PeerAuthenticationV2Handshake caller(provider);
        REQUIRE_EQ(caller.configure(c_cfg), Error::none);
        const auto m1 = caller.start_caller(t0);
        REQUIRE_EQ(m1.error, Error::none);
        REQUIRE_EQ(m1.outgoing.size(), 2U);

        const auto d = pool.dispatch(endpoint, m1.outgoing[0], t0,
            SetupContextPoolV2::NewSetup::allowed);
        REQUIRE(!d.dropped_zero_work);
        REQUIRE_EQ(d.outgoing.size(), 1U); // SLICE_ACK for Slice 0.
        const auto ack_res = caller.receive(d.outgoing[0], t0);
        REQUIRE(!ack_res.failed);
        REQUIRE_EQ(ack_res.outgoing.size(), 1U);
        REQUIRE_EQ(ack_res.outgoing[0], m1.outgoing[1]);

        for (int step = 1; step <= 4; ++step) {
            const auto tick_res =
                caller.tick(t0 + std::chrono::milliseconds(250 * step));
            REQUIRE(!tick_res.failed);
            REQUIRE_EQ(tick_res.outgoing.size(), 1U);
            REQUIRE_EQ(tick_res.outgoing[0], m1.outgoing[1]);
        }
        REQUIRE_EQ(caller.peer_key_id(), pair.listener_pin.key_id);
    }
}
