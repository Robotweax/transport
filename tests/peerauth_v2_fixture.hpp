// SPDX-License-Identifier: MIT
#pragma once

#include "peer_authentication_v2_handshake.hpp"
#include "test.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace robotweax::srt::peer_authentication_v2::fixture {

struct PeerPair {
    std::shared_ptr<const PeerCredentialsV2> caller_creds;
    std::shared_ptr<const PeerCredentialsV2> listener_creds;
    TrustedPinV2 caller_pin;
    TrustedPinV2 listener_pin;
};

inline PeerPair make_peer_pair(CryptoProvider& provider, SuiteId suite)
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

struct ConnectedPair {
    std::shared_ptr<PeerAuthenticationV2Session> caller_session;
    std::shared_ptr<PeerAuthenticationV2Session> listener_session;
};

inline ConnectedPair run_connected_handshake(CryptoProvider& provider,
    SuiteId suite, std::uint32_t hs_flags,
    std::uint32_t caller_isn = 0x00100001U,
    std::uint32_t listener_isn = 0x00200001U,
    std::uint64_t km_refresh_rate = minimum_refresh_rate,
    std::uint64_t km_preannounce = minimum_preannounce,
    std::uint16_t recv_delay_ms = 120U, std::uint16_t send_delay_ms = 120U,
    std::uint32_t flow_window = 25600U)
{
    const PeerPair pair = make_peer_pair(provider, suite);
    const std::uint32_t mode_flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_psk_empty
        | mode_flag_caller_tx_data | mode_flag_listener_tx_data;

    HandshakeV2Config caller_cfg {};
    caller_cfg.is_caller = true;
    caller_cfg.suite_id = suite;
    caller_cfg.mode_flags = mode_flags;
    caller_cfg.local_credentials = pair.caller_creds;
    caller_cfg.trusted_pins = {pair.listener_pin};
    caller_cfg.local_socket_id = 0x10001001U;
    caller_cfg.listener_discovery_socket_id = 0x50005001U;
    caller_cfg.initial_seq_31 = caller_isn & 0x7fffffffU;
    caller_cfg.mtu = 1400U;
    caller_cfg.flow_window_size = flow_window;
    caller_cfg.syn_cookie = 0x99aabbccU;
    caller_cfg.hs_flags = hs_flags;
    caller_cfg.recv_delay_ms = recv_delay_ms;
    caller_cfg.send_delay_ms = send_delay_ms;
    caller_cfg.km_refresh_rate = km_refresh_rate;
    caller_cfg.km_preannounce = km_preannounce;
    caller_cfg.smoothed_rtt = std::chrono::milliseconds(100);

    HandshakeV2Config listener_cfg {};
    listener_cfg.is_caller = false;
    listener_cfg.suite_id = suite;
    listener_cfg.mode_flags = mode_flags;
    listener_cfg.local_credentials = pair.listener_creds;
    listener_cfg.trusted_pins = {pair.caller_pin};
    listener_cfg.listener_discovery_socket_id = 0x50005001U;
    listener_cfg.initial_seq_31 = listener_isn & 0x7fffffffU;
    listener_cfg.mtu = 1400U;
    listener_cfg.flow_window_size = flow_window;
    listener_cfg.hs_flags = hs_flags;
    listener_cfg.recv_delay_ms = recv_delay_ms;
    listener_cfg.send_delay_ms = send_delay_ms;
    listener_cfg.km_refresh_rate = km_refresh_rate;
    listener_cfg.km_preannounce = km_preannounce;
    listener_cfg.smoothed_rtt = std::chrono::milliseconds(100);

    PeerAuthenticationV2Handshake caller(provider);
    PeerAuthenticationV2Handshake listener(provider);
    REQUIRE_EQ(caller.configure(caller_cfg), Error::none);
    REQUIRE_EQ(listener.configure(listener_cfg), Error::none);

    TimePoint now = SteadyClock::now();
    auto start_res = caller.start_caller(now);
    REQUIRE_EQ(start_res.error, Error::none);
    REQUIRE(!start_res.outgoing.empty());

    std::vector<std::vector<std::byte>> c_to_l = std::move(start_res.outgoing);
    std::vector<std::vector<std::byte>> l_to_c;
    bool listener_started = false;

    for (int round = 0; round < 32; ++round) {
        if (c_to_l.empty() && l_to_c.empty()) {
            break;
        }
        std::vector<std::vector<std::byte>> next_l_to_c;
        for (const auto& pkt : c_to_l) {
            PeerAuthenticationV2Handshake::Result res {};
            if (!listener_started) {
                res = listener.start_listener(pkt, 0x20002001U, now);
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

    REQUIRE(caller.connected());
    REQUIRE(listener.connected());
    ConnectedPair out {};
    out.caller_session = caller.release_session();
    out.listener_session = listener.release_session();
    REQUIRE(out.caller_session != nullptr);
    REQUIRE(out.listener_session != nullptr);
    return out;
}

[[nodiscard]] inline SimBindingKeyEntry2 make_binding_entry(
    const PeerCredentialsV2& creds)
{
    SimBindingKeyEntry2 entry {};
    entry.key_id = creds.key_id();
    entry.suite_id = creds.suite_id();
    entry.static_pk_t.assign(
        creds.static_public_key_t().begin(), creds.static_public_key_t().end());
    entry.static_ek_pq.assign(creds.static_encapsulation_key_pq().begin(),
        creds.static_encapsulation_key_pq().end());
    return entry;
}

} // namespace robotweax::srt::peer_authentication_v2::fixture
