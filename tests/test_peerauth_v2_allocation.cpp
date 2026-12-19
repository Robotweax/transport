// SPDX-License-Identifier: MIT
#include "ag1_allocation_probe.hpp"
#include "peer_authentication_v2_handshake.hpp"
#include "test.hpp"

using namespace robotweax::srt;
using namespace robotweax::srt::peer_authentication_v2;

TEST(peerauth_v2_pool_drops_orphan_slice_without_allocating)
{
    auto& provider = default_crypto_provider();
    SetupPoolConfigV2 cfg {};
    auto& listener = cfg.listener_template;
    listener.is_caller = false;
    listener.listener_discovery_socket_id = 0x50005001U;
    listener.allow_self_key = true;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, listener.suite_id, listener.local_credentials),
        Error::none);
    TrustedPinV2 pin {};
    REQUIRE_EQ(
        TrustedPinV2::create(provider, listener.suite_id,
            listener.local_credentials->static_public_key_t(),
            listener.local_credentials->static_encapsulation_key_pq(), pin),
        Error::none);
    listener.trusted_pins = {pin};
    SetupContextPoolV2 pool(provider);
    REQUIRE_EQ(pool.configure(cfg), Error::none);

    auto caller_cfg = listener;
    caller_cfg.is_caller = true;
    caller_cfg.local_socket_id = 0x10001001U;
    caller_cfg.syn_cookie = 0x99aabbccU;
    PeerAuthenticationV2Handshake caller(provider);
    REQUIRE_EQ(caller.configure(caller_cfg), Error::none);
    const auto now = SteadyClock::now();
    auto m1 = caller.start_caller(now);
    REQUIRE_EQ(m1.outgoing.size(), 2U);
    const PeerEndpointKey ep {
        NormalizedPeerAddress::from_ipv4({127, 0, 0, 1}), 9000U};

    ag1_allocation_probe::calls = 0;
    ag1_allocation_probe::enabled = true;
    auto result = pool.dispatch(ep, m1.outgoing[1], now);
    ag1_allocation_probe::enabled = false;
    REQUIRE_EQ(ag1_allocation_probe::calls, 0U);
    REQUIRE(result.dropped_zero_work);
    REQUIRE_EQ(pool.active_count(), 0U);
}
