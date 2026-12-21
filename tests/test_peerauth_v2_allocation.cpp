// SPDX-License-Identifier: MIT
#include "ag1_allocation_probe.hpp"
#include "compat/socket_registry.hpp"
#include "peer_authentication_v2_runtime.hpp"
#include "peerauth_v2_fixture.hpp"
#include "test.hpp"

#include <algorithm>
#include <array>

using namespace robotweax::srt;
using namespace robotweax::srt::peer_authentication_v2;
using namespace robotweax::srt::peer_authentication_v2::fixture;

namespace {
struct AllocationScope {
    explicit AllocationScope(
        std::size_t fail_at = 0U, bool ignore_debug_proxy = false)
    {
        ag1_allocation_probe::calls = 0U;
        ag1_allocation_probe::fail_at = fail_at;
        ag1_allocation_probe::ignore_debug_proxy = ignore_debug_proxy;
        ag1_allocation_probe::enabled = true;
    }
    ~AllocationScope()
    {
        ag1_allocation_probe::enabled = false;
        ag1_allocation_probe::fail_at = 0U;
        ag1_allocation_probe::ignore_debug_proxy = false;
    }
};
}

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

    SetupContextPoolV2::DispatchResult result {};
    {
        AllocationScope scope;
        pool.dispatch(ep, m1.outgoing[1], now, result);
    }
    REQUIRE_EQ(ag1_allocation_probe::calls, 0U);
    REQUIRE(result.dropped_zero_work);
    REQUIRE_EQ(pool.active_count(), 0U);
}

TEST(peerauth_v2_seal_failure_after_reservation_stops_reliable_tx)
{
    auto& provider = default_crypto_provider();
    constexpr auto suite = SuiteId::x25519_mlkem768_sha384;
    const std::array<std::byte, 765> payload {};
    // Measure a normal send so the test also covers the last ARQ allocation.
    const auto send = [&](PeerAuthenticationV2Runtime& tx,
                          std::size_t fail_at) {
        PeerAuthenticationV2Runtime::SealedDataResult out {};
        {
            AllocationScope scope(fail_at, true);
            tx.seal_data_packet(3U, true, 1U, 1U, payload, 1000U, out);
        }
        return out;
    };
    auto baseline = run_connected_handshake(provider, suite, 0x37U);
    PeerAuthenticationV2Runtime normal(baseline.caller_session);
    REQUIRE_EQ(normal.initialize(), Error::none);
    REQUIRE_EQ(send(normal, 0U).error, Error::none);
    const auto count = ag1_allocation_probe::calls;
    REQUIRE(count > 1U);
    bool saw_abort = false;
    for (std::size_t i = 1U; i <= count; ++i) {
        auto pair = run_connected_handshake(provider, suite, 0x37U);
        PeerAuthenticationV2Runtime tx(pair.caller_session);
        REQUIRE_EQ(tx.initialize(), Error::none);
        const auto initial = pair.caller_session->tx_rotation().next_tx_seq;
        const auto result = send(tx, i);
        REQUIRE_EQ(result.error, Error::cryptographic_failure);
        REQUIRE(result.wire_packet.empty());
        REQUIRE_EQ(tx.arq_cache_size(), 0U);
        if (pair.caller_session->tx_rotation().next_tx_seq == initial) {
            REQUIRE(!tx.aborted());
            REQUIRE_EQ(send(tx, 0U).error, Error::none);
        } else {
            saw_abort = true;
            REQUIRE(tx.aborted());
            REQUIRE(!pair.caller_session->publication_gate().connected());
            REQUIRE_EQ(send(tx, 0U).error, Error::invalid_state);
        }
    }
    REQUIRE(saw_abort);
}

TEST(peerauth_v2_failed_callback_install_preserves_caller_ownership)
{
    auto& provider = default_crypto_provider();
    constexpr auto suite = SuiteId::x25519_mlkem768_sha384;
    const auto pair = make_peer_pair(provider, suite);
    const auto& pin = pair.caller_pin;
    int releases = 0;
    std::shared_ptr<const PeerCredentialsV2> credentials;
    const auto create = [&](std::size_t fail_at) {
        AllocationScope scope(fail_at, true);
        return CallbackPeerCredentialsV2::create(
            provider, suite, pin.static_pk_t, pin.static_ek_pq,
            [](void*, std::uint16_t, std::uint8_t, const std::uint8_t*,
                std::size_t, const std::uint8_t*, std::size_t,
                std::uint8_t*) -> int {
                return -1;
            },
            &releases, credentials,
            [](void* data) {
                ++*static_cast<int*>(data);
            });
    };
    REQUIRE_EQ(create(0U), Error::none);
    const auto count = ag1_allocation_probe::calls;
    REQUIRE(count > 0U);
    credentials.reset();
    REQUIRE_EQ(releases, 1);
    // The final allocation creates shared ownership of the callback.
    REQUIRE_EQ(create(count), Error::cryptographic_failure);
    REQUIRE(!credentials);
    REQUIRE_EQ(releases, 1);
}

TEST(peerauth_v2_binding_update_is_atomic_on_allocation_failure)
{
    auto& provider = default_crypto_provider();
    constexpr auto suite = SuiteId::x25519_mlkem768_sha384;
    const auto pair = make_peer_pair(provider, suite);
    std::shared_ptr<const PeerCredentialsV2> replacement;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(provider, suite, replacement),
        Error::none);
    compat::SocketRecord record(compat::SocketRecord::Purpose::option_template);
    SimBindingSet2 bindings {};
    bindings.workspace_id = "workspace";
    bindings.binding_set_id = "set";
    bindings.state = 1U;
    bindings.not_after_unix_sec = 2'000'000'000ULL;
    std::vector<std::byte> blob;
    const auto install = [&](std::size_t fail_at) {
        AllocationScope scope(fail_at, true);
        return compat::set_socket_option(record,
            SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED, blob.data(),
            static_cast<int>(blob.size()));
    };
    // Two successful transitions give the third one history to copy.
    for (const auto& key :
        {pair.caller_creds, pair.listener_creds, replacement}) {
        if (!bindings.keys.empty()) {
            bindings.revoked_key_ids.push_back(bindings.keys.front().key_id);
            std::sort(bindings.revoked_key_ids.begin(),
                bindings.revoked_key_ids.end());
        }
        ++bindings.binding_generation;
        bindings.keys = {make_binding_entry(*key)};
        REQUIRE_EQ(
            serialize_sim_binding_set_2(provider, bindings, blob), Error::none);
        if (bindings.binding_generation < 3U) {
            REQUIRE_EQ(install(0U), 0);
        }
    }
    const auto& opts = record.peer_auth_v2_options;
    const auto previous_eq = opts.forbidden_classical_equiv_ids;
    const auto previous_pq = opts.forbidden_pq_comp_ids;
    REQUIRE_EQ(previous_eq.size(), 1U);
    REQUIRE_EQ(previous_pq.size(), 1U);
    // Walk the failure point through parsing, history copies and pin creation.
    for (std::size_t i = 1U; i <= 512U; ++i) {
        if (install(i) == 0) {
            REQUIRE_EQ(opts.active_binding_set->binding_generation, 3U);
            REQUIRE_EQ(opts.trusted_pins.at(0).key_id, replacement->key_id());
            REQUIRE_EQ(opts.forbidden_classical_equiv_ids.size(), 2U);
            REQUIRE_EQ(opts.forbidden_pq_comp_ids.size(), 2U);
            return;
        }
        REQUIRE(opts.active_binding_set.has_value());
        REQUIRE_EQ(opts.active_binding_set->binding_generation, 2U);
        REQUIRE_EQ(opts.trusted_pins.at(0).key_id, pair.listener_pin.key_id);
        REQUIRE_EQ(opts.forbidden_classical_equiv_ids, previous_eq);
        REQUIRE_EQ(opts.forbidden_pq_comp_ids, previous_pq);
    }
    REQUIRE(false);
}
