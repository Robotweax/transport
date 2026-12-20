// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "compat/group_prepared_admission.hpp"
#include "compat/group_registry.hpp"
#include "compat/peer_authentication_handshake.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "peer_authentication.hpp"
#include "peer_authentication_test_hooks.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/control.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/standby_rtt.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace {

using robotweax::srt::ConnectionRole;
using robotweax::srt::CryptoConfiguration;
using robotweax::srt::CryptoMode;
using robotweax::srt::CryptoSession;
using robotweax::srt::default_crypto_provider;
using robotweax::srt::Error;
using robotweax::srt::GroupMembership;
using robotweax::srt::GroupType;
using robotweax::srt::HandshakeMachine;
using robotweax::srt::IpEndpoint;
using robotweax::srt::PacketTimestamp;
using robotweax::srt::PeerAuthenticationMode;
using robotweax::srt::SequenceNumber;
using robotweax::srt::SocketOption;
using robotweax::srt::SocketOptions;
using robotweax::srt::UdpIoResult;
using robotweax::srt::compat::ConnectionRuntime;
using robotweax::srt::compat::DatagramChannel;
using robotweax::srt::compat::GroupRegistry;
using robotweax::srt::compat::PeerAuthenticationHandshake;
using robotweax::srt::compat::SocketRegistry;
namespace pa = robotweax::srt::peer_authentication;

struct SrtSessionGuard {
    SrtSessionGuard()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~SrtSessionGuard()
    {
        (void)srt_cleanup();
    }
};

struct SocketCloser {
    SRTSOCKET handle = SRT_INVALID_SOCK;
    ~SocketCloser()
    {
        if (handle != SRT_INVALID_SOCK) {
            (void)srt_close(handle);
        }
    }
};

struct WatchCloser {
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch = nullptr;
    ~WatchCloser()
    {
        if (watch != nullptr) {
            robotweax_srt_group_admission_watch_release_v1(watch);
        }
    }
};

struct PreparedCloser {
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member = nullptr;
    ~PreparedCloser()
    {
        if (member != nullptr) {
            robotweax_srt_group_admission_release_v1(member);
        }
    }
};

struct KeyPair {
    std::array<std::byte, 32> scalar {};
    std::array<std::byte, 64> pub {};
    std::array<std::byte, 32> key_id {};
};

KeyPair make_keypair(std::uint8_t seed)
{
    KeyPair kp;
    for (std::size_t i = 0; i < kp.scalar.size(); ++i) {
        kp.scalar[i] =
            static_cast<std::byte>(((seed * 37U) + i * 13U + 1U) & 0xffU);
    }
    kp.scalar[0] &= std::byte {0x7f};
    kp.scalar[31] |= std::byte {0x01};
    std::unique_ptr<robotweax::srt::P256Key> key;
    const auto err = default_crypto_provider().import_p256_key(kp.scalar, key);
    REQUIRE_EQ(err, Error::none);
    REQUIRE_EQ(key->public_key(kp.pub), Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(kp.pub, kp.key_id), Error::none);
    return kp;
}

sockaddr_in loopback_address(std::uint16_t port = 0)
{
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
}

sockaddr_in bound_address(SRTSOCKET socket)
{
    sockaddr_in address {};
    int length = static_cast<int>(sizeof(address));
    REQUIRE_EQ(
        srt_getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length),
        0);
    return address;
}

void configure_peer_auth_handle(SRTSOCKET handle, const KeyPair& local_key,
    std::span<const std::byte> trusted_keys, bool passwordless,
    bool enable_group_connect = false, int latency_ms = 20,
    int payload_size = 0)
{
    const int required = 1;
    const int gcm = 2;
    const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                  : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
    if (enable_group_connect) {
        REQUIRE_EQ(srt_setsockflag(
                       handle, SRTO_GROUPCONNECT, &required, sizeof(required)),
            0);
    }
    if (payload_size > 0) {
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_PAYLOADSIZE, &payload_size,
                       sizeof(payload_size)),
            0);
    }
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(
        srt_setsockflag(handle, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
        0);
    if (!passwordless) {
        constexpr std::string_view pass = "m2-group-bound-test-passphrase";
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_PASSPHRASE, pass.data(),
                       static_cast<int>(pass.size())),
            0);
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_SESSIONAUTH,
                       &required, sizeof(required)),
            0);
    }
    REQUIRE_EQ(srt_setsockflag(
                   handle, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, sizeof(mode)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
            local_key.scalar.data(), static_cast<int>(local_key.scalar.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   trusted_keys.data(), static_cast<int>(trusted_keys.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
}

bool wait_for_condition(std::chrono::milliseconds timeout, auto&& predicate)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    return predicate();
}

int recv_expected_message(
    SRTSOCKET handle, std::string& out, std::chrono::milliseconds timeout)
{
    const int rcv_timeout = 20;
    (void)srt_setsockflag(handle, SRTO_RCVTIMEO, &rcv_timeout,
        static_cast<int>(sizeof(rcv_timeout)));
    std::array<char, 2048> buffer {};
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        const int n = srt_recvmsg2(
            handle, buffer.data(), static_cast<int>(buffer.size()), &ctrl);
        if (n > 0) {
            out.assign(buffer.data(), static_cast<std::size_t>(n));
            return n;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    return SRT_ERROR;
}

int domain_listen_callback(
    void*, SRTSOCKET child, int, const sockaddr*, const char*)
{
    const std::uint64_t domain = 1U;
    int group_type = SRT_GTYPE_UNDEFINED;
    int gtype_len = static_cast<int>(sizeof(group_type));
    if (srt_getsockflag(child, SRTO_GROUPTYPE, &group_type, &gtype_len) == 0
        && group_type != SRT_GTYPE_UNDEFINED) {
        if (srt_setsockflag(
                child, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain, sizeof(domain))
            != 0) {
            return SRT_ERROR;
        }
    }
    return 0;
}

struct DeferredCallbackConfig {
    std::uint64_t next_ticket_id = 100U;
    std::uint64_t ttl_ns = 5'000'000'000ULL;
    std::atomic<int> calls {0};
    std::atomic<int> defer_after {0};
};

int deferred_listen_callback(
    void* opaque, SRTSOCKET child, int, const sockaddr*, const char*)
{
    auto* cfg = static_cast<DeferredCallbackConfig*>(opaque);
    const int idx = cfg->calls.fetch_add(1, std::memory_order_relaxed);
    const std::uint64_t domain = 1U;
    if (srt_setsockflag(
            child, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain, sizeof(domain))
        != 0) {
        return SRT_ERROR;
    }
    if (idx < cfg->defer_after.load(std::memory_order_acquire)) {
        ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1 sel {};
        sel.defer = 0U;
        if (robotweax_srt_group_admission_select_v1(child, &sel, sizeof(sel))
            != ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
            return SRT_ERROR;
        }
        return 0;
    }
    ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1 sel {};
    sel.relay_ticket_id = cfg->next_ticket_id + static_cast<std::uint64_t>(idx);
    sel.relay_ticket_deadline_ns =
        robotweax_srt_group_admission_now_ns_v1() + cfg->ttl_ns;
    sel.defer = 1U;
    if (robotweax_srt_group_admission_select_v1(child, &sel, sizeof(sel))
        != ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
        return SRT_ERROR;
    }
    return 0;
}

} // namespace

TEST(m2_group_bound_option_validation_and_timeout_bounds)
{
    SrtSessionGuard guard;
    SocketCloser sock {srt_create_socket()};
    SocketCloser bcast {srt_create_group(SRT_GTYPE_BROADCAST)};
    SocketCloser backup {srt_create_group(SRT_GTYPE_BACKUP)};
    SocketCloser mcast {srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST)};
    REQUIRE(sock.handle != SRT_INVALID_SOCK);
    REQUIRE(bcast.handle != SRT_INVALID_SOCK);
    REQUIRE(backup.handle != SRT_INVALID_SOCK);
    REQUIRE(mcast.handle != SRT_INVALID_SOCK);

    // Default commit timeout is 30,000 ms; bounds are [1,000, 30,000].
    for (const SRTSOCKET h : {sock.handle, bcast.handle, backup.handle}) {
        int value = 0;
        int len = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(
                       h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &value, &len),
            0);
        REQUIRE_EQ(value, 30'000);
        const int too_low = 999;
        const int too_high = 30'001;
        const int min_ok = 1'000;
        const int max_ok = 30'000;
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &too_low, sizeof(too_low)),
            SRT_ERROR);
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &too_high, sizeof(too_high)),
            SRT_ERROR);
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &min_ok, sizeof(min_ok)),
            0);
        len = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(
                       h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &value, &len),
            0);
        REQUIRE_EQ(value, 1'000);
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &max_ok, sizeof(max_ok)),
            0);
    }

    // Forbidden on multicast groups.
    const int valid_timeout = 5'000;
    REQUIRE_EQ(
        srt_setsockflag(mcast.handle, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
            &valid_timeout, sizeof(valid_timeout)),
        SRT_ERROR);

    // Broadcast/Backup groups accept PEERAUTH options, reject COMPAT_NO_ACP1.
    const auto kp_a = make_keypair(1);
    const auto kp_b = make_keypair(2);
    configure_peer_auth_handle(bcast.handle, kp_a, kp_b.pub, false);
    configure_peer_auth_handle(backup.handle, kp_a, kp_b.pub, true);
    const int on = 1;
    REQUIRE_EQ(srt_setsockflag(bcast.handle,
                   SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &on, sizeof(on)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(backup.handle,
                   SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &on, sizeof(on)),
        SRT_ERROR);

    // Deferred admission C API argument validation.
    ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1 sel {};
    REQUIRE_EQ(
        robotweax_srt_group_admission_select_v1(sock.handle, &sel, sizeof(sel)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   sock.handle, nullptr, nullptr),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(nullptr),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_cancel_v1(nullptr),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(nullptr, 0),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);

    // Watch accepts an omitted poll_fd as documented.
    {
        SocketCloser no_poll_sock {srt_create_socket()};
        REQUIRE(no_poll_sock.handle != SRT_INVALID_SOCK);
        WatchCloser no_poll_watch;
        REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                       no_poll_sock.handle, &no_poll_watch.watch, nullptr),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE(no_poll_watch.watch != nullptr);
    }

    // Watch requires listen_callback and GROUPCONNECT=1 at srt_listen().
    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   sock.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE(watch.watch != nullptr);
    const auto addr = loopback_address();
    REQUIRE_EQ(srt_bind(sock.handle, reinterpret_cast<const sockaddr*>(&addr),
                   sizeof(addr)),
        0);
    // Missing GROUPCONNECT & listen_callback -> srt_listen must fail.
    REQUIRE_EQ(srt_listen(sock.handle, 4), SRT_ERROR);
}

TEST(m2_group_bound_broadcast_and_backup_hybrid_and_passwordless_e2e)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(10);
    const auto listener_kp = make_keypair(11);

    struct ModeCase {
        SRT_GROUP_TYPE group_type;
        bool passwordless;
    };
    const std::array<ModeCase, 4> cases {{
        {SRT_GTYPE_BROADCAST, false},
        {SRT_GTYPE_BROADCAST, true},
        {SRT_GTYPE_BACKUP, false},
        {SRT_GTYPE_BACKUP, true},
    }};

    for (const auto& c : cases) {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, c.passwordless, true);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(c.group_type)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, c.passwordless);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });

        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        ep.weight = 100;
        const int connected = srt_connect_group(caller_group.handle, &ep, 1);
        acceptor.join();
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(connected != SRT_ERROR);
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        // Verify PEERAUTH_PEER (64 B) and ACP1_ACTIVE == 1 on BOTH groups.
        std::array<std::byte, 64> caller_seen_peer {};
        int len = static_cast<int>(caller_seen_peer.size());
        REQUIRE_EQ(
            srt_getsockflag(caller_group.handle, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                caller_seen_peer.data(), &len),
            0);
        REQUIRE_EQ(len, 64);
        REQUIRE_EQ(caller_seen_peer, listener_kp.pub);

        std::array<std::byte, 64> listener_seen_peer {};
        len = static_cast<int>(listener_seen_peer.size());
        REQUIRE_EQ(srt_getsockflag(accepted_group, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       listener_seen_peer.data(), &len),
            0);
        REQUIRE_EQ(len, 64);
        REQUIRE_EQ(listener_seen_peer, caller_kp.pub);

        int acp1_caller = 0;
        len = static_cast<int>(sizeof(acp1_caller));
        REQUIRE_EQ(srt_getsockflag(caller_group.handle,
                       SRTO_ROBOTWEAX_ACP1_ACTIVE, &acp1_caller, &len),
            0);
        REQUIRE_EQ(acp1_caller, 1);

        int acp1_listener = 0;
        len = static_cast<int>(sizeof(acp1_listener));
        REQUIRE_EQ(srt_getsockflag(accepted_group, SRTO_ROBOTWEAX_ACP1_ACTIVE,
                       &acp1_listener, &len),
            0);
        REQUIRE_EQ(acp1_listener, 1);

        // Bidirectional payload delivery.
        const std::string forward_msg = "caller-to-listener-group-bound";
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, forward_msg.data(),
                       static_cast<int>(forward_msg.size()), &ctrl),
            static_cast<int>(forward_msg.size()));
        std::string received;
        REQUIRE_EQ(recv_expected_message(accepted_group, received,
                       std::chrono::milliseconds {1500}),
            static_cast<int>(forward_msg.size()));
        REQUIRE_EQ(received, forward_msg);

        const std::string reverse_msg = "listener-to-caller-group-bound";
        ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(accepted_group, reverse_msg.data(),
                       static_cast<int>(reverse_msg.size()), &ctrl),
            static_cast<int>(reverse_msg.size()));
        received.clear();
        REQUIRE_EQ(recv_expected_message(caller_group.handle, received,
                       std::chrono::milliseconds {1500}),
            static_cast<int>(reverse_msg.size()));
        REQUIRE_EQ(received, reverse_msg);
    }
}

TEST(m2_group_bound_mixed_listener_and_cross_rejection)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(20);
    const auto listener_kp = make_keypair(21);
    const auto rogue_kp = make_keypair(22);

    // Mixed listener: SRTO_GROUPCONNECT=1 + PEERAUTH REQUIRED (HYBRID_PSK).
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, domain_listen_callback, nullptr),
        0);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    // 1. Unicast 0x01 caller connects to mixed listener cleanly.
    SocketCloser unicast_caller {srt_create_socket()};
    REQUIRE(unicast_caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        unicast_caller.handle, caller_kp, listener_kp.pub, false, false);
    SRTSOCKET accepted_unicast = SRT_INVALID_SOCK;
    std::thread accept_u([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted_unicast = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });
    REQUIRE_EQ(srt_connect(unicast_caller.handle,
                   reinterpret_cast<const sockaddr*>(&listen_addr),
                   sizeof(listen_addr)),
        0);
    accept_u.join();
    SocketCloser accepted_u_guard {accepted_unicast};
    REQUIRE(accepted_unicast != SRT_INVALID_SOCK);
    const std::string umsg = "mixed-listener-unicast-0x01";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(unicast_caller.handle, umsg.data(),
                   static_cast<int>(umsg.size()), &ctrl),
        static_cast<int>(umsg.size()));
    std::string recv_buf;
    REQUIRE_EQ(recv_expected_message(accepted_unicast, recv_buf,
                   std::chrono::milliseconds {1500}),
        static_cast<int>(umsg.size()));
    REQUIRE_EQ(recv_buf, umsg);

    // 2. GROUP_BOUND 0x05 Broadcast caller connects to the SAME listener.
    SocketCloser group_caller {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(group_caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        group_caller.handle, caller_kp, listener_kp.pub, false, false);
    SRTSOCKET accepted_group = SRT_INVALID_SOCK;
    std::thread accept_g([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted_group = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });
    SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    REQUIRE(srt_connect_group(group_caller.handle, &ep, 1) != SRT_ERROR);
    accept_g.join();
    SocketCloser accepted_g_guard {accepted_group};
    REQUIRE(accepted_group != SRT_INVALID_SOCK);
    const std::string gmsg = "mixed-listener-group-0x05";
    ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(group_caller.handle, gmsg.data(),
                   static_cast<int>(gmsg.size()), &ctrl),
        static_cast<int>(gmsg.size()));
    recv_buf.clear();
    REQUIRE_EQ(recv_expected_message(
                   accepted_group, recv_buf, std::chrono::milliseconds {1500}),
        static_cast<int>(gmsg.size()));
    REQUIRE_EQ(recv_buf, gmsg);

    // 3. In-process cross-rejection: unpinned key offering 0x05 MUST NOT invoke
    //    group_membership_negotiator, and 0x05 vs 0x01 mismatch is rejected.
    SocketOptions caller_opts;
    REQUIRE_EQ(
        caller_opts.set_passphrase("cross-reject-passphrase"), Error::none);
    REQUIRE_EQ(caller_opts.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(
        caller_opts.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(
        caller_opts.set_peer_authentication_key(rogue_kp.scalar), Error::none);
    REQUIRE_EQ(caller_opts.set_peer_authentication_trusted(listener_kp.pub),
        Error::none);
    REQUIRE_EQ(caller_opts.set(SocketOption::peer_authentication_policy, 1),
        Error::none);

    SocketOptions listener_opts;
    REQUIRE_EQ(
        listener_opts.set_passphrase("cross-reject-passphrase"), Error::none);
    REQUIRE_EQ(listener_opts.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(listener_opts.set(SocketOption::session_authentication, 1),
        Error::none);
    REQUIRE_EQ(listener_opts.set_peer_authentication_key(listener_kp.scalar),
        Error::none);
    REQUIRE_EQ(listener_opts.set_peer_authentication_trusted(caller_kp.pub),
        Error::none);
    REQUIRE_EQ(listener_opts.set(SocketOption::peer_authentication_policy, 1),
        Error::none);

    HandshakeMachine::Configuration c_cfg {};
    c_cfg.role = ConnectionRole::caller;
    c_cfg.local_socket_id = 0x1001U;
    c_cfg.initial_sequence = SequenceNumber {100U};
    c_cfg.extension_parameters = caller_opts.handshake_parameters();
    c_cfg.minimum_peer_srt_version = 0x010000U;
    c_cfg.has_group_membership = true;
    c_cfg.group_membership = {
        .group_id = 0x4000'0001U,
        .type = GroupType::broadcast,
        .flags = 0U,
        .weight = 10U,
    };

    bool negotiator_called = false;
    HandshakeMachine::Configuration l_cfg {};
    l_cfg.role = ConnectionRole::listener;
    l_cfg.local_socket_id = 0x2001U;
    l_cfg.initial_sequence = SequenceNumber {200U};
    l_cfg.extension_parameters = listener_opts.handshake_parameters();
    l_cfg.minimum_peer_srt_version = 0x010000U;
    l_cfg.cookie_generator =
        +[](const robotweax::srt::Handshake&, void*) noexcept {
            return 0x1234'5678U;
        };
    l_cfg.group_membership_negotiator =
        [](const GroupMembership&, GroupMembership&, void* ctx) noexcept {
            *static_cast<bool*>(ctx) = true;
            return true;
        };
    l_cfg.group_membership_context = &negotiator_called;

    PeerAuthenticationHandshake caller_hs(c_cfg, caller_opts,
        default_crypto_provider(), std::nullopt, std::nullopt,
        pa::Admission::Ag1Mode::proof_only_join, true, false);
    PeerAuthenticationHandshake listener_hs(l_cfg, listener_opts,
        default_crypto_provider(), std::nullopt, std::nullopt,
        pa::Admission::Ag1Mode::proof_only_join, true, false);
    const auto now = std::chrono::steady_clock::now();
    const auto deadline = now + std::chrono::seconds {2};
    auto c_res = caller_hs.start(now, deadline);
    REQUIRE(!c_res.failed);
    REQUIRE_EQ(c_res.size, 1U);
    auto l_res = listener_hs.start(now, deadline);
    REQUIRE(!l_res.failed);
    l_res = listener_hs.receive(c_res.outgoing[0].view(), now);
    REQUIRE(!l_res.failed);
    REQUIRE_EQ(l_res.size, 1U); // Induction response
    c_res = caller_hs.receive(l_res.outgoing[0].view(), now);
    REQUIRE(!c_res.failed);
    REQUIRE_EQ(c_res.size, 1U); // M1 Conclusion carrying rogue key ID + 0x05
    l_res = listener_hs.receive(c_res.outgoing[0].view(), now);
    REQUIRE(l_res.failed);
    REQUIRE(!negotiator_called);

    // 4. Refresh rate < 2^20 rejected on GROUP_BOUND group connect.
    SocketCloser low_refresh_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(low_refresh_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        low_refresh_group.handle, caller_kp, listener_kp.pub, false);
    const int low_refresh = 65'536;
    const int low_preann = 1'024;
    REQUIRE_EQ(srt_setsockflag(low_refresh_group.handle, SRTO_KMPREANNOUNCE,
                   &low_preann, sizeof(low_preann)),
        0);
    REQUIRE_EQ(srt_setsockflag(low_refresh_group.handle, SRTO_KMREFRESHRATE,
                   &low_refresh, sizeof(low_refresh)),
        0);
    SRT_SOCKGROUPCONFIG bad_ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    REQUIRE_EQ(
        srt_connect_group(low_refresh_group.handle, &bad_ep, 1), SRT_ERROR);
}

TEST(m2_group_bound_same_principal_join_invariant)
{
    SrtSessionGuard guard;
    const auto key_a = make_keypair(30);
    const auto key_b = make_keypair(31);
    const auto listener_kp = make_keypair(32);

    std::array<std::byte, 128> trusted_both {};
    std::copy(key_a.pub.begin(), key_a.pub.end(), trusted_both.begin());
    std::copy(key_b.pub.begin(), key_b.pub.end(), trusted_both.begin() + 64);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, trusted_both, false, true);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, key_a, listener_kp.pub, false);

    SRTSOCKET mirror = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        mirror = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });

    // Member 1 creates mirror bound to key_a.key_id.
    SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep1.weight = 10;
    REQUIRE(srt_connect_group(caller_group.handle, &ep1, 1) != SRT_ERROR);
    acceptor.join();
    SocketCloser mirror_guard {mirror};
    REQUIRE(mirror != SRT_INVALID_SOCK);

    // Member 2 with the SAME key_a joins the SAME mirror cleanly.
    SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep2.weight = 20;
    REQUIRE(srt_connect_group(caller_group.handle, &ep2, 1) != SRT_ERROR);

    REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
        std::array<SRT_SOCKGROUPDATA, 4> rows {};
        size_t count = rows.size();
        return srt_group_data(mirror, rows.data(), &count) == 2
            && rows[0].sockstate == SRTS_CONNECTED
            && rows[1].sockstate == SRTS_CONNECTED;
    }));

    // Verify GroupRegistry rejects a JOIN onto the same mirror from key_b!
    std::uint32_t current_seq = 0U;
    {
        const auto mirror_rec = GroupRegistry::instance().find(mirror);
        REQUIRE(mirror_rec != nullptr);
        std::lock_guard lock(mirror_rec->mutex);
        current_seq = mirror_rec->next_receive_sequence;
    }
    GroupRegistry::MirrorDescription rejected_desc {};
    GroupRegistry::MirrorExtensions wrong_principal {
        .peer_auth_group_bound = true,
        .peer_auth_key_id = key_b.key_id,
    };
    REQUIRE(!GroupRegistry::instance().prepare_mirror(listener.handle,
        caller_group.handle, SRT_GTYPE_BROADCAST, current_seq, rejected_desc,
        0U, wrong_principal));

    // And same principal succeeds in prepare_mirror.
    GroupRegistry::MirrorDescription same_desc {};
    GroupRegistry::MirrorExtensions same_principal {
        .peer_auth_group_bound = true,
        .peer_auth_key_id = key_a.key_id,
    };
    REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
        caller_group.handle, SRT_GTYPE_BROADCAST, current_seq, same_desc, 0U,
        same_principal));
    REQUIRE_EQ(same_desc.group, mirror);
    REQUIRE(!same_desc.created);
}

TEST(m2_group_bound_deferred_admission_hold_commit_and_ended)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(40);
    const auto listener_kp = make_keypair(41);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);

    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   listener.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE(watch.watch != nullptr);
#ifndef _WIN32
    REQUIRE(poll_fd >= 0);
#endif

    DeferredCallbackConfig cb_cfg;
    cb_cfg.next_ticket_id = 42U;
    cb_cfg.ttl_ns = 5'000'000'000ULL;
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, deferred_listen_callback, &cb_cfg),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, listener_kp.pub, false);

    SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep.weight = 50;
    const int member_sock = srt_connect_group(caller_group.handle, &ep, 1);
    REQUIRE(member_sock != SRT_ERROR);

    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    PreparedCloser prepared;
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                   watch.watch, &prepared.member, &snap, sizeof(snap)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE(prepared.member != nullptr);
    REQUIRE_EQ(snap.relay_ticket_id, 42ULL);
    REQUIRE_EQ(snap.agreed_flags, std::uint8_t {0x05});
    REQUIRE_EQ(snap.first_member, std::uint8_t {1});
    REQUIRE_EQ(
        snap.group_type, static_cast<std::uint32_t>(SRT_GTYPE_BROADCAST));
    REQUIRE_EQ(snap.weight, std::uint16_t {50});
    REQUIRE(
        std::memcmp(snap.verified_key_id, caller_kp.key_id.data(), 32) == 0);
    REQUIRE(std::memcmp(snap.verified_peer_public_key, caller_kp.pub.data(), 64)
        == 0);

    // Pre-commit hold: mirror has 0 visible members and caller stays uncommitted.
    std::array<SRT_SOCKGROUPDATA, 4> rows {};
    size_t count = rows.size();
    REQUIRE_EQ(
        srt_group_data(snap.listener_group_socket, rows.data(), &count), 0);
    REQUIRE_EQ(count, 0U);

    // Caller sends pre-commit DATA: listener drops it before decryption and
    // emits zero ACKs, so caller remains uncommitted.
    const std::string pre_msg = "pre-commit-dropped-payload";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, pre_msg.data(),
                   static_cast<int>(pre_msg.size()), &ctrl),
        static_cast<int>(pre_msg.size()));
    std::this_thread::sleep_for(std::chrono::milliseconds {80});

    const auto caller_rec = SocketRegistry::instance().find(member_sock);
    REQUIRE(caller_rec != nullptr);
    std::shared_ptr<ConnectionRuntime> caller_rt;
    {
        std::lock_guard lock(caller_rec->mutex);
        caller_rt = caller_rec->runtime;
    }
    REQUIRE(caller_rt != nullptr);
    REQUIRE(!caller_rt->caller_committed());

    const auto listener_rec =
        SocketRegistry::instance().find(snap.member_socket);
    REQUIRE(listener_rec != nullptr);
    std::shared_ptr<ConnectionRuntime> listener_rt;
    {
        std::lock_guard lock(listener_rec->mutex);
        listener_rt = listener_rec->runtime;
    }
    REQUIRE(listener_rt != nullptr);
    REQUIRE(!listener_rt->has_received_data());
    REQUIRE_EQ(listener_rt->statistics(false, false)
                   .total.receiver_undecryptable.packets,
        0U);

    // No ended events while pending.
    ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                   watch.watch, &ended, sizeof(ended)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);

    // Commit member -> mirror opens, member becomes visible, commit ACK flows.
    SocketCloser mirror_guard {snap.listener_group_socket};
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
        ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED);

    REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
        return caller_rt->caller_committed();
    }));

    count = rows.size();
    REQUIRE_EQ(
        srt_group_data(snap.listener_group_socket, rows.data(), &count), 1);
    REQUIRE_EQ(rows[0].sockstate, SRTS_CONNECTED);

    // Post-commit payload arrives cleanly (if the caller retransmitted pre_msg
    // after commit, drain it and confirm post_msg arrives intact).
    const std::string post_msg = "post-commit-delivered-payload";
    ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, post_msg.data(),
                   static_cast<int>(post_msg.size()), &ctrl),
        static_cast<int>(post_msg.size()));
    std::string received;
    bool got_post = false;
    for (int attempt = 0; attempt < 4 && !got_post; ++attempt) {
        const int n = recv_expected_message(snap.listener_group_socket,
            received, std::chrono::milliseconds {1500});
        REQUIRE(n > 0);
        if (received == post_msg) {
            got_post = true;
        } else {
            REQUIRE_EQ(received, pre_msg);
        }
    }
    REQUIRE(got_post);

    // Closing caller emits exactly ONE ended event onto the watch.
    REQUIRE_EQ(srt_close(caller_group.handle), 0);
    caller_group.handle = SRT_INVALID_SOCK;
    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                   watch.watch, &ended, sizeof(ended)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(ended.relay_ticket_id, 42ULL);
    REQUIRE_EQ(ended.member_generation, snap.member_generation);
    REQUIRE_EQ(ended.member_socket, snap.member_socket);
    REQUIRE_EQ(ended.listener_group_socket, snap.listener_group_socket);
    REQUIRE_EQ(ended.reason, ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY);
    REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                   watch.watch, &ended, sizeof(ended)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
}

TEST(m2_group_bound_deferred_cancel_expiry_and_precommit_shutdown)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(50);
    const auto listener_kp = make_keypair(51);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);

    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   listener.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);

    DeferredCallbackConfig cb_cfg;
    cb_cfg.next_ticket_id = 500U;
    cb_cfg.ttl_ns = 5'000'000'000ULL;
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, deferred_listen_callback, &cb_cfg),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    // Subtest A: cancel_v1 retires uncommitted member and empty mirror, 0 ended.
    {
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false);
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);

        REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        PreparedCloser prepared;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                       watch.watch, &prepared.member, &snap, sizeof(snap)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE_EQ(robotweax_srt_group_admission_cancel_v1(prepared.member),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
            ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        REQUIRE(GroupRegistry::instance().find(snap.listener_group_socket)
            == nullptr);
        ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                       watch.watch, &ended, sizeof(ended)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
    }

    // Subtest B: short ticket deadline expires and retires uncommitted mirror.
    {
        cb_cfg.ttl_ns = 250'000'000ULL; // 250 ms
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false);
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);

        REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        PreparedCloser prepared;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                       watch.watch, &prepared.member, &snap, sizeof(snap)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds {350});
        const int32_t commit_rc =
            robotweax_srt_group_admission_commit_v1(prepared.member);
        REQUIRE(commit_rc == ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED
            || commit_rc == ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {1000}, [&] {
            return GroupRegistry::instance().find(snap.listener_group_socket)
                == nullptr;
        }));
        ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                       watch.watch, &ended, sizeof(ended)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
    }

    // Subtest C: caller sends 0x7f05(SHUTDOWN) before commit -> commit returns
    // CLOSED, empty mirror cleaned up, 0 ended events.
    {
        cb_cfg.ttl_ns = 5'000'000'000ULL;
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false);
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);

        REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        PreparedCloser prepared;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                       watch.watch, &prepared.member, &snap, sizeof(snap)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE_EQ(srt_close(caller_group.handle), 0);
        caller_group.handle = SRT_INVALID_SOCK;
        REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
            return GroupRegistry::instance().find(snap.listener_group_socket)
                == nullptr;
        }));
        REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
            ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                       watch.watch, &ended, sizeof(ended)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
    }
}

TEST(m2_group_bound_caller_commit_timeout_and_sibling_survival)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(60);
    const auto listener_kp = make_keypair(61);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);

    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   listener.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);

    // Defer BOTH members; commit member 1, hold member 2 uncommitted past T_caller.
    DeferredCallbackConfig cb_cfg;
    cb_cfg.next_ticket_id = 600U;
    cb_cfg.ttl_ns = 10'000'000'000ULL;
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, deferred_listen_callback, &cb_cfg),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, listener_kp.pub, false);
    const int commit_timeout_ms = 1'000;
    REQUIRE_EQ(srt_setsockflag(caller_group.handle,
                   SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &commit_timeout_ms,
                   sizeof(commit_timeout_ms)),
        0);

    // Connect member 1 and commit immediately.
    SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    const int m1 = srt_connect_group(caller_group.handle, &ep1, 1);
    REQUIRE(m1 != SRT_ERROR);

    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    PreparedCloser p1;
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap1 {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                   watch.watch, &p1.member, &snap1, sizeof(snap1)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    SocketCloser mirror_guard {snap1.listener_group_socket};
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(p1.member),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);

    // Connect member 2 and leave it uncommitted past 1,000 ms.
    SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    const int m2 = srt_connect_group(caller_group.handle, &ep2, 1);
    REQUIRE(m2 != SRT_ERROR);

    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    PreparedCloser p2;
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap2 {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                   watch.watch, &p2.member, &snap2, sizeof(snap2)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(snap2.first_member, std::uint8_t {0});
    REQUIRE_EQ(snap2.listener_group_socket, snap1.listener_group_socket);

    // Member 2 caller MUST hit its 1,000 ms commit deadline and break, while
    // member 1 stays connected and continues delivering payloads cleanly!
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2500}, [&] {
        const auto st = srt_getsockstate(m2);
        return st == SRTS_BROKEN || st == SRTS_CLOSED || st == SRTS_NONEXIST;
    }));
    REQUIRE_EQ(srt_getsockstate(m1), SRTS_CONNECTED);

    const std::string survivor_msg = "sibling-member-survives-commit-timeout";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, survivor_msg.data(),
                   static_cast<int>(survivor_msg.size()), &ctrl),
        static_cast<int>(survivor_msg.size()));
    std::string received;
    REQUIRE_EQ(recv_expected_message(snap1.listener_group_socket, received,
                   std::chrono::milliseconds {1500}),
        static_cast<int>(survivor_msg.size()));
    REQUIRE_EQ(received, survivor_msg);
}

TEST(m2_group_bound_commit_ack_retry_ackack_only_and_single_packet_guard)
{
    // Part A: deterministic 100 ms ACKACK-only commit-ACK retry loop
    // (Gate 1 r5f §5.1 & §5.2.4 #1).
    {
        const auto caller_kp = make_keypair(70);
        const auto listener_kp = make_keypair(71);

        auto make_opts = [](const KeyPair& local_kp, const KeyPair& peer_kp) {
            SocketOptions opts;
            REQUIRE_EQ(opts.set_passphrase("commit-ack-retry-passphrase"),
                Error::none);
            REQUIRE_EQ(opts.set(SocketOption::crypto_mode, 2), Error::none);
            REQUIRE_EQ(
                opts.set(SocketOption::session_authentication, 1), Error::none);
            REQUIRE_EQ(
                opts.set_peer_authentication_key(local_kp.scalar), Error::none);
            REQUIRE_EQ(
                opts.set_peer_authentication_trusted(peer_kp.pub), Error::none);
            REQUIRE_EQ(opts.set(SocketOption::peer_authentication_policy, 1),
                Error::none);
            return opts;
        };

        const auto caller_opts = make_opts(caller_kp, listener_kp);
        const auto listener_opts = make_opts(listener_kp, caller_kp);

        HandshakeMachine::Configuration c_hs_cfg {};
        c_hs_cfg.role = ConnectionRole::caller;
        c_hs_cfg.local_socket_id = 101U;
        c_hs_cfg.initial_sequence = SequenceNumber {1'000U};
        c_hs_cfg.extension_parameters = caller_opts.handshake_parameters();
        c_hs_cfg.minimum_peer_srt_version = 0x010000U;
        c_hs_cfg.has_group_membership = true;
        c_hs_cfg.group_membership = {
            .group_id = 0x4000'0010U,
            .type = GroupType::broadcast,
            .flags = 0U,
            .weight = 10U,
        };

        HandshakeMachine::Configuration l_hs_cfg {};
        l_hs_cfg.role = ConnectionRole::listener;
        l_hs_cfg.local_socket_id = 202U;
        l_hs_cfg.initial_sequence = SequenceNumber {2'000U};
        l_hs_cfg.extension_parameters = listener_opts.handshake_parameters();
        l_hs_cfg.minimum_peer_srt_version = 0x010000U;
        l_hs_cfg.cookie_generator =
            +[](const robotweax::srt::Handshake&, void*) noexcept {
                return 0x2233'4455U;
            };
        l_hs_cfg.group_membership_negotiator =
            +[](const GroupMembership& proposed, GroupMembership& response,
                 void*) noexcept {
                response = proposed;
                response.group_id = 0x4000'0020U;
                return true;
            };

        PeerAuthenticationHandshake c_hs(c_hs_cfg, caller_opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, true, false);
        PeerAuthenticationHandshake l_hs(l_hs_cfg, listener_opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, true, false);
        const auto hs_now = std::chrono::steady_clock::now();
        const auto hs_deadline = hs_now + std::chrono::seconds {5};
        auto l_step = l_hs.start(hs_now, hs_deadline);
        REQUIRE(!l_step.failed);
        auto c_step = c_hs.start(hs_now, hs_deadline);
        REQUIRE(!c_step.failed);
        std::deque<std::vector<std::byte>> to_l, to_c;
        for (std::size_t i = 0; i < c_step.size; ++i) {
            const auto v = c_step.outgoing[i].view();
            to_l.emplace_back(v.begin(), v.end());
        }
        for (int round = 0; round < 16 && (!to_l.empty() || !to_c.empty());
            ++round) {
            while (!to_l.empty()) {
                auto msg = std::move(to_l.front());
                to_l.pop_front();
                auto r = l_hs.receive(msg, hs_now);
                REQUIRE(!r.failed);
                for (std::size_t i = 0; i < r.size; ++i) {
                    const auto v = r.outgoing[i].view();
                    to_c.emplace_back(v.begin(), v.end());
                }
            }
            while (!to_c.empty()) {
                auto msg = std::move(to_c.front());
                to_c.pop_front();
                auto r = c_hs.receive(msg, hs_now);
                REQUIRE(!r.failed);
                for (std::size_t i = 0; i < r.size; ++i) {
                    const auto v = r.outgoing[i].view();
                    to_l.emplace_back(v.begin(), v.end());
                }
            }
        }
        REQUIRE(c_hs.ready(hs_now));
        REQUIRE(l_hs.ready(hs_now));
        auto caller_crypto = c_hs.release_crypto(hs_now);
        auto listener_crypto = l_hs.release_crypto(hs_now);
        REQUIRE(caller_crypto != nullptr);
        REQUIRE(listener_crypto != nullptr);

        struct Capture {
            std::deque<std::vector<std::byte>> packets;
        };
        Capture caller_out, listener_out;
        const auto capture_hook = [](std::span<const std::byte> bytes,
                                      IpEndpoint,
                                      void* ctx) noexcept -> UdpIoResult {
            auto* cap = static_cast<Capture*>(ctx);
            cap->packets.emplace_back(bytes.begin(), bytes.end());
            return {.bytes_transferred = bytes.size()};
        };

        auto caller_ch = std::make_shared<DatagramChannel>();
        auto listener_ch = std::make_shared<DatagramChannel>();
        caller_ch->set_send_hook_for_testing(capture_hook, &caller_out);
        listener_ch->set_send_hook_for_testing(capture_hook, &listener_out);

        std::uint64_t fake_now = 10'000U;
        const auto clock_fn = [](void* ctx) noexcept -> std::uint64_t {
            return *static_cast<std::uint64_t*>(ctx);
        };

        IpEndpoint caller_ep = IpEndpoint::loopback(41001U);
        IpEndpoint listener_ep = IpEndpoint::loopback(41002U);
        const auto origin = std::chrono::steady_clock::now();

        ConnectionRuntime caller_rt({
            .channel = caller_ch,
            .peer = listener_ep,
            .local_socket_id = 101U,
            .peer_socket_id = 202U,
            .initial_sequence = SequenceNumber {1'000U},
            .peer_initial_sequence = SequenceNumber {2'000U},
            .has_distinct_peer_initial_sequence = true,
            .options = caller_opts,
            .origin = origin,
            .handshake_arrival_microseconds = fake_now,
            .crypto = caller_crypto,
            .now_function = clock_fn,
            .now_context = &fake_now,
            .group_bound_peer_auth = true,
            .group_bound_caller = true,
            .group_commit_timeout_milliseconds = 5'000,
        });
        ConnectionRuntime listener_rt({
            .channel = listener_ch,
            .peer = caller_ep,
            .local_socket_id = 202U,
            .peer_socket_id = 101U,
            .initial_sequence = SequenceNumber {2'000U},
            .peer_initial_sequence = SequenceNumber {1'000U},
            .has_distinct_peer_initial_sequence = true,
            .options = listener_opts,
            .origin = origin,
            .handshake_arrival_microseconds = fake_now,
            .crypto = listener_crypto,
            .now_function = clock_fn,
            .now_context = &fake_now,
            .group_bound_peer_auth = true,
            .group_bound_caller = false,
        });

        REQUIRE(!caller_rt.caller_committed());
        REQUIRE(!listener_rt.commit_ack_pending());

        // 1. Listener commits -> emits commit Full ACK #1. DROP it!
        listener_rt.notify_group_bound_committed(SequenceNumber {1'000U});
        REQUIRE(listener_rt.commit_ack_pending());
        REQUIRE_EQ(listener_out.packets.size(), 1U);
        const auto dropped_ack_1 = std::move(listener_out.packets.front());
        listener_out.packets.pop_front();

        // 2. Caller queues and transmits one pre-observation DATA packet;
        //    deliver it to listener and verify DATA NEVER cancels retries!
        const std::array<std::byte, 8> payload {std::byte {1}, std::byte {2},
            std::byte {3}, std::byte {4}, std::byte {5}, std::byte {6},
            std::byte {7}, std::byte {8}};
        const auto queued = caller_rt.queue_group_message(
            payload, SequenceNumber {1'000U}, 1U, 0, true, -1);
        REQUIRE_EQ(
            queued.status, robotweax::srt::compat::MessageIoStatus::success);
        (void)caller_rt.poll();
        REQUIRE(!caller_out.packets.empty());
        while (!caller_out.packets.empty()) {
            const auto pkt =
                robotweax::srt::decode_packet(caller_out.packets.front());
            REQUIRE(pkt);
            listener_rt.process_packet(pkt.packet, caller_ep);
            caller_out.packets.pop_front();
        }
        // Listener MUST still have commit_ack_pending_ == true despite DATA!
        REQUIRE(listener_rt.commit_ack_pending());
        REQUIRE(!caller_rt.caller_committed());
        listener_out.packets
            .clear(); // Discard any intermediate light/periodic ACK.

        // 3. Advance clock by +100 ms and poll listener -> emits fresh retry #2!
        fake_now += 100'000U;
        (void)listener_rt.poll();
        REQUIRE(!listener_out.packets.empty());
        const auto retry_ack_2 = listener_out.packets.front();
        REQUIRE(
            retry_ack_2 != dropped_ack_1); // Fresh ACP1 counter & ACK number!

        // 4. Deliver retry #2 to idle caller -> commits caller and emits ACKACK!
        while (!listener_out.packets.empty()) {
            const auto pkt =
                robotweax::srt::decode_packet(listener_out.packets.front());
            REQUIRE(pkt);
            caller_rt.process_packet(pkt.packet, listener_ep);
            listener_out.packets.pop_front();
        }
        REQUIRE(caller_rt.caller_committed());
        REQUIRE(!caller_out.packets.empty());

        // 5. Deliver caller's 0x7f05(ACKACK) to listener -> stops retries!
        while (!caller_out.packets.empty()) {
            const auto pkt =
                robotweax::srt::decode_packet(caller_out.packets.front());
            REQUIRE(pkt);
            listener_rt.process_packet(pkt.packet, caller_ep);
            caller_out.packets.pop_front();
        }
        REQUIRE(!listener_rt.commit_ack_pending());

        // 6. Advancing +200 ms emits no further commit-ACK retries.
        listener_out.packets.clear();
        fake_now += 200'000U;
        (void)listener_rt.poll();
        REQUIRE(!listener_rt.commit_ack_pending());
    }

    // Part B: Single-packet Live effective_member_payload_size guard
    // (Gate 1 r5f §5.2.3 #5 & §5.2.4 #12).
    {
        SrtSessionGuard guard;
        const auto caller_kp = make_keypair(72);
        const auto listener_kp = make_keypair(73);

        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, false, true, 20, 1456);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(caller_group.handle, caller_kp,
            listener_kp.pub, false, false, 20, 1456);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);
        acceptor.join();
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        std::vector<char> payload(1456, 'A');
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        // 0 bytes -> SRT_EINVALMSGAPI.
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(), 0, &ctrl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        // 1,441 bytes (GCM tag 2-packet split boundary) -> SRT_EINVALMSGAPI.
        REQUIRE_EQ(
            srt_sendmsg2(caller_group.handle, payload.data(), 1441, &ctrl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        // 1,456 bytes -> SRT_EINVALMSGAPI.
        REQUIRE_EQ(
            srt_sendmsg2(caller_group.handle, payload.data(), 1456, &ctrl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        // 1,440 bytes (exact IPv4 AES-GCM single-packet max) -> succeeds as 1 packet.
        ctrl = srt_msgctrl_default;
        REQUIRE_EQ(
            srt_sendmsg2(caller_group.handle, payload.data(), 1440, &ctrl),
            1440);
        std::string received;
        REQUIRE_EQ(recv_expected_message(accepted_group, received,
                       std::chrono::milliseconds {1500}),
            1440);
        REQUIRE_EQ(received.size(), 1440U);
    }
}

namespace robotweax::srt::compat {
struct M2GroupBoundTestAccess {
    static std::uint64_t tx_kek_wraps(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.crypto_ != nullptr
            ? runtime.crypto_->peer_auth_tx_kek_wraps()
            : 0U;
    }

    static std::uint64_t total_failed_gcm_opens(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        if (runtime.crypto_ == nullptr) {
            return 0U;
        }
        return runtime.crypto_->receive_key_failed_gcm_opens(
                   robotweax::srt::EncryptionKey::even)
            + runtime.crypto_->receive_key_failed_gcm_opens(
                robotweax::srt::EncryptionKey::odd);
    }

    static SequenceNumber receive_next_ack_sequence(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.session_.receive_buffer().next_ack_sequence();
    }

    static std::uint32_t peer_socket_id(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.peer_socket_id_;
    }

    static IpEndpoint peer_endpoint(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.peer_;
    }

    static Error seal_control_packet(ConnectionRuntime& runtime,
        std::span<const std::byte> bare, std::span<std::byte> out,
        std::size_t& out_size)
    {
        std::lock_guard lock(runtime.mutex_);
        if (runtime.crypto_ == nullptr
            || runtime.crypto_->session_authentication() == nullptr) {
            return Error::cryptographic_failure;
        }
        return runtime.crypto_->session_authentication()->seal_control(
            bare, out, out_size);
    }
};
} // namespace robotweax::srt::compat

namespace {

struct ChannelHookGuard {
    std::shared_ptr<DatagramChannel> channel;
    ~ChannelHookGuard()
    {
        if (channel != nullptr) {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
    }
};

UdpIoResult blackhole_send_hook(
    std::span<const std::byte> bytes, IpEndpoint, void*) noexcept
{
    return {.bytes_transferred = bytes.size()};
}

// Simulates a complete bidirectional link cut on `primary_sock`: drops all
// caller->listener packets on `primary_ch` and drops all listener->caller
// packets addressed to `primary_sock` on `listener_ch` while forwarding every
// sibling member's packets untouched.
struct BidirectionalPrimaryBlackhole {
    struct ListenerContext {
        DatagramChannel* channel = nullptr;
        std::uint32_t drop_dest_socket_id = 0;
    };

    ListenerContext listener_ctx {};
    ChannelHookGuard primary_guard {};
    ChannelHookGuard listener_guard {};

    BidirectionalPrimaryBlackhole(
        std::shared_ptr<DatagramChannel> primary_channel,
        std::shared_ptr<DatagramChannel> listener_channel,
        SRTSOCKET primary_socket_id)
        : listener_ctx {.channel = listener_channel.get(),
              .drop_dest_socket_id =
                  static_cast<std::uint32_t>(primary_socket_id)}
        , primary_guard {std::move(primary_channel)}
        , listener_guard {std::move(listener_channel)}
    {
        if (primary_guard.channel != nullptr) {
            primary_guard.channel->set_send_hook_for_testing(
                blackhole_send_hook, nullptr);
        }
        if (listener_guard.channel != nullptr) {
            listener_guard.channel->set_send_hook_for_testing(
                [](std::span<const std::byte> bytes, IpEndpoint peer,
                    void* opaque) noexcept -> UdpIoResult {
                    auto* ctx = static_cast<ListenerContext*>(opaque);
                    if (bytes.size() >= 16U) {
                        const std::uint32_t dest_id =
                            (static_cast<std::uint32_t>(
                                 std::to_integer<std::uint8_t>(bytes[12]))
                                << 24U)
                            | (static_cast<std::uint32_t>(
                                   std::to_integer<std::uint8_t>(bytes[13]))
                                << 16U)
                            | (static_cast<std::uint32_t>(
                                   std::to_integer<std::uint8_t>(bytes[14]))
                                << 8U)
                            | static_cast<std::uint32_t>(
                                std::to_integer<std::uint8_t>(bytes[15]));
                        if (dest_id == ctx->drop_dest_socket_id) {
                            return {.bytes_transferred = bytes.size()};
                        }
                    }
                    return ctx->channel->socket.send_to(bytes, peer);
                },
                &listener_ctx);
        }
    }
};

std::vector<SRTSOCKET> group_member_handles(SRTSOCKET group)
{
    const auto record = GroupRegistry::instance().find(group);
    if (record == nullptr) {
        return {};
    }
    std::lock_guard lock(record->mutex);
    std::vector<SRTSOCKET> ids;
    ids.reserve(record->members.size());
    for (const auto& entry : record->members) {
        ids.push_back(entry.public_data.id);
    }
    return ids;
}

std::shared_ptr<ConnectionRuntime> member_runtime(SRTSOCKET member_id)
{
    const auto sr = SocketRegistry::instance().find(member_id);
    if (sr == nullptr) {
        return nullptr;
    }
    std::lock_guard lock(sr->mutex);
    return sr->runtime;
}

std::shared_ptr<ConnectionRuntime> wait_member_runtime(SRTSOCKET member_id)
{
    std::shared_ptr<ConnectionRuntime> runtime;
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
        runtime = member_runtime(member_id);
        return runtime != nullptr;
    }));
    return runtime;
}

std::shared_ptr<DatagramChannel> member_channel(SRTSOCKET member_id)
{
    const auto sr = SocketRegistry::instance().find(member_id);
    if (sr == nullptr) {
        return nullptr;
    }
    std::lock_guard lock(sr->mutex);
    return sr->channel;
}

struct ReaderJoinGuard {
    std::thread& thread;
    SRTSOCKET& group_to_close;
    ~ReaderJoinGuard()
    {
        if (thread.joinable()) {
            if (group_to_close != SRT_INVALID_SOCK) {
                (void)srt_close(group_to_close);
                group_to_close = SRT_INVALID_SOCK;
            }
            thread.join();
        }
    }
};

void set_refresh_params(SRTSOCKET handle, int refresh_rate, int preannounce)
{
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_KMREFRESHRATE, &refresh_rate,
                   sizeof(refresh_rate)),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_KMPREANNOUNCE, &preannounce,
                   sizeof(preannounce)),
        0);
}

bool acp1_is_active(SRTSOCKET handle)
{
    bool active = false;
    int size = static_cast<int>(sizeof(active));
    return srt_getsockflag(handle, SRTO_ROBOTWEAX_ACP1_ACTIVE, &active, &size)
        == 0
        && size == static_cast<int>(sizeof(active)) && active;
}

} // namespace

TEST(m2_group_bound_live_backup_failover_after_idle_retirements)
{
    // Gate 1 r5f §5.4 live Backup failover: hold a committed standby across
    // multiple #610 idle prefix retirements (at most one idle rotation in the
    // uninterrupted idle stretch), then blackhole the primary and verify exact
    // message-boundary takeover delivering the first eligible replay packet
    // with zero key-mismatch drops and zero unauthenticated failover.
    robotweax::srt::peer_auth_test::ScopedMinimumRefreshRateOverride
        refresh_override {64U};
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(80);
    const auto listener_kp = make_keypair(81);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true, 120);
    set_refresh_params(listener.handle, 64, 16);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BACKUP)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, listener_kp.pub, false, false, 120);
    set_refresh_params(caller_group.handle, 64, 16);
    const int min_stable_ms = 60;
    REQUIRE_EQ(srt_setsockflag(caller_group.handle, SRTO_GROUPMINSTABLETIMEO,
                   &min_stable_ms, sizeof(min_stable_ms)),
        0);

    SRTSOCKET accepted_group = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted_group = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });
    SRT_SOCKGROUPCONFIG primary_ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    primary_ep.weight = 20;
    const SRTSOCKET primary_sock =
        srt_connect_group(caller_group.handle, &primary_ep, 1);
    if (primary_sock == SRT_ERROR) {
        (void)srt_close(listener.handle);
        listener.handle = SRT_INVALID_SOCK;
    }
    acceptor.join();
    REQUIRE(primary_sock != SRT_ERROR);
    SocketCloser accepted_guard {accepted_group};
    REQUIRE(accepted_group != SRT_INVALID_SOCK);

    SRT_SOCKGROUPCONFIG standby_ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    standby_ep.weight = 10;
    const SRTSOCKET standby_sock =
        srt_connect_group(caller_group.handle, &standby_ep, 1);
    REQUIRE(standby_sock != SRT_ERROR);

    const auto primary_rt = wait_member_runtime(primary_sock);
    const auto standby_rt = wait_member_runtime(standby_sock);
    const auto primary_ch = member_channel(primary_sock);
    const auto standby_ch = member_channel(standby_sock);
    REQUIRE(primary_ch != nullptr);
    REQUIRE(standby_ch != nullptr);
    REQUIRE(primary_ch != standby_ch);

    // Wait until both members are caller-committed.
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
        return primary_rt->caller_committed() && standby_rt->caller_committed();
    }));

    // Send 140 messages on primary (> 2x R=64), letting receiver drain them so
    // the committed standby experiences multiple #610 idle prefix retirements.
    constexpr int pre_count = 140;
    constexpr int post_count = 30;
    std::atomic_bool recv_ok {true};
    std::atomic<int> received_count {0};
    std::thread reader([&] {
        for (int i = 0; i < pre_count + post_count; ++i) {
            std::string got;
            const std::string expected = "x4-live-" + std::to_string(i);
            if (recv_expected_message(
                    accepted_group, got, std::chrono::milliseconds {4000})
                    != static_cast<int>(expected.size())
                || got != expected) {
                recv_ok.store(false, std::memory_order_relaxed);
                return;
            }
            received_count.store(i + 1, std::memory_order_release);
        }
    });
    ReaderJoinGuard reader_guard {reader, accepted_guard.handle};

    for (int i = 0; i < pre_count; ++i) {
        const std::string payload = "x4-live-" + std::to_string(i);
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                       static_cast<int>(payload.size()), &ctrl),
            static_cast<int>(payload.size()));
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    REQUIRE(wait_for_condition(std::chrono::milliseconds {3000}, [&] {
        return received_count.load(std::memory_order_acquire) >= pre_count
            || !recv_ok.load(std::memory_order_relaxed);
    }));
    REQUIRE(recv_ok.load(std::memory_order_relaxed));

    // Confirm #610 bounded idle standby wraps to at most 1 idle rotation
    // across the continuous idle stretch (setup=1 + at most 1 idle rotation).
    const std::uint64_t standby_wraps_pre =
        robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(
            *standby_rt);
    REQUIRE(standby_wraps_pre >= 1U);
    REQUIRE(standby_wraps_pre <= 2U);

    // Blackhole primary's link bidirectionally and continue sending messages
    // #140..#169. The first post-blackhole message (#140) becomes the first
    // eligible replay packet that standby must deliver on an exact message
    // boundary.
    {
        const auto listener_members = group_member_handles(accepted_group);
        REQUIRE(!listener_members.empty());
        const auto listener_ch = member_channel(listener_members.front());
        REQUIRE(listener_ch != nullptr);
        BidirectionalPrimaryBlackhole blackhole {
            primary_ch, listener_ch, primary_sock};

        for (int i = pre_count; i < pre_count + post_count; ++i) {
            const std::string payload = "x4-live-" + std::to_string(i);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                           static_cast<int>(payload.size()), &ctrl),
                static_cast<int>(payload.size()));
            std::this_thread::sleep_for(std::chrono::milliseconds {10});
        }

        const auto caller_rec =
            GroupRegistry::instance().find(caller_group.handle);
        REQUIRE(caller_rec != nullptr);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {3000}, [&] {
            std::lock_guard lock(caller_rec->mutex);
            return caller_rec->active_send_member == standby_sock
                && caller_rec->probe_send_member != standby_sock;
        }));
        // Keep the primary unavailable until every expected message arrives.
        reader.join();
        REQUIRE(recv_ok.load(std::memory_order_relaxed));
        REQUIRE_EQ(received_count.load(std::memory_order_acquire),
            pre_count + post_count);
    }

    // Verify authenticated failover (caller_committed + ACP1 active) and zero
    // GCM key-mismatch failed opens across listener mirror members.
    REQUIRE(standby_rt->caller_committed());
    REQUIRE(acp1_is_active(caller_group.handle));
    REQUIRE(acp1_is_active(accepted_group));
    for (const auto listener_member : group_member_handles(accepted_group)) {
        const auto rt = member_runtime(listener_member);
        if (rt != nullptr) {
            REQUIRE_EQ(robotweax::srt::compat::M2GroupBoundTestAccess::
                           total_failed_gcm_opens(*rt),
                0U);
        }
    }
}

TEST(m2_group_bound_rotation_past_refresh_boundary_and_member_kek_cap)
{
    robotweax::srt::peer_auth_test::ScopedMinimumRefreshRateOverride
        refresh_override {64U};

    // Part A: Broadcast GROUP_BOUND (0x05) rotates both members repeatedly past
    // the refresh boundary (R=64, preannounce=16) under live media.
    {
        SrtSessionGuard guard;
        const auto caller_kp = make_keypair(82);
        const auto listener_kp = make_keypair(83);

        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, false, true, 80);
        set_refresh_params(listener.handle, 64, 16);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false, false, 80);
        set_refresh_params(caller_group.handle, 64, 16);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        const SRTSOCKET m1 = srt_connect_group(caller_group.handle, &ep1, 1);
        if (m1 == SRT_ERROR) {
            (void)srt_close(listener.handle);
            listener.handle = SRT_INVALID_SOCK;
        }
        acceptor.join();
        REQUIRE(m1 != SRT_ERROR);
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        const SRTSOCKET m2 = srt_connect_group(caller_group.handle, &ep2, 1);
        REQUIRE(m2 != SRT_ERROR);

        const auto rt1 = wait_member_runtime(m1);
        const auto rt2 = wait_member_runtime(m2);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
            return rt1->caller_committed() && rt2->caller_committed();
        }));

        constexpr int total = 210;
        std::atomic_bool recv_ok {true};
        std::thread reader([&] {
            for (int i = 0; i < total; ++i) {
                std::string got;
                const std::string expected = "x5-bcast-" + std::to_string(i);
                if (recv_expected_message(
                        accepted_group, got, std::chrono::milliseconds {4000})
                        != static_cast<int>(expected.size())
                    || got != expected) {
                    recv_ok.store(false, std::memory_order_relaxed);
                    return;
                }
            }
        });
        ReaderJoinGuard reader_guard {reader, accepted_guard.handle};
        for (int i = 0; i < total; ++i) {
            const std::string payload = "x5-bcast-" + std::to_string(i);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                           static_cast<int>(payload.size()), &ctrl),
                static_cast<int>(payload.size()));
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        reader.join();
        REQUIRE(recv_ok.load(std::memory_order_relaxed));
        REQUIRE(
            robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(*rt1)
            >= 3U);
        REQUIRE(
            robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(*rt2)
            >= 3U);
    }

    // Part B: Backup GROUP_BOUND (0x07 passwordless) rotates before and across
    // a live primary-blackhole failover.
    {
        SrtSessionGuard guard;
        const auto caller_kp = make_keypair(84);
        const auto listener_kp = make_keypair(85);

        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, true, true, 120);
        set_refresh_params(listener.handle, 64, 16);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BACKUP)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, true, false, 120);
        set_refresh_params(caller_group.handle, 64, 16);
        const int min_stable_ms = 60;
        REQUIRE_EQ(
            srt_setsockflag(caller_group.handle, SRTO_GROUPMINSTABLETIMEO,
                &min_stable_ms, sizeof(min_stable_ms)),
            0);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        ep1.weight = 20;
        const SRTSOCKET primary_sock =
            srt_connect_group(caller_group.handle, &ep1, 1);
        if (primary_sock == SRT_ERROR) {
            (void)srt_close(listener.handle);
            listener.handle = SRT_INVALID_SOCK;
        }
        acceptor.join();
        REQUIRE(primary_sock != SRT_ERROR);
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        ep2.weight = 10;
        const SRTSOCKET standby_sock =
            srt_connect_group(caller_group.handle, &ep2, 1);
        REQUIRE(standby_sock != SRT_ERROR);

        const auto primary_rt = wait_member_runtime(primary_sock);
        const auto standby_rt = wait_member_runtime(standby_sock);
        const auto primary_ch = member_channel(primary_sock);
        REQUIRE(primary_ch != nullptr);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
            return primary_rt->caller_committed()
                && standby_rt->caller_committed();
        }));

        constexpr int half = 140;
        std::atomic_bool recv_ok {true};
        std::atomic<int> got_count {0};
        std::thread reader([&] {
            for (int i = 0; i < 2 * half; ++i) {
                std::string got;
                const std::string expected = "x5-bkp-" + std::to_string(i);
                if (recv_expected_message(
                        accepted_group, got, std::chrono::milliseconds {4000})
                        != static_cast<int>(expected.size())
                    || got != expected) {
                    recv_ok.store(false, std::memory_order_relaxed);
                    return;
                }
                got_count.store(i + 1, std::memory_order_release);
            }
        });
        ReaderJoinGuard reader_guard {reader, accepted_guard.handle};

        for (int i = 0; i < half; ++i) {
            const std::string payload = "x5-bkp-" + std::to_string(i);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                           static_cast<int>(payload.size()), &ctrl),
                static_cast<int>(payload.size()));
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        REQUIRE(wait_for_condition(std::chrono::milliseconds {3000}, [&] {
            return got_count.load(std::memory_order_acquire) >= half
                || !recv_ok.load(std::memory_order_relaxed);
        }));
        REQUIRE(robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(
                    *primary_rt)
            >= 2U);

        {
            const auto listener_members = group_member_handles(accepted_group);
            REQUIRE(!listener_members.empty());
            const auto listener_ch = member_channel(listener_members.front());
            REQUIRE(listener_ch != nullptr);
            BidirectionalPrimaryBlackhole blackhole {
                primary_ch, listener_ch, primary_sock};
            for (int i = half; i < 2 * half; ++i) {
                const std::string payload = "x5-bkp-" + std::to_string(i);
                SRT_MSGCTRL ctrl = srt_msgctrl_default;
                REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                               static_cast<int>(payload.size()), &ctrl),
                    static_cast<int>(payload.size()));
                std::this_thread::sleep_for(std::chrono::milliseconds {2});
            }
            const auto caller_rec =
                GroupRegistry::instance().find(caller_group.handle);
            REQUIRE(caller_rec != nullptr);
            REQUIRE(wait_for_condition(std::chrono::milliseconds {3000}, [&] {
                std::lock_guard lock(caller_rec->mutex);
                return caller_rec->active_send_member == standby_sock;
            }));
            // Keep the primary unavailable until every expected message arrives.
            reader.join();
            REQUIRE(recv_ok.load(std::memory_order_relaxed));
            REQUIRE_EQ(got_count.load(std::memory_order_acquire), 2 * half);
        }
        REQUIRE(robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(
                    *standby_rt)
            >= 3U);
    }

    // Part C: Hook-lowered per-member KEK wrap cap terminates ONLY the
    // exhausted member while its younger sibling stays connected and delivers.
    {
        robotweax::srt::peer_auth_test::ScopedMaximumPeerAuthKekWrapsOverride
            kek_cap_override {3U};
        SrtSessionGuard guard;
        const auto caller_kp = make_keypair(86);
        const auto listener_kp = make_keypair(87);

        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, false, true, 80);
        set_refresh_params(listener.handle, 64, 16);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false, false, 80);
        set_refresh_params(caller_group.handle, 64, 16);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep_a = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        const SRTSOCKET member_a =
            srt_connect_group(caller_group.handle, &ep_a, 1);
        if (member_a == SRT_ERROR) {
            (void)srt_close(listener.handle);
            listener.handle = SRT_INVALID_SOCK;
        }
        acceptor.join();
        REQUIRE(member_a != SRT_ERROR);
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        const auto rt_a = wait_member_runtime(member_a);

        constexpr int phase1 = 118;
        constexpr int phase2 = 80;
        std::atomic_bool recv_ok {true};
        std::atomic<int> got_count {0};
        std::thread reader([&] {
            for (int i = 0; i < phase1 + phase2; ++i) {
                std::string got;
                const std::string expected = "x5-cap-" + std::to_string(i);
                if (recv_expected_message(
                        accepted_group, got, std::chrono::milliseconds {4000})
                        != static_cast<int>(expected.size())
                    || got != expected) {
                    recv_ok.store(false, std::memory_order_relaxed);
                    return;
                }
                got_count.store(i + 1, std::memory_order_release);
            }
        });
        ReaderJoinGuard reader_guard {reader, accepted_guard.handle};

        // Drive member_a through wraps #1 (setup), #2 (at 48), and #3 (at 112)
        // so member_a is at its wrap cap of 3.
        for (int i = 0; i < phase1; ++i) {
            const std::string payload = "x5-cap-" + std::to_string(i);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                           static_cast<int>(payload.size()), &ctrl),
                static_cast<int>(payload.size()));
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
        REQUIRE(wait_for_condition(std::chrono::milliseconds {3000}, [&] {
            return got_count.load(std::memory_order_acquire) >= phase1
                || !recv_ok.load(std::memory_order_relaxed);
        }));
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
            return robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(
                       *rt_a)
                == 3U;
        }));

        // Join sibling member_b with fresh KEK budget (tx_kek_wraps == 1).
        SRT_SOCKGROUPCONFIG ep_b = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        const SRTSOCKET member_b =
            srt_connect_group(caller_group.handle, &ep_b, 1);
        REQUIRE(member_b != SRT_ERROR);
        const auto rt_b = wait_member_runtime(member_b);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
            return rt_b->caller_committed();
        }));
        REQUIRE_EQ(
            robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(*rt_b),
            1U);

        // Sending 80 more messages pushes member_a past wrap #3 (at 176) so
        // member_a fails closed and terminates while sibling member_b stays
        // connected and delivers every remaining message.
        for (int i = phase1; i < phase1 + phase2; ++i) {
            const std::string payload = "x5-cap-" + std::to_string(i);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                           static_cast<int>(payload.size()), &ctrl),
                static_cast<int>(payload.size()));
            std::this_thread::sleep_for(std::chrono::milliseconds {2});
        }
        reader.join();
        REQUIRE(recv_ok.load(std::memory_order_relaxed));
        REQUIRE_EQ(got_count.load(std::memory_order_acquire), phase1 + phase2);

        REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
            const auto state_a = srt_getsockstate(member_a);
            return state_a != SRTS_CONNECTED;
        }));
        REQUIRE_EQ(srt_getsockstate(member_b), SRTS_CONNECTED);
        REQUIRE(
            robotweax::srt::compat::M2GroupBoundTestAccess::tx_kek_wraps(*rt_b)
            <= 3U);
    }
}

TEST(m2_group_bound_spoofed_dropreq_rejected_without_skip_or_replay_retirement)
{
    // Verify that on a live GROUP_BOUND Backup group, unauthenticated, forged,
    // replayed, and wide (~2^29) DROPREQs are all dropped with zero receiver
    // cursor skip and zero shared-replay retirement.
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(88);
    const auto listener_kp = make_keypair(89);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true, 400);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BACKUP)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, listener_kp.pub, false, false, 400);

    SRTSOCKET accepted_group = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted_group = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });
    SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep.weight = 20;
    const SRTSOCKET primary_sock =
        srt_connect_group(caller_group.handle, &ep, 1);
    if (primary_sock == SRT_ERROR) {
        (void)srt_close(listener.handle);
        listener.handle = SRT_INVALID_SOCK;
    }
    acceptor.join();
    REQUIRE(primary_sock != SRT_ERROR);
    SocketCloser accepted_guard {accepted_group};
    REQUIRE(accepted_group != SRT_INVALID_SOCK);

    const auto primary_rt = member_runtime(primary_sock);
    const auto primary_ch = member_channel(primary_sock);
    REQUIRE(primary_rt != nullptr);
    REQUIRE(primary_ch != nullptr);
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
        return primary_rt->caller_committed();
    }));

    const auto listener_members = group_member_handles(accepted_group);
    REQUIRE_EQ(listener_members.size(), 1U);
    const auto listener_rt = member_runtime(listener_members.front());
    REQUIRE(listener_rt != nullptr);

    // Send and receive 5 baseline messages cleanly.
    for (int i = 0; i < 5; ++i) {
        const std::string payload = "x6-base-" + std::to_string(i);
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                       static_cast<int>(payload.size()), &ctrl),
            static_cast<int>(payload.size()));
        std::string got;
        REQUIRE_EQ(recv_expected_message(
                       accepted_group, got, std::chrono::milliseconds {2000}),
            static_cast<int>(payload.size()));
        REQUIRE_EQ(got, payload);
    }

    const auto caller_rec = GroupRegistry::instance().find(caller_group.handle);
    REQUIRE(caller_rec != nullptr);
    std::uint32_t gap_seq = 0;
    {
        std::lock_guard lock(caller_rec->mutex);
        gap_seq = caller_rec->next_send_sequence;
    }
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
        return robotweax::srt::compat::M2GroupBoundTestAccess::
                   receive_next_ack_sequence(*listener_rt)
            == SequenceNumber {gap_seq};
    }));

    // Selectively hold back the DATA packet at gap_seq so receiver holds a real
    // gap at gap_seq while #6..#8 arrive and sender retains gap_seq in replay.
    struct GapDropContext {
        DatagramChannel* channel = nullptr;
        std::uint32_t target_seq = 0;
        std::atomic_bool active {true};
    } drop_ctx {primary_ch.get(), gap_seq, true};

    {
        ChannelHookGuard drop_guard {primary_ch};
        primary_ch->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint peer,
                void* opaque) noexcept -> UdpIoResult {
                auto* ctx = static_cast<GapDropContext*>(opaque);
                if (ctx->active.load(std::memory_order_acquire)
                    && bytes.size() >= 4U
                    && (std::to_integer<std::uint8_t>(bytes[0]) & 0x80U)
                        == 0U) {
                    const std::uint32_t seq =
                        (static_cast<std::uint32_t>(
                             std::to_integer<std::uint8_t>(bytes[0]) & 0x7fU)
                            << 24U)
                        | (static_cast<std::uint32_t>(
                               std::to_integer<std::uint8_t>(bytes[1]))
                            << 16U)
                        | (static_cast<std::uint32_t>(
                               std::to_integer<std::uint8_t>(bytes[2]))
                            << 8U)
                        | static_cast<std::uint32_t>(
                            std::to_integer<std::uint8_t>(bytes[3]));
                    if (seq == ctx->target_seq) {
                        return {.bytes_transferred = bytes.size()};
                    }
                }
                return ctx->channel->socket.send_to(bytes, peer);
            },
            &drop_ctx);

        for (int i = 5; i < 9; ++i) {
            const std::string payload = "x6-gap-" + std::to_string(i);
            SRT_MSGCTRL ctrl = srt_msgctrl_default;
            REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                           static_cast<int>(payload.size()), &ctrl),
                static_cast<int>(payload.size()));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {40});

        const std::uint32_t listener_sock_id =
            robotweax::srt::compat::M2GroupBoundTestAccess::peer_socket_id(
                *primary_rt);
        const IpEndpoint caller_ep =
            robotweax::srt::compat::M2GroupBoundTestAccess::peer_endpoint(
                *listener_rt);

        auto encode_bare_dropreq =
            [&](std::uint32_t first_seq, std::uint32_t last_seq,
                std::array<std::byte, 64>& bare_buf, std::size_t& bare_size) {
                robotweax::srt::DropRequest req {
                    .message_number = 0U,
                    .sequences = {SequenceNumber {first_seq},
                        SequenceNumber {last_seq}},
                };
                std::array<std::byte, 8> payload {};
                const auto enc_p =
                    robotweax::srt::encode_drop_request_payload(req, payload);
                REQUIRE(enc_p);
                robotweax::srt::MutablePacketView pkt {};
                pkt.kind = robotweax::srt::PacketKind::control;
                pkt.control.type = robotweax::srt::ControlType::drop_request;
                pkt.control.type_specific = req.message_number;
                pkt.control.timestamp = PacketTimestamp {5'000U};
                pkt.control.destination_socket_id = listener_sock_id;
                pkt.payload = std::span {payload}.first(enc_p.bytes_written);
                const auto enc = robotweax::srt::encode_packet(pkt, bare_buf);
                REQUIRE(enc);
                bare_size = enc.bytes_written;
            };

        // 1. Unauthenticated bare DROPREQ for [gap_seq .. gap_seq + 3].
        {
            std::array<std::byte, 64> bare {};
            std::size_t bare_size = 0;
            encode_bare_dropreq(gap_seq,
                SequenceNumber {gap_seq}.advanced(3U).value(), bare, bare_size);
            const auto decoded = robotweax::srt::decode_packet(
                std::span {bare}.first(bare_size));
            REQUIRE(decoded);
            listener_rt->process_packet(decoded.packet, caller_ep);
        }

        // 2. Forged 0x7f05(DROPREQ) for [gap_seq .. gap_seq + 3] (corrupted tag).
        {
            std::array<std::byte, 64> bare {};
            std::size_t bare_size = 0;
            encode_bare_dropreq(gap_seq,
                SequenceNumber {gap_seq}.advanced(3U).value(), bare, bare_size);
            std::array<std::byte, 160> sealed {};
            std::size_t sealed_size = 0;
            REQUIRE_EQ(
                robotweax::srt::compat::M2GroupBoundTestAccess::
                    seal_control_packet(*primary_rt,
                        std::span {bare}.first(bare_size), sealed, sealed_size),
                Error::none);
            REQUIRE(sealed_size > 0U);
            sealed[sealed_size - 1U] ^= std::byte {0x01};
            const auto decoded = robotweax::srt::decode_packet(
                std::span {sealed}.first(sealed_size));
            REQUIRE(decoded);
            listener_rt->process_packet(decoded.packet, caller_ep);
        }

        // 3. Replayed 0x7f05(DROPREQ): deliver an authenticated stale DROPREQ
        //    below next_ack_sequence (already delivered, skips nothing), then
        //    replay the exact wire packet and verify outer replay rejection.
        {
            std::array<std::byte, 64> bare {};
            std::size_t bare_size = 0;
            const std::uint32_t prior_seq =
                SequenceNumber {gap_seq}.advanced(SequenceNumber::mask).value();
            encode_bare_dropreq(prior_seq, prior_seq, bare, bare_size);
            std::array<std::byte, 160> sealed {};
            std::size_t sealed_size = 0;
            REQUIRE_EQ(
                robotweax::srt::compat::M2GroupBoundTestAccess::
                    seal_control_packet(*primary_rt,
                        std::span {bare}.first(bare_size), sealed, sealed_size),
                Error::none);
            const auto decoded = robotweax::srt::decode_packet(
                std::span {sealed}.first(sealed_size));
            REQUIRE(decoded);
            listener_rt->process_packet(decoded.packet, caller_ep);
            listener_rt->process_packet(decoded.packet, caller_ep);
        }

        // 4. Wide (~2^29) authenticated 0x7f05(DROPREQ) exceeding
        //    maximum_peer_drop_distance: rejected even with valid key(7) MAC.
        {
            std::array<std::byte, 64> bare {};
            std::size_t bare_size = 0;
            const std::uint32_t wide_last =
                SequenceNumber {gap_seq}.advanced(1U << 29U).value();
            encode_bare_dropreq(gap_seq, wide_last, bare, bare_size);
            std::array<std::byte, 160> sealed {};
            std::size_t sealed_size = 0;
            REQUIRE_EQ(
                robotweax::srt::compat::M2GroupBoundTestAccess::
                    seal_control_packet(*primary_rt,
                        std::span {bare}.first(bare_size), sealed, sealed_size),
                Error::none);
            const auto decoded = robotweax::srt::decode_packet(
                std::span {sealed}.first(sealed_size));
            REQUIRE(decoded);
            listener_rt->process_packet(decoded.packet, caller_ep);
        }

        // Assert zero receiver skip and zero shared-replay retirement.
        REQUIRE_EQ(robotweax::srt::compat::M2GroupBoundTestAccess::
                       receive_next_ack_sequence(*listener_rt),
            SequenceNumber {gap_seq});
        {
            std::lock_guard lock(caller_rec->mutex);
            REQUIRE(SequenceNumber {caller_rec->replay_acknowledged_sequence}
                        .distance_from(SequenceNumber {gap_seq})
                <= 0);
            REQUIRE(caller_rec->replay_history.size() >= 4U);
        }

        // Release gap_seq so normal ARQ retransmission recovers all 4 messages.
        drop_ctx.active.store(false, std::memory_order_release);
        for (int i = 5; i < 9; ++i) {
            const std::string expected = "x6-gap-" + std::to_string(i);
            std::string got;
            REQUIRE_EQ(recv_expected_message(accepted_group, got,
                           std::chrono::milliseconds {2500}),
                static_cast<int>(expected.size()));
            REQUIRE_EQ(got, expected);
        }
    }
}

TEST(m2_group_bound_m3_unverified_m1_cannot_poison_or_block_group_accept)
{
    SrtSessionGuard guard;
    const auto caller_a = make_keypair(91);
    const auto caller_b = make_keypair(92);
    const auto listener_kp = make_keypair(93);

    std::array<std::byte, 128> listener_trusted {};
    std::copy(
        caller_a.pub.begin(), caller_a.pub.end(), listener_trusted.begin());
    std::copy(caller_b.pub.begin(), caller_b.pub.end(),
        listener_trusted.begin() + 64);

    // Helper: drive a raw UDP caller handshake through Induction + Conclusion/M1
    // until listener replies with M2, returning the handshake machine and
    // queued M3 datagram(s) WITHOUT transmitting M3 yet.
    auto drive_to_m2_holding_m3 =
        [](const KeyPair& caller_kp, const KeyPair& peer_kp,
            SRTSOCKET caller_group_id, std::uint32_t local_socket_id,
            std::uint32_t initial_seq, IpEndpoint listen_ep,
            robotweax::srt::UdpSocket& raw_sock,
            std::vector<std::vector<std::byte>>& held_m3)
        -> std::unique_ptr<PeerAuthenticationHandshake> {
        SocketOptions opts;
        REQUIRE_EQ(
            opts.set_passphrase("m2-group-bound-test-passphrase"), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::crypto_mode, 2), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            opts.set_peer_authentication_key(caller_kp.scalar), Error::none);
        REQUIRE_EQ(
            opts.set_peer_authentication_trusted(peer_kp.pub), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::peer_authentication_policy, 1), Error::none);

        HandshakeMachine::Configuration cfg {};
        cfg.role = ConnectionRole::caller;
        cfg.local_socket_id = local_socket_id;
        cfg.initial_sequence = SequenceNumber {initial_seq};
        cfg.extension_parameters = opts.handshake_parameters();
        cfg.minimum_peer_srt_version = 0x010000U;
        cfg.has_group_membership = true;
        cfg.group_membership = {
            .group_id = static_cast<std::uint32_t>(caller_group_id),
            .type = GroupType::broadcast,
            .flags = 0U,
            .weight = 10U,
        };

        auto hs = std::make_unique<PeerAuthenticationHandshake>(cfg, opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, true, false);
        const auto now = std::chrono::steady_clock::now();
        const auto deadline = now + std::chrono::seconds {5};
        auto step = hs->start(now, deadline);
        REQUIRE(!step.failed);
        for (std::size_t i = 0; i < step.size; ++i) {
            const auto v = step.outgoing[i].view();
            REQUIRE_EQ(raw_sock.send_to(v, listen_ep).error, Error::none);
        }

        // Wait for Induction reply -> send Conclusion+M1 -> wait for M2
        // (which produces M3 in outgoing; hold M3 instead of sending).
        bool sent_conclusion_m1 = false;
        std::array<std::byte, 2048> rx {};
        const auto wait_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {3};
        while (std::chrono::steady_clock::now() < wait_deadline) {
            const auto got = raw_sock.receive_from(rx);
            if (got.error == Error::none && got.bytes_transferred > 0U) {
                const auto res =
                    hs->receive(std::span {rx}.first(got.bytes_transferred),
                        std::chrono::steady_clock::now());
                REQUIRE(!res.failed);
                if (!sent_conclusion_m1 && res.size > 0U) {
                    for (std::size_t i = 0; i < res.size; ++i) {
                        const auto v = res.outgoing[i].view();
                        REQUIRE_EQ(
                            raw_sock.send_to(v, listen_ep).error, Error::none);
                    }
                    sent_conclusion_m1 = true;
                } else if (sent_conclusion_m1 && res.size > 0U) {
                    for (std::size_t i = 0; i < res.size; ++i) {
                        const auto v = res.outgoing[i].view();
                        held_m3.emplace_back(v.begin(), v.end());
                    }
                    return hs;
                }
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds {2});
            }
        }
        REQUIRE(!held_m3.empty());
        return hs;
    };

    // Sub-case A: Multi-pin listener with backlog == 1. Unverified M1 claiming
    // caller_b (with a wildly different ISN) arrives first for caller_group's
    // group_id and holds before M3. Legitimate caller_a MUST still bind,
    // commit, and publish via srt_accept(); afterwards, caller_b's held M3
    // MUST be rejected and cannot join caller_a's mirror.
    {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, listener_trusted, false, true, 40);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 1), 0);
        const auto listen_addr = bound_address(listener.handle);
        const IpEndpoint listen_ep =
            IpEndpoint::loopback(ntohs(listen_addr.sin_port));

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_a, listener_kp.pub, false, false, 40);

        robotweax::srt::UdpSocket bad_sock {
            robotweax::srt::IpAddressFamily::ipv4};
        REQUIRE_EQ(bad_sock.bind(IpEndpoint::loopback(0)), Error::none);
        std::vector<std::vector<std::byte>> held_m3;
        auto bad_hs =
            drive_to_m2_holding_m3(caller_b, listener_kp, caller_group.handle,
                0x1111'2222U, 0x3000'0000U, listen_ep, bad_sock, held_m3);
        REQUIRE(!held_m3.empty());
        // Unverified M1 created a pending mirror but MUST NOT have opened it.
        REQUIRE(!GroupRegistry::instance().has_existing_mirror(
            listener.handle, caller_group.handle, SRT_GTYPE_BROADCAST));

        // Now connect legitimate caller_a on the SAME caller_group handle.
        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        const SRTSOCKET member_a =
            srt_connect_group(caller_group.handle, &ep, 1);
        if (member_a == SRT_ERROR) {
            (void)srt_close(listener.handle);
            listener.handle = SRT_INVALID_SOCK;
        }
        acceptor.join();
        REQUIRE(member_a != SRT_ERROR);
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        // Mirror reports caller_a's verified key and delivers data cleanly.
        std::array<std::byte, 64> reported_key {};
        int key_len = static_cast<int>(reported_key.size());
        REQUIRE_EQ(srt_getsockflag(accepted_group, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       reported_key.data(), &key_len),
            0);
        REQUIRE_EQ(key_len, 64);
        REQUIRE_EQ(reported_key, caller_a.pub);

        const std::string payload = "m3-legitimate-caller-a-payload";
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                       static_cast<int>(payload.size()), &ctrl),
            static_cast<int>(payload.size()));
        std::string got;
        REQUIRE_EQ(recv_expected_message(
                       accepted_group, got, std::chrono::milliseconds {2000}),
            static_cast<int>(payload.size()));
        REQUIRE_EQ(got, payload);

        // Even while bad_sock's pending entry sits in the mirror before M3/KM,
        // srt_group_data() MUST expose only the committed caller_a member.
        {
            std::array<SRT_SOCKGROUPDATA, 4> rows {};
            size_t count = rows.size();
            REQUIRE_EQ(srt_group_data(accepted_group, rows.data(), &count), 1);
            REQUIRE_EQ(count, 1U);
        }

        // Sending caller_b's validly signed M3 and driving its KM exchange now
        // MUST be rejected fail-closed by same-principal enforcement on commit,
        // removing caller_b's pending entry from the mirror.
        for (const auto& m3 : held_m3) {
            REQUIRE_EQ(bad_sock.send_to(m3, listen_ep).error, Error::none);
        }
        std::array<std::byte, 2048> bad_rx {};
        const auto reject_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        while (std::chrono::steady_clock::now() < reject_deadline
            && group_member_handles(accepted_group).size() > 1U) {
            const auto got = bad_sock.receive_from(bad_rx);
            if (got.error == Error::none && got.bytes_transferred > 0U) {
                const auto res = bad_hs->receive(
                    std::span {bad_rx}.first(got.bytes_transferred),
                    std::chrono::steady_clock::now());
                if (!res.failed) {
                    for (std::size_t i = 0; i < res.size; ++i) {
                        const auto v = res.outgoing[i].view();
                        (void)bad_sock.send_to(v, listen_ep);
                    }
                }
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds {2});
            }
        }
        REQUIRE_EQ(group_member_handles(accepted_group).size(), 1U);
        {
            std::array<SRT_SOCKGROUPDATA, 4> rows {};
            size_t count = rows.size();
            REQUIRE_EQ(srt_group_data(accepted_group, rows.data(), &count), 1);
            REQUIRE_EQ(count, 1U);
        }
    }

    // Sub-case B: First member of caller_a sends M1 then fails M3 (corrupted
    // proof) while second member of caller_a completes M1..M3 -> group MUST
    // still publish via srt_accept() and deliver traffic.
    {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_a.pub, false, true, 40);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 1), 0);
        const auto listen_addr = bound_address(listener.handle);
        const IpEndpoint listen_ep =
            IpEndpoint::loopback(ntohs(listen_addr.sin_port));

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_a, listener_kp.pub, false, false, 40);

        robotweax::srt::UdpSocket bad_m3_sock {
            robotweax::srt::IpAddressFamily::ipv4};
        REQUIRE_EQ(bad_m3_sock.bind(IpEndpoint::loopback(0)), Error::none);
        std::vector<std::vector<std::byte>> held_m3;
        auto bad_m3_hs =
            drive_to_m2_holding_m3(caller_a, listener_kp, caller_group.handle,
                0x2222'3333U, 10'000U, listen_ep, bad_m3_sock, held_m3);
        (void)bad_m3_hs;
        REQUIRE(!held_m3.empty());

        // Tamper with M3 so first member fails M3 verification.
        for (auto& m3 : held_m3) {
            REQUIRE(!m3.empty());
            m3.back() ^= std::byte {0xff};
            REQUIRE_EQ(bad_m3_sock.send_to(m3, listen_ep).error, Error::none);
        }

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        const SRTSOCKET member_ok =
            srt_connect_group(caller_group.handle, &ep, 1);
        if (member_ok == SRT_ERROR) {
            (void)srt_close(listener.handle);
            listener.handle = SRT_INVALID_SOCK;
        }
        acceptor.join();
        REQUIRE(member_ok != SRT_ERROR);
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        const std::string payload = "m3-second-member-publishes-accept";
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(),
                       static_cast<int>(payload.size()), &ctrl),
            static_cast<int>(payload.size()));
        std::string got;
        REQUIRE_EQ(recv_expected_message(
                       accepted_group, got, std::chrono::milliseconds {2000}),
            static_cast<int>(payload.size()));
        REQUIRE_EQ(got, payload);
    }
}

TEST(m2_group_bound_l2_session_auth_allows_standby_rtt_in_0x7f05)
{
    const auto caller_kp = make_keypair(94);
    const auto listener_kp = make_keypair(95);

    auto make_opts = [](const KeyPair& local_kp, const KeyPair& peer_kp) {
        SocketOptions opts;
        REQUIRE_EQ(
            opts.set_passphrase("l2-standby-rtt-test-passphrase"), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::crypto_mode, 2), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            opts.set_peer_authentication_key(local_kp.scalar), Error::none);
        REQUIRE_EQ(
            opts.set_peer_authentication_trusted(peer_kp.pub), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::peer_authentication_policy, 1), Error::none);
        return opts;
    };

    auto run_handshake = [&](bool group_bound) {
        const auto c_opts = make_opts(caller_kp, listener_kp);
        const auto l_opts = make_opts(listener_kp, caller_kp);

        HandshakeMachine::Configuration c_cfg {};
        c_cfg.role = ConnectionRole::caller;
        c_cfg.local_socket_id = 301U;
        c_cfg.initial_sequence = SequenceNumber {1'000U};
        c_cfg.extension_parameters = c_opts.handshake_parameters();
        c_cfg.minimum_peer_srt_version = 0x010000U;
        c_cfg.has_group_membership = group_bound;
        if (group_bound) {
            c_cfg.group_membership = {
                .group_id = 0x4000'0094U,
                .type = GroupType::backup,
                .flags = 0U,
                .weight = 10U,
            };
        }

        HandshakeMachine::Configuration l_cfg {};
        l_cfg.role = ConnectionRole::listener;
        l_cfg.local_socket_id = 302U;
        l_cfg.initial_sequence = SequenceNumber {2'000U};
        l_cfg.extension_parameters = l_opts.handshake_parameters();
        l_cfg.minimum_peer_srt_version = 0x010000U;
        l_cfg.cookie_generator =
            +[](const robotweax::srt::Handshake&, void*) noexcept {
                return 0x5566'7788U;
            };
        if (group_bound) {
            l_cfg.group_membership_negotiator =
                +[](const GroupMembership& proposed, GroupMembership& response,
                     void*) noexcept {
                    response = proposed;
                    response.group_id = 0x4000'0095U;
                    return true;
                };
        }

        PeerAuthenticationHandshake c_hs(c_cfg, c_opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, group_bound, false);
        PeerAuthenticationHandshake l_hs(l_cfg, l_opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, group_bound, false);
        const auto now = std::chrono::steady_clock::now();
        const auto deadline = now + std::chrono::seconds {5};
        REQUIRE(!l_hs.start(now, deadline).failed);
        auto c_step = c_hs.start(now, deadline);
        REQUIRE(!c_step.failed);
        std::deque<std::vector<std::byte>> to_l, to_c;
        for (std::size_t i = 0; i < c_step.size; ++i) {
            const auto v = c_step.outgoing[i].view();
            to_l.emplace_back(v.begin(), v.end());
        }
        for (int round = 0; round < 16 && (!to_l.empty() || !to_c.empty());
            ++round) {
            while (!to_l.empty()) {
                auto msg = std::move(to_l.front());
                to_l.pop_front();
                auto r = l_hs.receive(msg, now);
                REQUIRE(!r.failed);
                for (std::size_t i = 0; i < r.size; ++i) {
                    const auto v = r.outgoing[i].view();
                    to_c.emplace_back(v.begin(), v.end());
                }
            }
            while (!to_c.empty()) {
                auto msg = std::move(to_c.front());
                to_c.pop_front();
                auto r = c_hs.receive(msg, now);
                REQUIRE(!r.failed);
                for (std::size_t i = 0; i < r.size; ++i) {
                    const auto v = r.outgoing[i].view();
                    to_l.emplace_back(v.begin(), v.end());
                }
            }
        }
        auto c_crypto = c_hs.release_crypto(now);
        auto l_crypto = l_hs.release_crypto(now);
        REQUIRE(c_crypto != nullptr);
        REQUIRE(l_crypto != nullptr);
        return std::pair {std::move(c_crypto), std::move(l_crypto)};
    };

    // Build a bare user-defined standby_rtt_subtype control packet.
    std::array<std::byte, 16> probe_payload {};
    probe_payload[0] = std::byte {0x01};
    robotweax::srt::MutablePacketView bare_pkt {};
    bare_pkt.kind = robotweax::srt::PacketKind::control;
    bare_pkt.control.type = robotweax::srt::ControlType::user_defined;
    bare_pkt.control.subtype = robotweax::srt::standby_rtt_subtype;
    bare_pkt.control.type_specific = 0U;
    bare_pkt.control.timestamp = PacketTimestamp {1234U};
    bare_pkt.control.destination_socket_id = 302U;
    bare_pkt.payload = probe_payload;
    std::array<std::byte, 64> bare_wire {};
    const auto enc = robotweax::srt::encode_packet(bare_pkt, bare_wire);
    REQUIRE(enc);
    const auto bare_span = std::span {bare_wire}.first(enc.bytes_written);

    // 1. GROUP_BOUND PEERAUTH allows sealing and opening standby_rtt_subtype.
    {
        auto [c_crypto, l_crypto] = run_handshake(true);
        std::array<std::byte, 160> sealed {};
        std::size_t sealed_size = 0;
        REQUIRE_EQ(c_crypto->session_authentication()->seal_control(
                       bare_span, sealed, sealed_size),
            Error::none);
        const auto outer = robotweax::srt::decode_packet(
            std::span {sealed}.first(sealed_size));
        REQUIRE(outer);
        robotweax::srt::PacketView opened {};
        REQUIRE(l_crypto->session_authentication()->open_control(
            outer.packet, opened));
        REQUIRE_EQ(
            opened.control.type, robotweax::srt::ControlType::user_defined);
        REQUIRE_EQ(opened.control.subtype, robotweax::srt::standby_rtt_subtype);
        REQUIRE_EQ(opened.payload.size(), probe_payload.size());
    }

    // 2. Non-group-bound PEERAUTH keeps rejecting standby_rtt_subtype.
    {
        auto [c_crypto, l_crypto] = run_handshake(false);
        (void)l_crypto;
        std::array<std::byte, 160> sealed {};
        std::size_t sealed_size = 0;
        REQUIRE_EQ(c_crypto->session_authentication()->seal_control(
                       bare_span, sealed, sealed_size),
            Error::invalid_control_type);
    }
}

TEST(m2_group_bound_l4_failed_connect_erases_key_and_passphrase)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(96);
    const auto listener_kp = make_keypair(97);
    const auto wrong_pin_kp = make_keypair(98);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, false, 40);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 4), 0);
    const auto listen_addr = bound_address(listener.handle);

    // Configure caller with passphrase + P-256 key, but trust wrong_pin_kp so
    // srt_connect fails peer authentication.
    SocketCloser caller {srt_create_socket()};
    REQUIRE(caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller.handle, caller_kp, wrong_pin_kp.pub, false, false, 40);
    const int conn_timeout_ms = 500;
    REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_CONNTIMEO, &conn_timeout_ms,
                   sizeof(conn_timeout_ms)),
        0);

    const auto caller_rec = SocketRegistry::instance().find(caller.handle);
    REQUIRE(caller_rec != nullptr);
    {
        std::lock_guard lock(caller_rec->mutex);
        REQUIRE_EQ(
            caller_rec->native_options.validate_peer_authentication_setup(
                false),
            Error::none);
        REQUIRE(!caller_rec->native_options.passphrase().empty());
    }

    REQUIRE_EQ(srt_connect(caller.handle,
                   reinterpret_cast<const sockaddr*>(&listen_addr),
                   sizeof(listen_addr)),
        SRT_ERROR);

    // Failed connect MUST erase both P-256 private key and passphrase.
    {
        std::lock_guard lock(caller_rec->mutex);
        REQUIRE(
            caller_rec->native_options.validate_peer_authentication_setup(false)
            != Error::none);
        REQUIRE(caller_rec->native_options.passphrase().empty());
    }
}

TEST(m2_group_bound_l5_caller_group_multi_pin_rollover_reports_per_member_keys)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(99);
    const auto listener_a_kp = make_keypair(100);
    const auto listener_b_kp = make_keypair(101);

    // Single listener whose listen callback rotates the relay identity key from
    // listener_a_kp (first member) to listener_b_kp (second member), modeling
    // hitless multi-pin relay key rollover onto the same listener group mirror.
    struct RolloverCallbackState {
        std::array<std::byte, 32> rotated_scalar {};
        std::atomic<int> calls {0};
    } cb_state {listener_b_kp.scalar, 0};

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_a_kp, caller_kp.pub, false, true, 40);
    REQUIRE_EQ(
        srt_listen_callback(
            listener.handle,
            [](void* opaque, SRTSOCKET child, int, const sockaddr*,
                const char*) -> int {
                const std::uint64_t domain = 1U;
                if (srt_setsockflag(child, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain,
                        sizeof(domain))
                    != 0) {
                    return SRT_ERROR;
                }
                auto* st = static_cast<RolloverCallbackState*>(opaque);
                if (st->calls.fetch_add(1, std::memory_order_relaxed) >= 1) {
                    if (srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                            st->rotated_scalar.data(),
                            static_cast<int>(st->rotated_scalar.size()))
                        != 0) {
                        return SRT_ERROR;
                    }
                }
                return 0;
            },
            &cb_state),
        0);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 4), 0);
    const auto listen_addr = bound_address(listener.handle);

    // Caller Backup group trusts BOTH listener_a_kp and listener_b_kp.
    std::array<std::byte, 128> trusted_both {};
    std::copy(listener_a_kp.pub.begin(), listener_a_kp.pub.end(),
        trusted_both.begin());
    std::copy(listener_b_kp.pub.begin(), listener_b_kp.pub.end(),
        trusted_both.begin() + 64);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BACKUP)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, trusted_both, false, false, 40);

    // Connect member A -> authenticates listener_a_kp and opens mirror.
    SRTSOCKET accepted_group = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        sockaddr_storage peer {};
        int len = static_cast<int>(sizeof(peer));
        accepted_group = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &len);
    });
    SRT_SOCKGROUPCONFIG ep_a = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep_a.weight = 20;
    const SRTSOCKET member_a = srt_connect_group(caller_group.handle, &ep_a, 1);
    if (member_a == SRT_ERROR) {
        (void)srt_close(listener.handle);
        listener.handle = SRT_INVALID_SOCK;
    }
    acceptor.join();
    REQUIRE(member_a != SRT_ERROR);
    SocketCloser accepted_guard {accepted_group};
    REQUIRE(accepted_group != SRT_INVALID_SOCK);

    // Connect member B -> listener callback presents rotated listener_b_kp on
    // the same listener mirror (caller identity stays caller_kp).
    SRT_SOCKGROUPCONFIG ep_b = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep_b.weight = 10;
    const SRTSOCKET member_b = srt_connect_group(caller_group.handle, &ep_b, 1);
    REQUIRE(member_b != SRT_ERROR);
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2500}, [&] {
        return srt_getsockstate(member_b) == SRTS_CONNECTED;
    }));
    const auto rt_b = wait_member_runtime(member_b);
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2000}, [&] {
        return rt_b->caller_committed();
    }));

    auto read_peer_key = [](SRTSOCKET handle) {
        std::array<std::byte, 64> key {};
        int len = static_cast<int>(key.size());
        REQUIRE_EQ(srt_getsockflag(
                       handle, SRTO_ROBOTWEAX_PEERAUTH_PEER, key.data(), &len),
            0);
        REQUIRE_EQ(len, 64);
        return key;
    };

    // Per-member sockets report each relay key accurately.
    REQUIRE_EQ(read_peer_key(member_a), listener_a_kp.pub);
    REQUIRE_EQ(read_peer_key(member_b), listener_b_kp.pub);

    // Listener mirror enforces same-principal and reports caller_kp.
    REQUIRE_EQ(read_peer_key(accepted_group), caller_kp.pub);

    // Group-level query while mixed MUST fail closed with SRT_EINVOP rather
    // than misrepresenting one relay key as the whole group's key.
    {
        std::array<std::byte, 64> mixed {};
        int len = static_cast<int>(mixed.size());
        REQUIRE_EQ(srt_getsockflag(caller_group.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_PEER, mixed.data(), &len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    }

    // Complete hitless rollover by closing member_a; group-level query now
    // unanimously reports listener_b_kp.pub and media flows over member_b.
    REQUIRE_EQ(srt_close(member_a), 0);
    REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
        std::array<std::byte, 64> key {};
        int len = static_cast<int>(key.size());
        return srt_getsockflag(caller_group.handle,
                   SRTO_ROBOTWEAX_PEERAUTH_PEER, key.data(), &len)
            == 0
            && len == 64 && key == listener_b_kp.pub;
    }));

    const std::string rollover_msg = "l5-hitless-relay-key-rollover-payload";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, rollover_msg.data(),
                   static_cast<int>(rollover_msg.size()), &ctrl),
        static_cast<int>(rollover_msg.size()));
    std::string got;
    REQUIRE_EQ(recv_expected_message(
                   accepted_group, got, std::chrono::milliseconds {2000}),
        static_cast<int>(rollover_msg.size()));
    REQUIRE_EQ(got, rollover_msg);
}

TEST(m2_group_bound_l11_prepared_commit_rolls_back_phase2_on_phase3_failure)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(102);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);

    auto setup_mirror = [&](SRTSOCKET peer_group_id,
                            GroupRegistry::MirrorDescription& mirror,
                            SRTSOCKET& member_sock, std::uint64_t& member_gen) {
        GroupRegistry::MirrorExtensions ext {};
        ext.peer_auth_group_bound = true;
        ext.peer_auth_key_id = caller_kp.key_id;
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group_id, SRT_GTYPE_BROADCAST, 1'000U, mirror, 1U, ext));
        member_sock = srt_create_socket();
        REQUIRE(member_sock != SRT_INVALID_SOCK);
        sockaddr_storage peer_addr {};
        auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_addr);
        peer4.sin_family = AF_INET;
        peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer4.sin_port = htons(12345);
        std::uint64_t group_gen = 0;
        bool first = false;
        REQUIRE(GroupRegistry::instance().add_member(mirror.group, member_sock,
            peer_addr, 10U, -1, group_gen, member_gen, &first, {}, false,
            std::nullopt, true));
        REQUIRE_EQ(group_gen, mirror.generation);
        REQUIRE(first);
    };

    // Sub-case A: Member ends BEFORE commit() -> Phase 1 rejects CLOSED without
    // ever invoking Phase 2 (commit_floor).
    {
        GroupRegistry::MirrorDescription mirror {};
        SRTSOCKET member_sock = SRT_INVALID_SOCK;
        std::uint64_t member_gen = 0;
        setup_mirror(0x4000'0111, mirror, member_sock, member_gen);
        SocketCloser sock_guard {member_sock};

        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        snap.attempt_id = static_cast<std::uint64_t>(member_sock);
        snap.listener_group_socket = mirror.group;
        snap.group_generation = mirror.generation;
        snap.member_socket = member_sock;
        snap.member_generation = member_gen;
        snap.first_member = 1U;
        std::memcpy(snap.verified_key_id, caller_kp.key_id.data(), 32);
        std::memcpy(snap.verified_peer_public_key, caller_kp.pub.data(), 64);

        static std::atomic<int> phase2_calls {0};
        phase2_calls.store(0, std::memory_order_relaxed);
        auto prepared = robotweax::srt::compat::PreparedGroupMember::prepare(
            snap, 1'000U,
            robotweax::srt::compat::PreparedGroupMember::Clock::now()
                + std::chrono::seconds {5},
            +[](SRTSOCKET, SRTSOCKET, std::uint64_t, bool) noexcept { },
            +[](const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1&, std::uint32_t,
                 std::uint32_t&) noexcept {
                phase2_calls.fetch_add(1, std::memory_order_relaxed);
                return true;
            },
            +[](const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1&,
                 std::uint32_t) noexcept { },
            +[](const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1&) noexcept { });
        REQUIRE(prepared != nullptr);
        REQUIRE(prepared->end(ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY));
        REQUIRE_EQ(prepared->commit(), ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        REQUIRE_EQ(phase2_calls.load(std::memory_order_relaxed), 0);

        GroupRegistry::instance().remove_member(
            mirror.group, mirror.generation, member_sock, member_gen);
        GroupRegistry::instance().release_empty_mirror(
            mirror.group, mirror.generation);
        REQUIRE(GroupRegistry::instance().find(mirror.group) == nullptr);
    }

    // Sub-case B: Concurrent teardown arrives DURING Phase 2 (after
    // commit_group_bound_member mutates mirror state, before Phase 3 finishes).
    // Phase 3 MUST invoke rollback_group_bound_member_commit so mirror reverts
    // to unopened/unbound and release_empty_mirror() frees it cleanly.
    {
        GroupRegistry::MirrorDescription mirror {};
        SRTSOCKET member_sock = SRT_INVALID_SOCK;
        std::uint64_t member_gen = 0;
        setup_mirror(0x4000'0112, mirror, member_sock, member_gen);
        SocketCloser sock_guard {member_sock};

        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        snap.attempt_id = static_cast<std::uint64_t>(member_sock);
        snap.listener_group_socket = mirror.group;
        snap.group_generation = mirror.generation;
        snap.member_socket = member_sock;
        snap.member_generation = member_gen;
        snap.first_member = 1U;
        std::memcpy(snap.verified_key_id, caller_kp.key_id.data(), 32);
        std::memcpy(snap.verified_peer_public_key, caller_kp.pub.data(), 64);

        static robotweax::srt::compat::PreparedGroupMember* active_prepared =
            nullptr;
        static std::atomic<int> rollback_calls {0};
        rollback_calls.store(0, std::memory_order_relaxed);

        auto prepared = robotweax::srt::compat::PreparedGroupMember::prepare(
            snap, 1'000U,
            robotweax::srt::compat::PreparedGroupMember::Clock::now()
                + std::chrono::seconds {5},
            +[](SRTSOCKET, SRTSOCKET, std::uint64_t, bool) noexcept { },
            +[](const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1& s,
                 std::uint32_t isn, std::uint32_t& floor) noexcept {
                const bool ok =
                    GroupRegistry::instance().commit_group_bound_member(
                        s.listener_group_socket, s.group_generation,
                        s.member_socket, s.member_generation, isn,
                        std::span<const std::byte, 32> {
                            reinterpret_cast<const std::byte*>(
                                s.verified_key_id),
                            32U},
                        std::span<const std::byte, 64> {
                            reinterpret_cast<const std::byte*>(
                                s.verified_peer_public_key),
                            64U},
                        floor);
                if (ok && active_prepared != nullptr) {
                    // Simulate concurrent runtime teardown racing between
                    // Phase 2 and Phase 3.
                    (void)active_prepared->end(
                        ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY);
                }
                return ok;
            },
            +[](const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1&,
                 std::uint32_t) noexcept { },
            +[](const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1& s) noexcept {
                rollback_calls.fetch_add(1, std::memory_order_relaxed);
                GroupRegistry::instance().rollback_group_bound_member_commit(
                    s.listener_group_socket, s.group_generation,
                    s.member_socket, s.member_generation);
            });
        REQUIRE(prepared != nullptr);
        auto watch = robotweax::srt::compat::GroupAdmissionWatch::open(false);
        REQUIRE(watch != nullptr);
        REQUIRE_EQ(watch->enqueue(prepared), ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        std::shared_ptr<robotweax::srt::compat::PreparedGroupMember> taken;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 out_snap {};
        REQUIRE_EQ(
            watch->take(taken, out_snap), ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE(taken == prepared);
        active_prepared = prepared.get();
        REQUIRE_EQ(prepared->commit(), ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        active_prepared = nullptr;
        REQUIRE_EQ(rollback_calls.load(std::memory_order_relaxed), 1);

        // Verify Phase 2 mirror mutations were fully rolled back.
        const auto rec = GroupRegistry::instance().find(mirror.group);
        REQUIRE(rec != nullptr);
        {
            std::lock_guard lock(rec->mutex);
            REQUIRE(!rec->opened);
            REQUIRE(!rec->peer_auth_key_id_bound);
            REQUIRE(!rec->peer_auth_peer_known);
            REQUIRE(!rec->receive_sequence_initialized);
            REQUIRE(!rec->accept_published);
            REQUIRE(rec->members.empty());
            REQUIRE_EQ(rec->pending_members.size(), 1U);
            REQUIRE(rec->pending_members[0].deferred_pending);
        }

        GroupRegistry::instance().remove_member(
            mirror.group, mirror.generation, member_sock, member_gen);
        GroupRegistry::instance().release_empty_mirror(
            mirror.group, mirror.generation);
        REQUIRE(GroupRegistry::instance().find(mirror.group) == nullptr);
    }
}

TEST(m2_group_bound_rollback_preserves_application_held_mirror)
{
    SrtSessionGuard guard;
    const auto kp_a = make_keypair(102);
    const auto kp_b = make_keypair(103);
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);

    auto join = [&](SRTSOCKET peer_group, const auto& kp,
                    GroupRegistry::MirrorDescription& mirror, SRTSOCKET& sock,
                    std::uint64_t& gen) {
        GroupRegistry::MirrorExtensions ext {};
        ext.peer_auth_group_bound = true;
        ext.peer_auth_key_id = kp.key_id;
        if (!GroupRegistry::instance().prepare_mirror(listener.handle,
                peer_group, SRT_GTYPE_BROADCAST, 1'000U, mirror, 1U, ext))
            return false;
        sock = srt_create_socket();
        sockaddr_storage peer_addr {};
        auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_addr);
        peer4.sin_family = AF_INET;
        peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer4.sin_port = htons(12345);
        std::uint64_t group_gen = 0;
        bool first = false;
        return GroupRegistry::instance().add_member(mirror.group, sock,
            peer_addr, 10U, -1, group_gen, gen, &first, {}, false, std::nullopt,
            true);
    };
    auto commit = [&](const auto& kp,
                      const GroupRegistry::MirrorDescription& mirror,
                      SRTSOCKET sock, std::uint64_t gen) {
        std::uint32_t floor = 0;
        return GroupRegistry::instance().commit_group_bound_member(mirror.group,
            mirror.generation, sock, gen, 1'000U,
            std::span<const std::byte, 32> {kp.key_id},
            std::span<const std::byte, 64> {kp.pub}, floor);
    };

    // Variants 0 and 1 (inverted Stage B Phase 2 P2-M1 reproducer):
    // rollback of a re-joining member after the last member left an
    // application-held mirror must NEVER clear opened, accept_published,
    // key binding, or peer public key, destroy the group, or allow another
    // pinned principal to hijack or re-publish it.
    for (int variant = 0; variant < 2; ++variant) {
        const SRTSOCKET peer_group =
            static_cast<SRTSOCKET>(0x4000'0777 + variant);
        GroupRegistry::MirrorDescription m1 {};
        SRTSOCKET a1 = SRT_INVALID_SOCK;
        std::uint64_t a1_gen = 0;
        REQUIRE(join(peer_group, kp_a, m1, a1, a1_gen));
        REQUIRE(commit(kp_a, m1, a1, a1_gen));
        REQUIRE(GroupRegistry::instance().claim_group_accept_publication(
            m1.group, m1.generation));
        GroupRegistry::instance().mark_opened(m1.group, m1.generation);
        const SRTSOCKET app_handle = m1.group;

        // A's only link drops; the application-held mirror persists.
        GroupRegistry::instance().remove_member(
            m1.group, m1.generation, a1, a1_gen);
        (void)srt_close(a1);
        {
            const auto rec = GroupRegistry::instance().find(app_handle);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->opened);
            REQUIRE(rec->accept_published);
            REQUIRE(rec->peer_auth_key_id_bound);
            REQUIRE(rec->peer_auth_peer_known);
        }

        // A reconnects, commits, then rolls back before finishing setup.
        GroupRegistry::MirrorDescription m2 {};
        SRTSOCKET a2 = SRT_INVALID_SOCK;
        std::uint64_t a2_gen = 0;
        REQUIRE(join(peer_group, kp_a, m2, a2, a2_gen));
        REQUIRE_EQ(m2.group, app_handle);
        REQUIRE(commit(kp_a, m2, a2, a2_gen));
        GroupRegistry::instance().rollback_group_bound_member_commit(
            m2.group, m2.generation, a2, a2_gen);
        {
            const auto rec = GroupRegistry::instance().find(app_handle);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->opened);
            REQUIRE(rec->accept_published);
            REQUIRE(rec->peer_auth_key_id_bound);
            REQUIRE(std::equal(rec->peer_auth_key_id.begin(),
                rec->peer_auth_key_id.end(), kp_a.key_id.begin()));
            REQUIRE(rec->peer_auth_peer_known);
        }

        if (variant == 0) {
            GroupRegistry::instance().remove_member(
                m2.group, m2.generation, a2, a2_gen);
            GroupRegistry::instance().release_empty_mirror(
                m2.group, m2.generation);
            (void)srt_close(a2);
            REQUIRE(GroupRegistry::instance().find(app_handle) != nullptr);
            (void)srt_close(app_handle);
        } else {
            // A different pinned principal must be rejected before joining,
            // cannot commit, and cannot re-claim accept publication.
            GroupRegistry::MirrorDescription m3 {};
            SRTSOCKET b1 = SRT_INVALID_SOCK;
            std::uint64_t b1_gen = 0;
            REQUIRE(!join(peer_group, kp_b, m3, b1, b1_gen));
            GroupRegistry::instance().remove_member(
                m2.group, m2.generation, a2, a2_gen);
            GroupRegistry::instance().release_empty_mirror(
                m2.group, m2.generation);
            (void)srt_close(a2);
            REQUIRE(GroupRegistry::instance().find(app_handle) != nullptr);
            REQUIRE(!GroupRegistry::instance().claim_group_accept_publication(
                m2.group, m2.generation));
            REQUIRE(!join(peer_group, kp_b, m3, b1, b1_gen));
            (void)srt_close(app_handle);
        }
    }

    // Variant 2: deferred GROUP_BOUND mirror (no srt_accept publication,
    // committed via mark_opened / ever_committed). Rollback of a subsequent
    // re-joiner must preserve mirror binding and handle lifetime.
    {
        const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'0779);
        GroupRegistry::MirrorDescription m1 {};
        SRTSOCKET a1 = SRT_INVALID_SOCK;
        std::uint64_t a1_gen = 0;
        REQUIRE(join(peer_group, kp_a, m1, a1, a1_gen));
        REQUIRE(commit(kp_a, m1, a1, a1_gen));
        GroupRegistry::instance().mark_opened(m1.group, m1.generation);
        const SRTSOCKET app_handle = m1.group;
        GroupRegistry::instance().remove_member(
            m1.group, m1.generation, a1, a1_gen);
        (void)srt_close(a1);

        GroupRegistry::MirrorDescription m2 {};
        SRTSOCKET a2 = SRT_INVALID_SOCK;
        std::uint64_t a2_gen = 0;
        REQUIRE(join(peer_group, kp_a, m2, a2, a2_gen));
        REQUIRE_EQ(m2.group, app_handle);
        REQUIRE(commit(kp_a, m2, a2, a2_gen));
        GroupRegistry::instance().rollback_group_bound_member_commit(
            m2.group, m2.generation, a2, a2_gen);
        GroupRegistry::instance().remove_member(
            m2.group, m2.generation, a2, a2_gen);
        GroupRegistry::instance().release_empty_mirror(m2.group, m2.generation);
        (void)srt_close(a2);

        const auto rec = GroupRegistry::instance().find(app_handle);
        REQUIRE(rec != nullptr);
        {
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->opened);
            REQUIRE(rec->ever_committed);
            REQUIRE(rec->peer_auth_key_id_bound);
            REQUIRE(rec->peer_auth_peer_known);
        }
        (void)srt_close(app_handle);
    }

    // Variant 3: two concurrent commits on a fresh never-published mirror.
    // Rolling back the first keeps the mirror bound while the second remains
    // in flight; rolling back the second as well cleanly reverts and frees it.
    {
        const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'077a);
        GroupRegistry::MirrorDescription m1 {};
        GroupRegistry::MirrorDescription m2 {};
        SRTSOCKET a1 = SRT_INVALID_SOCK;
        SRTSOCKET a2 = SRT_INVALID_SOCK;
        std::uint64_t a1_gen = 0;
        std::uint64_t a2_gen = 0;
        REQUIRE(join(peer_group, kp_a, m1, a1, a1_gen));
        REQUIRE(join(peer_group, kp_a, m2, a2, a2_gen));
        REQUIRE_EQ(m1.group, m2.group);
        REQUIRE(commit(kp_a, m1, a1, a1_gen));
        REQUIRE(commit(kp_a, m2, a2, a2_gen));

        GroupRegistry::instance().rollback_group_bound_member_commit(
            m1.group, m1.generation, a1, a1_gen);
        GroupRegistry::instance().remove_member(
            m1.group, m1.generation, a1, a1_gen);
        (void)srt_close(a1);
        {
            const auto rec = GroupRegistry::instance().find(m1.group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->opened);
            REQUIRE(rec->peer_auth_key_id_bound);
            REQUIRE_EQ(rec->members.size(), 1U);
        }

        GroupRegistry::instance().rollback_group_bound_member_commit(
            m2.group, m2.generation, a2, a2_gen);
        GroupRegistry::instance().remove_member(
            m2.group, m2.generation, a2, a2_gen);
        GroupRegistry::instance().release_empty_mirror(m2.group, m2.generation);
        (void)srt_close(a2);
        REQUIRE(GroupRegistry::instance().find(m1.group) == nullptr);
    }
}

TEST(m2_group_bound_unverified_pending_isolated_from_authenticated_group)
{
    SrtSessionGuard guard;
    const auto kp_a = make_keypair(104);
    const auto kp_b = make_keypair(105);
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);

    sockaddr_storage peer_addr {};
    auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_addr);
    peer4.sin_family = AF_INET;
    peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer4.sin_port = htons(12346);

    // 1. Capacity + aggregate_state + snapshot_version + readiness isolation
    //    on an established authenticated group.
    {
        const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'0780);
        GroupRegistry::MirrorExtensions ext_a {};
        ext_a.peer_auth_group_bound = true;
        ext_a.peer_auth_key_id = kp_a.key_id;

        GroupRegistry::MirrorDescription mirror {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group, SRT_GTYPE_BACKUP, 2'000U, mirror, 1U, ext_a));
        const SRTSOCKET app_group = mirror.group;

        // Commit 63 legitimate members (leaving exactly 1 capacity slot).
        std::vector<SRTSOCKET> real_sockets;
        std::vector<std::uint64_t> real_gens;
        for (int i = 0; i < ROBOTWEAX_SRT_MAX_GROUP_MEMBERS - 1; ++i) {
            const SRTSOCKET s = srt_create_socket();
            REQUIRE(s != SRT_INVALID_SOCK);
            std::uint64_t g_gen = 0;
            std::uint64_t m_gen = 0;
            bool first = false;
            REQUIRE(GroupRegistry::instance().add_member(app_group, s,
                peer_addr, 10U, -1, g_gen, m_gen, &first, {}, false,
                std::nullopt, true));
            std::uint32_t floor = 0;
            REQUIRE(GroupRegistry::instance().commit_group_bound_member(
                app_group, mirror.generation, s, m_gen,
                static_cast<std::uint32_t>(2'000 + i),
                std::span<const std::byte, 32> {kp_a.key_id},
                std::span<const std::byte, 64> {kp_a.pub}, floor));
            GroupRegistry::instance().mark_opened(app_group, mirror.generation);
            GroupRegistry::instance().update_member(app_group,
                mirror.generation, s, m_gen, SRTS_BROKEN, SRT_ECONNLOST);
            real_sockets.push_back(s);
            real_gens.push_back(m_gen);
        }

        // All committed members are BROKEN -> group state must report BROKEN.
        REQUIRE_EQ(srt_getsockstate(app_group), SRTS_BROKEN);
        std::uint64_t version_before = 0;
        {
            const auto rec = GroupRegistry::instance().find(app_group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            version_before = rec->snapshot_version;
            REQUIRE_EQ(rec->members.size(),
                std::size_t {ROBOTWEAX_SRT_MAX_GROUP_MEMBERS - 1});
        }

        // Flood 64 unverified M1 pending rows into the established group.
        std::vector<SRTSOCKET> unverified_sockets;
        std::vector<std::uint64_t> unverified_gens;
        for (int i = 0; i < ROBOTWEAX_SRT_MAX_GROUP_MEMBERS; ++i) {
            const SRTSOCKET s = srt_create_socket();
            REQUIRE(s != SRT_INVALID_SOCK);
            std::uint64_t g_gen = 0;
            std::uint64_t m_gen = 0;
            bool first = true;
            REQUIRE(GroupRegistry::instance().add_member(app_group, s,
                peer_addr, 10U, -1, g_gen, m_gen, &first, {}, false,
                std::nullopt, true));
            REQUIRE(!first);
            unverified_sockets.push_back(s);
            unverified_gens.push_back(m_gen);
        }

        // Unverified rows must NOT change aggregate_state, snapshot_version,
        // or consume ROBOTWEAX_SRT_MAX_GROUP_MEMBERS capacity.
        REQUIRE_EQ(srt_getsockstate(app_group), SRTS_BROKEN);
        {
            const auto rec = GroupRegistry::instance().find(app_group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE_EQ(rec->snapshot_version, version_before);
            REQUIRE_EQ(rec->members.size(),
                std::size_t {ROBOTWEAX_SRT_MAX_GROUP_MEMBERS - 1});
            REQUIRE_EQ(rec->pending_members.size(),
                std::size_t {ROBOTWEAX_SRT_MAX_GROUP_MEMBERS});
        }

        // The 64th legitimate member must still join and commit cleanly.
        const SRTSOCKET final_real = srt_create_socket();
        REQUIRE(final_real != SRT_INVALID_SOCK);
        std::uint64_t g_gen = 0;
        std::uint64_t final_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(app_group, final_real,
            peer_addr, 10U, -1, g_gen, final_gen, nullptr, {}, false,
            std::nullopt, true));
        std::uint32_t floor = 0;
        REQUIRE(GroupRegistry::instance().commit_group_bound_member(app_group,
            mirror.generation, final_real, final_gen, 2'100U,
            std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor));
        {
            const auto rec = GroupRegistry::instance().find(app_group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE_EQ(rec->members.size(),
                std::size_t {ROBOTWEAX_SRT_MAX_GROUP_MEMBERS});
        }

        // A 65th commit must fail capacity even though staging succeeded.
        const SRTSOCKET overflow_sock = srt_create_socket();
        REQUIRE(overflow_sock != SRT_INVALID_SOCK);
        std::uint64_t overflow_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(app_group, overflow_sock,
            peer_addr, 10U, -1, g_gen, overflow_gen, nullptr, {}, false,
            std::nullopt, true));
        REQUIRE(!GroupRegistry::instance().commit_group_bound_member(app_group,
            mirror.generation, overflow_sock, overflow_gen, 2'101U,
            std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor));
        GroupRegistry::instance().remove_member(
            app_group, mirror.generation, overflow_sock, overflow_gen);
        (void)srt_close(overflow_sock);

        // Removing unverified rows must not bump snapshot_version.
        std::uint64_t version_after_commit = 0;
        {
            const auto rec = GroupRegistry::instance().find(app_group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            version_after_commit = rec->snapshot_version;
        }
        for (std::size_t i = 0; i < unverified_sockets.size(); ++i) {
            GroupRegistry::instance().remove_member(app_group,
                mirror.generation, unverified_sockets[i], unverified_gens[i]);
            (void)srt_close(unverified_sockets[i]);
        }
        {
            const auto rec = GroupRegistry::instance().find(app_group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE_EQ(rec->snapshot_version, version_after_commit);
            REQUIRE(rec->pending_members.empty());
        }

        GroupRegistry::instance().remove_member(
            app_group, mirror.generation, final_real, final_gen);
        (void)srt_close(final_real);
        for (std::size_t i = 0; i < real_sockets.size(); ++i) {
            GroupRegistry::instance().remove_member(
                app_group, mirror.generation, real_sockets[i], real_gens[i]);
            (void)srt_close(real_sockets[i]);
        }
        (void)srt_close(app_group);
    }

    // 2. First-join type-match isolation: an unverified-only mirror created
    //    with a different group type or principal key ID must NOT block a
    //    legitimate first join for the same peer group ID.
    {
        const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'0781);
        GroupRegistry::MirrorExtensions ext_attacker {};
        ext_attacker.peer_auth_group_bound = true;
        ext_attacker.peer_auth_key_id = kp_b.key_id;

        GroupRegistry::MirrorDescription attacker_mirror {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group, SRT_GTYPE_BROADCAST, 9'000U, attacker_mirror, 1U,
            ext_attacker));
        SocketCloser attacker_sock {srt_create_socket()};
        REQUIRE(attacker_sock.handle != SRT_INVALID_SOCK);
        std::uint64_t g_gen = 0;
        std::uint64_t attacker_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(attacker_mirror.group,
            attacker_sock.handle, peer_addr, 10U, -1, g_gen, attacker_gen,
            nullptr, {}, false, std::nullopt, true));

        // Legitimate caller joins with SRT_GTYPE_BACKUP and principal A:
        // must get a distinct unverified mirror and commit as authoritative.
        GroupRegistry::MirrorExtensions ext_legit {};
        ext_legit.peer_auth_group_bound = true;
        ext_legit.peer_auth_key_id = kp_a.key_id;
        GroupRegistry::MirrorDescription legit_mirror {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group, SRT_GTYPE_BACKUP, 3'000U, legit_mirror, 1U, ext_legit));
        REQUIRE(legit_mirror.group != attacker_mirror.group);

        SocketCloser legit_sock {srt_create_socket()};
        REQUIRE(legit_sock.handle != SRT_INVALID_SOCK);
        std::uint64_t legit_gen = 0;
        bool legit_first = false;
        REQUIRE(GroupRegistry::instance().add_member(legit_mirror.group,
            legit_sock.handle, peer_addr, 10U, -1, g_gen, legit_gen,
            &legit_first, {}, false, std::nullopt, true));
        REQUIRE(legit_first);

        std::uint32_t floor = 0;
        REQUIRE(GroupRegistry::instance().commit_group_bound_member(
            legit_mirror.group, legit_mirror.generation, legit_sock.handle,
            legit_gen, 3'000U, std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor));
        GroupRegistry::instance().mark_opened(
            legit_mirror.group, legit_mirror.generation);

        // Once legit_mirror is authoritative, the stale unverified mirror
        // cannot also commit for the same peer_group.
        std::uint32_t attacker_floor = 0;
        REQUIRE(!GroupRegistry::instance().commit_group_bound_member(
            attacker_mirror.group, attacker_mirror.generation,
            attacker_sock.handle, attacker_gen, 9'000U,
            std::span<const std::byte, 32> {kp_b.key_id},
            std::span<const std::byte, 64> {kp_b.pub}, attacker_floor));

        GroupRegistry::instance().remove_member(attacker_mirror.group,
            attacker_mirror.generation, attacker_sock.handle, attacker_gen);
        GroupRegistry::instance().release_empty_mirror(
            attacker_mirror.group, attacker_mirror.generation);
        REQUIRE(
            GroupRegistry::instance().find(attacker_mirror.group) == nullptr);

        GroupRegistry::instance().remove_member(legit_mirror.group,
            legit_mirror.generation, legit_sock.handle, legit_gen);
        (void)srt_close(legit_mirror.group);
    }
}

TEST(m2_group_bound_close_before_rollback_resets_uncommitted_mirror)
{
    SrtSessionGuard guard;
    const auto kp_a = make_keypair(106);
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);

    sockaddr_storage peer_addr {};
    auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_addr);
    peer4.sin_family = AF_INET;
    peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer4.sin_port = htons(12347);

    // 1. Single uncommitted member removed via close/remove_member BEFORE
    //    rollback_group_bound_member_commit must revert opened, ISN, and key
    //    binding so release_empty_mirror frees the mirror and a later join
    //    with an ISN > 2^29 away succeeds cleanly.
    {
        const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'0781);
        GroupRegistry::MirrorExtensions ext {};
        ext.peer_auth_group_bound = true;
        ext.peer_auth_key_id = kp_a.key_id;

        GroupRegistry::MirrorDescription mirror {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group, SRT_GTYPE_BACKUP, 100U, mirror, 1U, ext));

        SocketCloser m1 {srt_create_socket()};
        REQUIRE(m1.handle != SRT_INVALID_SOCK);
        std::uint64_t g_gen = 0;
        std::uint64_t m1_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(mirror.group, m1.handle,
            peer_addr, 10U, -1, g_gen, m1_gen, nullptr, {}, false, std::nullopt,
            true));

        std::uint32_t floor = 0;
        REQUIRE(GroupRegistry::instance().commit_group_bound_member(
            mirror.group, mirror.generation, m1.handle, m1_gen, 100U,
            std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor));

        // Simulate SocketRegistry::close removing the row before rollback.
        GroupRegistry::instance().remove_member(
            mirror.group, mirror.generation, m1.handle, m1_gen);
        GroupRegistry::instance().rollback_group_bound_member_commit(
            mirror.group, mirror.generation, m1.handle, m1_gen);
        {
            const auto rec = GroupRegistry::instance().find(mirror.group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(!rec->opened);
            REQUIRE(!rec->receive_sequence_initialized);
            REQUIRE(!rec->peer_auth_key_id_bound);
            REQUIRE(!rec->peer_auth_peer_known);
        }
        GroupRegistry::instance().release_empty_mirror(
            mirror.group, mirror.generation);
        REQUIRE(GroupRegistry::instance().find(mirror.group) == nullptr);

        // Fresh join > 2^29 away from the rolled-back ISN must succeed.
        constexpr std::uint32_t far_isn = 100U + (1U << 29U) + 4'096U;
        GroupRegistry::MirrorDescription mirror2 {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group, SRT_GTYPE_BACKUP, far_isn, mirror2, 1U, ext));
        SocketCloser m2 {srt_create_socket()};
        REQUIRE(m2.handle != SRT_INVALID_SOCK);
        std::uint64_t m2_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(mirror2.group, m2.handle,
            peer_addr, 10U, -1, g_gen, m2_gen, nullptr, {}, false, std::nullopt,
            true));
        std::uint32_t floor2 = 0;
        REQUIRE(GroupRegistry::instance().commit_group_bound_member(
            mirror2.group, mirror2.generation, m2.handle, m2_gen, far_isn,
            std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor2));
        REQUIRE_EQ(floor2, far_isn);
        GroupRegistry::instance().remove_member(
            mirror2.group, mirror2.generation, m2.handle, m2_gen);
        GroupRegistry::instance().release_empty_mirror(
            mirror2.group, mirror2.generation);
        REQUIRE(GroupRegistry::instance().find(mirror2.group) == nullptr);
    }

    // 2. Two concurrent uncommitted members: removing member 1 via
    //    remove_member transfers commit_effects to member 2, and removing
    //    member 2 reverts and releases the mirror cleanly.
    {
        const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'0782);
        GroupRegistry::MirrorExtensions ext {};
        ext.peer_auth_group_bound = true;
        ext.peer_auth_key_id = kp_a.key_id;

        GroupRegistry::MirrorDescription mirror {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            peer_group, SRT_GTYPE_BACKUP, 500U, mirror, 1U, ext));
        SocketCloser m1 {srt_create_socket()};
        SocketCloser m2 {srt_create_socket()};
        std::uint64_t g_gen = 0;
        std::uint64_t m1_gen = 0;
        std::uint64_t m2_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(mirror.group, m1.handle,
            peer_addr, 10U, -1, g_gen, m1_gen, nullptr, {}, false, std::nullopt,
            true));
        REQUIRE(GroupRegistry::instance().add_member(mirror.group, m2.handle,
            peer_addr, 10U, -1, g_gen, m2_gen, nullptr, {}, false, std::nullopt,
            true));
        std::uint32_t floor1 = 0;
        std::uint32_t floor2 = 0;
        REQUIRE(GroupRegistry::instance().commit_group_bound_member(
            mirror.group, mirror.generation, m1.handle, m1_gen, 500U,
            std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor1));
        REQUIRE(GroupRegistry::instance().commit_group_bound_member(
            mirror.group, mirror.generation, m2.handle, m2_gen, 500U,
            std::span<const std::byte, 32> {kp_a.key_id},
            std::span<const std::byte, 64> {kp_a.pub}, floor2));

        GroupRegistry::instance().remove_member(
            mirror.group, mirror.generation, m1.handle, m1_gen);
        {
            const auto rec = GroupRegistry::instance().find(mirror.group);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->opened);
            REQUIRE(rec->peer_auth_key_id_bound);
            REQUIRE_EQ(rec->members.size(), 1U);
        }

        GroupRegistry::instance().remove_member(
            mirror.group, mirror.generation, m2.handle, m2_gen);
        GroupRegistry::instance().release_empty_mirror(
            mirror.group, mirror.generation);
        REQUIRE(GroupRegistry::instance().find(mirror.group) == nullptr);
    }
}

TEST(m2_group_bound_group_close_closes_pending_member_sockets)
{
    SrtSessionGuard guard;
    const auto kp_a = make_keypair(107);
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);

    sockaddr_storage peer_addr {};
    auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_addr);
    peer4.sin_family = AF_INET;
    peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer4.sin_port = htons(12348);

    const SRTSOCKET peer_group = static_cast<SRTSOCKET>(0x4000'0783);
    GroupRegistry::MirrorExtensions ext {};
    ext.peer_auth_group_bound = true;
    ext.peer_auth_key_id = kp_a.key_id;

    GroupRegistry::MirrorDescription mirror {};
    REQUIRE(GroupRegistry::instance().prepare_mirror(
        listener.handle, peer_group, SRT_GTYPE_BACKUP, 700U, mirror, 1U, ext));

    const SRTSOCKET active_sock = srt_create_socket();
    const SRTSOCKET pending_sock = srt_create_socket();
    REQUIRE(active_sock != SRT_INVALID_SOCK);
    REQUIRE(pending_sock != SRT_INVALID_SOCK);

    std::uint64_t g_gen = 0;
    std::uint64_t active_gen = 0;
    std::uint64_t pending_gen = 0;
    REQUIRE(GroupRegistry::instance().add_member(mirror.group, active_sock,
        peer_addr, 10U, -1, g_gen, active_gen, nullptr, {}, false, std::nullopt,
        true));
    std::uint32_t floor = 0;
    REQUIRE(GroupRegistry::instance().commit_group_bound_member(mirror.group,
        mirror.generation, active_sock, active_gen, 700U,
        std::span<const std::byte, 32> {kp_a.key_id},
        std::span<const std::byte, 64> {kp_a.pub}, floor));
    GroupRegistry::instance().mark_opened(mirror.group, mirror.generation);

    // Stage a second member in pending_members (not yet committed).
    REQUIRE(GroupRegistry::instance().add_member(mirror.group, pending_sock,
        peer_addr, 10U, -1, g_gen, pending_gen, nullptr, {}, false,
        std::nullopt, true));
    REQUIRE(SocketRegistry::instance().find(pending_sock) != nullptr);

    // Closing the group must close both committed and pending member sockets.
    REQUIRE_EQ(srt_close(mirror.group), 0);
    REQUIRE(SocketRegistry::instance().find(active_sock) == nullptr);
    REQUIRE(SocketRegistry::instance().find(pending_sock) == nullptr);
}

TEST(m2_group_bound_accept_publication_survives_full_backlog_and_ever_committed)
{
    SrtSessionGuard guard;
    const auto kp_listener = make_keypair(108);
    const auto kp_caller = make_keypair(109);

    // 1. Registry invariant: release_group_accept_publication cannot clear
    //    accept_published once mark_opened() has marked ever_committed.
    {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        GroupRegistry::MirrorExtensions ext {};
        ext.peer_auth_group_bound = true;
        ext.peer_auth_key_id = kp_caller.key_id;
        GroupRegistry::MirrorDescription mirror {};
        REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
            static_cast<SRTSOCKET>(0x4000'0784), SRT_GTYPE_BACKUP, 900U, mirror,
            1U, ext));
        REQUIRE(!GroupRegistry::instance().is_group_accept_published(
            mirror.group, mirror.generation));
        REQUIRE(GroupRegistry::instance().claim_group_accept_publication(
            mirror.group, mirror.generation));
        REQUIRE(GroupRegistry::instance().is_group_accept_published(
            mirror.group, mirror.generation));
        GroupRegistry::instance().mark_opened(mirror.group, mirror.generation);
        GroupRegistry::instance().release_group_accept_publication(
            mirror.group, mirror.generation);
        REQUIRE(GroupRegistry::instance().is_group_accept_published(
            mirror.group, mirror.generation));
        REQUIRE_EQ(srt_close(mirror.group), 0);
    }

    // 2. End-to-end bonded listeners: Listener 1 has a full accept backlog
    //    (size 1, occupied by an unaccepted single socket) and Listener 2 has
    //    an open backlog. A caller group connecting member 1 to Listener 1
    //    (which fails late accept reservation) must not poison publication on
    //    Listener 2; member 2 on Listener 2 delivers the group to srt_accept,
    //    and a subsequent joining member 3 on Listener 1 succeeds even while
    //    Listener 1's accept queue remains full.
    {
        SocketCloser l1 {srt_create_socket()};
        SocketCloser l2 {srt_create_socket()};
        REQUIRE(l1.handle != SRT_INVALID_SOCK);
        REQUIRE(l2.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            l1.handle, kp_listener, kp_caller.pub, true, true);
        configure_peer_auth_handle(
            l2.handle, kp_listener, kp_caller.pub, true, true);

        const int no_block = 0;
        REQUIRE_EQ(srt_setsockflag(
                       l1.handle, SRTO_RCVSYN, &no_block, sizeof(no_block)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       l2.handle, SRTO_RCVSYN, &no_block, sizeof(no_block)),
            0);

        auto a1 = loopback_address(0);
        auto a2 = loopback_address(0);
        REQUIRE_EQ(
            srt_bind(l1.handle, reinterpret_cast<sockaddr*>(&a1), sizeof(a1)),
            0);
        REQUIRE_EQ(
            srt_bind(l2.handle, reinterpret_cast<sockaddr*>(&a2), sizeof(a2)),
            0);
        a1 = bound_address(l1.handle);
        a2 = bound_address(l2.handle);

        REQUIRE(GroupRegistry::instance().bond_listeners(
            std::vector<SRTSOCKET> {l1.handle, l2.handle}, 1U));
        REQUIRE_EQ(srt_listen(l1.handle, 1), 0);
        REQUIRE_EQ(srt_listen(l2.handle, 4), 0);

        // Occupy Listener 1's single accept slot without calling srt_accept,
        // and wait until Listener 1 has actually queued it.
        SocketCloser filler {srt_create_socket()};
        REQUIRE(filler.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            filler.handle, kp_caller, kp_listener.pub, true, false);
        REQUIRE_EQ(srt_connect(filler.handle,
                       reinterpret_cast<const sockaddr*>(&a1), sizeof(a1)),
            0);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2'000}, [&] {
            const auto rec = SocketRegistry::instance().find(l1.handle);
            return rec != nullptr
                && rec->pending_accepts.load(std::memory_order_acquire) == 1U;
        }));

        // Caller group attempts member 1 on full Listener 1 (must fail without
        // claiming accept_published), then connects member 2 on Listener 2.
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, kp_caller, kp_listener.pub, true, false);
        const int commit_timeout_ms = 1'500;
        REQUIRE_EQ(srt_setsockflag(caller_group.handle,
                       SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &commit_timeout_ms,
                       sizeof(commit_timeout_ms)),
            0);

        SRT_SOCKGROUPCONFIG cfg1 = srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&a1), sizeof(a1));
        const int cfg1_rc = srt_connect_group(caller_group.handle, &cfg1, 1);
        if (cfg1_rc != SRT_ERROR) {
            REQUIRE(wait_for_condition(std::chrono::milliseconds {2'000}, [&] {
                const auto st = srt_getsockstate(cfg1.id);
                return st == SRTS_BROKEN || st == SRTS_CLOSED
                    || st == SRTS_NONEXIST;
            }));
        }

        SRT_SOCKGROUPCONFIG cfg2 = srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&a2), sizeof(a2));
        REQUIRE(srt_connect_group(caller_group.handle, &cfg2, 1) >= 0);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2'000}, [&] {
            accepted_group = srt_accept(l2.handle, nullptr, nullptr);
            return accepted_group != SRT_INVALID_SOCK;
        }));
        SocketCloser accepted_group_closer {accepted_group};

        // Listener 1 is STILL full, yet a joining member for the already-
        // published group must succeed without consuming an accept slot.
        SRT_SOCKGROUPCONFIG cfg3 = srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&a1), sizeof(a1));
        REQUIRE(srt_connect_group(caller_group.handle, &cfg3, 1) >= 0);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2'000}, [&] {
            return srt_getsockstate(cfg3.id) == SRTS_CONNECTED;
        }));
        REQUIRE(wait_for_condition(std::chrono::milliseconds {2'000}, [&] {
            std::array<SRT_SOCKGROUPDATA, 4> data {};
            std::size_t count = data.size();
            return srt_group_data(accepted_group, data.data(), &count) == 2
                && count == 2U;
        }));

        const SRTSOCKET accepted_filler =
            srt_accept(l1.handle, nullptr, nullptr);
        REQUIRE(accepted_filler != SRT_INVALID_SOCK);
        (void)srt_close(accepted_filler);
    }
}
