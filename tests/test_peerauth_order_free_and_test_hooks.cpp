// SPDX-License-Identifier: MIT
#include "test.hpp"

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH

#include "compat/platform_networking.hpp"
#include "robotweax/srt/crypto.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace robotweax::srt;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

struct SrtGuard {
    SrtGuard()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~SrtGuard()
    {
        (void)srt_cleanup();
    }
};

struct SocketCloser {
    SRTSOCKET handle = SRT_INVALID_SOCK;
    SocketCloser() = default;
    explicit SocketCloser(SRTSOCKET s) noexcept
        : handle(s)
    {
    }
    ~SocketCloser()
    {
        reset();
    }
    SocketCloser(const SocketCloser&) = delete;
    SocketCloser& operator=(const SocketCloser&) = delete;
    void reset(SRTSOCKET next = SRT_INVALID_SOCK) noexcept
    {
        if (handle != SRT_INVALID_SOCK) {
            (void)srt_close(handle);
        }
        handle = next;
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
            static_cast<std::byte>((seed * 37U + i * 13U + 11U) & 0xffU);
    }
    kp.scalar[0] = std::byte {0x01};
    std::unique_ptr<P256Key> key;
    REQUIRE_EQ(
        default_crypto_provider().import_p256_key(kp.scalar, key), Error::none);
    REQUIRE(key != nullptr);
    REQUIRE_EQ(key->public_key(kp.pub), Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(kp.pub, kp.key_id), Error::none);
    return kp;
}

sockaddr_in loopback_address()
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    return addr;
}

sockaddr_in bound_address(SRTSOCKET sock)
{
    sockaddr_in addr {};
    int len = static_cast<int>(sizeof(addr));
    REQUIRE_EQ(
        srt_getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len), 0);
    return addr;
}

void exchange_bidirectional_data(
    SRTSOCKET caller, SRTSOCKET accepted, std::string_view tag)
{
    const auto send_and_recv = [](SRTSOCKET sender, SRTSOCKET receiver,
                                   std::string_view payload) {
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(sender, payload.data(),
                       static_cast<int>(payload.size()), &ctrl),
            static_cast<int>(payload.size()));
        std::array<char, 2048> buf {};
        const auto deadline = Clock::now() + seconds {3};
        while (Clock::now() < deadline) {
            SRT_MSGCTRL rctrl = srt_msgctrl_default;
            const int rc = srt_recvmsg2(
                receiver, buf.data(), static_cast<int>(buf.size()), &rctrl);
            if (rc > 0) {
                REQUIRE_EQ(
                    std::string_view(buf.data(), static_cast<std::size_t>(rc)),
                    payload);
                return;
            }
            std::this_thread::sleep_for(milliseconds {5});
        }
        REQUIRE(false);
    };
    send_and_recv(caller, accepted, std::string("c2l:") + std::string(tag));
    send_and_recv(accepted, caller, std::string("l2c:") + std::string(tag));
}

#ifdef ROBOTWEAX_SRT_PUBLIC_TEST_HOOKS
int dummy_external_sign(
    void*, const uint8_t*, size_t, uint8_t*, size_t, uint32_t) noexcept
{
    // Never reached when SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY overrides M3.
    return ROBOTWEAX_SRT_SIGNER_FAILED;
}
#endif

} // namespace

TEST(peer_auth_in_memory_order_free_multicast_conflicts)
{
    SrtGuard guard;
    const int on = 1, off = 0;
    auto source = loopback_address();
    source.sin_port = htons(9401);
    auto group = source;
    group.sin_addr.s_addr = htonl(0xefff0101U);
    for (auto option :
        {SRTO_ROBOTWEAX_MCAST_SOURCE, SRTO_ROBOTWEAX_MCAST_COORDINATED,
            SRTO_ROBOTWEAX_MCAST_GROUP, SRTO_ROBOTWEAX_MCAST_INDEPENDENT}) {
        const auto set_multicast = [&](SRTSOCKET sock) {
            if (option == SRTO_ROBOTWEAX_MCAST_SOURCE)
                return srt_setsockflag(sock, option, &source, sizeof(source));
            if (option == SRTO_ROBOTWEAX_MCAST_GROUP)
                return srt_setsockflag(sock, option, &group, sizeof(group));
            return srt_setsockflag(sock, option, &on, sizeof(on));
        };
        SocketCloser policy_first {srt_create_socket()};
        REQUIRE_EQ(srt_setsockflag(policy_first.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
            0);
        REQUIRE_EQ(set_multicast(policy_first.handle), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        if (option == SRTO_ROBOTWEAX_MCAST_COORDINATED) {
            REQUIRE_EQ(
                srt_setsockflag(policy_first.handle, option, &off, sizeof(off)),
                0);
        }

        SocketCloser multicast_first {srt_create_socket()};
        REQUIRE_EQ(set_multicast(multicast_first.handle), 0);
        REQUIRE_EQ(srt_setsockflag(multicast_first.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    }
}

// C1 + C2/C3 unit/in-memory contract test:
// - Verifies SRTO_ROBOTWEAX_PEERAUTH_POLICY is order-free with
//   SRTO_ENFORCEDENCRYPTION, SRTO_CRYPTOMODE, SRTO_PBKEYLEN, SRTO_PASSPHRASE,
//   SRTO_ROBOTWEAX_SESSIONAUTH, SRTO_ROBOTWEAX_PEERAUTH_MODE, and credentials.
// - Verifies invalid combinations are rejected atomically at srt_listen().
// - Verifies test-only hooks return SRT_EINVOP and srt_setrejectreason refuses
//   < 1000 in default/release builds, while validating cleanly when built with
//   -DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON.
TEST(peer_auth_in_memory_order_free_options_and_hook_gate)
{
    SrtGuard guard;
    const auto kp_a = make_keypair(41);
    const auto kp_b = make_keypair(42);
    const char passphrase[] = "order-free-peerauth-secret";
    const int passphrase_len = static_cast<int>(sizeof(passphrase) - 1);

    // 1. Order-free permutations for HYBRID_PSK and PASSWORDLESS (policy set
    //    first before ENFORCEDENCRYPTION, CRYPTOMODE, PBKEYLEN, PASSPHRASE).
    for (const bool passwordless : {false, true}) {
        const int policy = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        const int enforced = 1;
        const int gcm = 2;
        const int pbkeylen = 32;
        const int sessionauth = 1;
        const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                      : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;

        SocketCloser sock {srt_create_socket()};
        REQUIRE(sock.handle != SRT_INVALID_SOCK);

        // Policy FIRST (previously failed with SRT_EINVPARAM = 5003).
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &policy, sizeof(policy)),
            0);
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ENFORCEDENCRYPTION,
                       &enforced, sizeof(enforced)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       sock.handle, SRTO_PBKEYLEN, &pbkeylen, sizeof(pbkeylen)),
            0);
        if (!passwordless) {
            REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_PASSPHRASE, passphrase,
                           passphrase_len),
                0);
            REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &sessionauth, sizeof(sessionauth)),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                       &mode, sizeof(mode)),
            0);
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       kp_a.scalar.data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       kp_b.pub.data(), 64),
            0);

        // Before SRTO_CRYPTOMODE=2 is set, srt_listen() MUST fail atomically
        // with SRT_ESECFAIL.
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(
            srt_bind(sock.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
                sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 4), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);

        // Setting SRTO_CRYPTOMODE=1 (AES-CTR) still fails at srt_listen().
        const int ctr = 1;
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_CRYPTOMODE, &ctr, sizeof(ctr)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 4), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);

        // Now set SRTO_CRYPTOMODE=2 -> srt_listen() succeeds cleanly!
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 4), 0);
    }

    // 2. In both modes listen must fail until enforcement is restored.
    // Exercise both orders of the HYBRID_PSK session and encryption options.
    enum class Order { passwordless, enforcement_first, session_first };
    for (const auto order :
        {Order::passwordless, Order::enforcement_first, Order::session_first}) {
        SocketCloser sock {srt_create_socket()};
        REQUIRE(sock.handle != SRT_INVALID_SOCK);
        const int off = 0, on = 1, gcm = 2;
        if (order != Order::session_first) {
            REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ENFORCEDENCRYPTION,
                           &off, sizeof(off)),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &on, sizeof(on)),
            0);
        if (order == Order::passwordless) {
            const int pwless = ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
            REQUIRE_EQ(
                srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                    &pwless, sizeof(pwless)),
                0);
        } else {
            REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &on, sizeof(on)),
                0);
            if (order == Order::session_first) {
                REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ENFORCEDENCRYPTION,
                               &off, sizeof(off)),
                    0);
            }
            // Do not leak an invalid standalone SESSIONAUTH configuration.
            REQUIRE_EQ(srt_setsockflag(sock.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_POLICY, &off, sizeof(off)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
            REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_PASSPHRASE, passphrase,
                           passphrase_len),
                0);
        }
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
            0);
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       kp_a.scalar.data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       kp_b.pub.data(), 64),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(
            srt_bind(sock.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
                sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 4), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);

        REQUIRE_EQ(srt_setsockflag(
                       sock.handle, SRTO_ENFORCEDENCRYPTION, &on, sizeof(on)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 4), 0);
    }

    // 3. SRTO_PAYLOADSIZE stays consistent whether CRYPTOMODE=2 is set before
    //    or after SRTO_ROBOTWEAX_PEERAUTH_POLICY=1 with FEC enabled.
    {
        const char fec[] = "fec,cols:4,rows:2,layout:even,arq:onreq";
        const int fec_len = static_cast<int>(sizeof(fec) - 1);
        const int on = 1, gcm = 2;
        SocketCloser s_before {srt_create_socket()};
        SocketCloser s_after {srt_create_socket()};
        // The default 1316-byte payload must exceed the negotiated limit.
        const int mss = 1200;
        for (auto handle : {s_before.handle, s_after.handle})
            REQUIRE_EQ(srt_setsockflag(handle, SRTO_MSS, &mss, sizeof(mss)), 0);
        REQUIRE_EQ(srt_setsockflag(
                       s_before.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
            0);
        REQUIRE_EQ(srt_setsockflag(s_before.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(s_before.handle, SRTO_PACKETFILTER, fec, fec_len),
            0);

        REQUIRE_EQ(srt_setsockflag(s_after.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(s_after.handle, SRTO_PACKETFILTER, fec, fec_len),
            0);
        int intermediate = 0, size = sizeof(intermediate);
        REQUIRE_EQ(srt_getsockflag(
                       s_after.handle, SRTO_PAYLOADSIZE, &intermediate, &size),
            0);
        REQUIRE_EQ(intermediate, 1112);
        REQUIRE_EQ(
            srt_setsockflag(s_after.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
            0);

        int pl_before = 0, pl_after = 0;
        int sz_before = sizeof(pl_before), sz_after = sizeof(pl_after);
        REQUIRE_EQ(srt_getsockflag(s_before.handle, SRTO_PAYLOADSIZE,
                       &pl_before, &sz_before),
            0);
        REQUIRE_EQ(srt_getsockflag(
                       s_after.handle, SRTO_PAYLOADSIZE, &pl_after, &sz_after),
            0);
        REQUIRE_EQ(pl_before, 1096);
        REQUIRE_EQ(pl_after, 1096);
    }

    // 4. C2 & C3 compile-time gate verification.
    {
        SocketCloser sock {srt_create_socket()};
        SocketCloser grp {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(sock.handle != SRT_INVALID_SOCK);
        REQUIRE(grp.handle != SRT_INVALID_SOCK);
        int flags_val = 0x08;
        int out = 0;
        int out_len = sizeof(out);
#ifndef ROBOTWEAX_SRT_PUBLIC_TEST_HOOKS
        // Release / default build: hooks MUST be absent (SRT_EINVOP) and
        // srt_setrejectreason MUST refuse every code < 1000 (SRT_EINVPARAM).
        for (SRTSOCKET target : {sock.handle, grp.handle}) {
            REQUIRE_EQ(
                srt_setsockflag(target, SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS,
                    &flags_val, sizeof(flags_val)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
            REQUIRE_EQ(
                srt_getsockflag(target, SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS,
                    &out, &out_len),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

            REQUIRE_EQ(
                srt_setsockflag(target, SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                    kp_b.scalar.data(), 32),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
            REQUIRE_EQ(
                srt_getsockflag(target, SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                    &out, &out_len),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        }
        for (int code : {static_cast<int>(SRT_REJ_UNKNOWN),
                 static_cast<int>(SRT_REJ_BACKLOG),
                 static_cast<int>(SRT_REJ_BADSECRET),
                 static_cast<int>(SRT_REJ_UNSECURE),
                 ROBOTWEAX_SRT_REJ_SIGNER_FAILED,
                 ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT, 999}) {
            REQUIRE_EQ(srt_setrejectreason(sock.handle, code), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        }
#else
        // Opt-in test-hook build: validate bounds, write-only getters, clear,
        // and library reject codes in srt_setrejectreason.
        int bad_low = -2, bad_high = 256, clear_flags = -1;
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS,
                &bad_low, sizeof(bad_low)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS,
                &bad_high, sizeof(bad_high)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS,
                &flags_val, sizeof(flags_val)),
            0);
        REQUIRE_EQ(srt_getsockflag(sock.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS, &out, &out_len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS,
                &clear_flags, sizeof(clear_flags)),
            0);

        std::array<std::byte, 32> zero_key {};
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                zero_key.data(), 32),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                kp_b.scalar.data(), 31),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                kp_b.scalar.data(), 32),
            0);
        REQUIRE_EQ(srt_getsockflag(sock.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY, &out, &out_len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        REQUIRE_EQ(srt_setsockflag(sock.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY, nullptr, 0),
            0);

        for (int code : {static_cast<int>(SRT_REJ_UNKNOWN),
                 static_cast<int>(SRT_REJ_BACKLOG),
                 static_cast<int>(SRT_REJ_BADSECRET),
                 static_cast<int>(SRT_REJ_UNSECURE),
                 static_cast<int>(SRT_REJ_TIMEOUT),
                 ROBOTWEAX_SRT_REJ_SIGNER_FAILED,
                 ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT}) {
            REQUIRE_EQ(srt_setrejectreason(sock.handle, code), 0);
            REQUIRE_EQ(srt_getrejectreason(sock.handle), code);
        }
        for (int bad : {-1, 999}) {
            REQUIRE_EQ(srt_setrejectreason(sock.handle, bad), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        }
#endif
    }
}

// C1 public E2E verification: setting SRTO_ROBOTWEAX_PEERAUTH_POLICY first
// (before ENFORCEDENCRYPTION, CRYPTOMODE, PBKEYLEN, PASSPHRASE, SESSIONAUTH,
// MODE, KEY, TRUSTED) works for callers, listeners, and provisional children
// in srt_listen_callback, while missing prerequisites fail atomically at
// connect/listen/end-of-callback.
TEST(peer_auth_public_order_free_connect_listen_and_callback)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(51);
    const auto listener_kp = make_keypair(52);
    const char passphrase[] = "order-free-e2e-passphrase";
    const int passphrase_len = static_cast<int>(sizeof(passphrase) - 1);

    const auto configure_policy_first = [&](SRTSOCKET sock, const KeyPair& own,
                                            const KeyPair& peer,
                                            bool passwordless) {
        const int policy = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        const int enforced = 1;
        const int gcm = 2;
        const int pbkeylen = 32;
        const int sessionauth = 1;
        const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                      : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
        const int timeout_ms = 2'000;
        const int latency_ms = 20;
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
            0);
        // Policy FIRST, then ENFORCEDENCRYPTION, PBKEYLEN, PASSPHRASE, MODE,
        // CRYPTOMODE, SESSIONAUTH, KEY, TRUSTED.
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &policy, sizeof(policy)),
            0);
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ENFORCEDENCRYPTION, &enforced,
                       sizeof(enforced)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(sock, SRTO_PBKEYLEN, &pbkeylen, sizeof(pbkeylen)),
            0);
        if (!passwordless) {
            REQUIRE_EQ(srt_setsockflag(
                           sock, SRTO_PASSPHRASE, passphrase, passphrase_len),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, sizeof(mode)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(sock, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        if (!passwordless) {
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &sessionauth, sizeof(sessionauth)),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       own.scalar.data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       peer.pub.data(), 64),
            0);
    };

    // 1. Both HYBRID_PSK and PASSWORDLESS with policy-first configuration.
    for (const bool passwordless : {false, true}) {
        SocketCloser listener {srt_create_socket()};
        SocketCloser caller {srt_create_socket()};
        configure_policy_first(
            listener.handle, listener_kp, caller_kp, passwordless);
        configure_policy_first(
            caller.handle, caller_kp, listener_kp, passwordless);

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

        SocketCloser accepted;
        std::thread accept_th([&] {
            accepted.reset(srt_accept(listener.handle, nullptr, nullptr));
        });
        REQUIRE_EQ(srt_connect(caller.handle,
                       reinterpret_cast<const sockaddr*>(&listen_addr),
                       sizeof(listen_addr)),
            0);
        accept_th.join();
        REQUIRE(accepted.handle != SRT_INVALID_SOCK);
        exchange_bidirectional_data(caller.handle, accepted.handle,
            passwordless ? "c1-pwless" : "c1-psk");
    }

    // A group also defers enforcement until connect. Correcting the
    // incomplete template must allow another attempt on the same handle.
    {
        SocketCloser listener {srt_create_socket()};
        SocketCloser group {srt_create_group(SRT_GTYPE_BROADCAST)};
        const int on = 1, off = 0;
        REQUIRE_EQ(srt_setsockflag(
                       listener.handle, SRTO_GROUPCONNECT, &on, sizeof(on)),
            0);
        configure_policy_first(listener.handle, listener_kp, caller_kp, false);
        configure_policy_first(group.handle, caller_kp, listener_kp, false);
        const auto address = loopback_address();
        REQUIRE_EQ(
            srt_bind(listener.handle,
                reinterpret_cast<const sockaddr*>(&address), sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);
        const auto bound = bound_address(listener.handle);
        auto endpoint = srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&bound), sizeof(bound));
        REQUIRE_EQ(srt_setsockflag(group.handle, SRTO_ENFORCEDENCRYPTION, &off,
                       sizeof(off)),
            0);
        REQUIRE_EQ(srt_connect_group(group.handle, &endpoint, 1), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
        REQUIRE_EQ(endpoint.errorcode, SRT_ESECFAIL);
        REQUIRE_EQ(srt_setsockflag(
                       group.handle, SRTO_ENFORCEDENCRYPTION, &on, sizeof(on)),
            0);
        REQUIRE(srt_connect_group(group.handle, &endpoint, 1) >= 0);
        SocketCloser accepted {srt_accept(listener.handle, nullptr, nullptr)};
        REQUIRE(accepted.handle != SRT_INVALID_SOCK);
    }

    // 2. Caller missing SRTO_CRYPTOMODE=2 fails atomically at srt_connect()
    //    with SRT_ESECFAIL; provisional child setting POLICY=1 before
    //    CRYPTOMODE=2 in srt_listen_callback succeeds, while omitting
    //    CRYPTOMODE=2 rejects caller with SRT_REJ_UNSECURE.
    {
        struct CbState {
            KeyPair listener_kp;
            KeyPair caller_kp;
            bool omit_gcm = false;
        } state {listener_kp, caller_kp, false};

        SocketCloser listener {srt_create_socket()};
        const int timeout_ms = 2'000;
        REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_CONNTIMEO, &timeout_ms,
                       sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(
            srt_listen_callback(
                listener.handle,
                [](void* opq, SRTSOCKET ns, int, const sockaddr*,
                    const char*) -> int {
                    const auto* st = static_cast<const CbState*>(opq);
                    const int on = 1, gcm = 2;
                    const int pwless = ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
                    if (srt_setsockflag(
                            ns, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on))
                            != 0
                        || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                               &pwless, sizeof(pwless))
                            != 0
                        || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                               st->listener_kp.scalar.data(), 32)
                            != 0
                        || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                               st->caller_kp.pub.data(), 64)
                            != 0) {
                        return -1;
                    }
                    if (!st->omit_gcm
                        && srt_setsockflag(
                               ns, SRTO_CRYPTOMODE, &gcm, sizeof(gcm))
                            != 0) {
                        return -1;
                    }
                    return 0;
                },
                &state),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

        // Caller missing SRTO_CRYPTOMODE=2 -> SRT_ESECFAIL at srt_connect().
        {
            SocketCloser bad_caller {srt_create_socket()};
            const int on = 1;
            const int pwless = ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
            REQUIRE_EQ(srt_setsockflag(bad_caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
                0);
            REQUIRE_EQ(
                srt_setsockflag(bad_caller.handle, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                    &pwless, sizeof(pwless)),
                0);
            REQUIRE_EQ(
                srt_setsockflag(bad_caller.handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                    caller_kp.scalar.data(), 32),
                0);
            REQUIRE_EQ(srt_setsockflag(bad_caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                           listener_kp.pub.data(), 64),
                0);
            REQUIRE_EQ(srt_connect(bad_caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
        }

        // Provisional child sets POLICY=1 before CRYPTOMODE=2 -> connects!
        {
            SocketCloser good_caller {srt_create_socket()};
            configure_policy_first(
                good_caller.handle, caller_kp, listener_kp, true);
            SocketCloser accepted;
            std::thread accept_th([&] {
                accepted.reset(srt_accept(listener.handle, nullptr, nullptr));
            });
            REQUIRE_EQ(srt_connect(good_caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                0);
            accept_th.join();
            REQUIRE(accepted.handle != SRT_INVALID_SOCK);
            exchange_bidirectional_data(
                good_caller.handle, accepted.handle, "c1-cb-order");
        }

        // Provisional child sets POLICY=1 without CRYPTOMODE=2 -> rejected.
        state.omit_gcm = true;
        {
            SocketCloser caller {srt_create_socket()};
            configure_policy_first(caller.handle, caller_kp, listener_kp, true);
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
            REQUIRE_EQ(srt_getrejectreason(caller.handle), SRT_REJ_UNSECURE);
        }
    }
}

// C2 & C3 public E2E verification:
// - Default/release builds: confirms test-only options return SRT_EINVOP and
//   srt_setrejectreason refuses < 1000.
// - Opt-in -DROBOTWEAX_SRT_ENABLE_TEST_HOOKS=ON builds: verifies (a) caller M1
//   Flags outside {0x00, 0x01, 0x03}, (b) offer key A / prove with key B (both
//   scalar and external-signer key A, HYBRID_PSK and PASSWORDLESS), and (c)
//   srt_setrejectreason with library reject codes < 1000 over live UDP.
TEST(peer_auth_public_opt_in_test_hooks_m1_flags_key_mismatch_and_reject_codes)
{
    SrtGuard guard;
#ifndef ROBOTWEAX_SRT_PUBLIC_TEST_HOOKS
    SocketCloser sock {srt_create_socket()};
    REQUIRE(sock.handle != SRT_INVALID_SOCK);
    const int val = 0x08;
    REQUIRE_EQ(srt_setsockflag(sock.handle,
                   SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS, &val, sizeof(val)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setrejectreason(sock.handle, SRT_REJ_BACKLOG), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
#else
    const auto key_a = make_keypair(61);
    const auto key_b = make_keypair(62);
    const auto listener_kp = make_keypair(63);
    const char passphrase[] = "test-hooks-e2e-passphrase";
    const int passphrase_len = static_cast<int>(sizeof(passphrase) - 1);

    const auto configure_endpoint = [&](SRTSOCKET sock, const KeyPair& own,
                                        const KeyPair& peer, bool passwordless,
                                        int timeout_ms = 2'000) {
        const int on = 1, gcm = 2;
        const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                      : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
        const int latency_ms = 20;
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, sizeof(mode)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(sock, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        if (!passwordless) {
            REQUIRE_EQ(srt_setsockflag(
                           sock, SRTO_PASSPHRASE, passphrase, passphrase_len),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           sock, SRTO_ROBOTWEAX_SESSIONAUTH, &on, sizeof(on)),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       own.scalar.data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       peer.pub.data(), 64),
            0);
    };

    // 1. C2(a): Caller sends M1 Flags outside {0x00, 0x01, 0x03}.
    {
        struct FlagObserver {
            std::atomic<std::uint32_t> last_flags {0xffffffffU};
            std::atomic<int> cb_count {0};
        } observer;

        SocketCloser listener {srt_create_socket()};
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        configure_endpoint(listener.handle, listener_kp, key_a, false);
        const int cap = 16;
        REQUIRE_EQ(
            srt_setsockflag(listener.handle,
                SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP, &cap, sizeof(cap)),
            0);
        REQUIRE_EQ(
            srt_listen_callback(
                listener.handle,
                [](void* opq, SRTSOCKET ns, int, const sockaddr*,
                    const char*) -> int {
                    auto* obs = static_cast<FlagObserver*>(opq);
                    obs->cb_count.fetch_add(1, std::memory_order_relaxed);
                    std::uint32_t flags = 0xffffffffU;
                    int flen = static_cast<int>(sizeof(flags));
                    if (srt_getsockflag(ns,
                            SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &flags,
                            &flen)
                        == 0) {
                        obs->last_flags.store(flags, std::memory_order_release);
                    }
                    return 0;
                },
                &observer),
            0);

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);

        for (int bad_flags : {0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0xff}) {
            observer.last_flags.store(0xffffffffU, std::memory_order_release);
            const int cb_before =
                observer.cb_count.load(std::memory_order_acquire);
            const bool structurally_valid =
                (bad_flags == 0x05 || bad_flags == 0x07);
            SocketCloser caller {srt_create_socket()};
            configure_endpoint(caller.handle, key_a, listener_kp, false,
                structurally_valid ? 1'500 : 450);
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS, &bad_flags,
                           sizeof(bad_flags)),
                0);
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            const int connect_err = srt_getlasterror(nullptr);
            const int reject_reason = srt_getrejectreason(caller.handle);
            REQUIRE_EQ(srt_accept(listener.handle, nullptr, nullptr),
                SRT_INVALID_SOCK);
            if (structurally_valid) {
                // Structurally valid group-bound flags (0x05/0x07) on a
                // unicast listener are visible via OFFERED_FLAGS before the
                // listener rejects with SRT_REJ_UNSECURE (wire 1011).
                REQUIRE_EQ(connect_err, SRT_ESECFAIL);
                REQUIRE_EQ(reject_reason, SRT_REJ_UNSECURE);
                REQUIRE_EQ(observer.last_flags.load(std::memory_order_acquire),
                    static_cast<std::uint32_t>(bad_flags));
            } else {
                // Structurally invalid flags (0x02, 0x04, 0x06, 0x08, 0xff)
                // are dropped at datagram decode before reaching the listen
                // callback, so the caller fails without admission.
                REQUIRE_EQ(connect_err, SRT_ENOSERVER);
                REQUIRE_EQ(reject_reason, SRT_REJ_TIMEOUT);
                REQUIRE_EQ(observer.cb_count.load(std::memory_order_acquire),
                    cb_before);
            }
        }

        // Clearing the override (-1) restores normal connection.
        {
            const bool blocking = true;
            REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &blocking,
                           sizeof(blocking)),
                0);
            SocketCloser caller {srt_create_socket()};
            configure_endpoint(caller.handle, key_a, listener_kp, false);
            int bogus = 0x08, clear = -1;
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS, &bogus,
                           sizeof(bogus)),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS, &clear,
                           sizeof(clear)),
                0);
            SocketCloser accepted;
            std::thread accept_th([&] {
                accepted.reset(srt_accept(listener.handle, nullptr, nullptr));
            });
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                0);
            accept_th.join();
            REQUIRE(accepted.handle != SRT_INVALID_SOCK);
            exchange_bidirectional_data(
                caller.handle, accepted.handle, "c2a-cleared");
        }
    }

    // 2. C2(b): Caller offers key A (M1) and proves with key B (M3) — tested
    //    for both HYBRID_PSK and PASSWORDLESS, and also external signer A +
    //    proof key B.
    for (const bool passwordless : {false, true}) {
        struct OfferState {
            KeyPair key_a;
            std::atomic<int> matched_key_a {0};
        } offer_state {key_a};

        SocketCloser listener {srt_create_socket()};
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        configure_endpoint(listener.handle, listener_kp, key_a, passwordless);
        const int cap = 16;
        REQUIRE_EQ(
            srt_setsockflag(listener.handle,
                SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP, &cap, sizeof(cap)),
            0);
        REQUIRE_EQ(
            srt_listen_callback(
                listener.handle,
                [](void* opq, SRTSOCKET ns, int, const sockaddr*,
                    const char*) -> int {
                    auto* st = static_cast<OfferState*>(opq);
                    std::array<std::byte, 32> offered {};
                    int len = static_cast<int>(offered.size());
                    if (srt_getsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED,
                            offered.data(), &len)
                            == 0
                        && len == 32 && offered == st->key_a.key_id) {
                        st->matched_key_a.fetch_add(
                            1, std::memory_order_acq_rel);
                    }
                    return 0;
                },
                &offer_state),
            0);

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);

        for (const bool use_external_signer_a : {false, true}) {
            const int before =
                offer_state.matched_key_a.load(std::memory_order_acquire);
            SocketCloser caller {srt_create_socket()};
            configure_endpoint(
                caller.handle, key_a, listener_kp, passwordless, 2'500);
            if (use_external_signer_a) {
                ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 signer {};
                signer.abi_version = ROBOTWEAX_SRT_PEERAUTH_SIGNER_VERSION;
                signer.struct_size = static_cast<std::uint32_t>(sizeof(signer));
                std::memcpy(signer.public_key, key_a.pub.data(), 64);
                signer.sign = &dummy_external_sign;
                REQUIRE_EQ(srt_setsockflag(caller.handle,
                               SRTO_ROBOTWEAX_PEERAUTH_SIGNER, &signer,
                               static_cast<int>(sizeof(signer))),
                    0);
            }
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                           key_b.scalar.data(), 32),
                0);
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            // Listener MUST have seen key A offered in M1, then rejected the
            // key-B M3 signature with SRT_REJ_UNSECURE (wire 1011).
            REQUIRE(offer_state.matched_key_a.load(std::memory_order_acquire)
                > before);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
            REQUIRE_EQ(srt_getrejectreason(caller.handle), SRT_REJ_UNSECURE);
            REQUIRE_EQ(srt_accept(listener.handle, nullptr, nullptr),
                SRT_INVALID_SOCK);
        }

        // Clearing proof key override (0-byte) restores clean connection.
        {
            const bool blocking = true;
            REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &blocking,
                           sizeof(blocking)),
                0);
            SocketCloser caller {srt_create_socket()};
            configure_endpoint(caller.handle, key_a, listener_kp, passwordless);
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY,
                           key_b.scalar.data(), 32),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY, nullptr, 0),
                0);
            SocketCloser accepted;
            std::thread accept_th([&] {
                accepted.reset(srt_accept(listener.handle, nullptr, nullptr));
            });
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                0);
            accept_th.join();
            REQUIRE(accepted.handle != SRT_INVALID_SOCK);
            exchange_bidirectional_data(caller.handle, accepted.handle,
                passwordless ? "c2b-cleared-pwless" : "c2b-cleared-psk");
        }
    }

    // 3. C3: srt_setrejectreason(< 1000) inside srt_listen_callback delivers
    //    exact library reject codes over the wire (peer-auth and plain HSv5).
    {
        struct RejectCase {
            int code;
            int expected_caller_err;
            bool peer_auth;
        };
        const std::array<RejectCase, 6> cases {{
            {SRT_REJ_BACKLOG, SRT_ECONNREJ, true},
            {SRT_REJ_BADSECRET, SRT_ESECFAIL, true},
            {SRT_REJ_UNSECURE, SRT_ESECFAIL, true},
            {ROBOTWEAX_SRT_REJ_SIGNER_FAILED, SRT_ECONNREJ, true},
            {ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT, SRT_ECONNREJ, true},
            {SRT_REJ_BACKLOG, SRT_ECONNREJ, false},
        }};
        for (const auto& tc : cases) {
            std::atomic<int> inject_code {tc.code};
            SocketCloser listener {srt_create_socket()};
            const bool nonblocking = false;
            REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN,
                           &nonblocking, sizeof(nonblocking)),
                0);
            if (tc.peer_auth) {
                configure_endpoint(listener.handle, listener_kp, key_a, true);
            }
            REQUIRE_EQ(
                srt_listen_callback(
                    listener.handle,
                    [](void* opq, SRTSOCKET ns, int, const sockaddr*,
                        const char*) -> int {
                        const int code =
                            static_cast<std::atomic<int>*>(opq)->load(
                                std::memory_order_acquire);
                        if (srt_setrejectreason(ns, code) != 0) {
                            return 0; // Fail test if setrejectreason fails.
                        }
                        return -1;
                    },
                    &inject_code),
                0);
            const auto bind_addr = loopback_address();
            REQUIRE_EQ(srt_bind(listener.handle,
                           reinterpret_cast<const sockaddr*>(&bind_addr),
                           sizeof(bind_addr)),
                0);
            const auto listen_addr = bound_address(listener.handle);
            REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

            SocketCloser caller {srt_create_socket()};
            if (tc.peer_auth) {
                configure_endpoint(
                    caller.handle, key_a, listener_kp, true, 1'500);
            } else {
                const int timeout_ms = 1'500;
                REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_CONNTIMEO,
                               &timeout_ms, sizeof(timeout_ms)),
                    0);
            }
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), tc.expected_caller_err);
            REQUIRE_EQ(srt_getrejectreason(caller.handle), tc.code);
            REQUIRE_EQ(srt_accept(listener.handle, nullptr, nullptr),
                SRT_INVALID_SOCK);
        }
    }
#endif
}

#endif
