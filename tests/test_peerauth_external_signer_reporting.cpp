// SPDX-License-Identifier: MIT

#include "compat/connection.hpp"
#include "compat/peer_authentication_handshake.hpp"
#include "compat/peer_authentication_signer.hpp"
#include "compat/socket_registry.hpp"
#include "peer_authentication.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "srt/srt.h"
#include "test.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace {

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
namespace pa = robotweax::srt::peer_authentication;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

constexpr std::string_view kTestPassphrase = "v052-b1-external-signer-secret";

struct SrtGuard {
    SrtGuard()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~SrtGuard()
    {
        REQUIRE_EQ(srt_cleanup(), 0);
    }
};

struct SocketCloser {
    SRTSOCKET handle = SRT_INVALID_SOCK;
    SocketCloser() = default;
    explicit SocketCloser(SRTSOCKET s)
        : handle(s)
    {
    }
    ~SocketCloser()
    {
        reset();
    }
    void reset(SRTSOCKET next = SRT_INVALID_SOCK)
    {
        if (handle != SRT_INVALID_SOCK) {
            (void)srt_close(handle);
        }
        handle = next;
    }
    SocketCloser(const SocketCloser&) = delete;
    SocketCloser& operator=(const SocketCloser&) = delete;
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
            static_cast<std::byte>(((static_cast<unsigned>(seed) * 41U
                                        + static_cast<unsigned>(i) * 19U + 7U)
                                       & 0xfeU)
                | 1U);
    }
    kp.scalar[0] = std::byte {0x13};
    std::unique_ptr<P256Key> key;
    REQUIRE_EQ(
        default_crypto_provider().import_p256_key(kp.scalar, key), Error::none);
    REQUIRE(key != nullptr);
    REQUIRE_EQ(key->public_key(kp.pub), Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(kp.pub, kp.key_id), Error::none);
    return kp;
}

sockaddr_in loopback_address(std::uint16_t port = 0)
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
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

// Software external signer harness simulating hardware-backed P-256 keys.
struct SoftwareExternalSigner {
    enum class Behavior : std::uint8_t {
        normal = 0,
        high_s = 1,
        fail_return = 2,
        timeout_return = 3,
        corrupt_sig = 4,
        zero_sig = 5,
        wrong_key_sig = 6,
        block_on_gate = 7,
    };

    KeyPair kp;
    KeyPair wrong_kp;
    Behavior behavior = Behavior::normal;
    std::atomic<int> call_count {0};
    std::atomic<int> release_count {0};
    std::atomic<std::uint32_t> last_timeout_ms {0};
    std::atomic<bool> entered_sign {false};
    std::atomic<bool> gate_open {false};
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<std::vector<std::byte>> signed_messages;

    explicit SoftwareExternalSigner(const KeyPair& keypair,
        Behavior mode = Behavior::normal, const KeyPair& wrong = {})
        : kp(keypair)
        , wrong_kp(wrong)
        , behavior(mode)
    {
    }

    static int sign_cb(void* user_data, const uint8_t* message,
        size_t message_len, uint8_t* signature_out, size_t signature_capacity,
        uint32_t timeout_ms)
    {
        auto* self = static_cast<SoftwareExternalSigner*>(user_data);
        if (self == nullptr || message == nullptr || signature_out == nullptr
            || signature_capacity != 64U) {
            return ROBOTWEAX_SRT_SIGNER_FAILED;
        }
        self->call_count.fetch_add(1, std::memory_order_acq_rel);
        self->last_timeout_ms.store(timeout_ms, std::memory_order_release);
        {
            std::lock_guard lock(self->mutex);
            const auto* raw = reinterpret_cast<const std::byte*>(message);
            self->signed_messages.emplace_back(raw, raw + message_len);
            self->entered_sign.store(true, std::memory_order_release);
            self->cv.notify_all();
        }

        if (self->behavior == Behavior::block_on_gate) {
            std::unique_lock lock(self->mutex);
            self->cv.wait(lock, [&] {
                return self->gate_open.load(std::memory_order_acquire);
            });
        }
        if (self->behavior == Behavior::fail_return) {
            return ROBOTWEAX_SRT_SIGNER_FAILED;
        }
        if (self->behavior == Behavior::timeout_return) {
            return ROBOTWEAX_SRT_SIGNER_TIMEOUT;
        }
        if (self->behavior == Behavior::zero_sig) {
            std::memset(signature_out, 0, 64U);
            return ROBOTWEAX_SRT_SIGNER_OK;
        }

        const KeyPair& signing_kp = self->behavior == Behavior::wrong_key_sig
            ? self->wrong_kp
            : self->kp;
        std::unique_ptr<P256Key> key;
        if (default_crypto_provider().import_p256_key(signing_kp.scalar, key)
                != Error::none
            || key == nullptr) {
            return ROBOTWEAX_SRT_SIGNER_FAILED;
        }
        std::array<std::byte, 64> sig {};
        const auto msg_span = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(message), message_len);
        if (key->sign_sha256(msg_span, sig) != Error::none) {
            return ROBOTWEAX_SRT_SIGNER_FAILED;
        }
        if (self->behavior == Behavior::corrupt_sig) {
            sig[0] ^= std::byte {0x01};
        } else if (self->behavior == Behavior::high_s) {
            // Force s into the upper half (n - s) so Transport must normalize.
            constexpr std::array<unsigned char, 32> n = {0xff, 0xff, 0xff, 0xff,
                0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
                0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
            pa::canonicalize_signature(sig);
            unsigned borrow = 0U;
            for (std::size_t i = 32U; i-- > 0U;) {
                const unsigned sub =
                    std::to_integer<unsigned>(sig[32U + i]) + borrow;
                borrow = n[i] < sub ? 1U : 0U;
                sig[32U + i] =
                    std::byte(static_cast<unsigned char>(n[i] + 256U - sub));
            }
            REQUIRE(!pa::canonical_signature(sig));
        }
        std::memcpy(signature_out, sig.data(), 64U);
        return ROBOTWEAX_SRT_SIGNER_OK;
    }

    static void release_cb(void* user_data)
    {
        auto* self = static_cast<SoftwareExternalSigner*>(user_data);
        if (self == nullptr) {
            return;
        }
        // The waiter can destroy the fixture as soon as it sees the count.
        // Keep the mutex through the last access to its condition variable.
        std::lock_guard lock(self->mutex);
        self->release_count.fetch_add(1, std::memory_order_acq_rel);
        self->cv.notify_all();
    }

    ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 descriptor(bool with_release = true)
    {
        ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 desc {};
        desc.abi_version = ROBOTWEAX_SRT_PEERAUTH_SIGNER_VERSION;
        desc.struct_size = static_cast<std::uint32_t>(sizeof(desc));
        desc.flags = 0U;
        desc.reserved0 = 0U;
        std::memcpy(desc.public_key, kp.pub.data(), 64U);
        desc.sign = &SoftwareExternalSigner::sign_cb;
        desc.release =
            with_release ? &SoftwareExternalSigner::release_cb : nullptr;
        desc.user_data = this;
        return desc;
    }

    bool wait_entered(milliseconds timeout)
    {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, timeout, [&] {
            return entered_sign.load(std::memory_order_acquire);
        });
    }

    bool wait_released(int expected, milliseconds timeout)
    {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, timeout, [&] {
            return release_count.load(std::memory_order_acquire) >= expected;
        });
    }

    void open_gate()
    {
        {
            std::lock_guard lock(mutex);
            gate_open.store(true, std::memory_order_release);
        }
        cv.notify_all();
    }
};

void configure_common_peerauth(SRTSOCKET sock, const KeyPair& trusted_peer,
    bool passwordless, int timeout_ms = 3'000,
    std::string_view passphrase = kTestPassphrase)
{
    const int gcm = 2;
    const int key_len = 16;
    const int on = 1;
    const int latency_ms = 20;
    const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                  : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_PBKEYLEN, &key_len, sizeof(key_len)), 0);
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   sock, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, sizeof(mode)),
        0);
    if (!passwordless) {
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_PASSPHRASE, passphrase.data(),
                       static_cast<int>(passphrase.size())),
            0);
        REQUIRE_EQ(
            srt_setsockflag(sock, SRTO_ROBOTWEAX_SESSIONAUTH, &on, sizeof(on)),
            0);
    }
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   trusted_peer.pub.data(), 64),
        0);
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
        0);
}

void configure_with_scalar(SRTSOCKET sock, const KeyPair& own,
    const KeyPair& trusted_peer, bool passwordless, int timeout_ms = 3'000)
{
    configure_common_peerauth(sock, trusted_peer, passwordless, timeout_ms);
    REQUIRE_EQ(srt_setsockflag(
                   sock, SRTO_ROBOTWEAX_PEERAUTH_KEY, own.scalar.data(), 32),
        0);
    const int on = 1;
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
        0);
}

void configure_with_signer(SRTSOCKET sock, SoftwareExternalSigner& signer,
    const KeyPair& trusted_peer, bool passwordless, int timeout_ms = 3'000,
    bool with_release = true)
{
    configure_common_peerauth(sock, trusted_peer, passwordless, timeout_ms);
    const auto desc = signer.descriptor(with_release);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_SIGNER, &desc,
                   static_cast<int>(sizeof(desc))),
        0);
    const int on = 1;
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
        0);
}

void exchange_bidirectional_data(SRTSOCKET a, SRTSOCKET b, std::string_view tag)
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
    send_and_recv(a, b, std::string(tag) + "-c2l");
    send_and_recv(b, a, std::string(tag) + "-l2c");
}

void verify_signing_context_framing(
    std::span<const std::byte> msg, std::string_view expected_context)
{
    REQUIRE_EQ(msg.size(), 64U + expected_context.size() + 1U + 32U);
    for (std::size_t i = 0; i < 64U; ++i) {
        REQUIRE_EQ(msg[i], std::byte {0x20});
    }
    const std::string_view actual_ctx(
        reinterpret_cast<const char*>(msg.data() + 64U),
        expected_context.size());
    REQUIRE_EQ(actual_ctx, expected_context);
    REQUIRE_EQ(msg[64U + expected_context.size()], std::byte {0x00});

    // B2 non-collision guarantee: never collides with "Robotweax platform" or "rwx.".
    const std::string_view full(
        reinterpret_cast<const char*>(msg.data()), msg.size());
    REQUIRE(full.find("Robotweax platform") == std::string_view::npos);
    REQUIRE(full.find("rwx.") == std::string_view::npos);
    REQUIRE(!actual_ctx.starts_with("Robotweax platform"));
    REQUIRE(!actual_ctx.starts_with("rwx."));
}

struct LogCapture {
    static inline std::mutex mutex;
    static inline std::vector<std::string> lines;

    static void handler(
        void*, int, const char*, int, const char*, const char* message) noexcept
    {
        if (message == nullptr) {
            return;
        }
        try {
            std::lock_guard lock(mutex);
            lines.emplace_back(message);
        } catch (...) {
        }
    }

    LogCapture()
    {
        clear();
        srt_setloghandler(nullptr, &LogCapture::handler);
        srt_setloglevel(LOG_WARNING);
    }
    ~LogCapture()
    {
        srt_setloghandler(nullptr, nullptr);
    }
    void clear()
    {
        std::lock_guard lock(mutex);
        lines.clear();
    }
    bool wait_contains(std::string_view needle, milliseconds timeout)
    {
        const auto deadline = Clock::now() + timeout;
        while (Clock::now() < deadline) {
            {
                std::lock_guard lock(mutex);
                for (const auto& line : lines) {
                    if (line.find(needle) != std::string::npos) {
                        return true;
                    }
                }
            }
            std::this_thread::sleep_for(milliseconds {5});
        }
        return false;
    }
};

} // namespace

// B1 + B2 unit/in-memory verification: option validation, zero scalar in
// Transport memory, distinct error/reject strings, release callback safety,
// and exact RFC 8446 sec 4.4.3 signing-context framing.
TEST(peer_auth_in_memory_external_signer_option_validation_and_zero_scalar)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(71);
    const auto listener_kp = make_keypair(72);

    // Distinct error and reject reason strings.
    const std::string_view err_str = srt_strerror(ROBOTWEAX_SRT_ESIGNER, 0);
    REQUIRE(!err_str.empty());
    REQUIRE(err_str != "UNDEFINED ERROR");
    REQUIRE(err_str != srt_strerror(SRT_ESECFAIL, 0));

    const std::string_view rej_fail_str =
        srt_rejectreason_str(ROBOTWEAX_SRT_REJ_SIGNER_FAILED);
    const std::string_view rej_to_str =
        srt_rejectreason_str(ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT);
    REQUIRE(rej_fail_str != srt_rejectreason_str(SRT_REJ_UNKNOWN));
    REQUIRE(rej_to_str != srt_rejectreason_str(SRT_REJ_UNKNOWN));
    REQUIRE(rej_fail_str != rej_to_str);

    // srt_getrejectreason() can return these two codes, and applications
    // written for the deprecated table index it with that value. Every
    // library reason it can return must therefore be a valid index.
    REQUIRE_EQ(
        std::string_view {
            srt_rejectreason_msg[ROBOTWEAX_SRT_REJ_SIGNER_FAILED]},
        rej_fail_str);
    REQUIRE_EQ(
        std::string_view {
            srt_rejectreason_msg[ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT]},
        rej_to_str);
    for (int reason = 0; reason <= ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT; ++reason) {
        REQUIRE(srt_rejectreason_msg[reason] != nullptr);
        REQUIRE_EQ(std::string_view {srt_rejectreason_msg[reason]},
            std::string_view {srt_rejectreason_str(reason)});
    }

    // Validate option rejection cases and confirm release() is never invoked
    // when srt_setsockflag() returns SRT_ERROR.
    SoftwareExternalSigner signer(caller_kp);
    {
        SocketCloser sock {srt_create_socket()};
        REQUIRE(sock.handle != SRT_INVALID_SOCK);

        // Write-only getter.
        ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 out {};
        int out_len = static_cast<int>(sizeof(out));
        REQUIRE_EQ(srt_getsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &out, &out_len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

        // Wrong size.
        const auto good = signer.descriptor();
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &good, static_cast<int>(sizeof(good) - 1U)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // Bad abi_version.
        auto bad = good;
        bad.abi_version = 2U;
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &bad, static_cast<int>(sizeof(bad))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // Bad struct_size.
        bad = good;
        bad.struct_size = 16U;
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &bad, static_cast<int>(sizeof(bad))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // Non-zero flags / reserved0.
        bad = good;
        bad.flags = 1U;
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &bad, static_cast<int>(sizeof(bad))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        bad = good;
        bad.reserved0 = 1U;
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &bad, static_cast<int>(sizeof(bad))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // Null sign callback.
        bad = good;
        bad.sign = nullptr;
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &bad, static_cast<int>(sizeof(bad))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // Invalid / zero public key (not on P-256).
        bad = good;
        std::memset(bad.public_key, 0, sizeof(bad.public_key));
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &bad, static_cast<int>(sizeof(bad))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // None of the failed setters may invoke release().
        REQUIRE_EQ(signer.release_count.load(), 0);

        // Valid registration: verify ZERO bytes of the private scalar exist in
        // SocketRecord::native_options, and no sign callback runs on setup.
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &good, static_cast<int>(sizeof(good))),
            0);
        REQUIRE_EQ(signer.call_count.load(), 0);
        {
            const auto rec = SocketRegistry::instance().find(sock.handle);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->native_options.has_peer_authentication_signer());
            const auto* raw =
                reinterpret_cast<const std::byte*>(&rec->native_options);
            const auto raw_span = std::span(raw, sizeof(rec->native_options));
            REQUIRE(std::search(raw_span.begin(), raw_span.end(),
                        caller_kp.scalar.begin(), caller_kp.scalar.end())
                == raw_span.end());
        }

        // Replacing signer with scalar drops the external signer and calls
        // release() strictly outside internal locks.
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       caller_kp.scalar.data(), 32),
            0);
        REQUIRE_EQ(signer.release_count.load(), 1);

        // Replacing scalar with signer erases the scalar from native_options.
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &good, static_cast<int>(sizeof(good))),
            0);
        {
            const auto rec = SocketRegistry::instance().find(sock.handle);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->native_options.has_peer_authentication_signer());
            const auto* raw =
                reinterpret_cast<const std::byte*>(&rec->native_options);
            const auto raw_span = std::span(raw, sizeof(rec->native_options));
            REQUIRE(std::search(raw_span.begin(), raw_span.end(),
                        caller_kp.scalar.begin(), caller_kp.scalar.end())
                == raw_span.end());
        }

        // PRE option: rejected once listening.
        configure_common_peerauth(sock.handle, listener_kp, true);
        const int on = 1;
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &on, sizeof(on)),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(
            srt_bind(sock.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
                sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 4), 0);
        REQUIRE_EQ(srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                       &good, static_cast<int>(sizeof(good))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
    }
    // Closing the socket releases the second signer registration.
    REQUIRE_EQ(signer.release_count.load(), 2);

    // Direct in-memory Exchange split-step signing check (B2 framing + zero
    // scalar in Exchange).
    {
        pa::Exchange c_ex(default_crypto_provider(), true);
        pa::Exchange l_ex(default_crypto_provider(), false);
        REQUIRE_EQ(c_ex.configure_external(caller_kp.pub, caller_kp.key_id,
                       listener_kp.pub, {}, pa::flag_acp1_controls),
            Error::none);
        REQUIRE_EQ(l_ex.configure_external(listener_kp.pub, listener_kp.key_id,
                       caller_kp.pub, {}, pa::flag_acp1_controls),
            Error::none);
        REQUIRE(c_ex.using_external_signer());
        REQUIRE(l_ex.using_external_signer());
        REQUIRE(c_ex.selected_local_identity().has_value());
        REQUIRE_EQ(*c_ex.selected_local_identity(), caller_kp.key_id);
        REQUIRE(l_ex.selected_local_identity().has_value());
        REQUIRE_EQ(*l_ex.selected_local_identity(), listener_kp.key_id);

        // Verify neither Exchange holds any scalar bytes.
        const auto check_no_scalar = [](const pa::Exchange& ex,
                                         const std::array<std::byte, 32>& sc) {
            const auto* raw = reinterpret_cast<const std::byte*>(&ex);
            const auto span = std::span(raw, sizeof(ex));
            REQUIRE(std::search(span.begin(), span.end(), sc.begin(), sc.end())
                == span.end());
        };
        check_no_scalar(c_ex, caller_kp.scalar);
        check_no_scalar(l_ex, listener_kp.scalar);
    }
}

// B1 + B2 public E2E verification: bidirectional interop between external
// signer and scalar peers (0.5.1 wire parity), high-S canonicalization,
// provisional child override in srt_listen_callback, GROUP_BOUND caller group
// signer, untrusted caller never triggers listener signer, and exact B2
// signing context verification on live wire messages.
TEST(peer_auth_public_external_signer_interop_and_provisional_child)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(81);
    const auto listener_kp = make_keypair(82);
    const auto alt_listener_kp = make_keypair(83);
    const auto untrusted_kp = make_keypair(84);

    // 1. All 4 (caller_ext x listener_ext) combinations in HYBRID_PSK and
    //    PASSWORDLESS, plus high-S signer normalization.
    for (const bool passwordless : {false, true}) {
        for (const int combo : {0, 1, 2, 3}) {
            const bool caller_ext = (combo == 0 || combo == 2 || combo == 3);
            const bool listener_ext = (combo == 1 || combo == 2);
            const auto caller_behavior = combo == 3
                ? SoftwareExternalSigner::Behavior::high_s
                : SoftwareExternalSigner::Behavior::normal;

            SoftwareExternalSigner caller_signer(caller_kp, caller_behavior);
            SoftwareExternalSigner listener_signer(listener_kp);

            {
                SocketCloser listener {srt_create_socket()};
                SocketCloser caller {srt_create_socket()};
                REQUIRE(listener.handle != SRT_INVALID_SOCK);
                REQUIRE(caller.handle != SRT_INVALID_SOCK);

                if (listener_ext) {
                    configure_with_signer(listener.handle, listener_signer,
                        caller_kp, passwordless);
                } else {
                    configure_with_scalar(
                        listener.handle, listener_kp, caller_kp, passwordless);
                }
                if (caller_ext) {
                    configure_with_signer(caller.handle, caller_signer,
                        listener_kp, passwordless);
                } else {
                    configure_with_scalar(
                        caller.handle, caller_kp, listener_kp, passwordless);
                }

                const auto bind_addr = loopback_address();
                REQUIRE_EQ(srt_bind(listener.handle,
                               reinterpret_cast<const sockaddr*>(&bind_addr),
                               sizeof(bind_addr)),
                    0);
                const auto listen_addr = bound_address(listener.handle);
                REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

                SocketCloser accepted;
                std::thread accept_th([&] {
                    accepted.reset(
                        srt_accept(listener.handle, nullptr, nullptr));
                });
                REQUIRE_EQ(srt_connect(caller.handle,
                               reinterpret_cast<const sockaddr*>(&listen_addr),
                               sizeof(listen_addr)),
                    0);
                accept_th.join();
                REQUIRE(accepted.handle != SRT_INVALID_SOCK);

                exchange_bidirectional_data(
                    caller.handle, accepted.handle, "b1-interop");

                // The socket owns its registration beyond handshake completion.
                REQUIRE_EQ(caller_signer.release_count.load(), 0);
                REQUIRE_EQ(listener_signer.release_count.load(), 0);

                // Verify exact B2 signing contexts delivered to callbacks.
                if (caller_ext) {
                    REQUIRE_EQ(caller_signer.call_count.load(), 1);
                    std::lock_guard lock(caller_signer.mutex);
                    REQUIRE_EQ(caller_signer.signed_messages.size(), 1U);
                    verify_signing_context_framing(
                        caller_signer.signed_messages[0],
                        "Robotweax SRT peer authentication 1, caller");
                }
                if (listener_ext) {
                    REQUIRE_EQ(listener_signer.call_count.load(), 1);
                    std::lock_guard lock(listener_signer.mutex);
                    REQUIRE_EQ(listener_signer.signed_messages.size(), 1U);
                    verify_signing_context_framing(
                        listener_signer.signed_messages[0],
                        "Robotweax SRT peer authentication 1, listener");
                }
            }
            if (caller_ext) {
                REQUIRE(caller_signer.wait_released(1, seconds {2}));
            }
            if (listener_ext) {
                REQUIRE(listener_signer.wait_released(1, seconds {2}));
            }
        }
    }

    // 2. Provisional child signer override inside srt_listen_callback +
    //    untrusted caller never invokes the listener's external signer.
    {
        SoftwareExternalSigner default_signer(listener_kp);
        SoftwareExternalSigner child_signer(alt_listener_kp);
        struct CallbackState {
            SoftwareExternalSigner* child_signer = nullptr;
            KeyPair caller_kp;
            std::atomic<int> invoked {0};
        } cb_state {&child_signer, caller_kp};

        {
            SocketCloser listener {srt_create_socket()};
            REQUIRE(listener.handle != SRT_INVALID_SOCK);
            configure_with_signer(
                listener.handle, default_signer, caller_kp, false);
            REQUIRE_EQ(
                srt_listen_callback(
                    listener.handle,
                    [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                        const char*) -> int {
                        auto* st = static_cast<CallbackState*>(opaque);
                        st->invoked.fetch_add(1, std::memory_order_relaxed);
                        std::array<std::byte, 32> offered {};
                        int len = static_cast<int>(offered.size());
                        if (srt_getsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED,
                                offered.data(), &len)
                                == 0
                            && len == 32
                            && std::equal(offered.begin(), offered.end(),
                                st->caller_kp.key_id.begin())) {
                            const auto desc = st->child_signer->descriptor();
                            if (srt_setsockflag(ns,
                                    SRTO_ROBOTWEAX_PEERAUTH_SIGNER, &desc,
                                    static_cast<int>(sizeof(desc)))
                                != 0) {
                                return -1;
                            }
                        }
                        return 0;
                    },
                    &cb_state),
                0);
            const auto bind_addr = loopback_address();
            REQUIRE_EQ(srt_bind(listener.handle,
                           reinterpret_cast<const sockaddr*>(&bind_addr),
                           sizeof(bind_addr)),
                0);
            const auto listen_addr = bound_address(listener.handle);
            REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

            // Untrusted caller must fail before listener calls external signer.
            {
                SocketCloser bad_caller {srt_create_socket()};
                configure_with_scalar(
                    bad_caller.handle, untrusted_kp, listener_kp, false, 1'500);
                REQUIRE_EQ(srt_connect(bad_caller.handle,
                               reinterpret_cast<const sockaddr*>(&listen_addr),
                               sizeof(listen_addr)),
                    SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
                REQUIRE_EQ(
                    srt_getrejectreason(bad_caller.handle), SRT_REJ_UNSECURE);
                REQUIRE_EQ(default_signer.call_count.load(), 0);
                REQUIRE_EQ(child_signer.call_count.load(), 0);
            }

            // Trusted caller pinning alt_listener_kp connects using the child
            // external signer installed inside srt_listen_callback.
            {
                SocketCloser good_caller {srt_create_socket()};
                configure_with_scalar(
                    good_caller.handle, caller_kp, alt_listener_kp, false);
                SocketCloser accepted;
                std::thread accept_th([&] {
                    accepted.reset(
                        srt_accept(listener.handle, nullptr, nullptr));
                });
                REQUIRE_EQ(srt_connect(good_caller.handle,
                               reinterpret_cast<const sockaddr*>(&listen_addr),
                               sizeof(listen_addr)),
                    0);
                accept_th.join();
                REQUIRE(accepted.handle != SRT_INVALID_SOCK);
                exchange_bidirectional_data(
                    good_caller.handle, accepted.handle, "b1-child-signer");
                REQUIRE_EQ(child_signer.release_count.load(), 0);
                REQUIRE_EQ(default_signer.call_count.load(), 0);
                REQUIRE_EQ(child_signer.call_count.load(), 1);
            }
        }
        REQUIRE(default_signer.wait_released(1, seconds {2}));
        REQUIRE(child_signer.wait_released(1, seconds {2}));
    }

    // 3. GROUP_BOUND caller group + listener both using external signers.
    {
        SoftwareExternalSigner caller_signer(caller_kp);
        SoftwareExternalSigner listener_signer(listener_kp);
        {
            SocketCloser listener {srt_create_socket()};
            SocketCloser group {srt_create_group(SRT_GTYPE_BROADCAST)};
            REQUIRE(listener.handle != SRT_INVALID_SOCK);
            REQUIRE(group.handle != SRT_INVALID_SOCK);

            const int on = 1;
            REQUIRE_EQ(srt_setsockflag(
                           listener.handle, SRTO_GROUPCONNECT, &on, sizeof(on)),
                0);
            configure_with_signer(
                listener.handle, listener_signer, caller_kp, true);
            configure_with_signer(
                group.handle, caller_signer, listener_kp, true);

            const auto bind_addr = loopback_address();
            REQUIRE_EQ(srt_bind(listener.handle,
                           reinterpret_cast<const sockaddr*>(&bind_addr),
                           sizeof(bind_addr)),
                0);
            const auto listen_addr = bound_address(listener.handle);
            REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

            SocketCloser accepted_group;
            std::thread accept_th([&] {
                accepted_group.reset(
                    srt_accept(listener.handle, nullptr, nullptr));
            });

            SRT_SOCKGROUPCONFIG target = srt_prepare_endpoint(nullptr,
                reinterpret_cast<const sockaddr*>(&listen_addr),
                sizeof(listen_addr));
            REQUIRE(srt_connect_group(group.handle, &target, 1) >= 0);
            accept_th.join();
            REQUIRE(accepted_group.handle != SRT_INVALID_SOCK);
            exchange_bidirectional_data(
                group.handle, accepted_group.handle, "b1-group-signer");
            REQUIRE_EQ(caller_signer.call_count.load(), 1);
            REQUIRE_EQ(listener_signer.call_count.load(), 1);
        }
        REQUIRE(caller_signer.wait_released(1, seconds {2}));
        REQUIRE(listener_signer.wait_released(1, seconds {2}));
    }
}

TEST(peer_auth_public_external_signer_group_errors)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(85);
    const auto listener_kp = make_keypair(86);
    using Behavior = SoftwareExternalSigner::Behavior;
    const auto prepare = [&](SocketCloser& listener,
                             SoftwareExternalSigner& signer) {
        const int on = 1;
        REQUIRE_EQ(srt_setsockflag(
                       listener.handle, SRTO_GROUPCONNECT, &on, sizeof(on)),
            0);
        configure_with_signer(listener.handle, signer, caller_kp, true);
        const auto address = loopback_address();
        REQUIRE_EQ(
            srt_bind(listener.handle,
                reinterpret_cast<const sockaddr*>(&address), sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);
        const auto bound = bound_address(listener.handle);
        return srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&bound), sizeof(bound));
    };
    for (const bool local : {true, false}) {
        for (const auto failure :
            {Behavior::fail_return, Behavior::timeout_return}) {
            SoftwareExternalSigner caller_signer(
                caller_kp, local ? failure : Behavior::normal);
            SoftwareExternalSigner listener_signer(
                listener_kp, local ? Behavior::normal : failure);
            SocketCloser listener {srt_create_socket()};
            SocketCloser group {srt_create_group(SRT_GTYPE_BROADCAST)};
            configure_with_signer(
                group.handle, caller_signer, listener_kp, true);
            auto endpoint = prepare(listener, listener_signer);
            const int error = local ? ROBOTWEAX_SRT_ESIGNER : SRT_ECONNREJ;
            const int reason = failure == Behavior::timeout_return
                ? ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT
                : ROBOTWEAX_SRT_REJ_SIGNER_FAILED;
            REQUIRE_EQ(
                srt_connect_group(group.handle, &endpoint, 1), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), error);
            REQUIRE_EQ(endpoint.errorcode, error);
            REQUIRE_EQ(srt_getrejectreason(endpoint.id), reason);
            REQUIRE_EQ(srt_getrejectreason(group.handle), reason);
            group.reset();
            listener.reset();
            REQUIRE(caller_signer.wait_released(1, seconds {2}));
            REQUIRE(listener_signer.wait_released(1, seconds {2}));
        }
    }

    // A group cannot attribute different remote failure reasons to one member.
    SoftwareExternalSigner failed(listener_kp, Behavior::fail_return);
    SoftwareExternalSigner timed_out(listener_kp, Behavior::timeout_return);
    SocketCloser first {srt_create_socket()};
    SocketCloser second {srt_create_socket()};
    SocketCloser group {srt_create_group(SRT_GTYPE_BROADCAST)};
    configure_with_scalar(group.handle, caller_kp, listener_kp, true);
    SRT_SOCKGROUPCONFIG endpoints[] {
        prepare(first, failed), prepare(second, timed_out)};
    REQUIRE_EQ(srt_connect_group(group.handle, endpoints, 2), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSETUP);
    REQUIRE_EQ(srt_getrejectreason(group.handle), SRT_REJ_UNKNOWN);
    REQUIRE_EQ(endpoints[0].errorcode, SRT_ECONNREJ);
    REQUIRE_EQ(endpoints[1].errorcode, SRT_ECONNREJ);
    REQUIRE_EQ(
        srt_getrejectreason(endpoints[0].id), ROBOTWEAX_SRT_REJ_SIGNER_FAILED);
    REQUIRE_EQ(
        srt_getrejectreason(endpoints[1].id), ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT);
    first.reset();
    second.reset();
    REQUIRE(failed.wait_released(1, seconds {2}));
    REQUIRE(timed_out.wait_released(1, seconds {2}));
}

TEST(peer_auth_public_external_signer_cleanup_generation)
{
    const auto caller_kp = make_keypair(87);
    const auto listener_kp = make_keypair(88);
    using Behavior = SoftwareExternalSigner::Behavior;
    SoftwareExternalSigner first(caller_kp, Behavior::block_on_gate);
    SoftwareExternalSigner second(caller_kp, Behavior::block_on_gate);
    const auto start_blocked_call = [&](SoftwareExternalSigner& signer) {
        SocketCloser listener {srt_create_socket()};
        configure_with_scalar(listener.handle, listener_kp, caller_kp, true);
        const auto address = loopback_address();
        REQUIRE_EQ(
            srt_bind(listener.handle,
                reinterpret_cast<const sockaddr*>(&address), sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);
        const auto bound = bound_address(listener.handle);
        SocketCloser caller {srt_create_socket()};
        configure_with_signer(caller.handle, signer, listener_kp, true);
        const bool sync = false;
        REQUIRE_EQ(
            srt_setsockflag(caller.handle, SRTO_RCVSYN, &sync, sizeof(sync)),
            0);
        REQUIRE_EQ(
            srt_connect(caller.handle,
                reinterpret_cast<const sockaddr*>(&bound), sizeof(bound)),
            0);
        REQUIRE(signer.wait_entered(seconds {2}));
    };

    std::atomic<bool> done {false};
    std::thread cleanup;
    // Leave neither callback blocked if an assertion fails during setup.
    struct Unblock {
        SoftwareExternalSigner& first;
        SoftwareExternalSigner& second;
        std::thread& worker;
        ~Unblock()
        {
            first.open_gate();
            second.open_gate();
            if (worker.joinable())
                worker.join();
            (void)srt_cleanup();
        }
    } unblock {first, second, cleanup};
    REQUIRE_EQ(srt_startup(), 0);
    const auto sentinel = srt_create_socket();
    REQUIRE(sentinel != SRT_INVALID_SOCK);
    start_blocked_call(first);
    cleanup = std::thread([&] {
        (void)srt_cleanup();
        done.store(true, std::memory_order_release);
    });
    // Wait for registry removal before opening the next generation.
    const auto wait_for = [](auto predicate) {
        const auto deadline = Clock::now() + seconds {3};
        while (!predicate() && Clock::now() < deadline)
            std::this_thread::sleep_for(milliseconds {2});
        return predicate();
    };
    REQUIRE(wait_for([&] {
        return srt_getsockstate(sentinel) == SRTS_NONEXIST;
    }));
    REQUIRE_EQ(srt_startup(), 0);
    start_blocked_call(second);
    REQUIRE(!done.load());
    first.open_gate();
    REQUIRE(wait_for([&] {
        return done.load();
    }));
    cleanup.join();
    REQUIRE_EQ(first.release_count.load(), 1);
    REQUIRE_EQ(second.release_count.load(), 0);
    second.open_gate();
    REQUIRE(second.wait_released(1, seconds {2}));
}

// B1 failure, timeout, wrong-signature mutants, off-pool concurrency (>4
// blocked signers without starving RuntimeWorkExecutor), and non-blocking
// abort/close when a hardware signer hangs past SRTO_CONNTIMEO.
TEST(peer_auth_public_external_signer_failure_timeout_and_wrong_sig_mutants)
{
    SrtGuard guard;
    LogCapture logs;
    const auto caller_kp = make_keypair(91);
    const auto listener_kp = make_keypair(92);
    const auto wrong_kp = make_keypair(93);

    // 1. Caller signer failure, explicit timeout, and 3 wrong-signature
    //    mutants (corrupted bytes, zero sig, wrong signing key) — both
    //    blocking and nonblocking callers.
    struct CallerMutantCase {
        SoftwareExternalSigner::Behavior behavior;
        int expected_reject;
    };
    const std::array<CallerMutantCase, 5> caller_cases {{
        {SoftwareExternalSigner::Behavior::fail_return,
            ROBOTWEAX_SRT_REJ_SIGNER_FAILED},
        {SoftwareExternalSigner::Behavior::timeout_return,
            ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT},
        {SoftwareExternalSigner::Behavior::corrupt_sig,
            ROBOTWEAX_SRT_REJ_SIGNER_FAILED},
        {SoftwareExternalSigner::Behavior::zero_sig,
            ROBOTWEAX_SRT_REJ_SIGNER_FAILED},
        {SoftwareExternalSigner::Behavior::wrong_key_sig,
            ROBOTWEAX_SRT_REJ_SIGNER_FAILED},
    }};
    {
        SocketCloser listener {srt_create_socket()};
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        configure_with_scalar(listener.handle, listener_kp, caller_kp, false);
        const int max_per_ip = 16;
        REQUIRE_EQ(srt_setsockflag(listener.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP, &max_per_ip,
                       sizeof(max_per_ip)),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);

        for (const auto& tc : caller_cases) {
            for (const bool async_caller : {false, true}) {
                SoftwareExternalSigner bad_signer(
                    caller_kp, tc.behavior, wrong_kp);
                std::atomic<int> cb_err {-1};
                std::mutex cb_mu;
                std::condition_variable cb_cv;
                struct AsyncCb {
                    std::atomic<int>* err;
                    std::mutex* mu;
                    std::condition_variable* cv;
                } cb_ctx {&cb_err, &cb_mu, &cb_cv};

                {
                    SocketCloser caller {srt_create_socket()};
                    configure_with_signer(
                        caller.handle, bad_signer, listener_kp, false, 2'000);
                    if (async_caller) {
                        const bool sync = false;
                        REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_RCVSYN,
                                       &sync, sizeof(sync)),
                            0);
                        REQUIRE_EQ(srt_connect_callback(
                                       caller.handle,
                                       [](void* opq, SRTSOCKET, int err,
                                           const sockaddr*, int) {
                                           auto* ctx =
                                               static_cast<AsyncCb*>(opq);
                                           {
                                               std::lock_guard lock(*ctx->mu);
                                               ctx->err->store(err,
                                                   std::memory_order_release);
                                               ctx->cv->notify_all();
                                           }
                                       },
                                       &cb_ctx),
                            0);
                    }
                    const int rc = srt_connect(caller.handle,
                        reinterpret_cast<const sockaddr*>(&listen_addr),
                        sizeof(listen_addr));
                    if (!async_caller) {
                        REQUIRE_EQ(rc, SRT_ERROR);
                        REQUIRE_EQ(
                            srt_getlasterror(nullptr), ROBOTWEAX_SRT_ESIGNER);
                    } else {
                        REQUIRE_EQ(rc, 0);
                        std::unique_lock lock(cb_mu);
                        REQUIRE(cb_cv.wait_for(lock, seconds {3}, [&] {
                            return cb_err.load(std::memory_order_acquire) != -1;
                        }));
                        REQUIRE_EQ(cb_err.load(), ROBOTWEAX_SRT_ESIGNER);
                    }
                    REQUIRE_EQ(
                        srt_getrejectreason(caller.handle), tc.expected_reject);

                    // No fallback: never authenticated, never accepted.
                    std::array<std::byte, 64> peer {};
                    int plen = static_cast<int>(peer.size());
                    REQUIRE_EQ(
                        srt_getsockflag(caller.handle,
                            SRTO_ROBOTWEAX_PEERAUTH_PEER, peer.data(), &plen),
                        SRT_ERROR);
                    REQUIRE_EQ(srt_accept(listener.handle, nullptr, nullptr),
                        SRT_INVALID_SOCK);
                }
                REQUIRE(bad_signer.wait_released(1, seconds {2}));
            }
        }
    }

    // 2. Listener signer failure, explicit timeout, and wrong-signature mutant.
    const std::array<CallerMutantCase, 3> listener_cases {{
        {SoftwareExternalSigner::Behavior::fail_return,
            ROBOTWEAX_SRT_REJ_SIGNER_FAILED},
        {SoftwareExternalSigner::Behavior::timeout_return,
            ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT},
        {SoftwareExternalSigner::Behavior::wrong_key_sig,
            ROBOTWEAX_SRT_REJ_SIGNER_FAILED},
    }};
    for (const auto& tc : listener_cases) {
        logs.clear();
        SoftwareExternalSigner bad_listener_signer(
            listener_kp, tc.behavior, wrong_kp);
        {
            SocketCloser listener {srt_create_socket()};
            const bool nonblocking = false;
            REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN,
                           &nonblocking, sizeof(nonblocking)),
                0);
            configure_with_signer(
                listener.handle, bad_listener_signer, caller_kp, false, 2'000);
            const auto bind_addr = loopback_address();
            REQUIRE_EQ(srt_bind(listener.handle,
                           reinterpret_cast<const sockaddr*>(&bind_addr),
                           sizeof(bind_addr)),
                0);
            const auto listen_addr = bound_address(listener.handle);
            REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

            SocketCloser caller {srt_create_socket()};
            configure_with_scalar(
                caller.handle, caller_kp, listener_kp, false, 2'000);
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNREJ);
            REQUIRE_EQ(srt_getrejectreason(caller.handle), tc.expected_reject);
            REQUIRE_EQ(srt_accept(listener.handle, nullptr, nullptr),
                SRT_INVALID_SOCK);

            const std::string needle =
                tc.expected_reject == ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT
                ? "name=SIGNER_TIMEOUT wire=1065"
                : "name=SIGNER_FAILED wire=1064";
            REQUIRE(logs.wait_contains(needle, seconds {2}));
        }
        REQUIRE(bad_listener_signer.wait_released(1, seconds {2}));
    }

    // 3. Off-pool non-starvation: 6 (> 4 RuntimeWorkExecutor workers) callers
    //    blocked inside their external signers must not starve a 7th scalar
    //    caller connecting and exchanging data on the same listener.
    {
        SocketCloser listener {srt_create_socket()};
        configure_with_scalar(
            listener.handle, listener_kp, caller_kp, true, 5'000);
        const int cap = 16;
        REQUIRE_EQ(
            srt_setsockflag(listener.handle,
                SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP, &cap, sizeof(cap)),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 16), 0);

        constexpr std::size_t blocked_count = 6U;
        std::vector<std::unique_ptr<SoftwareExternalSigner>> blocked_signers;
        blocked_signers.reserve(blocked_count);
        for (std::size_t i = 0; i < blocked_count; ++i) {
            blocked_signers.push_back(std::make_unique<SoftwareExternalSigner>(
                caller_kp, SoftwareExternalSigner::Behavior::block_on_gate));
        }

        std::atomic<int> accepted_total {0};
        std::atomic<bool> stop_accept {false};
        std::vector<SRTSOCKET> accepted_handles;
        std::mutex accept_mu;
        std::thread acceptor([&, handle = listener.handle] {
            while (!stop_accept.load(std::memory_order_acquire)) {
                const SRTSOCKET child = srt_accept(handle, nullptr, nullptr);
                if (child == SRT_INVALID_SOCK) {
                    break;
                }
                {
                    std::lock_guard lock(accept_mu);
                    accepted_handles.push_back(child);
                }
                accepted_total.fetch_add(1, std::memory_order_release);
            }
        });

        std::vector<SocketCloser> blocked_callers(blocked_count);
        std::vector<std::thread> caller_threads;
        std::atomic<int> blocked_succeeded {0};
        for (std::size_t i = 0; i < blocked_count; ++i) {
            blocked_callers[i].reset(srt_create_socket());
            configure_with_signer(blocked_callers[i].handle,
                *blocked_signers[i], listener_kp, true, 5'000);
            caller_threads.emplace_back([&, i] {
                if (srt_connect(blocked_callers[i].handle,
                        reinterpret_cast<const sockaddr*>(&listen_addr),
                        sizeof(listen_addr))
                    == 0) {
                    blocked_succeeded.fetch_add(1, std::memory_order_acq_rel);
                }
            });
        }

        // Wait until all 6 external signers are simultaneously blocked.
        for (std::size_t i = 0; i < blocked_count; ++i) {
            REQUIRE(blocked_signers[i]->wait_entered(seconds {3}));
        }

        // While all 6 are blocked, a 7th scalar caller must connect promptly.
        const auto fast_start = Clock::now();
        {
            SocketCloser fast_caller {srt_create_socket()};
            configure_with_scalar(
                fast_caller.handle, caller_kp, listener_kp, true, 3'000);
            REQUIRE_EQ(srt_connect(fast_caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                0);
            const auto fast_ms = std::chrono::duration_cast<milliseconds>(
                Clock::now() - fast_start)
                                     .count();
            REQUIRE(fast_ms < 1'500);
            const auto wait_deadline = Clock::now() + seconds {2};
            while (accepted_total.load(std::memory_order_acquire) < 1
                && Clock::now() < wait_deadline) {
                std::this_thread::sleep_for(milliseconds {5});
            }
            REQUIRE_EQ(accepted_total.load(), 1);
            SRTSOCKET fast_child = SRT_INVALID_SOCK;
            {
                std::lock_guard lock(accept_mu);
                fast_child = accepted_handles.front();
            }
            exchange_bidirectional_data(
                fast_caller.handle, fast_child, "b1-nonstarve");
        }

        // Unblock all 6 hardware prompts; every caller must now complete.
        for (auto& s : blocked_signers) {
            s->open_gate();
        }
        for (auto& th : caller_threads) {
            th.join();
        }
        REQUIRE_EQ(blocked_succeeded.load(), static_cast<int>(blocked_count));

        stop_accept.store(true, std::memory_order_release);
        listener.reset();
        acceptor.join();
        for (SRTSOCKET h : accepted_handles) {
            (void)srt_close(h);
        }
        blocked_callers.clear();
        for (auto& s : blocked_signers) {
            REQUIRE(s->wait_released(1, seconds {2}));
        }
    }

    // 4. Hung caller signer past SRTO_CONNTIMEO: must abort promptly with
    //    ROBOTWEAX_SRT_ESIGNER / ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT and allow
    //    non-blocking srt_close() while the signer callback is still blocked,
    //    invoking release() only after the callback eventually returns.
    {
        SoftwareExternalSigner hung_caller(
            caller_kp, SoftwareExternalSigner::Behavior::block_on_gate);
        {
            SocketCloser listener {srt_create_socket()};
            configure_with_scalar(
                listener.handle, listener_kp, caller_kp, true, 3'000);
            const auto bind_addr = loopback_address();
            REQUIRE_EQ(srt_bind(listener.handle,
                           reinterpret_cast<const sockaddr*>(&bind_addr),
                           sizeof(bind_addr)),
                0);
            const auto listen_addr = bound_address(listener.handle);
            REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

            SocketCloser caller {srt_create_socket()};
            configure_with_signer(
                caller.handle, hung_caller, listener_kp, true, 350);
            const auto t0 = Clock::now();
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            const auto elapsed_ms =
                std::chrono::duration_cast<milliseconds>(Clock::now() - t0)
                    .count();
            REQUIRE_EQ(srt_getlasterror(nullptr), ROBOTWEAX_SRT_ESIGNER);
            REQUIRE_EQ(srt_getrejectreason(caller.handle),
                ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT);
            REQUIRE(elapsed_ms < 2'000);
            REQUIRE(hung_caller.entered_sign.load());
            // Callback is still blocked, so release() has NOT run yet.
            REQUIRE_EQ(hung_caller.release_count.load(), 0);
            // Closing the socket must return immediately without waiting.
            caller.reset();
            REQUIRE_EQ(hung_caller.release_count.load(), 0);
        }
        hung_caller.open_gate();
        REQUIRE(hung_caller.wait_released(1, seconds {2}));
    }

    // 5. Hung listener signer past SRTO_CONNTIMEO: listener rejects with wire
    //    1065 (SIGNER_TIMEOUT) and closes cleanly while callback is still
    //    blocked; release() runs once the callback unblocks.
    {
        logs.clear();
        SoftwareExternalSigner hung_listener(
            listener_kp, SoftwareExternalSigner::Behavior::block_on_gate);
        {
            SocketCloser listener {srt_create_socket()};
            configure_with_signer(
                listener.handle, hung_listener, caller_kp, true, 400);
            const auto bind_addr = loopback_address();
            REQUIRE_EQ(srt_bind(listener.handle,
                           reinterpret_cast<const sockaddr*>(&bind_addr),
                           sizeof(bind_addr)),
                0);
            const auto listen_addr = bound_address(listener.handle);
            REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

            SocketCloser caller {srt_create_socket()};
            configure_with_scalar(
                caller.handle, caller_kp, listener_kp, true, 2'500);
            REQUIRE_EQ(srt_connect(caller.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNREJ);
            REQUIRE_EQ(srt_getrejectreason(caller.handle),
                ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT);
            REQUIRE(logs.wait_contains(
                "name=SIGNER_TIMEOUT wire=1065", seconds {2}));
            REQUIRE_EQ(hung_listener.release_count.load(), 0);
            // Listener close must not hang while callback is still blocked.
            listener.reset();
            REQUIRE_EQ(hung_listener.release_count.load(), 0);
        }
        hung_listener.open_gate();
        REQUIRE(hung_listener.wait_released(1, seconds {2}));
    }
}

// B3 verification: accepted socket reports SRTO_ROBOTWEAX_PEERAUTH_PEER and
// SRTO_ROBOTWEAX_PEERAUTH_MODE across SRTS_CONNECTED, SRTS_BROKEN, and
// SRTS_CLOSING until SRTS_CLOSED (SRT_EINVSOCK), and listener group mirrors
// inherit post-callback mode/policy overrides cleanly.
TEST(peer_auth_public_accepted_socket_reporting_lifetime_and_mirror_group)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(101);
    const auto listener_kp = make_keypair(102);

    // 1. Unicast accepted sockets (HYBRID_PSK and callback-overridden
    //    PASSWORDLESS): verify PEER and MODE in CONNECTED, BROKEN, and CLOSED.
    for (const bool override_to_passwordless : {false, true}) {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        // Listener template always starts in HYBRID_PSK.
        configure_with_scalar(
            listener.handle, listener_kp, caller_kp, false, 3'000);

        struct CbData {
            bool override_pwless = false;
            std::atomic<bool> saw_offered {false};
            std::atomic<bool> peer_rejected_in_cb {false};
        } cb_data {override_to_passwordless};

        REQUIRE_EQ(
            srt_listen_callback(
                listener.handle,
                [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                    const char*) -> int {
                    auto* data = static_cast<CbData*>(opaque);
                    std::array<std::byte, 32> off {};
                    int off_len = static_cast<int>(off.size());
                    if (srt_getsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED,
                            off.data(), &off_len)
                            == 0
                        && off_len == 32) {
                        data->saw_offered.store(true);
                    }
                    // PEER must not be exposed before M3 verifies.
                    std::array<std::byte, 64> peer {};
                    int peer_len = static_cast<int>(peer.size());
                    if (srt_getsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                            peer.data(), &peer_len)
                            == SRT_ERROR
                        && srt_getlasterror(nullptr) == SRT_EINVOP) {
                        data->peer_rejected_in_cb.store(true);
                    }
                    if (data->override_pwless) {
                        const int pwless =
                            ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
                        const char empty[] = "";
                        if (srt_setsockflag(ns, SRTO_PASSPHRASE, empty, 0) != 0
                            || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                                   &pwless, sizeof(pwless))
                                != 0) {
                            return -1;
                        }
                    }
                    return 0;
                },
                &cb_data),
            0);

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

        SocketCloser caller {srt_create_socket()};
        configure_with_scalar(caller.handle, caller_kp, listener_kp,
            override_to_passwordless, 3'000);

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
        REQUIRE(cb_data.saw_offered.load());
        REQUIRE(cb_data.peer_rejected_in_cb.load());

        const int expected_mode = override_to_passwordless
            ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
            : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;

        const auto check_reporting = [&](SRTSOCKET sock) {
            std::array<std::byte, 64> reported_peer {};
            int peer_len = static_cast<int>(reported_peer.size());
            REQUIRE_EQ(srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                           reported_peer.data(), &peer_len),
                0);
            REQUIRE_EQ(peer_len, 64);
            REQUIRE_EQ(reported_peer, caller_kp.pub);

            int reported_mode = -1;
            int mode_len = static_cast<int>(sizeof(reported_mode));
            REQUIRE_EQ(srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                           &reported_mode, &mode_len),
                0);
            REQUIRE_EQ(reported_mode, expected_mode);
        };

        // Readable while SRTS_CONNECTED.
        REQUIRE_EQ(srt_getsockstate(accepted.handle), SRTS_CONNECTED);
        check_reporting(accepted.handle);
        exchange_bidirectional_data(
            caller.handle, accepted.handle, "b3-unicast");

        // Disconnect caller and wait for accepted socket to reach SRTS_BROKEN.
        caller.reset();
        const auto broken_deadline = Clock::now() + seconds {3};
        while (srt_getsockstate(accepted.handle) != SRTS_BROKEN
            && Clock::now() < broken_deadline) {
            std::this_thread::sleep_for(milliseconds {10});
        }
        REQUIRE_EQ(srt_getsockstate(accepted.handle), SRTS_BROKEN);

        // Both PEER and MODE MUST stay readable in SRTS_BROKEN!
        check_reporting(accepted.handle);

        // Once closed (SRTS_CLOSED), getsockflag must return SRT_EINVSOCK.
        const SRTSOCKET closed_handle = accepted.handle;
        accepted.reset();
        std::array<std::byte, 64> after_peer {};
        int after_len = static_cast<int>(after_peer.size());
        REQUIRE_EQ(srt_getsockflag(closed_handle, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       after_peer.data(), &after_len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
        int after_mode = -1;
        int after_mode_len = static_cast<int>(sizeof(after_mode));
        REQUIRE_EQ(srt_getsockflag(closed_handle, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                       &after_mode, &after_mode_len),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    }

    // 2. GROUP_BOUND listener mirror group: listen callback overrides listener
    //    HYBRID_PSK -> PASSWORDLESS on provisional child; verify mirror group
    //    handle reports negotiated PASSWORDLESS mode, POLICY=1, and peer key
    //    both while connected and after peer disconnects until group close.
    {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        const int on = 1;
        REQUIRE_EQ(srt_setsockflag(
                       listener.handle, SRTO_GROUPCONNECT, &on, sizeof(on)),
            0);
        configure_with_scalar(
            listener.handle, listener_kp, caller_kp, false, 3'000);
        REQUIRE_EQ(
            srt_listen_callback(
                listener.handle,
                [](void*, SRTSOCKET ns, int, const sockaddr*,
                    const char*) -> int {
                    const std::uint64_t domain = 0xB3001ULL;
                    const int pwless = ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
                    const char empty[] = "";
                    if (srt_setsockflag(ns, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain,
                            sizeof(domain))
                            != 0
                        || srt_setsockflag(ns, SRTO_PASSPHRASE, empty, 0) != 0
                        || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                               &pwless, sizeof(pwless))
                            != 0) {
                        return -1;
                    }
                    return 0;
                },
                nullptr),
            0);

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 4), 0);

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_with_scalar(
            caller_group.handle, caller_kp, listener_kp, true, 3'000);

        SocketCloser accepted_group;
        std::thread accept_th([&] {
            accepted_group.reset(srt_accept(listener.handle, nullptr, nullptr));
        });
        SRT_SOCKGROUPCONFIG target = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &target, 1) >= 0);
        accept_th.join();
        REQUIRE(accepted_group.handle != SRT_INVALID_SOCK);

        const auto check_group_reporting = [&](SRTSOCKET grp) {
            std::array<std::byte, 64> peer {};
            int plen = static_cast<int>(peer.size());
            REQUIRE_EQ(srt_getsockflag(grp, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                           peer.data(), &plen),
                0);
            REQUIRE_EQ(plen, 64);
            REQUIRE_EQ(peer, caller_kp.pub);

            int mode = -1;
            int mlen = static_cast<int>(sizeof(mode));
            REQUIRE_EQ(srt_getsockflag(
                           grp, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, &mlen),
                0);
            REQUIRE_EQ(mode, ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS);

            int policy = -1;
            int pol_len = static_cast<int>(sizeof(policy));
            REQUIRE_EQ(srt_getsockflag(grp, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                           &policy, &pol_len),
                0);
            REQUIRE_EQ(policy, ROBOTWEAX_SRT_EXTENSION_REQUIRED);
        };

        check_group_reporting(accepted_group.handle);
        exchange_bidirectional_data(
            caller_group.handle, accepted_group.handle, "b3-mirror-group");

        // Close caller group -> wait for mirror to break -> still readable!
        caller_group.reset();
        const auto broken_deadline = Clock::now() + seconds {3};
        while (srt_getsockstate(accepted_group.handle) != SRTS_BROKEN
            && Clock::now() < broken_deadline) {
            std::this_thread::sleep_for(milliseconds {10});
        }
        REQUIRE_EQ(srt_getsockstate(accepted_group.handle), SRTS_BROKEN);
        check_group_reporting(accepted_group.handle);
    }
}

TEST(peer_auth_public_external_signer_pool_listener_cap_and_caller_reserve)
{
    struct GateContext {
        std::mutex mutex;
        std::condition_variable cv;
        bool open = false;
        std::atomic<int> entered {0};
        std::atomic<int> completed {0};
    };
    GateContext gate;
    // Unwind in order even on a failed assertion: open the gate, join the
    // signer workers in srt_cleanup(), then destroy their callback context.
    SrtGuard guard;
    const auto kp = make_keypair(91);

    auto sign_fn = [](void* user_data, const uint8_t*, size_t, uint8_t* sig_out,
                       size_t sig_cap, uint32_t) -> int {
        auto* ctx = static_cast<GateContext*>(user_data);
        if (ctx == nullptr || sig_out == nullptr || sig_cap != 64U) {
            return ROBOTWEAX_SRT_SIGNER_FAILED;
        }
        ctx->entered.fetch_add(1, std::memory_order_acq_rel);
        {
            std::unique_lock lock(ctx->mutex);
            ctx->cv.wait_for(lock, seconds {5}, [&] {
                return ctx->open;
            });
        }
        std::memset(sig_out, 0x11, 64U);
        return ROBOTWEAX_SRT_SIGNER_OK;
    };

    std::shared_ptr<const PeerAuthenticationExternalSigner> signer;
    REQUIRE_EQ(PeerAuthenticationExternalSigner::create(
                   kp.pub, sign_fn, nullptr, &gate, signer),
        Error::none);
    REQUIRE(signer != nullptr);

    struct UnblockGuard {
        GateContext& gate;
        ~UnblockGuard()
        {
            {
                std::lock_guard lock(gate.mutex);
                gate.open = true;
            }
            gate.cv.notify_all();
        }
    } unblock {gate};

    auto completion = [](const std::shared_ptr<void>& ctx_ptr,
                          const std::shared_ptr<ExternalSignTask>&,
                          const ExternalSignOutcome&) noexcept {
        if (ctx_ptr != nullptr) {
            static_cast<GateContext*>(ctx_ptr.get())
                ->completed.fetch_add(1, std::memory_order_acq_rel);
        }
    };
    std::shared_ptr<void> completion_ctx(&gate, [](void*) { });

    std::array<std::byte, 32> msg {};
    msg.fill(std::byte {0x5a});
    std::vector<std::shared_ptr<ExternalSignTask>> tasks;
    tasks.reserve(external_signer_max_concurrent);

    // 1. A single listener hits its per-listener cap (16) and cannot consume
    //    other listeners' or callers' slots.
    for (std::size_t i = 0; i < external_signer_max_per_listener_concurrent;
        ++i) {
        auto task = submit_external_peer_auth_sign(signer, msg, 5'000U,
            completion, completion_ctx, ExternalSignerRole::listener, 1001U);
        REQUIRE(task != nullptr);
        tasks.push_back(std::move(task));
    }
    REQUIRE(submit_external_peer_auth_sign(signer, msg, 5'000U, completion,
                completion_ctx, ExternalSignerRole::listener, 1001U)
        == nullptr);

    // 2. Two additional listeners can each claim up to 16 slots (48 total),
    //    hitting the listener-aggregate cap (48) so a fourth listener fails.
    for (const std::uint64_t owner : {1002ULL, 1003ULL}) {
        for (std::size_t i = 0; i < external_signer_max_per_listener_concurrent;
            ++i) {
            auto task =
                submit_external_peer_auth_sign(signer, msg, 5'000U, completion,
                    completion_ctx, ExternalSignerRole::listener, owner);
            REQUIRE(task != nullptr);
            tasks.push_back(std::move(task));
        }
    }
    REQUIRE_EQ(tasks.size(), external_signer_max_listener_concurrent);
    REQUIRE(submit_external_peer_auth_sign(signer, msg, 5'000U, completion,
                completion_ctx, ExternalSignerRole::listener, 1004U)
        == nullptr);

    // 3. Even with all 48 listener slots saturated, all 16 caller-reserved
    //    slots remain available for outgoing callers; the 65th fails closed.
    const std::size_t caller_reserve = external_signer_max_concurrent
        - external_signer_max_listener_concurrent;
    for (std::size_t i = 0; i < caller_reserve; ++i) {
        auto task = submit_external_peer_auth_sign(signer, msg, 5'000U,
            completion, completion_ctx, ExternalSignerRole::caller, 0U);
        REQUIRE(task != nullptr);
        tasks.push_back(std::move(task));
    }
    REQUIRE_EQ(tasks.size(), external_signer_max_concurrent);
    REQUIRE(submit_external_peer_auth_sign(signer, msg, 5'000U, completion,
                completion_ctx, ExternalSignerRole::caller, 0U)
        == nullptr);

    const auto wait_deadline = Clock::now() + seconds {3};
    while (gate.entered.load(std::memory_order_acquire)
            < static_cast<int>(external_signer_max_concurrent)
        && Clock::now() < wait_deadline) {
        std::this_thread::sleep_for(milliseconds {5});
    }
    REQUIRE_EQ(gate.entered.load(std::memory_order_acquire),
        static_cast<int>(external_signer_max_concurrent));

    // Unblock all 64 workers and wait for all completions + slot release.
    {
        std::lock_guard lock(gate.mutex);
        gate.open = true;
    }
    gate.cv.notify_all();
    const auto done_deadline = Clock::now() + seconds {5};
    while (gate.completed.load(std::memory_order_acquire)
            < static_cast<int>(external_signer_max_concurrent)
        && Clock::now() < done_deadline) {
        std::this_thread::sleep_for(milliseconds {5});
    }
    REQUIRE_EQ(gate.completed.load(std::memory_order_acquire),
        static_cast<int>(external_signer_max_concurrent));

    // Confirm slots are freed after workers exit.
    std::shared_ptr<ExternalSignTask> followup;
    const auto retry_deadline = Clock::now() + seconds {2};
    while (followup == nullptr && Clock::now() < retry_deadline) {
        followup = submit_external_peer_auth_sign(signer, msg, 5'000U,
            completion, completion_ctx, ExternalSignerRole::listener, 1001U);
        if (followup == nullptr) {
            std::this_thread::sleep_for(milliseconds {5});
        }
    }
    REQUIRE(followup != nullptr);
    const auto followup_deadline = Clock::now() + seconds {2};
    while (gate.completed.load(std::memory_order_acquire)
            < static_cast<int>(external_signer_max_concurrent) + 1
        && Clock::now() < followup_deadline) {
        std::this_thread::sleep_for(milliseconds {5});
    }
    REQUIRE_EQ(gate.completed.load(std::memory_order_acquire),
        static_cast<int>(external_signer_max_concurrent) + 1);
}

TEST(peer_auth_public_external_signer_broken_socket_and_unlocked_release)
{
    const auto caller_kp = make_keypair(92);
    const auto listener_kp = make_keypair(93);

    struct ReentrantReleaseCtx {
        SoftwareExternalSigner signer;
        SRTSOCKET handle = SRT_INVALID_SOCK;
        std::shared_ptr<SocketRecord> record;
        std::atomic<int> unlocked_releases {0};

        explicit ReentrantReleaseCtx(const KeyPair& kp)
            : signer(kp)
        {
        }

        static void release_cb(void* user_data)
        {
            auto* self = static_cast<ReentrantReleaseCtx*>(user_data);
            if (self == nullptr) {
                return;
            }
            // The registry can already have retired the handle. Probe the
            // original mutex from another thread, since a regression could
            // leave the callback thread itself holding this nonrecursive lock.
            bool unlocked = false;
            try {
                std::jthread probe([self, &unlocked] {
                    const auto deadline = Clock::now() + milliseconds {250};
                    do {
                        std::unique_lock lock(
                            self->record->mutex, std::try_to_lock);
                        if (lock.owns_lock()) {
                            unlocked = true;
                            return;
                        }
                        std::this_thread::yield();
                    } while (Clock::now() < deadline);
                });
            } catch (...) {
                // A failed probe leaves the count short. Never throw through C.
            }
            if (unlocked) {
                (void)srt_getsockstate(self->handle);
                ++self->unlocked_releases;
            }
            SoftwareExternalSigner::release_cb(&self->signer);
        }

        static int sign_cb(void* user_data, const uint8_t* msg, size_t len,
            uint8_t* sig_out, size_t cap, uint32_t timeout_ms)
        {
            auto* self = static_cast<ReentrantReleaseCtx*>(user_data);
            return SoftwareExternalSigner::sign_cb(
                &self->signer, msg, len, sig_out, cap, timeout_ms);
        }
    };

    ReentrantReleaseCtx ctx(caller_kp);
    SoftwareExternalSigner second_signer(caller_kp);
    SrtGuard guard;
    {
        SocketCloser listener {srt_create_socket()};
        SocketCloser caller {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        REQUIRE(caller.handle != SRT_INVALID_SOCK);
        ctx.handle = caller.handle;
        ctx.record = SocketRegistry::instance().find(caller.handle);
        REQUIRE(ctx.record != nullptr);

        configure_with_scalar(listener.handle, listener_kp, caller_kp, true);
        configure_common_peerauth(caller.handle, listener_kp, true);
        ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 reg {};
        reg.abi_version = ROBOTWEAX_SRT_PEERAUTH_SIGNER_VERSION;
        reg.struct_size = sizeof(reg);
        std::memcpy(reg.public_key, caller_kp.pub.data(), 64U);
        reg.sign = &ReentrantReleaseCtx::sign_cb;
        reg.release = &ReentrantReleaseCtx::release_cb;
        reg.user_data = &ctx;

        // Model a previously retained registration. Successful connection
        // must release it outside the lock when consuming the next signer.
        REQUIRE_EQ(
            srt_setsockflag(caller.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER, &reg,
                static_cast<int>(sizeof(reg))),
            0);
        {
            std::lock_guard lock(ctx.record->mutex);
            REQUIRE(
                ctx.record->consume_peer_authentication_identity() == nullptr);
        }
        REQUIRE_EQ(
            srt_setsockflag(caller.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER, &reg,
                static_cast<int>(sizeof(reg))),
            0);
        const int policy = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        REQUIRE_EQ(
            srt_setsockflag(caller.handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                &policy, static_cast<int>(sizeof(policy))),
            0);

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 2), 0);

        SocketCloser accepted;
        std::jthread accept_th([&accepted, handle = listener.handle] {
            accepted.reset(srt_accept_bond(&handle, 1, 5'000));
        });
        const int connect_rc = srt_connect(caller.handle,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        if (connect_rc != 0) {
            listener.reset();
        }
        accept_th.join();
        REQUIRE_EQ(connect_rc, 0);
        REQUIRE(accepted.handle != SRT_INVALID_SOCK);
        REQUIRE(ctx.signer.wait_released(1, seconds {2}));
        REQUIRE_EQ(ctx.unlocked_releases.load(), 1);

        // Close peer so caller transitions to SRTS_BROKEN.
        accepted.reset();
        const auto broken_deadline = Clock::now() + seconds {3};
        while (srt_getsockstate(caller.handle) != SRTS_BROKEN
            && Clock::now() < broken_deadline) {
            std::this_thread::sleep_for(milliseconds {10});
        }
        REQUIRE_EQ(srt_getsockstate(caller.handle), SRTS_BROKEN);

        // Setting a second signer on SRTS_BROKEN must be rejected with
        // SRT_EINVOP and must never call the rejected signer's release().
        ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 second_reg {};
        second_reg.abi_version = ROBOTWEAX_SRT_PEERAUTH_SIGNER_VERSION;
        second_reg.struct_size = sizeof(second_reg);
        std::memcpy(second_reg.public_key, caller_kp.pub.data(), 64U);
        second_reg.sign = &SoftwareExternalSigner::sign_cb;
        second_reg.release = &SoftwareExternalSigner::release_cb;
        second_reg.user_data = &second_signer;
        REQUIRE_EQ(
            srt_setsockflag(caller.handle, SRTO_ROBOTWEAX_PEERAUTH_SIGNER,
                &second_reg, static_cast<int>(sizeof(second_reg))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        REQUIRE_EQ(second_signer.release_count.load(), 0);
    }
    REQUIRE(ctx.signer.wait_released(2, seconds {2}));
    REQUIRE_EQ(ctx.unlocked_releases.load(), 2);
    REQUIRE_EQ(second_signer.release_count.load(), 0);
}

