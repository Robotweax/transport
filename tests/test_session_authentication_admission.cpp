/* SPDX-License-Identifier: MIT */
#include "test.hpp"
#include "listener_runtime_test_access.hpp"
#include "compat/connection.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "srt/srt.h"
#include "srt/version.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <vector>

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {
constexpr std::string_view shared_secret = "shared-port-session-auth-fixture";
struct Runtime {
    Runtime()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~Runtime()
    {
        (void)srt_cleanup();
    }
};
struct Socket {
    SRTSOCKET id = srt_create_socket();
    Socket()
    {
        REQUIRE(id != SRT_INVALID_SOCK);
    }
    ~Socket()
    {
        (void)srt_close(id);
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};
template <class T> int set(SRTSOCKET socket, SRT_SOCKOPT option, T value)
{
    return srt_setsockflag(socket, option, &value, sizeof(value));
}
bool flag(SRTSOCKET socket, SRT_SOCKOPT option)
{
    bool value = false;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, option, &value, &size), 0);
    return value;
}
bool auth(SRTSOCKET socket)
{
    return flag(socket, SRTO_ROBOTWEAX_SESSIONAUTH);
}
void configure(SRTSOCKET socket, bool authenticated, int mode,
    std::string_view secret = shared_secret)
{
    for (auto option : {SRTO_CONNTIMEO, SRTO_RCVTIMEO, SRTO_SNDTIMEO})
        REQUIRE_EQ(set(socket, option, std::int32_t {1000}), 0);
    for (auto option : {SRTO_SNDBUF, SRTO_RCVBUF})
        REQUIRE_EQ(set(socket, option, std::int32_t {65536}), 0);
    REQUIRE_EQ(set(socket, SRTO_LATENCY, std::int32_t {0}), 0);
    REQUIRE_EQ(set(socket, SRTO_KMPREANNOUNCE, std::int32_t {1}), 0);
    REQUIRE_EQ(set(socket, SRTO_KMREFRESHRATE, std::int32_t {8}), 0);
    REQUIRE_EQ(set(socket, SRTO_ROBOTWEAX_SESSIONAUTH, authenticated), 0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, secret.data(),
                   static_cast<int>(secret.size())),
        0);
#ifdef ENABLE_AEAD_API_PREVIEW
    REQUIRE_EQ(set(socket, SRTO_CRYPTOMODE, std::int32_t {mode}), 0);
#else
    REQUIRE_EQ(mode, 1);
#endif
}
struct Admission {
    // Rejection, closure and a final missing-secret configuration must not leak
    // their choices into the listener or its next provisional child.
    std::atomic_int action {0}; // 0 accept, 1 reject, 2 close, 3 clear secret
    std::atomic_bool selected {false};
    std::atomic_bool supply_secret {false};
    std::atomic_bool closed_setter_rejected {false};
    std::atomic_int calls {0};
};
int select(void* opaque, SRTSOCKET child, int, const sockaddr*,
    const char* id) noexcept
{
    auto& admission = *static_cast<Admission*>(opaque);
    ++admission.calls;
    const std::string_view stream = id == nullptr ? "" : id;
    const bool secure = stream.starts_with("secure-");
    const auto profile = stream.ends_with("control") ? SRTT_CONTROL
        : stream.ends_with("sensor")                 ? SRTT_SENSOR
        : stream.ends_with("file")                   ? SRTT_FILE
                                                     : SRTT_LIVE;
    bool ok = set(child, SRTO_TRANSTYPE, profile) == 0;
    ok = set(child, SRTO_LATENCY, std::int32_t {0}) == 0 && ok;
    // Enforced encryption must precede enabling SESSIONAUTH. Disable
    // SESSIONAUTH first if an ordinary child needs optional encryption.
    if (secure)
        ok = set(child, SRTO_ENFORCEDENCRYPTION, true) == 0 && ok;
    ok = set(child, SRTO_ROBOTWEAX_SESSIONAUTH, secure) == 0 && ok;
    if (stream == "clear-file") {
        ok = set(child, SRTO_ENFORCEDENCRYPTION, false) == 0 && ok;
        ok = srt_setsockflag(child, SRTO_PASSPHRASE, nullptr, 0) == 0 && ok;
    }
    if (admission.supply_secret)
        ok = srt_setsockflag(child, SRTO_PASSPHRASE, shared_secret.data(),
                 static_cast<int>(shared_secret.size()))
                == 0
            && ok;
    if (admission.action == 3)
        ok = srt_setsockflag(child, SRTO_PASSPHRASE, nullptr, 0) == 0 && ok;
    admission.selected = ok;
    if (admission.action == 2) {
        (void)srt_close(child);
        admission.closed_setter_rejected =
            set(child, SRTO_ROBOTWEAX_SESSIONAUTH, false) == SRT_ERROR;
    }
    return !ok || admission.action == 1 ? -1 : 0;
}
struct Listener {
    Socket socket;
    sockaddr_in address {};
    Listener(Admission& admission, bool authenticated, int mode,
        std::string_view secret = shared_secret, bool enforced = true)
    {
        configure(socket.id, authenticated, mode, secret);
        REQUIRE_EQ(set(socket.id, SRTO_ENFORCEDENCRYPTION, enforced), 0);
        REQUIRE_EQ(srt_listen_callback(socket.id, select, &admission), 0);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(socket.id, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(socket.id, 8), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       socket.id, reinterpret_cast<sockaddr*>(&address), &size),
            0);
    }
};
int connect(Socket& caller, const Listener& listener, std::string_view stream,
    bool authenticated, int mode, std::string_view secret = shared_secret)
{
    const auto profile = stream.ends_with("control") ? SRTT_CONTROL
        : stream.ends_with("sensor")                 ? SRTT_SENSOR
        : stream.ends_with("file")                   ? SRTT_FILE
                                                     : SRTT_LIVE;
    REQUIRE_EQ(set(caller.id, SRTO_TRANSTYPE, profile), 0);
    configure(caller.id, authenticated, mode, secret);
    REQUIRE_EQ(srt_setsockflag(caller.id, SRTO_STREAMID, stream.data(),
                   static_cast<int>(stream.size())),
        0);
    return srt_connect(caller.id,
        reinterpret_cast<const sockaddr*>(&listener.address),
        sizeof(listener.address));
}
void expect_runtime_auth(SRTSOCKET socket, bool authenticated)
{
    REQUIRE_EQ(auth(socket), authenticated);
    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record);
    std::lock_guard lock(record->mutex);
    REQUIRE(record->runtime);
    REQUIRE(record->crypto);
    const auto session = record->crypto->session_authentication();
    REQUIRE_EQ(session != nullptr, authenticated);
    if (session != nullptr)
        REQUIRE(session->ready());
}
void exchange(SRTSOCKET caller, SRTSOCKET child)
{
    for (int index = 0; index < 24; ++index) {
        const std::array<char, 3> payload {static_cast<char>(index), '\0', 'x'};
        for (bool reverse : {false, true}) {
            const auto sender = reverse ? child : caller;
            const auto receiver = reverse ? caller : child;
            REQUIRE_EQ(srt_send(sender, payload.data(), payload.size()),
                static_cast<int>(payload.size()));
            std::array<char, 1500> received {};
            REQUIRE_EQ(srt_recv(receiver, received.data(), received.size()),
                static_cast<int>(payload.size()));
            REQUIRE(
                std::equal(payload.begin(), payload.end(), received.begin()));
        }
    }
}
void empty_accept_queue(const Listener& listener)
{
    REQUIRE_EQ(set(listener.socket.id, SRTO_RCVSYN, false), 0);
    REQUIRE_EQ(
        srt_accept(listener.socket.id, nullptr, nullptr), SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    REQUIRE_EQ(set(listener.socket.id, SRTO_RCVSYN, true), 0);
}
} // namespace

TEST(srt_compat_session_auth_admission_mixes_profiles_and_rotates_on_one_port)
{
    Runtime runtime;
    for (int mode : {1, 2}) {
#ifndef ENABLE_AEAD_API_PREVIEW
        if (mode == 2)
            continue;
#endif
        for (bool inherited : {false, true}) {
            Admission admission;
            Listener listener(admission, inherited, mode);
            const std::array<std::string_view, 4> streams {"ordinary-live",
                "secure-control", "secure-sensor", "ordinary-file"};
            std::array<Socket, 4> callers;
            std::array<SRTSOCKET, 4> children {};
            for (std::size_t index = 0; index < streams.size(); ++index) {
                const bool secure = streams[index].starts_with("secure-");
                REQUIRE_EQ(connect(callers[index], listener, streams[index],
                               secure, mode),
                    0);
                children[index] =
                    srt_accept(listener.socket.id, nullptr, nullptr);
                REQUIRE(children[index] != SRT_INVALID_SOCK);
                REQUIRE(admission.selected);
                REQUIRE_EQ(auth(listener.socket.id), inherited);
                for (auto socket : {callers[index].id, children[index]})
                    expect_runtime_auth(socket, secure);
                REQUIRE_EQ(
                    set(children[index], SRTO_ROBOTWEAX_SESSIONAUTH, !secure),
                    SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
            }
            for (std::size_t index = 0; index < children.size(); ++index) {
                exchange(callers[index].id, children[index]);
                REQUIRE_EQ(srt_close(children[index]), 0);
            }
            REQUIRE_EQ(auth(listener.socket.id), inherited);
        }
    }
}

TEST(
    srt_compat_session_auth_admission_rejects_mismatch_and_failed_children_do_not_leak)
{
    Runtime runtime;
    Admission admission;
    Listener listener(admission, false, 1);
    for (int variant = 0; variant < 6; ++variant) {
        admission.action = variant >= 3 ? variant - 2 : 0;
        Socket caller;
        const auto stream = variant == 1 ? "ordinary-live" : "secure-control";
        const auto secret =
            variant == 2 ? "incorrect-session-auth-fixture" : shared_secret;
        REQUIRE_EQ(connect(caller, listener, stream, variant != 0, 1, secret),
            SRT_ERROR);
        REQUIRE(admission.selected);
        if (variant == 4)
            REQUIRE(admission.closed_setter_rejected);
        empty_accept_queue(listener);
        REQUIRE(!auth(listener.socket.id));
        admission.action = 0;
        Socket recovered;
        REQUIRE_EQ(connect(recovered, listener, "secure-control", true, 1), 0);
        const auto child = srt_accept(listener.socket.id, nullptr, nullptr);
        REQUIRE(child != SRT_INVALID_SOCK);
        expect_runtime_auth(child, true);
        exchange(recovered.id, child);
        REQUIRE_EQ(srt_close(child), 0);
    }
}

TEST(
    srt_compat_session_auth_admission_can_select_clear_child_without_mutating_listener)
{
    Runtime runtime;
    Admission admission;
    Listener listener(admission, true, 1);
    Socket caller;
    REQUIRE_EQ(connect(caller, listener, "clear-file", false, 1, ""), 0);
    const auto child = srt_accept(listener.socket.id, nullptr, nullptr);
    REQUIRE(child != SRT_INVALID_SOCK);
    REQUIRE(!auth(child));
    REQUIRE(!flag(child, SRTO_ENFORCEDENCRYPTION));
    REQUIRE(flag(listener.socket.id, SRTO_ENFORCEDENCRYPTION));
    exchange(caller.id, child);
    REQUIRE_EQ(srt_close(child), 0);
    REQUIRE(auth(listener.socket.id));
    Socket secure;
    REQUIRE_EQ(connect(secure, listener, "secure-sensor", true, 1), 0);
    const auto protected_child =
        srt_accept(listener.socket.id, nullptr, nullptr);
    REQUIRE(protected_child != SRT_INVALID_SOCK);
    expect_runtime_auth(protected_child, true);
    REQUIRE_EQ(srt_close(protected_child), 0);
}

TEST(srt_compat_session_auth_admission_options_remain_scoped_and_atomic)
{
    Runtime runtime;
    Socket socket;
    const auto record = SocketRegistry::instance().find(socket.id);
    REQUIRE(record);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTING;
    }
    for (auto option : {SRTO_ROBOTWEAX_SESSIONAUTH, SRTO_ENFORCEDENCRYPTION}) {
        REQUIRE_EQ(set(socket.id, option, true), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
    }
    {
        std::lock_guard lock(record->mutex);
        record->listen_callback_active = true;
    }
    REQUIRE_EQ(set(socket.id, SRTO_ROBOTWEAX_SESSIONAUTH, true), 0);
    REQUIRE_EQ(set(socket.id, SRTO_ENFORCEDENCRYPTION, false), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE(auth(socket.id));
    const unsigned char invalid = 2;
    REQUIRE_EQ(srt_setsockflag(socket.id, SRTO_ROBOTWEAX_SESSIONAUTH, &invalid,
                   sizeof(invalid)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(socket.id, SRTO_ROBOTWEAX_SESSIONAUTH, nullptr,
                   sizeof(bool)),
        SRT_ERROR);
    REQUIRE(auth(socket.id));
    REQUIRE_EQ(set(socket.id, SRTO_ROBOTWEAX_SESSIONAUTH, false), 0);
    REQUIRE_EQ(set(socket.id, SRTO_ENFORCEDENCRYPTION, false), 0);
    REQUIRE_EQ(set(socket.id, SRTO_ROBOTWEAX_SESSIONAUTH, true), SRT_ERROR);
    REQUIRE(!auth(socket.id));
    {
        std::lock_guard lock(record->mutex);
        record->listen_callback_active = false;
    }
}

TEST(srt_compat_session_auth_admission_can_enable_encryption_after_callback)
{
    Runtime runtime;
    Admission admission;
    admission.supply_secret = true;
    Listener listener(admission, false, 1, "", false);
    Socket caller;
    REQUIRE_EQ(connect(caller, listener, "secure-control", true, 1), 0);
    const auto child = srt_accept(listener.socket.id, nullptr, nullptr);
    REQUIRE(child != SRT_INVALID_SOCK);
    expect_runtime_auth(child, true);
    REQUIRE(flag(child, SRTO_ENFORCEDENCRYPTION));
    exchange(caller.id, child);
    REQUIRE_EQ(srt_close(child), 0);
    REQUIRE(!auth(listener.socket.id));
    REQUIRE(!flag(listener.socket.id, SRTO_ENFORCEDENCRYPTION));
    admission.supply_secret = false;
    Socket clear;
    REQUIRE_EQ(connect(clear, listener, "clear-file", false, 1, ""), 0);
    const auto clear_child = srt_accept(listener.socket.id, nullptr, nullptr);
    REQUIRE(clear_child != SRT_INVALID_SOCK);
    exchange(clear.id, clear_child);
    REQUIRE_EQ(srt_close(clear_child), 0);
}

namespace {
// Replaces the listener's first authenticated CONCLUSION responses with
// copies whose proof is damaged, as a sender that learned the cookie could.
// The listener's later retries leave unchanged.
struct ForgedResponses {
    std::shared_ptr<DatagramChannel> channel;
    std::atomic_int remaining {0};
    std::atomic_int forged {0};
    ~ForgedResponses()
    {
        if (channel)
            channel->set_send_hook_for_testing(nullptr, nullptr);
    }
};
UdpIoResult forge_response(
    std::span<const std::byte> bytes, IpEndpoint peer, void* opaque) noexcept
{
    auto& state = *static_cast<ForgedResponses*>(opaque);
    const auto handshake = decode_handshake_datagram(bytes);
    if (handshake
        && handshake.message.packet.request == HandshakeRequest::conclusion
        && handshake.message.has_session_authentication
        && handshake.message.session_authentication.is_proof()
        && state.remaining > 0) {
        std::array<std::byte, 1500> copy {};
        std::copy(bytes.begin(), bytes.end(), copy.begin());
        auto extensions = bytes.subspan(packet_header_size + handshake_size);
        while (!extensions.empty()) {
            const auto extension = decode_extension(extensions);
            if (!extension)
                break;
            if (extension.extension.type
                == HandshakeExtensionType::session_authentication) {
                const auto offset = static_cast<std::size_t>(
                    extension.extension.content.data() - bytes.data());
                copy[offset + extension.extension.content.size() - 1] ^=
                    std::byte {0x5a};
                --state.remaining;
                ++state.forged;
                (void)state.channel->socket.send_to(
                    std::span {copy}.first(bytes.size()), peer);
                return {.bytes_transferred = bytes.size()};
            }
            extensions = extensions.subspan(extension.bytes_consumed);
        }
    }
    return state.channel->socket.send_to(bytes, peer);
}
} // namespace

// #190 CRYPTO-02: a response whose proof fails used to end the caller's
// setup at once. It must change nothing, so the listener's own retry still
// completes the connection; only a fifth forgery fails setup.
TEST(srt_compat_session_auth_caller_ignores_forged_responses)
{
    Runtime runtime;
    for (const int forgeries : {1, 4, 5}) {
        Admission admission;
        Listener listener(admission, true, 1);
        ForgedResponses forged;
        forged.remaining = forgeries;
        const auto record = SocketRegistry::instance().find(listener.socket.id);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            forged.channel = record->channel;
        }
        REQUIRE(forged.channel);
        forged.channel->set_send_hook_for_testing(forge_response, &forged);
        Socket caller;
        configure(caller.id, true, 1);
        REQUIRE_EQ(set(caller.id, SRTO_CONNTIMEO, std::int32_t {10'000}), 0);
        REQUIRE_EQ(set(caller.id, SRTO_TRANSTYPE, SRTT_CONTROL), 0);
        constexpr std::string_view stream = "secure-control";
        REQUIRE_EQ(srt_setsockflag(caller.id, SRTO_STREAMID, stream.data(),
                       static_cast<int>(stream.size())),
            0);
        const auto result = srt_connect(caller.id,
            reinterpret_cast<const sockaddr*>(&listener.address),
            sizeof(listener.address));
        REQUIRE_EQ(forged.forged.load(), forgeries);
        if (forgeries > 4) {
            REQUIRE_EQ(result, SRT_ERROR);
            REQUIRE_EQ(srt_getrejectreason(caller.id), SRT_REJ_BADSECRET);
            continue;
        }
        REQUIRE_EQ(result, 0);
        const auto child = srt_accept(listener.socket.id, nullptr, nullptr);
        REQUIRE(child != SRT_INVALID_SOCK);
        expect_runtime_auth(caller.id, true);
        expect_runtime_auth(child, true);
        exchange(caller.id, child);
        REQUIRE_EQ(srt_close(child), 0);
    }
}

// Stage B Phase 2 P2-C3: stalled standalone SESSIONAUTH/ACP1 callers that
// replay a valid passphrase-wrapped KMREQ and never send the third flight
// must neither head-of-line block handshake intake nor pin the accept backlog.
TEST(
    srt_compat_session_auth_listener_stalled_kmreq_does_not_block_other_callers)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    Runtime runtime;
    Socket listener;
    constexpr std::int32_t conn_timeout_ms = 3'000;
    configure(listener.id, true, 1);
    REQUIRE_EQ(set(listener.id, SRTO_CONNTIMEO, conn_timeout_ms), 0);
    REQUIRE_EQ(set(listener.id, SRTO_ENFORCEDENCRYPTION, true), 0);
    sockaddr_in listen_addr {};
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(
        srt_bind(listener.id, reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.id, 4), 0);
    int addr_len = sizeof(listen_addr);
    REQUIRE_EQ(srt_getsockname(listener.id,
                   reinterpret_cast<sockaddr*>(&listen_addr), &addr_len),
        0);

    const auto listener_record = SocketRegistry::instance().find(listener.id);
    REQUIRE(listener_record != nullptr);
    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<ListenerRuntime> listener_runtime;
    {
        std::lock_guard lock(listener_record->mutex);
        channel = listener_record->channel;
        listener_runtime = listener_record->listener_runtime;
    }
    REQUIRE(channel != nullptr);
    REQUIRE(listener_runtime != nullptr);

    struct Capture {
        std::shared_ptr<DatagramChannel> channel;
        std::mutex mutex;
        std::condition_variable cv;
        std::vector<std::pair<IpEndpoint, std::vector<std::byte>>> packets;
    } capture;
    capture.channel = channel;

    const auto hook = +[](std::span<const std::byte> bytes, IpEndpoint peer,
                           void* opaque) noexcept -> UdpIoResult {
        auto& cap = *static_cast<Capture*>(opaque);
        if (peer.family == IpAddressFamily::ipv4 && peer.address[0] == 10U) {
            {
                std::lock_guard lock(cap.mutex);
                cap.packets.emplace_back(
                    peer, std::vector<std::byte>(bytes.begin(), bytes.end()));
            }
            cap.cv.notify_all();
            return {.bytes_transferred = bytes.size()};
        }
        return cap.channel->socket.send_to(bytes, peer);
    };
    channel->set_send_hook_for_testing(hook, &capture);

    struct HookReset {
        std::shared_ptr<DatagramChannel> ch;
        ~HookReset()
        {
            if (ch != nullptr) {
                ch->set_send_hook_for_testing(nullptr, nullptr);
            }
        }
    } hook_reset {channel};

    // Build one valid passphrase-wrapped KMREQ matching the listener secret.
    CryptoSession sender_crypto(CryptoConfiguration {
        .passphrase = shared_secret,
        .mode = CryptoMode::aes_ctr,
        .key_length = 16U,
    });
    REQUIRE_EQ(sender_crypto.start_initiator(), Error::none);
    const auto kmreq_view = sender_crypto.pending_key_material();
    REQUIRE(!kmreq_view.empty());

    const auto wait_for_reply = [&](const IpEndpoint& peer, std::size_t& cursor,
                                    std::vector<std::byte>& out) {
        std::unique_lock lock(capture.mutex);
        return capture.cv.wait_for(lock, 2s, [&] {
            while (cursor < capture.packets.size()) {
                const auto& entry = capture.packets[cursor++];
                if (entry.first == peer) {
                    out = entry.second;
                    return true;
                }
            }
            return false;
        });
    };

    // Inject 4 stalled callers from 4 distinct IPs (matching backlog = 4):
    // each completes WAVEAHAND + CONCLUSION with valid KMREQ + SESSIONAUTH
    // offer and withholds the third flight for the full 3 s timeout.
    for (std::uint8_t i = 0; i < 4; ++i) {
        IpEndpoint attacker {};
        attacker.family = IpAddressFamily::ipv4;
        attacker.address = {10U, 99U, 0U, static_cast<std::uint8_t>(1U + i)};
        attacker.port = static_cast<std::uint16_t>(48'000U + i);
        const std::uint32_t attacker_sid = 90'100U + i;

        HandshakeAction ind {};
        ind.kind = HandshakeActionKind::send;
        ind.packet.version = handshake_version_4;
        ind.packet.extension_field = udt_datagram_socket_type;
        ind.packet.initial_sequence = SequenceNumber {1000U + i};
        ind.packet.maximum_transmission_unit = 1500U;
        ind.packet.flow_window = 8192U;
        ind.packet.request = HandshakeRequest::induction;
        ind.packet.socket_id = attacker_sid;
        std::array<std::byte, DatagramEnvelope::maximum_size> wire {};
        const auto enc_ind = encode_handshake_datagram(
            ind, PacketTimestamp {100U + i}, 0U, wire);
        REQUIRE(enc_ind);

        std::size_t cursor = 0;
        {
            std::lock_guard lock(capture.mutex);
            cursor = capture.packets.size();
        }
        channel->inject_setup_datagram_for_testing(
            std::span {wire}.first(enc_ind.bytes_written), attacker);
        std::vector<std::byte> ind_resp_bytes;
        REQUIRE(wait_for_reply(attacker, cursor, ind_resp_bytes));
        const auto ind_resp = decode_handshake_datagram(ind_resp_bytes);
        REQUIRE(ind_resp);

        HandshakeAction concl = ind;
        concl.packet.version = handshake_version_5;
        concl.packet.request = HandshakeRequest::conclusion;
        concl.packet.syn_cookie = ind_resp.message.packet.syn_cookie;
        concl.packet.encryption_field = 2U; // AES-128
        concl.packet.extension_field = handshake_extension_flag_handshake
            | handshake_extension_flag_key_material
            | handshake_extension_flag_config;
        concl.has_handshake_extension = true;
        concl.extension_type = HandshakeExtensionType::handshake_request;
        concl.extension_parameters.srt_version = SRT_VERSION_VALUE;
        concl.extension_parameters.flags =
            static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send)
            | static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive)
            | static_cast<std::uint32_t>(HandshakeExtensionFlag::crypt)
            | static_cast<std::uint32_t>(
                HandshakeExtensionFlag::too_late_packet_drop)
            | static_cast<std::uint32_t>(HandshakeExtensionFlag::periodic_nak)
            | static_cast<std::uint32_t>(
                HandshakeExtensionFlag::retransmit_flag);
        concl.has_key_material_extension = true;
        concl.key_material_extension_type =
            HandshakeExtensionType::key_material_request;
        concl.key_material.size = kmreq_view.size();
        std::copy(kmreq_view.begin(), kmreq_view.end(),
            concl.key_material.bytes.begin());
        concl.has_session_authentication = true;
        concl.session_authentication.version = session_authentication_version;
        concl.session_authentication.caller_nonce.fill(
            std::byte {static_cast<unsigned char>(0x21U + i)});

        const auto enc_concl = encode_handshake_datagram(
            concl, PacketTimestamp {200U + i}, 0U, wire);
        REQUIRE(enc_concl);
        channel->inject_setup_datagram_for_testing(
            std::span {wire}.first(enc_concl.bytes_written), attacker);
        std::vector<std::byte> concl_resp_bytes;
        REQUIRE(wait_for_reply(attacker, cursor, concl_resp_bytes));
    }

    REQUIRE_EQ(
        ListenerRuntimeTestAccess::active_setup_count(*listener_runtime), 4U);
    REQUIRE_EQ(
        ListenerRuntimeTestAccess::accept_reserved(*listener_runtime), 0U);
    REQUIRE(!ListenerRuntimeTestAccess::admission_paused(*listener_runtime));

    // A legitimate caller must connect and complete well before the 3 s timeout
    // of the stalled setups.
    Socket caller;
    configure(caller.id, true, 1);
    REQUIRE_EQ(set(caller.id, SRTO_CONNTIMEO, std::int32_t {1'500}), 0);
    const auto started = Clock::now();
    REQUIRE_EQ(
        srt_connect(caller.id, reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr)),
        0);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        Clock::now() - started);
    REQUIRE(elapsed < 1'500ms);
    const SRTSOCKET child = srt_accept(listener.id, nullptr, nullptr);
    REQUIRE(child != SRT_INVALID_SOCK);
    expect_runtime_auth(caller.id, true);
    expect_runtime_auth(child, true);
    exchange(caller.id, child);
    REQUIRE_EQ(srt_close(child), 0);
}
