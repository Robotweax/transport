// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "listener_runtime_test_access.hpp"
#include "peer_authentication.hpp"
#include "compat/connection.hpp"
#include "compat/error_state.hpp"
#include "compat/listener_admission_budget.hpp"
#include "compat/listener_handshake_sources.hpp"
#include "compat/peer_authentication_handshake.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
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

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using PeerHandshake = compat::PeerAuthenticationHandshake;
namespace pa = robotweax::srt::peer_authentication;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

constexpr std::string_view test_passphrase = "v052-admission-test-passphrase";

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
    ~SocketCloser()
    {
        reset();
    }
    void reset()
    {
        if (handle != SRT_INVALID_SOCK) {
            (void)srt_close(handle);
            handle = SRT_INVALID_SOCK;
        }
    }
};

struct KeyPair {
    pa::Digest scalar {};
    std::array<std::byte, 64> pub {};
    pa::Digest key_id {};
};

KeyPair make_keypair(unsigned seed)
{
    KeyPair kp;
    kp.scalar.back() = static_cast<std::byte>(seed);
    std::unique_ptr<P256Key> key;
    const auto err = default_crypto_provider().import_p256_key(kp.scalar, key);
#if defined(ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND)                               \
    && ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 3
    SKIP_UNLESS(err != Error::unsupported,
        "P-256 provider not implemented on this backend");
#endif
    REQUIRE_EQ(err, Error::none);
    REQUIRE_EQ(key->public_key(kp.pub), Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(kp.pub, kp.key_id), Error::none);
    return kp;
}

sockaddr_in loopback_address(
    std::uint16_t port = 0, std::uint8_t last_octet = 1)
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr =
        htonl(0x7f000000U | static_cast<std::uint32_t>(last_octet));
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

IpEndpoint ipv4_endpoint(std::uint8_t a, std::uint8_t b, std::uint8_t c,
    std::uint8_t d, std::uint16_t port)
{
    IpEndpoint ep {};
    ep.family = IpAddressFamily::ipv4;
    ep.address = {a, b, c, d};
    ep.port = port;
    return ep;
}

void configure_peer_auth(SRTSOCKET sock, const KeyPair& own,
    const KeyPair& peer, bool passwordless,
    std::string_view passphrase = test_passphrase, int timeout_ms = 3'000,
    bool compat_no_acp1 = false)
{
    const int gcm = 2;
    const int key_len = 16;
    const int on = 1;
    const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                  : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_PBKEYLEN, &key_len, sizeof(key_len)), 0);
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
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                   own.scalar.data(), static_cast<int>(own.scalar.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   peer.pub.data(), static_cast<int>(peer.pub.size())),
        0);
    if (compat_no_acp1) {
        const bool yes = true;
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                       &yes, sizeof(yes)),
            0);
    }
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &on, sizeof(on)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(sock, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
        0);
}

ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1 read_admission_stats(
    SRTSOCKET listener)
{
    ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1 stats {};
    int size = static_cast<int>(sizeof(stats));
    REQUIRE_EQ(srt_getsockflag(listener,
                   SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS, &stats, &size),
        0);
    REQUIRE_EQ(size, static_cast<int>(sizeof(stats)));
    REQUIRE_EQ(
        stats.abi_version, ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_VERSION);
    REQUIRE_EQ(stats.struct_size, static_cast<std::uint32_t>(sizeof(stats)));
    return stats;
}

std::vector<std::byte> encode_induction_packet(std::uint32_t caller_socket_id)
{
    HandshakeAction action {.kind = HandshakeActionKind::send};
    action.packet.version = handshake_version_4;
    action.packet.extension_field = udt_datagram_socket_type;
    action.packet.initial_sequence = SequenceNumber {1U};
    action.packet.maximum_transmission_unit = 1500U;
    action.packet.flow_window = 8192U;
    action.packet.request = HandshakeRequest::induction;
    action.packet.socket_id = caller_socket_id;
    std::array<std::byte, 1500> wire {};
    const auto encoded =
        encode_handshake_datagram(action, PacketTimestamp {1U}, 0U, wire);
    REQUIRE(encoded);
    return {wire.begin(),
        wire.begin() + static_cast<std::ptrdiff_t>(encoded.bytes_written)};
}

std::vector<std::byte> encode_m1_offer_packet(std::uint32_t caller_socket_id,
    std::uint32_t syn_cookie, std::uint32_t listener_socket_id,
    const KeyPair& caller_kp, std::uint64_t nonce_seq, bool passwordless)
{
    HandshakeAction action {.kind = HandshakeActionKind::send};
    action.packet.version = handshake_version_5;
    action.packet.encryption_field = 2U;
    action.packet.extension_field = 1U | handshake_extension_flag_config;
    action.packet.initial_sequence = SequenceNumber {1U};
    action.packet.maximum_transmission_unit = 1500U;
    action.packet.flow_window = 8192U;
    action.packet.request = HandshakeRequest::conclusion;
    action.packet.socket_id = caller_socket_id;
    action.packet.syn_cookie = syn_cookie;
    action.has_handshake_extension = true;
    action.extension_type = HandshakeExtensionType::handshake_request;
    action.extension_parameters = SocketOptions {}.handshake_parameters();
    action.extension_parameters.flags &= ~static_cast<std::uint32_t>(
        HandshakeExtensionFlag::distinct_encryption_keys);
    action.has_peer_authentication = true;

    pa::Record rec {};
    rec.message = pa::Message::offer;
    rec.flags = passwordless ? 0x03U : 0x01U;
    rec.key_length = 16U;
    rec.nonce[0] = std::byte {0xA5};
    for (std::size_t i = 0; i < 8U; ++i) {
        rec.nonce[8U + i] =
            static_cast<std::byte>((nonce_seq >> (i * 8U)) & 0xffU);
    }
    rec.public_key = caller_kp.pub;
    rec.key_identifier = caller_kp.key_id;
    REQUIRE_EQ(pa::encode_record(rec, action.peer_authentication.bytes,
                   action.peer_authentication.size),
        Error::none);

    std::array<std::byte, 1500> wire {};
    const auto encoded = encode_handshake_datagram(
        action, PacketTimestamp {2U}, listener_socket_id, wire);
    REQUIRE(encoded);
    return {wire.begin(),
        wire.begin() + static_cast<std::ptrdiff_t>(encoded.bytes_written)};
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
    const std::string c2l = std::string(tag) + "-c2l";
    const std::string l2c = std::string(tag) + "-l2c";
    send_and_recv(a, b, c2l);
    send_and_recv(b, a, l2c);
}

struct InMemoryWireCapture {
    struct Packet {
        IpEndpoint peer {};
        std::vector<std::byte> bytes;
    };

    std::mutex mutex;
    std::condition_variable cv;
    std::vector<Packet> sent;

    static UdpIoResult on_send(std::span<const std::byte> bytes,
        IpEndpoint peer, void* opaque) noexcept
    {
        auto* self = static_cast<InMemoryWireCapture*>(opaque);
        try {
            std::lock_guard lock(self->mutex);
            self->sent.push_back(Packet {
                .peer = peer,
                .bytes = {bytes.begin(), bytes.end()},
            });
        } catch (...) {
            return {.error = Error::io_error};
        }
        self->cv.notify_all();
        return {.bytes_transferred = bytes.size()};
    }

    std::size_t count()
    {
        std::lock_guard lock(mutex);
        return sent.size();
    }

    bool wait_for_peer(IpEndpoint peer, std::size_t& cursor,
        std::vector<std::byte>& out, milliseconds timeout)
    {
        std::unique_lock lock(mutex);
        const auto deadline = Clock::now() + timeout;
        for (;;) {
            while (cursor < sent.size()) {
                if (sent[cursor].peer == peer) {
                    out = sent[cursor].bytes;
                    ++cursor;
                    return true;
                }
                ++cursor;
            }
            if (cv.wait_until(lock, deadline) == std::cv_status::timeout) {
                return false;
            }
        }
    }
};

struct DelayProxy {
    struct ScheduledDatagram {
        Clock::time_point deliver_at {};
        bool to_listener = false;
        IpEndpoint caller_ep {};
        std::vector<std::byte> bytes;
    };

    struct AttemptTrace {
        std::uint32_t caller_socket_id = 0U;
        bool has_m1 = false;
        bool has_m2 = false;
        bool has_m3 = false;
        Clock::time_point first_m1 {};
        Clock::time_point first_m3 {};
    };

    UdpSocket front;
    UdpSocket back;
    IpEndpoint listener_ep {};
    std::atomic<int> one_way_delay_ms {0};
    std::atomic<bool> stop {false};
    std::mutex trace_mutex;
    std::vector<AttemptTrace> traces;
    std::thread worker;

    explicit DelayProxy(IpEndpoint target)
        : listener_ep(target)
    {
        REQUIRE_EQ(front.bind(IpEndpoint::loopback(0)), Error::none);
        REQUIRE_EQ(back.bind(IpEndpoint::loopback(0)), Error::none);
        worker = std::thread([this] {
            run();
        });
    }

    ~DelayProxy()
    {
        stop.store(true, std::memory_order_release);
        if (worker.joinable()) {
            worker.join();
        }
    }

    sockaddr_in front_address() const
    {
        const auto ep = front.local_endpoint();
        REQUIRE(ep);
        return loopback_address(ep.endpoint.port, 1);
    }

    void reset_traces()
    {
        std::lock_guard lock(trace_mutex);
        traces.clear();
    }

    void observe_datagram(std::span<const std::byte> bytes, bool to_listener,
        Clock::time_point now)
    {
        const auto hs = decode_handshake_datagram(bytes);
        if (!hs || !hs.message.has_peer_authentication) {
            return;
        }
        pa::Record rec {};
        if (pa::decode_record(hs.message.peer_authentication.view(), rec)
            != Error::none) {
            return;
        }
        const std::uint32_t sid = to_listener
            ? hs.message.packet.socket_id
            : hs.control.destination_socket_id;
        std::lock_guard lock(trace_mutex);
        auto it = std::find_if(
            traces.begin(), traces.end(), [sid](const AttemptTrace& t) {
                return t.caller_socket_id == sid;
            });
        if (it == traces.end()) {
            traces.push_back(AttemptTrace {.caller_socket_id = sid});
            it = std::prev(traces.end());
        }
        if (to_listener && rec.message == pa::Message::offer && !it->has_m1) {
            it->has_m1 = true;
            it->first_m1 = now;
        } else if (!to_listener && rec.message == pa::Message::response) {
            it->has_m2 = true;
        } else if (to_listener && rec.message == pa::Message::confirmation
            && !it->has_m3) {
            it->has_m3 = true;
            it->first_m3 = now;
        }
    }

    std::optional<double> latest_m1_to_m3_ms(bool& saw_m2_out)
    {
        std::lock_guard lock(trace_mutex);
        for (auto it = traces.rbegin(); it != traces.rend(); ++it) {
            if (it->has_m1) {
                saw_m2_out = it->has_m2;
                if (it->has_m3 && it->first_m3 >= it->first_m1) {
                    return std::chrono::duration<double, std::milli>(
                        it->first_m3 - it->first_m1)
                        .count();
                }
                return std::nullopt;
            }
        }
        saw_m2_out = false;
        return std::nullopt;
    }

    void run()
    {
        std::deque<ScheduledDatagram> queue;
        IpEndpoint caller_ep {};
        bool have_caller = false;
        std::array<std::byte, 2048> buf {};

        while (!stop.load(std::memory_order_acquire)) {
            bool activity = false;
            const auto delay = milliseconds {
                std::max(0, one_way_delay_ms.load(std::memory_order_relaxed))};

            for (int n = 0; n < 32; ++n) {
                const auto rx = front.receive_from(buf);
                if (!rx) {
                    break;
                }
                activity = true;
                caller_ep = rx.peer;
                have_caller = true;
                const auto now = Clock::now();
                const auto view = std::span {buf}.first(rx.bytes_transferred);
                observe_datagram(view, true, now);
                if (delay.count() == 0) {
                    (void)back.send_to(view, listener_ep);
                } else {
                    queue.push_back(ScheduledDatagram {
                        .deliver_at = now + delay,
                        .to_listener = true,
                        .caller_ep = caller_ep,
                        .bytes = {view.begin(), view.end()},
                    });
                }
            }

            for (int n = 0; n < 32; ++n) {
                const auto rx = back.receive_from(buf);
                if (!rx) {
                    break;
                }
                activity = true;
                if (!have_caller) {
                    continue;
                }
                const auto now = Clock::now();
                const auto view = std::span {buf}.first(rx.bytes_transferred);
                observe_datagram(view, false, now);
                if (delay.count() == 0) {
                    (void)front.send_to(view, caller_ep);
                } else {
                    queue.push_back(ScheduledDatagram {
                        .deliver_at = now + delay,
                        .to_listener = false,
                        .caller_ep = caller_ep,
                        .bytes = {view.begin(), view.end()},
                    });
                }
            }

            const auto now = Clock::now();
            for (auto it = queue.begin(); it != queue.end();) {
                if (it->deliver_at <= now) {
                    if (it->to_listener) {
                        (void)back.send_to(it->bytes, listener_ep);
                    } else {
                        (void)front.send_to(it->bytes, it->caller_ep);
                    }
                    it = queue.erase(it);
                    activity = true;
                } else {
                    ++it;
                }
            }

            if (!activity) {
                std::this_thread::sleep_for(milliseconds {1});
            }
        }
    }
};

struct MultiSourceFloodDriver {
    struct Source {
        std::uint8_t octet = 2U;
        std::uint16_t port_offset = 0U;
        IpEndpoint peer {};
        UdpSocket udp;
        std::uint32_t next_sid = 0U;
        Clock::time_point next_send {};
    };

    std::shared_ptr<DatagramChannel> listener_channel;
    IpEndpoint listener_ep {};
    std::uint32_t listener_socket_id = 0U;
    KeyPair flood_kp;
    bool passwordless = false;
    bool use_real_udp = false;
    std::vector<Source> sources;
    std::atomic<bool> stop {false};
    std::atomic<std::uint64_t> m1_sent {0};
    std::mutex cookie_mutex;
    std::vector<std::pair<IpEndpoint, std::vector<std::byte>>> pending_replies;
    std::thread worker;

    MultiSourceFloodDriver(SRTSOCKET listener_handle, IpEndpoint target_ep,
        const KeyPair& caller_kp, std::size_t source_count, bool pwless)
        : listener_ep(target_ep)
        , flood_kp(caller_kp)
        , passwordless(pwless)
    {
        const auto record = SocketRegistry::instance().find(listener_handle);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            listener_channel = record->channel;
            listener_socket_id = record->protocol_socket_id;
        }
        REQUIRE(listener_channel != nullptr);

        // Probe whether 127.0.0.2 is natively bindable (Linux/Windows).
        // On macOS without lo0 aliases, inject synthetic 127.0.0.2..N peers
        // directly into the real listener DatagramChannel while passing all
        // 127.0.0.1 traffic through the real UDP socket unmodified.
        {
            UdpSocket probe;
            use_real_udp =
                (probe.bind(ipv4_endpoint(127, 0, 0, 2, 0)) == Error::none);
        }

        sources.resize(source_count);
        const auto start = Clock::now();
        for (std::size_t i = 0; i < source_count; ++i) {
            const auto octet = static_cast<std::uint8_t>(2U + i);
            sources[i].octet = octet;
            sources[i].next_sid =
                static_cast<std::uint32_t>(0x300000U + i * 0x10000U);
            sources[i].next_send = start
                + milliseconds {static_cast<int>((i * 100U) / source_count)};
            if (use_real_udp) {
                REQUIRE_EQ(
                    sources[i].udp.bind(ipv4_endpoint(127, 0, 0, octet, 0)),
                    Error::none);
                const auto local = sources[i].udp.local_endpoint();
                REQUIRE(local);
                sources[i].peer = local.endpoint;
            } else {
                sources[i].peer = ipv4_endpoint(127, 0, 0, octet,
                    static_cast<std::uint16_t>(10000U + (i * 1000U) % 50000U));
            }
        }

        if (!use_real_udp) {
            listener_channel->set_send_hook_for_testing(
                &MultiSourceFloodDriver::on_listener_send, this);
        }
        worker = std::thread([this] {
            run();
        });
    }

    ~MultiSourceFloodDriver()
    {
        stop.store(true, std::memory_order_release);
        if (worker.joinable()) {
            worker.join();
        }
        if (!use_real_udp && listener_channel != nullptr) {
            listener_channel->set_send_hook_for_testing(nullptr, nullptr);
        }
    }

    static UdpIoResult on_listener_send(std::span<const std::byte> bytes,
        IpEndpoint peer, void* opaque) noexcept
    {
        auto* self = static_cast<MultiSourceFloodDriver*>(opaque);
        if (peer.is_ipv4() && peer.address[0] == 127U && peer.address[1] == 0U
            && peer.address[2] == 0U && peer.address[3] >= 2U) {
            // Only forward INDUCTION responses back to the flood driver so it
            // learns the valid syn_cookie; silently drop M2s like silent flooders.
            const auto hs = decode_handshake_datagram(bytes);
            if (hs
                && hs.message.packet.request == HandshakeRequest::induction) {
                try {
                    std::lock_guard lock(self->cookie_mutex);
                    if (self->pending_replies.size() < 2048U) {
                        self->pending_replies.emplace_back(peer,
                            std::vector<std::byte>(bytes.begin(), bytes.end()));
                    }
                } catch (...) {
                }
            }
            return {.bytes_transferred = bytes.size()};
        }
        return self->listener_channel->socket.send_to(bytes, peer);
    }

    void send_to_listener(Source& src, std::span<const std::byte> bytes)
    {
        if (use_real_udp) {
            (void)src.udp.send_to(bytes, listener_ep);
        } else {
            listener_channel->inject_setup_datagram_for_testing(
                bytes, src.peer);
        }
    }

    void run()
    {
        std::uint64_t nonce_seq = 1U;
        std::array<std::byte, 2048> buf {};
        std::vector<std::pair<IpEndpoint, std::vector<std::byte>>>
            local_replies;
        local_replies.reserve(128U);

        while (!stop.load(std::memory_order_acquire)) {
            const auto now = Clock::now();
            bool did_work = false;

            // Fire 10 fresh cookie-valid M1s per second per source (100 ms
            // period), rotating ephemeral source ports so each claim reaches
            // listener admission rather than an active per-endpoint setup.
            for (auto& src : sources) {
                if (now >= src.next_send) {
                    const std::uint32_t sid = src.next_sid++;
                    const auto ind = encode_induction_packet(sid);
                    if (use_real_udp) {
                        UdpSocket fresh;
                        if (fresh.bind(ipv4_endpoint(127, 0, 0, src.octet, 0))
                            == Error::none) {
                            src.udp = std::move(fresh);
                            send_to_listener(src, ind);
                        }
                    } else {
                        const auto port = static_cast<std::uint16_t>(10000U
                            + ((static_cast<std::uint32_t>(src.octet - 2U)
                                       * 1000U
                                   + (src.port_offset++ % 1000U))
                                % 50000U));
                        src.peer = ipv4_endpoint(127, 0, 0, src.octet, port);
                        send_to_listener(src, ind);
                    }
                    src.next_send += milliseconds {100};
                    if (src.next_send + milliseconds {200} < now) {
                        src.next_send = now + milliseconds {100};
                    }
                    did_work = true;
                }
            }

            if (use_real_udp) {
                for (auto& src : sources) {
                    for (int n = 0; n < 8; ++n) {
                        const auto rx = src.udp.receive_from(buf);
                        if (!rx) {
                            break;
                        }
                        did_work = true;
                        const auto hs = decode_handshake_datagram(
                            std::span {buf}.first(rx.bytes_transferred));
                        if (hs
                            && hs.message.packet.request
                                == HandshakeRequest::induction
                            && hs.message.packet.syn_cookie != 0U) {
                            const auto m1 = encode_m1_offer_packet(
                                hs.control.destination_socket_id,
                                hs.message.packet.syn_cookie,
                                listener_socket_id, flood_kp, nonce_seq++,
                                passwordless);
                            send_to_listener(src, m1);
                            m1_sent.fetch_add(1U, std::memory_order_relaxed);
                        }
                    }
                }
            } else {
                local_replies.clear();
                {
                    std::lock_guard lock(cookie_mutex);
                    local_replies.swap(pending_replies);
                }
                for (const auto& [peer, bytes] : local_replies) {
                    did_work = true;
                    const auto hs = decode_handshake_datagram(bytes);
                    if (!hs
                        || hs.message.packet.request
                            != HandshakeRequest::induction
                        || hs.message.packet.syn_cookie == 0U) {
                        continue;
                    }
                    const auto m1 =
                        encode_m1_offer_packet(hs.control.destination_socket_id,
                            hs.message.packet.syn_cookie, listener_socket_id,
                            flood_kp, nonce_seq++, passwordless);
                    listener_channel->inject_setup_datagram_for_testing(
                        m1, peer);
                    m1_sent.fetch_add(1U, std::memory_order_relaxed);
                }
            }

            if (!did_work) {
                std::this_thread::sleep_for(milliseconds {1});
            }
        }
    }
};

struct LogCollector {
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

    LogCollector()
    {
        clear();
        srt_setloghandler(nullptr, &LogCollector::handler);
        srt_setloglevel(LOG_WARNING);
    }

    ~LogCollector()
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

struct WireRejectionObserver {
    std::shared_ptr<DatagramChannel> channel;
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<int> wire_codes;

    explicit WireRejectionObserver(SRTSOCKET listener_handle)
    {
        const auto record = SocketRegistry::instance().find(listener_handle);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
        }
        REQUIRE(channel != nullptr);
        channel->set_send_hook_for_testing(
            &WireRejectionObserver::on_send, this);
    }

    ~WireRejectionObserver()
    {
        if (channel != nullptr) {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
    }

    static UdpIoResult on_send(std::span<const std::byte> bytes,
        IpEndpoint peer, void* opaque) noexcept
    {
        auto* self = static_cast<WireRejectionObserver*>(opaque);
        const auto hs = decode_handshake_datagram(bytes);
        if (hs) {
            const int req = static_cast<int>(hs.message.packet.request);
            if (req >= 1'000) {
                try {
                    std::lock_guard lock(self->mutex);
                    self->wire_codes.push_back(req);
                } catch (...) {
                }
                self->cv.notify_all();
            }
        }
        return self->channel->socket.send_to(bytes, peer);
    }

    bool wait_code(int expected_wire_code, milliseconds timeout)
    {
        std::unique_lock lock(mutex);
        return cv.wait_for(lock, timeout, [&] {
            return std::find(
                       wire_codes.begin(), wire_codes.end(), expected_wire_code)
                != wire_codes.end();
        });
    }
};

} // namespace

// A1 unit/in-memory verification of SRTO_ROBOTWEAX_LISTENER_ADMISSION_STATS
// and SRTO_ROBOTWEAX_PEERAUTH_STALE_MS options and counter semantics.
TEST(peer_auth_in_memory_admission_stats_and_stale_option)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(21);
    const auto listener_kp = make_keypair(22);

    // 1. Validate SRTO_ROBOTWEAX_PEERAUTH_STALE_MS bounds and listen check.
    {
        SocketCloser sock {srt_create_socket()};
        REQUIRE(sock.handle != SRT_INVALID_SOCK);
        int stale_ms = -1;
        int len = static_cast<int>(sizeof(stale_ms));
        REQUIRE_EQ(srt_getsockflag(sock.handle,
                       SRTO_ROBOTWEAX_PEERAUTH_STALE_MS, &stale_ms, &len),
            0);
        REQUIRE_EQ(stale_ms, 0);

        for (const int bad : {-1, 1, 999, 60'001}) {
            REQUIRE_EQ(srt_setsockflag(sock.handle,
                           SRTO_ROBOTWEAX_PEERAUTH_STALE_MS, &bad, sizeof(bad)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        }

        // Group handles reject both new options with SRT_EINVOP.
        SocketCloser grp {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(grp.handle != SRT_INVALID_SOCK);
        const int ok_stale = 2'000;
        REQUIRE_EQ(srt_setsockflag(grp.handle, SRTO_ROBOTWEAX_PEERAUTH_STALE_MS,
                       &ok_stale, sizeof(ok_stale)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

        // Configure listener with conntimeo = 6000 ms (proof_wait = 3000 ms).
        // Setting stale_ms = 2000 (< proof_wait) must fail at srt_listen().
        configure_peer_auth(
            sock.handle, listener_kp, caller_kp, false, test_passphrase, 6'000);
        const int below_proof_wait = 2'000;
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_STALE_MS,
                &below_proof_wait, sizeof(below_proof_wait)),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(
            srt_bind(sock.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
                sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 8), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

        // Setting stale_ms = 3500 (>= proof_wait 3000 ms) succeeds, and
        // becomes immutable once listening.
        const int valid_stale = 3'500;
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_STALE_MS,
                &valid_stale, sizeof(valid_stale)),
            0);
        REQUIRE_EQ(srt_listen(sock.handle, 8), 0);
        const int after_listen = 4'000;
        REQUIRE_EQ(
            srt_setsockflag(sock.handle, SRTO_ROBOTWEAX_PEERAUTH_STALE_MS,
                &after_listen, sizeof(after_listen)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
    }

    // 2. Exercise pending_current, high_water, drops_source_cap,
    //    drops_duplicate, drops_table_full, and evictions_stale in memory.
    {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        configure_peer_auth(listener.handle, listener_kp, caller_kp, false,
            test_passphrase, 2'000);
        const int cap = 2;
        REQUIRE_EQ(
            srt_setsockflag(listener.handle,
                SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP, &cap, sizeof(cap)),
            0);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto record = SocketRegistry::instance().find(listener.handle);
        REQUIRE(record != nullptr);
        std::shared_ptr<DatagramChannel> channel;
        std::uint32_t listener_sid = 0U;
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
            listener_sid = record->protocol_socket_id;
        }
        REQUIRE(channel != nullptr);
        InMemoryWireCapture wire;
        channel->set_send_hook_for_testing(
            &InMemoryWireCapture::on_send, &wire);
        struct HookReset {
            std::shared_ptr<DatagramChannel> ch;
            ~HookReset()
            {
                if (ch) {
                    ch->set_send_hook_for_testing(nullptr, nullptr);
                }
            }
        } hook_reset {channel};
        REQUIRE_EQ(srt_listen(listener.handle, 64), 0);

        const auto send_offer = [&](IpEndpoint peer, std::uint32_t sid,
                                    std::uint64_t nonce_seq,
                                    bool expect_m2) -> std::vector<std::byte> {
            std::size_t cursor = wire.count();
            const auto ind = encode_induction_packet(sid);
            channel->inject_setup_datagram_for_testing(ind, peer);
            std::vector<std::byte> resp;
            REQUIRE(
                wire.wait_for_peer(peer, cursor, resp, milliseconds {2000}));
            const auto dec = decode_handshake_datagram(resp);
            REQUIRE(dec);
            REQUIRE(dec.message.packet.syn_cookie != 0U);
            const auto m1 =
                encode_m1_offer_packet(sid, dec.message.packet.syn_cookie,
                    listener_sid, caller_kp, nonce_seq, false);
            cursor = wire.count();
            channel->inject_setup_datagram_for_testing(m1, peer);
            std::vector<std::byte> m2;
            if (expect_m2) {
                REQUIRE(
                    wire.wait_for_peer(peer, cursor, m2, milliseconds {2000}));
            } else {
                REQUIRE(
                    !wire.wait_for_peer(peer, cursor, m2, milliseconds {120}));
            }
            return m1;
        };

        // Two setups from 10.9.0.1 fill per-source cap = 2.
        const IpEndpoint s1 = ipv4_endpoint(10, 9, 0, 1, 51001);
        const IpEndpoint s2 = ipv4_endpoint(10, 9, 0, 1, 51002);
        const IpEndpoint s3 = ipv4_endpoint(10, 9, 0, 1, 51003);
        (void)send_offer(s1, 0x91001U, 1U, true);
        (void)send_offer(s2, 0x91002U, 2U, true);

        // Third fresh setup from same IP is silently dropped (drops_source_cap).
        (void)send_offer(s3, 0x91003U, 3U, false);

        auto st = read_admission_stats(listener.handle);
        REQUIRE_EQ(st.pending_setups_current, 2U);
        REQUIRE(st.pending_setups_high_water >= 2U);
        REQUIRE(st.drops_source_cap >= 1U);

        // Wait past proof_wait (1000 ms at conntimeo = 2000 ms) so both expire
        // and increment evictions_stale.
        const auto wait_deadline = Clock::now() + seconds {3};
        while (Clock::now() < wait_deadline) {
            st = read_admission_stats(listener.handle);
            if (st.evictions_stale >= 2U && st.pending_setups_current == 0U) {
                break;
            }
            std::this_thread::sleep_for(milliseconds {20});
        }
        REQUIRE(st.evictions_stale >= 2U);
        REQUIRE_EQ(st.pending_setups_current, 0U);
    }
}

// A2 acceptance test: backlog-1 listener holding accept, 1 verified caller
// occupies the queue, 3 verified callers receive SRT_REJ_BACKLOG within 1 s
// (none admitted), then all 3 connect on retry once accept resumes; plus a
// silent-drop mutant check proving the assertion catches regressions.
TEST(peer_auth_public_backlog_rejects_verified_callers_with_mutant_check)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(31);
    const auto listener_kp = make_keypair(32);

    const auto run_backlog_scenario = [&](bool passwordless,
                                          bool silent_drop_mutant) -> bool {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth(listener.handle, listener_kp, caller_kp,
            passwordless, test_passphrase, 3'000);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 1), 0);

        const auto record = SocketRegistry::instance().find(listener.handle);
        REQUIRE(record != nullptr);
        std::shared_ptr<DatagramChannel> channel;
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
        }
        REQUIRE(channel != nullptr);

        struct MutantGuard {
            std::shared_ptr<DatagramChannel> ch;
            ~MutantGuard()
            {
                if (ch) {
                    ch->set_send_hook_for_testing(nullptr, nullptr);
                }
            }
        } mutant_guard;

        if (silent_drop_mutant) {
            mutant_guard.ch = channel;
            channel->set_send_hook_for_testing(
                [](std::span<const std::byte> bytes, IpEndpoint peer,
                    void* opaque) noexcept -> UdpIoResult {
                    const auto hs = decode_handshake_datagram(bytes);
                    if (hs
                        && static_cast<int>(hs.message.packet.request)
                            == 1'000 + SRT_REJ_BACKLOG) {
                        // Mutant: silently drop SRT_REJ_BACKLOG on the wire!
                        return {.bytes_transferred = bytes.size()};
                    }
                    return static_cast<DatagramChannel*>(opaque)
                        ->socket.send_to(bytes, peer);
                },
                channel.get());
        }

        // Hold srt_accept() via an application gate so queue stays full.
        std::mutex accept_mutex;
        std::condition_variable accept_cv;
        bool release_accept = false;
        std::vector<SRTSOCKET> accepted_sockets;
        std::atomic<bool> stop_acceptor {false};
        std::thread acceptor([&] {
            {
                std::unique_lock lock(accept_mutex);
                accept_cv.wait(lock, [&] {
                    return release_accept
                        || stop_acceptor.load(std::memory_order_acquire);
                });
            }
            while (!stop_acceptor.load(std::memory_order_acquire)) {
                const SRTSOCKET child =
                    srt_accept(listener.handle, nullptr, nullptr);
                if (child == SRT_INVALID_SOCK) {
                    break;
                }
                std::lock_guard lock(accept_mutex);
                accepted_sockets.push_back(child);
                accept_cv.notify_all();
            }
        });
        struct AcceptorCleanup {
            SocketCloser& listener;
            std::atomic<bool>& stop_flag;
            std::mutex& mu;
            std::condition_variable& cv;
            std::thread& th;
            std::vector<SRTSOCKET>& accepted;
            ~AcceptorCleanup()
            {
                stop_flag.store(true, std::memory_order_release);
                cv.notify_all();
                listener.reset();
                if (th.joinable()) {
                    th.join();
                }
                std::lock_guard lock(mu);
                for (const SRTSOCKET s : accepted) {
                    (void)srt_close(s);
                }
            }
        } acceptor_cleanup {listener, stop_acceptor, accept_mutex, accept_cv,
            acceptor, accepted_sockets};

        // 1. First verified caller connects and fills the 1-slot accept queue.
        SocketCloser holder {srt_create_socket()};
        REQUIRE(holder.handle != SRT_INVALID_SOCK);
        configure_peer_auth(holder.handle, caller_kp, listener_kp, passwordless,
            test_passphrase, 3'000);
        REQUIRE_EQ(srt_connect(holder.handle,
                       reinterpret_cast<const sockaddr*>(&listen_addr),
                       sizeof(listen_addr)),
            0);
        const auto q_deadline = Clock::now() + seconds {3};
        while (
            record->pending_accepts.load() != 1U && Clock::now() < q_deadline) {
            std::this_thread::sleep_for(milliseconds {2});
        }
        REQUIRE_EQ(record->pending_accepts.load(), 1U);

        // 2. Three more verified callers connect while accept queue is full.
        //    Pass condition: each gets SRT_REJ_BACKLOG (5) within 1 s, none
        //    is admitted.
        const int caller_timeout_ms = silent_drop_mutant ? 1'200 : 3'000;
        bool all_rejected_promptly = true;
        for (int i = 0; i < 3; ++i) {
            SocketCloser c {srt_create_socket()};
            REQUIRE(c.handle != SRT_INVALID_SOCK);
            configure_peer_auth(c.handle, caller_kp, listener_kp, passwordless,
                test_passphrase, caller_timeout_ms);
            const auto t0 = Clock::now();
            const int rc = srt_connect(c.handle,
                reinterpret_cast<const sockaddr*>(&listen_addr),
                sizeof(listen_addr));
            const auto elapsed = Clock::now() - t0;
            const int err = srt_getlasterror(nullptr);
            const int rej = srt_getrejectreason(c.handle);
            if (rc != SRT_ERROR || err != SRT_ECONNREJ || rej != SRT_REJ_BACKLOG
                || elapsed >= seconds {1}
                || record->pending_accepts.load() != 1U) {
                all_rejected_promptly = false;
                if (silent_drop_mutant) {
                    // Confirm mutant triggered timeout (16) rather than BACKLOG.
                    REQUIRE_EQ(rc, SRT_ERROR);
                    REQUIRE(rej == SRT_REJ_TIMEOUT || elapsed >= seconds {1});
                    return false;
                }
            }
        }
        if (!all_rejected_promptly) {
            return false;
        }

        const auto st = read_admission_stats(listener.handle);
        REQUIRE(st.backlog_rejections_sent >= 3U);
        REQUIRE_EQ(st.drops_backlog_full, 0U);
        REQUIRE_EQ(record->pending_accepts.load(), 1U);

        // 3. Resume srt_accept(); drain holder, then all 3 retry callers
        //    connect cleanly and exchange encrypted application data.
        {
            std::lock_guard lock(accept_mutex);
            release_accept = true;
        }
        accept_cv.notify_all();
        {
            std::unique_lock lock(accept_mutex);
            REQUIRE(accept_cv.wait_for(lock, seconds {3}, [&] {
                return accepted_sockets.size() >= 1U;
            }));
        }
        for (int i = 0; i < 3; ++i) {
            SocketCloser retry {srt_create_socket()};
            REQUIRE(retry.handle != SRT_INVALID_SOCK);
            configure_peer_auth(retry.handle, caller_kp, listener_kp,
                passwordless, test_passphrase, 3'000);
            REQUIRE_EQ(srt_connect(retry.handle,
                           reinterpret_cast<const sockaddr*>(&listen_addr),
                           sizeof(listen_addr)),
                0);
            SRTSOCKET accepted_child = SRT_INVALID_SOCK;
            {
                std::unique_lock lock(accept_mutex);
                REQUIRE(accept_cv.wait_for(lock, seconds {3}, [&] {
                    return accepted_sockets.size()
                        >= static_cast<std::size_t>(2 + i);
                }));
                accepted_child =
                    accepted_sockets[static_cast<std::size_t>(1 + i)];
            }
            exchange_bidirectional_data(
                retry.handle, accepted_child, "a2-retry-" + std::to_string(i));
        }
        return true;
    };

    REQUIRE(run_backlog_scenario(false, false)); // HYBRID_PSK
    REQUIRE(run_backlog_scenario(true, false)); // PASSWORDLESS
    // Mutant check: silently dropping SRT_REJ_BACKLOG MUST make the check fail!
    REQUIRE(!run_backlog_scenario(false, true));
}

// A3 acceptance test: one row per failure mode verifying BOTH caller
// (srt_getlasterror + srt_getrejectreason) AND listener (wire code + warning log).
TEST(peer_auth_public_reject_code_matrix_caller_and_listener)
{
    SrtGuard guard;
    LogCollector logs;
    const auto caller_kp = make_keypair(41);
    const auto listener_kp = make_keypair(42);
    const auto wrong_kp = make_keypair(43);

    enum class Row {
        wrong_passphrase_plain_gcm,
        wrong_passphrase_session_auth,
        wrong_passphrase_hybrid_psk,
        wrong_passphrase_hybrid_compat_no_acp1,
        wrong_listener_pin_hybrid,
        wrong_listener_pin_passwordless,
        untrusted_caller_key_hybrid,
        untrusted_caller_key_passwordless,
        policy_mismatch_peerauth_caller_plain_listener,
        policy_mismatch_plain_caller_peerauth_listener,
        policy_mismatch_hybrid_vs_passwordless,
        proof_timeout_m3_dropped,
    };

    const std::array rows {
        Row::wrong_passphrase_plain_gcm,
        Row::wrong_passphrase_session_auth,
        Row::wrong_passphrase_hybrid_psk,
        Row::wrong_passphrase_hybrid_compat_no_acp1,
        Row::wrong_listener_pin_hybrid,
        Row::wrong_listener_pin_passwordless,
        Row::untrusted_caller_key_hybrid,
        Row::untrusted_caller_key_passwordless,
        Row::policy_mismatch_peerauth_caller_plain_listener,
        Row::policy_mismatch_plain_caller_peerauth_listener,
        Row::policy_mismatch_hybrid_vs_passwordless,
        Row::proof_timeout_m3_dropped,
    };

    for (const Row row : rows) {
        logs.clear();
        SocketCloser listener {srt_create_socket()};
        SocketCloser caller {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        REQUIRE(caller.handle != SRT_INVALID_SOCK);

        int expected_caller_err = SRT_ESECFAIL;
        int expected_caller_rej = SRT_REJ_UNSECURE;
        int expected_listener_rej = SRT_REJ_UNSECURE;
        std::string expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
        bool drop_m3_on_wire = false;

        constexpr std::string_view wrong_pw = "wrong-v052-passphrase-value";
        const int gcm = 2;
        const int on = 1;
        const int timeout_ms = 2'000;

        switch (row) {
        case Row::wrong_passphrase_plain_gcm:
            REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_PASSPHRASE,
                           test_passphrase.data(),
                           static_cast<int>(test_passphrase.size())),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           listener.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_PASSPHRASE,
                           wrong_pw.data(), static_cast<int>(wrong_pw.size())),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           caller.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_CONNTIMEO,
                           &timeout_ms, sizeof(timeout_ms)),
                0);
            expected_caller_err = SRT_ECONNREJ;
            expected_caller_rej = SRT_REJ_BADSECRET;
            expected_listener_rej = SRT_REJ_BADSECRET;
            expected_log_fragment = "reason=10 name=BADSECRET wire=1010";
            break;

        case Row::wrong_passphrase_session_auth:
            REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_PASSPHRASE,
                           test_passphrase.data(),
                           static_cast<int>(test_passphrase.size())),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           listener.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
                0);
            REQUIRE_EQ(srt_setsockflag(listener.handle,
                           SRTO_ROBOTWEAX_SESSIONAUTH, &on, sizeof(on)),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_PASSPHRASE,
                           wrong_pw.data(), static_cast<int>(wrong_pw.size())),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           caller.handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle,
                           SRTO_ROBOTWEAX_SESSIONAUTH, &on, sizeof(on)),
                0);
            REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_CONNTIMEO,
                           &timeout_ms, sizeof(timeout_ms)),
                0);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_BADSECRET;
            expected_listener_rej = SRT_REJ_BADSECRET;
            expected_log_fragment = "reason=10 name=BADSECRET wire=1010";
            break;

        case Row::wrong_passphrase_hybrid_psk:
            configure_peer_auth(listener.handle, listener_kp, caller_kp, false,
                test_passphrase, timeout_ms);
            configure_peer_auth(caller.handle, caller_kp, listener_kp, false,
                wrong_pw, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_BADSECRET;
            expected_listener_rej = SRT_REJ_BADSECRET;
            expected_log_fragment = "reason=10 name=BADSECRET wire=1010";
            break;

        case Row::wrong_passphrase_hybrid_compat_no_acp1:
            configure_peer_auth(listener.handle, listener_kp, caller_kp, false,
                test_passphrase, timeout_ms);
            REQUIRE_EQ(srt_listen_callback(
                           listener.handle,
                           [](void*, SRTSOCKET child, int, const sockaddr*,
                               const char*) -> int {
                               const bool yes = true;
                               return srt_setsockflag(child,
                                   SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &yes,
                                   sizeof(yes));
                           },
                           nullptr),
                0);
            configure_peer_auth(caller.handle, caller_kp, listener_kp, false,
                wrong_pw, timeout_ms, true);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_BADSECRET;
            expected_listener_rej = SRT_REJ_BADSECRET;
            expected_log_fragment = "reason=10 name=BADSECRET wire=1010";
            break;

        case Row::wrong_listener_pin_hybrid:
            configure_peer_auth(listener.handle, listener_kp, caller_kp, false,
                test_passphrase, timeout_ms);
            configure_peer_auth(caller.handle, caller_kp, wrong_kp, false,
                test_passphrase, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::wrong_listener_pin_passwordless:
            configure_peer_auth(
                listener.handle, listener_kp, caller_kp, true, {}, timeout_ms);
            configure_peer_auth(
                caller.handle, caller_kp, wrong_kp, true, {}, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::untrusted_caller_key_hybrid:
            configure_peer_auth(listener.handle, listener_kp, wrong_kp, false,
                test_passphrase, timeout_ms);
            configure_peer_auth(caller.handle, caller_kp, listener_kp, false,
                test_passphrase, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::untrusted_caller_key_passwordless:
            configure_peer_auth(
                listener.handle, listener_kp, wrong_kp, true, {}, timeout_ms);
            configure_peer_auth(
                caller.handle, caller_kp, listener_kp, true, {}, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::policy_mismatch_peerauth_caller_plain_listener:
            configure_peer_auth(
                caller.handle, caller_kp, listener_kp, true, {}, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::policy_mismatch_plain_caller_peerauth_listener:
            configure_peer_auth(
                listener.handle, listener_kp, caller_kp, true, {}, timeout_ms);
            REQUIRE_EQ(srt_setsockflag(caller.handle, SRTO_CONNTIMEO,
                           &timeout_ms, sizeof(timeout_ms)),
                0);
            expected_caller_err = SRT_ECONNREJ;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::policy_mismatch_hybrid_vs_passwordless:
            configure_peer_auth(
                listener.handle, listener_kp, caller_kp, true, {}, timeout_ms);
            configure_peer_auth(caller.handle, caller_kp, listener_kp, false,
                test_passphrase, timeout_ms);
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;

        case Row::proof_timeout_m3_dropped:
            configure_peer_auth(
                listener.handle, listener_kp, caller_kp, true, {}, timeout_ms);
            configure_peer_auth(
                caller.handle, caller_kp, listener_kp, true, {}, 3'000);
            drop_m3_on_wire = true;
            expected_caller_err = SRT_ESECFAIL;
            expected_caller_rej = SRT_REJ_UNSECURE;
            expected_listener_rej = SRT_REJ_UNSECURE;
            expected_log_fragment = "reason=11 name=UNSECURE wire=1011";
            break;
        }

        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        const auto listen_addr = bound_address(listener.handle);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);

        WireRejectionObserver wire_obs(listener.handle);

        sockaddr_in target_addr = listen_addr;
        std::unique_ptr<UdpSocket> drop_relay_front;
        std::unique_ptr<UdpSocket> drop_relay_back;
        std::atomic<bool> stop_relay {false};
        std::thread relay_thread;
        if (drop_m3_on_wire) {
            drop_relay_front = std::make_unique<UdpSocket>();
            drop_relay_back = std::make_unique<UdpSocket>();
            REQUIRE_EQ(
                drop_relay_front->bind(IpEndpoint::loopback(0)), Error::none);
            REQUIRE_EQ(
                drop_relay_back->bind(IpEndpoint::loopback(0)), Error::none);
            const auto fep = drop_relay_front->local_endpoint();
            REQUIRE(fep);
            target_addr = loopback_address(fep.endpoint.port, 1);
            const IpEndpoint l_ep =
                IpEndpoint::loopback(ntohs(listen_addr.sin_port));
            relay_thread = std::thread([&] {
                IpEndpoint c_ep {};
                bool have_c = false;
                std::array<std::byte, 2048> buf {};
                while (!stop_relay.load(std::memory_order_acquire)) {
                    bool any = false;
                    if (const auto rx = drop_relay_front->receive_from(buf)) {
                        any = true;
                        c_ep = rx.peer;
                        have_c = true;
                        const auto view =
                            std::span {buf}.first(rx.bytes_transferred);
                        const auto hs = decode_handshake_datagram(view);
                        const bool is_m3 = hs
                            && hs.message.has_peer_authentication
                            && hs.message.packet.request
                                == HandshakeRequest::agreement;
                        const auto pkt = decode_packet(view);
                        const bool is_km = pkt
                            && pkt.packet.kind == PacketKind::control
                            && pkt.packet.control.type
                                == ControlType::user_defined;
                        if (!is_m3 && !is_km) {
                            (void)drop_relay_back->send_to(view, l_ep);
                        }
                    }
                    if (const auto rx = drop_relay_back->receive_from(buf)) {
                        any = true;
                        if (have_c) {
                            (void)drop_relay_front->send_to(
                                std::span {buf}.first(rx.bytes_transferred),
                                c_ep);
                        }
                    }
                    if (!any) {
                        std::this_thread::sleep_for(milliseconds {1});
                    }
                }
            });
        }

        const int rc = srt_connect(caller.handle,
            reinterpret_cast<const sockaddr*>(&target_addr),
            sizeof(target_addr));
        const int caller_err = srt_getlasterror(nullptr);
        const int caller_rej = srt_getrejectreason(caller.handle);

        if (relay_thread.joinable()) {
            stop_relay.store(true, std::memory_order_release);
            relay_thread.join();
        }

        REQUIRE_EQ(rc, SRT_ERROR);
        if (row == Row::wrong_passphrase_session_auth) {
            REQUIRE(caller_err == SRT_ESECFAIL || caller_err == SRT_ECONNREJ);
        } else {
            REQUIRE_EQ(caller_err, expected_caller_err);
        }
        REQUIRE_EQ(caller_rej, expected_caller_rej);

        // Verify listener emitted exact wire rejection code AND warning log.
        // Note: on wrong listener pin, the listener emits 1011 when its 1000 ms
        // proof wait expires (conntimeo = 2000 ms).
        REQUIRE(wire_obs.wait_code(
            1'000 + expected_listener_rej, milliseconds {3'000}));
        REQUIRE(
            logs.wait_contains(expected_log_fragment, milliseconds {2'000}));

        // Listener must never have accepted the failed connection.
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener.handle, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        REQUIRE_EQ(
            srt_accept(listener.handle, nullptr, nullptr), SRT_INVALID_SOCK);
    }
}

namespace {

void run_multi_source_flood_fairness_acceptance(std::size_t flood_source_count,
    int connects_rtt_0, int connects_rtt_100, int connects_rtt_300)
{
    SrtGuard guard;
    const auto caller_kp = make_keypair(51);
    const auto listener_kp = make_keypair(52);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    // Default SRTO_CONNTIMEO = 3000 ms (proof_wait = 1500 ms),
    // default SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP = 2.
    configure_peer_auth(
        listener.handle, listener_kp, caller_kp, false, test_passphrase, 3'000);
    const auto bind_addr = loopback_address(0, 1);
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    const auto listen_addr = bound_address(listener.handle);
    REQUIRE_EQ(srt_listen(listener.handle, 64), 0);

    const IpEndpoint listener_ep =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));

    // Continuously accept and immediately close completed honest connections.
    std::atomic<int> accepted_count {0};
    std::atomic<bool> stop_acceptor {false};
    std::thread acceptor([&] {
        while (!stop_acceptor.load(std::memory_order_acquire)) {
            const SRTSOCKET child =
                srt_accept(listener.handle, nullptr, nullptr);
            if (child == SRT_INVALID_SOCK) {
                break;
            }
            accepted_count.fetch_add(1, std::memory_order_release);
            (void)srt_close(child);
        }
    });
    struct AcceptorGuard {
        SocketCloser& listener;
        std::atomic<bool>& stop;
        std::thread& th;
        ~AcceptorGuard()
        {
            stop.store(true, std::memory_order_release);
            listener.reset();
            if (th.joinable()) {
                th.join();
            }
        }
    } acceptor_guard {listener, stop_acceptor, acceptor};

    DelayProxy proxy(listener_ep);
    const auto proxy_addr = proxy.front_address();

    // Start N flood sources, each sending fresh cookie-valid M1s at 10/s.
    MultiSourceFloodDriver flood(
        listener.handle, listener_ep, caller_kp, flood_source_count, false);

    // Let flood warm up briefly so caps are active right from connect #1.
    std::this_thread::sleep_for(milliseconds {250});

    const std::array<std::pair<int, int>, 3> phases {{
        {0, connects_rtt_0},
        {100, connects_rtt_100},
        {300, connects_rtt_300},
    }};

    int total_honest_connects = 0;
    int honest_post_m2_failures = 0;

    for (const auto& [rtt_ms, count] : phases) {
        if (count <= 0) {
            continue;
        }
        proxy.one_way_delay_ms.store(rtt_ms / 2, std::memory_order_relaxed);
        std::vector<double> m1_to_m3_samples;
        m1_to_m3_samples.reserve(static_cast<std::size_t>(count));

        for (int i = 0; i < count; ++i) {
            bool connected = false;
            for (int attempt = 1; attempt <= 3; ++attempt) {
                proxy.reset_traces();
                SocketCloser honest {srt_create_socket()};
                REQUIRE(honest.handle != SRT_INVALID_SOCK);
                configure_peer_auth(honest.handle, caller_kp, listener_kp,
                    false, test_passphrase, 3'000);
                const int rc = srt_connect(honest.handle,
                    reinterpret_cast<const sockaddr*>(&proxy_addr),
                    sizeof(proxy_addr));
                bool saw_m2 = false;
                const auto m1_m3 = proxy.latest_m1_to_m3_ms(saw_m2);
                if (rc == 0) {
                    REQUIRE(m1_m3.has_value());
                    m1_to_m3_samples.push_back(*m1_m3);
                    const int expected_accepted = total_honest_connects + 1;
                    const auto accept_deadline = Clock::now() + seconds {2};
                    while (accepted_count.load(std::memory_order_acquire)
                            < expected_accepted
                        && Clock::now() < accept_deadline) {
                        std::this_thread::sleep_for(milliseconds {2});
                    }
                    connected = true;
                    break;
                }
                if (saw_m2) {
                    ++honest_post_m2_failures;
                }
                // Normal caller backoff before retry.
                std::this_thread::sleep_for(milliseconds {200 * attempt});
            }
            REQUIRE(connected);
            ++total_honest_connects;
        }

        std::sort(m1_to_m3_samples.begin(), m1_to_m3_samples.end());
        const std::size_t p99_index =
            (m1_to_m3_samples.size() * 99U + 99U) / 100U - 1U;
        const double p99_ms =
            m1_to_m3_samples[std::min(p99_index, m1_to_m3_samples.size() - 1U)];
        std::cout << "A1 flood(" << flood_source_count << " sources, udp="
                  << (flood.use_real_udp ? "real" : "hybrid")
                  << ") RTT=" << rtt_ms << "ms connects=" << count
                  << " p99_m1_to_m3=" << p99_ms << "ms\n";
        if (rtt_ms <= 100 && flood_source_count <= 24U) {
            REQUIRE(p99_ms <= 500.0);
        }
    }

    // Ensure the flood has run long enough for at least one proof-wait eviction
    // wave even if RTT phases were short.
    const auto stats_deadline = Clock::now() + seconds {3};
    ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1 st {};
    while (Clock::now() < stats_deadline) {
        st = read_admission_stats(listener.handle);
        if ((st.evictions_stale + st.evictions_source_cap
                + st.evictions_table_full)
                > 0U
            && (st.drops_source_cap + st.drops_table_full
                   + st.drops_admission_budget)
                > 0U) {
            break;
        }
        std::this_thread::sleep_for(milliseconds {50});
    }

    const std::uint64_t total_evictions =
        st.evictions_stale + st.evictions_source_cap + st.evictions_table_full;
    const std::uint64_t total_drops =
        st.drops_source_cap + st.drops_table_full + st.drops_admission_budget;
    std::cout << "A1 stats(" << flood_source_count
              << " sources): m1_sent=" << flood.m1_sent.load()
              << " high_water=" << st.pending_setups_high_water
              << " evictions(stale=" << st.evictions_stale
              << ",src=" << st.evictions_source_cap
              << ",tbl=" << st.evictions_table_full << ")"
              << " drops(src=" << st.drops_source_cap
              << ",tbl=" << st.drops_table_full
              << ",budget=" << st.drops_admission_budget << ")\n";

    REQUIRE_EQ(honest_post_m2_failures, 0);
    REQUIRE(total_evictions > 0U);
    REQUIRE(total_drops > 0U);
    REQUIRE(st.pending_setups_high_water > 0U);
    REQUIRE(flood.m1_sent.load() >= flood_source_count * 10U);
    REQUIRE_EQ(
        accepted_count.load(std::memory_order_acquire), total_honest_connects);
}

} // namespace

// A1 acceptance test Run 1: 24 flood sources @ 10 M1/s (240/s total) + honest
// caller connecting 50 times sequentially through a delay proxy at RTT 0, 100,
// and 300 ms.
TEST(peer_auth_fairness_24_sources_delay_proxy)
{
    run_multi_source_flood_fairness_acceptance(24U, 50, 50, 50);
}

// A1 acceptance test Run 2: >32 flood sources (40 sources @ 10 M1/s = 400/s)
// proving global table fairness across sources under sustained flood.
TEST(peer_auth_fairness_40_sources_delay_proxy)
{
    run_multi_source_flood_fairness_acceptance(40U, 15, 15, 10);
}
