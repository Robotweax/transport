// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "../examples/peer_session.hpp"
#include "peer_authentication_v2_handshake.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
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

using namespace robotweax::srt;
using namespace robotweax::srt::peer_authentication_v2;

namespace {

struct SrtSessionGuard {
    std::vector<SRTSOCKET> sockets;
    int epoll_id = -1;

    SrtSessionGuard()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }

    SRTSOCKET make_socket()
    {
        const SRTSOCKET s = srt_create_socket();
        REQUIRE(s != SRT_INVALID_SOCK);
        sockets.push_back(s);
        return s;
    }

    void track(SRTSOCKET s)
    {
        if (s != SRT_INVALID_SOCK) {
            sockets.push_back(s);
        }
    }

    void close_now(SRTSOCKET& s)
    {
        if (s != SRT_INVALID_SOCK) {
            const SRTSOCKET target = s;
            s = SRT_INVALID_SOCK;
            (void)srt_close(target);
            sockets.erase(std::remove(sockets.begin(), sockets.end(), target),
                sockets.end());
        }
    }

    ~SrtSessionGuard()
    {
        if (epoll_id >= 0) {
            (void)srt_epoll_release(epoll_id);
        }
        for (const SRTSOCKET s : sockets) {
            if (s != SRT_INVALID_SOCK) {
                (void)srt_close(s);
            }
        }
        (void)srt_cleanup();
    }
};

struct SeedIdentity {
    SuiteId suite = SuiteId::x25519_mlkem768_sha384;
    std::vector<std::byte> classical_sk;
    std::array<std::byte, 64> mlkem_seed {};
    std::shared_ptr<const PeerCredentialsV2> creds;
};

SeedIdentity make_seed_identity(CryptoProvider& provider, SuiteId suite)
{
    SeedIdentity id {};
    id.suite = suite;
    const std::size_t sk_len =
        (suite == SuiteId::x25519_mlkem768_sha384) ? 32U : 48U;
    id.classical_sk.resize(sk_len);
    for (int attempt = 0; attempt < 16; ++attempt) {
        REQUIRE_EQ(provider.random_bytes(id.classical_sk), Error::none);
        REQUIRE_EQ(provider.random_bytes(id.mlkem_seed), Error::none);
        if (MemoryPeerCredentialsV2::import_from_seeds(
                provider, suite, id.classical_sk, id.mlkem_seed, id.creds)
            == Error::none) {
            return id;
        }
    }
    REQUIRE(false);
    return id;
}

void configure_seed_endpoint(SRTSOCKET sock, const SeedIdentity& local,
    const PeerCredentialsV2& peer_pub)
{
    const std::int32_t suite = static_cast<std::int32_t>(local.suite);
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite,
                   static_cast<int>(sizeof(suite))),
        0);

    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 creds {};
    creds.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
    creds.struct_size = static_cast<std::uint32_t>(sizeof(creds));
    creds.suite_id = static_cast<std::uint16_t>(local.suite);
    creds.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_SEEDS;
    creds.classical_private_key =
        reinterpret_cast<const std::uint8_t*>(local.classical_sk.data());
    creds.classical_private_key_len = local.classical_sk.size();
    creds.mlkem_seed =
        reinterpret_cast<const std::uint8_t*>(local.mlkem_seed.data());
    creds.mlkem_seed_len = local.mlkem_seed.size();
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &creds, static_cast<int>(sizeof(creds))),
        0);

    ROBOTWEAX_SRT_PEERAUTH_V2_PIN_V1 pin {};
    pin.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_PIN_VERSION;
    pin.struct_size = static_cast<std::uint32_t>(sizeof(pin));
    pin.suite_id = static_cast<std::uint16_t>(peer_pub.suite_id());
    pin.static_pk_t = reinterpret_cast<const std::uint8_t*>(
        peer_pub.static_public_key_t().data());
    pin.static_pk_t_len = peer_pub.static_public_key_t().size();
    pin.static_ek_pq = reinterpret_cast<const std::uint8_t*>(
        peer_pub.static_encapsulation_key_pq().data());
    pin.static_ek_pq_len = peer_pub.static_encapsulation_key_pq().size();
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED, &pin,
                   static_cast<int>(sizeof(pin))),
        0);
}

sockaddr_in bind_ipv4_loopback(SRTSOCKET listener)
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    int len = static_cast<int>(sizeof(addr));
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&addr), len), 0);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len), 0);
    REQUIRE(ntohs(addr.sin_port) != 0U);
    return addr;
}

struct CallbackKeyCtx {
    std::shared_ptr<const PeerCredentialsV2> inner;
    bool unavailable = false;
    std::atomic<int> decaps_calls {0};
    std::atomic<int> release_calls {0};
};

int live_decaps_cb(void* userdata, std::uint16_t suite_id,
    std::uint8_t purpose_code, const std::uint8_t* ct_t, std::size_t ct_t_len,
    const std::uint8_t* ct_pq, std::size_t ct_pq_len, std::uint8_t out_z[48])
{
    auto* ctx = static_cast<CallbackKeyCtx*>(userdata);
    if (ctx == nullptr || ctx->inner == nullptr) {
        return -1;
    }
    ++ctx->decaps_calls;
    if (ctx->unavailable) {
        return -1;
    }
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
    if (ctx->inner->decapsulate_combine(purpose,
            std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(ct_t), ct_t_len),
            std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(ct_pq), ct_pq_len),
            z)
        != Error::none) {
        return -1;
    }
    std::memcpy(out_z, z.data(), 48U);
    return 0;
}

void live_release_cb(void* userdata)
{
    auto* ctx = static_cast<CallbackKeyCtx*>(userdata);
    if (ctx != nullptr) {
        ++ctx->release_calls;
    }
}

[[nodiscard]] SimBindingKeyEntry2 make_entry(const PeerCredentialsV2& creds)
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

template <typename T>
void set_live_option(SRTSOCKET socket, SRT_SOCKOPT option, T value)
{
    REQUIRE_EQ(srt_setsockflag(
                   socket, option, &value, static_cast<int>(sizeof(value))),
        0);
}

int live_int_option(SRTSOCKET socket, SRT_SOCKOPT option)
{
    int value = 0;
    int size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, option, &value, &size), 0);
    return value;
}

struct ListenHookState {
    std::atomic<bool> throw_on_callback {false};
    std::atomic<int> calls {0};
    std::atomic<bool> reject {false};
    std::atomic<bool> saw_expected_peer_kid {false};
    std::atomic<bool> saw_expected_stream_id {false};
    KeyId expected_peer_kid {};
    std::string expected_stream_id;
};

int live_listen_callback(void* opaque, SRTSOCKET ns, int hs_version,
    const struct sockaddr* /*peeraddr*/, const char* streamid)
{
    auto* state = static_cast<ListenHookState*>(opaque);
    if (state == nullptr || hs_version != 5) {
        return -1;
    }
    ++state->calls;
    if (streamid != nullptr && state->expected_stream_id == streamid) {
        state->saw_expected_stream_id.store(true);
    }
    std::array<std::uint8_t, 32> kid {};
    int kid_len = static_cast<int>(kid.size());
    if (srt_getsockflag(
            ns, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID, kid.data(), &kid_len)
            == 0
        && kid_len == 32
        && std::memcmp(kid.data(), state->expected_peer_kid.data(), 32U) == 0) {
        state->saw_expected_peer_kid.store(true);
    }
    if (state->throw_on_callback.load()) {
        throw std::runtime_error("listen callback failed");
    }
    if (state->reject.load()) {
        (void)srt_setrejectreason(ns, SRT_REJC_PREDEFINED + 42);
        return -1;
    }
    return 0;
}

struct ConnectCbState {
    std::atomic<int> calls {0};
    std::atomic<int> last_error {0};
    std::atomic<SRTSOCKET> last_sock {SRT_INVALID_SOCK};
};

void live_connect_callback(void* opaque, SRTSOCKET ns, int errorcode,
    const struct sockaddr* /*peeraddr*/, int /*token*/)
{
    auto* state = static_cast<ConnectCbState*>(opaque);
    if (state != nullptr) {
        state->last_error.store(errorcode);
        state->last_sock.store(ns);
        ++state->calls;
    }
}

// Single-threaded relay. Count only controls actually forwarded. Each endpoint
// needs its own KMRSP and the peer's KMREQ for the enabled directions.
struct InitialExchange {
    static constexpr int caller_tx = ROBOTWEAX_SRT_PEERAUTH_V2_DIR_CALLER_TX;
    static constexpr int listener_tx =
        ROBOTWEAX_SRT_PEERAUTH_V2_DIR_LISTENER_TX;
    int direction;
    int lost_requests = 0;
    int lost_responses = 0;
    int requests = 0;
    int responses = 0;
    int lost_media = 0;
    UdpSocket relay;
    IpEndpoint server;
    IpEndpoint client {};

    InitialExchange(int directions, sockaddr_in& addr)
        : direction(directions)
        , server(IpEndpoint::loopback(ntohs(addr.sin_port)))
    {
        REQUIRE_EQ(relay.bind(IpEndpoint::loopback()), Error::none);
        const auto bound = relay.local_endpoint();
        REQUIRE(bound);
        addr.sin_port = htons(bound.endpoint.port);
    }

    bool ready(int sender) const
    {
        const int peer = sender == caller_tx ? listener_tx : caller_tx;
        return ((responses & sender) | (requests & peer)) == direction;
    }

    static void trace(int sender, const char* event)
    {
        std::cout << "T05 leg=" << (sender == caller_tx ? "caller" : "listener")
                  << " event=" << event << '\n';
    }

    void pump(bool media)
    {
        const auto wait = relay.wait_readable(2);
        REQUIRE(wait);
        if (!wait.ready) {
            return;
        }
        std::array<std::byte, 65536> bytes {};
        const auto result = relay.receive_from(bytes);
        REQUIRE(result && result.bytes_transferred >= 16U);
        const auto packet = std::span(bytes).first(result.bytes_transferred);
        const bool reverse = result.peer == server;
        if (!reverse) {
            client = result.peer;
        }
        const int sender = reverse ? listener_tx : caller_tx;
        const auto subtype = [&](std::size_t offset) {
            std::uint16_t wire {};
            std::memcpy(&wire, packet.data() + offset + 2U, sizeof(wire));
            return ntohs(wire);
        };
        bool duplicate = false;
        if ((packet[0] & std::byte {0x80}) == std::byte {0}) {
            REQUIRE(media && ready(sender) && (direction & sender) != 0);
            if ((lost_media & sender) == 0) {
                lost_media |= sender;
                trace(sender, "data_dropped");
                return;
            }
        } else if (subtype(0) == acp1_control_subtype) {
            REQUIRE(packet.size() >= acp1_v2_overhead + 16U);
            const auto inner = subtype(acp1_v2_inner_offset);
            if (inner == kmreq_v2_control_subtype) {
                REQUIRE((direction & sender) != 0);
                if ((lost_requests & sender) == 0) {
                    lost_requests |= sender;
                    trace(sender, "kmreq_dropped");
                    return;
                }
                duplicate = (requests & sender) == 0;
                requests |= sender;
            } else if (inner == kmrsp_v2_control_subtype) {
                const int target = reverse ? caller_tx : listener_tx;
                REQUIRE((requests & target) != 0);
                if ((lost_responses & target) == 0) {
                    lost_responses |= target;
                    trace(sender, "kmrsp_dropped");
                    return;
                }
                if ((responses & target) == 0) {
                    responses |= target;
                    trace(sender, "kmrsp_forwarded");
                }
            }
        }
        const auto& destination = reverse ? client : server;
        REQUIRE(relay.send_to(packet, destination));
        if (duplicate) {
            REQUIRE(relay.send_to(packet, destination));
            trace(sender, "kmreq_retry_duplicated");
        }
    }
};

using SessionSample = std::array<std::uint8_t, 32>;

int sample_exporter(SRTSOCKET socket, SessionSample& sample)
{
    constexpr char label[] = "transport-1.1-publication";
    ROBOTWEAX_SRT_EXPORTER_V1 request {};
    request.abi_version = ROBOTWEAX_SRT_EXPORTER_VERSION;
    request.struct_size = static_cast<std::uint32_t>(sizeof(request));
    request.label = label;
    request.label_len = sizeof(label) - 1U;
    request.out_len = sample.size();
    int size = static_cast<int>(sizeof(request));
    const int rc =
        srt_getsockflag(socket, SRTO_ROBOTWEAX_EXPORTER, &request, &size);
    if (rc == 0) {
        std::copy_n(request.out, sample.size(), sample.begin());
    }
    return rc;
}

void check_media(InitialExchange& path, SRTSOCKET caller, SRTSOCKET child,
    SRT_TRANSTYPE type)
{
    struct Flow {
        int sender;
        SRTSOCKET from;
        SRTSOCKET to;
        std::string expected;
        std::string received;
    };
    Flow flows[] = {{InitialExchange::caller_tx, caller, child, {}, {}},
        {InitialExchange::listener_tx, child, caller, {}, {}}};
    for (auto& flow : flows) {
        if ((path.direction & flow.sender) == 0) {
            REQUIRE_EQ(srt_sendmsg2(flow.from, "x", 1, nullptr), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
            continue;
        }
        for (int i = 0; i < 3; ++i) {
            const std::string frame(188, static_cast<char>(flow.sender + i));
            REQUIRE_EQ(srt_send(flow.from, frame.data(), 188), 188);
            flow.expected += frame;
        }
    }
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < deadline) {
        path.pump(true);
        bool done = true;
        for (auto& flow : flows) {
            if (flow.received.size() >= flow.expected.size()) {
                continue;
            }
            done = false;
            std::array<char, 1500> buffer {};
            const int count = srt_recv(
                flow.to, buffer.data(), static_cast<int>(buffer.size()));
            if (count == SRT_ERROR) {
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
                continue;
            }
            REQUIRE(count > 0 && count <= static_cast<int>(buffer.size()));
            if (type == SRTT_LIVE) {
                REQUIRE_EQ(count, 188);
            }
            flow.received.append(
                buffer.data(), static_cast<std::size_t>(count));
        }
        if (done) {
            break;
        }
    }
    REQUIRE_EQ(path.lost_media, path.direction);
    for (const auto& flow : flows) {
        if (flow.expected.empty()) {
            continue;
        }
        const auto digest = [](const std::string& data) {
            std::array<std::byte, 32> hash {};
            REQUIRE_EQ(default_crypto_provider().sha256(
                           std::as_bytes(std::span(data)), hash),
                Error::none);
            return hash;
        };
        REQUIRE_EQ(flow.received.size(), flow.expected.size());
        REQUIRE_EQ(digest(flow.received), digest(flow.expected));
        std::cout << "T05 recovered media SHA-256 matched sender="
                  << (flow.sender == InitialExchange::caller_tx ? "caller"
                                                                : "listener")
                  << " bytes=" << flow.received.size() << '\n';
    }
}

void exercise_publication(SuiteId suite, int direction, SRT_TRANSTYPE type)
{
    SrtSessionGuard guard;
    auto& provider = default_crypto_provider();
    const auto l = make_seed_identity(provider, suite);
    const auto c = make_seed_identity(provider, suite);
    const auto listener = guard.make_socket();
    set_live_option(listener, SRTO_TRANSTYPE, type);
    configure_seed_endpoint(listener, l, *c.creds);
    set_live_option(listener, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, direction);
    set_live_option(listener, SRTO_RCVSYN, false);
    const auto address = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 2), 0);
    SessionSample previous {};
    for (int generation = 1; generation <= 2; ++generation) {
        const auto suite_name =
            suite == SuiteId::x25519_mlkem768_sha384 ? "0x0002" : "0x0003";
        const char* mode = direction == InitialExchange::caller_tx ? "caller_tx"
            : direction == InitialExchange::listener_tx ? "listener_tx"
                                                        : "duplex";
        std::cout << "T05 topology="
                  << (type == SRTT_LIVE ? "live" : "file_stream")
                  << " suite=" << suite_name << " direction=" << mode
                  << " generation=" << generation << std::endl;
        auto addr = address;
        InitialExchange path(direction, addr);
        auto caller = guard.make_socket();
        set_live_option(caller, SRTO_TRANSTYPE, type);
        configure_seed_endpoint(caller, c, *l.creds);
        set_live_option(
            caller, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, direction);
        set_live_option(caller, SRTO_RCVSYN, false);
        set_live_option(caller, SRTO_SNDSYN, false);
        REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                       static_cast<int>(sizeof(addr))),
            0);
        auto child = SRT_INVALID_SOCK;
        bool caller_connected = false;
        SessionSample current {};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            const auto state = srt_getsockstate(caller);
            if (!path.ready(InitialExchange::caller_tx)) {
                REQUIRE_EQ(state, SRTS_CONNECTING);
                REQUIRE_EQ(sample_exporter(caller, current), SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
                REQUIRE_EQ(srt_sendmsg2(caller, "x", 1, nullptr), SRT_ERROR);
            } else if (state == SRTS_CONNECTED && !caller_connected) {
                caller_connected = true;
                path.trace(InitialExchange::caller_tx, "connected");
            }
            if (child == SRT_INVALID_SOCK) {
                child = srt_accept(listener, nullptr, nullptr);
                if (child != SRT_INVALID_SOCK) {
                    guard.track(child);
                    REQUIRE(path.ready(InitialExchange::listener_tx));
                    path.trace(InitialExchange::listener_tx, "accepted");
                } else {
                    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
                }
            }
            if (child != SRT_INVALID_SOCK && caller_connected) {
                break;
            }
            path.pump(false);
        }
        REQUIRE_EQ(path.lost_requests, direction);
        REQUIRE_EQ(path.lost_responses, direction);
        REQUIRE_EQ(path.requests, direction);
        REQUIRE_EQ(path.responses, direction);
        REQUIRE(caller_connected);
        REQUIRE(child != SRT_INVALID_SOCK);
        for (const auto socket : {caller, child}) {
            REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTED);
            REQUIRE_EQ(
                live_int_option(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION),
                direction);
            const auto observed = srt_demo::observe_peer(socket);
            REQUIRE_EQ(observed.suite, suite_name);
            REQUIRE(observed.verified.value_or(false)
                && observed.acp1.value_or(false));
            bool message_api = false;
            int length = static_cast<int>(sizeof(message_api));
            REQUIRE_EQ(
                srt_getsockflag(socket, SRTO_MESSAGEAPI, &message_api, &length),
                0);
            REQUIRE_EQ(message_api, type == SRTT_LIVE);
        }
        SessionSample remote {};
        REQUIRE_EQ(sample_exporter(caller, current), 0);
        REQUIRE_EQ(sample_exporter(child, remote), 0);
        REQUIRE_EQ(current, remote);
        REQUIRE(current != previous);
        previous = current;
        std::cout << "T05 both legs verified, ACP1 active, exporter matched\n";
        set_live_option(child, SRTO_RCVSYN, false);
        check_media(path, caller, child, type);
        guard.close_now(caller);
        guard.close_now(child);
    }
}

} // namespace

TEST(peerauth_v2_live_publication_loss_and_reconnect)
{
    for (auto suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        for (const int direction :
            {InitialExchange::caller_tx, InitialExchange::listener_tx,
                ROBOTWEAX_SRT_PEERAUTH_V2_DIR_FULL_DUPLEX}) {
            exercise_publication(suite, direction, SRTT_LIVE);
        }
    }
}

TEST(peerauth_v2_live_file_stream_publication_loss_and_reconnect)
{
    for (auto suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        exercise_publication(
            suite, ROBOTWEAX_SRT_PEERAUTH_V2_DIR_FULL_DUPLEX, SRTT_FILE);
    }
}

TEST(peerauth_v2_live_x25519_mlkem768_full_duplex_and_exporter)
{
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const auto listener_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto caller_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);

    SRTSOCKET listener = guard.make_socket();
    SRTSOCKET caller = guard.make_socket();
    configure_seed_endpoint(listener, listener_id, *caller_id.creds);
    configure_seed_endpoint(caller, caller_id, *listener_id.creds);

    set_live_option(listener, SRTO_RCVLATENCY, 220);
    set_live_option(caller, SRTO_PEERLATENCY, 250);
    set_live_option(caller, SRTO_RCVLATENCY, 160);
    set_live_option(listener, SRTO_PEERLATENCY, 130);
    const std::int32_t timeout_ms = 2000;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVTIMEO, &timeout_ms,
                   static_cast<int>(sizeof(timeout_ms))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVTIMEO, &timeout_ms,
                   static_cast<int>(sizeof(timeout_ms))),
        0);

    const sockaddr_in listen_addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 4), 0);
    REQUIRE_EQ(srt_getsockstate(listener), SRTS_LISTENING);

    SRTSOCKET accepted = SRT_INVALID_SOCK;
    sockaddr_in accepted_peer {};
    int accepted_peer_len = static_cast<int>(sizeof(accepted_peer));
    std::thread accept_thread([&]() {
        accepted = srt_accept(listener,
            reinterpret_cast<sockaddr*>(&accepted_peer), &accepted_peer_len);
    });

    const int connect_rc =
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listen_addr),
            static_cast<int>(sizeof(listen_addr)));
    if (connect_rc != 0) {
        guard.close_now(listener);
    }
    accept_thread.join();
    REQUIRE_EQ(connect_rc, 0);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    guard.track(accepted);

    REQUIRE_EQ(srt_getsockstate(caller), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(accepted), SRTS_CONNECTED);
    REQUIRE(srt_connection_time(caller) > 0);
    REQUIRE(srt_connection_time(accepted) > 0);

    REQUIRE_EQ(live_int_option(accepted, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE),
        static_cast<int>(listener_id.suite));
    REQUIRE_EQ(live_int_option(accepted, SRTO_RCVLATENCY), 250);
    REQUIRE_EQ(live_int_option(caller, SRTO_PEERLATENCY), 250);
    REQUIRE_EQ(live_int_option(accepted, SRTO_PEERLATENCY), 160);
    REQUIRE_EQ(live_int_option(caller, SRTO_RCVLATENCY), 160);

    // Peer key IDs must match remote credentials byte-for-byte on both sides.
    std::array<std::uint8_t, 32> caller_saw_kid {};
    int kid_len = static_cast<int>(caller_saw_kid.size());
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   caller_saw_kid.data(), &kid_len),
        0);
    REQUIRE_EQ(kid_len, 32);
    REQUIRE(std::memcmp(
                caller_saw_kid.data(), listener_id.creds->key_id().data(), 32U)
        == 0);

    std::array<std::uint8_t, 32> listener_saw_kid {};
    kid_len = static_cast<int>(listener_saw_kid.size());
    REQUIRE_EQ(srt_getsockflag(accepted, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   listener_saw_kid.data(), &kid_len),
        0);
    REQUIRE_EQ(kid_len, 32);
    REQUIRE(std::memcmp(
                listener_saw_kid.data(), caller_id.creds->key_id().data(), 32U)
        == 0);

    // Exporter outputs must match identically across caller & listener and stay
    // domain-separated between no-context, empty-context, and non-empty context.
    const char label[] = "robotweax-v2-live-exporter";
    const std::array<std::uint8_t, 4> ctx = {0x11U, 0x22U, 0x33U, 0x44U};
    auto export_on = [&](SRTSOCKET s, std::uint8_t has_ctx,
                         const std::uint8_t* cptr, std::size_t clen) {
        ROBOTWEAX_SRT_EXPORTER_V1 req {};
        req.abi_version = ROBOTWEAX_SRT_EXPORTER_VERSION;
        req.struct_size = static_cast<std::uint32_t>(sizeof(req));
        req.label = label;
        req.label_len = sizeof(label) - 1U;
        req.has_context = has_ctx;
        req.context = cptr;
        req.context_len = clen;
        req.out_len = 32U;
        int sz = static_cast<int>(sizeof(req));
        REQUIRE_EQ(srt_getsockflag(s, SRTO_ROBOTWEAX_EXPORTER, &req, &sz), 0);
        std::array<std::uint8_t, 32> out {};
        std::memcpy(out.data(), req.out, 32U);
        return out;
    };
    const auto c_noctx = export_on(caller, 0U, nullptr, 0U);
    const auto l_noctx = export_on(accepted, 0U, nullptr, 0U);
    REQUIRE(c_noctx == l_noctx);

    const auto c_empty = export_on(caller, 1U, nullptr, 0U);
    const auto l_empty = export_on(accepted, 1U, nullptr, 0U);
    REQUIRE(c_empty == l_empty);
    REQUIRE(c_noctx != c_empty);

    const auto c_ctx = export_on(caller, 1U, ctx.data(), ctx.size());
    const auto l_ctx = export_on(accepted, 1U, ctx.data(), ctx.size());
    REQUIRE(c_ctx == l_ctx);
    REQUIRE(c_ctx != c_empty);

    // Key state, key length, and ACP1 active reporting.
    std::int32_t val = 0;
    int vlen = static_cast<int>(sizeof(val));
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_PBKEYLEN, &val, &vlen), 0);
    REQUIRE_EQ(val, 32);
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_SNDKMSTATE, &val, &vlen), 0);
    REQUIRE_EQ(val, SRT_KM_S_SECURED);
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_RCVKMSTATE, &val, &vlen), 0);
    REQUIRE_EQ(val, SRT_KM_S_SECURED);
    bool acp1_active = false;
    int blen = static_cast<int>(sizeof(acp1_active));
    REQUIRE_EQ(srt_getsockflag(
                   caller, SRTO_ROBOTWEAX_ACP1_ACTIVE, &acp1_active, &blen),
        0);
    REQUIRE(acp1_active);

    // Full-duplex message exchange over live UDP loopback.
    for (int i = 0; i < 8; ++i) {
        const std::string c_msg = "caller-to-listener-" + std::to_string(i);
        SRT_MSGCTRL send_ctrl = srt_msgctrl_default;
        send_ctrl.srctime = srt_time_now() + 50000;
        const auto expected = send_ctrl.srctime + 250000;
        REQUIRE_EQ(srt_sendmsg2(caller, c_msg.data(),
                       static_cast<int>(c_msg.size()), &send_ctrl),
            static_cast<int>(c_msg.size()));
        REQUIRE(send_ctrl.msgno > 0);

        std::array<char, 1500> rx {};
        SRT_MSGCTRL recv_ctrl = srt_msgctrl_default;
        const int n = srt_recvmsg2(
            accepted, rx.data(), static_cast<int>(rx.size()), &recv_ctrl);
        REQUIRE_EQ(n, static_cast<int>(c_msg.size()));
        REQUIRE(srt_time_now() >= expected - 30000);
        REQUIRE(recv_ctrl.srctime >= expected - 30000);
        REQUIRE(recv_ctrl.srctime <= expected + 30000);
        REQUIRE_EQ(std::string(rx.data(), static_cast<std::size_t>(n)), c_msg);
        REQUIRE_EQ(recv_ctrl.msgno, send_ctrl.msgno);

        const std::string l_msg = "listener-to-caller-" + std::to_string(i);
        REQUIRE_EQ(srt_sendmsg2(accepted, l_msg.data(),
                       static_cast<int>(l_msg.size()), nullptr),
            static_cast<int>(l_msg.size()));
        const int m = srt_recvmsg2(
            caller, rx.data(), static_cast<int>(rx.size()), nullptr);
        REQUIRE_EQ(m, static_cast<int>(l_msg.size()));
        REQUIRE_EQ(std::string(rx.data(), static_cast<std::size_t>(m)), l_msg);
    }

    // Live statistics & sender buffer query.
    SRT_TRACEBSTATS c_stats {};
    REQUIRE_EQ(srt_bstats(caller, &c_stats, 0), 0);
    REQUIRE(c_stats.pktSentTotal >= 8);
    REQUIRE(c_stats.pktRecvTotal >= 8);
    size_t snd_blocks = 999U;
    size_t snd_bytes = 999U;
    REQUIRE(srt_getsndbuffer(caller, &snd_blocks, &snd_bytes) >= 0);

    // Graceful peer SHUTDOWN propagates SRT_ECONNLOST to receiver.
    guard.close_now(caller);
    std::array<char, 1500> rx {};
    REQUIRE_EQ(
        srt_recvmsg2(accepted, rx.data(), static_cast<int>(rx.size()), nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNLOST);
    REQUIRE_EQ(srt_getsockstate(accepted), SRTS_BROKEN);
}

void install_callback_identity(SRTSOCKET sock, CallbackKeyCtx& ctx)
{
    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 creds {};
    creds.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
    creds.struct_size = static_cast<std::uint32_t>(sizeof(creds));
    creds.suite_id = static_cast<std::uint16_t>(ctx.inner->suite_id());
    creds.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_CALLBACK;
    const auto pk = ctx.inner->static_public_key_t();
    const auto ek = ctx.inner->static_encapsulation_key_pq();
    creds.static_pk_t = reinterpret_cast<const std::uint8_t*>(pk.data());
    creds.static_pk_t_len = pk.size();
    creds.static_ek_pq = reinterpret_cast<const std::uint8_t*>(ek.data());
    creds.static_ek_pq_len = ek.size();
    creds.decapsulate_combine = live_decaps_cb;
    creds.release = live_release_cb;
    creds.user_data = &ctx;
    set_live_option(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS, creds);
}

TEST(peerauth_v2_live_callback_failure_never_falls_back_to_seeds)
{
    auto& provider = default_crypto_provider();
    for (const auto suite :
        {SuiteId::x25519_mlkem768_sha384, SuiteId::p384_mlkem1024_sha384}) {
        const auto client = make_seed_identity(provider, suite);
        const auto server = make_seed_identity(provider, suite);
        CallbackKeyCtx hardware {};
        hardware.inner = client.creds;
        hardware.unavailable = true;
        SrtSessionGuard guard;
        auto listener = guard.make_socket();
        auto caller = guard.make_socket();
        configure_seed_endpoint(listener, server, *client.creds);
        configure_seed_endpoint(caller, client, *server.creds);

        // Replace a working software identity with its callback equivalent.
        // Both would match the listener's pin. Only the callback may run.
        install_callback_identity(caller, hardware);
        set_live_option(caller, SRTO_CONNTIMEO, std::int32_t {1500});
        set_live_option(listener, SRTO_RCVSYN, false);
        const auto addr = bind_ipv4_loopback(listener);
        REQUIRE_EQ(srt_listen(listener, 1), 0);
        REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                       static_cast<int>(sizeof(addr))),
            SRT_ERROR);
        REQUIRE(hardware.decaps_calls.load() > 0);
        REQUIRE(srt_getsockstate(caller) != SRTS_CONNECTED);
        REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
        guard.close_now(caller);
        REQUIRE_EQ(hardware.release_calls.load(), 1);
    }
}

TEST(peerauth_v2_live_p384_mlkem1024_callback_psk_and_ipv6)
{
    CryptoProvider& provider = default_crypto_provider();
    CallbackKeyCtx l_cb_ctx {};
    CallbackKeyCtx c_cb_ctx {};
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, l_cb_ctx.inner),
        Error::none);
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, c_cb_ctx.inner),
        Error::none);
    std::shared_ptr<const PeerCredentialsV2> untrusted_creds;
    REQUIRE_EQ(MemoryPeerCredentialsV2::generate(
                   provider, SuiteId::p384_mlkem1024_sha384, untrusted_creds),
        Error::none);

    SrtSessionGuard guard;
    SRTSOCKET listener = guard.make_socket();
    SRTSOCKET caller = guard.make_socket();

    const std::int32_t suite =
        ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384;
    const std::string psk(40U, 'K');

    auto configure_cb = [&](SRTSOCKET sock, CallbackKeyCtx& local_ctx,
                            const PeerCredentialsV2& peer_pub,
                            const std::string& pass) {
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                       &suite, static_cast<int>(sizeof(suite))),
            0);
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_PASSPHRASE, pass.data(),
                       static_cast<int>(pass.size())),
            0);

        install_callback_identity(sock, local_ctx);

        SimBindingSet2 bset {};
        bset.workspace_id = "ws-live-ipv6";
        bset.binding_set_id = "bs-live-ipv6";
        bset.binding_generation = 1ULL;
        bset.state = 1U;
        bset.not_after_unix_sec = 2'000'000'000ULL;
        bset.keys = {make_entry(peer_pub)};
        std::vector<std::byte> blob;
        REQUIRE_EQ(
            serialize_sim_binding_set_2(provider, bset, blob), Error::none);
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                       blob.data(), static_cast<int>(blob.size())),
            0);
    };

    configure_cb(listener, l_cb_ctx, *c_cb_ctx.inner, psk);
    configure_cb(caller, c_cb_ctx, *l_cb_ctx.inner, psk);

    // Bind IPv6 loopback (fall back to IPv4 if host lacks IPv6 loopback).
    sockaddr_storage bind_addr {};
    int bind_len = 0;
    {
        sockaddr_in6 v6 {};
        v6.sin6_family = AF_INET6;
        v6.sin6_addr = in6addr_loopback;
        v6.sin6_port = 0;
        const int rc = srt_bind(listener, reinterpret_cast<sockaddr*>(&v6),
            static_cast<int>(sizeof(v6)));
        if (rc == 0) {
            bind_len = static_cast<int>(sizeof(v6));
            REQUIRE_EQ(srt_getsockname(listener,
                           reinterpret_cast<sockaddr*>(&v6), &bind_len),
                0);
            std::memcpy(&bind_addr, &v6, sizeof(v6));
        } else {
            const sockaddr_in v4 = bind_ipv4_loopback(listener);
            bind_len = static_cast<int>(sizeof(v4));
            std::memcpy(&bind_addr, &v4, sizeof(v4));
        }
    }
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    // 1. Mismatched PSK must fail closed!
    {
        CallbackKeyCtx bad_psk_ctx {};
        bad_psk_ctx.inner = c_cb_ctx.inner;
        SRTSOCKET bad_psk_caller = guard.make_socket();
        const std::string wrong_psk(40U, 'Z');
        configure_cb(bad_psk_caller, bad_psk_ctx, *l_cb_ctx.inner, wrong_psk);
        const std::int32_t short_to = 600;
        REQUIRE_EQ(srt_setsockflag(bad_psk_caller, SRTO_CONNTIMEO, &short_to,
                       static_cast<int>(sizeof(short_to))),
            0);
        REQUIRE_EQ(srt_connect(bad_psk_caller,
                       reinterpret_cast<const sockaddr*>(&bind_addr), bind_len),
            SRT_ERROR);
        guard.close_now(bad_psk_caller);
        REQUIRE_EQ(bad_psk_ctx.release_calls.load(), 1);
    }

    // 2. Untrusted peer key must fail closed!
    {
        CallbackKeyCtx untrusted_ctx {};
        untrusted_ctx.inner = untrusted_creds;
        SRTSOCKET bad_key_caller = guard.make_socket();
        configure_cb(bad_key_caller, untrusted_ctx, *l_cb_ctx.inner, psk);
        const std::int32_t short_to = 600;
        REQUIRE_EQ(srt_setsockflag(bad_key_caller, SRTO_CONNTIMEO, &short_to,
                       static_cast<int>(sizeof(short_to))),
            0);
        REQUIRE_EQ(srt_connect(bad_key_caller,
                       reinterpret_cast<const sockaddr*>(&bind_addr), bind_len),
            SRT_ERROR);
        guard.close_now(bad_key_caller);
        REQUIRE_EQ(untrusted_ctx.release_calls.load(), 1);
    }

    // 3. Valid P-384 + ML-KEM-1024 + PSK + callback handshake succeeds!
    SRTSOCKET accepted = SRT_INVALID_SOCK;
    std::thread accept_thread([&]() {
        accepted = srt_accept(listener, nullptr, nullptr);
    });
    const int connect_rc = srt_connect(
        caller, reinterpret_cast<const sockaddr*>(&bind_addr), bind_len);
    if (connect_rc != 0) {
        guard.close_now(listener);
    }
    accept_thread.join();
    REQUIRE_EQ(connect_rc, 0);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    guard.track(accepted);

    REQUIRE(l_cb_ctx.decaps_calls.load() >= 1);
    REQUIRE(c_cb_ctx.decaps_calls.load() >= 1);

    const std::string payload = "p384-mlkem1024-psk-verified";
    REQUIRE_EQ(srt_sendmsg2(caller, payload.data(),
                   static_cast<int>(payload.size()), nullptr),
        static_cast<int>(payload.size()));
    std::array<char, 1500> rx {};
    const int n =
        srt_recvmsg2(accepted, rx.data(), static_cast<int>(rx.size()), nullptr);
    REQUIRE_EQ(n, static_cast<int>(payload.size()));
    REQUIRE_EQ(std::string(rx.data(), static_cast<std::size_t>(n)), payload);

    guard.close_now(caller);
    guard.close_now(accepted);
    guard.close_now(listener);
    REQUIRE_EQ(c_cb_ctx.release_calls.load(), 1);
    REQUIRE_EQ(l_cb_ctx.release_calls.load(), 1);
}

TEST(peerauth_v2_live_mode1_file_stream_and_ttl_refusal)
{
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const auto l_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto c_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);

    // Part A: SRTT_FILE stream mode (Mode 1) — 32 KB streaming transfer.
    {
        SRTSOCKET listener = guard.make_socket();
        SRTSOCKET caller = guard.make_socket();
        const SRT_TRANSTYPE file_type = SRTT_FILE;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_TRANSTYPE, &file_type,
                       static_cast<int>(sizeof(file_type))),
            0);
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_TRANSTYPE, &file_type,
                       static_cast<int>(sizeof(file_type))),
            0);
        configure_seed_endpoint(listener, l_id, *c_id.creds);
        configure_seed_endpoint(caller, c_id, *l_id.creds);

        const sockaddr_in addr = bind_ipv4_loopback(listener);
        REQUIRE_EQ(srt_listen(listener, 2), 0);

        SRTSOCKET accepted = SRT_INVALID_SOCK;
        std::thread accept_thread([&]() {
            accepted = srt_accept(listener, nullptr, nullptr);
        });
        const int connect_rc =
            srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                static_cast<int>(sizeof(addr)));
        if (connect_rc != 0) {
            guard.close_now(listener);
        }
        accept_thread.join();
        REQUIRE_EQ(connect_rc, 0);
        REQUIRE(accepted != SRT_INVALID_SOCK);
        guard.track(accepted);

        std::string tx_stream(32768U, '\0');
        for (std::size_t i = 0U; i < tx_stream.size(); ++i) {
            tx_stream[i] = static_cast<char>('A' + (i % 26U));
        }

        std::string rx_stream;
        rx_stream.reserve(tx_stream.size());
        std::thread recv_thread([&]() {
            std::array<char, 4096> buf {};
            while (rx_stream.size() < tx_stream.size()) {
                const int got = srt_recv(
                    accepted, buf.data(), static_cast<int>(buf.size()));
                REQUIRE(got > 0);
                rx_stream.append(buf.data(), static_cast<std::size_t>(got));
            }
        });

        std::size_t sent_total = 0U;
        while (sent_total < tx_stream.size()) {
            const int chunk = static_cast<int>(
                std::min<std::size_t>(4096U, tx_stream.size() - sent_total));
            const int put =
                srt_send(caller, tx_stream.data() + sent_total, chunk);
            REQUIRE(put > 0);
            sent_total += static_cast<std::size_t>(put);
        }
        recv_thread.join();
        REQUIRE_EQ(rx_stream, tx_stream);

        guard.close_now(caller);
        guard.close_now(accepted);
        guard.close_now(listener);
    }

    // Part B: SRTT_LIVE with SRTO_TLPKTDROP=false (Mode 1 message mode) refuses
    // finite msgttl >= 0 with SRT_EINVALMSGAPI while accepting SRT_MSGTTL_INF.
    {
        SRTSOCKET listener = guard.make_socket();
        SRTSOCKET caller = guard.make_socket();
        const bool drop_off = false;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_TLPKTDROP, &drop_off,
                       static_cast<int>(sizeof(drop_off))),
            0);
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_TLPKTDROP, &drop_off,
                       static_cast<int>(sizeof(drop_off))),
            0);
        configure_seed_endpoint(listener, l_id, *c_id.creds);
        configure_seed_endpoint(caller, c_id, *l_id.creds);

        const sockaddr_in addr = bind_ipv4_loopback(listener);
        REQUIRE_EQ(srt_listen(listener, 2), 0);
        SRTSOCKET accepted = SRT_INVALID_SOCK;
        std::thread accept_thread([&]() {
            accepted = srt_accept(listener, nullptr, nullptr);
        });
        const int connect_rc =
            srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                static_cast<int>(sizeof(addr)));
        if (connect_rc != 0) {
            guard.close_now(listener);
        }
        accept_thread.join();
        REQUIRE_EQ(connect_rc, 0);
        REQUIRE(accepted != SRT_INVALID_SOCK);
        guard.track(accepted);

        const std::string msg = "mode1-msg";
        SRT_MSGCTRL bad_ttl = srt_msgctrl_default;
        bad_ttl.msgttl = 100;
        REQUIRE_EQ(srt_sendmsg2(caller, msg.data(),
                       static_cast<int>(msg.size()), &bad_ttl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);

        SRT_MSGCTRL inf_ttl = srt_msgctrl_default;
        inf_ttl.msgttl = SRT_MSGTTL_INF;
        REQUIRE_EQ(srt_sendmsg2(caller, msg.data(),
                       static_cast<int>(msg.size()), &inf_ttl),
            static_cast<int>(msg.size()));
        std::array<char, 1500> rx {};
        const int n = srt_recvmsg2(
            accepted, rx.data(), static_cast<int>(rx.size()), nullptr);
        REQUIRE_EQ(n, static_cast<int>(msg.size()));
        REQUIRE_EQ(std::string(rx.data(), static_cast<std::size_t>(n)), msg);
    }
}

TEST(peerauth_v2_live_file_window_and_partial_writes)
{
    SrtSessionGuard guard;
    auto& provider = default_crypto_provider();
    const auto l =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto c =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    for (const bool messages : {false, true}) {
        const auto listener = guard.make_socket();
        const auto caller = guard.make_socket();
        for (const auto socket : {listener, caller}) {
            set_live_option(socket, SRTO_TRANSTYPE, SRTT_FILE);
            set_live_option(socket, SRTO_MESSAGEAPI, messages);
            set_live_option(socket, SRTO_RCVTIMEO, 3000);
            set_live_option(socket, SRTO_SNDTIMEO, 300);
        }
        set_live_option(listener, SRTO_RCVBUF, 32 * 1456);
        configure_seed_endpoint(listener, l, *c.creds);
        configure_seed_endpoint(caller, c, *l.creds);
        const auto addr = bind_ipv4_loopback(listener);
        REQUIRE_EQ(srt_listen(listener, 2), 0);
        REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                       static_cast<int>(sizeof(addr))),
            0);
        const auto child = srt_accept(listener, nullptr, nullptr);
        REQUIRE(child != SRT_INVALID_SOCK);
        guard.track(child);

        const int payload = live_int_option(caller, SRTO_PAYLOADSIZE);
        REQUIRE(payload > 0);
        const std::string input(static_cast<std::size_t>(payload) * 64U, 'x');
        std::string output(input.size(), '?');
        set_live_option(caller, SRTO_SNDSYN, false);
        if (messages) {
            // Leave one slot. A two-packet message cannot be partially queued.
            const int first = 31 * payload;
            REQUIRE_EQ(srt_sendmsg(caller, input.data(), first, -1, 1), first);
            REQUIRE_EQ(srt_sendmsg(caller, input.data(), payload * 2, -1, 1),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCSND);
            REQUIRE_EQ(srt_sendmsg(caller, "z", 1, -1, 1), 1);
            REQUIRE_EQ(srt_recvmsg(child, output.data(), first), first);
            REQUIRE_EQ(srt_recvmsg(child, output.data(), first), 1);
            REQUIRE_EQ(output.front(), 'z');
            continue;
        }

        // Both would-block and timeout must report the accepted prefix.
        // Leave the reader idle until all those packets have been ACKed.
        for (const bool blocking : {false, true}) {
            set_live_option(caller, SRTO_SNDSYN, blocking);
            const int sent =
                srt_send(caller, input.data(), static_cast<int>(input.size()));
            REQUIRE_EQ(sent, 32 * payload);
            const auto deadline =
                std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (live_int_option(caller, SRTO_SNDDATA) != 0
                && std::chrono::steady_clock::now() < deadline) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            REQUIRE_EQ(live_int_option(caller, SRTO_SNDDATA), 0);
            REQUIRE_EQ(live_int_option(child, SRTO_RCVDATA), 32);
            set_live_option(caller, SRTO_SNDSYN, false);
            REQUIRE_EQ(srt_send(caller, "z", 1), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCSND);
            REQUIRE_EQ(srt_recv(child, output.data(), sent), sent);
            REQUIRE_EQ(output.substr(0U, static_cast<std::size_t>(sent)),
                input.substr(0U, static_cast<std::size_t>(sent)));
        }
    }
}

TEST(peerauth_v2_live_file_lost_tail_and_ack)
{
    SrtSessionGuard guard;
    auto& provider = default_crypto_provider();
    const auto l =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto c =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto listener = guard.make_socket();
    const auto caller = guard.make_socket();
    for (const auto socket : {listener, caller}) {
        set_live_option(socket, SRTO_TRANSTYPE, SRTT_FILE);
        set_live_option(socket, SRTO_RCVTIMEO, 3000);
    }
    configure_seed_endpoint(listener, l, *c.creds);
    configure_seed_endpoint(caller, c, *l.creds);
    auto addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 2), 0);
    const auto server = IpEndpoint::loopback(ntohs(addr.sin_port));
    UdpSocket relay;
    REQUIRE_EQ(relay.bind(IpEndpoint::loopback()), Error::none);
    const auto bound = relay.local_endpoint();
    REQUIRE(bound);
    addr.sin_port = htons(bound.endpoint.port);
    std::atomic_bool drop_data {true};
    std::atomic_bool drop_reply {false};
    std::jthread forward([&](std::stop_token stop) {
        IpEndpoint client {};
        std::array<std::byte, 65536> packet {};
        while (!stop.stop_requested()) {
            if (!relay.wait_readable(10).ready) {
                continue;
            }
            const auto result = relay.receive_from(packet);
            if (!result || result.bytes_transferred == 0U) {
                continue;
            }
            const bool reverse = result.peer == server;
            if (!reverse) {
                client = result.peer;
                if ((packet[0] & std::byte {0x80}) == std::byte {0}
                    && drop_data.exchange(false)) {
                    continue;
                }
            } else if (drop_reply.exchange(false)) {
                continue;
            }
            (void)relay.send_to(std::span<const std::byte>(
                                    packet.data(), result.bytes_transferred),
                reverse ? client : server);
        }
    });
    REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                   static_cast<int>(sizeof(addr))),
        0);
    const auto child = srt_accept(listener, nullptr, nullptr);
    REQUIRE(child != SRT_INVALID_SOCK);
    guard.track(child);
    std::array<char, 32> rx {};
    for (const std::string message : {"tail", "ack"}) {
        drop_reply.store(message == "ack");
        const int size = static_cast<int>(message.size());
        REQUIRE_EQ(srt_send(caller, message.data(), size), size);
        REQUIRE_EQ(
            srt_recv(child, rx.data(), static_cast<int>(rx.size())), size);
        REQUIRE_EQ(std::string(rx.data(), message.size()), message);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (live_int_option(caller, SRTO_SNDDATA) != 0
            && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        REQUIRE(!drop_data.load());
        REQUIRE(!drop_reply.load());
        REQUIRE_EQ(live_int_option(caller, SRTO_SNDDATA), 0);
        REQUIRE_EQ(live_int_option(child, SRTO_RCVDATA), 0);
    }
}

TEST(peerauth_v2_live_unidirectional_directions_and_listen_callback)
{
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const auto l_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto c_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);

    SRTSOCKET listener = guard.make_socket();
    configure_seed_endpoint(listener, l_id, *c_id.creds);
    const std::int32_t dir = ROBOTWEAX_SRT_PEERAUTH_V2_DIR_CALLER_TX;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION,
                   &dir, static_cast<int>(sizeof(dir))),
        0);

    ListenHookState hook {};
    hook.expected_peer_kid = c_id.creds->key_id();
    hook.expected_stream_id = "live/v2-camera-1";
    hook.reject.store(true);
    REQUIRE_EQ(srt_listen_callback(listener, live_listen_callback, &hook), 0);

    const sockaddr_in addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    // An explicit rejection and an exception must both fail connect.
    for (const bool throws : {false, true}) {
        hook.throw_on_callback.store(throws);
        SRTSOCKET rejected_caller = guard.make_socket();
        configure_seed_endpoint(rejected_caller, c_id, *l_id.creds);
        REQUIRE_EQ(srt_setsockflag(rejected_caller,
                       SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, &dir,
                       static_cast<int>(sizeof(dir))),
            0);
        REQUIRE_EQ(srt_setsockflag(rejected_caller, SRTO_STREAMID,
                       hook.expected_stream_id.data(),
                       static_cast<int>(hook.expected_stream_id.size())),
            0);
        REQUIRE_EQ(srt_connect(rejected_caller,
                       reinterpret_cast<const sockaddr*>(&addr),
                       static_cast<int>(sizeof(addr))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNREJ);
        REQUIRE_EQ(srt_getrejectreason(rejected_caller),
            throws ? static_cast<int>(SRT_REJ_PEER) : SRT_REJC_PREDEFINED + 42);
        REQUIRE_EQ(hook.calls.load(), throws ? 2 : 1);
        REQUIRE(hook.saw_expected_peer_kid.load());
        REQUIRE(hook.saw_expected_stream_id.load());
        guard.close_now(rejected_caller);
    }

    hook.throw_on_callback.store(false);
    hook.reject.store(false);
    SRTSOCKET caller = guard.make_socket();
    configure_seed_endpoint(caller, c_id, *l_id.creds);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION,
                   &dir, static_cast<int>(sizeof(dir))),
        0);
    REQUIRE_EQ(
        srt_setsockflag(caller, SRTO_STREAMID, hook.expected_stream_id.data(),
            static_cast<int>(hook.expected_stream_id.size())),
        0);

    SRTSOCKET accepted = SRT_INVALID_SOCK;
    std::thread accept_thread([&]() {
        accepted = srt_accept(listener, nullptr, nullptr);
    });
    const int connect_rc =
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
            static_cast<int>(sizeof(addr)));
    if (connect_rc != 0) {
        guard.close_now(listener);
    }
    accept_thread.join();
    REQUIRE_EQ(connect_rc, 0);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    guard.track(accepted);

    std::array<char, 64> sid_out {};
    int sid_len = static_cast<int>(sid_out.size());
    REQUIRE_EQ(
        srt_getsockflag(accepted, SRTO_STREAMID, sid_out.data(), &sid_len), 0);
    REQUIRE_EQ(std::string(sid_out.data(), static_cast<std::size_t>(sid_len)),
        hook.expected_stream_id);

    // Caller -> Listener data succeeds.
    REQUIRE_EQ(hook.calls.load(), 3);
    REQUIRE_EQ(
        live_int_option(accepted, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION), dir);
    const std::string forward_msg = "unidirectional-c2l";
    REQUIRE_EQ(srt_sendmsg2(caller, forward_msg.data(),
                   static_cast<int>(forward_msg.size()), nullptr),
        static_cast<int>(forward_msg.size()));
    std::array<char, 1500> rx {};
    const int n =
        srt_recvmsg2(accepted, rx.data(), static_cast<int>(rx.size()), nullptr);
    REQUIRE_EQ(n, static_cast<int>(forward_msg.size()));
    REQUIRE_EQ(
        std::string(rx.data(), static_cast<std::size_t>(n)), forward_msg);

    // Listener -> Caller reverse send MUST fail closed with SRT_EINVOP!
    const std::string reverse_msg = "forbidden-l2c";
    REQUIRE_EQ(srt_sendmsg2(accepted, reverse_msg.data(),
                   static_cast<int>(reverse_msg.size()), nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
}

TEST(peerauth_v2_live_async_connect_epoll_and_listener_close_survivability)
{
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const auto l_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto c_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);

    SRTSOCKET listener = guard.make_socket();
    SRTSOCKET caller = guard.make_socket();
    configure_seed_endpoint(listener, l_id, *c_id.creds);
    configure_seed_endpoint(caller, c_id, *l_id.creds);

    const bool non_blocking = false;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &non_blocking,
                   static_cast<int>(sizeof(non_blocking))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &non_blocking,
                   static_cast<int>(sizeof(non_blocking))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_SNDSYN, &non_blocking,
                   static_cast<int>(sizeof(non_blocking))),
        0);

    const sockaddr_in addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    guard.epoll_id = srt_epoll_create();
    REQUIRE(guard.epoll_id >= 0);
    const int listener_events = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    const int caller_events = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(
        srt_epoll_add_usock(guard.epoll_id, listener, &listener_events), 0);
    REQUIRE_EQ(srt_epoll_add_usock(guard.epoll_id, caller, &caller_events), 0);

    // Non-blocking connect returns immediately.
    REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
                   static_cast<int>(sizeof(addr))),
        0);

    SRTSOCKET accepted = SRT_INVALID_SOCK;
    bool caller_ready = false;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while ((accepted == SRT_INVALID_SOCK || !caller_ready)
        && std::chrono::steady_clock::now() < deadline) {
        std::array<SRT_EPOLL_EVENT, 8> evs {};
        const int ready = srt_epoll_uwait(
            guard.epoll_id, evs.data(), static_cast<int>(evs.size()), 100);
        for (int i = 0; i < ready; ++i) {
            if (evs[static_cast<std::size_t>(i)].fd == listener
                && (evs[static_cast<std::size_t>(i)].events & SRT_EPOLL_IN)
                    != 0) {
                accepted = srt_accept(listener, nullptr, nullptr);
                if (accepted != SRT_INVALID_SOCK) {
                    guard.track(accepted);
                }
            }
            if (evs[static_cast<std::size_t>(i)].fd == caller
                && (evs[static_cast<std::size_t>(i)].events & SRT_EPOLL_OUT)
                    != 0
                && srt_getsockstate(caller) == SRTS_CONNECTED) {
                caller_ready = true;
            }
        }
    }
    REQUIRE(accepted != SRT_INVALID_SOCK);
    REQUIRE(caller_ready);

    // Close the listener while the accepted child is still active; child MUST
    // continue exchanging encrypted messages cleanly!
    (void)srt_epoll_remove_usock(guard.epoll_id, listener);
    REQUIRE_EQ(srt_epoll_remove_usock(guard.epoll_id, caller), 0);
    guard.close_now(listener);
    REQUIRE_EQ(srt_setsockflag(accepted, SRTO_RCVSYN, &non_blocking,
                   static_cast<int>(sizeof(non_blocking))),
        0);
    REQUIRE_EQ(
        srt_epoll_add_usock(guard.epoll_id, accepted, &listener_events), 0);

    const std::string ping = "survives-listener-close-ping";
    const auto earliest_read = srt_time_now()
        + live_int_option(accepted, SRTO_RCVLATENCY) * 1000 - 20000;
    REQUIRE_EQ(srt_sendmsg2(
                   caller, ping.data(), static_cast<int>(ping.size()), nullptr),
        static_cast<int>(ping.size()));

    std::string received_ping;
    const auto msg_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (received_ping.empty()
        && std::chrono::steady_clock::now() < msg_deadline) {
        std::array<SRT_EPOLL_EVENT, 8> evs {};
        const int ready = srt_epoll_uwait(
            guard.epoll_id, evs.data(), static_cast<int>(evs.size()), 100);
        for (int i = 0; i < ready; ++i) {
            if (evs[static_cast<std::size_t>(i)].fd == accepted
                && (evs[static_cast<std::size_t>(i)].events & SRT_EPOLL_IN)
                    != 0) {
                REQUIRE(srt_time_now() >= earliest_read);
                std::array<char, 1500> rx {};
                const int n = srt_recvmsg2(
                    accepted, rx.data(), static_cast<int>(rx.size()), nullptr);
                if (n > 0) {
                    received_ping.assign(
                        rx.data(), static_cast<std::size_t>(n));
                }
            }
        }
    }
    REQUIRE_EQ(received_ping, ping);

    // Non-blocking connect failure invokes srt_connect_callback with error code.
    ConnectCbState cb_state {};
    SRTSOCKET failing = guard.make_socket();
    configure_seed_endpoint(failing, c_id, *l_id.creds);
    REQUIRE_EQ(srt_setsockflag(failing, SRTO_RCVSYN, &non_blocking,
                   static_cast<int>(sizeof(non_blocking))),
        0);
    const std::int32_t short_to = 500;
    REQUIRE_EQ(srt_setsockflag(failing, SRTO_CONNTIMEO, &short_to,
                   static_cast<int>(sizeof(short_to))),
        0);
    REQUIRE_EQ(
        srt_connect_callback(failing, live_connect_callback, &cb_state), 0);
    // Listener was already closed, so connecting to `addr` times out.
    REQUIRE_EQ(srt_connect(failing, reinterpret_cast<const sockaddr*>(&addr),
                   static_cast<int>(sizeof(addr))),
        0);
    const auto fail_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (cb_state.calls.load() == 0
        && std::chrono::steady_clock::now() < fail_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    REQUIRE_EQ(cb_state.calls.load(), 1);
    REQUIRE_EQ(cb_state.last_sock.load(), failing);
    REQUIRE(cb_state.last_error.load() != SRT_SUCCESS);
}

TEST(peerauth_v2_live_accepted_getsockname_and_effective_cryptomode)
{
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const auto c_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);
    const auto l_id =
        make_seed_identity(provider, SuiteId::x25519_mlkem768_sha384);

    SRTSOCKET listener = guard.make_socket();
    configure_seed_endpoint(listener, l_id, *c_id.creds);
    const sockaddr_in bound_addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    for (int attempt = 0; attempt < 2; ++attempt) {
        SRTSOCKET caller = guard.make_socket();
        configure_seed_endpoint(caller, c_id, *l_id.creds);

        SRTSOCKET accepted = SRT_INVALID_SOCK;
        std::thread accept_thread([&]() {
            accepted = srt_accept(listener, nullptr, nullptr);
        });
        const int connect_rc =
            srt_connect(caller, reinterpret_cast<const sockaddr*>(&bound_addr),
                static_cast<int>(sizeof(bound_addr)));
        if (connect_rc != 0) {
            guard.close_now(listener);
        }
        accept_thread.join();
        REQUIRE_EQ(connect_rc, 0);
        REQUIRE(accepted != SRT_INVALID_SOCK);
        guard.track(accepted);

        sockaddr_in accepted_local {};
        int accepted_local_len = static_cast<int>(sizeof(accepted_local));
        const int accepted_local_rc = srt_getsockname(accepted,
            reinterpret_cast<sockaddr*>(&accepted_local), &accepted_local_len);
        REQUIRE_EQ(accepted_local_rc, 0);
        REQUIRE_EQ(
            accepted_local_len, static_cast<int>(sizeof(accepted_local)));
        REQUIRE_EQ(accepted_local.sin_family, AF_INET);
        REQUIRE_EQ(accepted_local.sin_port, bound_addr.sin_port);

        sockaddr_in caller_local {};
        int caller_local_len = static_cast<int>(sizeof(caller_local));
        const int caller_local_rc = srt_getsockname(caller,
            reinterpret_cast<sockaddr*>(&caller_local), &caller_local_len);
        REQUIRE_EQ(caller_local_rc, 0);

        sockaddr_in accepted_peer {};
        int accepted_peer_len = static_cast<int>(sizeof(accepted_peer));
        const int accepted_peer_rc = srt_getpeername(accepted,
            reinterpret_cast<sockaddr*>(&accepted_peer), &accepted_peer_len);
        REQUIRE_EQ(accepted_peer_rc, 0);
        REQUIRE_EQ(accepted_peer.sin_family, AF_INET);
        REQUIRE_EQ(accepted_peer.sin_port, caller_local.sin_port);

        // Connected PEERAUTH v2-KEM sockets unconditionally use AES-256-GCM
        // even when SRTO_CRYPTOMODE was not set explicitly prior to connect.
        REQUIRE_EQ(live_int_option(caller, SRTO_CRYPTOMODE), 2);
        REQUIRE_EQ(live_int_option(accepted, SRTO_CRYPTOMODE), 2);
        REQUIRE_EQ(live_int_option(caller, SRTO_PBKEYLEN), 32);
        REQUIRE_EQ(live_int_option(accepted, SRTO_PBKEYLEN), 32);
        REQUIRE_EQ(live_int_option(caller, SRTO_SNDKMSTATE), SRT_KM_S_SECURED);
        REQUIRE_EQ(live_int_option(caller, SRTO_RCVKMSTATE), SRT_KM_S_SECURED);
        REQUIRE_EQ(
            live_int_option(accepted, SRTO_SNDKMSTATE), SRT_KM_S_SECURED);
        REQUIRE_EQ(
            live_int_option(accepted, SRTO_RCVKMSTATE), SRT_KM_S_SECURED);

        // Closing the accepted child must not close the listener's shared UDP
        // channel so the second iteration connects cleanly.
        guard.close_now(accepted);
        guard.close_now(caller);
    }
}

TEST(peerauth_v2_live_listener_opens_a_setup_only_for_a_cookie_it_issued)
{
    // A well-formed M1 from a pinned key must still prove return routability.
    // The listener answers it only when it is addressed to the discovery
    // socket ID and carries the cookie issued to that source.
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    constexpr SuiteId suite = SuiteId::x25519_mlkem768_sha384;
    const auto listener_id = make_seed_identity(provider, suite);
    const auto caller_id = make_seed_identity(provider, suite);

    SRTSOCKET listener = guard.make_socket();
    configure_seed_endpoint(listener, listener_id, *caller_id.creds);
    const sockaddr_in listen_addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 4), 0);
    const auto server = IpEndpoint::loopback(ntohs(listen_addr.sin_port));

    UdpSocket raw;
    REQUIRE_EQ(raw.bind(IpEndpoint::loopback()), Error::none);
    std::array<std::byte, 65536> reply {};
    const auto reply_size_within = [&raw, &reply](int milliseconds) {
        if (!raw.wait_readable(milliseconds).ready) {
            return std::size_t {0};
        }
        const auto received = raw.receive_from(reply);
        return received ? received.bytes_transferred : std::size_t {0};
    };
    const auto write_u32 = [](std::span<std::byte> bytes, std::size_t offset,
                               std::uint32_t value) {
        for (std::size_t index = 0; index < 4U; ++index) {
            bytes[offset + index] =
                static_cast<std::byte>((value >> (24U - 8U * index)) & 0xffU);
        }
    };

    // Ordinary induction, to learn the discovery socket ID and a real cookie.
    constexpr std::uint32_t caller_socket = 0x10203041U;
    constexpr std::size_t header_size = 16U;
    Handshake induction {};
    induction.version = handshake_version_4;
    induction.extension_field = 2U;
    induction.initial_sequence = SequenceNumber {1U};
    induction.maximum_transmission_unit = 1400U;
    induction.request = HandshakeRequest::induction;
    induction.socket_id = caller_socket;
    std::array<std::byte, header_size + handshake_size> induction_packet {};
    induction_packet[0] = std::byte {0x80};
    REQUIRE_EQ(encode_handshake(induction,
                   std::span<std::byte>(induction_packet).subspan(header_size)),
        Error::none);
    REQUIRE(raw.send_to(induction_packet, server));
    const std::size_t induction_reply = reply_size_within(2000);
    REQUIRE(induction_reply >= induction_packet.size());
    const auto decoded = decode_handshake(
        std::span<const std::byte>(reply.data(), induction_reply)
            .subspan(header_size));
    REQUIRE(decoded);
    const std::uint32_t discovery_socket = decoded.handshake.socket_id;
    const std::uint32_t cookie = decoded.handshake.syn_cookie;
    REQUIRE(discovery_socket != 0U);
    REQUIRE(cookie != 0U);

    TrustedPinV2 listener_pin {};
    REQUIRE_EQ(
        TrustedPinV2::create(provider, suite,
            listener_id.creds->static_public_key_t(),
            listener_id.creds->static_encapsulation_key_pq(), listener_pin),
        Error::none);
    const auto make_m1 = [&](std::uint32_t with_cookie) {
        HandshakeV2Config config {};
        config.is_caller = true;
        config.suite_id = suite;
        config.local_credentials = caller_id.creds;
        config.trusted_pins = {listener_pin};
        config.local_socket_id = caller_socket;
        config.listener_discovery_socket_id = discovery_socket;
        config.initial_seq_31 = 1U;
        config.syn_cookie = with_cookie;
        PeerAuthenticationV2Handshake handshake(provider);
        REQUIRE_EQ(handshake.configure(config), Error::none);
        auto started = handshake.start_caller(SteadyClock::now());
        REQUIRE_EQ(started.error, Error::none);
        REQUIRE(!started.outgoing.empty());
        return started.outgoing.front();
    };

    // Right cookie, but addressed past the discovery socket ID: this used to
    // skip the cookie check and open a setup slot.
    auto off_target = make_m1(cookie);
    write_u32(off_target, 12U, discovery_socket ^ 0x20000000U);
    REQUIRE(raw.send_to(off_target, server));
    REQUIRE_EQ(reply_size_within(300), 0U);

    // No cookie at all behind another socket ID.
    auto no_cookie = make_m1(0x5a5a5a5aU);
    write_u32(no_cookie, 12U, discovery_socket ^ 0x20000000U);
    REQUIRE(raw.send_to(no_cookie, server));
    REQUIRE_EQ(reply_size_within(300), 0U);

    // Wrong cookie on the discovery socket ID.
    REQUIRE(raw.send_to(make_m1(cookie ^ 0x00010000U), server));
    REQUIRE_EQ(reply_size_within(300), 0U);

    // The cookie this listener issued, on the discovery socket ID, is answered.
    REQUIRE(raw.send_to(make_m1(cookie), server));
    REQUIRE(reply_size_within(2000) > 0U);
}

TEST(peerauth_v2_live_caller_multi_pin_rollover_and_expired_binding_set)
{
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const SuiteId suite = SuiteId::x25519_mlkem768_sha384;
    const auto caller_id = make_seed_identity(provider, suite);
    const auto listener_old_id = make_seed_identity(provider, suite);
    const auto listener_new_id = make_seed_identity(provider, suite);

    auto make_entry = [](const PeerCredentialsV2& creds) {
        SimBindingKeyEntry2 entry {};
        entry.key_id = creds.key_id();
        entry.suite_id = creds.suite_id();
        entry.static_pk_t.assign(creds.static_public_key_t().begin(),
            creds.static_public_key_t().end());
        entry.static_ek_pq.assign(creds.static_encapsulation_key_pq().begin(),
            creds.static_encapsulation_key_pq().end());
        return entry;
    };

    const auto now_unix = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());

    const SRTSOCKET listener = guard.make_socket();
    const SRTSOCKET caller = guard.make_socket();
    configure_seed_endpoint(listener, listener_new_id, *caller_id.creds);

    // Configure caller with credentials + multi-key sim-binding-set-2 holding
    // {caller_id (own key), listener_old_id, listener_new_id}. Caller must skip
    // its own key and roll over from listener_old_id to listener_new_id.
    const std::int32_t suite_val = static_cast<std::int32_t>(suite);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                   &suite_val, static_cast<int>(sizeof(suite_val))),
        0);
    ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 creds {};
    creds.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
    creds.struct_size = static_cast<std::uint32_t>(sizeof(creds));
    creds.suite_id = static_cast<std::uint16_t>(suite);
    creds.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_SEEDS;
    creds.classical_private_key =
        reinterpret_cast<const std::uint8_t*>(caller_id.classical_sk.data());
    creds.classical_private_key_len = caller_id.classical_sk.size();
    creds.mlkem_seed =
        reinterpret_cast<const std::uint8_t*>(caller_id.mlkem_seed.data());
    creds.mlkem_seed_len = caller_id.mlkem_seed.size();
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                   &creds, static_cast<int>(sizeof(creds))),
        0);

    SimBindingSet2 bset {};
    bset.workspace_id = "ws-live-rollover";
    bset.binding_set_id = "bs-live-rollover";
    bset.binding_generation = 1ULL;
    bset.state = sim_binding_set_state_active;
    bset.not_after_unix_sec = now_unix + 3600ULL;
    bset.keys = {make_entry(*caller_id.creds),
        make_entry(*listener_old_id.creds), make_entry(*listener_new_id.creds)};
    std::vector<std::byte> bset_blob;
    REQUIRE_EQ(
        serialize_sim_binding_set_2(provider, bset, bset_blob), Error::none);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   bset_blob.data(), static_cast<int>(bset_blob.size())),
        0);

    const sockaddr_in listen_addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const int rc =
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listen_addr),
            static_cast<int>(sizeof(listen_addr)));
    if (rc != 0) {
        SRTSOCKET l = listener;
        guard.close_now(l);
    }
    accept_thread.join();
    REQUIRE_EQ(rc, 0);
    const SRTSOCKET child = accepted.load();
    REQUIRE(child != SRT_INVALID_SOCK);
    guard.track(child);

    std::array<std::uint8_t, 32> peer_kid {};
    int peer_kid_len = static_cast<int>(peer_kid.size());
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   peer_kid.data(), &peer_kid_len),
        0);
    REQUIRE_EQ(peer_kid_len, 32);
    REQUIRE(std::memcmp(
                peer_kid.data(), listener_new_id.creds->key_id().data(), 32U)
        == 0);

    constexpr char msg[] = "rollover-ok";
    REQUIRE_EQ(srt_send(caller, msg, static_cast<int>(sizeof(msg))),
        static_cast<int>(sizeof(msg)));
    std::array<char, 1500> rx {};
    REQUIRE_EQ(srt_recv(child, rx.data(), static_cast<int>(rx.size())),
        static_cast<int>(sizeof(msg)));
    REQUIRE_EQ(std::memcmp(rx.data(), msg, sizeof(msg)), 0);

    // A binding set that expires between srt_setsockflag() and srt_connect()
    // must fail closed at connect time with SRT_ESECFAIL.
    const SRTSOCKET expiring_caller = guard.make_socket();
    REQUIRE_EQ(
        srt_setsockflag(expiring_caller, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
            &suite_val, static_cast<int>(sizeof(suite_val))),
        0);
    REQUIRE_EQ(
        srt_setsockflag(expiring_caller, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
            &creds, static_cast<int>(sizeof(creds))),
        0);
    const auto expiry_unix =
        static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count())
        + 2ULL;
    SimBindingSet2 short_lived {};
    short_lived.workspace_id = "ws-live-expiry";
    short_lived.binding_set_id = "bs-live-expiry";
    short_lived.binding_generation = 1ULL;
    short_lived.state = sim_binding_set_state_active;
    short_lived.not_after_unix_sec = expiry_unix;
    short_lived.keys = {make_entry(*listener_new_id.creds)};
    std::vector<std::byte> short_blob;
    REQUIRE_EQ(serialize_sim_binding_set_2(provider, short_lived, short_blob),
        Error::none);
    REQUIRE_EQ(
        srt_setsockflag(expiring_caller, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
            short_blob.data(), static_cast<int>(short_blob.size())),
        0);

    while (static_cast<std::uint64_t>(
               std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count())
        < expiry_unix) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    REQUIRE_EQ(srt_connect(expiring_caller,
                   reinterpret_cast<const sockaddr*>(&listen_addr),
                   static_cast<int>(sizeof(listen_addr))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
}

TEST(peerauth_v2_live_caller_multi_pin_connects_over_a_slow_path)
{
    // The listener holds the first of two trusted pins, and every datagram
    // takes 300 ms each way, so its replies arrive after the caller has
    // started the attempt for the second pin. The first attempt must still
    // complete: each pin attempt is a separate setup on the listener.
    SrtSessionGuard guard;
    CryptoProvider& provider = default_crypto_provider();
    const SuiteId suite = SuiteId::x25519_mlkem768_sha384;
    const auto caller_id = make_seed_identity(provider, suite);
    const auto listener_id = make_seed_identity(provider, suite);
    const auto other_id = make_seed_identity(provider, suite);

    auto make_entry = [](const PeerCredentialsV2& creds) {
        SimBindingKeyEntry2 entry {};
        entry.key_id = creds.key_id();
        entry.suite_id = creds.suite_id();
        entry.static_pk_t.assign(creds.static_public_key_t().begin(),
            creds.static_public_key_t().end());
        entry.static_ek_pq.assign(creds.static_encapsulation_key_pq().begin(),
            creds.static_encapsulation_key_pq().end());
        return entry;
    };

    const SRTSOCKET listener = guard.make_socket();
    const SRTSOCKET caller = guard.make_socket();
    configure_seed_endpoint(listener, listener_id, *caller_id.creds);
    // Start from a working single-pin setup, then widen the trusted set.
    configure_seed_endpoint(caller, caller_id, *listener_id.creds);
    set_live_option(caller, SRTO_CONNTIMEO, 10000);
    for (const auto socket : {listener, caller}) {
        set_live_option(socket, SRTO_RCVTIMEO, 5000);
    }

    SimBindingSet2 bset {};
    bset.workspace_id = "ws-live-slow-path";
    bset.binding_set_id = "bs-live-slow-path";
    bset.binding_generation = 1ULL;
    bset.state = sim_binding_set_state_active;
    bset.not_after_unix_sec =
        static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count())
        + 3600ULL;
    bset.keys = {make_entry(*listener_id.creds), make_entry(*other_id.creds)};
    std::vector<std::byte> bset_blob;
    REQUIRE_EQ(
        serialize_sim_binding_set_2(provider, bset, bset_blob), Error::none);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                   bset_blob.data(), static_cast<int>(bset_blob.size())),
        0);

    auto addr = bind_ipv4_loopback(listener);
    REQUIRE_EQ(srt_listen(listener, 2), 0);
    const auto server = IpEndpoint::loopback(ntohs(addr.sin_port));
    UdpSocket relay;
    REQUIRE_EQ(relay.bind(IpEndpoint::loopback()), Error::none);
    const auto bound = relay.local_endpoint();
    REQUIRE(bound);
    addr.sin_port = htons(bound.endpoint.port);

    std::jthread forward([&](std::stop_token stop) {
        struct Held {
            std::chrono::steady_clock::time_point release;
            std::vector<std::byte> bytes;
            bool to_server = false;
        };
        std::vector<Held> held;
        IpEndpoint client {};
        std::array<std::byte, 65536> packet {};
        while (!stop.stop_requested()) {
            if (relay.wait_readable(5).ready) {
                const auto result = relay.receive_from(packet);
                if (result && result.bytes_transferred != 0U) {
                    const bool reverse = result.peer == server;
                    if (!reverse) {
                        client = result.peer;
                    }
                    held.push_back(Held {std::chrono::steady_clock::now()
                            + std::chrono::milliseconds(300),
                        std::vector<std::byte>(packet.begin(),
                            packet.begin()
                                + static_cast<std::ptrdiff_t>(
                                    result.bytes_transferred)),
                        !reverse});
                }
            }
            const auto now = std::chrono::steady_clock::now();
            std::size_t sent = 0U;
            while (sent < held.size() && held[sent].release <= now) {
                (void)relay.send_to(
                    held[sent].bytes, held[sent].to_server ? server : client);
                ++sent;
            }
            held.erase(
                held.begin(), held.begin() + static_cast<std::ptrdiff_t>(sent));
        }
    });

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const int rc = srt_connect(caller, reinterpret_cast<const sockaddr*>(&addr),
        static_cast<int>(sizeof(addr)));
    if (rc != 0) {
        SRTSOCKET l = listener;
        guard.close_now(l);
    }
    accept_thread.join();
    REQUIRE_EQ(rc, 0);
    const SRTSOCKET child = accepted.load();
    REQUIRE(child != SRT_INVALID_SOCK);
    guard.track(child);

    std::array<std::uint8_t, 32> peer_kid {};
    int peer_kid_len = static_cast<int>(peer_kid.size());
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                   peer_kid.data(), &peer_kid_len),
        0);
    REQUIRE_EQ(peer_kid_len, 32);
    REQUIRE(
        std::memcmp(peer_kid.data(), listener_id.creds->key_id().data(), 32U)
        == 0);

    constexpr char msg[] = "slow-path-ok";
    REQUIRE_EQ(srt_send(caller, msg, static_cast<int>(sizeof(msg))),
        static_cast<int>(sizeof(msg)));
    std::array<char, 1500> rx {};
    REQUIRE_EQ(srt_recv(child, rx.data(), static_cast<int>(rx.size())),
        static_cast<int>(sizeof(msg)));
    REQUIRE_EQ(std::memcmp(rx.data(), msg, sizeof(msg)), 0);
}
