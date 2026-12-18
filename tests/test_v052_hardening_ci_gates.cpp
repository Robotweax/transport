#include "test.hpp"

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/live.hpp"
#include "robotweax/srt/timing.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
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

using namespace robotweax::srt;

namespace {

struct SrtCleanupGuard {
    std::vector<SRTSOCKET> handles;
    bool initialized = false;

    SrtCleanupGuard()
    {
        REQUIRE_EQ(srt_startup(), 0);
        initialized = true;
    }

    ~SrtCleanupGuard()
    {
        for (auto it = handles.rbegin(); it != handles.rend(); ++it) {
            if (*it != SRT_INVALID_SOCK) {
                (void)srt_close(*it);
            }
        }
        if (initialized) {
            (void)srt_cleanup();
        }
    }

    SRTSOCKET track(SRTSOCKET s)
    {
        if (s != SRT_INVALID_SOCK) {
            handles.push_back(s);
        }
        return s;
    }
};

sockaddr_in loopback_addr(std::uint16_t port = 0) noexcept
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
struct P256TestKey {
    std::array<std::byte, 32> scalar {};
    std::array<std::byte, 64> pub {};
};

P256TestKey make_p256_test_key(std::uint8_t seed)
{
    P256TestKey kp;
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
    return kp;
}
#endif

struct HandshakeWireObservation {
    std::mutex mutex;
    bool saw_hsreq = false;
    bool saw_hsrsp = false;
    bool caller_secdist = false;
    bool listener_secdist = false;
    std::uint32_t post_hs_kmreq = 0;
    std::uint32_t hs_reject_type = 0;
};

void inspect_wire_datagram(std::span<const std::byte> datagram,
    bool from_caller, HandshakeWireObservation& obs) noexcept
{
    const auto hs = decode_handshake_datagram(datagram);
    if (hs) {
        std::lock_guard lock(obs.mutex);
        constexpr auto secdist_flag = static_cast<std::uint32_t>(
            HandshakeExtensionFlag::distinct_encryption_keys);
        if (hs.message.has_handshake_extension) {
            if (from_caller
                && hs.message.extension_type
                    == HandshakeExtensionType::handshake_request) {
                obs.saw_hsreq = true;
                obs.caller_secdist =
                    (hs.message.extension_parameters.flags & secdist_flag)
                    != 0U;
            } else if (!from_caller
                && hs.message.extension_type
                    == HandshakeExtensionType::handshake_response) {
                obs.saw_hsrsp = true;
                obs.listener_secdist =
                    (hs.message.extension_parameters.flags & secdist_flag)
                    != 0U;
            }
        }
        const auto request_code =
            static_cast<std::int32_t>(hs.message.packet.request);
        if (!from_caller && request_code >= 1000) {
            obs.hs_reject_type = static_cast<std::uint32_t>(request_code);
        }
        return;
    }
    const auto decoded = decode_packet(datagram);
    if (decoded && decoded.packet.kind == PacketKind::control
        && decoded.packet.control.type == ControlType::user_defined
        && decoded.packet.control.subtype == key_material_request_subtype) {
        std::lock_guard lock(obs.mutex);
        ++obs.post_hs_kmreq;
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
bool force_secdist_in_hsreq(std::span<std::byte> datagram) noexcept
{
    constexpr std::size_t extensions_offset = 16U + 48U;
    if (datagram.size() < extensions_offset + 16U) {
        return false;
    }
    const auto decoded = decode_handshake_datagram(datagram);
    if (!decoded || !decoded.message.has_handshake_extension
        || decoded.message.extension_type
            != HandshakeExtensionType::handshake_request) {
        return false;
    }
    std::size_t pos = extensions_offset;
    while (pos + 4U <= datagram.size()) {
        const std::uint16_t type = static_cast<std::uint16_t>(
            (std::to_integer<std::uint16_t>(datagram[pos]) << 8U)
            | std::to_integer<std::uint16_t>(datagram[pos + 1U]));
        const std::uint16_t words = static_cast<std::uint16_t>(
            (std::to_integer<std::uint16_t>(datagram[pos + 2U]) << 8U)
            | std::to_integer<std::uint16_t>(datagram[pos + 3U]));
        const std::size_t length = static_cast<std::size_t>(words) * 4U;
        if (pos + 4U + length > datagram.size()) {
            return false;
        }
        if (type
                == static_cast<std::uint16_t>(
                    HandshakeExtensionType::handshake_request)
            && length >= 12U) {
            // HSREQ payload: [0..3]=version, [4..7]=flags (big-endian).
            // distinct_encryption_keys = 0x00000100u sits at bit 0 of byte 6.
            datagram[pos + 4U + 6U] |= std::byte {0x01U};
            return true;
        }
        pos += 4U + length;
    }
    return false;
}
#endif

enum class J03Scenario {
    std_ctr,
#ifdef ENABLE_AEAD_API_PREVIEW
    std_gcm,
#endif
    shared_hs_key,
    session_auth_v2,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    acp1,
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    peerauth_acp1,
    auth_group_bound_backup,
    auth_group_bound_broadcast,
#endif
    std_backup_group,
    std_broadcast_group,
};

struct J03Expected {
    bool expect_caller_secdist = false;
    bool expect_listener_secdist = false;
    bool expect_zero_post_hs_kmreq = false;
    bool expect_acp1_active = false;
    bool is_group = false;
    SRT_GROUP_TYPE group_type = SRT_GTYPE_UNDEFINED;
};

J03Expected expected_for(J03Scenario scenario) noexcept
{
    switch (scenario) {
    case J03Scenario::std_ctr:
#ifdef ENABLE_AEAD_API_PREVIEW
    case J03Scenario::std_gcm:
#endif
        return {true, true, true, false, false, SRT_GTYPE_UNDEFINED};
    case J03Scenario::shared_hs_key:
    case J03Scenario::session_auth_v2:
        return {false, false, false, false, false, SRT_GTYPE_UNDEFINED};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    case J03Scenario::acp1:
        return {false, false, false, true, false, SRT_GTYPE_UNDEFINED};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    case J03Scenario::peerauth_acp1:
        return {false, false, false, true, false, SRT_GTYPE_UNDEFINED};
    case J03Scenario::auth_group_bound_backup:
        return {false, false, false, true, true, SRT_GTYPE_BACKUP};
    case J03Scenario::auth_group_bound_broadcast:
        return {false, false, false, true, true, SRT_GTYPE_BROADCAST};
#endif
    case J03Scenario::std_backup_group:
        return {true, true, true, false, true, SRT_GTYPE_BACKUP};
    case J03Scenario::std_broadcast_group:
        return {true, true, true, false, true, SRT_GTYPE_BROADCAST};
    }
    return {};
}

void run_j03_scenario(J03Scenario scenario)
{
    const J03Expected expect = expected_for(scenario);
    SrtCleanupGuard guard;

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    const auto caller_kp = make_p256_test_key(1);
    const auto listener_kp = make_p256_test_key(2);
#endif
    constexpr char passphrase[] = "reg-j03-secdist-isolation-matrix";

    auto configure = [&](SRTSOCKET s, bool is_listener) {
        constexpr std::int32_t lat = 80;
        constexpr std::int32_t cto = 3'000;
        constexpr std::int32_t rto = 500;
        constexpr std::int32_t sto = 500;
        constexpr std::int32_t pbk = 16;
        constexpr std::int32_t one = 1;
        REQUIRE_EQ(srt_setsockflag(s, SRTO_LATENCY, &lat, sizeof(lat)), 0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_CONNTIMEO, &cto, sizeof(cto)), 0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_RCVTIMEO, &rto, sizeof(rto)), 0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_SNDTIMEO, &sto, sizeof(sto)), 0);
        REQUIRE_EQ(srt_setsockflag(
                       s, SRTO_PASSPHRASE, passphrase, sizeof(passphrase) - 1),
            0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_PBKEYLEN, &pbk, sizeof(pbk)), 0);
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_ENFORCEDENCRYPTION, &one, sizeof(one)), 0);

        if (expect.is_group && is_listener) {
            REQUIRE_EQ(
                srt_setsockflag(s, SRTO_GROUPCONNECT, &one, sizeof(one)), 0);
        }
#ifdef ENABLE_AEAD_API_PREVIEW
        const bool wants_gcm = (scenario == J03Scenario::std_gcm)
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
            || (scenario == J03Scenario::acp1)
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            || (scenario == J03Scenario::peerauth_acp1)
            || (scenario == J03Scenario::auth_group_bound_backup)
            || (scenario == J03Scenario::auth_group_bound_broadcast)
#endif
            ;
        if (wants_gcm) {
            constexpr std::int32_t gcm = 2;
            REQUIRE_EQ(
                srt_setsockflag(s, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        }
#endif
        if (scenario == J03Scenario::shared_hs_key) {
            REQUIRE_EQ(srt_setsockflag(s, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                           &one, sizeof(one)),
                0);
        }
        const bool wants_session_auth =
            (scenario == J03Scenario::session_auth_v2)
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
            || (scenario == J03Scenario::acp1)
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            || (scenario == J03Scenario::peerauth_acp1)
            || (scenario == J03Scenario::auth_group_bound_backup)
            || (scenario == J03Scenario::auth_group_bound_broadcast)
#endif
            ;
        if (wants_session_auth) {
            REQUIRE_EQ(srt_setsockflag(
                           s, SRTO_ROBOTWEAX_SESSIONAUTH, &one, sizeof(one)),
                0);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        if (scenario == J03Scenario::acp1) {
            REQUIRE_EQ(srt_setsockflag(
                           s, SRTO_ROBOTWEAX_ACP1_REQUIRED, &one, sizeof(one)),
                0);
        }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (scenario == J03Scenario::peerauth_acp1
            || scenario == J03Scenario::auth_group_bound_backup
            || scenario == J03Scenario::auth_group_bound_broadcast) {
            const auto& own = is_listener ? listener_kp : caller_kp;
            const auto& peer = is_listener ? caller_kp : listener_kp;
            REQUIRE_EQ(
                srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                    own.scalar.data(), static_cast<int>(own.scalar.size())),
                0);
            REQUIRE_EQ(srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                           peer.pub.data(), static_cast<int>(peer.pub.size())),
                0);
            REQUIRE_EQ(srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &one,
                           sizeof(one)),
                0);
        }
#endif
    };

    const SRTSOCKET listener = guard.track(srt_create_socket());
    REQUIRE(listener != SRT_INVALID_SOCK);
    configure(listener, true);

    sockaddr_in listen_addr = loopback_addr();
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&listen_addr),
                   static_cast<int>(sizeof(listen_addr))),
        0);
    int listen_len = static_cast<int>(sizeof(listen_addr));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listen_addr), &listen_len),
        0);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    // Wire-observing UDP relay between caller and listener.
    const IpEndpoint listener_ep =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));
    UdpSocket relay_front {IpAddressFamily::ipv4};
    UdpSocket relay_back {IpAddressFamily::ipv4};
    REQUIRE_EQ(relay_front.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(relay_back.bind(IpEndpoint::loopback()), Error::none);
    const auto front_ep = relay_front.local_endpoint();
    REQUIRE(front_ep);

    HandshakeWireObservation obs;
    std::atomic_bool stop_relay {false};
    std::thread relay_thread([&] {
        IpEndpoint caller_peer {};
        bool have_caller = false;
        std::array<std::byte, 2048> buf {};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {8};
        while (!stop_relay.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < deadline) {
            bool progress = false;
            const auto from_caller = relay_front.receive_from(buf);
            if (from_caller) {
                progress = true;
                caller_peer = from_caller.peer;
                have_caller = true;
                const auto pkt =
                    std::span {buf}.first(from_caller.bytes_transferred);
                inspect_wire_datagram(pkt, true, obs);
                (void)relay_back.send_to(pkt, listener_ep);
            }
            const auto from_listener = relay_back.receive_from(buf);
            if (from_listener && have_caller) {
                progress = true;
                const auto pkt =
                    std::span {buf}.first(from_listener.bytes_transferred);
                inspect_wire_datagram(pkt, false, obs);
                (void)relay_front.send_to(pkt, caller_peer);
            }
            if (!progress) {
                std::this_thread::sleep_for(std::chrono::microseconds {200});
            }
        }
    });

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });

    const SRTSOCKET caller =
        guard.track(expect.is_group ? srt_create_group(expect.group_type)
                                    : srt_create_socket());
    REQUIRE(caller != SRT_INVALID_SOCK);
    configure(caller, false);

    sockaddr_in relay_addr = loopback_addr(front_ep.endpoint.port);
    int connect_rc = SRT_ERROR;
    if (expect.is_group) {
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<sockaddr*>(&relay_addr),
            static_cast<int>(sizeof(relay_addr)));
        ep.weight = 100;
        connect_rc = srt_connect_group(caller, &ep, 1);
    } else {
        connect_rc =
            srt_connect(caller, reinterpret_cast<sockaddr*>(&relay_addr),
                static_cast<int>(sizeof(relay_addr)));
    }
    if (connect_rc == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    const SRTSOCKET server = guard.track(accepted.load());
    if (connect_rc == SRT_ERROR || server == SRT_INVALID_SOCK) {
        stop_relay.store(true, std::memory_order_release);
        relay_thread.join();
    }
    REQUIRE(connect_rc != SRT_ERROR);
    REQUIRE(server != SRT_INVALID_SOCK);

    std::int32_t km_state = -1;
    int km_len = static_cast<int>(sizeof(km_state));
    REQUIRE_EQ(srt_getsockflag(server, SRTO_KMSTATE, &km_state, &km_len), 0);
    REQUIRE_EQ(km_state, static_cast<std::int32_t>(SRT_KM_S_SECURED));

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    bool acp1_active = false;
    int acp1_len = static_cast<int>(sizeof(acp1_active));
    REQUIRE_EQ(srt_getsockflag(
                   server, SRTO_ROBOTWEAX_ACP1_ACTIVE, &acp1_active, &acp1_len),
        0);
    REQUIRE_EQ(acp1_active, expect.expect_acp1_active);
#endif

    // Exchange 10 live messages to prove post-handshake traffic is secured.
    std::array<char, 512> msg {};
    msg.fill('J');
    for (int i = 0; i < 10; ++i) {
        msg[0] = static_cast<char>('0' + i);
        REQUIRE_EQ(srt_sendmsg2(caller, msg.data(),
                       static_cast<int>(msg.size()), nullptr),
            static_cast<int>(msg.size()));
    }
    std::array<char, 1500> rcv {};
    for (int i = 0; i < 10; ++i) {
        msg[0] = static_cast<char>('0' + i);
        const int n = srt_recvmsg2(
            server, rcv.data(), static_cast<int>(rcv.size()), nullptr);
        REQUIRE_EQ(n, static_cast<int>(msg.size()));
        REQUIRE_EQ(std::memcmp(rcv.data(), msg.data(), msg.size()), 0);
    }

    stop_relay.store(true, std::memory_order_release);
    relay_thread.join();

    std::lock_guard lock(obs.mutex);
    REQUIRE(obs.saw_hsreq);
    REQUIRE(obs.saw_hsrsp);
    REQUIRE_EQ(obs.caller_secdist, expect.expect_caller_secdist);
    REQUIRE_EQ(obs.listener_secdist, expect.expect_listener_secdist);
    if (expect.expect_zero_post_hs_kmreq) {
        REQUIRE_EQ(obs.post_hs_kmreq, 0U);
    }
}

// ============================================================================
// REG-M-02: ISO/IEC 13818-1 + ISO/IEC 14496-10 H.264 Multi-PPS Analyzer
// ============================================================================

std::uint64_t fnv1a_64(std::span<const std::byte> data) noexcept
{
    std::uint64_t hash = 14695981039346656037ULL;
    for (const std::byte b : data) {
        hash ^= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(b));
        hash *= 1099511628211ULL;
    }
    return hash;
}

#if ROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER
std::uint32_t mpegts_crc32(std::span<const std::uint8_t> data) noexcept
{
    std::uint32_t crc = 0xffffffffU;
    for (const std::uint8_t byte : data) {
        crc ^= static_cast<std::uint32_t>(byte) << 24U;
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 0x80000000U) != 0U) {
                crc = (crc << 1U) ^ 0x04c11db7U;
            } else {
                crc <<= 1U;
            }
        }
    }
    return crc;
}
#endif

struct BitReader {
    std::span<const std::uint8_t> data;
    std::size_t bitpos = 0;

    bool read_bit(std::uint32_t& out) noexcept
    {
        if (bitpos >= data.size() * 8U) {
            return false;
        }
        out = (data[bitpos >> 3U] >> (7U - (bitpos & 7U))) & 1U;
        ++bitpos;
        return true;
    }

    bool read_bits(std::size_t count, std::uint32_t& out) noexcept
    {
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < count; ++i) {
            std::uint32_t bit = 0;
            if (!read_bit(bit)) {
                return false;
            }
            value = (value << 1U) | bit;
        }
        out = value;
        return true;
    }

    bool read_ue(std::uint32_t& out) noexcept
    {
        std::size_t zeros = 0;
        std::uint32_t bit = 0;
        while (read_bit(bit) && bit == 0U) {
            ++zeros;
            if (zeros > 31U) {
                return false;
            }
        }
        if (bit != 1U) {
            return false;
        }
        if (zeros == 0U) {
            out = 0U;
            return true;
        }
        std::uint32_t suffix = 0;
        if (!read_bits(zeros, suffix)) {
            return false;
        }
        out = ((1U << zeros) - 1U) + suffix;
        return true;
    }
};

std::vector<std::uint8_t> ebsp_to_rbsp(std::span<const std::uint8_t> nal_body)
{
    std::vector<std::uint8_t> out;
    out.reserve(nal_body.size());
    for (std::size_t i = 0; i < nal_body.size();) {
        if (i + 2U < nal_body.size() && nal_body[i] == 0U
            && nal_body[i + 1U] == 0U && nal_body[i + 2U] == 3U) {
            out.push_back(0U);
            out.push_back(0U);
            i += 3U;
        } else {
            out.push_back(nal_body[i]);
            ++i;
        }
    }
    return out;
}

struct MultiPpsAnalysis {
    std::size_t ts_packets = 0;
    std::size_t cc_errors = 0;
    std::map<std::uint16_t, std::size_t> pid_counts;
    std::vector<std::uint8_t> h264_es;
    std::vector<std::vector<std::uint8_t>> nals;
    std::set<std::uint32_t> defined_sps;
    std::set<std::uint32_t> defined_pps;
    std::map<std::uint32_t, std::size_t> slice_counts_by_pps;
    std::size_t mid_gop_pps_count = 0;
    std::size_t unresolved_pps_refs = 0;
    std::size_t parse_errors = 0;
};

MultiPpsAnalysis analyze_mpegts_multipps(
    std::span<const std::uint8_t> ts, std::uint16_t video_pid = 256U)
{
    MultiPpsAnalysis result;
    REQUIRE_EQ(ts.size() % 188U, 0U);
    result.ts_packets = ts.size() / 188U;

    std::map<std::uint16_t, std::uint8_t> last_cc;
    bool in_pes = false;

    for (std::size_t k = 0; k < result.ts_packets; ++k) {
        const auto pkt = ts.subspan(k * 188U, 188U);
        REQUIRE_EQ(pkt[0], 0x47U);
        const std::uint16_t pid =
            static_cast<std::uint16_t>(((pkt[1] & 0x1fU) << 8U) | pkt[2]);
        const bool pusi = (pkt[1] & 0x40U) != 0U;
        const std::uint8_t afc = (pkt[3] >> 4U) & 0x03U;
        const std::uint8_t cc = pkt[3] & 0x0fU;
        ++result.pid_counts[pid];

        if (pid != 0x1fffU) {
            const bool has_payload = (afc == 1U || afc == 3U);
            bool discontinuity = false;
            if ((afc == 2U || afc == 3U) && pkt[4] >= 1U) {
                discontinuity = (pkt[5] & 0x80U) != 0U;
            }
            const auto it = last_cc.find(pid);
            if (it != last_cc.end() && !discontinuity) {
                const std::uint8_t expected = has_payload
                    ? static_cast<std::uint8_t>((it->second + 1U) & 0x0fU)
                    : it->second;
                if (cc != expected) {
                    ++result.cc_errors;
                }
            }
            last_cc[pid] = cc;
        }

        if (pid != video_pid || (afc != 1U && afc != 3U)) {
            continue;
        }
        std::size_t payload_offset = 4U;
        if (afc == 3U) {
            payload_offset += 1U + static_cast<std::size_t>(pkt[4]);
        }
        if (payload_offset >= 188U) {
            continue;
        }
        auto payload = pkt.subspan(payload_offset);
        if (pusi) {
            if (payload.size() >= 9U && payload[0] == 0U && payload[1] == 0U
                && payload[2] == 1U) {
                const std::size_t pes_hdr_len = payload[8];
                const std::size_t es_off = 9U + pes_hdr_len;
                if (es_off <= payload.size()) {
                    const auto es_chunk = payload.subspan(es_off);
                    result.h264_es.insert(
                        result.h264_es.end(), es_chunk.begin(), es_chunk.end());
                    in_pes = true;
                }
            } else {
                result.h264_es.insert(
                    result.h264_es.end(), payload.begin(), payload.end());
            }
        } else if (in_pes) {
            result.h264_es.insert(
                result.h264_es.end(), payload.begin(), payload.end());
        }
    }

    // Scan Annex-B NAL units (3-byte 00 00 01 and 4-byte 00 00 00 01).
    std::vector<std::pair<std::size_t, std::size_t>> starts;
    const auto& es = result.h264_es;
    for (std::size_t i = 0; i + 3U < es.size();) {
        if (es[i] == 0U && es[i + 1U] == 0U) {
            if (es[i + 2U] == 1U) {
                starts.emplace_back(i, 3U);
                i += 3U;
                continue;
            }
            if (i + 3U < es.size() && es[i + 2U] == 0U && es[i + 3U] == 1U) {
                starts.emplace_back(i, 4U);
                i += 4U;
                continue;
            }
        }
        ++i;
    }

    bool saw_idr = false;
    bool prev_was_non_idr_slice = false;
    for (std::size_t idx = 0; idx < starts.size(); ++idx) {
        const std::size_t body_start = starts[idx].first + starts[idx].second;
        const std::size_t end =
            idx + 1U < starts.size() ? starts[idx + 1U].first : es.size();
        if (body_start >= end) {
            continue;
        }
        std::vector<std::uint8_t> nal(
            es.begin() + body_start, es.begin() + end);
        const std::uint8_t nal_type = nal[0] & 0x1fU;
        const auto rbsp =
            ebsp_to_rbsp(std::span<const std::uint8_t>(nal).subspan(1U));
        BitReader reader {rbsp};

        if (nal_type == 7U) { // SPS
            std::uint32_t profile_idc = 0;
            std::uint32_t constraint = 0;
            std::uint32_t level_idc = 0;
            std::uint32_t sps_id = 0;
            if (reader.read_bits(8U, profile_idc)
                && reader.read_bits(8U, constraint)
                && reader.read_bits(8U, level_idc) && reader.read_ue(sps_id)) {
                result.defined_sps.insert(sps_id);
            } else {
                ++result.parse_errors;
            }
            prev_was_non_idr_slice = false;
        } else if (nal_type == 8U) { // PPS
            std::uint32_t pps_id = 0;
            std::uint32_t sps_id = 0;
            if (reader.read_ue(pps_id) && reader.read_ue(sps_id)) {
                result.defined_pps.insert(pps_id);
                if (saw_idr && prev_was_non_idr_slice) {
                    ++result.mid_gop_pps_count;
                }
            } else {
                ++result.parse_errors;
            }
        } else if (nal_type == 1U || nal_type == 5U) { // Coded slice
            std::uint32_t first_mb = 0;
            std::uint32_t slice_type = 0;
            std::uint32_t pps_id = 0;
            if (reader.read_ue(first_mb) && reader.read_ue(slice_type)
                && reader.read_ue(pps_id)) {
                ++result.slice_counts_by_pps[pps_id];
                if (!result.defined_pps.contains(pps_id)) {
                    ++result.unresolved_pps_refs;
                }
            } else {
                ++result.parse_errors;
            }
            if (nal_type == 5U) {
                saw_idr = true;
                prev_was_non_idr_slice = false;
            } else {
                prev_was_non_idr_slice = true;
            }
        }
        result.nals.push_back(std::move(nal));
    }

    return result;
}

std::vector<std::uint8_t> load_multipps_fixture()
{
    const std::filesystem::path path =
        std::filesystem::path(ROBOTWEAX_SRT_TEST_SOURCE_DIR) / "tests"
        / "fixtures" / "multi_pps_ci_minimal_4s.ts";
    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.good());
    std::vector<std::uint8_t> data(
        (std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE_EQ(data.size(), 246'280U);
    return data;
}

#if ROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER
std::array<std::uint8_t, 188> make_psi_ts_packet(std::uint16_t pid,
    std::uint8_t cc, std::span<const std::uint8_t> section_without_crc)
{
    std::array<std::uint8_t, 188> pkt {};
    pkt.fill(0xffU);
    pkt[0] = 0x47U;
    pkt[1] = static_cast<std::uint8_t>(0x40U | ((pid >> 8U) & 0x1fU));
    pkt[2] = static_cast<std::uint8_t>(pid & 0xffU);
    pkt[3] = static_cast<std::uint8_t>(0x10U | (cc & 0x0fU));
    pkt[4] = 0x00U; // pointer_field
    REQUIRE(5U + section_without_crc.size() + 4U <= 188U);
    std::copy(section_without_crc.begin(), section_without_crc.end(),
        pkt.begin() + 5);
    const std::uint32_t crc = mpegts_crc32(section_without_crc);
    const std::size_t crc_off = 5U + section_without_crc.size();
    pkt[crc_off + 0U] = static_cast<std::uint8_t>((crc >> 24U) & 0xffU);
    pkt[crc_off + 1U] = static_cast<std::uint8_t>((crc >> 16U) & 0xffU);
    pkt[crc_off + 2U] = static_cast<std::uint8_t>((crc >> 8U) & 0xffU);
    pkt[crc_off + 3U] = static_cast<std::uint8_t>(crc & 0xffU);
    return pkt;
}

// Multiplexes Service 101 (from multi_pps_ci_minimal_4s.ts) with an unselected
// Service 202 (PMT PID 4097, video PID 512, audio PID 513) into a valid MPTS.
std::vector<std::uint8_t> build_two_service_mpts(
    std::span<const std::uint8_t> svc101_ts)
{
    const std::vector<std::uint8_t> pat_sec {
        0x00U, // table_id = PAT
        0xb0U,
        0x11U, // section_length = 17 (5 + 2*4 + 4 CRC)
        0x00U,
        0x01U, // transport_stream_id = 1
        0xc1U, // version 0, current_next = 1
        0x00U,
        0x00U, // section_number, last_section_number
        // Program 101 -> PMT PID 4096 (0x1000)
        0x00U,
        0x65U,
        0xf0U,
        0x00U,
        // Program 202 -> PMT PID 4097 (0x1001)
        0x00U,
        0xcaU,
        0xf0U,
        0x01U,
    };
    const std::vector<std::uint8_t> pmt202_sec {
        0x02U, // table_id = PMT
        0xb0U,
        0x17U, // section_length = 23 (9 + 2*5 + 4 CRC)
        0x00U,
        0xcaU, // program_number = 202
        0xc1U, // version 0, current_next = 1
        0x00U,
        0x00U, // section_number, last_section_number
        0xe2U,
        0x00U, // PCR_PID = 512 (0x0200)
        0xf0U,
        0x00U, // program_info_length = 0
        // Video ES: stream_type=0x1B (H.264), PID=512 (0x0200)
        0x1bU,
        0xe2U,
        0x00U,
        0xf0U,
        0x00U,
        // Audio ES: stream_type=0x0F (AAC), PID=513 (0x0201)
        0x0fU,
        0xe2U,
        0x01U,
        0xf0U,
        0x00U,
    };

    auto make_es_dummy = [](std::uint16_t pid, std::uint8_t cc,
                             std::uint8_t fill) {
        std::array<std::uint8_t, 188> pkt {};
        pkt.fill(fill);
        pkt[0] = 0x47U;
        pkt[1] = static_cast<std::uint8_t>((pid >> 8U) & 0x1fU);
        pkt[2] = static_cast<std::uint8_t>(pid & 0xffU);
        pkt[3] = static_cast<std::uint8_t>(0x10U | (cc & 0x0fU));
        return pkt;
    };

    std::vector<std::uint8_t> mpts;
    mpts.reserve(svc101_ts.size() + svc101_ts.size() / 2U);

    std::uint8_t pat_cc = 0;
    std::uint8_t pmt202_cc = 0;
    std::uint8_t vid202_cc = 0;
    std::uint8_t aud202_cc = 0;
    const std::size_t n_pkts = svc101_ts.size() / 188U;
    for (std::size_t k = 0; k < n_pkts; ++k) {
        const auto pkt = svc101_ts.subspan(k * 188U, 188U);
        const std::uint16_t pid =
            static_cast<std::uint16_t>(((pkt[1] & 0x1fU) << 8U) | pkt[2]);
        if (pid == 0U) {
            const auto pat_pkt = make_psi_ts_packet(0U, pat_cc++, pat_sec);
            mpts.insert(mpts.end(), pat_pkt.begin(), pat_pkt.end());
            const auto pmt202_pkt =
                make_psi_ts_packet(4097U, pmt202_cc++, pmt202_sec);
            mpts.insert(mpts.end(), pmt202_pkt.begin(), pmt202_pkt.end());
        } else {
            mpts.insert(mpts.end(), pkt.begin(), pkt.end());
            if ((k % 4U) == 0U) {
                const auto v202 = make_es_dummy(512U, vid202_cc++, 0xaaU);
                mpts.insert(mpts.end(), v202.begin(), v202.end());
            } else if ((k % 7U) == 0U) {
                const auto a202 = make_es_dummy(513U, aud202_cc++, 0x55U);
                mpts.insert(mpts.end(), a202.begin(), a202.end());
            }
        }
    }
    return mpts;
}
#endif

std::vector<std::uint8_t> stream_ts_over_loopback_srt(
    std::span<const std::uint8_t> input_ts, std::string_view sender_filter)
{
    SrtCleanupGuard guard;
    const SRTSOCKET listener = guard.track(srt_create_socket());
    const SRTSOCKET caller = guard.track(srt_create_socket());
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE(caller != SRT_INVALID_SOCK);

    constexpr std::int32_t lat = 60;
    constexpr std::int32_t cto = 3'000;
    constexpr std::int32_t rto = 400;
    constexpr std::int32_t sto = 1'000;
    constexpr std::int32_t tlpktdrop = 0;
    for (const SRTSOCKET s : {listener, caller}) {
        REQUIRE_EQ(srt_setsockflag(s, SRTO_LATENCY, &lat, sizeof(lat)), 0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_CONNTIMEO, &cto, sizeof(cto)), 0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_RCVTIMEO, &rto, sizeof(rto)), 0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_SNDTIMEO, &sto, sizeof(sto)), 0);
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_TLPKTDROP, &tlpktdrop, sizeof(tlpktdrop)),
            0);
    }
    if (!sender_filter.empty()) {
        REQUIRE_EQ(
            srt_setsockflag(caller, SRTO_PACKETFILTER, sender_filter.data(),
                static_cast<int>(sender_filter.size())),
            0);
    }

    sockaddr_in listen_addr = loopback_addr();
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&listen_addr),
                   static_cast<int>(sizeof(listen_addr))),
        0);
    int len = static_cast<int>(sizeof(listen_addr));
    REQUIRE_EQ(srt_getsockname(
                   listener, reinterpret_cast<sockaddr*>(&listen_addr), &len),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const int connect_rc =
        srt_connect(caller, reinterpret_cast<sockaddr*>(&listen_addr),
            static_cast<int>(sizeof(listen_addr)));
    if (connect_rc == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();
    REQUIRE_EQ(connect_rc, 0);
    const SRTSOCKET server = guard.track(accepted.load());
    REQUIRE(server != SRT_INVALID_SOCK);

    std::vector<std::uint8_t> received;
    received.reserve(input_ts.size());
    std::atomic_bool sender_done {false};
    std::thread recv_thread([&] {
        std::array<char, 1500> buf {};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {10};
        while (std::chrono::steady_clock::now() < deadline) {
            const int n =
                srt_recvmsg(server, buf.data(), static_cast<int>(buf.size()));
            if (n > 0) {
                received.insert(received.end(),
                    reinterpret_cast<const std::uint8_t*>(buf.data()),
                    reinterpret_cast<const std::uint8_t*>(buf.data()) + n);
                continue;
            }
            const int err = srt_getlasterror(nullptr);
            if (err == SRT_ECONNLOST || err == SRT_EINVSOCK) {
                break;
            }
            if (sender_done.load(std::memory_order_acquire)
                && err == SRT_EASYNCRCV) {
                break;
            }
        }
    });

    // Send 7 TS packets (1316 B) per SRT live message.
    constexpr std::size_t chunk_bytes = 7U * 188U;
    for (std::size_t off = 0; off < input_ts.size(); off += chunk_bytes) {
        const std::size_t n = std::min(chunk_bytes, input_ts.size() - off);
        REQUIRE_EQ(srt_sendmsg2(caller,
                       reinterpret_cast<const char*>(input_ts.data() + off),
                       static_cast<int>(n), nullptr),
            static_cast<int>(n));
    }
    // Wait for sender ring to drain before closing so receiver sees all packets.
    const auto drain_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {5};
    while (std::chrono::steady_clock::now() < drain_deadline) {
        std::int32_t snddata = 0;
        int sz = static_cast<int>(sizeof(snddata));
        if (srt_getsockflag(caller, SRTO_SNDDATA, &snddata, &sz) == 0
            && snddata == 0) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    // Allow TSBPD delivery delay + margin to flush to receiver.
    std::this_thread::sleep_for(std::chrono::milliseconds {140});
    sender_done.store(true, std::memory_order_release);
    REQUIRE_EQ(srt_close(caller), 0);
    guard.handles.erase(
        std::remove(guard.handles.begin(), guard.handles.end(), caller),
        guard.handles.end());
    recv_thread.join();

    return received;
}

} // namespace

// ============================================================================
// REG-J-03: Wire-Level SECDIST Isolation Matrix & ACP1 Guard Ordering
// ============================================================================

TEST(reg_j03_secdist_wire_isolation_matrix)
{
    run_j03_scenario(J03Scenario::std_ctr);
#ifdef ENABLE_AEAD_API_PREVIEW
    run_j03_scenario(J03Scenario::std_gcm);
#endif
    run_j03_scenario(J03Scenario::shared_hs_key);
    run_j03_scenario(J03Scenario::session_auth_v2);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    run_j03_scenario(J03Scenario::acp1);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    run_j03_scenario(J03Scenario::peerauth_acp1);
    run_j03_scenario(J03Scenario::auth_group_bound_backup);
    run_j03_scenario(J03Scenario::auth_group_bound_broadcast);
#endif
    run_j03_scenario(J03Scenario::std_backup_group);
    run_j03_scenario(J03Scenario::std_broadcast_group);
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
TEST(reg_j03_listener_acp1_policy_runs_before_km_acceptance)
{
    SrtCleanupGuard guard;
    const SRTSOCKET listener = guard.track(srt_create_socket());
    const SRTSOCKET caller = guard.track(srt_create_socket());
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE(caller != SRT_INVALID_SOCK);

    constexpr char listener_pass[] = "reg-j03-listener-acp1-secret";
    constexpr char wrong_caller_pass[] = "reg-j03-different-caller-pass";
    constexpr std::int32_t pbk = 16;
    constexpr std::int32_t one = 1;
    constexpr std::int32_t cto = 2'000;

    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO, &cto, sizeof(cto)), 0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE, listener_pass,
                   sizeof(listener_pass) - 1),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PBKEYLEN, &pbk, sizeof(pbk)), 0);
    REQUIRE_EQ(
        srt_setsockflag(listener, SRTO_ENFORCEDENCRYPTION, &one, sizeof(one)),
        0);
#ifdef ENABLE_AEAD_API_PREVIEW
    constexpr std::int32_t gcm = 2;
    REQUIRE_EQ(
        srt_setsockflag(listener, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
#endif
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_ROBOTWEAX_SESSIONAUTH, &one, sizeof(one)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_ROBOTWEAX_ACP1_REQUIRED, &one, sizeof(one)),
        0);

    // Caller has wrong passphrase AND no ACP1 / no SESSIONAUTH (so if KM
    // acceptance ran before policy checks, listener would report BADSECRET
    // instead of UNSECURE). Relay also forces SECDIST bit on wire HSREQ.
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO, &cto, sizeof(cto)), 0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PASSPHRASE, wrong_caller_pass,
                   sizeof(wrong_caller_pass) - 1),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PBKEYLEN, &pbk, sizeof(pbk)), 0);

    sockaddr_in listen_addr = loopback_addr();
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&listen_addr),
                   static_cast<int>(sizeof(listen_addr))),
        0);
    int len = static_cast<int>(sizeof(listen_addr));
    REQUIRE_EQ(srt_getsockname(
                   listener, reinterpret_cast<sockaddr*>(&listen_addr), &len),
        0);
    REQUIRE_EQ(srt_listen(listener, 2), 0);

    const IpEndpoint listener_ep =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));
    UdpSocket relay_front {IpAddressFamily::ipv4};
    UdpSocket relay_back {IpAddressFamily::ipv4};
    REQUIRE_EQ(relay_front.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(relay_back.bind(IpEndpoint::loopback()), Error::none);
    const auto front_ep = relay_front.local_endpoint();
    REQUIRE(front_ep);

    HandshakeWireObservation obs;
    std::atomic_bool forged_secdist {false};
    std::atomic_bool stop {false};
    std::thread relay_thread([&] {
        IpEndpoint caller_peer {};
        bool have_caller = false;
        std::array<std::byte, 2048> buf {};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {5};
        while (!stop.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < deadline) {
            bool progress = false;
            const auto from_caller = relay_front.receive_from(buf);
            if (from_caller) {
                progress = true;
                caller_peer = from_caller.peer;
                have_caller = true;
                auto pkt = std::span {buf}.first(from_caller.bytes_transferred);
                if (force_secdist_in_hsreq(pkt)) {
                    forged_secdist.store(true, std::memory_order_release);
                }
                inspect_wire_datagram(pkt, true, obs);
                (void)relay_back.send_to(pkt, listener_ep);
            }
            const auto from_listener = relay_back.receive_from(buf);
            if (from_listener && have_caller) {
                progress = true;
                const auto pkt =
                    std::span {buf}.first(from_listener.bytes_transferred);
                inspect_wire_datagram(pkt, false, obs);
                (void)relay_front.send_to(pkt, caller_peer);
            }
            if (!progress) {
                std::this_thread::sleep_for(std::chrono::microseconds {200});
            }
        }
    });

    sockaddr_in relay_addr = loopback_addr(front_ep.endpoint.port);
    REQUIRE_EQ(srt_connect(caller, reinterpret_cast<sockaddr*>(&relay_addr),
                   static_cast<int>(sizeof(relay_addr))),
        SRT_ERROR);
    const int err = srt_getlasterror(nullptr);
    const int reason = srt_getrejectreason(caller);

    stop.store(true, std::memory_order_release);
    relay_thread.join();

    REQUIRE(forged_secdist.load(std::memory_order_acquire));
    REQUIRE_EQ(err, SRT_ECONNREJ);
    REQUIRE_EQ(reason, SRT_REJ_UNSECURE);
    std::lock_guard lock(obs.mutex);
    REQUIRE(!obs.listener_secdist);
    REQUIRE_EQ(obs.hs_reject_type,
        static_cast<std::uint32_t>(SRT_REJC_PREDEFINED + SRT_REJ_UNSECURE));
}
#endif

// ============================================================================
// REG-K-01: Deterministic 12-Wrap TSBPD Verifier (k_wrap_verify)
// ============================================================================

TEST(reg_k01_tsbpd_12wrap_zero_drift_exact)
{
    constexpr std::uint64_t wrap_us = 1ULL << 32U;
    constexpr int num_wraps = 12;
    constexpr std::uint32_t delay_us = 120'000U;
    constexpr std::uint64_t base_local = 1'000'000'000ULL;

    TsbpdClock clock(base_local, PacketTimestamp {0U}, delay_us);
    std::int64_t max_err_us = 0;
    for (int w = 0; w <= num_wraps; ++w) {
        for (const std::int64_t off : {-500'000LL, 0LL, 500'000LL, 30'000'000LL,
                 30'500'000LL, 60'000'000LL}) {
            const std::int64_t s = static_cast<std::int64_t>(
                                       static_cast<std::uint64_t>(w) * wrap_us)
                + off;
            if (s < 0) {
                continue;
            }
            const auto u = static_cast<std::uint64_t>(s);
            const auto wire_ts = static_cast<std::uint32_t>(u & 0xffffffffULL);
            const std::uint64_t local = base_local + u;
            (void)clock.observe_arrival(PacketTimestamp {wire_ts}, local, true);
            const std::uint64_t deliv =
                clock.delivery_time(PacketTimestamp {wire_ts});
            const std::int64_t err = std::llabs(static_cast<std::int64_t>(deliv)
                - static_cast<std::int64_t>(local + delay_us));
            max_err_us = std::max(max_err_us, err);
        }
        const std::uint64_t mid =
            static_cast<std::uint64_t>(w) * wrap_us + (wrap_us / 2U);
        (void)clock.observe_arrival(
            PacketTimestamp {static_cast<std::uint32_t>(mid & 0xffffffffULL)},
            base_local + mid, true);
    }
    REQUIRE_EQ(max_err_us, 0);
}

TEST(reg_k01_tsbpd_idle_2_5_wraps_exact)
{
    constexpr std::uint64_t wrap_us = 1ULL << 32U;
    constexpr std::uint32_t delay_us = 120'000U;
    constexpr std::uint64_t base_local = 1'000'000'000ULL;

    TsbpdClock clock(base_local, PacketTimestamp {0U}, delay_us);
    (void)clock.observe_arrival(
        PacketTimestamp {1'000'000U}, base_local + 1'000'000ULL, true);
    const std::uint64_t idle_jump = 2ULL * wrap_us + (wrap_us / 2U);
    const std::uint64_t idle_local = base_local + idle_jump;
    clock.observe_idle_arrival(idle_local);
    const auto post_idle_ts =
        static_cast<std::uint32_t>(idle_jump & 0xffffffffULL);
    const std::uint64_t post_idle_deliv =
        clock.delivery_time(PacketTimestamp {post_idle_ts});
    const std::int64_t idle_err_us =
        std::llabs(static_cast<std::int64_t>(post_idle_deliv)
            - static_cast<std::int64_t>(idle_local + delay_us));
    REQUIRE_EQ(idle_err_us, 0);
}

TEST(reg_k01_tsbpd_12wrap_20ppm_drift_backlog_burst_and_control_wrap_zone)
{
    constexpr std::uint64_t wrap_us = 1ULL << 32U;
    constexpr std::uint64_t num_wraps = 12U;
    constexpr std::uint32_t delay_us = 120'000U;
    constexpr std::uint64_t base_local = 1'000'000'000ULL;

    TsbpdClock clock(base_local, PacketTimestamp {0U}, delay_us);
    std::int64_t max_err_us = 0;
    std::int64_t max_ctrl_err_us = 0;
    std::uint64_t prev_delivery = 0;
    std::uint64_t total_samples = 0;
    std::uint64_t wraps_crossed = 0;
    std::uint32_t prev_raw_ts = 0;
    bool monotonic_delivery = true;
    std::uint64_t backlog_burst_updates = 0;

    std::uint64_t sim_src_us = 0;
    const std::uint64_t total_src_us = num_wraps * wrap_us + 60'000'000ULL;
    while (sim_src_us <= total_src_us) {
        const std::uint64_t mod_wrap = sim_src_us % wrap_us;
        const bool near_wrap =
            (mod_wrap < 65'000'000ULL) || (mod_wrap > wrap_us - 65'000'000ULL);
        const auto wire_ts =
            static_cast<std::uint32_t>(sim_src_us & 0xffffffffULL);
        if (total_samples > 0U && wire_ts < prev_raw_ts) {
            ++wraps_crossed;
        }
        prev_raw_ts = wire_ts;

        // +20 ppm sender/receiver clock drift.
        const auto drift_offset = static_cast<std::int64_t>(
            (static_cast<double>(sim_src_us) * 20.0) / 1e6);
        std::uint64_t local_arrival =
            base_local + sim_src_us + static_cast<std::uint64_t>(drift_offset);

        // PR #618 catch-up backlog compression burst right after wrap #3
        // (1.5 s source delivered in 150 ms local arrival).
        const bool in_burst = (wraps_crossed == 3U && mod_wrap >= 5'000'000ULL
            && mod_wrap < 6'500'000ULL);
        if (in_burst) {
            const std::uint64_t into_burst = mod_wrap - 5'000'000ULL;
            local_arrival = base_local + (sim_src_us - into_burst)
                + static_cast<std::uint64_t>(drift_offset) + (into_burst / 10U);
        }

        const auto upd = clock.observe_arrival(
            PacketTimestamp {wire_ts}, local_arrival, true);
        if (upd.window_complete && !upd.window_discarded && in_burst) {
            ++backlog_burst_updates;
        }

        const std::uint64_t deliv =
            clock.delivery_time(PacketTimestamp {wire_ts});
        if (total_samples > 0U && deliv < prev_delivery) {
            monotonic_delivery = false;
        }
        const auto expected_ideal = static_cast<std::int64_t>(base_local
            + sim_src_us + static_cast<std::uint64_t>(drift_offset) + delay_us);
        const std::int64_t err =
            std::llabs(static_cast<std::int64_t>(deliv) - expected_ideal);
        if (!in_burst
            && !(wraps_crossed == 3U && mod_wrap >= 5'000'000ULL
                && mod_wrap < 7'000'000ULL)) {
            max_err_us = std::max(max_err_us, err);
        }

        // Control timestamp probe 2 s ahead inside the 29.5..31.5 s post-wrap
        // zone (verifying control-vs-DATA epoch isolation across wraps).
        if (mod_wrap >= 29'500'000ULL && mod_wrap <= 31'500'000ULL) {
            const std::uint64_t ahead_src = sim_src_us + 2'000'000ULL;
            const std::uint64_t ctrl_d =
                clock.control_delivery_time(PacketTimestamp {
                    static_cast<std::uint32_t>(ahead_src & 0xffffffffULL)});
            const auto ctrl_exp =
                static_cast<std::int64_t>(base_local + ahead_src
                    + static_cast<std::uint64_t>(drift_offset) + delay_us);
            const std::int64_t cerr =
                std::llabs(static_cast<std::int64_t>(ctrl_d) - ctrl_exp);
            max_ctrl_err_us = std::max(max_ctrl_err_us, cerr);
        }

        prev_delivery = deliv;
        ++total_samples;
        sim_src_us += near_wrap ? 10'000ULL : 100'000ULL;
    }

    REQUIRE_EQ(wraps_crossed, num_wraps);
    REQUIRE(monotonic_delivery);
    REQUIRE_EQ(backlog_burst_updates, 0U);
    REQUIRE(max_err_us < 15'000);
    REQUIRE(max_ctrl_err_us < 15'000);
}

// ============================================================================
// REG-M-02: Multi-PPS H.264 Tier-1 PR CI Regression Gate (M-15 & M-18)
// ============================================================================

TEST(reg_m02_multipps_fixture_integrity)
{
    const auto ts = load_multipps_fixture();
    REQUIRE_EQ(ts.size(), 246'280U);
    const auto raw_bytes = std::as_bytes(std::span {ts});
    REQUIRE(fnv1a_64(raw_bytes) != 0U);

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Exact SHA-256 pinned in interop-qualification-0.5.1/multi-pps/fixture-manifest.json
    constexpr std::array<std::uint8_t, 32> expected_sha256 {
        0xe2,
        0xd9,
        0x34,
        0x4f,
        0x12,
        0x01,
        0x0c,
        0xb5,
        0xb1,
        0xe6,
        0x13,
        0xf3,
        0xf0,
        0xb6,
        0x33,
        0x22,
        0x88,
        0xd1,
        0x92,
        0x8c,
        0xab,
        0x16,
        0x5f,
        0xa1,
        0x8e,
        0x98,
        0xc2,
        0x52,
        0x3d,
        0x4b,
        0xfc,
        0xc8,
    };
    std::array<std::byte, 32> actual_sha256 {};
    REQUIRE_EQ(default_crypto_provider().sha256(raw_bytes, actual_sha256),
        Error::none);
    for (std::size_t i = 0; i < 32U; ++i) {
        REQUIRE_EQ(std::to_integer<std::uint8_t>(actual_sha256[i]),
            expected_sha256[i]);
    }
#endif

    const auto info = analyze_mpegts_multipps(ts);
    REQUIRE_EQ(info.ts_packets, 1'310U);
    REQUIRE_EQ(info.cc_errors, 0U);
    REQUIRE_EQ(info.parse_errors, 0U);
    REQUIRE_EQ(info.unresolved_pps_refs, 0U);
    REQUIRE(info.defined_sps.contains(0U));
    REQUIRE(info.defined_pps.contains(0U));
    REQUIRE(info.defined_pps.contains(1U));
    REQUIRE_EQ(info.slice_counts_by_pps.at(0U), 85U);
    REQUIRE_EQ(info.slice_counts_by_pps.at(1U), 15U);
    REQUIRE_EQ(info.mid_gop_pps_count, 15U);
}

TEST(reg_m02_multipps_m15_direct_srt_transport)
{
    const auto fixture = load_multipps_fixture();
    const auto ref = analyze_mpegts_multipps(fixture);

    const auto received = stream_ts_over_loopback_srt(fixture, {});
    REQUIRE_EQ(received.size(), fixture.size());
    REQUIRE(std::equal(fixture.begin(), fixture.end(), received.begin()));

    const auto out = analyze_mpegts_multipps(received);
    REQUIRE_EQ(out.ts_packets, ref.ts_packets);
    REQUIRE_EQ(out.cc_errors, 0U);
    REQUIRE_EQ(out.parse_errors, 0U);
    REQUIRE_EQ(out.unresolved_pps_refs, 0U);
    REQUIRE_EQ(out.h264_es.size(), ref.h264_es.size());
    REQUIRE(std::equal(
        ref.h264_es.begin(), ref.h264_es.end(), out.h264_es.begin()));
    REQUIRE_EQ(out.nals.size(), ref.nals.size());
    for (std::size_t i = 0; i < ref.nals.size(); ++i) {
        REQUIRE(std::equal(
            ref.nals[i].begin(), ref.nals[i].end(), out.nals[i].begin()));
    }
    REQUIRE_EQ(out.slice_counts_by_pps.at(0U), 85U);
    REQUIRE_EQ(out.slice_counts_by_pps.at(1U), 15U);
    REQUIRE_EQ(out.mid_gop_pps_count, 15U);
}

#if ROBOTWEAX_SRT_ENABLE_MPEGTS_FILTER
TEST(reg_m02_multipps_m18_service_filter_compact_and_cbr)
{
    const auto fixture = load_multipps_fixture();
    const auto ref = analyze_mpegts_multipps(fixture);
    const auto mpts = build_two_service_mpts(fixture);
    const std::size_t mpts_packets = mpts.size() / 188U;
    REQUIRE(mpts_packets > ref.ts_packets);

    for (const bool cbr : {false, true}) {
        const std::string_view filter =
            cbr ? "pid,service:101,mode:cbr" : "pid,service:101";
        const auto received = stream_ts_over_loopback_srt(mpts, filter);
        REQUIRE(!received.empty());
        REQUIRE_EQ(received.size() % 188U, 0U);

        const auto out = analyze_mpegts_multipps(received);
        REQUIRE_EQ(out.cc_errors, 0U);
        REQUIRE_EQ(out.parse_errors, 0U);
        REQUIRE_EQ(out.unresolved_pps_refs, 0U);

        // Unselected Service 202 PIDs (PMT 4097, video 512, audio 513) must
        // never appear in the filtered output.
        REQUIRE(!out.pid_counts.contains(4097U));
        REQUIRE(!out.pid_counts.contains(512U));
        REQUIRE(!out.pid_counts.contains(513U));
        // Selected Service 101 PIDs (PAT 0, PMT 4096, video 256, audio 257)
        // must all be present.
        REQUIRE(out.pid_counts.contains(0U));
        REQUIRE(out.pid_counts.contains(4096U));
        REQUIRE(out.pid_counts.contains(256U));
        REQUIRE(out.pid_counts.contains(257U));

        if (cbr) {
            // CBR mode preserves 1:1 packet count via 0x1FFF null stuffing.
            REQUIRE_EQ(out.ts_packets, mpts_packets);
            REQUIRE(out.pid_counts.contains(0x1fffU));
        } else {
            // Compact mode drops unselected Service 202 packets and non-service
            // PSI (SDT PID 17), while preserving every Service 101 packet.
            const std::size_t expected_svc101_packets = ref.pid_counts.at(0U)
                + ref.pid_counts.at(4096U) + ref.pid_counts.at(256U)
                + ref.pid_counts.at(257U);
            REQUIRE(out.ts_packets < mpts_packets);
            REQUIRE(!out.pid_counts.contains(17U));
            REQUIRE_EQ(out.ts_packets, expected_svc101_packets);
            REQUIRE_EQ(out.pid_counts.at(256U), ref.pid_counts.at(256U));
            REQUIRE_EQ(out.pid_counts.at(257U), ref.pid_counts.at(257U));
        }

        // Bit-exact H.264 elementary stream & Multi-PPS preservation (0
        // altered NAL units, 85 PPS-0 + 15 PPS-1 slices, 0 unresolved refs).
        REQUIRE_EQ(out.h264_es.size(), ref.h264_es.size());
        REQUIRE(std::equal(
            ref.h264_es.begin(), ref.h264_es.end(), out.h264_es.begin()));
        REQUIRE_EQ(out.nals.size(), ref.nals.size());
        for (std::size_t i = 0; i < ref.nals.size(); ++i) {
            REQUIRE_EQ(out.nals[i].size(), ref.nals[i].size());
            REQUIRE(std::equal(
                ref.nals[i].begin(), ref.nals[i].end(), out.nals[i].begin()));
        }
        REQUIRE_EQ(out.slice_counts_by_pps.at(0U), 85U);
        REQUIRE_EQ(out.slice_counts_by_pps.at(1U), 15U);
        REQUIRE_EQ(out.mid_gop_pps_count, 15U);
    }
}
#endif
