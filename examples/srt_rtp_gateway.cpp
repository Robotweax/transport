/* SPDX-License-Identifier: MIT */

// Production dual-path RTP-over-SRT gateway adapter (UDP <-> 1 or 2 independent
// SRT Live Message legs). Operates strictly outside the SRT core using only the
// public <srt/srt.h> API; compiles cleanly against Robotweax Transport (1.0.x,
// with or without PQC / PEERAUTH v2-KEM) and unmodified Haivision libsrt v1.5.7.
//
// Carriage contract:
//   - One complete RFC 3550 / RFC 2250 RTP datagram per SRT Live Message.
//   - No outer IP/UDP headers carried; no header rewriting or repacketization.
//   - Duplication occurs AFTER RTP packetization so both independent SRT legs
//     carry identical SSRC, sequence numbers, timestamps, and payload bytes.
//   - Keeps SRTO_TSBPDMODE=true + SRTO_TLPKTDROP=true per leg while pacing UDP
//     output on one unified 90 kHz RTP-timestamp playout clock (--playout-mode
//     rtp-ts default; --playout-mode immediate opt-in for regression parity).
//   - NOT a SMPTE ST 2022-7 conformance claim.

#include "rtp_merge_engine.hpp"

#include <srt/srt.h>
#include "peer_session.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using SteadyClock = std::chrono::steady_clock;

std::atomic<bool> g_stop {false};
std::atomic<bool> g_auth_fatal {false};
std::atomic<bool> g_setup_fatal {false};
std::mutex g_log_mu;

void emit_stdout_line(const std::string& line)
{
    std::lock_guard lk(g_log_mu);
    std::cout << line << '\n' << std::flush;
}

void emit_stderr_line(const std::string& line)
{
    std::lock_guard lk(g_log_mu);
    std::cerr << line << '\n' << std::flush;
}

void handle_signal(int)
{
    g_stop.store(true, std::memory_order_relaxed);
}

// A leg that cannot be set up at all (listener socket, options, bind or
// listen) is a startup error: stop the gateway rather than report "ready"
// with a leg that will never carry media.
void fail_setup() noexcept
{
    g_setup_fatal.store(true, std::memory_order_relaxed);
    g_stop.store(true, std::memory_order_relaxed);
}

[[nodiscard]] int exit_code() noexcept
{
    if (g_auth_fatal.load(std::memory_order_relaxed)) {
        return 3;
    }
    return g_setup_fatal.load(std::memory_order_relaxed) ? 2 : 0;
}

[[nodiscard]] int64_t mono_ns() noexcept
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        SteadyClock::now().time_since_epoch())
        .count();
}

[[nodiscard]] SteadyClock::time_point ns_to_tp(int64_t ns) noexcept
{
    return SteadyClock::time_point {
        std::chrono::duration_cast<SteadyClock::duration>(
            std::chrono::nanoseconds {ns})};
}

void sleep_interruptible_ms(int ms) noexcept
{
    const int64_t end_ns = mono_ns() + static_cast<int64_t>(ms) * 1'000'000LL;
    while (!g_stop.load(std::memory_order_relaxed)) {
        const int64_t rem_ns = end_ns - mono_ns();
        if (rem_ns <= 0) {
            break;
        }
        const int64_t chunk_ms = std::min<int64_t>(rem_ns / 1'000'000LL, 50LL);
        std::this_thread::sleep_for(
            std::chrono::milliseconds(std::max<int64_t>(chunk_ms, 1LL)));
    }
}

void wipe_memory(void* data, size_t size) noexcept
{
    auto* bytes = static_cast<volatile unsigned char*>(data);
    for (size_t i = 0; i < size; ++i) {
        bytes[i] = 0U;
    }
}

[[nodiscard]] std::optional<std::string> read_env_var(const std::string& name)
{
#if defined(_MSC_VER)
    char* raw = nullptr;
    size_t len = 0U;
    if (_dupenv_s(&raw, &len, name.c_str()) != 0 || raw == nullptr) {
        return std::nullopt;
    }
    std::string out(raw);
    wipe_memory(raw, len);
    std::free(raw);
    return out;
#else
    const char* raw = std::getenv(name.c_str());
    if (raw == nullptr) {
        return std::nullopt;
    }
    return std::string(raw);
#endif
}

struct ScopedSecretString {
    std::string value;
    ~ScopedSecretString()
    {
        if (!value.empty()) {
            wipe_memory(value.data(), value.size());
        }
    }
};

[[nodiscard]] std::string json_escape(std::string_view s)
{
    std::string out;
    out.reserve(s.size() + 2U);
    out.push_back('"');
    for (char raw_c : s) {
        const auto c = static_cast<unsigned char>(raw_c);
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c < 0x20U) {
            char buf[8];
            std::snprintf(
                buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
            out.append(buf);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out.push_back('"');
    return out;
}

[[nodiscard]] std::optional<unsigned char> parse_hex_nibble(char ch) noexcept
{
    if (ch >= '0' && ch <= '9') {
        return static_cast<unsigned char>(ch - '0');
    }
    if (ch >= 'a' && ch <= 'f') {
        return static_cast<unsigned char>(10 + (ch - 'a'));
    }
    if (ch >= 'A' && ch <= 'F') {
        return static_cast<unsigned char>(10 + (ch - 'A'));
    }
    return std::nullopt;
}

[[nodiscard]] std::string_view trim_ascii(std::string_view text) noexcept
{
    while (!text.empty()
        && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
        text.remove_prefix(1U);
    }
    while (!text.empty()
        && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
        text.remove_suffix(1U);
    }
    return text;
}

[[nodiscard]] bool decode_hex_bytes(
    std::string_view text, unsigned char* out, size_t out_size) noexcept
{
    const std::string_view trimmed = trim_ascii(text);
    if (trimmed.size() != out_size * 2U) {
        return false;
    }
    for (size_t i = 0; i < out_size; ++i) {
        const auto hi = parse_hex_nibble(trimmed[i * 2U]);
        const auto lo = parse_hex_nibble(trimmed[i * 2U + 1U]);
        if (!hi || !lo) {
            wipe_memory(out, out_size);
            return false;
        }
        out[i] = static_cast<unsigned char>(((*hi) << 4U) | (*lo));
    }
    return true;
}

[[nodiscard]] std::vector<unsigned char> read_credential_file(
    const std::string& path, size_t max_bytes, const char* label)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error(
            std::string("cannot open ") + label + " file: " + path);
    }
    std::vector<unsigned char> data;
    std::array<char, 512> chunk {};
    while (input.good()) {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const auto got = static_cast<size_t>(input.gcount());
        if (data.size() + got > max_bytes) {
            if (!data.empty()) {
                wipe_memory(data.data(), data.size());
            }
            throw std::runtime_error(
                std::string(label) + " file exceeds maximum expected size");
        }
        for (size_t i = 0; i < got; ++i) {
            data.push_back(static_cast<unsigned char>(chunk[i]));
        }
    }
    if (input.bad()) {
        if (!data.empty()) {
            wipe_memory(data.data(), data.size());
        }
        throw std::runtime_error(
            std::string("failed reading ") + label + " file: " + path);
    }
    return data;
}

// ============================================================================
// Portable dual-stack IPv4 / IPv6 endpoint and UDP socket helpers
// ============================================================================

#if defined(_WIN32)
using UdpFd = SOCKET;
constexpr UdpFd kInvalidUdpFd = INVALID_SOCKET;
void close_udp_fd(UdpFd fd) noexcept
{
    if (fd != kInvalidUdpFd) {
        (void)closesocket(fd);
    }
}
int udp_last_error() noexcept
{
    return WSAGetLastError();
}
#else
using UdpFd = int;
constexpr UdpFd kInvalidUdpFd = -1;
void close_udp_fd(UdpFd fd) noexcept
{
    if (fd != kInvalidUdpFd) {
        (void)::close(fd);
    }
}
int udp_last_error() noexcept
{
    return errno;
}
#endif

struct EndpointAddr {
    bool set = false;
    int af = AF_UNSPEC;
    std::string host;
    int port = 0;
    sockaddr_storage sa {};
    socklen_t sa_len = 0;

    [[nodiscard]] std::string format() const
    {
        if (af == AF_INET6) {
            return "[" + host + "]:" + std::to_string(port);
        }
        return host + ":" + std::to_string(port);
    }
};

[[nodiscard]] EndpointAddr make_endpoint(const std::string& ip_raw, int port)
{
    if (port < 0 || port > 65535) {
        throw std::runtime_error("port out of range: " + std::to_string(port));
    }
    std::string ip = ip_raw;
    if (ip.size() >= 2U && ip.front() == '[' && ip.back() == ']') {
        ip = ip.substr(1U, ip.size() - 2U);
    }
    EndpointAddr ep {};
    ep.host = ip;
    ep.port = port;

    in_addr v4 {};
    if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ep.sa);
#if defined(__APPLE__) || defined(__FreeBSD__)
        sin->sin_len = sizeof(sockaddr_in);
#endif
        sin->sin_family = AF_INET;
        sin->sin_port = htons(static_cast<uint16_t>(port));
        sin->sin_addr = v4;
        ep.af = AF_INET;
        ep.sa_len = static_cast<socklen_t>(sizeof(sockaddr_in));
        ep.set = true;
        return ep;
    }

    in6_addr v6 {};
    if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ep.sa);
#if defined(__APPLE__) || defined(__FreeBSD__)
        sin6->sin6_len = sizeof(sockaddr_in6);
#endif
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(static_cast<uint16_t>(port));
        sin6->sin6_addr = v6;
        ep.af = AF_INET6;
        ep.sa_len = static_cast<socklen_t>(sizeof(sockaddr_in6));
        ep.set = true;
        return ep;
    }

    throw std::runtime_error(
        "numeric IPv4 or IPv6 address required: " + ip_raw);
}

[[nodiscard]] EndpointAddr parse_host_port(std::string_view text)
{
    std::string host;
    std::string port_str;
    if (!text.empty() && text.front() == '[') {
        const size_t close = text.find(']');
        if (close == std::string_view::npos || close + 2U >= text.size()
            || text[close + 1U] != ':') {
            throw std::runtime_error(
                "expected [IPv6]:PORT, got: " + std::string(text));
        }
        host = std::string(text.substr(1U, close - 1U));
        port_str = std::string(text.substr(close + 2U));
    } else {
        const size_t colon = text.rfind(':');
        if (colon == std::string_view::npos || colon == 0U
            || colon + 1U >= text.size()) {
            throw std::runtime_error(
                "expected HOST:PORT or [IPv6]:PORT, got: " + std::string(text));
        }
        host = std::string(text.substr(0U, colon));
        port_str = std::string(text.substr(colon + 1U));
    }
    const int port = std::stoi(port_str);
    if (port < 1 || port > 65535) {
        throw std::runtime_error("port out of range: " + std::string(text));
    }
    return make_endpoint(host, port);
}

[[nodiscard]] bool is_multicast(const EndpointAddr& ep) noexcept
{
    if (ep.af == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ep.sa);
        return (ntohl(sin->sin_addr.s_addr) & 0xF0000000U) == 0xE0000000U;
    }
    if (ep.af == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ep.sa);
        return IN6_IS_ADDR_MULTICAST(&sin6->sin6_addr) != 0;
    }
    return false;
}

[[nodiscard]] unsigned int resolve_ipv6_iface_index(const std::string& iface)
{
    if (iface.empty() || iface == "0" || iface == "0.0.0.0" || iface == "::") {
        return 0U;
    }
    bool all_digits = true;
    for (char ch : iface) {
        if (std::isdigit(static_cast<unsigned char>(ch)) == 0) {
            all_digits = false;
            break;
        }
    }
    if (all_digits) {
        return static_cast<unsigned int>(std::stoul(iface));
    }
#if !defined(_WIN32)
    const unsigned int idx = if_nametoindex(iface.c_str());
    if (idx == 0U) {
        throw std::runtime_error("unknown IPv6 multicast interface: " + iface);
    }
    return idx;
#else
    throw std::runtime_error(
        "IPv6 multicast interface on Windows requires numeric interface index: "
        + iface);
#endif
}

// ============================================================================
// Configuration (shared defaults + per-leg overrides + crypto/PeerAuth v1/v2)
// ============================================================================

enum class CryptoMode { none, ctr, gcm };
enum class TxMode { duplicate, weighted_split };

[[nodiscard]] const char* tx_mode_name(TxMode m) noexcept
{
    switch (m) {
    case TxMode::duplicate:
        return "duplicate";
    case TxMode::weighted_split:
        return "weighted-split";
    }
    return "duplicate";
}
using srt_demo::PeerAuthMode;
using srt_demo::is_peer_auth_v2;
using srt_demo::peer_auth_mode_name;

[[nodiscard]] const char* crypto_mode_name(CryptoMode m) noexcept
{
    switch (m) {
    case CryptoMode::none:
        return "none";
    case CryptoMode::ctr:
        return "ctr";
    case CryptoMode::gcm:
        return "gcm";
    }
    return "none";
}

struct LegSpec {
    bool set = false;
    bool listener = false;
    EndpointAddr remote {};
    EndpointAddr bind_addr {};
    std::string bind_device;
    std::optional<int> latency_ms;
    std::optional<int> peer_latency_ms;
    std::optional<int64_t> maxbw;
    std::optional<int64_t> maxrexmitbw;
    std::optional<std::string> stream_id;
    std::optional<std::string> passphrase_env;
    std::optional<std::string> peer_auth_key_file;
    std::optional<std::string> peer_auth_key_env;
    std::optional<std::string> peer_auth_trusted_file;
};

struct CommonSrtCfg {
    int payload_size = 1328; // 7 TS (1316) + 12 B RTP; 1140 for 6 TS MTU-safe
    int mss = 1500;
    int latency_ms = 120;
    int peer_latency_ms = 0;
    int64_t maxbw = -1; // -1 = SRT default; recommend ~1.25x wire rate
    int64_t maxrexmitbw = -1; // -1 = unset
    int conn_timeout_ms = 3000;
    int peer_idle_timeout_ms = 5000;
    int reconnect_delay_ms = 250;
    int listener_warmup_ms = 25; // protects Haivision v1.5.7 caller pkt-0 race
    bool reconnect = true;
    bool fail_on_auth_reject = false;
    bool dont_fragment = false;
    bool maxbw_include_ipudp = false;
    bool tsbpd = true;
    int msgttl_ms =
        -1; // -1 = SRT_MSGTTL_INF (unset); >=0 sets SRT_MSGCTRL.msgttl
    TxMode tx_mode = TxMode::duplicate;
    int weight_a = 50;
    int weight_b = 50;
    CryptoMode crypto_mode = CryptoMode::none;
    bool crypto_mode_explicit = false;
    PeerAuthMode peer_auth = PeerAuthMode::off;
    std::string stream_id;
    std::string passphrase_env;
    std::string peer_auth_key_file;
    std::string peer_auth_key_env;
    std::string peer_auth_trusted_file;
    std::string log_level = "crit";
};

struct ResolvedLegCfg {
    int latency_ms = 120;
    int peer_latency_ms = 0;
    int64_t maxbw = -1;
    int64_t maxrexmitbw = -1;
    std::string stream_id;
    std::string passphrase_env;
    std::string peer_auth_key_file;
    std::string peer_auth_key_env;
    std::string peer_auth_trusted_file;
};

[[nodiscard]] ResolvedLegCfg resolve_leg_cfg(
    const CommonSrtCfg& cfg, const LegSpec& leg)
{
    ResolvedLegCfg r {};
    r.latency_ms = leg.latency_ms.value_or(cfg.latency_ms);
    r.peer_latency_ms = leg.peer_latency_ms.value_or(cfg.peer_latency_ms);
    r.maxbw = leg.maxbw.value_or(cfg.maxbw);
    r.maxrexmitbw = leg.maxrexmitbw.value_or(cfg.maxrexmitbw);
    r.stream_id = leg.stream_id.value_or(cfg.stream_id);
    r.passphrase_env = leg.passphrase_env.value_or(cfg.passphrase_env);
    r.peer_auth_key_file =
        leg.peer_auth_key_file.value_or(cfg.peer_auth_key_file);
    r.peer_auth_key_env = leg.peer_auth_key_env.value_or(cfg.peer_auth_key_env);
    r.peer_auth_trusted_file =
        leg.peer_auth_trusted_file.value_or(cfg.peer_auth_trusted_file);
    return r;
}

[[nodiscard]] LegSpec parse_leg_spec(std::string_view text)
{
    const size_t first = text.find(':');
    if (first == std::string_view::npos) {
        throw std::runtime_error(
            "expected caller|listener:HOST:PORT, got: " + std::string(text));
    }
    const std::string_view role = text.substr(0U, first);
    LegSpec ls {};
    if (role == "caller") {
        ls.listener = false;
    } else if (role == "listener") {
        ls.listener = true;
    } else {
        throw std::runtime_error(
            "leg role must be caller or listener: " + std::string(text));
    }
    ls.remote = parse_host_port(text.substr(first + 1U));
    ls.set = true;
    return ls;
}

[[nodiscard]] int max_payload_for(int af, CryptoMode cm) noexcept
{
    const int base = (af == AF_INET6) ? 1436 : 1456;
    return (cm == CryptoMode::gcm) ? (base - 16) : base;
}

[[nodiscard]] bool is_auth_or_policy_rejection(
    int err_code, int rej_reason) noexcept
{
    if (err_code != SRT_ECONNREJ) {
        return false;
    }
    switch (rej_reason) {
    case SRT_REJ_UNSECURE:
    case SRT_REJ_BADSECRET:
    case SRT_REJ_ROGUE:
    case SRT_REJ_PEER:
#ifdef ENABLE_AEAD_API_PREVIEW
    case SRT_REJ_CRYPTO:
#endif
    case SRT_REJ_VERSION:
    case SRT_REJ_FILTER:
    case SRT_REJ_CONGESTION:
    case SRT_REJ_MESSAGEAPI:
#ifdef ROBOTWEAX_SRT_REJ_SIGNER_FAILED
    case ROBOTWEAX_SRT_REJ_SIGNER_FAILED:
    case ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT:
#endif
        return true;
    default:
        return false;
    }
}

void load_peer_auth_private_key(
    const ResolvedLegCfg& leg_cfg, std::array<unsigned char, 32>& key_out)
{
    if (!leg_cfg.peer_auth_key_file.empty()) {
        std::vector<unsigned char> raw = read_credential_file(
            leg_cfg.peer_auth_key_file, 256U, "peer-auth key");
        struct EraseVec {
            std::vector<unsigned char>& v;
            ~EraseVec()
            {
                if (!v.empty()) {
                    wipe_memory(v.data(), v.size());
                }
            }
        } guard {raw};
        if (raw.size() == key_out.size()) {
            std::copy(raw.begin(), raw.end(), key_out.begin());
            return;
        }
        const std::string_view text {
            reinterpret_cast<const char*>(raw.data()), raw.size()};
        if (!decode_hex_bytes(text, key_out.data(), key_out.size())) {
            throw std::runtime_error(
                "invalid peer-auth private key file (expected 32 raw bytes or "
                "64 hex characters)");
        }
        return;
    }

    const auto env_val = read_env_var(leg_cfg.peer_auth_key_env);
    if (!env_val.has_value()) {
        throw std::runtime_error("peer-auth key environment variable not set");
    }
    ScopedSecretString secret {*env_val};
    if (!decode_hex_bytes(secret.value, key_out.data(), key_out.size())) {
        throw std::runtime_error("peer-auth key environment variable must "
                                 "contain 64 hex characters");
    }
}

[[nodiscard]] std::vector<unsigned char> load_peer_auth_trusted_keys(
    const std::string& path)
{
    const std::vector<unsigned char> raw =
        read_credential_file(path, 8192U, "peer-auth trusted keys");
    if (raw.empty()) {
        throw std::runtime_error("peer-auth trusted keys file is empty");
    }

    std::vector<unsigned char> decoded_hex;
    bool valid_hex_file = true;
    const std::string_view all_text {
        reinterpret_cast<const char*>(raw.data()), raw.size()};
    size_t pos = 0U;
    while (pos < all_text.size()) {
        const size_t end = all_text.find('\n', pos);
        std::string_view line = (end == std::string_view::npos)
            ? all_text.substr(pos)
            : all_text.substr(pos, end - pos);
        pos = (end == std::string_view::npos) ? all_text.size() : (end + 1U);
        const size_t hash = line.find('#');
        if (hash != std::string_view::npos) {
            line = line.substr(0U, hash);
        }
        line = trim_ascii(line);
        if (line.empty()) {
            continue;
        }
        std::array<unsigned char, 64> key {};
        if (!decode_hex_bytes(line, key.data(), key.size())) {
            valid_hex_file = false;
            break;
        }
        decoded_hex.insert(decoded_hex.end(), key.begin(), key.end());
    }
    if (valid_hex_file && !decoded_hex.empty()) {
        if (decoded_hex.size() > 16U * 64U) {
            throw std::runtime_error(
                "peer-auth trusted keys file may contain at most 16 keys");
        }
        return decoded_hex;
    }
    if ((raw.size() % 64U) == 0U && raw.size() <= 16U * 64U) {
        return raw;
    }
    throw std::runtime_error(
        "invalid peer-auth trusted keys file (expected 1..16 64-byte raw keys "
        "or 128-hex lines)");
}

#if defined(ROBOTWEAX_SRT_PQC)                                                 \
    || defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2)
struct PeerAuthV2Params {
    uint32_t suite_id = 0;
    size_t classical_priv_len = 0;
    size_t mlkem_seed_len = 64U;
    size_t classical_pub_len = 0;
    size_t pq_pub_len = 0;
    size_t total_priv_len = 0;
    size_t total_pub_len = 0;
};

[[nodiscard]] PeerAuthV2Params peer_auth_v2_params(PeerAuthMode mode) noexcept
{
    PeerAuthV2Params p {};
    if (mode == PeerAuthMode::v2_p384_mlkem1024) {
        p.suite_id = static_cast<uint32_t>(
            ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384);
        p.classical_priv_len = 48U;
        p.classical_pub_len = 97U;
        p.pq_pub_len = 1568U;
    } else {
        p.suite_id = static_cast<uint32_t>(
            ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384);
        p.classical_priv_len = 32U;
        p.classical_pub_len = 32U;
        p.pq_pub_len = 1184U;
    }
    p.total_priv_len = p.classical_priv_len + p.mlkem_seed_len;
    p.total_pub_len = p.classical_pub_len + p.pq_pub_len;
    return p;
}

void load_peer_auth_v2_private_key(const ResolvedLegCfg& leg_cfg,
    size_t expected_size, std::vector<unsigned char>& key_out)
{
    key_out.assign(expected_size, 0U);
    if (!leg_cfg.peer_auth_key_file.empty()) {
        std::vector<unsigned char> raw = read_credential_file(
            leg_cfg.peer_auth_key_file, 512U, "peer-auth v2 key");
        struct EraseVec {
            std::vector<unsigned char>& v;
            ~EraseVec()
            {
                if (!v.empty()) {
                    wipe_memory(v.data(), v.size());
                }
            }
        } guard {raw};
        if (raw.size() == expected_size) {
            std::copy(raw.begin(), raw.end(), key_out.begin());
            return;
        }
        const std::string_view text {
            reinterpret_cast<const char*>(raw.data()), raw.size()};
        if (!decode_hex_bytes(text, key_out.data(), expected_size)) {
            wipe_memory(key_out.data(), key_out.size());
            throw std::runtime_error(
                "invalid peer-auth v2 private key file (expected "
                + std::to_string(expected_size) + " raw bytes or "
                + std::to_string(expected_size * 2U) + " hex characters)");
        }
        return;
    }

    const auto env_val = read_env_var(leg_cfg.peer_auth_key_env);
    if (!env_val.has_value()) {
        wipe_memory(key_out.data(), key_out.size());
        throw std::runtime_error(
            "peer-auth v2 key environment variable not set");
    }
    ScopedSecretString secret {*env_val};
    if (!decode_hex_bytes(secret.value, key_out.data(), expected_size)) {
        wipe_memory(key_out.data(), key_out.size());
        throw std::runtime_error(
            "peer-auth v2 key environment variable must contain "
            + std::to_string(expected_size * 2U) + " hex characters");
    }
}

struct PeerAuthV2Trusted {
    bool is_binding_set = false;
    std::vector<unsigned char> bytes;
};

[[nodiscard]] PeerAuthV2Trusted load_peer_auth_v2_trusted(
    const std::string& path, size_t expected_pub_size)
{
    const std::vector<unsigned char> raw =
        read_credential_file(path, 65536U, "peer-auth v2 trusted pins");
    if (raw.empty()) {
        throw std::runtime_error("peer-auth v2 trusted file is empty");
    }
    static constexpr char kBindingSetMagic[] = "SIM binding set 2";
    const bool is_binding_set = raw.size() >= sizeof(kBindingSetMagic)
        && std::equal(kBindingSetMagic,
            kBindingSetMagic + sizeof(kBindingSetMagic),
            reinterpret_cast<const char*>(raw.data()));
    if (is_binding_set) {
        return PeerAuthV2Trusted {true, raw};
    }
    if (raw.size() == expected_pub_size) {
        return PeerAuthV2Trusted {false, raw};
    }
    std::vector<unsigned char> decoded(expected_pub_size, 0U);
    const std::string_view text {
        reinterpret_cast<const char*>(raw.data()), raw.size()};
    if (!decode_hex_bytes(text, decoded.data(), expected_pub_size)) {
        throw std::runtime_error(
            "invalid peer-auth v2 trusted key file (expected "
            + std::to_string(expected_pub_size) + " raw bytes, "
            + std::to_string(expected_pub_size * 2U)
            + " hex characters, or sim-binding-set-2 binary)");
    }
    return PeerAuthV2Trusted {false, std::move(decoded)};
}
#endif

template <typename T>
bool set_opt(SRTSOCKET s, SRT_SOCKOPT opt, const T& val, const char* name)
{
    if (srt_setsockflag(s, opt, &val, static_cast<int>(sizeof(val)))
        == SRT_ERROR) {
        std::ostringstream o;
        o << "{\"event\":\"srt_option_error\",\"option\":" << json_escape(name)
          << ",\"code\":" << srt_getlasterror(nullptr)
          << ",\"message\":" << json_escape(srt_getlasterror_str()) << "}";
        emit_stderr_line(o.str());
        return false;
    }
    return true;
}

bool configure_srt_socket(SRTSOCKET s, const CommonSrtCfg& cfg,
    const LegSpec& leg, bool is_sender, bool is_caller)
{
    const ResolvedLegCfg lcfg = resolve_leg_cfg(cfg, leg);

    const SRT_TRANSTYPE tt = SRTT_LIVE;
    const bool msgapi = true;
    const bool tsbpd = cfg.tsbpd;
    const bool tlpktdrop = cfg.tsbpd;
    if (!set_opt(s, SRTO_TRANSTYPE, tt, "SRTO_TRANSTYPE")) {
        return false;
    }
    if (!set_opt(s, SRTO_MESSAGEAPI, msgapi, "SRTO_MESSAGEAPI")) {
        return false;
    }
    if (!set_opt(s, SRTO_SENDER, is_sender, "SRTO_SENDER")) {
        return false;
    }
    if (!set_opt(s, SRTO_TSBPDMODE, tsbpd, "SRTO_TSBPDMODE")) {
        return false;
    }
    if (!set_opt(s, SRTO_TLPKTDROP, tlpktdrop, "SRTO_TLPKTDROP")) {
        return false;
    }
    if (!set_opt(s, SRTO_MSS, static_cast<int32_t>(cfg.mss), "SRTO_MSS")) {
        return false;
    }
    // Set SRTO_PAYLOADSIZE explicitly AFTER SRTO_TRANSTYPE (which resets to 1316).
    if (!set_opt(s, SRTO_PAYLOADSIZE, static_cast<int32_t>(cfg.payload_size),
            "SRTO_PAYLOADSIZE")) {
        return false;
    }
    if (!set_opt(s, SRTO_RCVLATENCY, static_cast<int32_t>(lcfg.latency_ms),
            "SRTO_RCVLATENCY")) {
        return false;
    }
    if (!set_opt(s, SRTO_PEERLATENCY,
            static_cast<int32_t>(lcfg.peer_latency_ms), "SRTO_PEERLATENCY")) {
        return false;
    }
    if (!set_opt(s, SRTO_CONNTIMEO, static_cast<int32_t>(cfg.conn_timeout_ms),
            "SRTO_CONNTIMEO")) {
        return false;
    }
    if (!set_opt(s, SRTO_PEERIDLETIMEO,
            static_cast<int32_t>(cfg.peer_idle_timeout_ms),
            "SRTO_PEERIDLETIMEO")) {
        return false;
    }
    if (is_sender && lcfg.maxbw >= 0) {
        if (!set_opt(s, SRTO_MAXBW, lcfg.maxbw, "SRTO_MAXBW")) {
            return false;
        }
    }
    if (is_sender && lcfg.maxrexmitbw >= 0) {
#ifdef ENABLE_MAXREXMITBW
        if (!set_opt(
                s, SRTO_MAXREXMITBW, lcfg.maxrexmitbw, "SRTO_MAXREXMITBW")) {
            return false;
        }
#else
        emit_stderr_line(
            "{\"event\":\"srt_option_error\",\"option\":\"SRTO_MAXREXMITBW\","
            "\"message\":\"linked SRT library lacks ENABLE_MAXREXMITBW\"}");
        return false;
#endif
    }
    if (cfg.maxbw_include_ipudp) {
#ifdef ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION
        const bool inc = true;
        if (!set_opt(s, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP, inc,
                "SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP")) {
            return false;
        }
#else
        emit_stderr_line("{\"event\":\"srt_option_error\",\"option\":"
                         "\"SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP\","
                         "\"message\":\"linked SRT library lacks v0.5.2 IP/UDP "
                         "pacing option\"}");
        return false;
#endif
    }
#ifdef ROBOTWEAX_SRT_NPD_STATS_VERSION
    {
        const int32_t npd_off = ROBOTWEAX_SRT_EXTENSION_OFF;
        if (!set_opt(s, SRTO_ROBOTWEAX_NPD_POLICY, npd_off,
                "SRTO_ROBOTWEAX_NPD_POLICY")) {
            return false;
        }
    }
#endif
    if (cfg.dont_fragment) {
#ifdef ROBOTWEAX_SRT_PMTU_STATS_VERSION
        const int32_t df = 1;
        if (!set_opt(
                s, SRTO_ROBOTWEAX_DONTFRAG, df, "SRTO_ROBOTWEAX_DONTFRAG")) {
            return false;
        }
#else
        emit_stderr_line("{\"event\":\"srt_option_error\",\"option\":\"SRTO_"
                         "ROBOTWEAX_DONTFRAG\","
                         "\"message\":\"linked SRT library lacks "
                         "SRTO_ROBOTWEAX_DONTFRAG\"}");
        return false;
#endif
    }
    if (!leg.bind_device.empty()) {
        if (srt_setsockflag(s, SRTO_BINDTODEVICE, leg.bind_device.data(),
                static_cast<int>(leg.bind_device.size()))
            == SRT_ERROR) {
            std::ostringstream o;
            o << "{\"event\":\"srt_option_error\",\"option\":\"SRTO_"
                 "BINDTODEVICE\","
              << "\"code\":" << srt_getlasterror(nullptr)
              << ",\"message\":" << json_escape(srt_getlasterror_str()) << "}";
            emit_stderr_line(o.str());
            return false;
        }
    }
    if (is_caller && !lcfg.stream_id.empty()) {
        if (srt_setsockflag(s, SRTO_STREAMID, lcfg.stream_id.data(),
                static_cast<int>(lcfg.stream_id.size()))
            == SRT_ERROR) {
            std::ostringstream o;
            o << "{\"event\":\"srt_option_error\",\"option\":\"SRTO_STREAMID\","
              << "\"message\":" << json_escape(srt_getlasterror_str()) << "}";
            emit_stderr_line(o.str());
            return false;
        }
    }

    if (!lcfg.passphrase_env.empty()) {
        const auto env_secret = read_env_var(lcfg.passphrase_env);
        if (!env_secret.has_value()) {
            emit_stderr_line("{\"event\":\"config_error\",\"message\":"
                             "\"passphrase env var not set\"}");
            return false;
        }
        ScopedSecretString secret {*env_secret};
        if (is_peer_auth_v2(cfg.peer_auth)) {
            if (secret.value.size() < 32U || secret.value.size() > 64U) {
                emit_stderr_line(
                    "{\"event\":\"config_error\",\"message\":"
                    "\"peer-auth v2 passphrase length must be 32..64 bytes\"}");
                return false;
            }
        } else if (secret.value.size() < 10U || secret.value.size() > 79U) {
            emit_stderr_line("{\"event\":\"config_error\",\"message\":"
                             "\"passphrase length must be 10..79 bytes\"}");
            return false;
        }
        if (srt_setsockflag(s, SRTO_PASSPHRASE, secret.value.data(),
                static_cast<int>(secret.value.size()))
            == SRT_ERROR) {
            emit_stderr_line("{\"event\":\"srt_option_error\",\"option\":"
                             "\"SRTO_PASSPHRASE\"}");
            return false;
        }
        const int32_t keylen = 32;
        if (!set_opt(s, SRTO_PBKEYLEN, keylen, "SRTO_PBKEYLEN")) {
            return false;
        }
        if (!is_peer_auth_v2(cfg.peer_auth)) {
            const bool enforce = true;
            if (!set_opt(s, SRTO_ENFORCEDENCRYPTION, enforce,
                    "SRTO_ENFORCEDENCRYPTION")) {
                return false;
            }
        }
    }

    if (is_peer_auth_v2(cfg.peer_auth)) {
#if defined(ROBOTWEAX_SRT_PQC)                                                 \
    || defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2)
        const PeerAuthV2Params vp = peer_auth_v2_params(cfg.peer_auth);
        const auto suite_opt = static_cast<int32_t>(vp.suite_id);
        const int32_t direction = ROBOTWEAX_SRT_PEERAUTH_V2_DIR_FULL_DUPLEX;
        if (!set_opt(s, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, suite_opt,
                "SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE")
            || !set_opt(s, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION, direction,
                "SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION")) {
            return false;
        }
        try {
            std::vector<unsigned char> private_key;
            struct EraseVec {
                std::vector<unsigned char>& v;
                ~EraseVec()
                {
                    if (!v.empty()) {
                        wipe_memory(v.data(), v.size());
                    }
                }
            } key_guard {private_key};
            load_peer_auth_v2_private_key(lcfg, vp.total_priv_len, private_key);

            ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 creds {};
            creds.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
            creds.struct_size = static_cast<uint32_t>(sizeof(creds));
            creds.suite_id = vp.suite_id;
            creds.kind = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_KIND_SEEDS;
            creds.classical_private_key = private_key.data();
            creds.classical_private_key_len = vp.classical_priv_len;
            creds.mlkem_seed = private_key.data() + vp.classical_priv_len;
            creds.mlkem_seed_len = vp.mlkem_seed_len;
            if (srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                    &creds, static_cast<int>(sizeof(creds)))
                == SRT_ERROR) {
                emit_stderr_line("{\"event\":\"srt_option_error\",\"option\":"
                                 "\"SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS\"}");
                return false;
            }

            const PeerAuthV2Trusted trusted = load_peer_auth_v2_trusted(
                lcfg.peer_auth_trusted_file, vp.total_pub_len);
            if (trusted.is_binding_set) {
                if (srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                        trusted.bytes.data(),
                        static_cast<int>(trusted.bytes.size()))
                    == SRT_ERROR) {
                    emit_stderr_line(
                        "{\"event\":\"srt_option_error\",\"option\":"
                        "\"SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED\"}");
                    return false;
                }
            } else {
                ROBOTWEAX_SRT_PEERAUTH_V2_PIN_V1 pin {};
                pin.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_PIN_VERSION;
                pin.struct_size = static_cast<uint32_t>(sizeof(pin));
                pin.suite_id = vp.suite_id;
                pin.static_pk_t = trusted.bytes.data();
                pin.static_pk_t_len = vp.classical_pub_len;
                pin.static_ek_pq = trusted.bytes.data() + vp.classical_pub_len;
                pin.static_ek_pq_len = vp.pq_pub_len;
                if (srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED, &pin,
                        static_cast<int>(sizeof(pin)))
                    == SRT_ERROR) {
                    emit_stderr_line(
                        "{\"event\":\"srt_option_error\",\"option\":"
                        "\"SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED\"}");
                    return false;
                }
            }
        } catch (const std::exception& ex) {
            std::ostringstream o;
            o << "{\"event\":\"config_error\",\"message\":"
              << json_escape(ex.what()) << "}";
            emit_stderr_line(o.str());
            return false;
        }
#else
        emit_stderr_line(
            "{\"event\":\"srt_option_error\",\"option\":\"--peer-auth\","
            "\"message\":\"linked SRT library lacks PQC / PEERAUTH v2-KEM "
            "support\"}");
        return false;
#endif
    } else if (cfg.peer_auth != PeerAuthMode::off) {
#if defined(ENABLE_AEAD_API_PREVIEW)                                           \
    && defined(ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK)
        const bool enforce = true;
        const int32_t gcm = 2;
        const int32_t keylen = 32;
        if (!set_opt(
                s, SRTO_ENFORCEDENCRYPTION, enforce, "SRTO_ENFORCEDENCRYPTION")
            || !set_opt(s, SRTO_CRYPTOMODE, gcm, "SRTO_CRYPTOMODE")
            || !set_opt(s, SRTO_PBKEYLEN, keylen, "SRTO_PBKEYLEN")) {
            return false;
        }
        if (cfg.peer_auth == PeerAuthMode::hybrid_psk) {
            const bool sauth = true;
            if (!set_opt(s, SRTO_ROBOTWEAX_SESSIONAUTH, sauth,
                    "SRTO_ROBOTWEAX_SESSIONAUTH")) {
                return false;
            }
        }
        const int32_t policy = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        const int32_t mode = (cfg.peer_auth == PeerAuthMode::hybrid_psk)
            ? ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK
            : ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
        if (!set_opt(s, SRTO_ROBOTWEAX_PEERAUTH_POLICY, policy,
                "SRTO_ROBOTWEAX_PEERAUTH_POLICY")
            || !set_opt(s, SRTO_ROBOTWEAX_PEERAUTH_MODE, mode,
                "SRTO_ROBOTWEAX_PEERAUTH_MODE")) {
            return false;
        }
        try {
            std::array<unsigned char, 32> private_key {};
            struct EraseKey {
                std::array<unsigned char, 32>& k;
                ~EraseKey()
                {
                    wipe_memory(k.data(), k.size());
                }
            } key_guard {private_key};
            load_peer_auth_private_key(lcfg, private_key);
            if (srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                    private_key.data(), static_cast<int>(private_key.size()))
                == SRT_ERROR) {
                emit_stderr_line("{\"event\":\"srt_option_error\",\"option\":"
                                 "\"SRTO_ROBOTWEAX_PEERAUTH_KEY\"}");
                return false;
            }
            const std::vector<unsigned char> trusted =
                load_peer_auth_trusted_keys(lcfg.peer_auth_trusted_file);
            if (leg.listener && cfg.peer_auth == PeerAuthMode::passwordless
                && trusted.size() != 64U) {
                emit_stderr_line("{\"event\":\"config_error\",\"message\":"
                                 "\"passwordless listeners require exactly one "
                                 "trusted peer key\"}");
                return false;
            }
            if (srt_setsockflag(s, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                    trusted.data(), static_cast<int>(trusted.size()))
                == SRT_ERROR) {
                emit_stderr_line("{\"event\":\"srt_option_error\",\"option\":"
                                 "\"SRTO_ROBOTWEAX_PEERAUTH_TRUSTED\"}");
                return false;
            }
        } catch (const std::exception& ex) {
            std::ostringstream o;
            o << "{\"event\":\"config_error\",\"message\":"
              << json_escape(ex.what()) << "}";
            emit_stderr_line(o.str());
            return false;
        }
#else
        emit_stderr_line(
            "{\"event\":\"srt_option_error\",\"option\":\"--peer-auth\","
            "\"message\":\"linked SRT library lacks AES-GCM / PeerAuth "
            "support\"}");
        return false;
#endif
    } else if (cfg.crypto_mode == CryptoMode::gcm) {
#ifdef ENABLE_AEAD_API_PREVIEW
        const int32_t gcm = 2;
        if (!set_opt(s, SRTO_CRYPTOMODE, gcm, "SRTO_CRYPTOMODE")) {
            return false;
        }
#else
        emit_stderr_line(
            "{\"event\":\"srt_option_error\",\"option\":\"SRTO_CRYPTOMODE\","
            "\"message\":\"linked SRT library lacks "
            "ENABLE_AEAD_API_PREVIEW\"}");
        return false;
#endif
    } else if (cfg.crypto_mode == CryptoMode::ctr) {
#ifdef ENABLE_AEAD_API_PREVIEW
        const int32_t ctr = 1;
        if (!set_opt(s, SRTO_CRYPTOMODE, ctr, "SRTO_CRYPTOMODE")) {
            return false;
        }
#endif
    }

    return true;
}

struct SrtLegSnapshot {
    bool connected = false;
    uint64_t sessions = 0;
    uint64_t auth_rejects = 0;
    int32_t eff_payload = -1;
    int32_t eff_rcv_latency_ms = -1;
    int32_t eff_snd_latency_ms = -1;
    bool eff_tsbpd_mode = true;
    int32_t eff_crypto_mode = 0;
    srt_demo::PeerObservation peer;
    double rtt_ms = 0.0;
    int64_t pkt_sent = 0;
    int64_t pkt_recv = 0;
    int64_t pkt_retrans = 0;
    int64_t pkt_rcv_retrans = 0;
    int64_t pkt_snd_drop = 0;
    int64_t pkt_rcv_drop = 0;
    int64_t pkt_rcv_loss = 0;
    int64_t pkt_rcv_belated = 0;
    uint64_t oversize_send_drops = 0;
    uint32_t dontfrag_active = 0;
    uint64_t wire_bytes_sent = 0;
    uint64_t maxrexmitbw_throttled_packets = 0;
    uint64_t maxrexmitbw_deferred_bytes = 0;
    uint64_t pacer_late_wake_resets = 0;
    bool has_bstats = false;
    bool has_telemetry = false;
};

void capture_srt_snapshot(SRTSOCKET s, SrtLegSnapshot& dst)
{
    dst.peer = {};
    if (s == SRT_INVALID_SOCK) {
        return;
    }
    dst.peer = srt_demo::observe_peer(s);
    int sz = static_cast<int>(sizeof(int32_t));
    (void)srt_getsockflag(s, SRTO_PAYLOADSIZE, &dst.eff_payload, &sz);
    sz = static_cast<int>(sizeof(int32_t));
    (void)srt_getsockflag(s, SRTO_RCVLATENCY, &dst.eff_rcv_latency_ms, &sz);
    sz = static_cast<int>(sizeof(int32_t));
    (void)srt_getsockflag(s, SRTO_PEERLATENCY, &dst.eff_snd_latency_ms, &sz);
    sz = static_cast<int>(sizeof(bool));
    (void)srt_getsockflag(s, SRTO_TSBPDMODE, &dst.eff_tsbpd_mode, &sz);
#ifdef ENABLE_AEAD_API_PREVIEW
    sz = static_cast<int>(sizeof(int32_t));
    (void)srt_getsockflag(s, SRTO_CRYPTOMODE, &dst.eff_crypto_mode, &sz);
#endif
    SRT_TRACEBSTATS bs {};
    if (srt_bistats(s, &bs, 0, 1) == 0) {
        dst.has_bstats = true;
        dst.rtt_ms = bs.msRTT;
        dst.pkt_sent = bs.pktSentTotal;
        dst.pkt_recv = bs.pktRecvTotal;
        dst.pkt_retrans = bs.pktRetransTotal;
        dst.pkt_rcv_retrans = bs.pktRcvRetrans;
        dst.pkt_snd_drop = bs.pktSndDropTotal;
        dst.pkt_rcv_drop = bs.pktRcvDropTotal;
        dst.pkt_rcv_loss = bs.pktRcvLossTotal;
        dst.pkt_rcv_belated = bs.pktRcvBelated;
    }
#ifdef ROBOTWEAX_SRT_PMTU_STATS_VERSION
    ROBOTWEAX_SRT_PMTU_STATS_V1 ps {};
    int psz = static_cast<int>(sizeof(ps));
    if (srt_getsockflag(s, SRTO_ROBOTWEAX_PMTU_STATS, &ps, &psz) == 0) {
        dst.oversize_send_drops = ps.oversize_send_drops;
        dst.dontfrag_active = ps.dontfrag_active;
    }
#endif
#ifdef ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION
    ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 tt {};
    int tsz = static_cast<int>(sizeof(tt));
    if (srt_getsockflag(s, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY, &tt, &tsz)
        == 0) {
        dst.has_telemetry = true;
        dst.wire_bytes_sent = tt.wire_bytes_sent;
        dst.maxrexmitbw_throttled_packets = tt.maxrexmitbw_throttled_packets;
        dst.maxrexmitbw_deferred_bytes = tt.maxrexmitbw_deferred_bytes;
        dst.pacer_late_wake_resets = tt.pacer_late_wake_resets;
    }
#endif
}

std::string snap_json(const SrtLegSnapshot& s)
{
    std::ostringstream o;
    o << std::fixed << std::setprecision(3)
      << "{\"connected\":" << (s.connected ? "true" : "false")
      << ",\"sessions\":" << s.sessions
      << ",\"auth_rejects\":" << s.auth_rejects
      << ",\"eff_payload\":" << s.eff_payload
      << ",\"rcv_latency_ms\":" << s.eff_rcv_latency_ms
      << ",\"snd_latency_ms\":" << s.eff_snd_latency_ms
      << ",\"tsbpd_mode\":" << (s.eff_tsbpd_mode ? "true" : "false")
      << ",\"crypto_mode\":" << s.eff_crypto_mode
      << ",\"acp1_active\":" << srt_demo::json_bool(s.peer.acp1)
      << ",\"peer_verified\":" << srt_demo::json_bool(s.peer.verified)
      << ",\"dontfrag_active\":" << s.dontfrag_active
      << ",\"oversize_send_drops\":" << s.oversize_send_drops
      << ",\"stats_available\":" << (s.has_bstats ? "true" : "false")
      << ",\"rtt_ms\":" << s.rtt_ms << ",\"pkt_sent\":" << s.pkt_sent
      << ",\"pkt_recv\":" << s.pkt_recv << ",\"pkt_retrans\":" << s.pkt_retrans
      << ",\"pkt_rcv_retrans\":" << s.pkt_rcv_retrans
      << ",\"pkt_snd_drop\":" << s.pkt_snd_drop
      << ",\"pkt_rcv_drop\":" << s.pkt_rcv_drop
      << ",\"pkt_rcv_loss\":" << s.pkt_rcv_loss
      << ",\"pkt_rcv_belated\":" << s.pkt_rcv_belated
      << ",\"telemetry_available\":" << (s.has_telemetry ? "true" : "false")
      << ",\"wire_bytes_sent\":" << s.wire_bytes_sent
      << ",\"maxrexmitbw_throttled_packets\":"
      << s.maxrexmitbw_throttled_packets
      << ",\"maxrexmitbw_deferred_bytes\":" << s.maxrexmitbw_deferred_bytes
      << ",\"pacer_late_wake_resets\":" << s.pacer_late_wake_resets << "}";
    return o.str();
}

void write_atomic_file(const std::string& path, const std::string& content)
{
    if (path.empty()) {
        return;
    }
    const std::string tmp = path + ".tmp";
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f) {
        return;
    }
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
    if (f) {
#if defined(_WIN32)
        (void)std::remove(path.c_str());
#endif
        (void)std::rename(tmp.c_str(), path.c_str());
    }
}

void apply_log_level(const std::string& lvl)
{
    if (lvl == "debug") {
        srt_setloglevel(LOG_DEBUG);
    } else if (lvl == "info" || lvl == "notice") {
        srt_setloglevel(LOG_NOTICE);
    } else if (lvl == "warn") {
        srt_setloglevel(LOG_WARNING);
    } else if (lvl == "err" || lvl == "error") {
        srt_setloglevel(LOG_ERR);
    } else {
        srt_setloglevel(LOG_CRIT);
    }
}

void print_usage()
{
    std::cout
        << "Usage: robotweax_srt_rtp_gateway tx|rx [options]\n\n"
        << "Production dual-path RTP-over-SRT gateway (UDP <-> 1 or 2 "
           "independent SRT legs).\n"
        << "Carries one complete RTP datagram per SRT Live Message (no "
           "repacketization).\n"
        << "Not a SMPTE ST 2022-7 conformance claim.\n\n"
        << "Common SRT options (IPv4 HOST:PORT or IPv6 [ADDR]:PORT):\n"
        << "  --leg-a ROLE:ADDR:PORT       Required Leg A "
           "(caller|listener:ADDR:PORT)\n"
        << "  --bind-a IP                  Optional local bind IPv4/IPv6 for "
           "Leg A caller\n"
        << "  --bind-device-a IFACE        Optional SRTO_BINDTODEVICE for Leg "
           "A (Linux)\n"
        << "  --leg-b ROLE:ADDR:PORT       Optional Leg B "
           "(caller|listener:ADDR:PORT)\n"
        << "  --bind-b IP                  Optional local bind IPv4/IPv6 for "
           "Leg B caller\n"
        << "  --bind-device-b IFACE        Optional SRTO_BINDTODEVICE for Leg "
           "B (Linux)\n"
        << "  --payload-size N             Explicit SRTO_PAYLOADSIZE, 12..1456 "
           "(default 1328;\n"
        << "                               use 1140 for 6-TS MTU-safe "
           "profile)\n"
        << "  --mss N                      SRTO_MSS, 76..1500 (default 1500)\n"
        << "  --latency-ms N               Shared default SRTO_RCVLATENCY "
           "(default 120)\n"
        << "  --latency-a-ms N             Leg A SRTO_RCVLATENCY override\n"
        << "  --latency-b-ms N             Leg B SRTO_RCVLATENCY override\n"
        << "  --peer-latency-ms N          Shared default SRTO_PEERLATENCY "
           "(default 0)\n"
        << "  --peer-latency-a-ms N        Leg A SRTO_PEERLATENCY override\n"
        << "  --peer-latency-b-ms N        Leg B SRTO_PEERLATENCY override\n"
        << "  --maxbw BYTES_S              Shared TX SRTO_MAXBW (-1=default; "
           "~1.25x wire)\n"
        << "  --maxbw-a / --maxbw-b N      Per-leg TX SRTO_MAXBW overrides\n"
        << "  --maxrexmitbw BYTES_S        Optional TX SRTO_MAXREXMITBW (also "
           "-a / -b)\n"
        << "  --maxbw-include-ipudp        Opt-in L3+L4 wire-rate pacing "
           "(v0.5.2+)\n"
        << "  --dont-fragment              Opt-in SRTO_ROBOTWEAX_DONTFRAG=1 "
           "(DF enforced)\n"
        << "  --tsbpd on|off               Per-leg SRTO_TSBPDMODE/TLPKTDROP "
           "(default on;\n"
        << "                               off is an explicit Gate C lab "
           "switch "
           "that\n"
        << "                               disables SRT TLPKTDROP)\n"
        << "  --msgttl-ms N                Optional TX SRT_MSGCTRL.msgttl in "
           "ms (-1=unset)\n"
        << "  --conn-timeout-ms N          SRTO_CONNTIMEO (default 3000)\n"
        << "  --peer-idle-timeout-ms N     SRTO_PEERIDLETIMEO (default 5000)\n"
        << "  --reconnect on|off           Per-leg automatic reconnect "
           "(default on)\n"
        << "  --reconnect-delay-ms N       Delay between transient reconnects "
           "(default 250)\n"
        << "  --fail-on-auth-reject        Exit non-zero on hard auth/policy "
           "rejection\n"
        << "                               (default: alarm + 1..30 s backoff "
           "on bad leg)\n"
        << "  --listener-warmup-ms N       Post-accept settle for TX listener "
           "(default 25)\n"
        << "  --stream-id STR              Caller Stream ID (also "
           "--stream-id-a / -b)\n"
        << "  --crypto ctr|gcm             Cipher mode (alias --crypto-mode; "
           "default ctr with "
           "passphrase; gcm\n"
        << "                               required/automatic for "
           "--peer-auth)\n"
        << "  --passphrase-env VAR         Passphrase env var, 10..79 B "
           "(32..64 "
           "B for v2-*;\n"
        << "                               also -a / -b)\n"
        << "  --peer-auth MODE             off|hybrid-psk|passwordless|\n"
        << "                               "
           "v2-x25519-mlkem768|v2-p384-mlkem1024\n"
        << "                               (AES-GCM + ACP1; v2-* requires "
           "PQC)\n"
        << "  --peer-auth-key-file PATH    Local private key (P-256: 32 B "
           "raw/64 "
           "hex;\n"
        << "                               v2-*: 96/112 B raw or 192/224 hex)\n"
        << "  --peer-auth-key-env VAR      Local private key hex env var\n"
        << "  --peer-auth-trusted-file P   Pinned peer key(s) or "
           "sim-binding-set-2 "
           "file\n"
        << "                               (also --peer-auth-trusted-a / -b)\n"
        << "  --stats-interval-ms N        JSON telemetry interval (default "
           "1000, 0=final)\n"
        << "  --prom-file PATH             Optional atomic Prometheus textfile "
           "output\n"
        << "  --log-level LVL              crit|err|warn|info|debug (default "
           "crit)\n\n"
        << "TX options (UDP input -> SRT legs):\n"
        << "  --udp-in ADDR:PORT           Required IPv4/IPv6 unicast or "
           "multicast bind\n"
        << "  --udp-iface IF               Multicast input IPv4 or IPv6 iface\n"
        << "  --udp-rcvbuf BYTES           UDP SO_RCVBUF size (default "
           "4194304)\n"
        << "  --validate-rtp on|off        Validate RFC 3550 V=2 header "
           "(default on)\n"
        << "  --strict-mpegts              Also require PT=33, N*188 B "
           "payload, 0x47 sync\n"
        << "  --tx-mode MODE               duplicate|weighted-split (default "
           "duplicate)\n"
        << "  --weight-a N                 Static Leg A weight for "
           "weighted-split (default 50)\n"
        << "  --weight-b N                 Static Leg B weight for "
           "weighted-split (default 50)\n\n"
        << "RX options (SRT legs -> UDP output):\n"
        << "  --udp-out ADDR:PORT          Required IPv4/IPv6 "
           "unicast/multicast target\n"
        << "  --udp-iface IF               Multicast output IPv4 or IPv6 "
           "iface\n"
        << "  --udp-ttl N                  Multicast output TTL/hops, 1..255 "
           "(default 1)\n"
        << "  --udp-sndbuf BYTES           UDP SO_SNDBUF size (default "
           "4194304)\n"
        << "  --strategy MODE              single|failover|merge|stripe "
           "(default merge)\n"
        << "  --playout-mode MODE          rtp-ts|immediate (default rtp-ts)\n"
        << "  --playout-delay-ms N         RTP playout hold relative to fast "
           "leg\n"
        << "                               (default: equals --hold-ms)\n"
        << "  --rtp-clock-hz N             RTP timestamp clock Hz (default "
           "90000)\n"
        << "  --max-ts-jump-ms N           Reject RTP timestamp jump > N ms "
           "(default 10000);\n"
        << "                               a sustained jump re-anchors only "
           "with\n"
        << "                               --reanchor confirm\n"
        << "  --drift-tracking on|off      Lower-envelope clock drift tracker "
           "(default on)\n"
        << "  --hold-ms N                  Wall-clock safety hold bound in ms "
           "(default 300)\n"
        << "  --max-window-pkts N          Merge/playout window bound (default "
           "2048);\n"
        << "                               size >= packets/s x playout "
           "delay\n"
        << "  --history-pkts N             Post-emit byte-conflict ring cap "
           "(default 4096)\n"
        << "  --failover-silence-ms N      Failover silence threshold in ms "
           "(default 150)\n"
        << "  --primary-leg first|0|1      Failover preferred primary leg "
           "(default first)\n"
        << "  --failback-ms N              Failover primary failback hold, "
           "0=off (default 0)\n"
        << "  --reanchor reject|confirm    SSRC restart / timestamp "
           "discontinuity\n"
        << "                               policy (default reject)\n"
        << "  --reanchor-confirm-pkts N    Consecutive pkts for confirm policy "
           "(default 8)\n"
        << "  --max-seq-jump N             Reject sequence jump > N pkts "
           "(default 8192)\n"
        << "  --strict-mpegts              Require RFC 2250 PT=33 + aligned "
           "0x47 MPEG-TS\n";
}

// ============================================================================
// Shared caller connect helper with auth-rejection classification & backoff
// ============================================================================

srt_demo::PeerSession peer_session(
    const CommonSrtCfg& cfg, const LegSpec& spec, bool sender, int id)
{
    const auto& passphrase =
        spec.passphrase_env ? *spec.passphrase_env : cfg.passphrase_env;
    return {
        cfg.peer_auth, !passphrase.empty(), sender, spec.listener, false, id};
}

struct ConnectOutcome {
    SRTSOCKET sock = SRT_INVALID_SOCK;
    bool auth_rejected = false;
    bool configured = false;
    int err_code = 0;
    int reject_reason = 0;
};

void report_connect_failure(
    const srt_demo::PeerSession& session, const ConnectOutcome& outcome)
{
    if (outcome.auth_rejected) {
        emit_stdout_line(session.json("refused", "authentication"));
    } else if (g_stop.load(std::memory_order_relaxed)) {
        emit_stdout_line(session.json("disconnected", "none"));
    } else {
        emit_stdout_line(session.json(
            "refused", outcome.configured ? "setup" : "configuration"));
    }
}

// A connection that ended before the leg could observe it is a lost setup.
void report_setup_lost(const srt_demo::PeerSession& session)
{
    ConnectOutcome lost {};
    lost.configured = true;
    report_connect_failure(session, lost);
}

ConnectOutcome connect_caller_leg(const CommonSrtCfg& cfg, const LegSpec& leg,
    bool is_sender, const char* role_name, int leg_id, int& auth_backoff_ms)
{
    ConnectOutcome out {};
    SRTSOCKET s = srt_create_socket();
    if (s == SRT_INVALID_SOCK
        || !configure_srt_socket(s, cfg, leg, is_sender, true)) {
        if (s != SRT_INVALID_SOCK) {
            srt_close(s);
        }
        return out;
    }
    if (leg.bind_addr.set) {
        if (srt_bind(s, reinterpret_cast<const sockaddr*>(&leg.bind_addr.sa),
                static_cast<int>(leg.bind_addr.sa_len))
            == SRT_ERROR) {
            std::ostringstream o;
            o << "{\"event\":\"leg_bind_error\",\"role\":"
              << json_escape(role_name) << ",\"leg\":" << leg_id
              << ",\"message\":" << json_escape(srt_getlasterror_str()) << "}";
            emit_stderr_line(o.str());
            srt_close(s);
            return out;
        }
    }
    const bool syn = false;
    (void)set_opt(s, SRTO_RCVSYN, syn, "SRTO_RCVSYN");
    if (is_sender) {
        (void)set_opt(s, SRTO_SNDSYN, syn, "SRTO_SNDSYN");
    }

    out.configured = true;
    if (srt_connect(s, reinterpret_cast<const sockaddr*>(&leg.remote.sa),
            static_cast<int>(leg.remote.sa_len))
        == SRT_ERROR) {
        out.err_code = srt_getlasterror(nullptr);
        out.reject_reason = srt_getrejectreason(s);
        out.auth_rejected =
            is_auth_or_policy_rejection(out.err_code, out.reject_reason);
        srt_close(s);
    } else {
        const int64_t dl =
            mono_ns() + static_cast<int64_t>(cfg.conn_timeout_ms) * 1'000'000LL;
        bool connected = false;
        while (!g_stop.load(std::memory_order_relaxed) && mono_ns() < dl) {
            const auto st = srt_getsockstate(s);
            if (st == SRTS_CONNECTED) {
                connected = true;
                break;
            }
            if (st == SRTS_BROKEN || st == SRTS_CLOSED || st == SRTS_NONEXIST) {
                out.reject_reason = srt_getrejectreason(s);
                out.err_code = (out.reject_reason != SRT_REJ_UNKNOWN
                                   && out.reject_reason != SRT_REJ_TIMEOUT)
                    ? SRT_ECONNREJ
                    : SRT_ENOSERVER;
                out.auth_rejected = is_auth_or_policy_rejection(
                    out.err_code, out.reject_reason);
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (connected) {
            auth_backoff_ms = 1000;
            out.sock = s;
            return out;
        }
        srt_close(s);
    }

    if (out.auth_rejected) {
        const int delay = auth_backoff_ms;
        auth_backoff_ms = std::min(auth_backoff_ms * 2, 30000);
        std::ostringstream o;
        o << "{\"event\":\"alarm_auth_rejected\",\"role\":"
          << json_escape(role_name) << ",\"leg\":" << leg_id
          << ",\"code\":" << out.err_code
          << ",\"reject_reason\":" << out.reject_reason << ",\"reject_str\":"
          << json_escape(srt_rejectreason_str(out.reject_reason))
          << ",\"backoff_ms\":" << delay << "}";
        emit_stderr_line(o.str());
        if (cfg.fail_on_auth_reject) {
            g_auth_fatal.store(true, std::memory_order_relaxed);
            g_stop.store(true, std::memory_order_relaxed);
        }
    }
    return out;
}

// ============================================================================
// TX mode: single UDP input -> 1 or 2 independent non-blocking SRT legs
// ============================================================================

struct TxLegState {
    int id = 0;
    LegSpec spec;
    std::mutex mu;
    SRTSOCKET sock = SRT_INVALID_SOCK;
    bool connected = false;
    int64_t ready_after_ns = 0;
    uint64_t sessions = 0;
    uint64_t auth_rejects = 0;
    uint64_t assigned_pkts = 0;
    uint64_t assigned_bytes = 0;
    uint64_t sent_ok = 0;
    uint64_t sent_bytes = 0;
    uint64_t drop_not_connected = 0;
    uint64_t drop_warmup = 0;
    uint64_t drop_would_block = 0;
    uint64_t drop_send_error = 0;
    uint64_t last_alarmed_oversize_drops = 0;
    int64_t last_pmtu_alarm_ns = 0;
    SrtLegSnapshot last_snap {};
    std::atomic<bool> needs_close {false};

    void send_packet(
        const uint8_t* data, size_t len, int64_t now_ns, int msgttl_ms)
    {
        std::lock_guard lk(mu);
        ++assigned_pkts;
        assigned_bytes += len;
        if (!connected || sock == SRT_INVALID_SOCK) {
            ++drop_not_connected;
            return;
        }
        if (now_ns < ready_after_ns) {
            ++drop_warmup;
            return;
        }
        SRT_MSGCTRL mc = srt_msgctrl_default;
        if (msgttl_ms >= 0) {
            mc.msgttl = msgttl_ms;
        }
        const int rc = srt_sendmsg2(sock, reinterpret_cast<const char*>(data),
            static_cast<int>(len), &mc);
        if (rc == static_cast<int>(len)) {
            ++sent_ok;
            sent_bytes += len;
            return;
        }
        const int code = srt_getlasterror(nullptr);
        if (code == SRT_EASYNCSND || code == SRT_ETIMEOUT) {
            ++drop_would_block;
            return;
        }
        ++drop_send_error;
        if (code == SRT_ECONNLOST || code == SRT_ENOCONN
            || code == SRT_EINVSOCK) {
            connected = false;
            needs_close.store(true, std::memory_order_release);
        }
    }

    SrtLegSnapshot snapshot(int64_t now_ns)
    {
        bool emit_pmtu_alarm = false;
        uint64_t oversize_total = 0;
        SrtLegSnapshot s {};
        {
            std::lock_guard lk(mu);
            s = last_snap;
            s.connected = connected;
            if (!connected) {
                // A send failure clears `connected` before the leg manager
                // clears the last observation. Never report both.
                s.peer = {};
            }
            s.sessions = sessions;
            s.auth_rejects = auth_rejects;
            if (connected && sock != SRT_INVALID_SOCK) {
                capture_srt_snapshot(sock, s);
                s.auth_rejects = auth_rejects;
                last_snap = s;
            }
            if (s.oversize_send_drops > last_alarmed_oversize_drops
                && (last_pmtu_alarm_ns == 0
                    || (now_ns - last_pmtu_alarm_ns) >= 5'000'000'000LL)) {
                emit_pmtu_alarm = true;
                oversize_total = s.oversize_send_drops;
                last_alarmed_oversize_drops = s.oversize_send_drops;
                last_pmtu_alarm_ns = now_ns;
            }
        }
        if (emit_pmtu_alarm) {
            std::ostringstream o;
            o << "{\"event\":\"alarm_pmtu_oversize_drop\",\"leg\":" << id
              << ",\"oversize_send_drops\":" << oversize_total
              << ",\"recommendation\":\"switch to 6-TS 1140 B profile or check "
                 "path MTU\"}";
            emit_stderr_line(o.str());
        }
        return s;
    }
};

void tx_leg_manager(TxLegState* leg, const CommonSrtCfg* cfg)
{
    SRTSOCKET listener_sock = SRT_INVALID_SOCK;
    auto close_listener = [&]() {
        if (listener_sock != SRT_INVALID_SOCK) {
            srt_close(listener_sock);
            listener_sock = SRT_INVALID_SOCK;
        }
    };

    auto session = peer_session(*cfg, leg->spec, true, leg->id);
    if (leg->spec.listener) {
        listener_sock = srt_create_socket();
        if (listener_sock == SRT_INVALID_SOCK
            || !configure_srt_socket(
                listener_sock, *cfg, leg->spec, true, false)) {
            emit_stderr_line("{\"event\":\"leg_setup_error\",\"leg\":"
                + std::to_string(leg->id) + "}");
            close_listener();
            emit_stdout_line(session.json("refused", "configuration"));
            fail_setup();
            return;
        }
        const bool syn = false;
        (void)set_opt(listener_sock, SRTO_RCVSYN, syn, "SRTO_RCVSYN");
        if (srt_bind(listener_sock,
                reinterpret_cast<const sockaddr*>(&leg->spec.remote.sa),
                static_cast<int>(leg->spec.remote.sa_len))
                == SRT_ERROR
            || srt_listen(listener_sock, 4) == SRT_ERROR) {
            std::ostringstream o;
            o << "{\"event\":\"leg_listen_error\",\"leg\":" << leg->id
              << ",\"message\":" << json_escape(srt_getlasterror_str()) << "}";
            emit_stderr_line(o.str());
            close_listener();
            emit_stdout_line(session.json("refused", "configuration"));
            fail_setup();
            return;
        }
        {
            std::ostringstream o;
            o << "{\"event\":\"leg_listening\",\"role\":\"tx\",\"leg\":"
              << leg->id
              << ",\"addr\":" << json_escape(leg->spec.remote.format()) << "}";
            emit_stdout_line(o.str());
        }
    }

    int auth_backoff_ms = 1000;
    session.attempt = 0;
    while (!g_stop.load(std::memory_order_relaxed)) {
        if (session.attempt != 0 && !cfg->reconnect) {
            break;
        }
        ++session.attempt;
        emit_stdout_line(session.json("starting", "none"));

        SRTSOCKET active = SRT_INVALID_SOCK;
        if (leg->spec.listener) {
            while (!g_stop.load(std::memory_order_relaxed)) {
                sockaddr_storage peer {};
                int plen = static_cast<int>(sizeof(peer));
                active = srt_accept(
                    listener_sock, reinterpret_cast<sockaddr*>(&peer), &plen);
                if (active != SRT_INVALID_SOCK) {
                    break;
                }
                const int code = srt_getlasterror(nullptr);
                if (code != SRT_EASYNCRCV && code != SRT_ETIMEOUT) {
                    sleep_interruptible_ms(cfg->reconnect_delay_ms);
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
            }
            if (active == SRT_INVALID_SOCK) {
                emit_stdout_line(session.json("disconnected", "none"));
                break;
            }
        } else {
            const int delay_before = auth_backoff_ms;
            const ConnectOutcome co = connect_caller_leg(
                *cfg, leg->spec, true, "tx", leg->id, auth_backoff_ms);
            if (co.sock == SRT_INVALID_SOCK) {
                report_connect_failure(session, co);
                if (co.auth_rejected) {
                    std::lock_guard lk(leg->mu);
                    ++leg->auth_rejects;
                }
                if (!g_stop.load(std::memory_order_relaxed)) {
                    sleep_interruptible_ms(co.auth_rejected
                            ? delay_before
                            : cfg->reconnect_delay_ms);
                }
                continue;
            }
            active = co.sock;
        }

        const bool sndsyn = false;
        (void)set_opt(active, SRTO_SNDSYN, sndsyn, "SRTO_SNDSYN");
        const int64_t warmup_ns = leg->spec.listener
            ? static_cast<int64_t>(std::max(0, cfg->listener_warmup_ms))
                * 1'000'000LL
            : 0;
        uint64_t sess_num = 0;
        SrtLegSnapshot init_snap {};
        bool observed = false;
        {
            std::lock_guard lk(leg->mu);
            capture_srt_snapshot(active, leg->last_snap);
            // A peer that left before this snapshot was never observed.
            observed = srt_getsockstate(active) == SRTS_CONNECTED;
            if (observed) {
                leg->sock = active;
                leg->connected = true;
                leg->ready_after_ns = mono_ns() + warmup_ns;
                ++leg->sessions;
                leg->needs_close.store(false, std::memory_order_relaxed);
                leg->last_snap.connected = true;
                leg->last_snap.sessions = leg->sessions;
                leg->last_snap.auth_rejects = leg->auth_rejects;
                sess_num = leg->sessions;
            } else {
                leg->last_snap.peer = {};
            }
            init_snap = leg->last_snap;
        }
        if (!observed) {
            srt_close(active);
            report_setup_lost(session);
            if (cfg->reconnect && !g_stop.load(std::memory_order_relaxed)) {
                sleep_interruptible_ms(cfg->reconnect_delay_ms);
            }
            continue;
        }
        emit_stdout_line(session.json("connected", "none", init_snap.peer));
        {
            std::ostringstream o;
            o << "{\"event\":\"leg_connected\",\"role\":\"tx\",\"leg\":"
              << leg->id << ",\"session\":" << sess_num
              << ",\"eff_payload\":" << init_snap.eff_payload
              << ",\"tsbpd_mode\":"
              << (init_snap.eff_tsbpd_mode ? "true" : "false")
              << ",\"crypto_mode\":" << init_snap.eff_crypto_mode
              << ",\"acp1_active\":" << srt_demo::json_bool(init_snap.peer.acp1)
              << ",\"peer_verified\":"
              << srt_demo::json_bool(init_snap.peer.verified) << "}";
            emit_stdout_line(o.str());
        }

        int pmtu_poll_ticks = 0;
        while (!g_stop.load(std::memory_order_relaxed)
            && !leg->needs_close.load(std::memory_order_acquire)) {
            const auto st = srt_getsockstate(active);
            if (st == SRTS_BROKEN || st == SRTS_CLOSED || st == SRTS_NONEXIST) {
                break;
            }
            if (cfg->dont_fragment && ++pmtu_poll_ticks >= 12) {
                pmtu_poll_ticks = 0;
                (void)leg->snapshot(mono_ns());
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }

        {
            std::lock_guard lk(leg->mu);
            capture_srt_snapshot(active, leg->last_snap);
            leg->connected = false;
            leg->sock = SRT_INVALID_SOCK;
            leg->last_snap.connected = false;
            leg->last_snap.peer = {};
        }
        srt_close(active);
        emit_stdout_line(session.json("disconnected", "none"));
        if (!g_stop.load(std::memory_order_relaxed)) {
            emit_stdout_line(
                "{\"event\":\"leg_disconnected\",\"role\":\"tx\",\"leg\":"
                + std::to_string(leg->id) + "}");
            if (cfg->reconnect) {
                sleep_interruptible_ms(cfg->reconnect_delay_ms);
            }
        }
    }

    close_listener();
}

int run_tx(const CommonSrtCfg& cfg, const LegSpec& leg_a, const LegSpec& leg_b,
    const EndpointAddr& udp_in, const std::string& udp_iface, int udp_rcvbuf,
    bool validate_rtp, bool strict_mpegts, int stats_interval_ms,
    const std::string& prom_file)
{
    const UdpFd udp = ::socket(udp_in.af, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == kInvalidUdpFd) {
        std::cerr << "UDP socket failed: errno=" << udp_last_error() << "\n";
        return 2;
    }
    const int reuse = 1;
    (void)setsockopt(udp, SOL_SOCKET, SO_REUSEADDR,
        reinterpret_cast<const char*>(&reuse), sizeof(reuse));
    if (udp_rcvbuf > 0) {
        (void)setsockopt(udp, SOL_SOCKET, SO_RCVBUF,
            reinterpret_cast<const char*>(&udp_rcvbuf), sizeof(udp_rcvbuf));
    }

    const bool mcast = is_multicast(udp_in);
    EndpointAddr bind_ep = udp_in;
    if (mcast) {
        if (udp_in.af == AF_INET) {
            bind_ep = make_endpoint("0.0.0.0", udp_in.port);
        } else {
            bind_ep = make_endpoint("::", udp_in.port);
        }
    }
    if (::bind(
            udp, reinterpret_cast<const sockaddr*>(&bind_ep.sa), bind_ep.sa_len)
        != 0) {
        std::cerr << "UDP bind failed: errno=" << udp_last_error() << "\n";
        close_udp_fd(udp);
        return 2;
    }
    if (mcast) {
        if (udp_in.af == AF_INET) {
            ip_mreq mreq {};
            mreq.imr_multiaddr =
                reinterpret_cast<const sockaddr_in*>(&udp_in.sa)->sin_addr;
            const EndpointAddr if_ep =
                make_endpoint(udp_iface.empty() ? "0.0.0.0" : udp_iface, 0);
            mreq.imr_interface =
                reinterpret_cast<const sockaddr_in*>(&if_ep.sa)->sin_addr;
            if (setsockopt(udp, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                    reinterpret_cast<const char*>(&mreq), sizeof(mreq))
                != 0) {
                std::cerr << "UDP IP_ADD_MEMBERSHIP failed: errno="
                          << udp_last_error() << "\n";
                close_udp_fd(udp);
                return 2;
            }
        } else {
            ipv6_mreq mreq6 {};
            mreq6.ipv6mr_multiaddr =
                reinterpret_cast<const sockaddr_in6*>(&udp_in.sa)->sin6_addr;
            mreq6.ipv6mr_interface = resolve_ipv6_iface_index(udp_iface);
            if (setsockopt(udp, IPPROTO_IPV6, IPV6_JOIN_GROUP,
                    reinterpret_cast<const char*>(&mreq6), sizeof(mreq6))
                != 0) {
                std::cerr << "UDP IPV6_JOIN_GROUP failed: errno="
                          << udp_last_error() << "\n";
                close_udp_fd(udp);
                return 2;
            }
        }
    }

    TxLegState st_a;
    st_a.id = 0;
    st_a.spec = leg_a;
    TxLegState st_b;
    st_b.id = 1;
    st_b.spec = leg_b;

    // The gateway ends once no leg thread is left (startup failure, or every
    // leg finished with --reconnect off) instead of idling without a leg.
    std::atomic<int> legs_running {leg_b.set ? 2 : 1};
    auto run_leg = [&cfg, &legs_running](TxLegState* st) {
        tx_leg_manager(st, &cfg);
        legs_running.fetch_sub(1, std::memory_order_release);
    };
    std::thread ta(run_leg, &st_a);
    std::thread tb;
    if (leg_b.set) {
        tb = std::thread(run_leg, &st_b);
    }

    {
        std::ostringstream o;
        o << "{\"event\":\"ready\",\"mode\":\"tx\",\"tx_mode\":"
          << json_escape(tx_mode_name(cfg.tx_mode))
          << ",\"weight_a\":" << cfg.weight_a
          << ",\"weight_b\":" << cfg.weight_b
          << ",\"tsbpd\":" << (cfg.tsbpd ? "true" : "false")
          << ",\"msgttl_ms\":" << cfg.msgttl_ms
          << ",\"udp_in\":" << json_escape(udp_in.format())
          << ",\"payload_size\":" << cfg.payload_size
          << ",\"legs\":" << (leg_b.set ? 2 : 1) << ",\"crypto_mode\":"
          << json_escape(crypto_mode_name(cfg.crypto_mode)) << ",\"peer_auth\":"
          << json_escape(peer_auth_mode_name(cfg.peer_auth))
          << ",\"dont_fragment\":" << (cfg.dont_fragment ? "true" : "false")
          << ",\"maxbw_include_ipudp\":"
          << (cfg.maxbw_include_ipudp ? "true" : "false") << "}";
        emit_stdout_line(o.str());
    }

    uint64_t udp_rx_pkts = 0;
    uint64_t udp_rx_bytes = 0;
    uint64_t drop_oversize = 0;
    uint64_t drop_invalid_rtp = 0;
    rtp_srt_gw::WeightedSplitter splitter(cfg.weight_a, cfg.weight_b);
    std::array<uint8_t, 65536> buf {};

    auto emit_stats = [&](const char* event_name, int64_t now_ns) {
        const auto sa = st_a.snapshot(now_ns);
        SrtLegSnapshot sb {};
        if (leg_b.set) {
            sb = st_b.snapshot(now_ns);
        }

        auto tx_leg_json = [](TxLegState& st, const SrtLegSnapshot& sn) {
            std::lock_guard lk(st.mu);
            std::ostringstream o;
            o << "{\"assigned_pkts\":" << st.assigned_pkts
              << ",\"assigned_bytes\":" << st.assigned_bytes
              << ",\"sent_ok\":" << st.sent_ok
              << ",\"sent_bytes\":" << st.sent_bytes
              << ",\"drop_not_connected\":" << st.drop_not_connected
              << ",\"drop_warmup\":" << st.drop_warmup
              << ",\"drop_would_block\":" << st.drop_would_block
              << ",\"drop_send_error\":" << st.drop_send_error
              << ",\"srt\":" << snap_json(sn) << "}";
            return o.str();
        };

        {
            std::ostringstream o;
            o << "{\"event\":\"" << event_name << "\",\"mode\":\"tx\""
              << ",\"tx_mode\":" << json_escape(tx_mode_name(cfg.tx_mode))
              << ",\"weight_a\":" << cfg.weight_a
              << ",\"weight_b\":" << cfg.weight_b
              << ",\"tsbpd\":" << (cfg.tsbpd ? "true" : "false")
              << ",\"msgttl_ms\":" << cfg.msgttl_ms
              << ",\"udp_rx_pkts\":" << udp_rx_pkts
              << ",\"udp_rx_bytes\":" << udp_rx_bytes
              << ",\"drop_oversize_payload\":" << drop_oversize
              << ",\"drop_invalid_rtp\":" << drop_invalid_rtp
              << ",\"leg_a\":" << tx_leg_json(st_a, sa);
            if (leg_b.set) {
                o << ",\"leg_b\":" << tx_leg_json(st_b, sb);
            }
            o << "}";
            emit_stdout_line(o.str());
        }

        if (!prom_file.empty()) {
            std::ostringstream p;
            auto append_leg = [&](const char* lbl, TxLegState& st,
                                  const SrtLegSnapshot& sn) {
                uint64_t assigned_pkts = 0;
                {
                    std::lock_guard lk(st.mu);
                    assigned_pkts = st.assigned_pkts;
                }
                p << "rtp_srt_gw_tx_leg_assigned_packets_total{leg=\"" << lbl
                  << "\"} " << assigned_pkts << "\n"
                  << "rtp_srt_gw_tx_leg_connected{leg=\"" << lbl << "\"} "
                  << (sn.connected ? 1 : 0) << "\n"
                  << "rtp_srt_gw_tx_leg_acp1_active{leg=\"" << lbl << "\"} "
                  << (sn.connected && sn.peer.acp1 ? (*sn.peer.acp1 ? "1" : "0")
                                                   : "NaN")
                  << "\n"
                  << "rtp_srt_gw_tx_leg_auth_rejects_total{leg=\"" << lbl
                  << "\"} " << sn.auth_rejects << "\n"
                  << "rtp_srt_gw_tx_leg_srt_retrans_total{leg=\"" << lbl
                  << "\"} " << sn.pkt_retrans << "\n"
                  << "rtp_srt_gw_tx_leg_srt_snd_drop_total{leg=\"" << lbl
                  << "\"} " << sn.pkt_snd_drop << "\n"
                  << "rtp_srt_gw_tx_leg_oversize_send_drops_total{leg=\"" << lbl
                  << "\"} " << sn.oversize_send_drops << "\n"
                  << "rtp_srt_gw_tx_leg_wire_bytes_sent_total{leg=\"" << lbl
                  << "\"} " << sn.wire_bytes_sent << "\n"
                  << "rtp_srt_gw_tx_leg_maxrexmitbw_throttled_total{leg=\""
                  << lbl << "\"} " << sn.maxrexmitbw_throttled_packets << "\n"
                  << "rtp_srt_gw_tx_leg_pacer_late_wake_resets_total{leg=\""
                  << lbl << "\"} " << sn.pacer_late_wake_resets << "\n";
            };
            p << "rtp_srt_gw_tx_udp_rx_packets_total " << udp_rx_pkts << "\n"
              << "rtp_srt_gw_tx_udp_rx_bytes_total " << udp_rx_bytes << "\n"
              << "rtp_srt_gw_tx_drop_oversize_total " << drop_oversize << "\n"
              << "rtp_srt_gw_tx_drop_invalid_rtp_total " << drop_invalid_rtp
              << "\n";
            append_leg("a", st_a, sa);
            if (leg_b.set) {
                append_leg("b", st_b, sb);
            }
            write_atomic_file(prom_file, p.str());
        }
    };

    int64_t next_stats_ns = (stats_interval_ms > 0)
        ? (mono_ns() + static_cast<int64_t>(stats_interval_ms) * 1'000'000LL)
        : 0;

    while (!g_stop.load(std::memory_order_relaxed)
        && legs_running.load(std::memory_order_acquire) > 0) {
#if defined(_WIN32)
        WSAPOLLFD pfd {};
        pfd.fd = udp;
        pfd.events = POLLRDNORM;
        const int r = WSAPoll(&pfd, 1U, 50);
        const bool readable = (r > 0) && ((pfd.revents & POLLRDNORM) != 0);
#else
        pollfd pfd {};
        pfd.fd = udp;
        pfd.events = POLLIN;
        const int r = ::poll(&pfd, 1U, 50);
        const bool readable = (r > 0) && ((pfd.revents & POLLIN) != 0);
#endif
        const int64_t now = mono_ns();
        if (readable) {
#if defined(_WIN32)
            const int n = ::recvfrom(udp, reinterpret_cast<char*>(buf.data()),
                static_cast<int>(buf.size()), 0, nullptr, nullptr);
#else
            const ssize_t n =
                ::recvfrom(udp, buf.data(), buf.size(), 0, nullptr, nullptr);
#endif
            if (n > 0) {
                const auto len = static_cast<size_t>(n);
                ++udp_rx_pkts;
                udp_rx_bytes += len;
                if (len > static_cast<size_t>(cfg.payload_size)) {
                    ++drop_oversize;
                } else if (validate_rtp
                    && !rtp_srt_gw::parse_rtp_header(
                        buf.data(), len, strict_mpegts)
                        .valid) {
                    ++drop_invalid_rtp;
                } else if (cfg.tx_mode == TxMode::weighted_split && leg_b.set) {
                    if (splitter.next_leg() == 0) {
                        st_a.send_packet(buf.data(), len, now, cfg.msgttl_ms);
                    } else {
                        st_b.send_packet(buf.data(), len, now, cfg.msgttl_ms);
                    }
                } else {
                    st_a.send_packet(buf.data(), len, now, cfg.msgttl_ms);
                    if (leg_b.set) {
                        st_b.send_packet(buf.data(), len, now, cfg.msgttl_ms);
                    }
                }
            }
        }
        if (next_stats_ns > 0 && now >= next_stats_ns) {
            emit_stats("stats", now);
            next_stats_ns =
                now + static_cast<int64_t>(stats_interval_ms) * 1'000'000LL;
        }
    }

    ta.join();
    if (tb.joinable()) {
        tb.join();
    }
    emit_stats("complete", mono_ns());
    close_udp_fd(udp);
    return exit_code();
}

// ============================================================================
// RX mode: 1 or 2 independent SRT legs -> RtpMergeEngine -> precision emitter
// ============================================================================

struct RxLegState {
    int id = 0;
    LegSpec spec;
    std::mutex mu;
    SRTSOCKET sock = SRT_INVALID_SOCK;
    SrtLegSnapshot snap {};
};

int run_rx(const CommonSrtCfg& cfg, const LegSpec& leg_a, const LegSpec& leg_b,
    const EndpointAddr& udp_out, const std::string& udp_iface, int udp_ttl,
    int udp_sndbuf, const rtp_srt_gw::EngineConfig& ecfg, int stats_interval_ms,
    const std::string& prom_file)
{
    const UdpFd udp = ::socket(udp_out.af, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == kInvalidUdpFd) {
        std::cerr << "UDP socket failed: errno=" << udp_last_error() << "\n";
        return 2;
    }
    if (udp_sndbuf > 0) {
        (void)setsockopt(udp, SOL_SOCKET, SO_SNDBUF,
            reinterpret_cast<const char*>(&udp_sndbuf), sizeof(udp_sndbuf));
    }
    if (is_multicast(udp_out)) {
        if (udp_out.af == AF_INET) {
            const EndpointAddr if_ep =
                make_endpoint(udp_iface.empty() ? "0.0.0.0" : udp_iface, 0);
            const in_addr if_addr =
                reinterpret_cast<const sockaddr_in*>(&if_ep.sa)->sin_addr;
            const auto ttl = static_cast<unsigned char>(udp_ttl);
            if (setsockopt(udp, IPPROTO_IP, IP_MULTICAST_IF,
                    reinterpret_cast<const char*>(&if_addr), sizeof(if_addr))
                    != 0
                || setsockopt(udp, IPPROTO_IP, IP_MULTICAST_TTL,
                       reinterpret_cast<const char*>(&ttl), sizeof(ttl))
                    != 0) {
                std::cerr << "UDP IPv4 multicast setsockopt failed: errno="
                          << udp_last_error() << "\n";
                close_udp_fd(udp);
                return 2;
            }
        } else {
            const unsigned int if_idx = resolve_ipv6_iface_index(udp_iface);
            const int hops = udp_ttl;
            if (setsockopt(udp, IPPROTO_IPV6, IPV6_MULTICAST_IF,
                    reinterpret_cast<const char*>(&if_idx), sizeof(if_idx))
                    != 0
                || setsockopt(udp, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
                       reinterpret_cast<const char*>(&hops), sizeof(hops))
                    != 0) {
                std::cerr << "UDP IPv6 multicast setsockopt failed: errno="
                          << udp_last_error() << "\n";
                close_udp_fd(udp);
                return 2;
            }
        }
    }

    // Single-writer outbound queue drained by the precision emitter loop so no
    // UDP sendto() ever runs under engine_mu and leg threads never reorder sends.
    std::mutex engine_mu;
    std::condition_variable engine_cv;
    std::deque<std::vector<uint8_t>> out_queue;
    const size_t max_out_queue =
        static_cast<size_t>(std::max(ecfg.max_window_pkts, 64)) + 512U;
    uint64_t out_queue_drops = 0;

    rtp_srt_gw::EngineCallbacks cb {};
    cb.on_emit = [&](const uint8_t* data, size_t len, int, uint16_t, int64_t,
                     bool, int64_t, int64_t) {
        if (out_queue.size() >= max_out_queue) {
            ++out_queue_drops;
            return;
        }
        out_queue.emplace_back(data, data + len);
    };
    cb.on_conflict = [](const rtp_srt_gw::ConflictEvent& ev) {
        std::ostringstream o;
        o << "{\"event\":\"alarm_payload_conflict\",\"gen\":" << ev.gen
          << ",\"ext_seq\":" << ev.ext_seq << ",\"first_leg\":" << ev.first_leg
          << ",\"second_leg\":" << ev.second_leg
          << ",\"first_size\":" << ev.first_size
          << ",\"second_size\":" << ev.second_size
          << ",\"diff_offset\":" << ev.diff_offset
          << ",\"after_emit\":" << (ev.after_emit ? "true" : "false") << "}";
        emit_stderr_line(o.str());
    };
    cb.on_reanchor = [](const rtp_srt_gw::ReanchorEvent& ev) {
        char ohex[16];
        char nhex[16];
        std::snprintf(ohex, sizeof(ohex), "0x%08x", ev.old_ssrc);
        std::snprintf(nhex, sizeof(nhex), "0x%08x", ev.new_ssrc);
        std::ostringstream o;
        o << "{\"event\":\"ssrc_reanchor\",\"old_gen\":" << ev.old_gen
          << ",\"new_gen\":" << ev.new_gen << ",\"old_ssrc\":\"" << ohex << "\""
          << ",\"new_ssrc\":\"" << nhex << "\""
          << ",\"new_seq0\":" << ev.new_seq0 << "}";
        emit_stderr_line(o.str());
    };

    rtp_srt_gw::RtpMergeEngine engine(ecfg, std::move(cb));

    RxLegState st_a {0, leg_a, {}, SRT_INVALID_SOCK, {}};
    RxLegState st_b {1, leg_b, {}, SRT_INVALID_SOCK, {}};
    const bool use_b =
        leg_b.set && ecfg.strategy != rtp_srt_gw::Strategy::single;

    auto rx_leg_fn = [&](RxLegState* st) {
        // Receive buffer >= 2048 B (> 1456 B max Live payload) to prevent
        // Haivision silent truncation if a peer ever exceeds 1316 B.
        std::vector<uint8_t> rbuf(2048U);
        SRTSOCKET ls = SRT_INVALID_SOCK;
        auto close_ls = [&]() {
            if (ls != SRT_INVALID_SOCK) {
                srt_close(ls);
                ls = SRT_INVALID_SOCK;
            }
        };

        auto session = peer_session(cfg, st->spec, false, st->id);
        if (st->spec.listener) {
            ls = srt_create_socket();
            if (ls == SRT_INVALID_SOCK
                || !configure_srt_socket(ls, cfg, st->spec, false, false)) {
                emit_stderr_line("{\"event\":\"leg_setup_error\",\"leg\":"
                    + std::to_string(st->id) + "}");
                close_ls();
                emit_stdout_line(session.json("refused", "configuration"));
                fail_setup();
                return;
            }
            const bool syn = false;
            (void)set_opt(ls, SRTO_RCVSYN, syn, "SRTO_RCVSYN");
            if (srt_bind(ls,
                    reinterpret_cast<const sockaddr*>(&st->spec.remote.sa),
                    static_cast<int>(st->spec.remote.sa_len))
                    == SRT_ERROR
                || srt_listen(ls, 4) == SRT_ERROR) {
                std::ostringstream o;
                o << "{\"event\":\"leg_listen_error\",\"leg\":" << st->id
                  << ",\"message\":" << json_escape(srt_getlasterror_str())
                  << "}";
                emit_stderr_line(o.str());
                close_ls();
                emit_stdout_line(session.json("refused", "configuration"));
                fail_setup();
                return;
            }
            {
                std::ostringstream o;
                o << "{\"event\":\"leg_listening\",\"role\":\"rx\",\"leg\":"
                  << st->id
                  << ",\"addr\":" << json_escape(st->spec.remote.format())
                  << "}";
                emit_stdout_line(o.str());
            }
        }

        int auth_backoff_ms = 1000;
        session.attempt = 0;
        while (!g_stop.load(std::memory_order_relaxed)) {
            if (session.attempt != 0 && !cfg.reconnect) {
                break;
            }
            ++session.attempt;
            emit_stdout_line(session.json("starting", "none"));

            SRTSOCKET c = SRT_INVALID_SOCK;
            if (st->spec.listener) {
                while (!g_stop.load(std::memory_order_relaxed)) {
                    sockaddr_storage peer {};
                    int plen = static_cast<int>(sizeof(peer));
                    c = srt_accept(
                        ls, reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (c != SRT_INVALID_SOCK) {
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
                if (c == SRT_INVALID_SOCK) {
                    emit_stdout_line(session.json("disconnected", "none"));
                    break;
                }
            } else {
                const int delay_before = auth_backoff_ms;
                const ConnectOutcome co = connect_caller_leg(
                    cfg, st->spec, false, "rx", st->id, auth_backoff_ms);
                if (co.sock == SRT_INVALID_SOCK) {
                    report_connect_failure(session, co);
                    if (co.auth_rejected) {
                        std::lock_guard lk(st->mu);
                        ++st->snap.auth_rejects;
                    }
                    if (!g_stop.load(std::memory_order_relaxed)) {
                        sleep_interruptible_ms(co.auth_rejected
                                ? delay_before
                                : cfg.reconnect_delay_ms);
                    }
                    continue;
                }
                c = co.sock;
            }

            const bool rcvsyn = true;
            const int32_t rto = 50;
            (void)set_opt(c, SRTO_RCVSYN, rcvsyn, "SRTO_RCVSYN");
            (void)set_opt(c, SRTO_RCVTIMEO, rto, "SRTO_RCVTIMEO");
            SrtLegSnapshot init_snap {};
            bool observed = false;
            {
                std::lock_guard lk(st->mu);
                capture_srt_snapshot(c, st->snap);
                // A peer that left before this snapshot was never observed.
                observed = srt_getsockstate(c) == SRTS_CONNECTED;
                if (observed) {
                    st->sock = c;
                    st->snap.connected = true;
                    ++st->snap.sessions;
                } else {
                    st->snap.peer = {};
                }
                init_snap = st->snap;
            }
            if (!observed) {
                srt_close(c);
                report_setup_lost(session);
                if (cfg.reconnect && !g_stop.load(std::memory_order_relaxed)) {
                    sleep_interruptible_ms(cfg.reconnect_delay_ms);
                }
                continue;
            }
            emit_stdout_line(session.json("connected", "none", init_snap.peer));
            {
                std::ostringstream o;
                o << "{\"event\":\"leg_connected\",\"role\":\"rx\",\"leg\":"
                  << st->id << ",\"session\":" << init_snap.sessions
                  << ",\"eff_payload\":" << init_snap.eff_payload
                  << ",\"tsbpd_mode\":"
                  << (init_snap.eff_tsbpd_mode ? "true" : "false")
                  << ",\"crypto_mode\":" << init_snap.eff_crypto_mode
                  << ",\"acp1_active\":"
                  << srt_demo::json_bool(init_snap.peer.acp1)
                  << ",\"peer_verified\":"
                  << srt_demo::json_bool(init_snap.peer.verified) << "}";
                emit_stdout_line(o.str());
            }

            int since_snap = 0;
            while (!g_stop.load(std::memory_order_relaxed)) {
                SRT_MSGCTRL mc = srt_msgctrl_default;
                const int rc =
                    srt_recvmsg2(c, reinterpret_cast<char*>(rbuf.data()),
                        static_cast<int>(rbuf.size()), &mc);
                if (rc > 0) {
                    const int64_t now = mono_ns();
                    std::vector<uint8_t> pkt(
                        rbuf.data(), rbuf.data() + static_cast<size_t>(rc));
                    bool wake = false;
                    {
                        std::lock_guard lk(engine_mu);
                        const auto dl_before = engine.next_deadline_ns();
                        const size_t q_before = out_queue.size();
                        engine.on_packet(st->id, now, std::move(pkt));
                        const auto dl_after = engine.next_deadline_ns();
                        wake = (out_queue.size() > q_before)
                            || (dl_after.has_value()
                                && (!dl_before.has_value()
                                    || *dl_after < *dl_before));
                    }
                    if (wake) {
                        engine_cv.notify_one();
                    }
                    if (++since_snap >= 250) {
                        std::lock_guard lk(st->mu);
                        capture_srt_snapshot(c, st->snap);
                        since_snap = 0;
                    }
                    continue;
                }
                const int code = srt_getlasterror(nullptr);
                if (code == SRT_ETIMEOUT || code == SRT_EASYNCRCV) {
                    {
                        std::lock_guard lk(st->mu);
                        capture_srt_snapshot(c, st->snap);
                    }
                    const auto state = srt_getsockstate(c);
                    if (state == SRTS_BROKEN || state == SRTS_CLOSED
                        || state == SRTS_NONEXIST) {
                        break;
                    }
                    continue;
                }
                break;
            }

            {
                std::lock_guard lk(st->mu);
                capture_srt_snapshot(c, st->snap);
                st->snap.connected = false;
                st->snap.peer = {};
                st->sock = SRT_INVALID_SOCK;
            }
            srt_close(c);
            emit_stdout_line(session.json("disconnected", "none"));
            if (!g_stop.load(std::memory_order_relaxed)) {
                emit_stdout_line(
                    "{\"event\":\"leg_disconnected\",\"role\":\"rx\",\"leg\":"
                    + std::to_string(st->id) + "}");
                if (cfg.reconnect) {
                    sleep_interruptible_ms(cfg.reconnect_delay_ms);
                }
            }
        }
        close_ls();
        engine_cv.notify_one();
    };

    // The gateway ends once no leg thread is left (startup failure, or every
    // leg finished with --reconnect off) instead of idling without a leg.
    std::atomic<int> legs_running {use_b ? 2 : 1};
    auto run_leg = [&rx_leg_fn, &legs_running, &engine_cv](RxLegState* st) {
        rx_leg_fn(st);
        legs_running.fetch_sub(1, std::memory_order_release);
        engine_cv.notify_one();
    };
    std::thread ta(run_leg, &st_a);
    std::thread tb;
    if (use_b) {
        tb = std::thread(run_leg, &st_b);
    }

    {
        std::ostringstream o;
        o << "{\"event\":\"ready\",\"mode\":\"rx\",\"strategy\":"
          << json_escape(rtp_srt_gw::strategy_name(ecfg.strategy))
          << ",\"playout_mode\":"
          << json_escape(rtp_srt_gw::playout_mode_name(ecfg.playout_mode))
          << ",\"playout_delay_ms\":" << ecfg.playout_delay_ms
          << ",\"tsbpd\":" << (cfg.tsbpd ? "true" : "false")
          << ",\"udp_out\":" << json_escape(udp_out.format())
          << ",\"payload_size\":" << cfg.payload_size
          << ",\"legs\":" << (use_b ? 2 : 1) << ",\"crypto_mode\":"
          << json_escape(crypto_mode_name(cfg.crypto_mode)) << ",\"peer_auth\":"
          << json_escape(peer_auth_mode_name(cfg.peer_auth)) << "}";
        emit_stdout_line(o.str());
    }

    uint64_t udp_tx_errors = 0;

    auto flush_udp_batch = [&](std::deque<std::vector<uint8_t>>& batch) {
        while (!batch.empty()) {
            const auto& pkt = batch.front();
#if defined(_WIN32)
            const int sent =
                ::sendto(udp, reinterpret_cast<const char*>(pkt.data()),
                    static_cast<int>(pkt.size()), 0,
                    reinterpret_cast<const sockaddr*>(&udp_out.sa),
                    static_cast<int>(udp_out.sa_len));
#else
            const ssize_t sent = ::sendto(udp, pkt.data(), pkt.size(), 0,
                reinterpret_cast<const sockaddr*>(&udp_out.sa), udp_out.sa_len);
#endif
            if (sent < 0 || static_cast<size_t>(sent) != pkt.size()) {
                ++udp_tx_errors;
            }
            batch.pop_front();
        }
    };

    auto read_snap = [](RxLegState& st) {
        std::lock_guard lk(st.mu);
        if (st.sock != SRT_INVALID_SOCK) {
            capture_srt_snapshot(st.sock, st.snap);
        }
        return st.snap;
    };

    auto emit_stats = [&](const char* event_name) {
        const auto sa = read_snap(st_a);
        SrtLegSnapshot sb {};
        if (use_b) {
            sb = read_snap(st_b);
        }
        std::string ej;
        rtp_srt_gw::EngineStats es {};
        uint64_t qdrops = 0;
        {
            std::lock_guard lk(engine_mu);
            ej = engine.stats_json();
            es = engine.stats();
            qdrops = out_queue_drops;
        }
        {
            std::ostringstream o;
            o << "{\"event\":\"" << event_name << "\",\"mode\":\"rx\""
              << ",\"udp_tx_errors\":" << udp_tx_errors
              << ",\"out_queue_drops\":" << qdrops << ",\"merge\":" << ej
              << ",\"leg_a\":" << snap_json(sa);
            if (use_b) {
                o << ",\"leg_b\":" << snap_json(sb);
            }
            o << "}";
            emit_stdout_line(o.str());
        }

        if (!prom_file.empty()) {
            std::ostringstream p;
            auto append_leg = [&](const char* lbl, const SrtLegSnapshot& sn) {
                p << "rtp_srt_gw_rx_leg_connected{leg=\"" << lbl << "\"} "
                  << (sn.connected ? 1 : 0) << "\n"
                  << "rtp_srt_gw_rx_leg_acp1_active{leg=\"" << lbl << "\"} "
                  << (sn.connected && sn.peer.acp1 ? (*sn.peer.acp1 ? "1" : "0")
                                                   : "NaN")
                  << "\n"
                  << "rtp_srt_gw_rx_leg_auth_rejects_total{leg=\"" << lbl
                  << "\"} " << sn.auth_rejects << "\n"
                  << "rtp_srt_gw_rx_leg_srt_rcv_drop_total{leg=\"" << lbl
                  << "\"} " << sn.pkt_rcv_drop << "\n"
                  << "rtp_srt_gw_rx_leg_srt_rcv_retrans_total{leg=\"" << lbl
                  << "\"} " << sn.pkt_rcv_retrans << "\n";
            };
            p << std::fixed << std::setprecision(3)
              << "rtp_srt_gw_rx_emitted_packets_total " << es.emitted_total
              << "\n"
              << "rtp_srt_gw_rx_emitted_bytes_total " << es.emitted_bytes
              << "\n"
              << "rtp_srt_gw_rx_udp_tx_errors_total " << udp_tx_errors << "\n"
              << "rtp_srt_gw_rx_out_queue_drops_total " << qdrops << "\n"
              << "rtp_srt_gw_rx_invalid_rtp_total " << es.invalid_rtp << "\n"
              << "rtp_srt_gw_rx_duplicates_suppressed_total "
              << es.duplicates_suppressed << "\n"
              << "rtp_srt_gw_rx_late_discards_total " << es.late_discards
              << "\n"
              << "rtp_srt_gw_rx_missing_skipped_total "
              << es.missing_skipped_total << "\n"
              << "rtp_srt_gw_rx_deadline_miss_time_total "
              << es.deadline_miss_time << "\n"
              << "rtp_srt_gw_rx_deadline_miss_playout_total "
              << es.deadline_miss_playout << "\n"
              << "rtp_srt_gw_rx_deadline_miss_window_total "
              << es.deadline_miss_window << "\n"
              << "rtp_srt_gw_rx_ts_jump_rejected_total " << es.ts_jump_rejected
              << "\n"
              << "rtp_srt_gw_rx_playout_late_emissions_total "
              << es.playout_late_emissions << "\n"
              << "rtp_srt_gw_rx_playout_window_evictions_total "
              << es.playout_window_evictions << "\n"
              << "rtp_srt_gw_rx_drift_corrections_total "
              << es.drift_correction_count << "\n"
              << "rtp_srt_gw_rx_payload_conflicts_total "
              << es.payload_conflict_count << "\n"
              << "rtp_srt_gw_rx_stale_generation_rejected_total "
              << es.stale_gen_rejected << "\n"
              << "rtp_srt_gw_rx_reanchors_total " << es.reanchor_count << "\n"
              << "rtp_srt_gw_rx_failover_switches_total "
              << es.failover_switches << "\n"
              << "rtp_srt_gw_rx_only_seen_total{leg=\"a\"} "
              << es.emitted_only_seen[0] << "\n"
              << "rtp_srt_gw_rx_only_seen_total{leg=\"b\"} "
              << es.emitted_only_seen[1] << "\n"
              << "rtp_srt_gw_rx_queue_packets " << es.current_queue_pkts << "\n"
              << "rtp_srt_gw_rx_peak_queue_packets " << es.peak_queue_pkts
              << "\n"
              << "rtp_srt_gw_rx_peak_queue_age_ms " << es.peak_queue_age_ms
              << "\n"
              << "rtp_srt_gw_rx_inter_emit_spacing_p99_ms "
              << es.inter_emit_spacing_ms.p99_ms << "\n";
            append_leg("a", sa);
            if (use_b) {
                append_leg("b", sb);
            }
            write_atomic_file(prom_file, p.str());
        }
    };

    int64_t next_stats_ns = (stats_interval_ms > 0)
        ? (mono_ns() + static_cast<int64_t>(stats_interval_ms) * 1'000'000LL)
        : 0;

    std::deque<std::vector<uint8_t>> local_batch;
    while (!g_stop.load(std::memory_order_relaxed)
        && legs_running.load(std::memory_order_acquire) > 0) {
        int64_t now = mono_ns();
        std::optional<int64_t> next_dl;
        {
            std::unique_lock lk(engine_mu);
            engine.on_tick(now);
            if (!out_queue.empty()) {
                local_batch.swap(out_queue);
            }
            next_dl = engine.next_deadline_ns();
            if (local_batch.empty()
                && !g_stop.load(std::memory_order_relaxed)) {
                int64_t wake_ns =
                    now + 50'000'000LL; // 50 ms stop-check ceiling
                if (next_dl.has_value() && *next_dl < wake_ns) {
                    wake_ns = *next_dl;
                }
                if (next_stats_ns > 0 && next_stats_ns < wake_ns) {
                    wake_ns = next_stats_ns;
                }
                if (wake_ns > now) {
                    engine_cv.wait_until(lk, ns_to_tp(wake_ns));
                }
                now = mono_ns();
                engine.on_tick(now);
                if (!out_queue.empty()) {
                    local_batch.swap(out_queue);
                }
            }
        }
        if (!local_batch.empty()) {
            flush_udp_batch(local_batch);
        }
        if (next_stats_ns > 0 && now >= next_stats_ns) {
            emit_stats("stats");
            next_stats_ns =
                now + static_cast<int64_t>(stats_interval_ms) * 1'000'000LL;
        }
    }

    ta.join();
    if (tb.joinable()) {
        tb.join();
    }
    {
        std::lock_guard lk(engine_mu);
        engine.flush_eos(mono_ns());
        local_batch.swap(out_queue);
    }
    flush_udp_batch(local_batch);
    emit_stats("complete");
    close_udp_fd(udp);
    return exit_code();
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc < 2 || std::string_view(argv[1]) == "--help"
            || std::string_view(argv[1]) == "-h") {
            print_usage();
            return 0;
        }
        const std::string mode = argv[1];
        if (mode != "tx" && mode != "rx") {
            std::cerr << "first argument must be tx or rx (use --help)\n";
            return 1;
        }

        CommonSrtCfg cfg {};
        LegSpec leg_a {};
        LegSpec leg_b {};
        std::string bind_a;
        std::string bind_b;
        EndpointAddr udp_in {};
        EndpointAddr udp_out {};
        std::string udp_iface;
        int udp_ttl = 1;
        int udp_rcvbuf = 4 * 1024 * 1024;
        int udp_sndbuf = 4 * 1024 * 1024;
        bool validate_rtp = true;
        int stats_interval_ms = 1000;
        std::string prom_file;
        rtp_srt_gw::EngineConfig ecfg {};
        bool playout_delay_explicit = false;
        bool hold_ms_explicit = false;
        bool weights_explicit = false;

        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            auto need = [&]() -> std::string {
                if (i + 1 >= argc) {
                    throw std::runtime_error("missing value for " + a);
                }
                return argv[++i];
            };
            if (a == "--help" || a == "-h") {
                print_usage();
                return 0;
            } else if (a == "--leg-a") {
                const LegSpec parsed = parse_leg_spec(need());
                leg_a.set = parsed.set;
                leg_a.listener = parsed.listener;
                leg_a.remote = parsed.remote;
            } else if (a == "--bind-a") {
                bind_a = need();
            } else if (a == "--bind-device-a") {
                leg_a.bind_device = need();
            } else if (a == "--leg-b") {
                const LegSpec parsed = parse_leg_spec(need());
                leg_b.set = parsed.set;
                leg_b.listener = parsed.listener;
                leg_b.remote = parsed.remote;
            } else if (a == "--bind-b") {
                bind_b = need();
            } else if (a == "--bind-device-b") {
                leg_b.bind_device = need();
            } else if (a == "--payload-size") {
                cfg.payload_size = std::stoi(need());
            } else if (a == "--mss") {
                cfg.mss = std::stoi(need());
            } else if (a == "--latency-ms") {
                cfg.latency_ms = std::stoi(need());
            } else if (a == "--latency-a-ms") {
                leg_a.latency_ms = std::stoi(need());
            } else if (a == "--latency-b-ms") {
                leg_b.latency_ms = std::stoi(need());
            } else if (a == "--peer-latency-ms") {
                cfg.peer_latency_ms = std::stoi(need());
            } else if (a == "--peer-latency-a-ms") {
                leg_a.peer_latency_ms = std::stoi(need());
            } else if (a == "--peer-latency-b-ms") {
                leg_b.peer_latency_ms = std::stoi(need());
            } else if (a == "--maxbw") {
                cfg.maxbw = std::stoll(need());
            } else if (a == "--maxbw-a") {
                leg_a.maxbw = std::stoll(need());
            } else if (a == "--maxbw-b") {
                leg_b.maxbw = std::stoll(need());
            } else if (a == "--maxrexmitbw") {
                cfg.maxrexmitbw = std::stoll(need());
            } else if (a == "--maxrexmitbw-a") {
                leg_a.maxrexmitbw = std::stoll(need());
            } else if (a == "--maxrexmitbw-b") {
                leg_b.maxrexmitbw = std::stoll(need());
            } else if (a == "--maxbw-include-ipudp") {
                cfg.maxbw_include_ipudp = true;
            } else if (a == "--dont-fragment") {
                cfg.dont_fragment = true;
            } else if (a == "--tsbpd") {
                const auto v = need();
                if (v == "on") {
                    cfg.tsbpd = true;
                } else if (v == "off") {
                    cfg.tsbpd = false;
                } else {
                    throw std::runtime_error("--tsbpd must be on or off");
                }
            } else if (a == "--msgttl-ms") {
                cfg.msgttl_ms = std::stoi(need());
            } else if (a == "--tx-mode") {
                const auto v = need();
                if (v == "duplicate") {
                    cfg.tx_mode = TxMode::duplicate;
                } else if (v == "weighted-split") {
                    cfg.tx_mode = TxMode::weighted_split;
                } else {
                    throw std::runtime_error(
                        "--tx-mode must be duplicate or weighted-split");
                }
            } else if (a == "--weight-a") {
                cfg.weight_a = std::stoi(need());
                weights_explicit = true;
            } else if (a == "--weight-b") {
                cfg.weight_b = std::stoi(need());
                weights_explicit = true;
            } else if (a == "--conn-timeout-ms") {
                cfg.conn_timeout_ms = std::stoi(need());
            } else if (a == "--peer-idle-timeout-ms") {
                cfg.peer_idle_timeout_ms = std::stoi(need());
            } else if (a == "--reconnect") {
                const auto v = need();
                if (v == "on") {
                    cfg.reconnect = true;
                } else if (v == "off") {
                    cfg.reconnect = false;
                } else {
                    throw std::runtime_error("--reconnect must be on or off");
                }
            } else if (a == "--reconnect-delay-ms") {
                cfg.reconnect_delay_ms = std::stoi(need());
            } else if (a == "--fail-on-auth-reject") {
                cfg.fail_on_auth_reject = true;
            } else if (a == "--listener-warmup-ms") {
                cfg.listener_warmup_ms = std::stoi(need());
            } else if (a == "--stream-id") {
                cfg.stream_id = need();
            } else if (a == "--stream-id-a") {
                leg_a.stream_id = need();
            } else if (a == "--stream-id-b") {
                leg_b.stream_id = need();
            } else if (a == "--crypto" || a == "--crypto-mode") {
                const auto v = need();
                cfg.crypto_mode_explicit = true;
                if (v == "ctr") {
                    cfg.crypto_mode = CryptoMode::ctr;
                } else if (v == "gcm") {
                    cfg.crypto_mode = CryptoMode::gcm;
                } else {
                    throw std::runtime_error(
                        "--crypto-mode must be ctr or gcm");
                }
            } else if (a == "--passphrase-env") {
                cfg.passphrase_env = need();
            } else if (a == "--passphrase-env-a") {
                leg_a.passphrase_env = need();
            } else if (a == "--passphrase-env-b") {
                leg_b.passphrase_env = need();
            } else if (a == "--peer-auth") {
                const auto v = need();
                if (v == "off") {
                    cfg.peer_auth = PeerAuthMode::off;
                } else if (v == "hybrid-psk") {
                    cfg.peer_auth = PeerAuthMode::hybrid_psk;
                } else if (v == "passwordless") {
                    cfg.peer_auth = PeerAuthMode::passwordless;
                } else if (v == "v2-x25519-mlkem768") {
                    cfg.peer_auth = PeerAuthMode::v2_x25519_mlkem768;
                } else if (v == "v2-p384-mlkem1024") {
                    cfg.peer_auth = PeerAuthMode::v2_p384_mlkem1024;
                } else {
                    throw std::runtime_error(
                        "--peer-auth must be off, hybrid-psk, passwordless, "
                        "v2-x25519-mlkem768, or v2-p384-mlkem1024");
                }
            } else if (a == "--peer-auth-key-file") {
                cfg.peer_auth_key_file = need();
            } else if (a == "--peer-auth-key-env") {
                cfg.peer_auth_key_env = need();
            } else if (a == "--peer-auth-trusted-file") {
                cfg.peer_auth_trusted_file = need();
            } else if (a == "--peer-auth-trusted-a") {
                leg_a.peer_auth_trusted_file = need();
            } else if (a == "--peer-auth-trusted-b") {
                leg_b.peer_auth_trusted_file = need();
            } else if (a == "--stats-interval-ms") {
                stats_interval_ms = std::stoi(need());
            } else if (a == "--prom-file") {
                prom_file = need();
            } else if (a == "--log-level") {
                cfg.log_level = need();
            } else if (a == "--udp-in") {
                udp_in = parse_host_port(need());
            } else if (a == "--udp-out") {
                udp_out = parse_host_port(need());
            } else if (a == "--udp-iface") {
                udp_iface = need();
            } else if (a == "--udp-ttl") {
                udp_ttl = std::stoi(need());
            } else if (a == "--udp-rcvbuf") {
                udp_rcvbuf = std::stoi(need());
            } else if (a == "--udp-sndbuf") {
                udp_sndbuf = std::stoi(need());
            } else if (a == "--validate-rtp") {
                const auto v = need();
                if (v == "on") {
                    validate_rtp = true;
                } else if (v == "off") {
                    validate_rtp = false;
                } else {
                    throw std::runtime_error(
                        "--validate-rtp must be on or off");
                }
            } else if (a == "--strict-mpegts") {
                ecfg.strict_rfc2250_ts = true;
            } else if (a == "--strategy") {
                const auto v = need();
                if (v == "single") {
                    ecfg.strategy = rtp_srt_gw::Strategy::single;
                } else if (v == "failover") {
                    ecfg.strategy = rtp_srt_gw::Strategy::failover;
                } else if (v == "merge") {
                    ecfg.strategy = rtp_srt_gw::Strategy::merge;
                } else if (v == "stripe") {
                    ecfg.strategy = rtp_srt_gw::Strategy::stripe;
                } else {
                    throw std::runtime_error("invalid --strategy: " + v);
                }
            } else if (a == "--playout-mode") {
                const auto v = need();
                if (v == "rtp-ts") {
                    ecfg.playout_mode = rtp_srt_gw::PlayoutMode::rtp_ts;
                } else if (v == "immediate") {
                    ecfg.playout_mode = rtp_srt_gw::PlayoutMode::immediate;
                } else {
                    throw std::runtime_error(
                        "--playout-mode must be rtp-ts or immediate");
                }
            } else if (a == "--playout-delay-ms") {
                ecfg.playout_delay_ms = std::stoi(need());
                playout_delay_explicit = true;
            } else if (a == "--rtp-clock-hz") {
                const auto hz = std::stoul(need());
                if (hz < 1000UL || hz > 1000000UL) {
                    throw std::runtime_error(
                        "--rtp-clock-hz must be 1000..1000000");
                }
                ecfg.rtp_clock_hz = static_cast<uint32_t>(hz);
            } else if (a == "--max-ts-jump-ms") {
                ecfg.max_ts_jump_ms = std::stoi(need());
            } else if (a == "--drift-tracking") {
                const auto v = need();
                if (v == "on") {
                    ecfg.drift_tracking = true;
                } else if (v == "off") {
                    ecfg.drift_tracking = false;
                } else {
                    throw std::runtime_error(
                        "--drift-tracking must be on or off");
                }
            } else if (a == "--hold-ms") {
                ecfg.hold_ms = std::stoi(need());
                hold_ms_explicit = true;
            } else if (a == "--max-window-pkts") {
                ecfg.max_window_pkts = std::stoi(need());
            } else if (a == "--history-pkts") {
                const auto v = need();
                if (!v.empty() && v[0] == '-') {
                    throw std::runtime_error("--history-pkts must be >= 0");
                }
                ecfg.history_ring_cap = static_cast<size_t>(std::stoull(v));
            } else if (a == "--failover-silence-ms") {
                ecfg.failover_silence_ms = std::stoi(need());
            } else if (a == "--primary-leg") {
                const auto v = need();
                if (v == "first" || v == "-1") {
                    ecfg.primary_leg = -1;
                } else if (v == "0" || v == "a" || v == "A") {
                    ecfg.primary_leg = 0;
                } else if (v == "1" || v == "b" || v == "B") {
                    ecfg.primary_leg = 1;
                } else {
                    throw std::runtime_error("invalid --primary-leg: " + v);
                }
            } else if (a == "--failback-ms") {
                ecfg.failback_ms = std::stoi(need());
            } else if (a == "--reanchor") {
                const auto v = need();
                if (v == "reject") {
                    ecfg.reanchor_policy = rtp_srt_gw::ReanchorPolicy::reject;
                } else if (v == "confirm") {
                    ecfg.reanchor_policy = rtp_srt_gw::ReanchorPolicy::confirm;
                } else {
                    throw std::runtime_error("invalid --reanchor: " + v);
                }
            } else if (a == "--reanchor-confirm-pkts") {
                ecfg.reanchor_confirm_pkts = std::stoi(need());
            } else if (a == "--max-seq-jump") {
                ecfg.max_seq_jump = std::stoi(need());
            } else {
                throw std::runtime_error("unknown option: " + a);
            }
        }

        if (!leg_a.set) {
            throw std::runtime_error("--leg-a is required");
        }
        if (!bind_a.empty()) {
            leg_a.bind_addr = make_endpoint(bind_a, 0);
            if (leg_a.bind_addr.af != leg_a.remote.af) {
                throw std::runtime_error(
                    "--bind-a address family must match --leg-a");
            }
        }
        if (!bind_b.empty()) {
            if (!leg_b.set) {
                throw std::runtime_error("--bind-b requires --leg-b");
            }
            leg_b.bind_addr = make_endpoint(bind_b, 0);
            if (leg_b.bind_addr.af != leg_b.remote.af) {
                throw std::runtime_error(
                    "--bind-b address family must match --leg-b");
            }
        }

        // Resolve crypto mode defaults and cross-validate PeerAuth/passphrase rules.
        const bool any_passphrase = !cfg.passphrase_env.empty()
            || leg_a.passphrase_env.has_value()
            || leg_b.passphrase_env.has_value();
        if (cfg.peer_auth != PeerAuthMode::off) {
            if (cfg.crypto_mode_explicit
                && cfg.crypto_mode != CryptoMode::gcm) {
                throw std::runtime_error(
                    "--peer-auth requires --crypto-mode gcm");
            }
            cfg.crypto_mode = CryptoMode::gcm;
        } else if (any_passphrase && !cfg.crypto_mode_explicit) {
            cfg.crypto_mode = CryptoMode::ctr;
        } else if (cfg.crypto_mode_explicit && !any_passphrase) {
            throw std::runtime_error(
                "--crypto-mode requires --passphrase-env or --peer-auth");
        }
        if (!cfg.tsbpd
            && (cfg.crypto_mode == CryptoMode::gcm
                || cfg.peer_auth != PeerAuthMode::off)) {
            throw std::runtime_error(
                "--tsbpd off is incompatible with AES-GCM / --peer-auth (use "
                "cleartext or --crypto ctr for --tsbpd off benchmarks)");
        }

        // Validate compile-time feature availability upfront (fail closed).
        if (cfg.dont_fragment) {
#ifndef ROBOTWEAX_SRT_PMTU_STATS_VERSION
            throw std::runtime_error("--dont-fragment requires Robotweax "
                                     "Transport (SRTO_ROBOTWEAX_DONTFRAG)");
#endif
        }
        if (cfg.maxbw_include_ipudp) {
#ifndef ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION
            throw std::runtime_error(
                "--maxbw-include-ipudp requires Robotweax Transport v0.5.2+");
#endif
        }
        if (is_peer_auth_v2(cfg.peer_auth)) {
#if !defined(ROBOTWEAX_SRT_PQC)                                                \
    && !defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2)
            throw std::runtime_error(
                "--peer-auth v2-* requires Robotweax Transport built with "
                "ROBOTWEAX_SRT_ENABLE_PQC=ON (OpenSSL >= 3.5)");
#endif
        } else if (cfg.peer_auth != PeerAuthMode::off) {
#if !defined(ENABLE_AEAD_API_PREVIEW)                                          \
    || !defined(ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK)
            throw std::runtime_error("--peer-auth requires Robotweax Transport "
                                     "with AEAD + PeerAuth enabled");
#endif
        }
        if (cfg.crypto_mode == CryptoMode::gcm) {
#ifndef ENABLE_AEAD_API_PREVIEW
            throw std::runtime_error(
                "AES-GCM requires an ENABLE_AEAD_API_PREVIEW build");
#endif
        }
        if (cfg.maxrexmitbw >= 0 || leg_a.maxrexmitbw.has_value()
            || leg_b.maxrexmitbw.has_value()) {
#ifndef ENABLE_MAXREXMITBW
            throw std::runtime_error(
                "--maxrexmitbw requires an ENABLE_MAXREXMITBW build");
#endif
        }

        // Validate per-leg credentials, latency ranges, and payload ceilings.
        auto validate_leg = [&](const LegSpec& leg, const char* lbl) {
            const ResolvedLegCfg lcfg = resolve_leg_cfg(cfg, leg);
            if (lcfg.latency_ms < 20 || lcfg.latency_ms > 60000) {
                throw std::runtime_error(
                    std::string(lbl) + " latency must be 20..60000 ms");
            }
            if (lcfg.peer_latency_ms < 0 || lcfg.peer_latency_ms > 60000) {
                throw std::runtime_error(
                    std::string(lbl) + " peer latency must be 0..60000 ms");
            }
            const int ceil_bytes =
                max_payload_for(leg.remote.af, cfg.crypto_mode);
            if (cfg.payload_size < 12 || cfg.payload_size > ceil_bytes) {
                throw std::runtime_error(std::string(lbl) + " --payload-size "
                    + std::to_string(cfg.payload_size) + " exceeds ceiling "
                    + std::to_string(ceil_bytes)
                    + " B for address family / cipher");
            }
            if (cfg.peer_auth == PeerAuthMode::off) {
                if (!lcfg.peer_auth_key_file.empty()
                    || !lcfg.peer_auth_key_env.empty()
                    || !lcfg.peer_auth_trusted_file.empty()) {
                    throw std::runtime_error(
                        "--peer-auth-* credential options require --peer-auth");
                }
            } else {
                if (lcfg.peer_auth_key_file.empty()
                    == lcfg.peer_auth_key_env.empty()) {
                    throw std::runtime_error("--peer-auth requires exactly one "
                                             "of --peer-auth-key-file "
                                             "or --peer-auth-key-env");
                }
                if (lcfg.peer_auth_trusted_file.empty()) {
                    throw std::runtime_error(
                        "--peer-auth requires --peer-auth-trusted-file (or "
                        "per-leg)");
                }
                if (is_peer_auth_v2(cfg.peer_auth)) {
#if defined(ROBOTWEAX_SRT_PQC)                                                 \
    || defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2)
                    const PeerAuthV2Params vp =
                        peer_auth_v2_params(cfg.peer_auth);
                    std::vector<unsigned char> tmp_k;
                    struct EraseVec {
                        std::vector<unsigned char>& v;
                        ~EraseVec()
                        {
                            if (!v.empty()) {
                                wipe_memory(v.data(), v.size());
                            }
                        }
                    } guard {tmp_k};
                    load_peer_auth_v2_private_key(
                        lcfg, vp.total_priv_len, tmp_k);
                    (void)load_peer_auth_v2_trusted(
                        lcfg.peer_auth_trusted_file, vp.total_pub_len);
#endif
                } else {
                    if (cfg.peer_auth == PeerAuthMode::hybrid_psk
                        && lcfg.passphrase_env.empty()) {
                        throw std::runtime_error(
                            "--peer-auth hybrid-psk requires --passphrase-env");
                    }
                    if (cfg.peer_auth == PeerAuthMode::passwordless
                        && !lcfg.passphrase_env.empty()) {
                        throw std::runtime_error(
                            "--peer-auth passwordless forbids "
                            "--passphrase-env");
                    }
                    // Pre-validate credential files/env vars before starting threads.
                    std::array<unsigned char, 32> tmp_k {};
                    load_peer_auth_private_key(lcfg, tmp_k);
                    wipe_memory(tmp_k.data(), tmp_k.size());
                    const auto trusted = load_peer_auth_trusted_keys(
                        lcfg.peer_auth_trusted_file);
                    if (leg.listener
                        && cfg.peer_auth == PeerAuthMode::passwordless
                        && trusted.size() != 64U) {
                        throw std::runtime_error(
                            "passwordless listeners require "
                            "exactly one trusted peer key");
                    }
                }
            }
            if (!lcfg.passphrase_env.empty()) {
                const auto env_val = read_env_var(lcfg.passphrase_env);
                if (!env_val.has_value()) {
                    throw std::runtime_error("passphrase env var is not set: "
                        + lcfg.passphrase_env);
                }
                ScopedSecretString sec {*env_val};
                if (is_peer_auth_v2(cfg.peer_auth)) {
                    if (sec.value.size() < 32U || sec.value.size() > 64U) {
                        throw std::runtime_error(
                            "peer-auth v2 passphrase length must be "
                            "32..64 bytes");
                    }
                } else if (sec.value.size() < 10U || sec.value.size() > 79U) {
                    throw std::runtime_error(
                        "passphrase length must be 10..79 bytes");
                }
            }
        };
        validate_leg(leg_a, "leg-a");
        if (leg_b.set) {
            validate_leg(leg_b, "leg-b");
        }

        if (cfg.mss < 76 || cfg.mss > 1500) {
            throw std::runtime_error("--mss must be 76..1500");
        }
        if (cfg.msgttl_ms < -1 || cfg.msgttl_ms > 60000) {
            throw std::runtime_error("--msgttl-ms must be -1 or 0..60000");
        }
        if (cfg.weight_a < 1 || cfg.weight_a > 10000 || cfg.weight_b < 1
            || cfg.weight_b > 10000) {
            throw std::runtime_error(
                "--weight-a and --weight-b must be 1..10000");
        }
        if (cfg.tx_mode == TxMode::weighted_split) {
            if (mode != "tx") {
                throw std::runtime_error(
                    "--tx-mode weighted-split is valid only in tx mode");
            }
            if (!leg_b.set) {
                throw std::runtime_error(
                    "--tx-mode weighted-split requires --leg-b");
            }
        } else if (weights_explicit) {
            throw std::runtime_error(
                "--weight-a / --weight-b require --tx-mode weighted-split");
        }
        if (cfg.conn_timeout_ms < 100 || cfg.peer_idle_timeout_ms < 0
            || cfg.reconnect_delay_ms < 0 || cfg.listener_warmup_ms < 0
            || stats_interval_ms < 0) {
            throw std::runtime_error("negative or out-of-range timing option");
        }
        if (udp_ttl < 1 || udp_ttl > 255) {
            throw std::runtime_error("--udp-ttl must be 1..255");
        }
        if (udp_rcvbuf < 0 || udp_sndbuf < 0) {
            throw std::runtime_error(
                "--udp-rcvbuf / --udp-sndbuf must be >= 0");
        }
        if (mode == "tx" && !udp_in.set) {
            throw std::runtime_error("tx requires --udp-in");
        }
        if (mode == "rx" && !udp_out.set) {
            throw std::runtime_error("rx requires --udp-out");
        }

        // Playout delay & hold_ms consistency in rtp-ts mode.
        if (!playout_delay_explicit) {
            ecfg.playout_delay_ms = ecfg.hold_ms;
        } else if (!hold_ms_explicit && ecfg.playout_delay_ms > ecfg.hold_ms) {
            ecfg.hold_ms = ecfg.playout_delay_ms;
        }
        if (ecfg.hold_ms < 0 || ecfg.playout_delay_ms < 0
            || ecfg.max_window_pkts < 1 || ecfg.failover_silence_ms < 1
            || ecfg.failback_ms < 0 || ecfg.reanchor_confirm_pkts < 1
            || ecfg.max_seq_jump < 16 || ecfg.max_seq_jump > 32767
            || ecfg.max_ts_jump_ms < 0) {
            throw std::runtime_error(
                "invalid merge/playout/failover bound value");
        }
        if (ecfg.playout_mode == rtp_srt_gw::PlayoutMode::rtp_ts
            && hold_ms_explicit && ecfg.hold_ms < ecfg.playout_delay_ms) {
            throw std::runtime_error(
                "--hold-ms must be >= --playout-delay-ms in rtp-ts mode");
        }

        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);
#ifdef SIGBREAK
        // Windows delivers Ctrl+Break as SIGBREAK to process-group leaders.
        std::signal(SIGBREAK, handle_signal);
#endif

        if (srt_startup() == SRT_ERROR) {
            std::cerr << "srt_startup failed\n";
            return 2;
        }
        apply_log_level(cfg.log_level);

        const int rc = (mode == "tx")
            ? run_tx(cfg, leg_a, leg_b, udp_in, udp_iface, udp_rcvbuf,
                  validate_rtp, ecfg.strict_rfc2250_ts, stats_interval_ms,
                  prom_file)
            : run_rx(cfg, leg_a, leg_b, udp_out, udp_iface, udp_ttl, udp_sndbuf,
                  ecfg, stats_interval_ms, prom_file);

        srt_cleanup();
        return rc;
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return 1;
    }
}
