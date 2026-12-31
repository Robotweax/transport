/* SPDX-License-Identifier: MIT */
#pragma once

#include <srt/srt.h>
#include <array>
#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>

namespace srt_demo {

enum class PeerAuthMode {
    off,
    hybrid_psk,
    passwordless,
    v2_x25519_mlkem768,
    v2_p384_mlkem1024
};

[[nodiscard]] inline bool is_peer_auth_v2(PeerAuthMode mode) noexcept
{
    return mode == PeerAuthMode::v2_x25519_mlkem768
        || mode == PeerAuthMode::v2_p384_mlkem1024;
}

[[nodiscard]] inline const char* peer_auth_mode_name(PeerAuthMode mode) noexcept
{
    switch (mode) {
    case PeerAuthMode::hybrid_psk:
        return "hybrid-psk";
    case PeerAuthMode::passwordless:
        return "passwordless";
    case PeerAuthMode::v2_x25519_mlkem768:
        return "v2-x25519-mlkem768";
    case PeerAuthMode::v2_p384_mlkem1024:
        return "v2-p384-mlkem1024";
    case PeerAuthMode::off:
        return "off";
    }
    return "off";
}

// A missing observation is distinct from a successful read of false.
// No identifiers or key bytes are retained in a snapshot.
struct PeerObservation {
    std::string_view suite = "unknown";
    std::optional<bool> verified;
    std::optional<bool> acp1;
};

inline const char* json_bool(std::optional<bool> value)
{
    return !value ? "null" : (*value ? "true" : "false");
}

inline PeerObservation observe_peer(SRTSOCKET socket)
{
    PeerObservation result;
#if defined(ENABLE_AEAD_API_PREVIEW)                                           \
    && defined(ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK)
    if (srt_getsockstate(socket) != SRTS_CONNECTED) {
        return result;
    }
    const auto read = [socket](SRT_SOCKOPT opt, void* data, int length) {
        int size = length;
        return srt_getsockflag(socket, opt, data, &size) == 0 && size == length;
    };
    bool active = false;
    if (read(SRTO_ROBOTWEAX_ACP1_ACTIVE, &active, sizeof(active))) {
        result.acp1 = active;
    }
    std::int32_t suite = 0;
#if defined(ROBOTWEAX_SRT_PQC)                                                 \
    || defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2)
    int suite_size = static_cast<int>(sizeof(suite));
    if (srt_getsockflag(
            socket, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &suite_size)
        != 0) {
        // A library built without PQC rejects this option, so v2 is off
        // there. Any other failure leaves the suite unobserved.
        suite = srt_getlasterror(nullptr) == SRT_EINVOP ? 0 : -1;
    } else if (suite_size != static_cast<int>(sizeof(suite))) {
        suite = -1;
    }
    if (suite == ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384
        || suite == ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384) {
        std::array<unsigned char, 32> id {};
        if (read(SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID, id.data(), 32)) {
            result.suite =
                suite == ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384
                ? "0x0003"
                : "0x0002";
            result.verified = true;
        }
    }
#endif
    if (suite == 0) {
        result.suite = "off";
        std::int32_t policy = 0;
        if (read(SRTO_ROBOTWEAX_PEERAUTH_POLICY, &policy, sizeof(policy))) {
            if (policy == 0) {
                result.verified = false;
            } else {
                std::array<unsigned char, 64> key {};
                if (read(SRTO_ROBOTWEAX_PEERAUTH_PEER, key.data(), 64)) {
                    result.verified = true;
                }
            }
        }
    }
    if (srt_getsockstate(socket) != SRTS_CONNECTED) {
        return {};
    }
#else
    (void)socket;
#endif
    return result;
}

// Each leg owns its counter. Only fixed labels and observations enter JSON.
// The caller never passes addresses, Stream IDs, raw errors or peer keys.
struct PeerSession {
    PeerAuthMode profile;
    bool psk;
    bool sender;
    bool listener;
    bool rendezvous;
    int leg;
    std::uint64_t attempt = 1;

    [[nodiscard]] std::string json(const char* state, const char* refusal,
        const PeerObservation& peer = {}) const
    {
        const auto topology =
            rendezvous ? "rendezvous" : (listener ? "listener" : "caller");
        // A build flag alone cannot establish runtime provider availability.
#if defined(ROBOTWEAX_SRT_PQC)                                                 \
    || defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2)
        const char* capability = peer.verified.value_or(false)
                && (peer.suite == "0x0002" || peer.suite == "0x0003")
            ? "available"
            : "unknown";
#else
        const char* capability = "unavailable";
#endif
        std::ostringstream out;
        out << "{\"event\":\"peer_session\",\"version\":1,\"leg\":" << leg
            << ",\"attempt\":" << attempt << ",\"role\":\""
            << (sender ? "tx" : "rx") << "\",\"topology\":\"" << topology
            << "\",\"required_profile\":\"" << peer_auth_mode_name(profile)
            << "\",\"psk_required\":" << (psk ? "true" : "false")
            << ",\"state\":\"" << state << "\",\"pqc_provider\":\""
            << capability << "\",\"connected_suite\":\"" << peer.suite
            << "\",\"peer_verified\":" << json_bool(peer.verified)
            << ",\"acp1_active\":" << json_bool(peer.acp1) << ",\"refusal\":\""
            << refusal << "\"}";
        return out.str();
    }
};

} // namespace srt_demo
