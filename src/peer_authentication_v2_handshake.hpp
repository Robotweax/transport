// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_PQC

#include "peer_authentication_v2.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/error.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string_view>
#include <vector>

namespace robotweax::srt::peer_authentication_v2 {

inline constexpr std::size_t max_slice_payload_bytes = 1360U;
inline constexpr std::size_t min_non_final_slice_bytes = 256U;
inline constexpr std::size_t max_v2_handshake_datagram_bytes = 1500U;
inline constexpr std::size_t max_concurrent_setups = 64U;
inline constexpr std::size_t default_max_setup_per_ip = 2U;
inline constexpr std::uint8_t default_ipv6_prefix_bits = 64U;
inline constexpr std::uint8_t min_ipv6_prefix_bits = 32U;
inline constexpr std::uint8_t max_ipv6_prefix_bits = 128U;
inline constexpr std::size_t max_unverified_rejections_tolerated = 4U;
inline constexpr std::size_t max_malformed_m3_tolerated = 4U;

using SteadyClock = std::chrono::steady_clock;
using TimePoint = SteadyClock::time_point;

// ---------------------------------------------------------------------------
// Label-scoped static PeerCredentialsV2 boundary & TrustedPinV2 (Draft-11 §5)
// ---------------------------------------------------------------------------

// C-compatible label-scoped static decapsulation callback matching Draft-11 §5.
// Never exposes raw ss_T or ss_PQ outside the key boundary; outputs only
// out_z[48] = Combine_PQT(suite_id, label(purpose), ...).
using DecapsulateCombineCallback = int (*)(void* userdata,
    std::uint16_t suite_id, std::uint8_t purpose, const std::uint8_t* ct_t,
    std::size_t ct_t_len, const std::uint8_t* ct_pq, std::size_t ct_pq_len,
    std::uint8_t out_z[48]);

using CredentialsReleaseCallback = void (*)(void* userdata);

class PeerCredentialsV2 {
public:
    virtual ~PeerCredentialsV2() = default;

    [[nodiscard]] virtual SuiteId suite_id() const noexcept = 0;
    [[nodiscard]] virtual const KeyId& key_id() const noexcept = 0;
    [[nodiscard]] virtual const KeyId& classical_equiv_id() const noexcept = 0;
    [[nodiscard]] virtual const KeyId& pq_comp_id() const noexcept = 0;
    [[nodiscard]] virtual std::span<const std::byte>
    static_public_key_t() const noexcept = 0;
    [[nodiscard]] virtual std::span<const std::byte>
    static_encapsulation_key_pq() const noexcept = 0;

    // Static KEM decapsulation + Combine_PQT inside the credential boundary.
    // Accepts only static purposes {stat_l, stat_c, sim_proof_2}; rejects eph.
    [[nodiscard]] virtual Error decapsulate_combine(KemPurpose purpose,
        std::span<const std::byte> ct_t, std::span<const std::byte> ct_pq,
        Secret48& out_z) const noexcept = 0;
};

class MemoryPeerCredentialsV2 final : public PeerCredentialsV2 {
public:
    [[nodiscard]] static Error generate(CryptoProvider& provider, SuiteId suite,
        std::shared_ptr<const PeerCredentialsV2>& output) noexcept;

    [[nodiscard]] static Error import_from_seeds(CryptoProvider& provider,
        SuiteId suite, std::span<const std::byte> classical_private_key,
        std::span<const std::byte, 64> mlkem_seed,
        std::shared_ptr<const PeerCredentialsV2>& output) noexcept;

    ~MemoryPeerCredentialsV2() override;

    [[nodiscard]] SuiteId suite_id() const noexcept override
    {
        return suite_;
    }
    [[nodiscard]] const KeyId& key_id() const noexcept override
    {
        return key_id_;
    }
    [[nodiscard]] const KeyId& classical_equiv_id() const noexcept override
    {
        return classical_equiv_id_;
    }
    [[nodiscard]] const KeyId& pq_comp_id() const noexcept override
    {
        return pq_comp_id_;
    }
    [[nodiscard]] std::span<const std::byte>
    static_public_key_t() const noexcept override
    {
        return static_pk_t_;
    }
    [[nodiscard]] std::span<const std::byte>
    static_encapsulation_key_pq() const noexcept override
    {
        return static_ek_pq_;
    }
    [[nodiscard]] Error decapsulate_combine(KemPurpose purpose,
        std::span<const std::byte> ct_t, std::span<const std::byte> ct_pq,
        Secret48& out_z) const noexcept override;

private:
    MemoryPeerCredentialsV2(CryptoProvider& provider, SuiteId suite,
        std::unique_ptr<X25519Key> x25519_key,
        std::unique_ptr<P384Key> p384_key, std::unique_ptr<MlKemKey> mlkem_key,
        std::vector<std::byte> static_pk_t, std::vector<std::byte> static_ek_pq,
        const KeyId& kid, const KeyId& equiv_id, const KeyId& pq_id) noexcept;

    CryptoProvider& provider_;
    SuiteId suite_;
    mutable std::mutex mutex_;
    std::unique_ptr<X25519Key> x25519_key_;
    std::unique_ptr<P384Key> p384_key_;
    std::unique_ptr<MlKemKey> mlkem_key_;
    std::vector<std::byte> static_pk_t_;
    std::vector<std::byte> static_ek_pq_;
    KeyId key_id_ {};
    KeyId classical_equiv_id_ {};
    KeyId pq_comp_id_ {};
};

class CallbackPeerCredentialsV2 final : public PeerCredentialsV2 {
public:
    [[nodiscard]] static Error create(CryptoProvider& provider, SuiteId suite,
        std::span<const std::byte> static_pk_t,
        std::span<const std::byte> static_ek_pq,
        DecapsulateCombineCallback callback, void* userdata,
        std::shared_ptr<const PeerCredentialsV2>& output,
        CredentialsReleaseCallback release = nullptr) noexcept;

    ~CallbackPeerCredentialsV2() override;

    [[nodiscard]] SuiteId suite_id() const noexcept override
    {
        return suite_;
    }
    [[nodiscard]] const KeyId& key_id() const noexcept override
    {
        return key_id_;
    }
    [[nodiscard]] const KeyId& classical_equiv_id() const noexcept override
    {
        return classical_equiv_id_;
    }
    [[nodiscard]] const KeyId& pq_comp_id() const noexcept override
    {
        return pq_comp_id_;
    }
    [[nodiscard]] std::span<const std::byte>
    static_public_key_t() const noexcept override
    {
        return static_pk_t_;
    }
    [[nodiscard]] std::span<const std::byte>
    static_encapsulation_key_pq() const noexcept override
    {
        return static_ek_pq_;
    }
    [[nodiscard]] Error decapsulate_combine(KemPurpose purpose,
        std::span<const std::byte> ct_t, std::span<const std::byte> ct_pq,
        Secret48& out_z) const noexcept override;

private:
    CallbackPeerCredentialsV2(CryptoProvider& provider, SuiteId suite,
        std::vector<std::byte> static_pk_t, std::vector<std::byte> static_ek_pq,
        const KeyId& kid, const KeyId& equiv_id, const KeyId& pq_id,
        DecapsulateCombineCallback callback, void* userdata) noexcept;

    CryptoProvider& provider_;
    SuiteId suite_;
    std::vector<std::byte> static_pk_t_;
    std::vector<std::byte> static_ek_pq_;
    KeyId key_id_ {};
    KeyId classical_equiv_id_ {};
    KeyId pq_comp_id_ {};
    DecapsulateCombineCallback callback_ = nullptr;
    CredentialsReleaseCallback release_ = nullptr;
    void* userdata_ = nullptr;
};

struct TrustedPinV2 {
    SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
    KeyId key_id {};
    KeyId classical_equiv_id {};
    KeyId pq_comp_id {};
    std::vector<std::byte> static_pk_t;
    std::vector<std::byte> static_ek_pq;

    [[nodiscard]] static Error create(CryptoProvider& provider, SuiteId suite,
        std::span<const std::byte> static_pk_t_in,
        std::span<const std::byte> static_ek_pq_in,
        TrustedPinV2& output) noexcept;
};

// ---------------------------------------------------------------------------
// Multi-slice 0x7f1a FlightAssemblerV2 & HSv5 datagram framing (Draft-11 §3)
// ---------------------------------------------------------------------------

struct SliceDescriptorV2 {
    std::uint16_t offset = 0U;
    std::uint16_t length = 0U;
};

static_assert(sizeof(std::array<SliceDescriptorV2, max_slices>) == 32U);

struct HandshakeHeaderV2 {
    std::uint32_t packet_timestamp = 0U;
    std::uint32_t dest_socket_id = 0U;
    std::uint32_t hsv5_version = 0U;
    std::int32_t handshake_request = 0;
    std::uint32_t sender_socket_id = 0U;
    std::uint32_t syn_cookie = 0U;
    std::array<std::byte, 48> hsv5_cif_48 {};
    SliceHeader slice_header {};
};

// Borrows the datagram for admission and routing. Companion TLVs can occur
// on either side of the flight extension and retain their original order.
struct HandshakeDatagramViewV2 : HandshakeHeaderV2 {
    std::span<const std::byte> slice_body;
    std::span<const std::byte> companions_before;
    std::span<const std::byte> companions_after;
};

struct ParsedV2HandshakeDatagram : HandshakeHeaderV2 {
    std::vector<std::byte> slice_body;
    // Populated only for M1/M2 slice_idx == 0 and M3:
    // hsv5_env = hsv5_cif_48 || LP16(companion_exts)
    std::vector<std::byte> hsv5_env;
};

struct FragmentedFlightV2 {
    std::vector<std::vector<std::byte>> datagrams;
    std::vector<std::byte> hsv5_env;
};

[[nodiscard]] Error build_hsv5_env(std::span<const std::byte, 48> hsv5_cif_48,
    std::span<const std::byte> companion_exts,
    std::vector<std::byte>& output) noexcept;

[[nodiscard]] Error fragment_flight_v2(SuiteId suite, SliceMessageType msg_type,
    std::span<const std::byte> flight_body,
    std::span<const std::byte, 48> hsv5_cif_48,
    std::span<const std::byte> companion_exts, std::uint32_t dest_socket_id,
    std::uint32_t timestamp, std::size_t mtu, std::uint8_t ack_bitmap,
    FragmentedFlightV2& output) noexcept;

[[nodiscard]] Error encode_slice_ack_datagram(SuiteId suite,
    std::uint16_t flight_seq, std::uint8_t ack_bitmap,
    std::span<const std::byte, 48> hsv5_cif_48, std::uint32_t dest_socket_id,
    std::uint32_t timestamp, std::vector<std::byte>& output) noexcept;

[[nodiscard]] Error inspect_v2_handshake_datagram(
    std::span<const std::byte> datagram, HandshakeDatagramViewV2& output,
    std::uint8_t expected_peer_slice_total = 0U) noexcept;

[[nodiscard]] Error decode_v2_handshake_datagram(
    std::span<const std::byte> datagram, ParsedV2HandshakeDatagram& output,
    std::uint8_t expected_peer_slice_total = 0U) noexcept;

// Bounded post-cookie multi-slice reassembler for M1, M2, and M3 (Draft-11 §3.2).
class FlightAssemblerV2 {
public:
    enum class IngestResult : std::uint8_t {
        accepted_new = 0,
        duplicate = 1,
        completed = 2,
        invalid = 3,
        abort_mismatch = 4,
    };

    void reset() noexcept;

    [[nodiscard]] IngestResult ingest(const SliceHeader& header,
        std::span<const std::byte> slice_body,
        std::span<const std::byte> hsv5_env = {}) noexcept;

    [[nodiscard]] bool initialized() const noexcept
    {
        return initialized_;
    }
    [[nodiscard]] bool complete() const noexcept
    {
        return complete_;
    }
    [[nodiscard]] SuiteId suite_id() const noexcept
    {
        return suite_id_;
    }
    [[nodiscard]] SliceMessageType msg_type() const noexcept
    {
        return msg_type_;
    }
    [[nodiscard]] std::uint8_t slice_total() const noexcept
    {
        return slice_total_;
    }
    [[nodiscard]] std::uint8_t received_bitmap() const noexcept
    {
        return received_bitmap_;
    }
    [[nodiscard]] std::span<const std::byte> assembled_body() const noexcept
    {
        return complete_ ? std::span<const std::byte> {body_}
                         : std::span<const std::byte> {};
    }
    [[nodiscard]] std::span<const std::byte> hsv5_env() const noexcept
    {
        return hsv5_env_;
    }

private:
    bool initialized_ = false;
    bool complete_ = false;
    SuiteId suite_id_ = SuiteId::x25519_mlkem768_sha384;
    SliceMessageType msg_type_ = SliceMessageType::m1;
    std::uint8_t slice_total_ = 0U;
    std::uint16_t total_body_len_ = 0U;
    std::uint8_t received_bitmap_ = 0U;
    std::array<SliceDescriptorV2, max_slices> descriptors_ {};
    std::vector<std::byte> body_;
    std::vector<std::byte> hsv5_env_;
};

// ---------------------------------------------------------------------------
// Pre-auth anti-amplification, peer-IP normalization, & anti-loopback (§3.5)
// ---------------------------------------------------------------------------

struct NormalizedPeerAddress {
    bool is_ipv6 = false;
    std::array<std::uint8_t, 16> bytes {};
    std::uint8_t prefix_bits = 32U;

    [[nodiscard]] static NormalizedPeerAddress from_ipv4(
        std::array<std::uint8_t, 4> addr) noexcept;
    [[nodiscard]] static NormalizedPeerAddress from_ipv6(
        std::array<std::uint8_t, 16> addr,
        std::uint8_t ipv6_prefix_bits = default_ipv6_prefix_bits) noexcept;

    friend bool operator==(
        const NormalizedPeerAddress&, const NormalizedPeerAddress&) = default;
    friend bool operator<(const NormalizedPeerAddress& lhs,
        const NormalizedPeerAddress& rhs) noexcept;
};

struct PeerEndpointKey {
    NormalizedPeerAddress raw_address {};
    std::uint16_t port = 0U;

    friend bool operator==(
        const PeerEndpointKey&, const PeerEndpointKey&) = default;
    friend bool operator<(
        const PeerEndpointKey& lhs, const PeerEndpointKey& rhs) noexcept;
};

// Thread-safe process-wide registry of active outbound caller nonces to block
// dual-role self-reflection loopback even when allow_self_key == true (§3.5).
class ActiveOutboundNonceRegistry {
public:
    static ActiveOutboundNonceRegistry& global() noexcept;

    void register_nonce(const Nonce& nonce) noexcept;
    void unregister_nonce(const Nonce& nonce) noexcept;
    [[nodiscard]] bool contains(const Nonce& nonce) const noexcept;
    [[nodiscard]] std::vector<Nonce> snapshot() const;

private:
    mutable std::mutex mutex_;
    std::vector<Nonce> active_;
};

// Exact UDP payload byte accounting enforcing sent <= 3 * received pre-M3.
class PreAuthByteBudget {
public:
    void record_received(std::size_t udp_payload_bytes) noexcept
    {
        bytes_received_ += udp_payload_bytes;
    }
    [[nodiscard]] bool can_send(std::size_t udp_payload_bytes) const noexcept
    {
        return bytes_sent_ + udp_payload_bytes <= 3ULL * bytes_received_;
    }
    [[nodiscard]] bool try_consume_send(std::size_t udp_payload_bytes) noexcept
    {
        if (!can_send(udp_payload_bytes)) {
            return false;
        }
        bytes_sent_ += udp_payload_bytes;
        return true;
    }
    [[nodiscard]] std::uint64_t bytes_received() const noexcept
    {
        return bytes_received_;
    }
    [[nodiscard]] std::uint64_t bytes_sent() const noexcept
    {
        return bytes_sent_;
    }
    void reset() noexcept
    {
        bytes_received_ = 0ULL;
        bytes_sent_ = 0ULL;
    }

private:
    std::uint64_t bytes_received_ = 0ULL;
    std::uint64_t bytes_sent_ = 0ULL;
};

// ---------------------------------------------------------------------------
// Authenticated v2 session bundle released upon Connected (Draft-11 §3.6, §4)
// ---------------------------------------------------------------------------

struct TxKeySlotV2 {
    bool valid = false;
    std::uint8_t kk_flag = 0U;
    std::uint64_t km_seq = 0U;
    Key32 sek {};
    Salt16 salt {};
};

class PeerAuthenticationV2Session {
public:
    explicit PeerAuthenticationV2Session(CryptoProvider& provider) noexcept;
    ~PeerAuthenticationV2Session();

    PeerAuthenticationV2Session(const PeerAuthenticationV2Session&) = delete;
    PeerAuthenticationV2Session& operator=(
        const PeerAuthenticationV2Session&) = delete;

    [[nodiscard]] bool is_caller() const noexcept
    {
        return is_caller_;
    }
    [[nodiscard]] SuiteId suite_id() const noexcept
    {
        return suite_id_;
    }
    [[nodiscard]] std::uint32_t mode_flags() const noexcept
    {
        return mode_flags_;
    }
    [[nodiscard]] std::uint32_t local_socket_id() const noexcept
    {
        return local_socket_id_;
    }
    [[nodiscard]] std::uint32_t peer_socket_id() const noexcept
    {
        return peer_socket_id_;
    }
    [[nodiscard]] std::uint32_t negotiated_flow_window() const noexcept
    {
        return negotiated_flow_window_;
    }
    [[nodiscard]] std::uint32_t negotiated_mtu() const noexcept
    {
        return negotiated_mtu_;
    }
    [[nodiscard]] std::uint32_t peer_srt_version() const noexcept
    {
        return peer_srt_version_;
    }
    [[nodiscard]] const std::string& peer_stream_id() const noexcept
    {
        return peer_stream_id_;
    }
    [[nodiscard]] std::uint32_t local_initial_seq_31() const noexcept
    {
        return local_initial_seq_31_;
    }
    [[nodiscard]] std::uint32_t peer_initial_seq_31() const noexcept
    {
        return peer_initial_seq_31_;
    }
    [[nodiscard]] std::chrono::milliseconds smoothed_rtt() const noexcept
    {
        return smoothed_rtt_;
    }
    [[nodiscard]] const KeyId& local_key_id() const noexcept
    {
        return local_key_id_;
    }
    [[nodiscard]] const KeyId& peer_key_id() const noexcept
    {
        return peer_key_id_;
    }
    [[nodiscard]] const DirectionRetirementParams&
    retirement_params() const noexcept
    {
        return retirement_;
    }
    [[nodiscard]] const EndpointPublicationGate&
    publication_gate() const noexcept
    {
        return publication_gate_;
    }
    [[nodiscard]] const OperationalKeysV2& operational_keys() const noexcept
    {
        return keys_;
    }
    [[nodiscard]] Acp1V2Authenticator& acp1() noexcept
    {
        return acp1_;
    }
    [[nodiscard]] TxKeyRotationV2& tx_rotation() noexcept
    {
        return tx_rotation_;
    }
    [[nodiscard]] RxKeyRotationV2& rx_rotation() noexcept
    {
        return rx_rotation_;
    }
    [[nodiscard]] const TxKeySlotV2* active_tx_slot() const noexcept;

    [[nodiscard]] Error export_keying_material(std::string_view label,
        bool has_context, std::span<const std::byte> context,
        std::span<std::byte> output) const noexcept;

    [[nodiscard]] Error seal_control(std::span<const std::byte> inner_control,
        std::vector<std::byte>& wrapped_out) noexcept;
    [[nodiscard]] Error open_control(std::span<const std::byte> envelope,
        std::span<const std::byte>& inner_control_out,
        std::uint64_t* ctrl_seq_out = nullptr) noexcept;

    [[nodiscard]] Error seal_data(std::span<const std::byte, 16> wire_data_hdr,
        std::span<const std::byte> plaintext,
        std::vector<std::byte>& ciphertext_out,
        std::array<std::byte, 16>& gcm_tag_out) noexcept;

    [[nodiscard]] bool open_data(std::uint64_t now_ms,
        std::span<const std::byte, 16> wire_data_hdr,
        std::span<const std::byte> ciphertext,
        std::span<const std::byte, 16> gcm_tag,
        std::vector<std::byte>& plaintext_out) noexcept;

private:
    friend class PeerAuthenticationV2Handshake;
    friend class SetupContextPoolV2;
    friend class PeerAuthenticationV2Runtime;

    void erase_secrets() noexcept;
    [[nodiscard]] KmProcessingResult process_kmreq(
        std::span<const std::byte, kmreq_v2_cif_size> cif,
        TimePoint now) noexcept;
    [[nodiscard]] Error build_wrapped_kmrsp_v2(std::uint64_t km_seq,
        std::uint32_t km_status, std::vector<std::byte>& wrapped_out) noexcept;

    CryptoProvider& provider_;
    std::uint32_t km_timestamp_seq_ = 1U;
    bool is_caller_ = true;
    SuiteId suite_id_ = SuiteId::x25519_mlkem768_sha384;
    std::uint32_t mode_flags_ = 0U;
    std::uint32_t local_socket_id_ = 0U;
    std::uint32_t peer_socket_id_ = 0U;
    std::uint32_t negotiated_flow_window_ = 0U;
    std::uint32_t negotiated_mtu_ = 0U;
    std::uint32_t peer_srt_version_ = 0U;
    std::string peer_stream_id_;
    std::uint32_t local_initial_seq_31_ = 0U;
    std::uint32_t peer_initial_seq_31_ = 0U;
    std::chrono::milliseconds smoothed_rtt_ {50};
    KeyId local_key_id_ {};
    KeyId peer_key_id_ {};
    DirectionRetirementParams retirement_ {};
    OperationalKeysV2 keys_ {};
    EndpointPublicationGate publication_gate_ {};
    Acp1V2Authenticator acp1_;
    TxKeyRotationV2 tx_rotation_ {};
    std::array<TxKeySlotV2, 2> tx_slots_ {};
    RxKeyRotationV2 rx_rotation_ {};
};

// ---------------------------------------------------------------------------
// PEERAUTH v2-KEM Handshake Machine: ReassemblingM1 -> Proofs -> Keys -> Connected
// ---------------------------------------------------------------------------

struct HandshakeV2Config {
    bool is_caller = true;
    bool rendezvous = false;
    bool allow_self_key = false;
    SuiteId suite_id = SuiteId::x25519_mlkem768_sha384;
    std::uint32_t mode_flags = mode_flag_peerauth_required
        | mode_flag_acp1_required | mode_flag_psk_empty
        | mode_flag_caller_tx_data | mode_flag_listener_tx_data;
    std::shared_ptr<const PeerCredentialsV2> local_credentials;
    std::vector<TrustedPinV2> trusted_pins;
    // Empty when (mode_flags & mode_flag_psk_empty) != 0; 32..64 B otherwise.
    std::vector<std::byte> passphrase;

    // Transport HSv5 parameters for Slice 0.
    std::uint32_t local_socket_id = 0U;
    std::uint32_t listener_discovery_socket_id = 0U;
    std::uint32_t initial_seq_31 = 0U;
    std::uint32_t mtu = 1400U;
    std::uint32_t flow_window_size = 25600U;
    std::uint32_t syn_cookie = 0U;
    std::array<std::byte, 16> peer_ip_bytes {};
    std::uint32_t srt_version = 0x00010500U;
    std::uint32_t hs_flags = 0x0000003fU;
    std::uint16_t recv_delay_ms = 120U;
    std::uint16_t send_delay_ms = 120U;
    // Optional pre-encoded companion TLVs beyond HSREQ/HSRSP (e.g., SID, GROUP,
    // 0x7f17 coord, CONGESTION, FILTER) in wire order.
    std::vector<std::byte> extra_companion_exts;

    // KM refresh & timeout settings.
    std::uint64_t km_refresh_rate = default_refresh_rate;
    std::uint64_t km_preannounce = minimum_preannounce;
    std::chrono::milliseconds connect_timeout {3000};
    std::chrono::milliseconds smoothed_rtt {50};

    // Optional group continuity pin (Listener admitting additional group member).
    std::optional<KeyId> expected_group_peer_key_id;

    // Optional binding-set expiry (Unix seconds) enforced at handshake admission.
    std::optional<std::uint64_t> binding_set_not_after_unix_sec;

    // Optional node-scoped outbound caller nonce registry for dual-role
    // self-reflection loopback rejection (§3.5 item 2.3).
    ActiveOutboundNonceRegistry* outbound_nonce_registry = nullptr;
};

class PeerAuthenticationV2Handshake {
public:
    enum class State : std::uint8_t {
        fresh = 0,
        reassembling_m1,
        proofs,
        keys,
        connected,
        failed,
    };

    struct Result {
        Error error = Error::none;
        std::vector<std::vector<std::byte>> outgoing;
        bool state_changed = false;
        bool made_progress = false;
        bool connected = false;
        bool failed = false;
        bool timed_out = false;
        std::int32_t rejection_reason = 0;
    };

    explicit PeerAuthenticationV2Handshake(
        CryptoProvider& provider = default_crypto_provider()) noexcept;
    ~PeerAuthenticationV2Handshake();

    PeerAuthenticationV2Handshake(
        const PeerAuthenticationV2Handshake&) = delete;
    PeerAuthenticationV2Handshake& operator=(
        const PeerAuthenticationV2Handshake&) = delete;

    [[nodiscard]] Error configure(const HandshakeV2Config& config) noexcept;

    // Caller entry point: generates M1 slices and transitions Fresh -> Proofs.
    [[nodiscard]] Result start_caller(TimePoint now) noexcept;

    // Listener entry point: admits M1 slice_idx == 0 (after zero-crypto
    // pre-admission checks) and enters ReassemblingM1 (or Proofs if 1-slice).
    [[nodiscard]] Result start_listener(std::span<const std::byte> m1_slice0,
        std::uint32_t accepted_listener_socket_id, TimePoint now) noexcept;

    // Feed an incoming UDP datagram (HSv5 handshake, 0x7f05 ACP1 v2, or DATA).
    [[nodiscard]] Result receive(
        std::span<const std::byte> datagram, TimePoint now) noexcept;

    // Periodic timer tick driving M1/M3/KMREQ_V2 retries and deadlines.
    [[nodiscard]] Result tick(TimePoint now) noexcept;

    void abort() noexcept;

    [[nodiscard]] State state() const noexcept
    {
        return state_;
    }
    [[nodiscard]] bool connected() const noexcept
    {
        return state_ == State::connected;
    }
    [[nodiscard]] bool failed() const noexcept
    {
        return state_ == State::failed;
    }
    [[nodiscard]] TimePoint last_progress() const noexcept
    {
        return last_progress_;
    }
    [[nodiscard]] std::uint32_t local_socket_id() const noexcept
    {
        return local_socket_id_;
    }
    [[nodiscard]] std::uint32_t peer_socket_id() const noexcept
    {
        return peer_socket_id_;
    }
    [[nodiscard]] std::uint32_t validated_cookie() const noexcept
    {
        return validated_cookie_;
    }
    [[nodiscard]] const PreAuthByteBudget& pre_auth_budget() const noexcept
    {
        return pre_auth_budget_;
    }
    [[nodiscard]] const KeyId& peer_key_id() const noexcept
    {
        return peer_key_id_;
    }
    [[nodiscard]] std::size_t malformed_m3_count() const noexcept
    {
        return malformed_m3_count_;
    }
    [[nodiscard]] std::size_t unverified_rejection_count() const noexcept
    {
        return unverified_rejection_count_;
    }

    // Releases the authenticated session once Connected (idempotent: subsequent
    // calls return nullptr, while the handshake keeps minimal idempotent
    // M3/KMREQ_V2(1) responder state if needed).
    [[nodiscard]] std::shared_ptr<PeerAuthenticationV2Session>
    release_session() noexcept;

    // Direct access to the session while still held (nullptr before Connected).
    [[nodiscard]] std::shared_ptr<PeerAuthenticationV2Session>
    session() const noexcept;

private:
    [[nodiscard]] Error build_slice0_companion_exts(
        bool is_m1, std::vector<std::byte>& out) const noexcept;
    [[nodiscard]] std::array<std::byte, 48> build_hsv5_cif(std::int32_t request,
        std::uint32_t socket_id, std::uint32_t syn_cookie) const noexcept;
    [[nodiscard]] Error build_wrapped_kmreq_v2(
        std::vector<std::byte>& wrapped_out) noexcept;

    [[nodiscard]] Result handle_caller_in_proofs(
        std::span<const std::byte> datagram, TimePoint now) noexcept;
    [[nodiscard]] Result handle_listener_reassembling_m1(
        std::span<const std::byte> datagram, TimePoint now) noexcept;
    [[nodiscard]] Result complete_listener_m1_to_proofs(
        TimePoint now, Result& result) noexcept;
    [[nodiscard]] Result handle_listener_in_proofs(
        std::span<const std::byte> datagram, TimePoint now) noexcept;
    [[nodiscard]] Result handle_in_keys_or_connected(
        std::span<const std::byte> datagram, TimePoint now) noexcept;

    [[nodiscard]] bool try_emit_pre_auth(
        std::span<const std::byte> datagram, Result& result) noexcept;
    [[nodiscard]] Error init_operational_session(
        const Hsv5EnvelopeNegotiation& m1_neg,
        const Hsv5EnvelopeNegotiation& m2_neg) noexcept;
    [[nodiscard]] bool build_caller_m1_for_current_pin(
        TimePoint now, Result& result, bool is_rotation) noexcept;
    void erase_caller_attempt_secrets() noexcept;
    void erase_ephemeral_and_secrets() noexcept;
    void fail(Error err, Result& result, std::int32_t rej = 0) noexcept;

    CryptoProvider& provider_;
    HandshakeV2Config config_ {};
    bool configured_ = false;
    State state_ = State::fresh;

    std::uint32_t local_socket_id_ = 0U;
    std::uint32_t peer_socket_id_ = 0U;
    std::uint32_t validated_cookie_ = 0U;
    KeyId peer_key_id_ {};
    const TrustedPinV2* matched_pin_ = nullptr;

    Nonce nonce_c_ {};
    Nonce nonce_l_ {};
    bool nonce_registered_ = false;
    std::unique_ptr<X25519Key> eph_x_c_;
    std::unique_ptr<P384Key> eph_p_c_;
    std::unique_ptr<MlKemKey> eph_pq_c_;
    Secret48 z_stat_l_ {};
    Secret48 z_stat_c_ {};
    Hsv5EnvelopeNegotiation m1_neg_ {};
    Hsv5EnvelopeNegotiation m2_neg_ {};

    KeyScheduleV2 key_schedule_;
    FlightAssemblerV2 assembler_;
    PreAuthByteBudget pre_auth_budget_ {};

    // Cached outbound flight datagrams for retransmission without re-running KEM.
    std::vector<std::vector<std::byte>> cached_m1_slices_;
    std::vector<std::vector<std::byte>> cached_m2_slices_;
    std::vector<std::byte> cached_m3_datagram_;
    std::array<std::byte, kmreq_v2_cif_size> cached_initial_kmreq_cif_ {};
    bool has_cached_initial_kmreq_ = false;
    Digest384 verified_m3_confirm_ {};
    bool has_verified_m3_confirm_ = false;
    std::uint8_t peer_acked_bitmap_ = 0U;

    std::vector<std::size_t> caller_candidate_pins_;
    std::size_t caller_pin_index_ = 0U;
    std::size_t caller_m1_retries_on_current_pin_ = 0U;
    std::size_t caller_retries_before_rotate_ = 1U;
    std::size_t caller_pin_rotations_ = 0U;
    std::size_t caller_max_pin_rotations_ = 0U;

    std::size_t unverified_rejection_count_ = 0U;
    std::size_t malformed_m3_count_ = 0U;

    TimePoint last_progress_ {};
    TimePoint setup_deadline_ {};
    TimePoint keys_deadline_ {};
    TimePoint next_flight_retry_ {};
    TimePoint next_kmreq_retry_ {};
    std::uint32_t tx_timestamp_seq_ = 1U;

    std::shared_ptr<PeerAuthenticationV2Session> session_;
    bool session_released_ = false;
};

// ---------------------------------------------------------------------------
// Bounded 64-slot Listener SetupContextPoolV2 (Draft-11 §3.5)
// ---------------------------------------------------------------------------

struct SetupPoolConfigV2 {
    HandshakeV2Config listener_template {};
    std::size_t max_concurrent = max_concurrent_setups;
    std::size_t max_per_ip = default_max_setup_per_ip;
    std::uint8_t ipv6_prefix_bits = default_ipv6_prefix_bits;
    std::chrono::milliseconds stale_eviction_age {1000};
};

class SetupContextPoolV2 {
public:
    struct LookupKey {
        PeerEndpointKey endpoint {};
        std::uint32_t caller_socket_id = 0U;
        std::uint32_t syn_cookie = 0U;

        friend bool operator==(const LookupKey&, const LookupKey&) = default;
    };

    struct DispatchResult {
        Error error = Error::none;
        bool admitted_new = false;
        bool evicted_stale = false;
        bool dropped_zero_work = false;
        bool connected = false;
        std::uint32_t accepted_listener_socket_id = 0U;
        std::vector<std::vector<std::byte>> outgoing;
        std::shared_ptr<PeerAuthenticationV2Session> session;
    };

    explicit SetupContextPoolV2(
        CryptoProvider& provider = default_crypto_provider()) noexcept;

    [[nodiscard]] Error configure(const SetupPoolConfigV2& config) noexcept;

    // Whether a datagram may open a new setup slot. The pool cannot check
    // return routability itself, so a transport that issues SYN cookies passes
    // `allowed` only for a datagram whose cookie it has just verified. With
    // `refused`, a datagram still reaches the slot it already belongs to.
    enum class NewSetup : std::uint8_t {
        allowed,
        refused,
    };

    // Dispatches an incoming listener datagram. M1 slice_idx > 0 without an
    // existing slot drops with 0 heap allocations and 0 asymmetric ops.
    // M1 slice_idx == 0 passes zero-crypto pre-admission before slot lookup,
    // and opens a slot only when `new_setup` allows it.
    // A published session may answer an initial KMREQ retry for up to 5 s.
    // Serialize dispatch with control processing on the returned session.
    [[nodiscard]] DispatchResult dispatch(const PeerEndpointKey& endpoint,
        std::span<const std::byte> datagram, TimePoint now,
        NewSetup new_setup = NewSetup::allowed) noexcept;

    // Periodic timer sweep: drives retries and reaps expired/failed slots.
    [[nodiscard]] std::vector<
        std::pair<PeerEndpointKey, std::vector<std::vector<std::byte>>>>
    tick(TimePoint now) noexcept;

    [[nodiscard]] std::size_t active_count() const noexcept
    {
        return slots_.size();
    }
    [[nodiscard]] std::size_t count_for_address(
        const NormalizedPeerAddress& normalized) const noexcept;
    [[nodiscard]] std::size_t total_evictions() const noexcept
    {
        return total_evictions_;
    }
    [[nodiscard]] std::size_t total_zero_work_drops() const noexcept
    {
        return total_zero_work_drops_;
    }

private:
    struct Entry {
        LookupKey key {};
        NormalizedPeerAddress normalized_ip {};
        std::uint32_t accepted_socket_id = 0U;
        std::unique_ptr<PeerAuthenticationV2Handshake> handshake;
    };

    // Outside the setup quota. Neither prolong the session lifetime nor
    // retain a second copy of its keys or ACP1 sequence state.
    struct RetryRoute {
        PeerEndpointKey endpoint {};
        std::uint32_t socket_id = 0U;
        TimePoint expires {};
        std::weak_ptr<PeerAuthenticationV2Session> session;
    };
    void publish(DispatchResult& out, PeerAuthenticationV2Handshake& handshake,
        const PeerEndpointKey& endpoint, TimePoint now) noexcept;
    [[nodiscard]] bool handle_initial_retry(DispatchResult& out,
        const PeerEndpointKey& endpoint, std::uint32_t dest_socket_id,
        std::span<const std::byte> datagram, TimePoint now) noexcept;

    [[nodiscard]] NormalizedPeerAddress normalize_endpoint(
        const PeerEndpointKey& endpoint) const noexcept;
    [[nodiscard]] std::uint32_t allocate_child_socket_id(
        std::uint32_t caller_socket_id) noexcept;
    [[nodiscard]] std::optional<std::size_t> find_slot(
        const LookupKey& key) const noexcept;
    [[nodiscard]] std::optional<std::size_t> find_slot_by_dest_socket(
        const PeerEndpointKey& endpoint,
        std::uint32_t dest_socket_id) const noexcept;

    CryptoProvider& provider_;
    SetupPoolConfigV2 config_ {};
    bool configured_ = false;
    std::vector<KeyId> trusted_pin_ids_;
    std::vector<Entry> slots_;
    std::array<RetryRoute, max_concurrent_setups> retry_routes_ {};
    std::uint32_t next_child_socket_id_ = 0x20000001U;
    std::size_t total_evictions_ = 0U;
    std::size_t total_zero_work_drops_ = 0U;
};

} // namespace robotweax::srt::peer_authentication_v2

#endif // ROBOTWEAX_SRT_PQC
