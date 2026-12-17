#include "compat/ag1_lock_diagnostics.hpp"
#pragma once

#include "compat/listener_accept_queue.hpp"
#include "compat/listener_admission_budget.hpp"
#include "compat/socket_registry.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace robotweax::srt::compat {

class ListenerHandshakeActor;
class ListenerConnectionSetupActor;
class RuntimeWorkExecutor;
struct ListenerHandshakeAdmission;
struct ListenerHandshakeActorResult;
struct ListenerConnectionSetupActorResult;

class ListenerRuntime : public std::enable_shared_from_this<ListenerRuntime> {
public:
    ListenerRuntime(
        std::weak_ptr<SocketRecord> listener,
        std::size_t capacity);
    ~ListenerRuntime();

    ListenerRuntime(const ListenerRuntime&) = delete;
    ListenerRuntime& operator=(const ListenerRuntime&) = delete;

    [[nodiscard]] bool start() noexcept;
    void close() noexcept;
    [[nodiscard]] SRTSOCKET pop(
        bool blocking, IpEndpoint& peer) noexcept;
    [[nodiscard]] bool set_accept_capacity(std::size_t capacity) noexcept
    {
        return accepts_.set_capacity(capacity);
    }
    [[nodiscard]] ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1
    admission_stats() const noexcept;

private:
    friend struct ListenerRuntimeTestAccess;
    struct ResultContext;
    struct SetupContext;
    struct ActiveSetup {
        std::shared_ptr<SetupContext> context;
        std::shared_ptr<ListenerConnectionSetupActor> actor;
    };
    struct FailedProofSourceEntry {
        IpEndpoint source {};
        std::chrono::steady_clock::time_point expires_at {};
        bool used = false;
    };
    enum class AdmissionDropReason : std::uint8_t {
        none,
        duplicate,
        source_cap,
        table_full,
    };
    enum class AdmissionEvictionReason : std::uint8_t {
        none,
        source_cap,
        table_full,
    };
    struct ConcurrentAdmissionDecision {
        bool admit = false;
        bool source_penalized = false;
        std::size_t evict_index = 0U;
        AdmissionEvictionReason eviction_reason = AdmissionEvictionReason::none;
        AdmissionDropReason drop_reason = AdmissionDropReason::none;
    };

    static void result_ready(void* context) noexcept;
    static void run_result_task(void* context) noexcept;

    [[nodiscard]] bool is_penalized_source_locked(const IpEndpoint& normalized,
        std::chrono::steady_clock::time_point now) const noexcept;
    void note_failed_proof_source_locked(const IpEndpoint& normalized,
        std::chrono::steady_clock::time_point now) noexcept;
    void clear_failed_proof_source_locked(
        const IpEndpoint& normalized) noexcept;
    [[nodiscard]] ConcurrentAdmissionDecision
    evaluate_concurrent_admission_locked(const IpEndpoint& normalized,
        const IpEndpoint& peer, std::uint32_t caller_socket_id,
        std::size_t per_source_limit,
        std::chrono::steady_clock::time_point now) const noexcept;
    void record_drop_locked(AdmissionDropReason reason) noexcept;
    void send_backlog_rejection(SocketRecord& listener,
        DatagramChannel& channel, IpEndpoint peer,
        std::uint32_t caller_socket_id, std::uint32_t local_socket_id,
        std::uint32_t initial_sequence, std::uint32_t mtu,
        std::uint32_t flow_window, std::uint32_t validated_cookie,
        std::chrono::steady_clock::time_point origin,
        std::chrono::steady_clock::time_point now) noexcept;

    void request_result_work() noexcept;
    void drain_results() noexcept;
    [[nodiscard]] bool process_result(
        const ListenerHandshakeActorResult& result) noexcept;
    [[nodiscard]] bool process_setup_result(
        const std::shared_ptr<SetupContext>& context,
        const ListenerConnectionSetupActorResult& result) noexcept;
    [[nodiscard]] bool finish_setup_context(
        const std::shared_ptr<SetupContext>& context, bool connected,
        SRT_ERRNO error = SRT_SUCCESS, int system_error = 0) noexcept;
    void abandon_setup_context(
        const std::shared_ptr<SetupContext>& context) noexcept;
    void finish_result_consumer() noexcept;
    [[nodiscard]] SRTSOCKET start_admitted_socket(
        std::shared_ptr<SocketRecord> listener,
        const ListenerHandshakeAdmission& admission,
        std::chrono::steady_clock::time_point admitted_at) noexcept;
    [[nodiscard]] ListenerAcceptPublishStatus publish(
        ListenerAcceptQueue::Reservation&& reservation,
        ListenerAcceptedConnection connection) noexcept;

    std::weak_ptr<SocketRecord> listener_;
    ListenerAcceptQueue accepts_;
    mutable ::robotweax::srt::compat::lks::Mutex<> mutex_;
    ListenerAdmissionBudget crypto_budget_;
    ListenerAdmissionBudget group_overflow_budget_;
    ListenerAdmissionBudget backlog_rejection_budget_;
    ROBOTWEAX_SRT_LISTENER_ADMISSION_STATS_V1 admission_stats_ {};
    ::robotweax::srt::compat::lks::ConditionVariable result_idle_;
    static constexpr std::size_t maximum_concurrent_peer_auth_setups = 64U;
    static constexpr std::size_t maximum_unverified_peer_auth_setups = 48U;
    static constexpr std::size_t unverified_multi_slot_limit = 24U;
    static constexpr std::size_t unverified_penalized_source_limit = 24U;
    static constexpr std::size_t
        maximum_concurrent_peer_auth_setups_per_source = 2U;
    static constexpr std::size_t failed_proof_tracker_capacity = 256U;
    static constexpr std::chrono::seconds failed_proof_cooldown {10};
    std::array<FailedProofSourceEntry, failed_proof_tracker_capacity>
        failed_proof_sources_ {};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    void set_front_unauthenticated_bytes_sent_for_testing(
        std::size_t bytes) noexcept;
#endif
    bool closed_ = false;
    bool admission_paused_ = false;
    bool result_work_scheduled_ = false;
    bool result_work_pending_ = false;
    bool result_work_active_ = false;
    std::thread::id result_work_thread_ {};
    std::shared_ptr<ListenerHandshakeActor> handshake_actor_;
    std::vector<ActiveSetup> active_setups_;
    std::shared_ptr<RuntimeWorkExecutor> work_executor_;
    std::shared_ptr<ResultContext> result_context_;
};

// The optional hook lets tests interleave an option setter after native
// setup and before live-profile validation, without relying on scheduling.
[[nodiscard]] int listen_socket(std::shared_ptr<SocketRecord> socket,
    int backlog, void (*before_commit)(void*) noexcept = nullptr,
    void* context = nullptr) noexcept;
[[nodiscard]] int set_listen_callback(
    std::shared_ptr<SocketRecord> socket,
    srt_listen_callback_fn* callback,
    void* opaque) noexcept;
[[nodiscard]] int set_connect_callback(
    std::shared_ptr<SocketRecord> socket,
    srt_connect_callback_fn* callback,
    void* opaque) noexcept;
[[nodiscard]] int connect_socket(
    std::shared_ptr<SocketRecord> socket,
    const sockaddr* name, int name_size,
    std::int32_t forced_initial_sequence = SRT_SEQNO_NONE) noexcept;
[[nodiscard]] int connect_bound_socket(
    std::shared_ptr<SocketRecord> socket,
    const sockaddr* source, const sockaddr* target,
    int name_size) noexcept;
[[nodiscard]] SRTSOCKET accept_socket(
    std::shared_ptr<SocketRecord> listener,
    sockaddr* peer_name,
    int* peer_name_size) noexcept;
[[nodiscard]] SRTSOCKET accept_bond_sockets(
    const SRTSOCKET* listeners, int listener_count,
    std::int64_t timeout_milliseconds) noexcept;
[[nodiscard]] int get_peer_name(
    SocketRecord& socket, sockaddr* name, int* name_size) noexcept;

} // namespace robotweax::srt::compat
