// SPDX-License-Identifier: MIT
#pragma once

#include "robotweax/srt/crypto.hpp"

#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
#include <atomic>
#include <cstdint>
#include <mutex>

// Test-only overrides for PEERAUTH refresh floors and AES-GCM receive-key
// failed-open bounds. Only robotweax_srt_tests compiles the overrides. The
// library always uses the fixed production bounds, and this header is never
// installed.
namespace robotweax::srt::peer_auth_test {

// Zero keeps the production floor (2^16 unicast / 2^20 GROUP_BOUND). A value
// in [3, floor) lowers the floor for deterministic rotation/ceiling tests.
inline std::atomic<std::uint32_t> minimum_refresh_rate_override {0};

// Zero keeps maximum_gcm_failed_opens_per_key (2^24). A value in
// [1, maximum_gcm_failed_opens_per_key) lowers the per-key cap for
// deterministic restoration and exhaustion tests.
inline std::atomic<std::uint64_t> maximum_gcm_failed_opens_override {0};

// Zero keeps maximum_peer_auth_kek_wraps_per_direction (2^24). A value in
// [1, maximum_peer_auth_kek_wraps_per_direction) lowers the per-member KEK cap
// for deterministic member-isolation tests.
inline std::atomic<std::uint64_t> maximum_peer_auth_kek_wraps_override {0};

// Diagnostic counters & bounded fault-injection hooks for Backup recheck
// contention and scheduler/executor full-queue retries.
inline std::atomic<std::uint64_t> backup_recheck_busy_rearm_count {0};
inline std::atomic<std::uint64_t> backup_recheck_response_busy_rearm_count {0};
inline std::atomic<std::uint64_t> backup_recheck_probe_busy_rearm_count {0};
inline std::atomic<std::uint64_t> backup_recheck_response_armed_count {0};
inline std::atomic<std::uint64_t> backup_recheck_probe_armed_count {0};
inline std::atomic<std::uint64_t> backup_recheck_probe_fired_count {0};
inline std::atomic<std::uint64_t> backup_recheck_probe_stale_reject_count {0};
inline std::atomic<std::uint64_t> backup_recheck_full_retry_count {0};
inline std::atomic<std::uint32_t> backup_recheck_inject_scheduler_full {0};
inline std::atomic<std::uint32_t> backup_recheck_inject_executor_full {0};

using BackupRecheckBeforeDelayCallback = void (*)(void*) noexcept;
inline std::atomic<bool> backup_recheck_before_delay_armed {false};
inline std::mutex backup_recheck_before_delay_mutex;
inline BackupRecheckBeforeDelayCallback backup_recheck_before_delay_callback =
    nullptr;
inline void* backup_recheck_before_delay_context = nullptr;

inline void invoke_backup_recheck_before_delay_hook() noexcept
{
    if (!backup_recheck_before_delay_armed.load(std::memory_order_acquire)) {
        return;
    }
    std::lock_guard lock(backup_recheck_before_delay_mutex);
    const auto callback = backup_recheck_before_delay_callback;
    void* const context = backup_recheck_before_delay_context;
    backup_recheck_before_delay_callback = nullptr;
    backup_recheck_before_delay_context = nullptr;
    backup_recheck_before_delay_armed.store(false, std::memory_order_release);
    if (callback != nullptr) {
        callback(context);
    }
}

struct ScopedMinimumRefreshRateOverride {
    std::uint32_t previous = 0;

    explicit ScopedMinimumRefreshRateOverride(
        std::uint32_t minimum_packets) noexcept
        : previous(minimum_refresh_rate_override.exchange(
              minimum_packets, std::memory_order_acq_rel))
    {
    }

    ~ScopedMinimumRefreshRateOverride() noexcept
    {
        minimum_refresh_rate_override.store(
            previous, std::memory_order_release);
    }

    ScopedMinimumRefreshRateOverride(
        const ScopedMinimumRefreshRateOverride&) = delete;
    ScopedMinimumRefreshRateOverride& operator=(
        const ScopedMinimumRefreshRateOverride&) = delete;
};

struct ScopedMaximumGcmFailedOpensOverride {
    std::uint64_t previous = 0;

    explicit ScopedMaximumGcmFailedOpensOverride(
        std::uint64_t maximum_failed_opens) noexcept
        : previous(maximum_gcm_failed_opens_override.exchange(
              maximum_failed_opens, std::memory_order_acq_rel))
    {
    }

    ~ScopedMaximumGcmFailedOpensOverride() noexcept
    {
        maximum_gcm_failed_opens_override.store(
            previous, std::memory_order_release);
    }

    ScopedMaximumGcmFailedOpensOverride(
        const ScopedMaximumGcmFailedOpensOverride&) = delete;
    ScopedMaximumGcmFailedOpensOverride& operator=(
        const ScopedMaximumGcmFailedOpensOverride&) = delete;
};

struct ScopedMaximumPeerAuthKekWrapsOverride {
    std::uint64_t previous = 0;

    explicit ScopedMaximumPeerAuthKekWrapsOverride(
        std::uint64_t maximum_wraps) noexcept
        : previous(maximum_peer_auth_kek_wraps_override.exchange(
              maximum_wraps, std::memory_order_acq_rel))
    {
    }

    ~ScopedMaximumPeerAuthKekWrapsOverride() noexcept
    {
        maximum_peer_auth_kek_wraps_override.store(
            previous, std::memory_order_release);
    }

    ScopedMaximumPeerAuthKekWrapsOverride(
        const ScopedMaximumPeerAuthKekWrapsOverride&) = delete;
    ScopedMaximumPeerAuthKekWrapsOverride& operator=(
        const ScopedMaximumPeerAuthKekWrapsOverride&) = delete;
};

struct ScopedBackupRecheckFullInjection {
    std::uint32_t prev_scheduler = 0;
    std::uint32_t prev_executor = 0;

    ScopedBackupRecheckFullInjection(
        std::uint32_t scheduler_full, std::uint32_t executor_full) noexcept
        : prev_scheduler(backup_recheck_inject_scheduler_full.exchange(
              scheduler_full, std::memory_order_acq_rel))
        , prev_executor(backup_recheck_inject_executor_full.exchange(
              executor_full, std::memory_order_acq_rel))
    {
    }

    ~ScopedBackupRecheckFullInjection() noexcept
    {
        backup_recheck_inject_scheduler_full.store(
            prev_scheduler, std::memory_order_release);
        backup_recheck_inject_executor_full.store(
            prev_executor, std::memory_order_release);
    }

    ScopedBackupRecheckFullInjection(
        const ScopedBackupRecheckFullInjection&) = delete;
    ScopedBackupRecheckFullInjection& operator=(
        const ScopedBackupRecheckFullInjection&) = delete;
};

struct ScopedBackupRecheckBeforeDelayHook {
    ScopedBackupRecheckBeforeDelayHook(
        BackupRecheckBeforeDelayCallback callback, void* context) noexcept
    {
        std::lock_guard lock(backup_recheck_before_delay_mutex);
        backup_recheck_before_delay_callback = callback;
        backup_recheck_before_delay_context = context;
        backup_recheck_before_delay_armed.store(
            callback != nullptr, std::memory_order_release);
    }

    ~ScopedBackupRecheckBeforeDelayHook() noexcept
    {
        std::lock_guard lock(backup_recheck_before_delay_mutex);
        backup_recheck_before_delay_callback = nullptr;
        backup_recheck_before_delay_context = nullptr;
        backup_recheck_before_delay_armed.store(
            false, std::memory_order_release);
    }

    ScopedBackupRecheckBeforeDelayHook(
        const ScopedBackupRecheckBeforeDelayHook&) = delete;
    ScopedBackupRecheckBeforeDelayHook& operator=(
        const ScopedBackupRecheckBeforeDelayHook&) = delete;
};

} // namespace robotweax::srt::peer_auth_test
#endif

namespace robotweax::srt {

[[nodiscard]] inline std::uint64_t
effective_maximum_gcm_failed_opens_per_key() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint64_t override_limit =
        peer_auth_test::maximum_gcm_failed_opens_override.load(
            std::memory_order_acquire);
    if (override_limit >= 1U
        && override_limit < maximum_gcm_failed_opens_per_key) {
        return override_limit;
    }
#endif
    return maximum_gcm_failed_opens_per_key;
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
[[nodiscard]] inline std::uint32_t
effective_peer_auth_minimum_refresh_rate() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint32_t override_floor =
        peer_auth_test::minimum_refresh_rate_override.load(
            std::memory_order_acquire);
    if (override_floor >= 3U
        && override_floor < minimum_peer_auth_key_refresh_rate)
        return override_floor;
#endif
    return minimum_peer_auth_key_refresh_rate;
}

[[nodiscard]] inline std::uint32_t
effective_group_bound_peer_auth_minimum_refresh_rate() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint32_t override_floor =
        peer_auth_test::minimum_refresh_rate_override.load(
            std::memory_order_acquire);
    if (override_floor >= 3U
        && override_floor < minimum_group_bound_peer_auth_key_refresh_rate)
        return override_floor;
#endif
    return minimum_group_bound_peer_auth_key_refresh_rate;
}

[[nodiscard]] inline std::uint64_t
effective_maximum_peer_auth_kek_wraps_per_direction() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint64_t override_cap =
        peer_auth_test::maximum_peer_auth_kek_wraps_override.load(
            std::memory_order_acquire);
    if (override_cap >= 1U
        && override_cap < maximum_peer_auth_kek_wraps_per_direction) {
        return override_cap;
    }
#endif
    return maximum_peer_auth_kek_wraps_per_direction;
}
#endif

} // namespace robotweax::srt
