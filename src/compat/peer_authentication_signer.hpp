// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH

#include "robotweax/srt/socket_options.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <thread>
#include <span>

namespace robotweax::srt::compat {

enum class ExternalSignStatus : std::uint8_t {
    ok = 0,
    failed = 1,
    timeout = 2,
};

struct ExternalSignOutcome {
    ExternalSignStatus status = ExternalSignStatus::failed;
    std::array<std::byte, 64> signature {};
};

struct ExternalSignTask {
    std::atomic<bool> cancelled {false};

    void cancel() noexcept
    {
        cancelled.store(true, std::memory_order_release);
    }
};

using ExternalSignCompletionFn = void (*)(const std::shared_ptr<void>& context,
    const std::shared_ptr<ExternalSignTask>& task,
    const ExternalSignOutcome& outcome) noexcept;

void prepare_external_peer_auth_signer_pool() noexcept;
// Splice the retiring generation out under the lifecycle lock. Join its
// workers only after unlocking, so callbacks and TLS destructors can reenter.
enum class ExternalSignerRole : std::uint8_t {
    caller = 0,
    listener = 1,
};

// Bounded process-wide signer thread limits:
// - 64 concurrent operations total across the process;
// - at most 48 listener-initiated operations across all listeners, reserving
//   16 slots exclusively for outgoing callers in the same process;
// - at most 16 concurrent operations per listener so a single flooded listener
//   cannot starve other listeners or local callers.
inline constexpr std::size_t external_signer_max_concurrent = 64U;
inline constexpr std::size_t external_signer_max_listener_concurrent = 48U;
inline constexpr std::size_t external_signer_max_per_listener_concurrent = 16U;

struct ExternalSignerWorker {
    std::thread thread;
    ExternalSignerRole role = ExternalSignerRole::caller;
    std::uint64_t owner_id = 0U;
    bool done = false;
    bool self_retired = false;
};
using ExternalSignerWorkers = std::list<ExternalSignerWorker>;
void retire_external_peer_auth_signer_pool(
    ExternalSignerWorkers& retired) noexcept;
void join_external_peer_auth_signers(ExternalSignerWorkers& retired) noexcept;

// Submits a potentially blocking external P-256 ECDSA signing operation onto a
// dedicated bounded worker thread off RuntimeWorkExecutor and outside all
// internal locks. Returns nullptr if the process-wide, listener-aggregate, or
// per-listener concurrency cap is saturated, or if thread creation fails.
[[nodiscard]] std::shared_ptr<ExternalSignTask> submit_external_peer_auth_sign(
    std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
    std::span<const std::byte> message, std::uint32_t timeout_ms,
    ExternalSignCompletionFn completion,
    std::shared_ptr<void> completion_context,
    ExternalSignerRole role = ExternalSignerRole::caller,
    std::uint64_t owner_id = 0U) noexcept;

} // namespace robotweax::srt::compat

#endif
