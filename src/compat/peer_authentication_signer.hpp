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
struct ExternalSignerWorker {
    std::thread thread;
    bool done = false;
    bool self_retired = false;
};
using ExternalSignerWorkers = std::list<ExternalSignerWorker>;
void retire_external_peer_auth_signer_pool(
    ExternalSignerWorkers& retired) noexcept;
void join_external_peer_auth_signers(ExternalSignerWorkers& retired) noexcept;

// Submits a potentially blocking external P-256 ECDSA signing operation onto a
// dedicated bounded worker thread off RuntimeWorkExecutor and outside all
// internal locks. Returns nullptr if the bounded pool is saturated or thread
// creation fails.
[[nodiscard]] std::shared_ptr<ExternalSignTask> submit_external_peer_auth_sign(
    std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
    std::span<const std::byte> message, std::uint32_t timeout_ms,
    ExternalSignCompletionFn completion,
    std::shared_ptr<void> completion_context) noexcept;

} // namespace robotweax::srt::compat

#endif
