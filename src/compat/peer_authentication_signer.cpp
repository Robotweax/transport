// SPDX-License-Identifier: MIT
#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/peer_authentication_signer.hpp"

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH

#include "compat/process_owned.hpp"
#include "compat/socket_registry.hpp"
#include "compat/thread_name.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <list>
#include <mutex>
#include <thread>

namespace robotweax::srt::compat {
namespace {

class ExternalPeerAuthSignerPool {
public:
    static constexpr std::size_t max_concurrent_signers =
        external_signer_max_concurrent;
    static constexpr std::size_t max_listener_concurrent_signers =
        external_signer_max_listener_concurrent;
    static constexpr std::size_t max_per_listener_concurrent_signers =
        external_signer_max_per_listener_concurrent;

    [[nodiscard]] static ExternalPeerAuthSignerPool& instance() noexcept
    {
        return ProcessOwned<ExternalPeerAuthSignerPool>::get();
    }

    [[nodiscard]] std::shared_ptr<ExternalSignTask> submit(
        std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
        std::span<const std::byte> message, std::uint32_t timeout_ms,
        ExternalSignCompletionFn completion,
        std::shared_ptr<void> completion_context, ExternalSignerRole role,
        std::uint64_t owner_id) noexcept
    {
        if (signer == nullptr || message.empty() || message.size() > 160U) {
            return {};
        }

        reap_finished();

        std::array<std::byte, 160> message_copy {};
        std::copy(message.begin(), message.end(), message_copy.begin());
        const std::size_t message_size = message.size();

        std::shared_ptr<ExternalSignTask> task;
        try {
            task = std::make_shared<ExternalSignTask>();
        } catch (...) {
            return {};
        }

        std::lock_guard lock(mutex_);
        if (active_ >= max_concurrent_signers) {
            return {};
        }
        if (role == ExternalSignerRole::listener) {
            if (listener_active_ >= max_listener_concurrent_signers) {
                return {};
            }
            if (owner_id != 0U) {
                std::size_t owner_active = 0U;
                for (const auto& worker : slots_) {
                    if (!worker.done
                        && worker.role == ExternalSignerRole::listener
                        && worker.owner_id == owner_id) {
                        ++owner_active;
                    }
                }
                if (owner_active >= max_per_listener_concurrent_signers) {
                    return {};
                }
            }
        }
        ExternalSignerWorkers::iterator slot_it;
        try {
            slots_.emplace_back();
            slot_it = std::prev(slots_.end());
        } catch (...) {
            return {};
        }
        slot_it->role = role;
        slot_it->owner_id = owner_id;
        ++active_;
        if (role == ExternalSignerRole::listener) {
            ++listener_active_;
        }
        ExternalSignerWorker* slot_ptr = &(*slot_it);
        try {
            slot_ptr->thread = std::thread(
                [this, slot_ptr, signer = std::move(signer), message_copy,
                    message_size, timeout_ms, task, completion,
                    completion_context =
                        std::move(completion_context)]() mutable {
                    run_worker(slot_ptr, std::move(signer), message_copy,
                        message_size, timeout_ms, std::move(task), completion,
                        std::move(completion_context));
                });
        } catch (...) {
            --active_;
            if (role == ExternalSignerRole::listener && listener_active_ > 0U) {
                --listener_active_;
            }
            slots_.erase(slot_it);
            return {};
        }
        return task;
    }

    void retire(ExternalSignerWorkers& retired) noexcept
    {
        collect(retired, true);
    }

    void retire_at_exit() noexcept
    {
        ExternalSignerWorkers retired;
        retire(retired);
        join_external_peer_auth_signers(retired);
    }

private:
    friend class ProcessOwned<ExternalPeerAuthSignerPool>;
    ExternalPeerAuthSignerPool() = default;

    void collect(ExternalSignerWorkers& retired, bool all) noexcept
    {
        const auto self = std::this_thread::get_id();
        std::lock_guard lock(mutex_);
        for (auto it = slots_.begin(); it != slots_.end();) {
            auto current = it++;
            // A signer can itself call cleanup. Leave it for a later reap.
            // Splicing preserves the worker's slot address until join.
            if (current->thread.get_id() == self) {
                if (all)
                    current->self_retired = true;
            } else if (current->done || (all && !current->self_retired)) {
                retired.splice(retired.end(), slots_, current);
            }
        }
    }

    void reap_finished() noexcept
    {
        ExternalSignerWorkers retired;
        collect(retired, false);
        join_external_peer_auth_signers(retired);
    }

    void run_worker(ExternalSignerWorker* slot,
        std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
        std::array<std::byte, 160> message, std::size_t message_size,
        std::uint32_t timeout_ms, std::shared_ptr<ExternalSignTask> task,
        ExternalSignCompletionFn completion,
        std::shared_ptr<void> completion_context) noexcept
    {
        name_current_thread("rwsrt-signer");
        mark_runtime_cleanup_worker_thread();
        lks::no_locks();

        ExternalSignOutcome outcome {};
        if (!task->cancelled.load(std::memory_order_acquire)) {
            int rc = ROBOTWEAX_SRT_SIGNER_FAILED;
            {
                RuntimeCallbackScope callback_scope;
                rc =
                    signer->invoke_sign(std::span {message}.first(message_size),
                        outcome.signature, timeout_ms);
            }
            if (rc == ROBOTWEAX_SRT_SIGNER_OK) {
                outcome.status = ExternalSignStatus::ok;
            } else if (rc == ROBOTWEAX_SRT_SIGNER_TIMEOUT) {
                outcome.status = ExternalSignStatus::timeout;
            } else {
                outcome.status = ExternalSignStatus::failed;
            }
        }

        if (!task->cancelled.load(std::memory_order_acquire)
            && completion != nullptr) {
            completion(completion_context, task, outcome);
        }

        // Release actor context and external signer (which may invoke the
        // user's release callback or destroy final actor state) strictly
        // outside all pool locks and inside RuntimeCallbackScope.
        {
            RuntimeCallbackScope callback_scope;
            completion_context.reset();
            signer.reset();
        }
        task.reset();

        {
            std::lock_guard lock(mutex_);
            slot->done = true;
            if (active_ > 0U) {
                --active_;
            }
            if (slot->role == ExternalSignerRole::listener
                && listener_active_ > 0U) {
                --listener_active_;
            }
        }
    }

    std::mutex mutex_;
    ExternalSignerWorkers slots_;
    std::size_t active_ = 0U;
    std::size_t listener_active_ = 0U;
};

} // namespace

void prepare_external_peer_auth_signer_pool() noexcept
{
    (void)ExternalPeerAuthSignerPool::instance();
}

void retire_external_peer_auth_signer_pool(
    ExternalSignerWorkers& retired) noexcept
{
    ExternalPeerAuthSignerPool::instance().retire(retired);
}

void join_external_peer_auth_signers(ExternalSignerWorkers& retired) noexcept
{
    for (auto& worker : retired) {
        worker.thread.join();
    }
    retired.clear();
}

std::shared_ptr<ExternalSignTask> submit_external_peer_auth_sign(
    std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
    std::span<const std::byte> message, std::uint32_t timeout_ms,
    ExternalSignCompletionFn completion,
    std::shared_ptr<void> completion_context, ExternalSignerRole role,
    std::uint64_t owner_id) noexcept
{
    return ExternalPeerAuthSignerPool::instance().submit(std::move(signer),
        message, timeout_ms, completion, std::move(completion_context), role,
        owner_id);
}

} // namespace robotweax::srt::compat

#endif
