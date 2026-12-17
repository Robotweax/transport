// SPDX-License-Identifier: MIT
#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/peer_authentication_signer.hpp"

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH

#include "compat/monotonic_sync.hpp"
#include "compat/process_owned.hpp"
#include "compat/socket_registry.hpp"
#include "compat/thread_name.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <list>
#include <mutex>
#include <thread>
#include <vector>

namespace robotweax::srt::compat {
namespace {

class ExternalPeerAuthSignerPool {
public:
    static constexpr std::size_t max_concurrent_signers = 64U;

    [[nodiscard]] static ExternalPeerAuthSignerPool& instance() noexcept
    {
        return ProcessOwned<ExternalPeerAuthSignerPool>::get();
    }

    [[nodiscard]] std::shared_ptr<ExternalSignTask> submit(
        std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
        std::span<const std::byte> message, std::uint32_t timeout_ms,
        ExternalSignCompletionFn completion,
        std::shared_ptr<void> completion_context) noexcept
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
        std::list<Slot>::iterator slot_it;
        try {
            slots_.emplace_back();
            slot_it = std::prev(slots_.end());
        } catch (...) {
            return {};
        }
        ++active_;
        Slot* slot_ptr = &(*slot_it);
        try {
            slot_ptr->worker = std::thread(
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
            slots_.erase(slot_it);
            return {};
        }
        return task;
    }

    void drain_and_join() noexcept
    {
        const std::thread::id self = std::this_thread::get_id();
        for (;;) {
            std::vector<std::thread> to_join;
            {
                std::unique_lock lock(mutex_);
                cv_.wait(lock, [&] {
                    if (slots_.empty()) {
                        return true;
                    }
                    for (const auto& slot : slots_) {
                        if (slot.done && slot.worker.get_id() != self) {
                            return true;
                        }
                    }
                    // If only our own thread remains in slots_, stop waiting.
                    return slots_.size() == 1U
                        && slots_.front().worker.get_id() == self;
                });
                for (auto it = slots_.begin(); it != slots_.end();) {
                    if (it->done && it->worker.get_id() != self) {
                        if (it->worker.joinable()) {
                            to_join.push_back(std::move(it->worker));
                        }
                        it = slots_.erase(it);
                    } else {
                        ++it;
                    }
                }
                if (to_join.empty()
                    && (slots_.empty()
                        || (slots_.size() == 1U
                            && slots_.front().worker.get_id() == self))) {
                    break;
                }
            }
            for (auto& worker : to_join) {
                if (worker.joinable()) {
                    worker.join();
                }
            }
        }
    }

    void retire_at_exit() noexcept
    {
        drain_and_join();
    }

private:
    friend class ProcessOwned<ExternalPeerAuthSignerPool>;
    ExternalPeerAuthSignerPool() = default;

    struct Slot {
        std::thread worker;
        bool done = false;
    };

    void reap_finished() noexcept
    {
        const std::thread::id self = std::this_thread::get_id();
        std::vector<std::thread> to_join;
        {
            std::lock_guard lock(mutex_);
            for (auto it = slots_.begin(); it != slots_.end();) {
                if (it->done && it->worker.get_id() != self) {
                    if (it->worker.joinable()) {
                        to_join.push_back(std::move(it->worker));
                    }
                    it = slots_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& worker : to_join) {
            if (worker.joinable()) {
                worker.join();
            }
        }
    }

    void run_worker(Slot* slot,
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
        // user's release callback) strictly outside all pool locks.
        completion_context.reset();
        {
            RuntimeCallbackScope callback_scope;
            signer.reset();
        }
        task.reset();

        {
            std::lock_guard lock(mutex_);
            slot->done = true;
            if (active_ > 0U) {
                --active_;
            }
        }
        cv_.notify_all();
    }

    std::mutex mutex_;
    MonotonicConditionVariable cv_;
    std::list<Slot> slots_;
    std::size_t active_ = 0U;
};

} // namespace

void prepare_external_peer_auth_signer_pool() noexcept
{
    (void)ExternalPeerAuthSignerPool::instance();
}

void retire_external_peer_auth_signer_pool() noexcept
{
    ExternalPeerAuthSignerPool::instance().drain_and_join();
}

std::shared_ptr<ExternalSignTask> submit_external_peer_auth_sign(
    std::shared_ptr<const PeerAuthenticationExternalSigner> signer,
    std::span<const std::byte> message, std::uint32_t timeout_ms,
    ExternalSignCompletionFn completion,
    std::shared_ptr<void> completion_context) noexcept
{
    return ExternalPeerAuthSignerPool::instance().submit(std::move(signer),
        message, timeout_ms, completion, std::move(completion_context));
}

} // namespace robotweax::srt::compat

#endif
