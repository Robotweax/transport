// SPDX-License-Identifier: MIT
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>

#ifndef _WIN32
#include <pthread.h>
#endif

namespace robotweax::srt::compat {

namespace detail {

template <class Rep, class Period>
[[nodiscard]] inline std::chrono::steady_clock::time_point
monotonic_deadline_from(
    const std::chrono::duration<Rep, Period>& relative_timeout) noexcept
{
    using Clock = std::chrono::steady_clock;
    using Duration = Clock::duration;
    const auto now = Clock::now();
    if (relative_timeout <= std::chrono::duration<Rep, Period>::zero()) {
        return now;
    }
    const auto max_delta = Clock::time_point::max() - now;
    const auto rel_seconds =
        std::chrono::duration_cast<std::chrono::duration<long double>>(
            relative_timeout);
    const auto max_seconds =
        std::chrono::duration_cast<std::chrono::duration<long double>>(
            max_delta);
    if (rel_seconds >= max_seconds) {
        return Clock::time_point::max();
    }
    auto delta = std::chrono::ceil<Duration>(relative_timeout);
    if (delta <= Duration::zero()) {
        delta = Duration {1};
    }
    if (delta >= max_delta) {
        return Clock::time_point::max();
    }
    return now + delta;
}

#ifdef _WIN32
struct WinMonotonicCondState;

[[nodiscard]] std::shared_ptr<WinMonotonicCondState>
make_win_monotonic_cond_state();
void win_monotonic_cond_lock(WinMonotonicCondState* state) noexcept;
void win_monotonic_cond_unlock(WinMonotonicCondState* state) noexcept;
void win_monotonic_cond_wait(WinMonotonicCondState* state) noexcept;
[[nodiscard]] std::cv_status win_monotonic_cond_wait_until(
    WinMonotonicCondState* state,
    std::chrono::steady_clock::time_point deadline) noexcept;
void win_monotonic_cond_notify_one(WinMonotonicCondState* state) noexcept;
void win_monotonic_cond_notify_all(WinMonotonicCondState* state) noexcept;
#endif

} // namespace detail

// Condition variable whose timed waits use strictly monotonic / relative OS
// primitives and never convert steady_clock deadlines through system_clock
// (CLOCK_REALTIME). Immune to wall-clock jumps and libfaketime wall shifts.
class MonotonicConditionVariable {
public:
    MonotonicConditionVariable();
    ~MonotonicConditionVariable() noexcept;

    MonotonicConditionVariable(const MonotonicConditionVariable&) = delete;
    MonotonicConditionVariable& operator=(
        const MonotonicConditionVariable&) = delete;
    MonotonicConditionVariable(MonotonicConditionVariable&&) = delete;
    MonotonicConditionVariable& operator=(
        MonotonicConditionVariable&&) = delete;

    void notify_one() noexcept;
    void notify_all() noexcept;

    void wait(std::unique_lock<std::mutex>& lock) noexcept;

    template <class Predicate>
    void wait(std::unique_lock<std::mutex>& lock, Predicate predicate)
    {
        while (!predicate()) {
            wait(lock);
        }
    }

    template <class Duration>
    std::cv_status wait_until(std::unique_lock<std::mutex>& lock,
        const std::chrono::time_point<std::chrono::steady_clock, Duration>&
            deadline) noexcept
    {
        return wait_until_steady(lock,
            std::chrono::time_point_cast<std::chrono::steady_clock::duration>(
                deadline));
    }

    template <class Duration, class Predicate>
    bool wait_until(std::unique_lock<std::mutex>& lock,
        const std::chrono::time_point<std::chrono::steady_clock, Duration>&
            deadline,
        Predicate predicate)
    {
        const auto steady_deadline =
            std::chrono::time_point_cast<std::chrono::steady_clock::duration>(
                deadline);
        while (!predicate()) {
            if (wait_until_steady(lock, steady_deadline)
                == std::cv_status::timeout) {
                return predicate();
            }
        }
        return true;
    }

    template <class Rep, class Period>
    std::cv_status wait_for(std::unique_lock<std::mutex>& lock,
        const std::chrono::duration<Rep, Period>& relative_timeout) noexcept
    {
        return wait_until_steady(
            lock, detail::monotonic_deadline_from(relative_timeout));
    }

    template <class Rep, class Period, class Predicate>
    bool wait_for(std::unique_lock<std::mutex>& lock,
        const std::chrono::duration<Rep, Period>& relative_timeout,
        Predicate predicate)
    {
        return wait_until(lock,
            detail::monotonic_deadline_from(relative_timeout),
            std::move(predicate));
    }

private:
    std::cv_status wait_until_steady(std::unique_lock<std::mutex>& lock,
        std::chrono::steady_clock::time_point deadline) noexcept;

#ifdef _WIN32
    std::shared_ptr<detail::WinMonotonicCondState> state_;
#else
    pthread_cond_t cond_ {};
#endif
};

// Monotonic counterpart to std::condition_variable_any supporting any
// BasicLockable lock type (including ConnectionMutex and TrackedMutex).
class MonotonicConditionVariableAny {
public:
#ifdef _WIN32
    MonotonicConditionVariableAny()
        : state_(detail::make_win_monotonic_cond_state())
    {
    }
#else
    MonotonicConditionVariableAny()
        : state_(std::make_shared<State>())
    {
    }
#endif
    ~MonotonicConditionVariableAny() noexcept = default;

    MonotonicConditionVariableAny(
        const MonotonicConditionVariableAny&) = delete;
    MonotonicConditionVariableAny& operator=(
        const MonotonicConditionVariableAny&) = delete;
    MonotonicConditionVariableAny(MonotonicConditionVariableAny&&) = delete;
    MonotonicConditionVariableAny& operator=(
        MonotonicConditionVariableAny&&) = delete;

    void notify_one() noexcept
    {
#ifdef _WIN32
        auto state = state_;
        detail::win_monotonic_cond_notify_one(state.get());
#else
        auto state = state_;
        std::lock_guard<std::mutex> guard(state->mutex);
        state->cond.notify_one();
#endif
    }

    void notify_all() noexcept
    {
#ifdef _WIN32
        auto state = state_;
        detail::win_monotonic_cond_notify_all(state.get());
#else
        auto state = state_;
        std::lock_guard<std::mutex> guard(state->mutex);
        state->cond.notify_all();
#endif
    }

    template <class Lock> void wait(Lock& lock)
    {
        struct RelockGuard {
            Lock& target;
            bool unlocked = false;
            ~RelockGuard()
            {
                if (unlocked) {
                    target.lock();
                }
            }
        };
#ifdef _WIN32
        auto state = state_;
        RelockGuard relock {lock, false};
        detail::win_monotonic_cond_lock(state.get());
        lock.unlock();
        relock.unlocked = true;
        detail::win_monotonic_cond_wait(state.get());
        detail::win_monotonic_cond_unlock(state.get());
#else
        auto state = state_;
        RelockGuard relock {lock, false};
        std::unique_lock<std::mutex> internal(state->mutex);
        lock.unlock();
        relock.unlocked = true;
        state->cond.wait(internal);
        internal.unlock();
#endif
    }

    template <class Lock, class Predicate>
    void wait(Lock& lock, Predicate predicate)
    {
        while (!predicate()) {
            wait(lock);
        }
    }

    template <class Lock, class Duration>
    std::cv_status wait_until(Lock& lock,
        const std::chrono::time_point<std::chrono::steady_clock, Duration>&
            deadline)
    {
        const auto steady_deadline =
            std::chrono::time_point_cast<std::chrono::steady_clock::duration>(
                deadline);
        struct RelockGuard {
            Lock& target;
            bool unlocked = false;
            ~RelockGuard()
            {
                if (unlocked) {
                    target.lock();
                }
            }
        };
#ifdef _WIN32
        auto state = state_;
        RelockGuard relock {lock, false};
        detail::win_monotonic_cond_lock(state.get());
        lock.unlock();
        relock.unlocked = true;
        const auto status =
            detail::win_monotonic_cond_wait_until(state.get(), steady_deadline);
        detail::win_monotonic_cond_unlock(state.get());
        return status;
#else
        auto state = state_;
        RelockGuard relock {lock, false};
        std::unique_lock<std::mutex> internal(state->mutex);
        lock.unlock();
        relock.unlocked = true;
        const auto status = state->cond.wait_until(internal, steady_deadline);
        internal.unlock();
        return status;
#endif
    }

    template <class Lock, class Duration, class Predicate>
    bool wait_until(Lock& lock,
        const std::chrono::time_point<std::chrono::steady_clock, Duration>&
            deadline,
        Predicate predicate)
    {
        const auto steady_deadline =
            std::chrono::time_point_cast<std::chrono::steady_clock::duration>(
                deadline);
        while (!predicate()) {
            if (wait_until(lock, steady_deadline) == std::cv_status::timeout) {
                return predicate();
            }
        }
        return true;
    }

    template <class Lock, class Rep, class Period>
    std::cv_status wait_for(
        Lock& lock, const std::chrono::duration<Rep, Period>& relative_timeout)
    {
        return wait_until(
            lock, detail::monotonic_deadline_from(relative_timeout));
    }

    template <class Lock, class Rep, class Period, class Predicate>
    bool wait_for(Lock& lock,
        const std::chrono::duration<Rep, Period>& relative_timeout,
        Predicate predicate)
    {
        return wait_until(lock,
            detail::monotonic_deadline_from(relative_timeout),
            std::move(predicate));
    }

private:
#ifdef _WIN32
    std::shared_ptr<detail::WinMonotonicCondState> state_;
#else
    struct State {
        std::mutex mutex;
        MonotonicConditionVariable cond;
    };
    std::shared_ptr<State> state_;
#endif
};

// Monotonic counterpart to std::timed_mutex: try_lock_until/try_lock_for wait
// strictly on steady_clock via MonotonicConditionVariable.
class MonotonicTimedMutex {
public:
    MonotonicTimedMutex() = default;
    ~MonotonicTimedMutex() noexcept = default;

    MonotonicTimedMutex(const MonotonicTimedMutex&) = delete;
    MonotonicTimedMutex& operator=(const MonotonicTimedMutex&) = delete;
    MonotonicTimedMutex(MonotonicTimedMutex&&) = delete;
    MonotonicTimedMutex& operator=(MonotonicTimedMutex&&) = delete;

    void lock()
    {
        std::unique_lock<std::mutex> guard(mutex_);
        unlocked_.wait(guard, [this] {
            return !locked_;
        });
        locked_ = true;
    }

    bool try_lock()
    {
        std::lock_guard<std::mutex> guard(mutex_);
        if (locked_) {
            return false;
        }
        locked_ = true;
        return true;
    }

    template <class Duration>
    bool try_lock_until(
        const std::chrono::time_point<std::chrono::steady_clock, Duration>&
            deadline)
    {
        std::unique_lock<std::mutex> guard(mutex_);
        if (!unlocked_.wait_until(guard, deadline, [this] {
                return !locked_;
            })) {
            return false;
        }
        locked_ = true;
        return true;
    }

    template <class Rep, class Period>
    bool try_lock_for(
        const std::chrono::duration<Rep, Period>& relative_timeout)
    {
        return try_lock_until(
            detail::monotonic_deadline_from(relative_timeout));
    }

    void unlock() noexcept
    {
        std::lock_guard<std::mutex> guard(mutex_);
        locked_ = false;
        // The next owner may destroy the mutex as soon as it releases it.
        // Finish notifying before that owner can acquire the internal lock.
        unlocked_.notify_one();
    }

private:
    std::mutex mutex_;
    MonotonicConditionVariable unlocked_;
    bool locked_ = false;
};

} // namespace robotweax::srt::compat
