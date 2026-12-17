// SPDX-License-Identifier: MIT
#include "compat/monotonic_sync.hpp"

#include <algorithm>
#include <cstdlib>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <ctime>
#endif

namespace robotweax::srt::compat {

#ifdef _WIN32

namespace detail {

struct WinMonotonicCondState {
    SRWLOCK lock = SRWLOCK_INIT;
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
};

std::shared_ptr<WinMonotonicCondState> make_win_monotonic_cond_state()
{
    return std::make_shared<WinMonotonicCondState>();
}

void win_monotonic_cond_lock(WinMonotonicCondState* state) noexcept
{
    AcquireSRWLockExclusive(&state->lock);
}

void win_monotonic_cond_unlock(WinMonotonicCondState* state) noexcept
{
    ReleaseSRWLockExclusive(&state->lock);
}

void win_monotonic_cond_wait(WinMonotonicCondState* state) noexcept
{
    if (!SleepConditionVariableSRW(&state->cv, &state->lock, INFINITE, 0)) {
        std::abort();
    }
}

std::cv_status win_monotonic_cond_wait_until(WinMonotonicCondState* state,
    std::chrono::steady_clock::time_point deadline) noexcept
{
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return std::cv_status::timeout;
    }
    constexpr auto max_chunk = std::chrono::hours(24);
    const auto remaining = deadline - now;
    const auto chunk = remaining < max_chunk
        ? std::chrono::ceil<std::chrono::milliseconds>(remaining)
        : std::chrono::duration_cast<std::chrono::milliseconds>(max_chunk);
    const DWORD timeout_ms = static_cast<DWORD>(
        std::clamp<std::int64_t>(chunk.count(), 1LL, 86'400'000LL));
    if (!SleepConditionVariableSRW(&state->cv, &state->lock, timeout_ms, 0)) {
        const DWORD error = GetLastError();
        if (error != ERROR_TIMEOUT) {
            std::abort();
        }
    }
    return std::chrono::steady_clock::now() >= deadline
        ? std::cv_status::timeout
        : std::cv_status::no_timeout;
}

void win_monotonic_cond_notify_one(WinMonotonicCondState* state) noexcept
{
    AcquireSRWLockExclusive(&state->lock);
    WakeConditionVariable(&state->cv);
    ReleaseSRWLockExclusive(&state->lock);
}

void win_monotonic_cond_notify_all(WinMonotonicCondState* state) noexcept
{
    AcquireSRWLockExclusive(&state->lock);
    WakeAllConditionVariable(&state->cv);
    ReleaseSRWLockExclusive(&state->lock);
}

} // namespace detail

MonotonicConditionVariable::MonotonicConditionVariable()
    : state_(detail::make_win_monotonic_cond_state())
{
}

MonotonicConditionVariable::~MonotonicConditionVariable() noexcept = default;

void MonotonicConditionVariable::notify_one() noexcept
{
    auto state = state_;
    detail::win_monotonic_cond_notify_one(state.get());
}

void MonotonicConditionVariable::notify_all() noexcept
{
    auto state = state_;
    detail::win_monotonic_cond_notify_all(state.get());
}

void MonotonicConditionVariable::wait(
    std::unique_lock<std::mutex>& lock) noexcept
{
    auto state = state_;
    detail::win_monotonic_cond_lock(state.get());
    lock.unlock();
    detail::win_monotonic_cond_wait(state.get());
    detail::win_monotonic_cond_unlock(state.get());
    lock.lock();
}

std::cv_status MonotonicConditionVariable::wait_until_steady(
    std::unique_lock<std::mutex>& lock,
    std::chrono::steady_clock::time_point deadline) noexcept
{
    auto state = state_;
    detail::win_monotonic_cond_lock(state.get());
    lock.unlock();
    const auto status =
        detail::win_monotonic_cond_wait_until(state.get(), deadline);
    detail::win_monotonic_cond_unlock(state.get());
    lock.lock();
    return status;
}

#else

MonotonicConditionVariable::MonotonicConditionVariable()
{
#if defined(__APPLE__)
    if (pthread_cond_init(&cond_, nullptr) != 0) {
        std::abort();
    }
#else
    pthread_condattr_t attr {};
    if (pthread_condattr_init(&attr) != 0) {
        std::abort();
    }
    if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) != 0) {
        (void)pthread_condattr_destroy(&attr);
        std::abort();
    }
    const int rc = pthread_cond_init(&cond_, &attr);
    (void)pthread_condattr_destroy(&attr);
    if (rc != 0) {
        std::abort();
    }
#endif
}

MonotonicConditionVariable::~MonotonicConditionVariable() noexcept
{
    (void)pthread_cond_destroy(&cond_);
}

void MonotonicConditionVariable::notify_one() noexcept
{
    (void)pthread_cond_signal(&cond_);
}

void MonotonicConditionVariable::notify_all() noexcept
{
    (void)pthread_cond_broadcast(&cond_);
}

void MonotonicConditionVariable::wait(
    std::unique_lock<std::mutex>& lock) noexcept
{
    const int rc = pthread_cond_wait(&cond_, lock.mutex()->native_handle());
    if (rc != 0 && rc != EINTR) {
        std::abort();
    }
}

std::cv_status MonotonicConditionVariable::wait_until_steady(
    std::unique_lock<std::mutex>& lock,
    std::chrono::steady_clock::time_point deadline) noexcept
{
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return std::cv_status::timeout;
    }
    constexpr auto max_chunk = std::chrono::hours(24);
    const auto remaining = deadline - now;
    const auto chunk = remaining < max_chunk
        ? std::chrono::ceil<std::chrono::nanoseconds>(remaining)
        : std::chrono::duration_cast<std::chrono::nanoseconds>(max_chunk);
    const std::int64_t total_ns = std::max<std::int64_t>(1, chunk.count());
    const std::int64_t sec = total_ns / 1'000'000'000LL;
    const std::int64_t nsec = total_ns % 1'000'000'000LL;
#if defined(__APPLE__)
    struct timespec rel {};
    rel.tv_sec = static_cast<time_t>(sec);
    rel.tv_nsec = static_cast<long>(nsec);
    const int rc = pthread_cond_timedwait_relative_np(
        &cond_, lock.mutex()->native_handle(), &rel);
    if (rc != 0 && rc != ETIMEDOUT && rc != EINTR) {
        std::abort();
    }
#else
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        std::abort();
    }
    ts.tv_sec += static_cast<time_t>(sec);
    ts.tv_nsec += static_cast<long>(nsec);
    if (ts.tv_nsec >= 1'000'000'000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1'000'000'000L;
    }
    const int rc =
        pthread_cond_timedwait(&cond_, lock.mutex()->native_handle(), &ts);
    if (rc != 0 && rc != ETIMEDOUT && rc != EINTR) {
        std::abort();
    }
#endif
    return std::chrono::steady_clock::now() >= deadline
        ? std::cv_status::timeout
        : std::cv_status::no_timeout;
}

#endif

} // namespace robotweax::srt::compat
