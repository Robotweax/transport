#include "test.hpp"

#include "compat/monotonic_sync.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <utility>

using namespace robotweax::srt::compat;

namespace {

template <class Cv, class Lock>
concept AcceptsSystemClockWait = requires(Cv& cv, Lock& lock,
    std::chrono::system_clock::time_point tp) { cv.wait_until(lock, tp); };

template <class Mutex>
concept AcceptsSystemClockTryLock = requires(Mutex& m,
    std::chrono::system_clock::time_point tp) { m.try_lock_until(tp); };

static_assert(!AcceptsSystemClockWait<MonotonicConditionVariable,
                  std::unique_lock<std::mutex>>,
    "MonotonicConditionVariable must refuse std::chrono::system_clock waits");
static_assert(!AcceptsSystemClockWait<MonotonicConditionVariableAny,
                  std::unique_lock<std::mutex>>,
    "MonotonicConditionVariableAny must refuse std::chrono::system_clock "
    "waits");
static_assert(!AcceptsSystemClockTryLock<MonotonicTimedMutex>,
    "MonotonicTimedMutex must refuse std::chrono::system_clock deadlines");

struct CustomBasicLockable {
    std::mutex inner;
    void lock()
    {
        inner.lock();
    }
    void unlock()
    {
        inner.unlock();
    }
};

} // namespace

TEST(compat_monotonic_cv_wait_until_respects_steady_deadline_and_notify)
{
    std::mutex mutex;
    MonotonicConditionVariable cv;
    bool ready = false;

    std::unique_lock<std::mutex> lock(mutex);
    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + std::chrono::milliseconds {25};
    REQUIRE(!cv.wait_until(lock, deadline, [&] {
        return ready;
    }));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE(elapsed >= std::chrono::milliseconds {20});
    REQUIRE(elapsed < std::chrono::seconds {2});

    // Past deadline returns timeout immediately.
    const auto past =
        std::chrono::steady_clock::now() - std::chrono::milliseconds {10};
    REQUIRE_EQ(cv.wait_until(lock, past), std::cv_status::timeout);
    REQUIRE_EQ(cv.wait_for(lock, std::chrono::milliseconds {0}),
        std::cv_status::timeout);

    // Notification wakes before a huge relative duration without overflow.
    std::thread notifier([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds {15});
        {
            std::lock_guard<std::mutex> guard(mutex);
            ready = true;
        }
        cv.notify_one();
    });
    const auto huge_start = std::chrono::steady_clock::now();
    REQUIRE(cv.wait_for(lock, std::chrono::hours {100000}, [&] {
        return ready;
    }));
    REQUIRE(std::chrono::steady_clock::now() - huge_start
        < std::chrono::seconds {2});
    lock.unlock();
    notifier.join();
}

TEST(compat_monotonic_cv_any_supports_custom_lock_and_destroy_after_notify)
{
    CustomBasicLockable mutex;
    MonotonicConditionVariableAny cv;
    bool ready = false;

    std::unique_lock<CustomBasicLockable> lock(mutex);
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(!cv.wait_for(lock, std::chrono::milliseconds {20}, [&] {
        return ready;
    }));
    REQUIRE(std::chrono::steady_clock::now() - start
        >= std::chrono::milliseconds {15});
    lock.unlock();

    // Stress destroy-immediately-after-wakeup (no UAF in notify_one/notify_all).
    for (int iteration = 0; iteration < 32; ++iteration) {
        auto box_mutex = std::make_shared<CustomBasicLockable>();
        auto cv_ptr = std::make_unique<MonotonicConditionVariableAny>();
        bool signalled = false;
        std::atomic<bool> waiter_entered {false};

        std::thread notifier([&, raw_cv = cv_ptr.get()] {
            while (!waiter_entered.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            {
                std::lock_guard<CustomBasicLockable> guard(*box_mutex);
                signalled = true;
            }
            raw_cv->notify_one();
        });

        {
            std::unique_lock<CustomBasicLockable> waiter_lock(*box_mutex);
            waiter_entered.store(true, std::memory_order_release);
            cv_ptr->wait(waiter_lock, [&] {
                return signalled;
            });
        }
        // Destroy condition variable immediately once predicate is observed.
        cv_ptr.reset();
        notifier.join();
    }
}

TEST(compat_monotonic_timed_mutex_enforces_steady_deadlines)
{
    MonotonicTimedMutex mutex;
    std::atomic<bool> holder_locked {false};
    std::atomic<bool> release_holder {false};

    std::thread holder([&] {
        mutex.lock();
        holder_locked.store(true, std::memory_order_release);
        while (!release_holder.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        mutex.unlock();
    });

    while (!holder_locked.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    REQUIRE(!mutex.try_lock());
    const auto start = std::chrono::steady_clock::now();
    REQUIRE(!mutex.try_lock_for(std::chrono::milliseconds {25}));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE(elapsed >= std::chrono::milliseconds {20});
    REQUIRE(elapsed < std::chrono::seconds {2});

    std::thread releaser([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds {15});
        release_holder.store(true, std::memory_order_release);
    });
    const auto acquire_start = std::chrono::steady_clock::now();
    REQUIRE(mutex.try_lock_until(acquire_start + std::chrono::seconds {2}));
    REQUIRE(std::chrono::steady_clock::now() - acquire_start
        < std::chrono::seconds {2});
    mutex.unlock();

    releaser.join();
    holder.join();
}

TEST(compat_monotonic_timed_mutex_last_owner_can_destroy_after_handoff)
{
    for (int iteration = 0; iteration < 64; ++iteration) {
        auto owner = std::make_unique<MonotonicTimedMutex>();
        auto* mutex = owner.get();
        mutex->lock();
        std::atomic<bool> contending {false};
        std::thread next([&contending, owned = std::move(owner)]() mutable {
            // Race acquisition against the previous owner's final unlock
            // without relying on a condition-variable wakeup.
            contending.store(true, std::memory_order_release);
            while (!owned->try_lock()) {
                std::this_thread::yield();
            }
            owned->unlock();
            owned.reset();
        });
        while (!contending.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        mutex->unlock();
        next.join();
    }
}
