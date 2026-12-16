#include "connect_state_wait.hpp"
#include "compat/connect_callback_executor.hpp"
#include "compat/connect_handshake_operation.hpp"
#include "compat/socket_registry.hpp"
#include "srt/srt.h"
#include "test.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <thread>
#if defined(_WIN32)
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

namespace {
struct CallbackClose {
    sockaddr_in peer {};
    std::atomic_int child_callbacks = 0;
    std::atomic_int error = 0;
    std::atomic_bool finished = false;
};
void child_callback(void* opaque, SRTSOCKET, int, const sockaddr*, int)
{
    ++static_cast<CallbackClose*>(opaque)->child_callbacks;
}
void parent_callback(
    void* opaque, SRTSOCKET self, int error, const sockaddr*, int)
{
    auto& state = *static_cast<CallbackClose*>(opaque);
    const auto child = srt_create_socket();
    const bool asynchronous = false;
    if (error != SRT_ECONNLOST || child == SRT_INVALID_SOCK
        || srt_setsockflag(
               child, SRTO_RCVSYN, &asynchronous, sizeof(asynchronous))
            != 0
        || srt_connect_callback(child, child_callback, opaque) != 0
        || srt_connect(child, reinterpret_cast<const sockaddr*>(&state.peer),
               sizeof(state.peer))
            != 0) {
        state.error = 1;
    }
    // A locally cancelled child has no failure callback.
    if (child != SRT_INVALID_SOCK && srt_close(child) != 0)
        state.error = 2;
    if (state.child_callbacks.load() != 0)
        state.error = 3;
    if (srt_close(self) != 0)
        state.error = 4;
    state.finished = true;
}
bool wait_finished(const std::atomic_bool& flag)
{
    const auto end =
        std::chrono::steady_clock::now() + std::chrono::seconds {5};
    while (!flag.load() && std::chrono::steady_clock::now() < end)
        std::this_thread::yield();
    return flag.load();
}
} // namespace

TEST(connect_callback_lifecycle_cross_socket_close_and_self_close)
{
    REQUIRE_EQ(srt_startup(), 0);
    CallbackClose observation;
    observation.peer.sin_family = AF_INET;
    observation.peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(
        srt_bind(listener, reinterpret_cast<const sockaddr*>(&observation.peer),
            sizeof(observation.peer)),
        0);
    REQUIRE_EQ(srt_listen(listener, 8), 0);
    int size = sizeof(observation.peer);
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&observation.peer), &size),
        0);
    const auto caller = srt_create_socket();
    const bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(
                   caller, SRTO_RCVSYN, &asynchronous, sizeof(asynchronous)),
        0);
    REQUIRE_EQ(srt_connect_callback(caller, parent_callback, &observation), 0);
    REQUIRE_EQ(srt_connect(caller,
                   reinterpret_cast<const sockaddr*>(&observation.peer),
                   sizeof(observation.peer)),
        0);
    REQUIRE(wait_for_connected_state(caller));
    const auto peer = srt_accept(listener, nullptr, nullptr);
    REQUIRE(peer != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_close(peer), 0);
    REQUIRE(wait_finished(observation.finished));
    REQUIRE_EQ(observation.error.load(), 0);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_CLOSED);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
    // A final cleanup must permit a fresh executor generation.
    REQUIRE_EQ(srt_startup(), 0);
    const auto fresh =
        robotweax::srt::compat::acquire_connect_callback_executor();
    REQUIRE(!fresh->snapshot().stopping);
    REQUIRE_EQ(fresh->snapshot().created, 0U);
    REQUIRE_EQ(srt_cleanup(), 0);
}

namespace {
struct ChurnCallback {
    std::atomic_uint calls = 0;
    std::atomic_bool valid = true;
};
void observe_churn(
    void* opaque, SRTSOCKET socket, int error, const sockaddr*, int)
{
    auto& observation = *static_cast<ChurnCallback*>(opaque);
    if (error != SRT_ECONNLOST || srt_getsockstate(socket) != SRTS_BROKEN)
        observation.valid = false;
    ++observation.calls;
}
} // namespace

TEST(connect_callback_lifecycle_reuses_worker_across_new_sockets)
{
    REQUIRE_EQ(srt_startup(), 0);
    auto executor = robotweax::srt::compat::acquire_connect_callback_executor();
    REQUIRE_EQ(executor->snapshot().created, 0U);
    sockaddr_in peer {};
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto listener = srt_create_socket();
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&peer),
                   sizeof(peer)),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    int size = sizeof(peer);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&peer), &size),
        0);
    ChurnCallback observation;
    for (unsigned i = 0; i < 32; ++i) {
        const auto caller = srt_create_socket();
        const bool asynchronous = false;
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &asynchronous,
                       sizeof(asynchronous)),
            0);
        REQUIRE_EQ(
            srt_connect_callback(caller, observe_churn, &observation), 0);
        REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&peer),
                       sizeof(peer)),
            0);
        REQUIRE(wait_for_connected_state(caller));
        const auto accepted = srt_accept(listener, nullptr, nullptr);
        REQUIRE(accepted != SRT_INVALID_SOCK);
        REQUIRE_EQ(observation.calls.load(), i);
        REQUIRE_EQ(srt_close(accepted), 0);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {5};
        while (observation.calls.load() == i
            && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        REQUIRE_EQ(observation.calls.load(), i + 1);
        REQUIRE(observation.valid.load());
        REQUIRE_EQ(srt_close(caller), 0);
    }
    REQUIRE(executor->snapshot().created <= 2U);
    REQUIRE(executor->snapshot().reused >= 31U);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
    REQUIRE(executor->snapshot().stopping);
    REQUIRE_EQ(executor->snapshot().workers, 0U);
}

namespace {
struct TlsCleanupObservation {
    std::atomic_bool entered = false;
    std::atomic_bool finished = false;
    std::atomic_bool valid = false;
};
struct CallbackThreadLocal {
    std::shared_ptr<TlsCleanupObservation> observation;
    ~CallbackThreadLocal()
    {
        if (!observation)
            return;
        observation->entered = true;
        const bool started = srt_startup() == 0;
        const auto socket = srt_create_socket();
        const bool closed = srt_close(socket) == 0;
        const bool cleaned = srt_cleanup() == 0;
        observation->valid =
            started && socket != SRT_INVALID_SOCK && closed && cleaned;
        observation->finished = true;
    }
};
void initialize_callback_thread_local(void* context, int) noexcept
{
    thread_local CallbackThreadLocal local;
    local.observation =
        *static_cast<std::shared_ptr<TlsCleanupObservation>*>(context);
}
} // namespace

TEST(connect_callback_lifecycle_thread_local_destructor_can_restart_runtime)
{
    // Exercise fresh generations repeatedly to cover retirement scheduling.
    for (unsigned generation = 0; generation < 32; ++generation) {
        REQUIRE_EQ(srt_startup(), 0);
        const auto executor =
            robotweax::srt::compat::acquire_connect_callback_executor();
        auto observation = std::make_shared<TlsCleanupObservation>();
        auto context = std::make_shared<std::shared_ptr<TlsCleanupObservation>>(
            observation);
        REQUIRE(
            executor->submit({initialize_callback_thread_local, context, 0}));
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {3};
        while (executor->snapshot().completed != 1
            && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        REQUIRE_EQ(executor->snapshot().completed, 1U);
        REQUIRE_EQ(executor->snapshot().idle, 1U);
        REQUIRE(!observation->entered.load());
        // Final cleanup must not join this idle worker while holding the
        // runtime-generation mutex needed by application TLS destructors.
        REQUIRE_EQ(srt_cleanup(), 0);
        REQUIRE(observation->finished.load());
        REQUIRE(observation->valid.load());
        REQUIRE_EQ(executor->snapshot().workers, 0U);
    }
}

TEST(connect_callback_lifecycle_overload_rejects_before_handshake)
{
    REQUIRE_EQ(srt_startup(), 0);
    const auto executor =
        robotweax::srt::compat::acquire_connect_callback_executor();
    auto released = std::make_shared<std::atomic_bool>(false);
    unsigned admitted = 0;
    for (; admitted < 65; ++admitted) {
        if (!executor->submit(
                {[](void* context, int) noexcept {
                     while (!static_cast<std::atomic_bool*>(context)->load())
                         std::this_thread::yield();
                 },
                    released, 0}))
            break;
    }
    std::atomic_uint callbacks = 0;
    bool rejected = true;
    for (bool rendezvous : {false, true}) {
        const auto socket = srt_create_socket();
        const bool synchronous = false;
        sockaddr_in peer {};
        peer.sin_family = AF_INET;
        peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sockaddr_in local = peer;
        peer.sin_port = htons(9);
        const bool configured = socket != SRT_INVALID_SOCK
            && srt_bind(socket, reinterpret_cast<const sockaddr*>(&local),
                   sizeof(local))
                == 0
            && srt_setsockflag(
                   socket, SRTO_RCVSYN, &synchronous, sizeof(synchronous))
                == 0
            && srt_setsockflag(
                   socket, SRTO_RENDEZVOUS, &rendezvous, sizeof(rendezvous))
                == 0
            && srt_connect_callback(
                   socket,
                   [](void* context, SRTSOCKET, int, const sockaddr*, int) {
                       ++*static_cast<std::atomic_uint*>(context);
                   },
                   &callbacks)
                == 0;
        const int result = configured
            ? srt_connect(socket, reinterpret_cast<const sockaddr*>(&peer),
                  sizeof(peer))
            : 0;
        rejected = rejected && configured && result == SRT_ERROR
            && srt_getlasterror(nullptr) == SRT_ENOBUF;
        srt_close(socket);
    }
    released->store(true);
    const auto created = executor->snapshot().created;
    REQUIRE_EQ(srt_cleanup(), 0);
    REQUIRE_EQ(admitted, 64U);
    REQUIRE_EQ(created, 64U);
    REQUIRE(rejected);
    REQUIRE_EQ(callbacks.load(), 0U);
}

namespace {
using namespace std::chrono_literals;
using robotweax::srt::compat::SocketRegistry;

struct HeldConnectCallback {
    bool self_close = false;
    std::atomic_bool entered = false;
    std::atomic_bool close_now = false;
    std::atomic_bool self_closed = false;
    std::atomic_bool release = false;
    std::atomic_int self_close_result = SRT_ERROR;

    static void run(void* context, SRTSOCKET handle, int, const sockaddr*, int)
    {
        auto& gate = *static_cast<HeldConnectCallback*>(context);
        gate.entered = true;
        if (gate.self_close) {
            gate.close_now.wait(false);
            gate.self_close_result = srt_close(handle);
            gate.self_closed = true;
        }
        gate.release.wait(false);
    }

    void unblock() noexcept
    {
        close_now = true;
        close_now.notify_all();
        release = true;
        release.notify_all();
    }
};

sockaddr_in bind_callback_test_socket(SRTSOCKET socket)
{
    REQUIRE(socket != SRT_INVALID_SOCK);
    sockaddr_in local {};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(local);
    REQUIRE_EQ(
        srt_bind(socket, reinterpret_cast<const sockaddr*>(&local), size), 0);
    REQUIRE_EQ(
        srt_getsockname(socket, reinterpret_cast<sockaddr*>(&local), &size), 0);
    return local;
}

template <typename Predicate>
bool wait_for_callback_test_state(Predicate predicate)
{
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!predicate() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    return predicate();
}
} // namespace

TEST(connect_callback_lifecycle_late_failure_stays_visible_to_clear_and_close)
{
    using robotweax::srt::compat::ConnectHandshakeOperation;
    for (const bool rendezvous : {false, true}) {
        REQUIRE_EQ(srt_startup(), 0);
        const auto first = srt_create_socket();
        const auto second = srt_create_socket();
        const bool synchronous = false;
        if (rendezvous) {
            const int file = SRTT_FILE;
            REQUIRE_EQ(srt_setsockflag(second, SRTO_RENDEZVOUS, &rendezvous,
                           sizeof(rendezvous)),
                0);
            REQUIRE_EQ(srt_setsockflag(second, SRTO_RCVSYN, &synchronous,
                           sizeof(synchronous)),
                0);
            REQUIRE_EQ(
                srt_setsockflag(second, SRTO_TRANSTYPE, &file, sizeof(file)),
                0);
        }
        const auto first_address = bind_callback_test_socket(first);
        const auto second_address = bind_callback_test_socket(second);
        REQUIRE_EQ(srt_setsockflag(
                       first, SRTO_RCVSYN, &synchronous, sizeof(synchronous)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       first, SRTO_RENDEZVOUS, &rendezvous, sizeof(rendezvous)),
            0);
        REQUIRE_EQ(srt_connect(first,
                       reinterpret_cast<const sockaddr*>(&second_address),
                       sizeof(second_address)),
            0);
        const auto record = SocketRegistry::instance().find(first);
        REQUIRE(record);
        std::shared_ptr<ConnectHandshakeOperation> operation;
        {
            std::lock_guard lock(record->mutex);
            operation = record->connect_handshake_operation;
        }
        REQUIRE(operation);
        HeldConnectCallback gate;
        REQUIRE_EQ(
            srt_connect_callback(first, HeldConnectCallback::run, &gate), 0);
        // The peer starts only after late registration. Both variants reject
        // setup and dispatch the newly installed hook from the executor.
        int peer_result = SRT_ERROR;
        if (rendezvous) {
            peer_result = srt_connect(second,
                reinterpret_cast<const sockaddr*>(&first_address),
                sizeof(first_address));
        } else if (srt_listen_callback(
                       second,
                       [](void*, SRTSOCKET, int, const sockaddr*, const char*) {
                           return -1;
                       },
                       nullptr)
            == 0) {
            peer_result = srt_listen(second, 1);
        }
        const bool entered = peer_result == 0 && wait_finished(gate.entered);
        auto setup = std::async(std::launch::async, [&] {
            operation->wait();
        });
        const bool setup_finished =
            entered && setup.wait_for(2s) == std::future_status::ready;
        bool tracked = false;
        {
            std::lock_guard lock(record->mutex);
            tracked =
                record->break_callback && record->break_callback->running();
        }
        auto waiter = std::async(std::launch::async, [&] {
            return rendezvous ? srt_close(first)
                              : srt_connect_callback(first, nullptr, nullptr);
        });
        const bool waiting_state = entered && wait_for_callback_test_state([&] {
            std::lock_guard lock(record->mutex);
            return rendezvous
                ? record->state == SRTS_CLOSING
                : (record->connect_callback == nullptr
                      && record->retiring_break_callback != nullptr);
        });
        gate.unblock();
        setup.get();
        const int result = waiter.get();
        (void)srt_close(first);
        (void)srt_close(second);
        REQUIRE_EQ(srt_cleanup(), 0);
        REQUIRE(entered);
        REQUIRE(setup_finished);
        REQUIRE(tracked);
        REQUIRE(waiting_state);
        REQUIRE_EQ(result, 0);
    }
}

TEST(
    connect_callback_lifecycle_replaced_break_is_visible_to_self_and_external_close)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    REQUIRE_EQ(srt_startup(), 0);
    const auto socket = srt_create_socket();
    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record);
    const auto channel = std::make_shared<DatagramChannel>();
    const auto runtime = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.channel = channel,
            .peer = IpEndpoint::loopback(9'101),
            .peer_socket_id = 42,
            .initial_sequence = SequenceNumber {1},
            .flow_window_packets = 64});
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTED;
        record->peer_endpoint = IpEndpoint::loopback(9'101);
        record->runtime = runtime;
    }
    HeldConnectCallback gate {.self_close = true};
    REQUIRE_EQ(
        srt_connect_callback(socket, HeldConnectCallback::run, &gate), 0);
    runtime->mark_broken(0);
    const bool entered = wait_finished(gate.entered);
    const auto replacement =
        +[](void*, SRTSOCKET, int, const sockaddr*, int) { };
    auto replacing = std::async(std::launch::async, [&] {
        return srt_connect_callback(socket, replacement, nullptr);
    });
    const bool replacement_visible =
        entered && wait_for_callback_test_state([&] {
            std::lock_guard lock(record->mutex);
            return record->connect_callback == replacement;
        });
    gate.close_now = true;
    gate.close_now.notify_all();
    const bool self_closed = entered && wait_finished(gate.self_closed);
    const bool still_registered =
        SocketRegistry::instance().find(socket) == record;
    bool deferred = false;
    {
        std::lock_guard lock(record->mutex);
        deferred = record->callback_retire_deferred
            && record->retiring_break_callback != nullptr;
    }
    std::promise<void> close_started;
    auto closing = std::async(std::launch::async, [&] {
        close_started.set_value();
        return srt_close(socket);
    });
    close_started.get_future().wait();
    const auto while_callback_held = closing.wait_for(30ms);
    gate.unblock();
    const int replacement_result = replacing.get();
    const int close_result = closing.get();
    REQUIRE_EQ(srt_cleanup(), 0);
    REQUIRE(entered);
    REQUIRE(replacement_visible);
    REQUIRE(self_closed);
    REQUIRE(still_registered);
    REQUIRE(deferred);
    REQUIRE_EQ(while_callback_held, std::future_status::timeout);
    REQUIRE_EQ(gate.self_close_result.load(), 0);
    REQUIRE_EQ(replacement_result, 0);
    REQUIRE_EQ(close_result, 0);
}

TEST(
    connect_callback_lifecycle_post_terminal_immediate_close_delivers_all_paths)
{
    struct Counter {
        std::atomic_uint calls = 0;
        std::atomic_int last_error = 0;
        static void on_cb(
            void* opaque, SRTSOCKET, int error, const sockaddr*, int)
        {
            auto& c = *static_cast<Counter*>(opaque);
            c.last_error.store(error);
            c.calls.fetch_add(1);
        }
    };

    REQUIRE_EQ(srt_startup(), 0);
    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);

    // 1. Caller late-installed callback + immediate srt_close() on SRT_EPOLL_ERR (F-01 / CI-T02).
    {
        const auto listener = srt_create_socket();
        const auto addr = bind_callback_test_socket(listener);
        REQUIRE_EQ(
            srt_listen_callback(
                listener,
                [](void*, SRTSOCKET ns, int, const sockaddr*, const char*) {
                    std::this_thread::sleep_for(10ms);
                    srt_setrejectreason(ns, 1042);
                    return -1;
                },
                nullptr),
            0);
        REQUIRE_EQ(srt_listen(listener, 16), 0);
        for (int rep = 0; rep < 100; ++rep) {
            Counter counter;
            const auto cli = srt_create_socket();
            const bool async = false;
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_RCVSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_SNDSYN, &async, sizeof(async)), 0);
            int ev = SRT_EPOLL_OUT | SRT_EPOLL_ERR | SRT_EPOLL_IN;
            REQUIRE_EQ(srt_epoll_add_usock(eid, cli, &ev), 0);
            REQUIRE_EQ(
                srt_connect(cli, reinterpret_cast<const sockaddr*>(&addr),
                    sizeof(addr)),
                0);
            REQUIRE_EQ(srt_connect_callback(cli, Counter::on_cb, &counter), 0);
            SRT_EPOLL_EVENT evs[4];
            for (int w = 0; w < 100; ++w) {
                const int n = srt_epoll_uwait(eid, evs, 4, 20);
                if (n > 0
                    && ((evs[0].events & SRT_EPOLL_ERR)
                        || srt_getsockstate(cli) == SRTS_BROKEN)) {
                    break;
                }
            }
            (void)srt_epoll_remove_usock(eid, cli);
            REQUIRE_EQ(srt_close(cli), 0);
            REQUIRE_EQ(counter.calls.load(), 1U);
            REQUIRE_EQ(
                counter.last_error.load(), static_cast<int>(SRT_ECONNREJ));
        }
        REQUIRE_EQ(srt_close(listener), 0);
    }

    // 2. Rendezvous late-installed callback + immediate srt_close() on SRT_EPOLL_ERR (F-01 / CI-T02).
    {
        for (int rep = 0; rep < 100; ++rep) {
            Counter counter;
            const auto s1 = srt_create_socket();
            const auto s2 = srt_create_socket();
            const bool async = false;
            const bool rendezvous = true;
            const int file = SRTT_FILE;
            REQUIRE_EQ(
                srt_setsockflag(s1, SRTO_RCVSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(
                srt_setsockflag(s1, SRTO_SNDSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(srt_setsockflag(s1, SRTO_RENDEZVOUS, &rendezvous,
                           sizeof(rendezvous)),
                0);
            REQUIRE_EQ(
                srt_setsockflag(s2, SRTO_RCVSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(
                srt_setsockflag(s2, SRTO_SNDSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(srt_setsockflag(s2, SRTO_RENDEZVOUS, &rendezvous,
                           sizeof(rendezvous)),
                0);
            REQUIRE_EQ(
                srt_setsockflag(s2, SRTO_TRANSTYPE, &file, sizeof(file)), 0);
            const auto a1 = bind_callback_test_socket(s1);
            const auto a2 = bind_callback_test_socket(s2);
            int ev = SRT_EPOLL_OUT | SRT_EPOLL_ERR | SRT_EPOLL_IN;
            REQUIRE_EQ(srt_epoll_add_usock(eid, s1, &ev), 0);
            REQUIRE_EQ(srt_connect(s1, reinterpret_cast<const sockaddr*>(&a2),
                           sizeof(a2)),
                0);
            REQUIRE_EQ(srt_connect_callback(s1, Counter::on_cb, &counter), 0);
            REQUIRE_EQ(srt_connect(s2, reinterpret_cast<const sockaddr*>(&a1),
                           sizeof(a1)),
                0);
            SRT_EPOLL_EVENT evs[4];
            for (int w = 0; w < 100; ++w) {
                const int n = srt_epoll_uwait(eid, evs, 4, 20);
                if (n > 0
                    && ((evs[0].events & SRT_EPOLL_ERR)
                        || srt_getsockstate(s1) == SRTS_BROKEN)) {
                    break;
                }
            }
            (void)srt_epoll_remove_usock(eid, s1);
            REQUIRE_EQ(srt_close(s1), 0);
            REQUIRE_EQ(srt_close(s2), 0);
            REQUIRE_EQ(counter.calls.load(), 1U);
        }
    }

    // 3. Established-session peer SHUTDOWN (A-T12) + immediate srt_close() on SRT_EPOLL_ERR (F-01 / CI-T02).
    {
        const auto listener = srt_create_socket();
        const auto addr = bind_callback_test_socket(listener);
        REQUIRE_EQ(srt_listen(listener, 16), 0);
        for (int rep = 0; rep < 100; ++rep) {
            Counter counter;
            const auto cli = srt_create_socket();
            const bool async = false;
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_RCVSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_SNDSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(srt_connect_callback(cli, Counter::on_cb, &counter), 0);
            int ev = SRT_EPOLL_OUT | SRT_EPOLL_ERR | SRT_EPOLL_IN;
            REQUIRE_EQ(srt_epoll_add_usock(eid, cli, &ev), 0);
            REQUIRE_EQ(
                srt_connect(cli, reinterpret_cast<const sockaddr*>(&addr),
                    sizeof(addr)),
                0);
            const auto acc = srt_accept(listener, nullptr, nullptr);
            REQUIRE(acc != SRT_INVALID_SOCK);
            REQUIRE(wait_for_connected_state(cli));
            int err_in = SRT_EPOLL_ERR | SRT_EPOLL_IN;
            REQUIRE_EQ(srt_epoll_update_usock(eid, cli, &err_in), 0);
            REQUIRE_EQ(srt_close(acc), 0);
            SRT_EPOLL_EVENT evs[4];
            for (int w = 0; w < 100; ++w) {
                const int n = srt_epoll_uwait(eid, evs, 4, 20);
                if (n > 0
                    && ((evs[0].events & SRT_EPOLL_ERR)
                        || srt_getsockstate(cli) == SRTS_BROKEN)) {
                    break;
                }
            }
            (void)srt_epoll_remove_usock(eid, cli);
            REQUIRE_EQ(srt_close(cli), 0);
            REQUIRE_EQ(counter.calls.load(), 1U);
            REQUIRE_EQ(
                counter.last_error.load(), static_cast<int>(SRT_ECONNLOST));
        }
        REQUIRE_EQ(srt_close(listener), 0);
    }

    // 4. Local close while SRTS_CONNECTING with late-installed callback must still suppress (A-T08 / CI-T03).
    {
        sockaddr_in blackhole {};
        blackhole.sin_family = AF_INET;
        blackhole.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        blackhole.sin_port = htons(9);
        for (int rep = 0; rep < 100; ++rep) {
            Counter counter;
            const auto cli = srt_create_socket();
            const bool async = false;
            const int conntimeo = 2000;
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_RCVSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_SNDSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(srt_setsockflag(
                           cli, SRTO_CONNTIMEO, &conntimeo, sizeof(conntimeo)),
                0);
            REQUIRE_EQ(
                srt_connect(cli, reinterpret_cast<const sockaddr*>(&blackhole),
                    sizeof(blackhole)),
                0);
            REQUIRE_EQ(srt_connect_callback(cli, Counter::on_cb, &counter), 0);
            REQUIRE_EQ(srt_close(cli), 0);
            REQUIRE_EQ(counter.calls.load(), 0U);
        }
    }

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(connect_callback_lifecycle_rejected_socket_edge_vs_level_epoll)
{
    struct Counter {
        std::atomic_uint calls = 0;
        static void on_cb(void* opaque, SRTSOCKET, int, const sockaddr*, int)
        {
            static_cast<Counter*>(opaque)->calls.fetch_add(1);
        }
    };

    REQUIRE_EQ(srt_startup(), 0);
    const auto listener = srt_create_socket();
    const auto addr = bind_callback_test_socket(listener);
    REQUIRE_EQ(srt_listen_callback(
                   listener,
                   [](void*, SRTSOCKET ns, int, const sockaddr*, const char*) {
                       srt_setrejectreason(ns, 1042);
                       return -1;
                   },
                   nullptr),
        0);
    REQUIRE_EQ(srt_listen(listener, 16), 0);

    for (const bool edge_triggered : {false, true}) {
        const int eid = srt_epoll_create();
        REQUIRE(eid >= 0);
        for (int rep = 0; rep < 10; ++rep) {
            Counter counter;
            const auto cli = srt_create_socket();
            const bool async = false;
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_RCVSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(
                srt_setsockflag(cli, SRTO_SNDSYN, &async, sizeof(async)), 0);
            REQUIRE_EQ(srt_connect_callback(cli, Counter::on_cb, &counter), 0);
            int ev = SRT_EPOLL_OUT | SRT_EPOLL_ERR | SRT_EPOLL_IN;
            if (edge_triggered)
                ev |= SRT_EPOLL_ET;
            REQUIRE_EQ(srt_epoll_add_usock(eid, cli, &ev), 0);
            REQUIRE_EQ(
                srt_connect(cli, reinterpret_cast<const sockaddr*>(&addr),
                    sizeof(addr)),
                0);

            int wakeups = 0;
            const auto first_deadline = std::chrono::steady_clock::now() + 2s;
            while (std::chrono::steady_clock::now() < first_deadline) {
                SRT_EPOLL_EVENT evs[4];
                const int n = srt_epoll_uwait(eid, evs, 4, 25);
                if (n > 0) {
                    ++wakeups;
                    break;
                }
            }
            REQUIRE_EQ(wakeups, 1);
            REQUIRE_EQ(srt_getsockstate(cli), SRTS_BROKEN);
            REQUIRE_EQ(srt_getrejectreason(cli), 1042);

            // Poll 4 more times while retaining the rejected socket.
            for (int poll = 0; poll < 4; ++poll) {
                std::this_thread::sleep_for(15ms);
                SRT_EPOLL_EVENT evs[4];
                const int n = srt_epoll_uwait(eid, evs, 4, 0);
                if (n > 0)
                    ++wakeups;
            }
            if (edge_triggered)
                REQUIRE_EQ(wakeups, 1);
            else
                REQUIRE_EQ(wakeups, 5);
            (void)srt_epoll_remove_usock(eid, cli);
            REQUIRE_EQ(srt_close(cli), 0);
            REQUIRE_EQ(counter.calls.load(), 1U);
        }
        REQUIRE_EQ(srt_epoll_release(eid), 0);
    }

    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(connect_callback_lifecycle_saturated_worker_closes_queued_break)
{
    struct State {
        SRTSOCKET caller = SRT_INVALID_SOCK;
        std::atomic_bool release = false;
        std::atomic_bool close_now = false;
        std::atomic_bool closed = false;
        std::atomic_int result = SRT_ERROR;
        std::atomic_uint calls = 0;
        std::atomic_uint calls_at_close = 0;
    };
    REQUIRE_EQ(srt_startup(), 0);
    const auto listener = srt_create_socket();
    const auto addr = bind_callback_test_socket(listener);
    REQUIRE_EQ(srt_listen(listener, 8), 0);
    auto state = std::make_shared<State>();
    state->caller = srt_create_socket();
    REQUIRE_EQ(srt_connect(state->caller,
                   reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)),
        0);
    const auto peer = srt_accept(listener, nullptr, nullptr);
    REQUIRE(peer != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_connect_callback(
                   state->caller,
                   [](void* opaque, SRTSOCKET, int, const sockaddr*, int) {
                       ++static_cast<State*>(opaque)->calls;
                   },
                   state.get()),
        0);

    const auto executor =
        robotweax::srt::compat::acquire_connect_callback_executor();
    // Registration starts a worker that must reach its idle handoff first.
    REQUIRE(wait_for_callback_test_state([&] {
        const auto snapshot = executor->snapshot();
        return snapshot.idle == snapshot.workers;
    }));
    // Occupy all 64 slots. Only the closing worker can deliver the break
    // before the test releases the other 63 workers.
    bool admitted = true;
    for (unsigned i = 0; i < 63; ++i) {
        if (!executor->submit({[](void* opaque, int) noexcept {
                                   static_cast<State*>(opaque)->release.wait(
                                       false);
                               },
                state, 0})) {
            admitted = false;
            break;
        }
    }
    const bool submitted =
        executor->submit({[](void* opaque, int) noexcept {
                              auto& s = *static_cast<State*>(opaque);
                              s.close_now.wait(false);
                              s.result = srt_close(s.caller);
                              s.calls_at_close = s.calls.load();
                              s.closed = true;
                          },
            state, 0});
    const int peer_close = srt_close(peer);
    const bool broken = wait_for_callback_test_state([&] {
        return srt_getsockstate(state->caller) == SRTS_BROKEN;
    });
    const auto calls_before = state->calls.load();
    state->close_now = true;
    state->close_now.notify_all();
    const bool progressed = submitted && wait_finished(state->closed);
    // Always release the pool before asserting, including on regression.
    state->release = true;
    state->release.notify_all();
    if (!submitted)
        (void)srt_close(state->caller);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
    REQUIRE(admitted && submitted);
    REQUIRE_EQ(peer_close, 0);
    REQUIRE(broken);
    REQUIRE_EQ(calls_before, 0U);
    REQUIRE(progressed);
    REQUIRE_EQ(state->result.load(), 0);
    REQUIRE_EQ(state->calls_at_close.load(), 1U);
    REQUIRE_EQ(state->calls.load(), 1U);
}

TEST(
    connect_callback_lifecycle_after_complete_before_close_and_close_failed_defers_wait)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;

    // Part A (P2-L4): Internal close_failed() (used by group send retiring a
    // failed member on the sending thread) does NOT block on a held committed
    // break callback; it defers socket retirement until the callback finishes.
    {
        REQUIRE_EQ(srt_startup(), 0);
        const auto socket = srt_create_socket();
        const auto record = SocketRegistry::instance().find(socket);
        REQUIRE(record != nullptr);
        const auto channel = std::make_shared<DatagramChannel>();
        const auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = channel,
                .peer = IpEndpoint::loopback(9'102),
                .peer_socket_id = 43,
                .initial_sequence = SequenceNumber {1},
                .flow_window_packets = 64});
        {
            std::lock_guard lock(record->mutex);
            record->state = SRTS_CONNECTED;
            record->peer_endpoint = IpEndpoint::loopback(9'102);
            record->runtime = runtime;
        }
        HeldConnectCallback gate {};
        REQUIRE_EQ(
            srt_connect_callback(socket, HeldConnectCallback::run, &gate), 0);
        runtime->mark_broken(0);
        REQUIRE(wait_finished(gate.entered));

        // close_failed() must return promptly while the callback is still held.
        auto internal_close = std::async(std::launch::async, [&] {
            SocketRegistry::instance().close_failed(socket);
        });
        REQUIRE_EQ(internal_close.wait_for(500ms), std::future_status::ready);
        internal_close.get();
        // Record remains registered until the held callback completes.
        REQUIRE(SocketRegistry::instance().find(socket) == record);
        {
            std::lock_guard lock(record->mutex);
            REQUIRE_EQ(record->state, SRTS_CLOSED);
            REQUIRE(record->callback_retire_deferred);
        }

        // Release the callback and verify explicit srt_close() returns only
        // AFTER after_complete has already retired the socket record.
        auto external_close = std::async(std::launch::async, [&] {
            return srt_close(socket);
        });
        gate.unblock();
        REQUIRE_EQ(external_close.get(), 0);
        REQUIRE(SocketRegistry::instance().find(socket) == nullptr);
        REQUIRE_EQ(srt_cleanup(), 0);
    }
}
