// SPDX-License-Identifier: MIT
// Verifies that an established Live SRT connection (plus blocking epoll/send/
// recv waits) stays healthy under a +25 h wall-clock shift with monotonic time
// unfaked (equivalent to libfaketime +25h with FAKETIME_DONT_FAKE_MONOTONIC=1).

#include <srt/srt.h>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

namespace {

int fail(const char* message)
{
    std::fprintf(stderr, "wall_clock_jump test failed: %s (srt=%s)\n", message,
        srt_getlasterror_str());
    return 1;
}

} // namespace

int main()
{
    using ProbeFn = int (*)();
    const auto probe = reinterpret_cast<ProbeFn>(
        dlsym(RTLD_DEFAULT, "robotweax_wall_clock_offset_active"));
    if (probe == nullptr || probe() == 0) {
        std::fprintf(stderr,
            "wall_clock_jump test requires LD_PRELOAD of "
            "robotweax_srt_wall_clock_jump_preload\n");
        return 1;
    }

    if (srt_startup() != 0) {
        return fail("srt_startup");
    }

    SRTSOCKET listener = srt_create_socket();
    SRTSOCKET caller = srt_create_socket();
    if (listener == SRT_INVALID_SOCK || caller == SRT_INVALID_SOCK) {
        return fail("srt_create_socket");
    }

    const int yes = 1;
    const int latency_ms = 60;
    const int idle_timeout_ms = 1200;
    const int io_timeout_ms = 500;
    for (SRTSOCKET s : {listener, caller}) {
        if (srt_setsockflag(s, SRTO_RCVSYN, &yes, sizeof(yes)) != 0
            || srt_setsockflag(s, SRTO_SNDSYN, &yes, sizeof(yes)) != 0
            || srt_setsockflag(s, SRTO_LATENCY, &latency_ms, sizeof(latency_ms))
                != 0
            || srt_setsockflag(s, SRTO_PEERIDLETIMEO, &idle_timeout_ms,
                   sizeof(idle_timeout_ms))
                != 0
            || srt_setsockflag(
                   s, SRTO_RCVTIMEO, &io_timeout_ms, sizeof(io_timeout_ms))
                != 0
            || srt_setsockflag(
                   s, SRTO_SNDTIMEO, &io_timeout_ms, sizeof(io_timeout_ms))
                != 0) {
            return fail("srt_setsockflag");
        }
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (srt_bind(
            listener, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr))
        != 0) {
        return fail("srt_bind");
    }
    int addr_len = static_cast<int>(sizeof(addr));
    if (srt_getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &addr_len)
        != 0) {
        return fail("srt_getsockname");
    }
    if (srt_listen(listener, 4) != 0) {
        return fail("srt_listen");
    }

    SRTSOCKET accepted = SRT_INVALID_SOCK;
    std::atomic<bool> accept_ok {false};
    std::thread acceptor([&] {
        sockaddr_in peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted =
            srt_accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        accept_ok.store(
            accepted != SRT_INVALID_SOCK, std::memory_order_release);
    });

    if (srt_connect(
            caller, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr))
        != 0) {
        acceptor.join();
        return fail("srt_connect");
    }
    acceptor.join();
    if (!accept_ok.load(std::memory_order_acquire)) {
        return fail("srt_accept");
    }

    // Verify srt_epoll_wait timeout uses monotonic time (does not sleep 25h).
    const int epoll_id = srt_epoll_create();
    if (epoll_id < 0) {
        return fail("srt_epoll_create");
    }
    const int read_ev = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    if (srt_epoll_add_usock(epoll_id, accepted, &read_ev) != 0) {
        return fail("srt_epoll_add_usock");
    }
    SRT_EPOLL_EVENT ready_events[2] {};
    const auto epoll_start = std::chrono::steady_clock::now();
    const int epoll_rc = srt_epoll_uwait(epoll_id, ready_events, 2, 40);
    const auto epoll_elapsed = std::chrono::steady_clock::now() - epoll_start;
    if (epoll_rc != 0 || epoll_elapsed >= std::chrono::seconds {2}) {
        return fail("srt_epoll_uwait stalled or unexpected event");
    }
    (void)srt_epoll_release(epoll_id);

    // Exchange packets continuously for > 2.2 s (well past 1.2 s PEERIDLETIMEO)
    // to prove RuntimeScheduler ACK/NAK/keepalive/TSBPD timers keep firing.
    constexpr int total_messages = 45;
    constexpr int interval_ms = 50;
    char payload[64] {};
    char received[SRT_LIVE_MAX_PLSIZE] {};
    for (int i = 0; i < total_messages; ++i) {
        std::snprintf(payload, sizeof(payload), "wall-clock-msg-%03d", i);
        const int sent = srt_sendmsg2(
            caller, payload, static_cast<int>(sizeof(payload)), nullptr);
        if (sent != static_cast<int>(sizeof(payload))) {
            return fail("srt_sendmsg2");
        }
        const int got = srt_recvmsg2(
            accepted, received, static_cast<int>(sizeof(received)), nullptr);
        if (got != static_cast<int>(sizeof(payload))
            || std::memcmp(payload, received, sizeof(payload)) != 0) {
            return fail("srt_recvmsg2");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {interval_ms});
    }

    if (srt_getsockstate(caller) != SRTS_CONNECTED
        || srt_getsockstate(accepted) != SRTS_CONNECTED) {
        return fail("connection broke under +25h wall-clock offset");
    }

    (void)srt_close(caller);
    (void)srt_close(accepted);
    (void)srt_close(listener);
    (void)srt_cleanup();
    return 0;
}
