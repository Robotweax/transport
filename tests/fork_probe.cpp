#include "srt/srt.h"

#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "compat/socket_registry.hpp"
#include "compat/socket_readiness.hpp"

#ifdef ROBOTWEAX_SRT_TEST_MBEDTLS_FORK_RNG
#include "robotweax/srt/crypto_provider.hpp"
#include <algorithm>
#include <array>
#endif

#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <csignal>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace {

using namespace std::chrono_literals;

[[nodiscard]] int wait_for_child(
    pid_t child, std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        int status = 0;
        const pid_t result = waitpid(child, &status, WNOHANG);
        if (result == child) {
            if (WIFEXITED(status)) {
                return WEXITSTATUS(status);
            }
            return 128;
        }
        if (result < 0) {
            return 129;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            (void)kill(child, SIGKILL);
            (void)waitpid(child, &status, 0);
            return 130;
        }
        std::this_thread::sleep_for(1ms);
    }
}

#ifdef ROBOTWEAX_SRT_TEST_MBEDTLS_FORK_RNG
[[nodiscard]] bool rng_available()
{
    std::array<std::byte, 32> bytes {};
    return robotweax::srt::default_crypto_provider().random_bytes(bytes)
        == robotweax::srt::Error::none
        && std::ranges::any_of(bytes, [](std::byte value) {
               return value != std::byte {};
           });
}

[[noreturn]] void verify_inherited_rng_is_rejected(
    robotweax::srt::CryptoProvider& provider)
{
    std::array<std::byte, 32> bytes;
    bytes.fill(std::byte {0xA5});
    if (provider.random_bytes(bytes)
        != robotweax::srt::Error::cryptographic_failure) {
        _exit(33);
    }
    if (!std::ranges::all_of(bytes, [](std::byte value) {
            return value == std::byte {};
        })) {
        _exit(34);
    }
    _exit(0);
}
#endif

[[noreturn]] void verify_fresh_child_runtime()
{
#ifdef ROBOTWEAX_SRT_TEST_MBEDTLS_FORK_RNG
    if (!rng_available()) {
        _exit(31);
    }
#endif
    if (srt_startup() != 0) {
        _exit(10);
    }
    const SRTSOCKET socket = srt_create_socket();
    if (socket == SRT_INVALID_SOCK) {
        _exit(11);
    }
    if (srt_close(socket) != 0 || srt_cleanup() != 0) {
        _exit(12);
    }
    std::exit(0);
}

[[nodiscard]] bool rejected_with_fork_error(int result)
{
    return result == SRT_ERROR
        && srt_getlasterror(nullptr) == SRT_EINVOP;
}

[[noreturn]] void verify_inherited_runtime_is_rejected(
    SRTSOCKET inherited_socket, int inherited_poll, bool run_destructors)
{
    if (!rejected_with_fork_error(srt_startup())) {
        _exit(20);
    }
    if (srt_create_socket() != SRT_INVALID_SOCK
        || srt_getlasterror(nullptr) != SRT_EINVOP) {
        _exit(21);
    }
    if (srt_getsockstate(inherited_socket) != SRTS_NONEXIST
        || srt_getlasterror(nullptr) != SRT_EINVOP) {
        _exit(22);
    }
    if (!rejected_with_fork_error(srt_close(inherited_socket))) {
        _exit(23);
    }
    if (!rejected_with_fork_error(
            srt_epoll_release(inherited_poll))) {
        _exit(24);
    }
    if (!rejected_with_fork_error(srt_cleanup())) {
        _exit(25);
    }
    if (srt_getversion() != SRT_VERSION_VALUE) {
        _exit(26);
    }
    UDPSOCKET descriptor = static_cast<UDPSOCKET>(7);
    SRT_SOCKGROUPCONFIG endpoint {};
    if (!rejected_with_fork_error(robotweax_srt_connect_group_acquire(
            inherited_socket, &endpoint, &descriptor, 1))
        || descriptor != static_cast<UDPSOCKET>(7)) {
        _exit(27);
    }
    if (run_destructors) {
        // Deliberately exercise inherited static teardown. exec/_exit remain
        // the supported child path; this is a defensive cleanup regression.
        std::exit(0);
    }
    _exit(0);
}

[[nodiscard]] bool try_activate_listener(SRTSOCKET socket)
{
    constexpr int receive_buffer_bytes = 1'048'576;
    if (srt_setsockflag(socket, SRTO_UDP_RCVBUF,
            &receive_buffer_bytes,
            static_cast<int>(sizeof(receive_buffer_bytes))) != 0) {
        return false;
    }

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = 0;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (srt_bind(socket,
            reinterpret_cast<const sockaddr*>(&address),
            static_cast<int>(sizeof(address))) != 0) {
        return false;
    }
    return srt_listen(socket, 4) == 0;
}

[[nodiscard]] bool parent_listener_still_accepts(SRTSOCKET listener)
{
    sockaddr_in address {};
    int address_size = sizeof(address);
    if (srt_getsockname(
            listener, reinterpret_cast<sockaddr*>(&address), &address_size)
        != 0) {
        return false;
    }
    const SRTSOCKET caller = srt_create_socket();
    if (caller == SRT_INVALID_SOCK) {
        return false;
    }
    constexpr int timeout_milliseconds = 2'000;
    constexpr int receive_buffer_bytes = 1'048'576;
    const bool connected =
        srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout_milliseconds,
            sizeof(timeout_milliseconds))
            == 0
        && srt_setsockflag(caller, SRTO_UDP_RCVBUF, &receive_buffer_bytes,
               sizeof(receive_buffer_bytes))
            == 0
        && srt_connect(
               caller, reinterpret_cast<sockaddr*>(&address), address_size)
            == 0;
    const SRTSOCKET accepted =
        connected ? srt_accept(listener, nullptr, nullptr) : SRT_INVALID_SOCK;
    (void)srt_close(caller);
    (void)srt_close(accepted);
    return connected && accepted != SRT_INVALID_SOCK;
}

[[nodiscard]] bool set_cloexec(int fd) noexcept
{
    const int flags = ::fcntl(fd, F_GETFD, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

[[nodiscard]] bool fd_is_inet_dgram_socket(int fd) noexcept
{
    int type = 0;
    socklen_t length = sizeof(type);
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0
        || type != SOCK_DGRAM) {
        return false;
    }
    sockaddr_storage address {};
    socklen_t address_size = sizeof(address);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &address_size)
        != 0) {
        return true;
    }
    return address.ss_family == AF_INET || address.ss_family == AF_INET6;
}

[[nodiscard]] std::string capture_baseline_open_fds()
{
    std::string list;
    for (int fd = 3; fd < 4096; ++fd) {
        if (::fcntl(fd, F_GETFD, 0) >= 0) {
            if (!list.empty()) {
                list.push_back(',');
            }
            list += std::to_string(fd);
        }
    }
    return list;
}

[[nodiscard]] bool fd_in_csv(int fd, const char* csv) noexcept
{
    if (csv == nullptr || *csv == '\0') {
        return false;
    }
    const char* cursor = csv;
    while (*cursor != '\0') {
        char* end = nullptr;
        const long parsed = std::strtol(cursor, &end, 10);
        if (end == cursor) {
            break;
        }
        if (parsed == fd) {
            return true;
        }
        if (*end == ',') {
            cursor = end + 1;
        } else {
            break;
        }
    }
    return false;
}

[[nodiscard]] int inspect_exec_descriptors(int sentinel_fd, int ready_write_fd,
    int release_read_fd, const char* baseline_fds)
{
    // Confirm the intentional non-CLOEXEC sentinel survived exec so an empty
    // descriptor scan cannot masquerade as a pass.
    if (sentinel_fd < 3 || ::fcntl(sentinel_fd, F_GETFD, 0) < 0) {
        return 71;
    }

    auto check_fd = [&](int fd) -> bool {
        if (fd <= 2 || fd == sentinel_fd || fd == ready_write_fd
            || fd == release_read_fd || fd_in_csv(fd, baseline_fds)) {
            return true;
        }
        if (!fd_is_inet_dgram_socket(fd)) {
            return true;
        }
        std::fprintf(
            stderr, "exec child observed inherited inet dgram fd=%d\n", fd);
        return false;
    };

#if defined(__APPLE__)
    constexpr const char* fd_dir_path = "/dev/fd";
#else
    constexpr const char* fd_dir_path = "/proc/self/fd";
#endif
    bool scanned_directory = false;
    if (DIR* directory = ::opendir(fd_dir_path); directory != nullptr) {
        const int dir_fd = ::dirfd(directory);
        for (;;) {
            dirent* entry = ::readdir(directory);
            if (entry == nullptr) {
                break;
            }
            if (entry->d_name[0] == '.') {
                continue;
            }
            char* end = nullptr;
            const long parsed = std::strtol(entry->d_name, &end, 10);
            if (end == nullptr || *end != '\0' || parsed < 0
                || parsed > 1'048'576) {
                continue;
            }
            const int fd = static_cast<int>(parsed);
            if (fd == dir_fd) {
                continue;
            }
            scanned_directory = true;
            if (!check_fd(fd)) {
                (void)::closedir(directory);
                return 72;
            }
        }
        (void)::closedir(directory);
    }
    if (!scanned_directory) {
        for (int fd = 3; fd < 4096; ++fd) {
            if (::fcntl(fd, F_GETFD, 0) < 0) {
                continue;
            }
            if (!check_fd(fd)) {
                return 73;
            }
        }
    }

    if (ready_write_fd >= 0 && release_read_fd >= 0) {
        const char ready = 'R';
        if (::write(ready_write_fd, &ready, 1) != 1) {
            return 74;
        }
        char done = '\0';
        for (;;) {
            const ssize_t read_result = ::read(release_read_fd, &done, 1);
            if (read_result < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
    }
    return 0;
}

[[nodiscard]] bool verify_exec_descriptor_isolation(
    const char* executable_path, const std::string& baseline_fds)
{
    int sentinel_pipe[2] {-1, -1};
    if (::pipe(sentinel_pipe) != 0) {
        return false;
    }
    if (!set_cloexec(sentinel_pipe[1])) {
        (void)::close(sentinel_pipe[0]);
        (void)::close(sentinel_pipe[1]);
        return false;
    }

    char sentinel_arg[32];
    std::snprintf(sentinel_arg, sizeof(sentinel_arg), "%d", sentinel_pipe[0]);
    std::string baseline_arg = baseline_fds;

    // 1. Immediate exec checks via both fork+execv and posix_spawn.
    for (int mode = 0; mode < 2; ++mode) {
        char flag[] = "--inspect-fds";
        char none[] = "-1";
        char* argv_exec[] = {
            const_cast<char*>(executable_path),
            flag,
            sentinel_arg,
            none,
            none,
            baseline_arg.data(),
            nullptr,
        };
        pid_t child = -1;
        if (mode == 0) {
            child = ::fork();
            if (child == 0) {
                ::execv(executable_path, argv_exec);
                _exit(79);
            }
        } else {
            if (::posix_spawn(&child, executable_path, nullptr, nullptr,
                    argv_exec, environ)
                != 0) {
                child = -1;
            }
        }
        const int status = child < 0 ? 131 : wait_for_child(child, 5s);
        if (status != 0) {
            std::fprintf(
                stderr, "exec scan mode=%d failed status=%d\n", mode, status);
            (void)::close(sentinel_pipe[0]);
            (void)::close(sentinel_pipe[1]);
            return false;
        }
    }

    // 2. Exclusive port rebind while an exec'd child remains alive.
    for (int mode = 0; mode < 2; ++mode) {
        const SRTSOCKET listener = srt_create_socket();
        if (listener == SRT_INVALID_SOCK || !try_activate_listener(listener)) {
            if (listener != SRT_INVALID_SOCK) {
                (void)srt_close(listener);
            }
            (void)::close(sentinel_pipe[0]);
            (void)::close(sentinel_pipe[1]);
            return false;
        }
        sockaddr_in bound {};
        int bound_size = sizeof(bound);
        if (srt_getsockname(
                listener, reinterpret_cast<sockaddr*>(&bound), &bound_size)
                != 0
            || ntohs(bound.sin_port) == 0) {
            (void)srt_close(listener);
            (void)::close(sentinel_pipe[0]);
            (void)::close(sentinel_pipe[1]);
            return false;
        }

        // Confirm an exclusive bind fails while the parent owns the port.
        const int busy_probe = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (busy_probe < 0
            || ::bind(busy_probe, reinterpret_cast<const sockaddr*>(&bound),
                   static_cast<socklen_t>(bound_size))
                == 0) {
            if (busy_probe >= 0) {
                (void)::close(busy_probe);
            }
            (void)srt_close(listener);
            (void)::close(sentinel_pipe[0]);
            (void)::close(sentinel_pipe[1]);
            return false;
        }
        (void)::close(busy_probe);

        int ready_pipe[2] {-1, -1};
        int release_pipe[2] {-1, -1};
        if (::pipe(ready_pipe) != 0 || ::pipe(release_pipe) != 0
            || !set_cloexec(ready_pipe[0]) || !set_cloexec(release_pipe[1])) {
            for (int fd : {ready_pipe[0], ready_pipe[1], release_pipe[0],
                     release_pipe[1]}) {
                if (fd >= 0) {
                    (void)::close(fd);
                }
            }
            (void)srt_close(listener);
            (void)::close(sentinel_pipe[0]);
            (void)::close(sentinel_pipe[1]);
            return false;
        }

        char ready_arg[32];
        char release_arg[32];
        std::snprintf(ready_arg, sizeof(ready_arg), "%d", ready_pipe[1]);
        std::snprintf(release_arg, sizeof(release_arg), "%d", release_pipe[0]);
        char flag[] = "--inspect-fds";
        char* argv_exec[] = {
            const_cast<char*>(executable_path),
            flag,
            sentinel_arg,
            ready_arg,
            release_arg,
            baseline_arg.data(),
            nullptr,
        };
        pid_t child = -1;
        if (mode == 0) {
            child = ::fork();
            if (child == 0) {
                ::execv(executable_path, argv_exec);
                _exit(79);
            }
        } else {
            if (::posix_spawn(&child, executable_path, nullptr, nullptr,
                    argv_exec, environ)
                != 0) {
                child = -1;
            }
        }
        (void)::close(ready_pipe[1]);
        (void)::close(release_pipe[0]);

        char marker = '\0';
        bool child_ready = false;
        if (child > 0) {
            for (;;) {
                const ssize_t n = ::read(ready_pipe[0], &marker, 1);
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                child_ready = (n == 1 && marker == 'R');
                break;
            }
        }
        (void)::close(ready_pipe[0]);

        // Close parent listener while the exec'd child is still alive, then
        // verify the exact port is immediately free for exclusive rebind.
        const bool closed = srt_close(listener) == 0;
        bool rebound = false;
        if (child_ready && closed) {
            const auto rebind_deadline =
                std::chrono::steady_clock::now() + 500ms;
            for (;;) {
                const int rebind_probe =
                    ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (rebind_probe >= 0) {
                    rebound = ::bind(rebind_probe,
                                  reinterpret_cast<const sockaddr*>(&bound),
                                  static_cast<socklen_t>(bound_size))
                        == 0;
                    (void)::close(rebind_probe);
                }
                if (rebound
                    || std::chrono::steady_clock::now() >= rebind_deadline) {
                    break;
                }
                std::this_thread::sleep_for(1ms);
            }
        }

        const char done = 'D';
        (void)::write(release_pipe[1], &done, 1);
        (void)::close(release_pipe[1]);
        const int status = child > 0 ? wait_for_child(child, 5s) : 131;
        if (!child_ready || !closed || !rebound || status != 0) {
            std::fprintf(stderr,
                "exec rebind mode=%d failed ready=%d closed=%d rebound=%d "
                "status=%d\n",
                mode, int(child_ready), int(closed), int(rebound), status);
            (void)::close(sentinel_pipe[0]);
            (void)::close(sentinel_pipe[1]);
            return false;
        }
    }

    (void)::close(sentinel_pipe[0]);
    (void)::close(sentinel_pipe[1]);
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc >= 6 && std::strcmp(argv[1], "--inspect-fds") == 0) {
        return inspect_exec_descriptors(std::atoi(argv[2]), std::atoi(argv[3]),
            std::atoi(argv[4]), argv[5]);
    }
    const std::string baseline_fds = capture_baseline_open_fds();
    const pid_t fresh_child = fork();
    if (fresh_child < 0) {
        std::fprintf(stderr, "fork before runtime initialization failed\n");
        return 1;
    }
    if (fresh_child == 0) {
        verify_fresh_child_runtime();
    }
    const int fresh_result = wait_for_child(fresh_child, 5s);
    if (fresh_result != 0) {
        std::fprintf(stderr,
            "fresh child runtime failed with status %d\n",
            fresh_result);
        return 2;
    }

#ifdef ROBOTWEAX_SRT_TEST_MBEDTLS_FORK_RNG
    // Test the provider before C API runtime ownership can reject the child.
    auto& provider = robotweax::srt::default_crypto_provider();
    if (!rng_available()) {
        std::fprintf(stderr, "parent RNG seeding failed\n");
        return 32;
    }
    const pid_t rng_child = fork();
    if (rng_child < 0) {
        std::fprintf(stderr, "fork after RNG seeding failed\n");
        return 35;
    }
    if (rng_child == 0) {
        verify_inherited_rng_is_rejected(provider);
    }
    const int rng_result = wait_for_child(rng_child, 5s);
    if (rng_result != 0 || !rng_available()) {
        std::fprintf(stderr,
            "Mbed TLS fork RNG check failed with child status %d\n",
            rng_result);
        return 36;
    }
#endif

    if (srt_startup() != 0) {
        std::fprintf(stderr, "parent startup failed\n");
        return 3;
    }
    const SRTSOCKET socket = srt_create_socket();
    if (socket == SRT_INVALID_SOCK) {
        std::fprintf(stderr, "parent socket creation failed\n");
        return 4;
    }
    const auto scheduler = robotweax::srt::compat::acquire_runtime_scheduler();
    if (scheduler == nullptr || !scheduler->snapshot().accepting) {
        std::fprintf(stderr, "parent scheduler startup failed\n");
        return 12;
    }
    const auto work_executor =
        robotweax::srt::compat::acquire_runtime_work_executor();
    if (work_executor == nullptr || !work_executor->snapshot().accepting) {
        std::fprintf(stderr, "parent work executor startup failed\n");
        return 14;
    }
    if (!try_activate_listener(socket)) {
        std::fprintf(stderr, "parent listener activation failed\n");
        return 16;
    }
    const auto watcher = scheduler->acquire_socket_readiness();
    const auto arm_deadline = std::chrono::steady_clock::now() + 2s;
    while (watcher != nullptr && watcher->snapshot().armed == 0U
        && std::chrono::steady_clock::now() < arm_deadline) {
        std::this_thread::sleep_for(1ms);
    }
    if (watcher == nullptr || watcher->snapshot().armed == 0U) {
        std::fprintf(stderr, "parent listener readiness was not armed\n");
        return 17;
    }

    const int poll = srt_epoll_create();
    if (poll < 0) {
        std::fprintf(stderr, "parent epoll creation failed\n");
        return 5;
    }
    const int events = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    if (srt_epoll_add_usock(poll, socket, &events) != 0) {
        std::fprintf(stderr, "parent epoll subscription failed\n");
        return 6;
    }

    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    if (record == nullptr) {
        std::fprintf(stderr, "parent socket record is unavailable\n");
        return 7;
    }
    std::atomic_bool record_lock_held = false;
    std::atomic_bool release_record_lock = false;
    std::thread lock_holder([&] {
        std::lock_guard lock(record->mutex);
        record_lock_held.store(true, std::memory_order_release);
        while (!release_record_lock.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    });
    while (!record_lock_held.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    int inherited_result = 0;
    for (const bool run_destructors : {false, true}) {
        const pid_t inherited_child = fork();
        if (inherited_child == 0) {
            verify_inherited_runtime_is_rejected(socket, poll, run_destructors);
        }
        inherited_result =
            inherited_child < 0 ? 131 : wait_for_child(inherited_child, 5s);
        if (inherited_result != 0) {
            break;
        }
    }
    release_record_lock.store(true, std::memory_order_release);
    lock_holder.join();
    if (inherited_result != 0) {
        std::fprintf(stderr,
            "inherited child runtime failed with status %d\n",
            inherited_result);
        return 8;
    }
    // A LISTENING status alone cannot detect EPOLL_CTL_DEL on the parent's
    // inherited queue. Require real UDP handshake delivery after child exit.
    if (!parent_listener_still_accepts(socket)) {
        std::fprintf(
            stderr, "parent listener stopped receiving after child exit\n");
        return 18;
    }
    if (!verify_exec_descriptor_isolation(argv[0], baseline_fds)) {
        std::fprintf(stderr,
            "exec child inherited a transport descriptor or retained port\n");
        return 19;
    }

    const SRT_SOCKSTATUS parent_state = srt_getsockstate(socket);
    if (parent_state != SRTS_INIT
        && parent_state != SRTS_LISTENING) {
        std::fprintf(stderr,
            "parent socket state changed after fork: %d\n",
            static_cast<int>(parent_state));
        return 9;
    }
    const SRTSOCKET replacement = srt_create_socket();
    if (replacement == SRT_INVALID_SOCK
        || replacement == socket
        || srt_close(replacement) != 0) {
        std::fprintf(stderr,
            "parent runtime was not reusable after fork\n");
        return 10;
    }
    if (srt_epoll_release(poll) != 0
        || srt_close(socket) != 0
        || srt_cleanup() != 0) {
        std::fprintf(stderr, "parent cleanup after fork failed\n");
        return 11;
    }
    if (scheduler->snapshot().accepting) {
        std::fprintf(stderr, "parent scheduler survived final cleanup\n");
        return 13;
    }
    if (work_executor->snapshot().accepting) {
        std::fprintf(stderr, "parent work executor survived final cleanup\n");
        return 15;
    }
    return 0;
}
