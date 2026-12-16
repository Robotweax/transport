// One fresh process per trial. Input is replayed at the requested TS bitrate.
// Use a single pass (seconds=0) for receiver captures to avoid splicing PSI.
#include <srt/srt.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <sys/resource.h>

namespace {
using Clock = std::chrono::steady_clock;
constexpr std::size_t message = 7 * 188;

int check(int result)
{
    if (result == SRT_ERROR) {
        throw std::runtime_error(srt_getlasterror_str());
    }
    return result;
}

double cpu_seconds()
{
    rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage)) {
        throw std::runtime_error("getrusage failed");
    }
    return usage.ru_stime.tv_sec + usage.ru_utime.tv_sec
        + (usage.ru_stime.tv_usec + usage.ru_utime.tv_usec) * 1e-6;
}

struct Sample {
    Clock::time_point time;
    int number;
    int bytes;
};

double micros(Clock::duration d)
{
    return std::chrono::duration<double, std::micro>(d).count();
}

void run(const char* path, int rate, int seconds, const std::string& mode,
    const char* capture)
{
    std::ifstream source(path, std::ios::binary | std::ios::ate);
    const auto length = source.tellg();
    if (length <= 0 || length % 188 || rate <= 0 || seconds < 0
        || (capture && seconds)) {
        throw std::runtime_error(
            "invalid input, rate, duration or capture mode");
    }
    std::vector<char> input(static_cast<std::size_t>(length));
    if (!source.seekg(0).read(input.data(), length)) {
        throw std::runtime_error("input read failed");
    }
    std::ofstream output;
    if (capture) {
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output.open(capture, std::ios::binary);
    }
    check(srt_startup());
    const auto listener = check(srt_create_socket());
    const auto sender = check(srt_create_socket());
    const int timeout = 3000;
    const int latency = 120;
    const int64_t bandwidth = 50000000;
    for (auto s : {listener, sender}) {
        check(srt_setsockflag(s, SRTO_LATENCY, &latency, sizeof(latency)));
        check(srt_setsockflag(s, SRTO_MAXBW, &bandwidth, sizeof(bandwidth)));
        check(srt_setsockflag(s, SRTO_SNDTIMEO, &timeout, sizeof(timeout)));
        check(srt_setsockflag(s, SRTO_RCVTIMEO, &timeout, sizeof(timeout)));
    }
    if (mode != "off") {
        check(srt_setsockflag(sender, SRTO_PACKETFILTER, mode.data(),
            static_cast<int>(mode.size())));
    }
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(addr);
    auto* address = reinterpret_cast<sockaddr*>(&addr);
    check(srt_bind(listener, address, size));
    check(srt_listen(listener, 1));
    check(srt_getsockname(listener, address, &size));
    check(srt_connect(sender, address, size));
    const auto receiver = check(srt_accept(listener, nullptr, nullptr));

    const auto target = seconds
        ? static_cast<std::size_t>(seconds) * rate * 125000 / 188 * 188
        : input.size();
    const auto capacity = target / message + target / input.size() + 2;
    std::vector<Sample> sent(capacity), received(capacity);
    std::vector<double> calls(capacity), delays(capacity);
    std::atomic<std::size_t> expected {capacity};
    std::size_t count = 0, delivered = 0, attempts = 0;
    std::exception_ptr failure;
    const auto cpu_start = cpu_seconds();
    std::jthread reader([&] {
        try {
            std::array<char, 1500> buffer {};
            while (delivered < expected.load()) {
                auto ctrl = srt_msgctrl_default;
                const auto n = check(srt_recvmsg2(
                    receiver, buffer.data(), buffer.size(), &ctrl));
                received.at(delivered++) = {Clock::now(), ctrl.msgno, n};
                if (capture) {
                    output.write(buffer.data(), n);
                }
            }
        } catch (...) {
            failure = std::current_exception();
        }
    });
    const auto start = Clock::now();
    for (std::size_t pos = 0; pos < target;) {
        const auto offset = pos % input.size();
        const int n = static_cast<int>(
            std::min({message, input.size() - offset, target - pos}));
        // Batch deadlines to 1 ms to avoid a spin loop at high rates.
        const auto due =
            start + std::chrono::milliseconds(pos * 8 / (rate * 1000ULL));
        if (Clock::now() < due) {
            std::this_thread::sleep_until(due);
        }
        auto ctrl = srt_msgctrl_default;
        const auto before = Clock::now();
        if (check(srt_sendmsg2(sender, input.data() + offset, n, &ctrl)) != n) {
            throw std::runtime_error("short send");
        }
        calls.at(attempts++) = micros(Clock::now() - before);
        if (ctrl.msgno != SRT_MSGNO_NONE) {
            sent.at(count++) = {before, ctrl.msgno, n};
        }
        pos += n;
    }
    const double duration = micros(Clock::now() - start) / 1e6;
    expected.store(count);
    reader.join();
    const double cpu = cpu_seconds() - cpu_start;
    const double wall = micros(Clock::now() - start) / 1e6;
    if (failure) {
        std::rethrow_exception(failure);
    }
    if (!count || delivered != count) {
        throw std::runtime_error("delivery count mismatch");
    }
    std::size_t bytes = 0;
    for (std::size_t i = 0; i < count; ++i) {
        if (sent[i].number != received[i].number) {
            throw std::runtime_error("missing or reordered SRT message");
        }
        delays[i] = micros(received[i].time - sent[i].time);
        bytes += received[i].bytes;
    }
    if (mode.starts_with("pid,service:")) {
        ROBOTWEAX_SRT_SERVICE_STATS stats {};
        int len = sizeof(stats);
        check(srt_getsockflag(
            sender, SRTO_ROBOTWEAX_SERVICE_STATS, &stats, &len));
        if (stats.input_bytes != target || stats.output_bytes != bytes) {
            throw std::runtime_error("service counters disagree with delivery");
        }
    } else if (mode == "off" && bytes != target) {
        throw std::runtime_error("unfiltered byte count mismatch");
    }
    rusage usage {};
    getrusage(RUSAGE_SELF, &usage);
#ifdef __APPLE__
    const double peak_mib = usage.ru_maxrss / 1048576.0;
#else
    const double peak_mib = usage.ru_maxrss / 1024.0;
#endif
    std::sort(calls.begin(), calls.begin() + attempts);
    std::sort(delays.begin(), delays.begin() + count);
    std::cout << rate << ",\"" << mode << "\"," << target << ',' << bytes << ','
              << target * 8e-6 / duration << ',' << 100.0 * cpu / wall << ','
              << peak_mib << ',' << calls[attempts / 2] << ','
              << calls[attempts * 99 / 100] << ',' << delays[count / 2] / 1000
              << ',' << delays[count * 99 / 100] / 1000 << ','
              << 100.0 * (1.0 - static_cast<double>(bytes) / target) << '\n';
    for (auto s : {sender, receiver, listener}) {
        check(srt_close(s));
    }
    check(srt_cleanup());
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 5 && argc != 6) {
        std::cerr << "usage: benchmark input.ts Mbps seconds off|filter "
                     "[capture.ts]\n";
        return 2;
    }
    try {
        run(argv[1], std::stoi(argv[2]), std::stoi(argv[3]), argv[4],
            argc == 6 ? argv[5] : nullptr);
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
