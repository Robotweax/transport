// Simultaneous Live/Message sessions sharing one transport scheduler.
// Each TS message has one marked video packet, even when compacted.
#include <srt/srt.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstring>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/resource.h>
#endif

namespace {
using Clock = std::chrono::steady_clock;
using Packet = std::array<unsigned char, 188>;
using Message = std::array<Packet, 7>;
constexpr int bytes = sizeof(Message);
constexpr int bytes_per_ms = 12500; // 100 Mbit/s

int check(int result)
{
    if (result == SRT_ERROR)
        throw std::runtime_error(srt_getlasterror_str());
    return result;
}

double process_seconds()
{
#ifdef _WIN32
    FILETIME created, exited, kernel, user;
    if (!GetProcessTimes(
            GetCurrentProcess(), &created, &exited, &kernel, &user))
        throw std::runtime_error("GetProcessTimes failed");
    auto ticks = [](FILETIME t) {
        return (uint64_t(t.dwHighDateTime) << 32) + t.dwLowDateTime;
    };
    return static_cast<double>(ticks(kernel) + ticks(user)) * 1e-7;
#else
    rusage t {};
    if (getrusage(RUSAGE_SELF, &t))
        throw std::runtime_error("getrusage failed");
    return t.ru_utime.tv_sec + t.ru_stime.tv_sec
        + (t.ru_utime.tv_usec + t.ru_stime.tv_usec) * 1e-6;
#endif
}

Packet packet(std::string_view hex)
{
    Packet p;
    p.fill(0xff);
    for (auto& b : p) {
        if (hex.empty())
            break;
        if (std::from_chars(hex.data(), hex.data() + 2, b, 16).ec
            != std::errc {})
            throw std::runtime_error("invalid fixture");
        hex.remove_prefix(2);
    }
    return p;
}

const auto pat = packet("474000100000b0110001c100000065f0000066f0010feecf44");
const auto selected = packet("474000100000b00d0001c100000065f00060ed078e");
const auto pmt =
    packet("475000100002b0170065c10000e150f00002e100f00003e101f0003f0ca5c3");
const auto other =
    packet("475001100002b0170066c10000e102f00002e102f00003e103f000bd786990");
const auto stuffing = packet("471fff10");

Message fixture(int stream, int i, bool expected, bool pid)
{
    Message m;
    m.fill(stuffing);
    if (i % 500 == 0 && !(expected && pid)) {
        m[0] = expected ? selected : pat;
        m[1] = pmt;
        if (!expected)
            m[2] = other;
        for (int j = 0; j < 3; ++j)
            if (m[j] != stuffing)
                m[j][3] |= (i / 500) & 15;
    }
    m[3][1] = 1;
    m[3][2] = 0;
    m[3][3] |= i & 15;
    m[3][4] = static_cast<unsigned char>(stream);
    std::memcpy(m[3].data() + 5, &i, sizeof(i));
    if (i % 2 == 0 && !(expected && pid)) {
        m[4][1] = 1;
        m[4][2] = 1;
        m[4][3] |= (i / 2) & 15;
    }
    if (!expected) {
        m[5][1] = 1;
        m[5][2] = 2;
        m[5][3] |= i & 15;
    }
    return m;
}

struct Flow {
    int id;
    bool pid, cbr;
    SRTSOCKET sender, receiver;
    std::vector<double> lag;
    std::vector<int> numbers;
    uint64_t delivered = 0;
    double duration = 0;

    Flow(int index, int count)
        : id(index)
        , pid(index % 4 == 1)
        , cbr(index % 4 == 2)
        , lag(count)
        , numbers(count)
    {
        const auto listener = check(srt_create_socket());
        sender = check(srt_create_socket());
        const int timeout = 5000, latency = 120;
        const int64_t bandwidth = 50000000;
        for (auto s : {listener, sender}) {
            check(srt_setsockflag(s, SRTO_LATENCY, &latency, sizeof(latency)));
            check(
                srt_setsockflag(s, SRTO_MAXBW, &bandwidth, sizeof(bandwidth)));
            check(srt_setsockflag(s, SRTO_SNDTIMEO, &timeout, sizeof(timeout)));
            check(srt_setsockflag(s, SRTO_RCVTIMEO, &timeout, sizeof(timeout)));
        }
        const std::string mode = pid ? "pid,keep:256"
            : cbr                    ? "pid,service:101,mode:cbr"
                                     : "pid,service:101";
        check(srt_setsockflag(sender, SRTO_PACKETFILTER, mode.data(),
            static_cast<int>(mode.size())));
        sockaddr_in a {};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* addr = reinterpret_cast<sockaddr*>(&a);
        int size = sizeof(a);
        check(srt_bind(listener, addr, size));
        check(srt_listen(listener, 1));
        check(srt_getsockname(listener, addr, &size));
        check(srt_connect(sender, addr, size));
        receiver = check(srt_accept(listener, nullptr, nullptr));
        check(srt_close(listener));
    }

    void send(Clock::time_point start)
    {
        for (int i = 0; i < static_cast<int>(numbers.size()); ++i) {
            auto due = start
                + std::chrono::milliseconds(int64_t(i) * bytes / bytes_per_ms);
            if (Clock::now() < due)
                std::this_thread::sleep_until(due);
            auto m = fixture(id, i, false, pid);
            const auto time = Clock::now();
            std::memcpy(m[3].data() + 16, &time, sizeof(time));
            auto ctrl = srt_msgctrl_default;
            if (check(srt_sendmsg2(
                    sender, reinterpret_cast<char*>(&m), bytes, &ctrl))
                    != bytes
                || ctrl.msgno == SRT_MSGNO_NONE)
                throw std::runtime_error("unexpected send result");
            numbers[i] = ctrl.msgno;
        }
        duration = std::chrono::duration<double>(Clock::now() - start).count();
    }

    std::vector<int> receive()
    {
        std::vector<int> received(lag.size());
        for (int i = 0; i < static_cast<int>(lag.size()); ++i) {
            Message m {};
            auto ctrl = srt_msgctrl_default;
            const int n = check(srt_recvmsg2(
                receiver, reinterpret_cast<char*>(&m), bytes, &ctrl));
            const auto now = Clock::now();
            received[i] = ctrl.msgno;
            auto expected = fixture(id, i, true, pid);
            const auto end = cbr
                ? expected.end()
                : std::remove(expected.begin(), expected.end(), stuffing);
            const auto video = cbr ? 3 : (!pid && i % 500 == 0 ? 2 : 0);
            Clock::time_point time;
            std::memcpy(&time, m[video].data() + 16, sizeof(time));
            std::memcpy(expected[video].data() + 16, &time, sizeof(time));
            if (n != (end - expected.begin()) * 188
                || !std::equal(expected.begin(), end, m.begin()))
                throw std::runtime_error("payload mismatch on stream "
                    + std::to_string(id) + " message " + std::to_string(i));
            lag[i] =
                std::chrono::duration<double, std::milli>(now - time).count();
            delivered += n;
        }
        return received;
    }

    void report()
    {
        const auto input = numbers.size() * uint64_t(bytes);
        if (!pid) {
            ROBOTWEAX_SRT_SERVICE_STATS stats {};
            int size = sizeof(stats);
            check(srt_getsockflag(
                sender, SRTO_ROBOTWEAX_SERVICE_STATS, &stats, &size));
            if (stats.input_bytes != input || stats.output_bytes != delivered)
                throw std::runtime_error("service counter mismatch");
        }
        SRT_TRACEBSTATS tx {}, rx {};
        check(srt_bstats(sender, &tx, 0));
        check(srt_bstats(receiver, &rx, 0));
        std::sort(lag.begin(), lag.end());
        std::cout << id << ','
                  << (pid ? "pid"
                             : cbr ? "cbr"
                                   : "service")
                  << ',' << numbers.size() << ',' << input * 8e-6 / duration
                  << ',' << delivered * 8e-6 / duration << ','
                  << lag[lag.size() / 2] << ',' << lag[lag.size() * 99 / 100]
                  << ',' << lag.back() << ',' << tx.pktRetransTotal << ','
                  << tx.pktSndDropTotal << ',' << rx.pktRcvDropTotal << '\n';
        if (tx.pktSndDropTotal || rx.pktRcvDropTotal
            || input * 8e-6 / duration < 99)
            throw std::runtime_error("drop or input below 99 Mbps");
        check(srt_close(sender));
        check(srt_close(receiver));
    }
};
} // namespace

int main(int argc, char** argv)
try {
    if (argc != 3)
        throw std::runtime_error("usage: multistream streams seconds");
    const int streams = std::stoi(argv[1]), seconds = std::stoi(argv[2]);
    if (streams < 1 || streams > 16 || seconds < 1 || seconds > 600)
        throw std::runtime_error("expected 1-16 streams for 1-600 seconds");
    check(srt_startup());
    std::vector<Flow> flows;
    for (int i = 0; i < streams; ++i)
        flows.emplace_back(
            i, static_cast<int>(int64_t(seconds) * 12500000 / bytes));
    std::vector<std::future<std::vector<int>>> readers;
    std::vector<std::future<void>> writers;
    for (auto& f : flows)
        readers.push_back(std::async(std::launch::async, &Flow::receive, &f));
    const auto start = Clock::now() + std::chrono::milliseconds(200);
    const double cpu = process_seconds();
    for (auto& f : flows)
        writers.push_back(
            std::async(std::launch::async, &Flow::send, &f, start));
    for (auto& w : writers)
        w.get();
    for (int i = 0; i < streams; ++i)
        if (readers[i].get() != flows[i].numbers)
            throw std::runtime_error("message numbering mismatch");
    const auto wall =
        std::chrono::duration<double>(Clock::now() - start).count();
    std::cerr << "combined_cpu_pct=" << 100 * (process_seconds() - cpu) / wall
              << " wall_seconds=" << wall << '\n';
    std::cout << "stream,mode,messages,input_mbps,output_mbps,p50_ms,p99_ms,"
                 "max_ms,retransmits,send_drops,receive_drops\n";
    for (auto& f : flows)
        f.report();
    check(srt_cleanup());
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
