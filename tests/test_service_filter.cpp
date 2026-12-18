#include "test.hpp"

#include "compat/service_filter.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "srt.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace robotweax::srt;
using compat::ServiceFilter;

namespace {
using TsPacket = std::array<std::uint8_t, 188>;

// Known MPEG-TS packets including independently calculated CRC-32/MPEG-2.
TsPacket packet(std::string_view hex)
{
    TsPacket result;
    result.fill(0xff);
    std::size_t n = 0;
    while (!hex.empty()) {
        REQUIRE(hex.size() >= 2 && n < result.size());
        REQUIRE(std::from_chars(hex.data(), hex.data() + 2, result[n++], 16).ec
            == std::errc {});
        hex.remove_prefix(2);
    }
    return result;
}

const auto pat = packet("474000100000b0110001c100000065f0000066f0010feecf44");
const auto selected = packet("474000100000b00d0001c100000065f00060ed078e");
const auto pmt =
    packet("475000100002b0170065c10000e150f00002e100f00003e101f0003f0ca5c3");
const auto video = packet("47410010000001e0");
const auto audio = packet("47410110000001c0");
const auto clock_packet = packet("47015020b710000000007e00");

// Both programs use PID 0x1000 for their PMTs.
const auto shared_pat =
    packet("474000100000b0110001c100000065f0000066f0000b2fd2f3");
const auto shared_pmt102 =
    packet("475000110002b0170066c10000e102f00002e102f00003e103f000bd786990");

struct Fixture {
    ServiceFilter filter;
    TsPacket output {};

    explicit Fixture(std::string_view config = "pid,service:101")
        : filter(PidPacketFilter::parse(config).value())
    {
    }

    bool send(const TsPacket& input, bool commit = true)
    {
        const auto size = filter.prepare(std::as_bytes(std::span {input}),
            std::as_writable_bytes(std::span {output}));
        if (commit) {
            filter.commit();
        }
        return size == output.size();
    }
};
} // namespace

TEST(service_filter_requires_distinct_nonzero_service_ids)
{
    for (auto list : {"", "0", "65536", "1,0x1", "1,", "1,2,3,4,5,6,7,8,9"}) {
        REQUIRE(!PidPacketFilter::parse(std::string("pid,service:") + list));
    }
    const auto config = PidPacketFilter::parse("pid,service:0xffff,101");
    REQUIRE(config);
    REQUIRE_EQ(config->services().size(), 2U);
    REQUIRE_EQ(config->services()[0], 65535);
}

TEST(service_filter_regenerates_pat_pmt_and_preserves_pcr_across_retries)
{
    Fixture f;
    REQUIRE(!f.send(video));
    REQUIRE(!f.send(pmt));
    REQUIRE(f.send(pat, false));
    REQUIRE_EQ(f.output, selected);
    REQUIRE(f.send(pat));
    REQUIRE_EQ(f.output, selected);
    REQUIRE(!f.send(video));
    REQUIRE(f.send(pmt, false));
    REQUIRE(!f.send(audio));
    REQUIRE(f.send(pmt));
    REQUIRE_EQ(f.output, pmt);
    for (const auto& source : {video, audio, clock_packet}) {
        REQUIRE(f.send(source));
        REQUIRE_EQ(f.output, source);
    }
    REQUIRE(!f.send(packet("47410210")));
    REQUIRE(!f.send(packet("471fff10")));
    auto repeat = pat;
    repeat[3]++;
    REQUIRE(f.send(repeat));
    REQUIRE_EQ(f.output[3], 0x11);
    REQUIRE(f.send(audio));
}

TEST(service_filter_tracks_complete_pat_versions_and_program_removal)
{
    Fixture f("pid,service:101,102");
    REQUIRE(!f.send(packet("474000100000b00d0001c300010065f000b74eb021")));
    REQUIRE(f.send(packet("474000110000b00d0001c301010066f001aace5567")));
    REQUIRE_EQ(f.output[7], 0x11);
    REQUIRE_EQ(f.output[14], 101);
    REQUIRE_EQ(f.output[18], 102);
    REQUIRE(f.send(pmt));
    REQUIRE(f.send(packet(
        "475001100002b0170066c10000e102f00002e102f00003e103f000bd786990")));
    REQUIRE(f.send(packet("47410210")));
    REQUIRE(f.send(video));
    REQUIRE(f.send(packet("474000120000b00d0001c300000066f001f8eb3f92")));
    REQUIRE(!f.send(video));
    REQUIRE(!f.send(clock_packet));
    REQUIRE(f.send(packet("47410210")));
}

TEST(service_filter_ignores_bad_crc_and_switches_pids_on_valid_pmt)
{
    Fixture f;
    auto bad = pat;
    bad[21] ^= 1;
    REQUIRE(!f.send(bad));
    REQUIRE(!f.send(pmt));
    auto good = pat;
    good[3]++;
    REQUIRE(f.send(good));
    REQUIRE(f.send(pmt));
    auto replacement =
        packet("475000110002b0120065c30000e120f00002e120f000e12afed4");
    auto corrupt = replacement;
    corrupt[20] ^= 1;
    REQUIRE(!f.send(corrupt));
    REQUIRE(f.send(video));
    REQUIRE(!f.send(packet("47412010")));
    replacement[3]++;
    REQUIRE(f.send(replacement));
    REQUIRE(!f.send(video));
    REQUIRE(!f.send(audio));
    REQUIRE(f.send(packet("47412010")));
}

TEST(service_filter_reassembles_long_sections_and_ignores_broken_continuity)
{
    Fixture f;
    REQUIRE(f.send(pat));
    auto first = packet("475000100002b0bc0065c10000e100f0aa52a8"
        + std::string(336, '0') + "02");
    auto last = packet("47100011e100f000e5dd51e4");
    REQUIRE(!f.send(first));
    auto gap = last;
    gap[3]++;
    REQUIRE(!f.send(gap));
    REQUIRE(!f.send(video));
    REQUIRE(!f.send(first));
    REQUIRE(f.send(last));
    REQUIRE_EQ(f.output, first);
    REQUIRE(f.send(packet("471fff10")));
    REQUIRE_EQ(f.output, last);
    REQUIRE(f.send(video));
}

TEST(service_filter_packs_shared_pmts_in_full_cbr_messages)
{
    Fixture f("pid,service:101,102,mode:cbr");
    auto both = pmt;
    std::copy_n(shared_pmt102.begin() + 5, 26, both.begin() + 31);
    std::array input {shared_pat, both, video, audio, clock_packet,
        packet("47410210"), packet("47410310")};
    decltype(input) output {};
    for (unsigned i = 0; i < 8; ++i) {
        // No stuffing slots are available to drain the second section.
        for (auto& ts : input) {
            if (ts[3] & 0x10) {
                ts[3] = static_cast<std::uint8_t>(0x10 + i);
            }
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            REQUIRE_EQ(f.filter.prepare(std::as_bytes(std::span {input}),
                           std::as_writable_bytes(std::span {output})),
                sizeof(input));
            REQUIRE_EQ(output, input);
        }
        f.filter.commit();
    }
    const auto stats = f.filter.statistics();
    REQUIRE_EQ(stats.output_bytes, 8U * sizeof(input));
    REQUIRE_EQ(stats.services[0].pmt_bytes, 8U * 188U);
    REQUIRE_EQ(stats.services[1].pmt_bytes, 8U * 188U);
}

TEST(service_filter_rotates_shared_pmts_after_a_long_section)
{
    Fixture f("pid,service:101,102");
    REQUIRE(f.send(shared_pat));
    auto first = packet("475000100002b0bc0065c10000e100f0aa52a8"
        + std::string(336, '0') + "02");
    // The pointer field finishes 101 and starts 102 in the same packet.
    auto both = packet("4750001108e100f000e5dd51e4");
    std::copy_n(shared_pmt102.begin() + 5, 26, both.begin() + 13);
    REQUIRE(!f.send(first));
    REQUIRE(f.send(both));
    REQUIRE_EQ(f.output, first);

    // Repeating 101 must neither interrupt its tail nor starve 102.
    first[3] += 2;
    both[3] += 2;
    REQUIRE(f.send(first));
    REQUIRE_EQ(f.output, packet("47100011e100f000e5dd51e4"));
    REQUIRE(f.send(both));
    auto expected = shared_pmt102;
    expected[3] = 0x12;
    REQUIRE_EQ(f.output, expected);
}

TEST(service_filter_preserves_shared_pmt_counter_on_reselection)
{
    Fixture f("pid,service:101,102");
    REQUIRE(f.send(shared_pat));
    REQUIRE(f.send(pmt));
    REQUIRE(f.send(shared_pmt102));
    REQUIRE_EQ(f.output[3], 0x11);
    f.filter.select(*PidPacketFilter::parse("pid,service:102"));
    auto repeated = shared_pat;
    repeated[3]++;
    REQUIRE(f.send(repeated));
    auto next = shared_pmt102;
    next[3]++;
    REQUIRE(f.send(next));
    REQUIRE_EQ(f.output, next);
}

TEST(service_filter_keeps_partial_shared_pmt_when_reordering_services)
{
    Fixture f("pid,service:101,102");
    REQUIRE(f.send(shared_pat));
    auto first = packet("475000100002b0bc0065c10000e100f0aa52a8"
        + std::string(336, '0') + "02");
    auto last = packet("47100011e100f000e5dd51e4");
    REQUIRE(!f.send(first));
    f.filter.select(*PidPacketFilter::parse("pid,service:102,101"));
    REQUIRE(f.send(last));
    REQUIRE_EQ(f.output, first);
    f.filter.select(*PidPacketFilter::parse("pid,service:101"));
    REQUIRE(f.send(packet("471fff10")));
    REQUIRE_EQ(f.output, last);
    REQUIRE(f.send(video));
}

TEST(service_filter_listener_selects_program_before_srt_numbering)
{
    const auto listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    constexpr char config[] = "pid,service:101";
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PACKETFILTER, config,
                   static_cast<int>(sizeof(config) - 1)),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = static_cast<int>(sizeof(address));
    REQUIRE_EQ(
        srt_bind(listener, reinterpret_cast<sockaddr*>(&address), size), 0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size),
        0);

    const auto caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    const int timeout = 2000;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVTIMEO, &timeout,
                   static_cast<int>(sizeof(timeout))),
        0);
    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<sockaddr*>(&address), size), 0);
    const auto sender = srt_accept(listener, nullptr, nullptr);
    REQUIRE(sender != SRT_INVALID_SOCK);
    auto control = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(sender, reinterpret_cast<const char*>(video.data()),
                   188, &control),
        188);
    REQUIRE_EQ(control.msgno, SRT_MSGNO_NONE);

    const std::array input {
        pat, pmt, packet("47410210"), video, clock_packet, audio};
    const std::array expected {selected, pmt, video, clock_packet, audio};
    constexpr auto length = static_cast<int>(sizeof(input));
    REQUIRE_EQ(
        srt_send(sender, reinterpret_cast<const char*>(input.data()), length),
        length);
    std::array<TsPacket, 8> output {};
    REQUIRE_EQ(srt_recv(caller, reinterpret_cast<char*>(output.data()),
                   static_cast<int>(sizeof(output))),
        static_cast<int>(sizeof(expected)));
    REQUIRE(std::equal(expected.begin(), expected.end(), output.begin()));
    static_assert(SRTO_ROBOTWEAX_SERVICE_STATS != SRTO_ROBOTWEAX_PEERAUTH_MODE);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::int32_t auth_mode = -1;
    int auth_size = static_cast<int>(sizeof(auth_mode));
    REQUIRE_EQ(srt_getsockflag(sender, SRTO_ROBOTWEAX_PEERAUTH_MODE, &auth_mode,
                   &auth_size),
        0);
    REQUIRE_EQ(auth_mode, ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK);
#endif
    ROBOTWEAX_SRT_SERVICE_STATS stats {};
    auto snapshot = [&] {
        int bytes = static_cast<int>(sizeof(stats));
        REQUIRE_EQ(srt_getsockflag(
                       sender, SRTO_ROBOTWEAX_SERVICE_STATS, &stats, &bytes),
            0);
        REQUIRE_EQ(bytes, static_cast<int>(sizeof(stats)));
    };
    snapshot();
    REQUIRE_EQ(stats.input_bytes, 7U * 188);
    REQUIRE_EQ(stats.output_bytes, 5U * 188);
    REQUIRE_EQ(stats.null_bytes, 0U);
    REQUIRE_EQ(stats.services[0].service_id, 101U);
    REQUIRE_EQ(stats.services[0].pmt_pid, 4096U);
    REQUIRE_EQ(stats.services[0].media_bytes, 3U * 188);
    REQUIRE_EQ(stats.services[0].pmt_bytes, 188U);
    REQUIRE(stats.elapsed_us > 0);

    auto change = [&](std::string_view setting) {
        return srt_setsockflag(sender, SRTO_PACKETFILTER, setting.data(),
            static_cast<int>(setting.size()));
    };
    REQUIRE_EQ(change(config), 0);
    REQUIRE_EQ(change("fec,cols:2"), SRT_ERROR);
    REQUIRE_EQ(change("pid,service:0"), SRT_ERROR);
    snapshot();
    REQUIRE_EQ(stats.input_bytes, 7U * 188);
    REQUIRE_EQ(change("pid,service:102,mode:cbr"), 0);
    snapshot();
    REQUIRE_EQ(stats.input_bytes, 0U);
    REQUIRE_EQ(stats.cbr, 1U);
    REQUIRE_EQ(stats.service_count, 1U);
    REQUIRE_EQ(stats.services[0].service_id, 102U);

    const auto pmt102 = packet(
        "475001100002b0170066c10000e102f00002e102f00003e103f000bd786990");
    const std::array switched {video, pat, pmt102, packet("47410210"), audio};
    constexpr auto bytes = static_cast<int>(sizeof(switched));
    REQUIRE_EQ(
        srt_send(sender, reinterpret_cast<const char*>(switched.data()), bytes),
        bytes);
    REQUIRE_EQ(srt_recv(caller, reinterpret_cast<char*>(output.data()),
                   static_cast<int>(sizeof(output))),
        bytes);
    REQUIRE_EQ(output[0], packet("471fff10"));
    REQUIRE_EQ(output[1], packet("474000110000b00d0001c300000066f001f8eb3f92"));
    REQUIRE_EQ(output[2], pmt102);
    REQUIRE_EQ(output[3], switched[3]);
    REQUIRE_EQ(output[4], packet("471fff10"));
    snapshot();
    REQUIRE_EQ(stats.input_bytes, 5U * 188);
    REQUIRE_EQ(stats.output_bytes, stats.input_bytes);
    REQUIRE_EQ(stats.null_bytes, 2U * 188);
    REQUIRE_EQ(stats.services[0].media_bytes, 188U);
    REQUIRE_EQ(stats.services[0].pmt_bytes, 188U);
    REQUIRE_EQ(stats.services[0].pmt_pid, 4097U);
    REQUIRE_EQ(srt_close(sender), 0);
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(service_filter_cbr_preserves_slots_and_counts_only_committed_messages)
{
    Fixture f("pid,service:101,mode:cbr");
    REQUIRE(f.send(video, false));
    REQUIRE_EQ(f.filter.statistics().input_bytes, 0U);
    REQUIRE(f.send(video));
    REQUIRE_EQ(f.output, packet("471fff10"));
    REQUIRE(f.send(pat));
    REQUIRE(f.send(pmt, false));
    REQUIRE(f.send(pmt));
    REQUIRE(f.send(audio, false));
    REQUIRE(f.send(audio));
    REQUIRE_EQ(f.output, audio);
    const auto counters = f.filter.statistics();
    REQUIRE_EQ(counters.input_bytes, 4U * 188);
    REQUIRE_EQ(counters.output_bytes, counters.input_bytes);
    REQUIRE_EQ(counters.null_bytes, 188U);
    REQUIRE_EQ(counters.services[0].media_bytes, 188U);
    REQUIRE_EQ(counters.services[0].pmt_bytes, 188U);
}

TEST(pid_filter_cbr_replaces_only_discarded_packets)
{
    for (auto list : {"pid,keep:256,mode:cbr", "pid,drop:257,mode:cbr"}) {
        const auto filter = PidPacketFilter::parse(list);
        REQUIRE(filter);
        REQUIRE_EQ(filter->view(), list);
        const std::array input {video, audio, video};
        auto output = input;
        const auto bytes = filter->filter(std::as_bytes(std::span {input}),
            std::as_writable_bytes(std::span {output}));
        REQUIRE_EQ(bytes.value(), sizeof(input));
        REQUIRE_EQ(output[0], video);
        REQUIRE_EQ(output[1], packet("471fff10"));
        REQUIRE_EQ(output[2], video);
    }
    REQUIRE(!PidPacketFilter::parse("pid,service:101,mode:bad"));
    REQUIRE(!PidPacketFilter::parse("pid,drop:257,mode:cbr,mode:cbr"));
}

TEST(pid_filter_validates_lists_and_keeps_wire_negotiation_separate)
{
    for (const auto text :
        {"pid", "pid,keep:", "pid,drop:,1", "pid,keep:1,", "pid,keep:1,,3",
            "pid,drop:-1", "pid,keep:8192", "pid,keep:0x2000", "pid,keep:0x",
            "pid,keep:1,0x1", "pid,drop:1,keep:2", "pid,keep:3x"}) {
        REQUIRE(!PidPacketFilter::parse(text));
    }
    REQUIRE(!PidPacketFilter::parse("pid,keep:" + std::string(504, '0')));
    REQUIRE(!parse_packet_filter_configuration("pid,keep:0,1"));
}

TEST(pid_filter_preserves_ts_packets_and_rejects_bad_framing)
{
    const auto filter = PidPacketFilter::parse("pid,drop:0x1fff");
    REQUIRE(filter);
    std::array<std::byte, 188 * 7> input {};
    for (std::size_t offset = 0; offset < input.size(); offset += 188) {
        input[offset] = std::byte {0x47};
        input[offset + 1] = std::byte {0xff};
        input[offset + 2] = std::byte {0xff};
        input[offset + 3] = std::byte {0x10};
    }
    std::array<std::byte, 188> output {};
    REQUIRE_EQ(filter->filter(input, output).value(), 0U);
    input[188 + 2] = std::byte {0xfe};
    REQUIRE_EQ(filter->filter(input, output).value(), 188U);
    REQUIRE(std::equal(output.begin(), output.end(), input.begin() + 188));
    REQUIRE(!filter->filter(input, {}));
    REQUIRE(!filter->filter({}, output));
    REQUIRE(!filter->filter(std::span {input}.first(189), output));
    input[188 * 6] = std::byte {0};
    REQUIRE(!filter->filter(input, output));
}

TEST(pid_filter_options_are_local_and_replace_fec_atomically)
{
    SocketOptions options;
    const auto limit = options.maximum_payload_size();
    REQUIRE_EQ(options.set_packet_filter("fec,cols:3"), Error::none);
    REQUIRE_EQ(options.set_packet_filter("pid,keep:0,0x100"), Error::none);
    REQUIRE_EQ(options.maximum_payload_size(), limit);
    REQUIRE(!options.packet_filter_configuration().enabled);
    options.set_effective_packet_filter({});
    REQUIRE_EQ(
        options.set_packet_filter("pid,drop:8192"), Error::invalid_state);
    REQUIRE_EQ(options.packet_filter(), "pid,keep:0,0x100");
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::invalid_state);
    REQUIRE_EQ(
        options.set(SocketOption::transmission_type, 1), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::control)),
        Error::invalid_state);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:3"), Error::none);
    REQUIRE(!options.pid_filter());
    REQUIRE_EQ(options.set_packet_filter(""), Error::none);
    REQUIRE_EQ(options.set(SocketOption::transmission_type, 1), Error::none);
    REQUIRE_EQ(options.set_packet_filter("pid,drop:1"), Error::invalid_state);
}

TEST(srt_compat_pid_filter_compacts_before_numbering_on_loopback)
{
    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = static_cast<int>(sizeof(address));
    REQUIRE_EQ(
        srt_bind(listener, reinterpret_cast<sockaddr*>(&address), size), 0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size),
        0);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    constexpr char config[] = "pid,keep:0,0x101";
    const bool enabled = true;
    const bool disabled = false;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_GROUPCONNECT, &enabled,
                   static_cast<int>(sizeof(enabled))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PACKETFILTER, config,
                   static_cast<int>(sizeof(config) - 1U)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_GROUPCONNECT, &disabled,
                   static_cast<int>(sizeof(disabled))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PACKETFILTER, config,
                   static_cast<int>(sizeof(config) - 1U)),
        0);
    for (const int profile : {SRTT_FILE, SRTT_CONTROL, SRTT_SENSOR}) {
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_TRANSTYPE, &profile,
                       static_cast<int>(sizeof(profile))),
            SRT_ERROR);
    }
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_GROUPCONNECT, &enabled,
                   static_cast<int>(sizeof(enabled))),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<sockaddr*>(&address), size), 0);
    const SRTSOCKET peer = srt_accept(listener, nullptr, nullptr);
    REQUIRE(peer != SRT_INVALID_SOCK);
    const int timeout = 2000;
    REQUIRE_EQ(srt_setsockflag(peer, SRTO_RCVTIMEO, &timeout,
                   static_cast<int>(sizeof(timeout))),
        0);
    std::array<char, 32> value {};
    size = static_cast<int>(value.size());
    REQUIRE_EQ(
        srt_getsockflag(caller, SRTO_PACKETFILTER, value.data(), &size), 0);
    REQUIRE_EQ(std::string_view(value.data()), config);
    size = static_cast<int>(value.size());
    REQUIRE_EQ(
        srt_getsockflag(peer, SRTO_PACKETFILTER, value.data(), &size), 0);
    REQUIRE_EQ(size, 0);

    std::array<char, 188 * 3> input {};
    for (std::size_t i = 0; i < input.size(); i += 188) {
        input[i] = 0x47;
        input[i + 3] = 0x10;
    }
    input[188 + 2] = 1;
    input[376 + 1] = 0x41;
    input[376 + 2] = 1;
    const auto original = input;
    SRT_MSGCTRL first = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller, input.data(), 564, &first), 564);
    REQUIRE(input == original);
    SRT_MSGCTRL skipped = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller, input.data() + 188, 188, &skipped), 188);
    REQUIRE_EQ(skipped.msgno, SRT_MSGNO_NONE);
    REQUIRE_EQ(srt_send(caller, input.data(), 187), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
    SRT_MSGCTRL last = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller, input.data(), 188, &last), 188);
    REQUIRE_EQ(last.msgno, first.msgno + 1);

    std::array<char, 1500> out {};
    SRT_MSGCTRL received = srt_msgctrl_default;
    REQUIRE_EQ(srt_recvmsg2(peer, out.data(), 1500, &received), 376);
    REQUIRE_EQ(std::memcmp(out.data(), input.data(), 188), 0);
    REQUIRE_EQ(std::memcmp(out.data() + 188, input.data() + 376, 188), 0);
    const auto sequence = received.pktseq;
    REQUIRE_EQ(srt_recvmsg2(peer, out.data(), 1500, &received), 188);
    REQUIRE_EQ(received.pktseq, sequence == 0x7fffffff ? 0 : sequence + 1);
    REQUIRE_EQ(received.msgno, last.msgno);
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(peer), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

namespace {

std::uint32_t mpeg2_crc32(std::span<const std::uint8_t> data) noexcept
{
    std::uint32_t crc = 0xffffffffU;
    for (const auto byte : data) {
        crc ^= static_cast<std::uint32_t>(byte) << 24U;
        for (int i = 0; i < 8; ++i) {
            crc = (crc << 1U) ^ ((crc & 0x80000000U) ? 0x04c11db7U : 0U);
        }
    }
    return crc;
}

std::vector<std::uint8_t> build_pmt_section(std::uint16_t program_number,
    std::uint8_t version, std::uint16_t pcr_pid,
    std::span<const std::uint16_t> es_pids, std::size_t program_desc_bytes = 0,
    std::size_t es_desc_bytes = 0)
{
    std::vector<std::uint8_t> sec;
    sec.push_back(0x02U); // table_id = PMT
    sec.push_back(0xb0U); // placeholder section_length high
    sec.push_back(0x00U); // placeholder section_length low
    sec.push_back(static_cast<std::uint8_t>(program_number >> 8U));
    sec.push_back(static_cast<std::uint8_t>(program_number));
    sec.push_back(static_cast<std::uint8_t>(0xc1U | ((version & 31U) << 1U)));
    sec.push_back(0x00U); // section_number
    sec.push_back(0x00U); // last_section_number
    sec.push_back(static_cast<std::uint8_t>(0xe0U | ((pcr_pid >> 8U) & 0x1fU)));
    sec.push_back(static_cast<std::uint8_t>(pcr_pid));
    sec.push_back(static_cast<std::uint8_t>(
        0xf0U | ((program_desc_bytes >> 8U) & 0x0fU)));
    sec.push_back(static_cast<std::uint8_t>(program_desc_bytes));
    if (program_desc_bytes >= 2U) {
        sec.push_back(0x05U); // registration_descriptor
        sec.push_back(static_cast<std::uint8_t>(program_desc_bytes - 2U));
        for (std::size_t i = 2U; i < program_desc_bytes; ++i) {
            sec.push_back(static_cast<std::uint8_t>('A' + (i % 26U)));
        }
    }
    for (std::size_t idx = 0; idx < es_pids.size(); ++idx) {
        const auto es_pid = es_pids[idx];
        sec.push_back(idx == 0U ? 0x1bU : 0x0fU); // H.264 / AAC
        sec.push_back(
            static_cast<std::uint8_t>(0xe0U | ((es_pid >> 8U) & 0x1fU)));
        sec.push_back(static_cast<std::uint8_t>(es_pid));
        sec.push_back(
            static_cast<std::uint8_t>(0xf0U | ((es_desc_bytes >> 8U) & 0x0fU)));
        sec.push_back(static_cast<std::uint8_t>(es_desc_bytes));
        if (es_desc_bytes >= 2U) {
            sec.push_back(0x0aU); // ISO_639_language_descriptor
            sec.push_back(static_cast<std::uint8_t>(es_desc_bytes - 2U));
            for (std::size_t i = 2U; i < es_desc_bytes; ++i) {
                sec.push_back(
                    static_cast<std::uint8_t>('a' + ((idx + i) % 26U)));
            }
        }
    }
    const std::size_t section_length = (sec.size() - 3U) + 4U;
    sec[1] =
        static_cast<std::uint8_t>(0xb0U | ((section_length >> 8U) & 0x0fU));
    sec[2] = static_cast<std::uint8_t>(section_length);
    const auto crc = mpeg2_crc32(sec);
    for (unsigned i = 0; i < 4U; ++i) {
        sec.push_back(static_cast<std::uint8_t>(crc >> (24U - 8U * i)));
    }
    return sec;
}

void write_pcr_bytes(
    std::uint8_t* dst, std::uint64_t pcr_base, std::uint16_t pcr_ext) noexcept
{
    dst[0] = static_cast<std::uint8_t>((pcr_base >> 25U) & 0xffU);
    dst[1] = static_cast<std::uint8_t>((pcr_base >> 17U) & 0xffU);
    dst[2] = static_cast<std::uint8_t>((pcr_base >> 9U) & 0xffU);
    dst[3] = static_cast<std::uint8_t>((pcr_base >> 1U) & 0xffU);
    dst[4] = static_cast<std::uint8_t>(
        ((pcr_base & 1U) << 7U) | 0x7eU | ((pcr_ext >> 8U) & 1U));
    dst[5] = static_cast<std::uint8_t>(pcr_ext & 0xffU);
}

std::uint64_t read_pcr_ticks(const std::uint8_t* src) noexcept
{
    const std::uint64_t base = (static_cast<std::uint64_t>(src[0]) << 25U)
        | (static_cast<std::uint64_t>(src[1]) << 17U)
        | (static_cast<std::uint64_t>(src[2]) << 9U)
        | (static_cast<std::uint64_t>(src[3]) << 1U)
        | static_cast<std::uint64_t>(src[4] >> 7U);
    const std::uint64_t ext =
        (static_cast<std::uint64_t>(src[4] & 1U) << 8U) | src[5];
    return base * 300ULL + ext;
}

TsPacket make_pcr_only_packet(std::uint16_t pid, std::uint8_t cc,
    std::uint64_t pcr_base, std::uint16_t pcr_ext = 0)
{
    TsPacket pkt {};
    pkt.fill(0xffU);
    pkt[0] = 0x47U;
    pkt[1] = static_cast<std::uint8_t>((pid >> 8U) & 0x1fU);
    pkt[2] = static_cast<std::uint8_t>(pid);
    pkt[3] = static_cast<std::uint8_t>(0x20U | (cc & 15U));
    pkt[4] = 183U;
    pkt[5] = 0x10U; // PCR_flag
    write_pcr_bytes(pkt.data() + 6, pcr_base, pcr_ext);
    return pkt;
}

TsPacket make_media_packet(
    std::uint16_t pid, std::uint8_t cc, std::uint8_t marker = 0x55U)
{
    TsPacket pkt {};
    pkt.fill(marker);
    pkt[0] = 0x47U;
    pkt[1] = static_cast<std::uint8_t>(0x40U | ((pid >> 8U) & 0x1fU));
    pkt[2] = static_cast<std::uint8_t>(pid);
    pkt[3] = static_cast<std::uint8_t>(0x10U | (cc & 15U));
    return pkt;
}

std::vector<TsPacket> packetize_section(std::uint16_t pid, std::uint8_t& cc,
    std::span<const std::uint8_t> section,
    std::span<const std::uint64_t> pcr_bases = {})
{
    std::vector<TsPacket> packets;
    std::size_t offset = 0;
    std::size_t pkt_idx = 0;
    while (offset < section.size()) {
        TsPacket pkt {};
        pkt.fill(0xffU);
        const bool start = (offset == 0U);
        const bool attach_pcr = pkt_idx < pcr_bases.size();
        pkt[0] = 0x47U;
        pkt[1] = static_cast<std::uint8_t>(
            (start ? 0x40U : 0U) | ((pid >> 8U) & 0x1fU));
        pkt[2] = static_cast<std::uint8_t>(pid);
        pkt[3] = static_cast<std::uint8_t>(
            (attach_pcr ? 0x30U : 0x10U) | (cc++ & 15U));
        std::size_t pos = 4U;
        if (attach_pcr) {
            pkt[pos++] = 7U; // adaptation_field_length
            pkt[pos++] = 0x10U; // PCR_flag
            write_pcr_bytes(pkt.data() + pos, pcr_bases[pkt_idx], 7U);
            pos += 6U;
        }
        if (start) {
            pkt[pos++] = 0x00U; // pointer_field
        }
        const std::size_t take = std::min(188U - pos, section.size() - offset);
        std::copy_n(section.begin() + static_cast<std::ptrdiff_t>(offset), take,
            pkt.begin() + static_cast<std::ptrdiff_t>(pos));
        offset += take;
        ++pkt_idx;
        packets.push_back(pkt);
    }
    return packets;
}

struct TsStreamAudit {
    std::size_t cc_errors = 0;
    std::size_t invalid_packets = 0;
    std::map<std::uint16_t, std::vector<std::uint64_t>> pcrs_by_pid;
    std::map<std::uint16_t, std::vector<std::vector<std::uint8_t>>>
        sections_by_pid;
    std::set<std::uint16_t> seen_pids;

    static bool valid_adaptation(std::span<const std::uint8_t> field)
    {
        if (field.empty())
            return true;
        const auto flags = field.front();
        std::size_t offset = 1;
        if (flags & 0x10U)
            offset += 6;
        if (flags & 0x08U)
            offset += 6;
        if (flags & 0x04U)
            ++offset;
        if (flags & 0x02U) {
            if (offset >= field.size())
                return false;
            offset += 1U + field[offset];
        }
        if (flags & 0x01U) {
            if (offset >= field.size())
                return false;
            const auto length = field[offset++];
            if (offset + length > field.size())
                return false;
            if (length != 0) {
                const auto ext = field[offset];
                const auto required = 1U + ((ext & 0x80U) ? 2U : 0U)
                    + ((ext & 0x40U) ? 3U : 0U) + ((ext & 0x20U) ? 5U : 0U);
                if (length < required)
                    return false;
            }
            offset += length;
        }
        return offset <= field.size();
    }

    void inspect(
        std::span<const TsPacket> stream, std::set<std::uint16_t> psi_pids)
    {
        struct PsiState {
            std::vector<std::uint8_t> buf;
            std::size_t expected = 0;
        };
        std::map<std::uint16_t, int> last_cc;
        std::map<std::uint16_t, PsiState> psi;

        for (const auto& pkt : stream) {
            if (pkt[0] != 0x47U) {
                ++invalid_packets;
                continue;
            }
            const std::uint16_t pid =
                static_cast<std::uint16_t>(((pkt[1] & 0x1fU) << 8U) | pkt[2]);
            seen_pids.insert(pid);
            if (pid == 0x1fffU) {
                continue;
            }
            const std::uint8_t afc =
                static_cast<std::uint8_t>((pkt[3] >> 4U) & 3U);
            const int cc = pkt[3] & 15;
            if (afc == 0U) {
                ++invalid_packets;
                continue;
            }

            bool discontinuity = false;
            std::size_t payload_offset = 4U;
            if ((afc & 2U) != 0U) {
                const std::size_t af_len = pkt[4];
                if (afc == 2U && af_len != 183U) {
                    ++invalid_packets;
                    continue;
                }
                if (afc == 3U && af_len > 182U) {
                    ++invalid_packets;
                    continue;
                }
                if (!valid_adaptation(std::span(pkt).subspan(5, af_len))) {
                    ++invalid_packets;
                    continue;
                }
                if (af_len >= 1U) {
                    discontinuity = (pkt[5] & 0x80U) != 0U;
                    if (af_len >= 7U && (pkt[5] & 0x10U) != 0U) {
                        pcrs_by_pid[pid].push_back(
                            read_pcr_ticks(pkt.data() + 6));
                    }
                }
                payload_offset = 5U + af_len;
            }

            // Strict ISO 13818-1 CC check: payload packets increment by 1;
            // adaptation-only packets (afc == 2) must NOT increment CC.
            if (auto it = last_cc.find(pid); it != last_cc.end()) {
                if (!discontinuity) {
                    if ((afc & 1U) != 0U) {
                        if (cc != ((it->second + 1) & 15)) {
                            ++cc_errors;
                        }
                    } else {
                        if (cc != it->second) {
                            ++cc_errors;
                        }
                    }
                }
                it->second = cc;
            } else {
                last_cc[pid] = cc;
            }

            if ((afc & 1U) == 0U || !psi_pids.contains(pid)
                || payload_offset >= 188U) {
                continue;
            }

            auto& st = psi[pid];
            auto feed = [&](std::span<const std::uint8_t> bytes, bool starts) {
                while (!bytes.empty()) {
                    if (st.buf.empty()) {
                        if (!starts || bytes.front() == 0xffU) {
                            break;
                        }
                    }
                    st.buf.push_back(bytes.front());
                    bytes = bytes.subspan(1);
                    if (st.buf.size() == 3U) {
                        st.expected = 3U
                            + (static_cast<std::size_t>(st.buf[1] & 0x0fU) << 8U
                                | st.buf[2]);
                    }
                    if (st.expected != 0U && st.buf.size() == st.expected) {
                        REQUIRE_EQ(mpeg2_crc32(st.buf), 0U);
                        sections_by_pid[pid].push_back(st.buf);
                        st.buf.clear();
                        st.expected = 0U;
                    }
                }
            };

            const auto payload =
                std::span<const std::uint8_t>(pkt).subspan(payload_offset);
            if ((pkt[1] & 0x40U) != 0U) {
                const std::size_t pointer = payload[0];
                REQUIRE(1U + pointer <= payload.size());
                feed(payload.subspan(1U, pointer), false);
                REQUIRE(st.buf.empty());
                feed(payload.subspan(1U + pointer), true);
            } else {
                feed(payload, false);
            }
        }
    }
};

} // namespace

// REG-M-01 (multi-packet PMT > 250 B): 12 elementary streams + descriptors
// spanning 3 TS packets must not activate state.streams before all continuation
// packets arrive and MPEG-2 CRC-32 passes, and must re-emit with 0 CC errors.
TEST(reg_m01_multipacket_pmt_over_250_bytes_defers_activation_until_crc_passes)
{
    const std::array<std::uint16_t, 12> es_pids {0x0100U, 0x0101U, 0x0102U,
        0x0103U, 0x0104U, 0x0105U, 0x0106U, 0x0107U, 0x0108U, 0x0109U, 0x010aU,
        0x010bU};
    // 12 ES * (5 + 20 B ES descriptor) + 60 B program descriptor + header/CRC
    // = 376 bytes (> 250 B, spanning 3 TS packets).
    const auto long_pmt =
        build_pmt_section(101U, 1U, 0x0100U, es_pids, 60U, 20U);
    REQUIRE(long_pmt.size() > 350U);

    for (const bool cbr : {false, true}) {
        ServiceFilter filter(PidPacketFilter::parse(
            cbr ? "pid,service:101,mode:cbr" : "pid,service:101")
                .value());
        std::vector<TsPacket> emitted;
        auto push_batch = [&](std::span<const TsPacket> batch) {
            std::vector<TsPacket> out(batch.size() + 4U);
            const auto bytes = filter.prepare(
                std::as_bytes(batch), std::as_writable_bytes(std::span {out}));
            filter.commit();
            REQUIRE_EQ(bytes % 188U, 0U);
            const std::size_t count = bytes / 188U;
            if (cbr) {
                REQUIRE_EQ(count, batch.size());
            }
            for (std::size_t i = 0; i < count; ++i) {
                emitted.push_back(out[i]);
            }
        };

        // 1. Send PAT selecting service 101 -> PMT PID 0x1000.
        push_batch(std::span {&pat, 1});

        // 2. Packetize the 3-packet PMT and corrupt the tail packet's CRC.
        std::uint8_t pmt_cc = 0;
        const auto pmt_pkts = packetize_section(0x1000U, pmt_cc, long_pmt);
        REQUIRE_EQ(pmt_pkts.size(), 3U);

        // Feed packets 1 and 2 only: none of the 12 ES PIDs may activate yet.
        push_batch(std::span {pmt_pkts}.first(2U));
        for (const auto es_pid : es_pids) {
            const auto es_pkt = make_media_packet(es_pid, 0);
            const std::size_t before = emitted.size();
            push_batch(std::span {&es_pkt, 1});
            if (cbr) {
                REQUIRE_EQ(emitted.size(), before + 1U);
                REQUIRE_EQ(emitted.back(), packet("471fff10"));
            } else {
                REQUIRE_EQ(emitted.size(), before);
            }
        }

        // Feed packet 3 with corrupted CRC: still zero ES activation!
        auto bad_tail = pmt_pkts[2];
        bad_tail[4] ^= 0xffU;
        push_batch(std::span {&bad_tail, 1});
        {
            const auto es_pkt = make_media_packet(es_pids[0], 1);
            const std::size_t before = emitted.size();
            push_batch(std::span {&es_pkt, 1});
            if (cbr) {
                REQUIRE_EQ(emitted.back(), packet("471fff10"));
            } else {
                REQUIRE_EQ(emitted.size(), before);
            }
        }

        // 3. Now feed a clean 3-packet PMT (with extra stuffing slots in CBR
        //    so all 3 rewritten PMT fragments drain cleanly) followed by all 12
        //    selected ES packets and an unselected ES packet (0x0200).
        const auto clean_pkts = packetize_section(0x1000U, pmt_cc, long_pmt);
        REQUIRE_EQ(clean_pkts.size(), 3U);
        std::vector<TsPacket> msg;
        msg.insert(msg.end(), clean_pkts.begin(), clean_pkts.end());
        // Two unselected packets provide stuffing slots for tail emission in
        // CBR mode and are stripped in compact mode.
        msg.push_back(make_media_packet(0x0200U, 0));
        msg.push_back(make_media_packet(0x0200U, 1));
        push_batch(msg);

        std::vector<TsPacket> media_batch;
        for (std::size_t i = 0; i < es_pids.size(); ++i) {
            media_batch.push_back(make_media_packet(es_pids[i], 0));
        }
        media_batch.push_back(make_media_packet(0x0200U, 2));
        push_batch(media_batch);

        TsStreamAudit audit;
        audit.inspect(emitted, {0x0000U, 0x1000U});
        REQUIRE_EQ(audit.invalid_packets, 0U);
        REQUIRE_EQ(audit.cc_errors, 0U);
        REQUIRE_EQ(audit.sections_by_pid[0x1000U].size(), 1U);
        REQUIRE(audit.sections_by_pid[0x1000U][0] == long_pmt);
        for (const auto es_pid : es_pids) {
            REQUIRE(audit.seen_pids.contains(es_pid));
        }
        REQUIRE(!audit.seen_pids.contains(0x0200U));
    }
}

// REG-M-01 (PCR_PID == PMT_PID on shared PMT PID): preserve PCR adaptation
// fields across selected PMTs, unselected PMTs, and adaptation-only PCR packets
// with 0 CC errors, 0 unselected PMT leaks, and exact stats accounting.
TEST(
    reg_m01_shared_pmt_pid_equals_pcr_pid_preserves_pcr_without_leaking_unselected_pmt)
{
    const std::array<std::uint16_t, 2> es101 {0x0100U, 0x0101U};
    const std::array<std::uint16_t, 2> es102 {0x0102U, 0x0103U};
    // Both services share PMT_PID = 0x1000 AND carry PCR_PID = 0x1000.
    const auto pmt101_sec = build_pmt_section(101U, 1U, 0x1000U, es101);
    const auto pmt102_sec = build_pmt_section(102U, 1U, 0x1000U, es102);

    for (const bool cbr : {false, true}) {
        ServiceFilter filter(PidPacketFilter::parse(
            cbr ? "pid,service:101,mode:cbr" : "pid,service:101")
                .value());
        std::vector<TsPacket> emitted;
        auto push_batch = [&](std::span<const TsPacket> batch) {
            std::vector<TsPacket> out(batch.size() + 4U);
            const auto bytes = filter.prepare(
                std::as_bytes(batch), std::as_writable_bytes(std::span {out}));
            filter.commit();
            REQUIRE_EQ(bytes % 188U, 0U);
            const std::size_t count = bytes / 188U;
            if (cbr) {
                REQUIRE_EQ(count, batch.size());
            }
            for (std::size_t i = 0; i < count; ++i) {
                emitted.push_back(out[i]);
            }
        };

        std::uint8_t in_pmt_cc = 0;
        std::vector<std::uint64_t> expected_pcrs;

        for (std::uint64_t round = 0; round < 4U; ++round) {
            auto cur_pat = shared_pat;
            cur_pat[3] = static_cast<std::uint8_t>(0x10U | (round & 15U));

            const std::uint64_t pcr1 = 90'000ULL * (round * 3ULL + 1ULL);
            const std::uint64_t pcr2 = 90'000ULL * (round * 3ULL + 2ULL);
            const std::uint64_t pcr3 = 90'000ULL * (round * 3ULL + 3ULL);
            const std::array<std::uint64_t, 1> p1 {pcr1};
            const std::array<std::uint64_t, 1> p2 {pcr2};

            // 1. Selected PMT 101 carrying PCR (AFC = 0x30)
            const auto pkt_101_pcr =
                packetize_section(0x1000U, in_pmt_cc, pmt101_sec, p1);
            REQUIRE_EQ(pkt_101_pcr.size(), 1U);
            expected_pcrs.push_back(pcr1 * 300ULL + 7ULL);

            // 2. Unselected PMT 102 carrying PCR on the SAME shared PID 0x1000
            const auto pkt_102_pcr =
                packetize_section(0x1000U, in_pmt_cc, pmt102_sec, p2);
            REQUIRE_EQ(pkt_102_pcr.size(), 1U);
            expected_pcrs.push_back(pcr2 * 300ULL + 7ULL);

            // 3. Adaptation-only PCR packet on PID 0x1000 (AFC = 0x20, same CC)
            const auto pkt_pcr_only = make_pcr_only_packet(0x1000U,
                static_cast<std::uint8_t>((in_pmt_cc - 1U) & 15U), pcr3, 7U);
            expected_pcrs.push_back(pcr3 * 300ULL + 7ULL);

            // 4. Unselected PMT 102 without PCR (AFC = 0x10 -> must be dropped)
            const auto pkt_102_plain =
                packetize_section(0x1000U, in_pmt_cc, pmt102_sec);
            REQUIRE_EQ(pkt_102_plain.size(), 1U);

            // 5. Selected PMT 101 without PCR (AFC = 0x10 -> emitted cleanly)
            const auto pkt_101_plain =
                packetize_section(0x1000U, in_pmt_cc, pmt101_sec);
            REQUIRE_EQ(pkt_101_plain.size(), 1U);

            const std::array<TsPacket, 10> batch {
                cur_pat,
                pkt_101_pcr[0],
                pkt_102_pcr[0],
                pkt_pcr_only,
                pkt_102_plain[0],
                pkt_101_plain[0],
                make_media_packet(0x0100U, static_cast<std::uint8_t>(round)),
                make_media_packet(0x0101U, static_cast<std::uint8_t>(round)),
                make_media_packet(0x0102U, static_cast<std::uint8_t>(round)),
                make_media_packet(0x0103U, static_cast<std::uint8_t>(round)),
            };
            push_batch(batch);
        }

        TsStreamAudit audit;
        audit.inspect(emitted, {0x0000U, 0x1000U});
        REQUIRE_EQ(audit.invalid_packets, 0U);
        REQUIRE_EQ(audit.cc_errors, 0U);

        // Every single PCR (from selected PMT, unselected PMT, and PCR-only)
        // must arrive verbatim and in exact order.
        REQUIRE(audit.pcrs_by_pid[0x1000U] == expected_pcrs);

        // Only selected program 101 PMT sections may ever appear on 0x1000
        // (zero unselected program 102 leaks!).
        REQUIRE_EQ(audit.sections_by_pid[0x1000U].size(), 8U);
        for (const auto& sec : audit.sections_by_pid[0x1000U]) {
            REQUIRE(sec == pmt101_sec);
        }

        // Exact ES PIDs: 101's video/audio kept, 102's stripped.
        REQUIRE(audit.seen_pids.contains(0x0100U));
        REQUIRE(audit.seen_pids.contains(0x0101U));
        REQUIRE(!audit.seen_pids.contains(0x0102U));
        REQUIRE(!audit.seen_pids.contains(0x0103U));

        // Verify stats have no double-counting: per round we emit 1 PAT,
        // 2 PMT_101 packets (101+PCR, 101 plain), 2 PCR-only adaptation packets
        // (from 102+PCR and PCR-only), and 2 ES media packets (0x0100, 0x0101).
        const auto stats = filter.statistics();
        REQUIRE_EQ(stats.services[0].pmt_bytes, 8U * 188U);
        REQUIRE_EQ(stats.services[0].media_bytes, 16U * 188U);
        if (!cbr) {
            REQUIRE_EQ(stats.output_bytes, (4U + 8U + 16U) * 188U);
        } else {
            REQUIRE_EQ(stats.output_bytes, 40U * 188U);
            REQUIRE_EQ(stats.null_bytes, 12U * 188U);
        }
    }
}

// REG-M-01 (combined edge case): > 250 B multi-packet PMT (12 ES) on a shared
// PCR_PID == PMT_PID alongside an unselected program carrying PCRs.
TEST(reg_m01_multipacket_pmt_with_pcr_on_shared_pmt_pid)
{
    const std::array<std::uint16_t, 12> es101 {0x0110U, 0x0111U, 0x0112U,
        0x0113U, 0x0114U, 0x0115U, 0x0116U, 0x0117U, 0x0118U, 0x0119U, 0x011aU,
        0x011bU};
    const std::array<std::uint16_t, 2> es102 {0x0120U, 0x0121U};
    const auto long_pmt101 =
        build_pmt_section(101U, 2U, 0x1000U, es101, 96U, 16U);
    REQUIRE(long_pmt101.size() > 351U);
    const auto pmt102 = build_pmt_section(102U, 1U, 0x1000U, es102);

    ServiceFilter filter(PidPacketFilter::parse("pid,service:101").value());
    std::vector<TsPacket> emitted;
    auto push_batch = [&](std::span<const TsPacket> batch) {
        std::vector<TsPacket> out(batch.size() + 8U);
        const auto bytes = filter.prepare(
            std::as_bytes(batch), std::as_writable_bytes(std::span {out}));
        filter.commit();
        REQUIRE_EQ(bytes % 188U, 0U);
        for (std::size_t i = 0; i < bytes / 188U; ++i) {
            emitted.push_back(out[i]);
        }
    };

    push_batch(std::span {&shared_pat, 1});

    // Establish pcr_pid == 0x1000 first with a valid long PMT, then repeat
    // another long PMT where fragments carry PCRs interspersed with unselected
    // program 102 + PCR.
    std::uint8_t in_cc = 0;
    const std::array<std::uint64_t, 3> pcrs_round1 {
        10'000ULL, 20'000ULL, 30'000ULL};
    const auto long_pkts_1 =
        packetize_section(0x1000U, in_cc, long_pmt101, pcrs_round1);
    REQUIRE_EQ(long_pkts_1.size(), 3U);
    push_batch(long_pkts_1);

    // Now repeat: unselected 102 (with PCR), then all 3 fragments of the long
    // PMT (each with PCR) on a continuous PID 0x1000 CC stream, plus ES.
    const std::array<std::uint64_t, 3> pcrs_round2 {
        40'000ULL, 60'000ULL, 70'000ULL};
    const std::array<std::uint64_t, 1> pcr_102 {50'000ULL};
    const auto pkt_102 = packetize_section(0x1000U, in_cc, pmt102, pcr_102);
    const auto long_pkts_3 =
        packetize_section(0x1000U, in_cc, long_pmt101, pcrs_round2);
    REQUIRE_EQ(long_pkts_3.size(), 3U);

    push_batch(pkt_102);
    push_batch(long_pkts_3);

    std::vector<TsPacket> media;
    for (const auto es : es101) {
        media.push_back(make_media_packet(es, 0));
    }
    media.push_back(make_media_packet(0x0120U, 0));
    push_batch(media);

    TsStreamAudit audit;
    audit.inspect(emitted, {0x0000U, 0x1000U});
    REQUIRE_EQ(audit.invalid_packets, 0U);
    REQUIRE_EQ(audit.cc_errors, 0U);
    REQUIRE_EQ(audit.sections_by_pid[0x1000U].size(), 2U);
    for (const auto& sec : audit.sections_by_pid[0x1000U]) {
        REQUIRE(sec == long_pmt101);
    }
    // Round 1: PCR on frag 3 is preserved (pcr_pid learned upon frag 3 CRC);
    // Round 2: unselected 102 PCR + all 3 fragment PCRs are preserved in order.
    const std::vector<std::uint64_t> expected_pcrs {
        30'000ULL * 300ULL + 7ULL,
        50'000ULL * 300ULL + 7ULL,
        40'000ULL * 300ULL + 7ULL,
        60'000ULL * 300ULL + 7ULL,
        70'000ULL * 300ULL + 7ULL,
    };
    REQUIRE(audit.pcrs_by_pid[0x1000U] == expected_pcrs);
    for (const auto es : es101) {
        REQUIRE(audit.seen_pids.contains(es));
    }
    REQUIRE(!audit.seen_pids.contains(0x0120U));
}

// REG-M-01 (full CBR SPTS with zero stuffing slots + live reselection):
// PCR_PID == PMT_PID inside a completely full 7-packet CBR message preserves
// both PCR and rewritten PMT 1:1, and switching to a service with separate PCR
// transitions cleanly with 0 CC errors.
TEST(reg_m01_single_service_pcr_equals_pmt_cbr_full_message_and_reselection)
{
    const std::array<std::uint16_t, 1> es101 {0x0100U};
    const std::array<std::uint16_t, 1> es102 {0x0102U};
    const auto pmt101 = build_pmt_section(101U, 1U, 0x1000U, es101);
    const auto pmt102 = build_pmt_section(102U, 1U, 0x0150U, es102);

    ServiceFilter filter(
        PidPacketFilter::parse("pid,service:101,mode:cbr").value());
    std::vector<TsPacket> emitted;
    auto push_full_cbr = [&](const std::array<TsPacket, 7>& msg) {
        std::array<TsPacket, 7> out {};
        const auto bytes = filter.prepare(std::as_bytes(std::span {msg}),
            std::as_writable_bytes(std::span {out}));
        filter.commit();
        REQUIRE_EQ(bytes, sizeof(msg));
        emitted.insert(emitted.end(), out.begin(), out.end());
    };

    std::uint8_t pat_cc = 0;
    std::uint8_t pmt_cc = 0;
    std::uint8_t vid_cc = 0;
    std::vector<std::uint64_t> expected_pcrs_1000;
    for (std::uint64_t round = 0; round < 3U; ++round) {
        auto cur_pat = pat;
        cur_pat[3] = static_cast<std::uint8_t>(0x10U | (pat_cc++ & 15U));
        const std::array<std::uint64_t, 1> pcr {100'000ULL * (round + 1ULL)};
        expected_pcrs_1000.push_back(pcr[0] * 300ULL + 7ULL);
        const auto pmt_pkt = packetize_section(0x1000U, pmt_cc, pmt101, pcr);
        REQUIRE_EQ(pmt_pkt.size(), 1U);
        const std::array<TsPacket, 7> msg {
            cur_pat,
            pmt_pkt[0],
            make_media_packet(0x0100U, vid_cc++),
            make_media_packet(0x0100U, vid_cc++),
            make_media_packet(0x0100U, vid_cc++),
            make_media_packet(0x0100U, vid_cc++),
            make_media_packet(0x0100U, vid_cc++),
        };
        push_full_cbr(msg);
    }

    // Live-switch to service 102 (PMT 0x1001, separate PCR 0x0150).
    filter.select(PidPacketFilter::parse("pid,service:102,mode:cbr").value());
    std::uint8_t pmt102_cc = 0;
    std::uint8_t es102_cc = 0;
    auto cur_pat = pat;
    cur_pat[3] = static_cast<std::uint8_t>(0x10U | (pat_cc++ & 15U));
    const auto pmt102_pkt = packetize_section(0x1001U, pmt102_cc, pmt102);
    const auto sep_pcr = make_pcr_only_packet(0x0150U, 0U, 500'000ULL, 3U);
    const std::array<TsPacket, 7> switched {
        cur_pat,
        pmt102_pkt[0],
        sep_pcr,
        make_media_packet(0x0102U, es102_cc++),
        make_media_packet(0x0102U, es102_cc++),
        make_media_packet(0x0100U, vid_cc++), // old service -> null stuffed
        make_pcr_only_packet(0x1000U, 0U, 600'000ULL, 0U), // old PCR -> null
    };
    push_full_cbr(switched);

    TsStreamAudit audit;
    audit.inspect(emitted, {0x0000U, 0x1000U, 0x1001U});
    REQUIRE_EQ(audit.invalid_packets, 0U);
    REQUIRE_EQ(audit.cc_errors, 0U);
    REQUIRE_EQ(audit.sections_by_pid[0x1000U].size(), 3U);
    REQUIRE(audit.pcrs_by_pid[0x1000U] == expected_pcrs_1000);
    REQUIRE_EQ(audit.sections_by_pid[0x1001U].size(), 1U);
    REQUIRE(audit.sections_by_pid[0x1001U][0] == pmt102);
    REQUIRE_EQ(audit.pcrs_by_pid[0x0150U].size(), 1U);
    REQUIRE_EQ(audit.pcrs_by_pid[0x0150U][0], 500'000ULL * 300ULL + 3ULL);
    // The last two packets in the switched CBR message must be null-stuffed.
    REQUIRE_EQ(emitted[emitted.size() - 2U], packet("471fff10"));
    REQUIRE_EQ(emitted[emitted.size() - 1U], packet("471fff10"));
}

// REG-M-01 (adaptation-field flags, bounds safety, and cross-service PCR on
// another selected service's PMT PID).
TEST(reg_m01_pcr_adaptation_flags_bounds_and_cross_service_pmt_pcr)
{
    // 1. Cross-service PCR: service 101 has PMT=0x1000, PCR=0x1001; service
    //    102 has PMT=0x1001, PCR=0x0102. While both are selected, 0x1001 is a
    //    managed PMT PID AND carries 101's PCR.
    const std::array<std::uint16_t, 1> es101 {0x0100U};
    const std::array<std::uint16_t, 1> es102 {0x0102U};
    const auto pmt101 = build_pmt_section(101U, 1U, 0x1001U, es101);
    const auto pmt102 = build_pmt_section(102U, 1U, 0x0102U, es102);

    ServiceFilter filter(PidPacketFilter::parse("pid,service:101,102").value());
    std::vector<TsPacket> emitted;
    auto push = [&](std::span<const TsPacket> batch) {
        std::vector<TsPacket> out(batch.size() + 4U);
        const auto bytes = filter.prepare(
            std::as_bytes(batch), std::as_writable_bytes(std::span {out}));
        filter.commit();
        REQUIRE_EQ(bytes % 188U, 0U);
        for (std::size_t i = 0; i < bytes / 188U; ++i) {
            emitted.push_back(out[i]);
        }
    };

    std::uint8_t cc0 = 0;
    std::uint8_t cc1 = 0;
    push(std::span {&pat, 1});
    const auto p101 = packetize_section(0x1000U, cc0, pmt101);
    push(p101);

    // Adaptation-only PCR on 0x1001 arriving BEFORE service 102's first PMT
    // (owner.counter == 0 -> emitted CC=15, followed by first PMT CC=0).
    const auto early_pcr = make_pcr_only_packet(0x1001U, 5U, 12'345ULL, 11U);
    push(std::span {&early_pcr, 1});

    // Extended adaptation field carrying PCR + OPCR + splicing_point +
    // transport_private_data(2 B) + adaptation_field_extension(2 B) alongside
    // service 102's PMT on 0x1001.
    TsPacket rich_pcr_pmt {};
    rich_pcr_pmt.fill(0xffU);
    rich_pcr_pmt[0] = 0x47U;
    rich_pcr_pmt[1] = 0x50U; // PUSI=1, PID=0x1001
    rich_pcr_pmt[2] = 0x01U;
    rich_pcr_pmt[3] = static_cast<std::uint8_t>(0x30U | (cc1++ & 15U));
    // af_len = 1 (flags) + 6 (PCR) + 6 (OPCR) + 1 (splice) + 3 (priv) + 3 (ext)
    //        = 20 B (+ 4 B trailing stuffing -> 24 B total in input).
    rich_pcr_pmt[4] = 24U;
    rich_pcr_pmt[5] = 0x1fU; // PCR|OPCR|splice|priv|ext
    write_pcr_bytes(rich_pcr_pmt.data() + 6, 23'456ULL, 22U);
    write_pcr_bytes(rich_pcr_pmt.data() + 12, 11'111ULL, 0U);
    rich_pcr_pmt[18] = 0x05U; // splice_countdown
    rich_pcr_pmt[19] = 2U; // transport_private_data_length
    rich_pcr_pmt[20] = 0xdeU;
    rich_pcr_pmt[21] = 0xadU;
    rich_pcr_pmt[22] = 2U; // adaptation_field_extension_length
    rich_pcr_pmt[23] = 0x00U;
    rich_pcr_pmt[24] = 0x42U;
    // bytes 25..28 are 0xff stuffing; byte 29 = pointer_field = 0.
    rich_pcr_pmt[29] = 0x00U;
    std::copy(pmt102.begin(), pmt102.end(), rich_pcr_pmt.begin() + 30);
    push(std::span {&rich_pcr_pmt, 1});

    // A combined packet counts once for each service it serves.
    const auto stats = filter.statistics();
    REQUIRE_EQ(stats.services[0].media_bytes, 2U * 188U);
    REQUIRE_EQ(stats.services[0].pmt_bytes, 188U);
    REQUIRE_EQ(stats.services[1].media_bytes, 0U);
    REQUIRE_EQ(stats.services[1].pmt_bytes, 188U);
    REQUIRE_EQ(stats.output_bytes, 4U * 188U);

    // Keep the PCR but discard malformed optional fields.
    TsPacket malformed_af {};
    malformed_af.fill(0xffU);
    malformed_af[0] = 0x47U;
    malformed_af[1] = 0x10U;
    malformed_af[2] = 0x01U;
    malformed_af[3] = 0x20U;
    malformed_af[4] = 183U;
    malformed_af[5] = 0x12U; // PCR + transport_private_data
    write_pcr_bytes(malformed_af.data() + 6, 34'567ULL, 33U);
    malformed_af[12] = 250U; // exceeds remaining af_len
    push(std::span {&malformed_af, 1});

    TsStreamAudit audit;
    audit.inspect(emitted, {0x0000U, 0x1000U, 0x1001U});
    REQUIRE_EQ(audit.invalid_packets, 0U);
    REQUIRE_EQ(audit.cc_errors, 0U);
    REQUIRE_EQ(audit.sections_by_pid[0x1001U].size(), 1U);
    REQUIRE(audit.sections_by_pid[0x1001U][0] == pmt102);
    const std::vector<std::uint64_t> expected_pcrs {
        12'345ULL * 300ULL + 11ULL,
        23'456ULL * 300ULL + 22ULL,
        34'567ULL * 300ULL + 33ULL,
    };
    REQUIRE(audit.pcrs_by_pid[0x1001U] == expected_pcrs);

    // Verify all 20 minimal adaptation bytes (OPCR, splice, private, ext) were
    // preserved verbatim in the emitted combined packet.
    const auto& combined_out = emitted[emitted.size() - 2U];
    REQUIRE_EQ(combined_out[4], 20U);
    REQUIRE_EQ(
        std::memcmp(combined_out.data() + 5, rich_pcr_pmt.data() + 5, 20), 0);

    REQUIRE_EQ(
        emitted.back(), make_pcr_only_packet(0x1001U, 0U, 34'567ULL, 33U));
}

TEST(reg_m01_service_filter_clock_on_unselected_pmt_pid)
{
    const auto section101 =
        build_pmt_section(101, 1, 0x1001, std::array<std::uint16_t, 1> {0x100});
    const auto section102 =
        build_pmt_section(102, 1, 0x102, std::array<std::uint16_t, 1> {0x102});
    for (bool cbr : {false, true}) {
        for (bool switch_live : {false, true}) {
            const auto single =
                cbr ? "pid,service:101,mode:cbr" : "pid,service:101";
            const auto both =
                cbr ? "pid,service:101,102,mode:cbr" : "pid,service:101,102";
            Fixture f(switch_live ? both : single);
            std::uint8_t cc0 = 0, cc1 = 6;
            // Learn both PAT sections, including the unselected program.
            REQUIRE_EQ(
                f.send(packet("474000100000b00d0001c300010065f000b74eb021")),
                cbr);
            REQUIRE(
                f.send(packet("474000110000b00d0001c301010066f001aace5567")));
            REQUIRE(f.send(packetize_section(0x1000, cc0, section101).front()));
            if (switch_live) {
                REQUIRE(
                    f.send(packetize_section(0x1001, cc1, section102).front()));
                REQUIRE_EQ(f.output[3], 0x10U);
                f.filter.select(*PidPacketFilter::parse(single));
            }
            // No new PAT is required for deselection to take effect.
            const auto combined = packetize_section(
                0x1001, cc1, section102, std::array<std::uint64_t, 1> {92'000})
                                      .front();
            REQUIRE(f.send(combined, false));
            REQUIRE(f.send(combined));
            const auto counter =
                static_cast<std::uint8_t>(switch_live ? 0 : 15);
            REQUIRE_EQ(
                f.output, make_pcr_only_packet(0x1001, counter, 92'000, 7));
            REQUIRE_EQ(
                f.send(packetize_section(0x1001, cc1, section102).front()),
                cbr);
            if (cbr)
                REQUIRE_EQ(f.output, packet("471fff10"));
            auto repeated = pat;
            repeated[3] = 0x12;
            REQUIRE(f.send(repeated));
            const auto clock = make_pcr_only_packet(
                0x1001, static_cast<std::uint8_t>(cc1 - 1U), 93'000);
            REQUIRE(f.send(clock));
            REQUIRE_EQ(f.output, make_pcr_only_packet(0x1001, counter, 93'000));
            REQUIRE_EQ(f.filter.statistics().services[0].media_bytes, 376U);
            // Once the source PAT drops 102, this is a standalone clock PID.
            auto removed = selected;
            removed[3] = 0x13;
            REQUIRE(f.send(removed));
            REQUIRE(f.send(clock));
            REQUIRE_EQ(f.output, clock);
        }
    }
}

TEST(reg_m01_service_filter_interleaved_pmt_continuations)
{
    auto three = pat;
    three[7] = 0x15;
    three[21] = 0;
    three[22] = 103;
    three[23] = 0xf0;
    three[24] = 1;
    const auto crc = mpeg2_crc32(std::span(three).subspan(5, 20));
    for (unsigned i = 0; i < 4; i++)
        three[25 + i] = static_cast<std::uint8_t>(crc >> (24 - 8 * i));
    const auto long101 = build_pmt_section(
        101, 1, 0x1000, std::array<std::uint16_t, 1> {0x100}, 180);
    const auto long103 = build_pmt_section(
        103, 1, 0x1001, std::array<std::uint16_t, 1> {0x103}, 180);
    const auto short102 =
        build_pmt_section(102, 1, 0x102, std::array<std::uint16_t, 1> {0x102});
    std::uint8_t a = 0, b = 0;
    const std::array<std::uint64_t, 2> clocks {91000, 92000};
    const auto p101 = packetize_section(0x1000, a, long101, clocks);
    const auto p103 = packetize_section(0x1001, b, long103, clocks);
    const auto p102 = packetize_section(0x1001, b, short102);
    REQUIRE_EQ(p101.size(), 2U);
    REQUIRE_EQ(p103.size(), 2U);
    for (bool with_pcr : {false, true}) {
        Fixture f("pid,service:101,102,103,mode:cbr");
        REQUIRE(f.send(three));
        // Two PCR slots start different sections. Completing 101 rotates
        // to 102, which must wait for 103's continuation on their shared PID.
        const auto spare = packet("471fff10");
        const auto next =
            with_pcr ? make_pcr_only_packet(0x1001, 2, 93000) : spare;
        std::vector<TsPacket> out;
        for (const auto& pkt :
            {p101[0], p103[0], p101[1], p103[1], p102[0], next, spare}) {
            REQUIRE(f.send(pkt));
            out.push_back(f.output);
        }
        TsStreamAudit audit;
        audit.inspect(out, {0x1000, 0x1001});
        REQUIRE_EQ(audit.invalid_packets, 0U);
        REQUIRE_EQ(audit.cc_errors, 0U);
        REQUIRE_EQ(audit.sections_by_pid[0x1000].size(), 1U);
        REQUIRE_EQ(audit.sections_by_pid[0x1000][0], long101);
        REQUIRE_EQ(audit.sections_by_pid[0x1001].size(), 2U);
        REQUIRE_EQ(audit.sections_by_pid[0x1001][0], long103);
        REQUIRE_EQ(audit.sections_by_pid[0x1001][1], short102);
        REQUIRE_EQ(audit.pcrs_by_pid[0x1001].size(), with_pcr ? 2U : 1U);
    }
}

TEST(reg_m01_service_filter_repairs_truncated_optional_fields)
{
    Fixture f;
    REQUIRE(f.send(pat));
    std::uint8_t cc = 0;
    const auto section =
        build_pmt_section(101, 1, 0x1000, std::array<std::uint16_t, 1> {0x100});
    for (const auto flags : {0x18U, 0x14U, 0x12U, 0x11U}) {
        auto pkt = packetize_section(
            0x1000, cc, section, std::array<std::uint64_t, 1> {90000})
                       .front();
        const auto expected = pkt;
        pkt[5] = static_cast<std::uint8_t>(flags);
        REQUIRE(f.send(pkt));
        REQUIRE_EQ(f.output, expected);
    }
    const auto clean = make_pcr_only_packet(0x1000, 3, 91000);
    for (auto length : {1U, 250U}) {
        auto malformed = clean;
        malformed[5] = 0x11;
        malformed[12] = static_cast<std::uint8_t>(length);
        malformed[13] = 0x80; // LTW needs two more bytes.
        REQUIRE(f.send(malformed));
        REQUIRE_EQ(f.output, clean);
    }
}

TEST(reg_m01_service_filter_combined_packet_counts_each_service_once)
{
    Fixture f("pid,service:101,102");
    REQUIRE(f.send(shared_pat));
    const auto first =
        build_pmt_section(101, 1, 0x1000, std::array<std::uint16_t, 1> {0x100});
    const auto second =
        build_pmt_section(102, 1, 0x1000, std::array<std::uint16_t, 1> {0x102});
    std::uint8_t cc = 0;
    auto packed = first;
    packed.insert(packed.end(), second.begin(), second.end());
    REQUIRE(f.send(packetize_section(
        0x1000, cc, packed, std::array<std::uint64_t, 1> {1000})
            .front()));
    const auto stats = f.filter.statistics();
    REQUIRE_EQ(stats.output_bytes, 376U);
    for (std::size_t i = 0; i < 2; ++i) {
        REQUIRE_EQ(stats.services[i].pmt_bytes, 188U);
        REQUIRE_EQ(stats.services[i].media_bytes, 0U);
    }
    // A repeat of 101 alone also supplies 102's clock.
    REQUIRE(f.send(packetize_section(
        0x1000, cc, first, std::array<std::uint64_t, 1> {2000})
            .front()));
    const auto repeated = f.filter.statistics();
    REQUIRE_EQ(repeated.output_bytes, 564U);
    REQUIRE_EQ(repeated.services[0].pmt_bytes, 376U);
    REQUIRE_EQ(repeated.services[0].media_bytes, 0U);
    REQUIRE_EQ(repeated.services[1].pmt_bytes, 188U);
    REQUIRE_EQ(repeated.services[1].media_bytes, 188U);
}

TEST(
    reg_m01_service_filter_two_complete_pat_sections_in_one_packet_cc_single_step)
{
    Fixture f("pid,service:101");

    // Build two complete PAT sections (version 0 then version 1) packed back
    // to back inside one 188-byte PID 0 TS packet.
    auto make_pat_section = [](std::uint8_t version) {
        std::vector<std::uint8_t> sec {
            0x00U, // table_id = PAT
            0xb0U,
            0x0dU, // section_length = 13 (5 + 4 + 4 CRC)
            0x00U,
            0x01U, // transport_stream_id = 1
            static_cast<std::uint8_t>(0xc1U | ((version & 0x1fU) << 1U)),
            0x00U,
            0x00U, // section_number, last_section_number
            0x00U,
            0x65U,
            0xf0U,
            0x00U, // program 101 -> PMT PID 0x1000
        };
        const auto crc = mpeg2_crc32(sec);
        sec.push_back(static_cast<std::uint8_t>((crc >> 24U) & 0xffU));
        sec.push_back(static_cast<std::uint8_t>((crc >> 16U) & 0xffU));
        sec.push_back(static_cast<std::uint8_t>((crc >> 8U) & 0xffU));
        sec.push_back(static_cast<std::uint8_t>(crc & 0xffU));
        return sec;
    };
    const auto pat_v0 = make_pat_section(0U);
    const auto pat_v1 = make_pat_section(1U);

    TsPacket packed_pat {};
    packed_pat.fill(0xffU);
    packed_pat[0] = 0x47U;
    packed_pat[1] = 0x40U; // PUSI=1, PID=0
    packed_pat[2] = 0x00U;
    packed_pat[3] = 0x10U; // payload only, CC=0
    packed_pat[4] = 0x00U; // pointer_field = 0
    std::copy(pat_v0.begin(), pat_v0.end(), packed_pat.begin() + 5);
    std::copy(
        pat_v1.begin(), pat_v1.end(), packed_pat.begin() + 5 + pat_v0.size());

    // Emitted PID 0 packet 1 must start at CC=0 (not skip to CC=1).
    REQUIRE(f.send(packed_pat));
    const std::uint8_t cc0 = static_cast<std::uint8_t>(f.output[3] & 0x0fU);
    REQUIRE_EQ(cc0, 0U);

    // Next PID 0 packet must advance cleanly to CC=1 (zero discontinuity).
    TsPacket single_pat = shared_pat;
    single_pat[3] = 0x11U;
    REQUIRE(f.send(single_pat));
    const std::uint8_t cc1 = static_cast<std::uint8_t>(f.output[3] & 0x0fU);
    REQUIRE_EQ(cc1, 1U);
}
