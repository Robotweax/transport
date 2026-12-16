#include "test.hpp"

#include "compat/service_filter.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "srt.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <string>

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
