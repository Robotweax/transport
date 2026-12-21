/* SPDX-License-Identifier: MIT */

#include "rtp_merge_engine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <vector>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::cerr << "CHECK failed at line " << __LINE__                   \
                      << ": " #cond "\n";                                      \
            std::exit(1);                                                      \
        }                                                                      \
    } while (false)

using namespace rtp_srt_gw;

namespace {

constexpr int64_t kUs = 1'000LL;
constexpr int64_t kMs = 1'000'000LL;

std::vector<uint8_t> make_rtp_ts(uint32_t ssrc, uint16_t seq,
    uint32_t ts = 90000U, size_t ts_pkts = 1U, uint8_t fill = 0xAAU,
    uint8_t pt = 33U)
{
    std::vector<uint8_t> p(12U + ts_pkts * 188U, fill);
    p[0] = 0x80U; // V=2, P=0, X=0, CC=0
    p[1] = static_cast<uint8_t>(pt & 0x7FU);
    p[2] = static_cast<uint8_t>((seq >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(seq & 0xFFU);
    p[4] = static_cast<uint8_t>((ts >> 24U) & 0xFFU);
    p[5] = static_cast<uint8_t>((ts >> 16U) & 0xFFU);
    p[6] = static_cast<uint8_t>((ts >> 8U) & 0xFFU);
    p[7] = static_cast<uint8_t>(ts & 0xFFU);
    p[8] = static_cast<uint8_t>((ssrc >> 24U) & 0xFFU);
    p[9] = static_cast<uint8_t>((ssrc >> 16U) & 0xFFU);
    p[10] = static_cast<uint8_t>((ssrc >> 8U) & 0xFFU);
    p[11] = static_cast<uint8_t>(ssrc & 0xFFU);
    for (size_t i = 0; i < ts_pkts; ++i) {
        p[12U + i * 188U] = 0x47U;
        p[12U + i * 188U + 1U] = static_cast<uint8_t>(seq & 0xFFU);
    }
    return p;
}

void test_header_validation()
{
    auto ok = make_rtp_ts(0x11223344U, 42U, 9000U, 7U);
    CHECK(ok.size() == 1328U);
    auto h = parse_rtp_header(ok.data(), ok.size(), true);
    CHECK(h.valid && h.version == 2U && h.payload_type == 33U && h.seq == 42U
        && h.ssrc == 0x11223344U && h.header_bytes == 12U
        && h.payload_bytes == 1316U);

    auto short_p = std::vector<uint8_t>(11U, 0x80U);
    CHECK(!parse_rtp_header(short_p.data(), short_p.size(), false).valid);

    auto bad_ver = ok;
    bad_ver[0] = 0x40U;
    CHECK(!parse_rtp_header(bad_ver.data(), bad_ver.size(), false).valid);

    auto bad_pt = make_rtp_ts(1U, 1U, 0U, 1U, 0U, 96U);
    CHECK(parse_rtp_header(bad_pt.data(), bad_pt.size(), false).valid);
    CHECK(!parse_rtp_header(bad_pt.data(), bad_pt.size(), true).valid);

    auto bad_sync = ok;
    bad_sync[12U + 188U] = 0x00U;
    CHECK(parse_rtp_header(bad_sync.data(), bad_sync.size(), false).valid);
    CHECK(!parse_rtp_header(bad_sync.data(), bad_sync.size(), true).valid);

    // Valid CSRC + extension + padding
    std::vector<uint8_t> ext(12U + 4U + 8U + 188U + 4U, 0x00U);
    ext[0] = 0xB1U; // V=2, P=1, X=1, CC=1
    ext[1] = 33U;
    ext[16U + 2U] = 0x00U;
    ext[16U + 3U] = 0x01U; // 1 x 32-bit word extension body
    ext[24U] = 0x47U;
    ext.back() = 4U; // 4 pad bytes
    auto he = parse_rtp_header(ext.data(), ext.size(), true);
    CHECK(he.valid && he.header_bytes == 24U && he.payload_bytes == 188U);
}

void test_wrap_dedup_and_reorder_immediate()
{
    std::vector<uint16_t> emitted;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 200;
    cfg.max_window_pkts = 64;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t* d, size_t, int, uint16_t, int64_t, bool,
                     int64_t, int64_t) {
        emitted.push_back(static_cast<uint16_t>(
            (static_cast<uint16_t>(d[2]) << 8U) | static_cast<uint16_t>(d[3])));
    };
    RtpMergeEngine eng(cfg, cb);

    const uint32_t ssrc = 0x52545701U;
    eng.on_packet(0, 10 * kMs, make_rtp_ts(ssrc, 65533U));
    eng.on_packet(1, 11 * kMs, make_rtp_ts(ssrc, 65533U)); // dup
    eng.on_packet(0, 12 * kMs, make_rtp_ts(ssrc, 65534U));
    eng.on_packet(0, 14 * kMs, make_rtp_ts(ssrc, 1U)); // fast leg ahead
    eng.on_packet(0, 15 * kMs, make_rtp_ts(ssrc, 2U));
    eng.on_packet(1, 16 * kMs, make_rtp_ts(ssrc, 0U)); // out-of-order fill
    eng.on_packet(1, 17 * kMs, make_rtp_ts(ssrc, 65535U)); // completes gap
    eng.on_packet(1, 18 * kMs, make_rtp_ts(ssrc, 3U));

    const std::vector<uint16_t> expect {65533U, 65534U, 65535U, 0U, 1U, 2U, 3U};
    CHECK(emitted == expect);
    const auto s = eng.stats();
    CHECK(s.emitted_total == 7U && s.duplicates_suppressed == 1U
        && s.missing_skipped_total == 0U && s.payload_conflict_count == 0U
        && s.emitted_only_seen[1] >= 2U);
}

void test_isolated_time_bound_immediate()
{
    std::vector<int64_t> emitted;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 100;
    cfg.max_window_pkts = 1024;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t, int64_t) {
        emitted.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    eng.on_packet(0, 0 * kMs, make_rtp_ts(1U, 100U));
    eng.on_packet(0, 10 * kMs, make_rtp_ts(1U, 102U)); // gap at 101
    eng.on_tick(109 * kMs);
    CHECK(emitted.size() == 1U);
    eng.on_tick(110 * kMs); // age == 100 ms -> skip 101, emit 102
    CHECK((emitted == std::vector<int64_t> {100, 102}));

    eng.on_packet(1, 120 * kMs, make_rtp_ts(1U, 101U));
    const auto s = eng.stats();
    CHECK(s.deadline_miss_time == 1U && s.deadline_miss_window == 0U
        && s.late_discards == 1U);
}

void test_isolated_packet_window_bound_immediate()
{
    std::vector<int64_t> emitted;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 10000;
    cfg.max_window_pkts = 4;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t, int64_t) {
        emitted.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    eng.on_packet(0, 0 * kMs, make_rtp_ts(1U, 10U)); // next_emit=11
    eng.on_packet(0, 1 * kMs, make_rtp_ts(1U, 12U)); // gap at 11
    eng.on_packet(0, 2 * kMs, make_rtp_ts(1U, 13U));
    eng.on_packet(0, 3 * kMs, make_rtp_ts(1U, 14U)); // highest-next = 3 < 4
    CHECK(emitted.size() == 1U);
    eng.on_packet(
        0, 4 * kMs, make_rtp_ts(1U, 15U)); // highest-next = 4 -> skip 11
    CHECK((emitted == std::vector<int64_t> {10, 12, 13, 14, 15}));
    const auto s = eng.stats();
    CHECK(s.deadline_miss_window == 1U && s.deadline_miss_time == 0U);
}

void test_conflict_detection_buffered_and_post_emit()
{
    int alarms = 0;
    std::vector<bool> after_flags;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 200;
    EngineCallbacks cb;
    cb.on_conflict = [&](const ConflictEvent& ev) {
        ++alarms;
        after_flags.push_back(ev.after_emit);
        CHECK(ev.diff_offset == 20U);
    };
    RtpMergeEngine eng(cfg, cb);

    auto p1a = make_rtp_ts(7U, 1U);
    auto p1b = p1a;
    p1b[20] ^= 0xFFU;
    eng.on_packet(0, 10 * kMs, p1a);
    eng.on_packet(1, 50 * kMs, p1b);

    auto p3a = make_rtp_ts(7U, 3U);
    auto p3b = p3a;
    p3b[20] ^= 0x01U;
    eng.on_packet(0, 60 * kMs, p3a);
    eng.on_packet(1, 61 * kMs, p3b);

    CHECK(alarms == 2);
    CHECK((after_flags == std::vector<bool> {true, false}));
    CHECK(eng.stats().payload_conflict_count == 2U);
}

void test_ssrc_restart_reject_vs_confirm()
{
    {
        EngineConfig cfg;
        cfg.playout_mode = PlayoutMode::immediate;
        CHECK(cfg.reanchor_policy == ReanchorPolicy::reject);
        RtpMergeEngine eng(cfg);
        eng.on_packet(0, 1 * kMs, make_rtp_ts(0xAAAAU, 1U));
        for (uint16_t s = 100U; s < 120U; ++s) {
            eng.on_packet(0, (2 + s) * kMs, make_rtp_ts(0xBBBBU, s));
        }
        const auto st = eng.stats();
        CHECK(st.emitted_total == 1U && st.reanchor_count == 0U
            && st.stale_gen_rejected == 20U);
    }
    {
        int reanchors = 0;
        EngineConfig cfg;
        cfg.playout_mode = PlayoutMode::immediate;
        cfg.reanchor_policy = ReanchorPolicy::confirm;
        cfg.reanchor_confirm_pkts = 4;
        EngineCallbacks cb;
        cb.on_reanchor = [&](const ReanchorEvent& ev) {
            ++reanchors;
            CHECK(ev.old_ssrc == 0xAAAAU && ev.new_ssrc == 0xBBBBU
                && ev.new_seq0 == 50U);
        };
        RtpMergeEngine eng(cfg, cb);
        eng.on_packet(0, 1 * kMs, make_rtp_ts(0xAAAAU, 1U));
        eng.on_packet(0, 2 * kMs, make_rtp_ts(0xBBBBU, 50U));
        eng.on_packet(1, 2 * kMs, make_rtp_ts(0xBBBBU, 50U)); // dup
        eng.on_packet(0, 3 * kMs, make_rtp_ts(0xBBBBU, 51U));
        eng.on_packet(0, 4 * kMs, make_rtp_ts(0xBBBBU, 52U));
        CHECK(eng.stats().reanchor_count == 0U);
        eng.on_packet(0, 5 * kMs, make_rtp_ts(0xBBBBU, 53U)); // 4th -> reanchor
        CHECK(reanchors == 1 && eng.stats().active_generation == 1U
            && eng.stats().emitted_total == 5U);
        eng.on_packet(1, 6 * kMs, make_rtp_ts(0xAAAAU, 2U));
        CHECK(eng.stats().stale_gen_rejected == 1U);
    }
}

void test_failover_primary_leg_and_failback()
{
    std::vector<int> legs;
    EngineConfig cfg;
    cfg.strategy = Strategy::failover;
    cfg.primary_leg = 0;
    cfg.failover_silence_ms = 100;
    cfg.failback_ms = 200;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int leg, uint16_t, int64_t, bool,
                     int64_t, int64_t) {
        legs.push_back(leg);
    };
    RtpMergeEngine eng(cfg, cb);

    eng.on_packet(1, 10 * kMs, make_rtp_ts(9U, 1U));
    CHECK(legs.empty());
    eng.on_packet(0, 11 * kMs, make_rtp_ts(9U, 1U));
    CHECK(eng.stats().initial_active_leg == 0 && legs.back() == 0);

    eng.on_packet(1, 111 * kMs, make_rtp_ts(9U, 3U));
    CHECK(eng.stats().failover_switches == 1U && legs.back() == 1
        && eng.stats().missing_skipped_total == 1U);

    eng.on_packet(0, 200 * kMs, make_rtp_ts(9U, 4U));
    CHECK(eng.stats().active_leg == 1);
    eng.on_packet(0, 400 * kMs, make_rtp_ts(9U, 5U));
    CHECK(eng.stats().failback_switches == 1U && eng.stats().active_leg == 0);
}

void test_bounded_quantile_ring_and_ambiguous_jump()
{
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.quantile_window = 16U;
    cfg.max_seq_jump = 100;
    RtpMergeEngine eng(cfg);
    for (uint16_t i = 0U; i < 64U; ++i) {
        eng.on_packet(0, static_cast<int64_t>(i) * kMs, make_rtp_ts(42U, i));
    }
    eng.on_packet(0, 100 * kMs, make_rtp_ts(42U, 5000U));
    const auto s = eng.stats();
    CHECK(s.emitted_total == 64U && s.ambiguous_jump_rejected == 1U);
    CHECK(s.incremental_merge_delay_ms.total_count == 64U
        && s.incremental_merge_delay_ms.window_count == 16U);
}

// ============================================================================
// Phase A: 90 kHz RTP-timestamp playout & dejitter clock tests
// ============================================================================

void test_rtp_ts_32bit_wraparound_and_equal_ts()
{
    std::vector<std::pair<int64_t, int64_t>> emitted; // (ext_seq, emit_ns)
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 100;
    cfg.hold_ms = 200;
    cfg.max_window_pkts = 256;
    cfg.drift_tracking = false;

    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t emit_ns, int64_t) {
        emitted.emplace_back(ext, emit_ns);
    };
    RtpMergeEngine eng(cfg, cb);

    // Cross 32-bit 90 kHz timestamp wrap (0xFFFF_FF4C -> 0x0000_00B4) at 2 ms
    // intervals (180 ticks per packet), plus two packets sharing identical TS.
    const uint32_t ts0 = 0xFFFF'FF4CU; // 180 ticks before 2^32
    eng.on_packet(0, 0 * kMs, make_rtp_ts(0x55U, 10U, ts0));
    eng.on_packet(
        0, 2 * kMs, make_rtp_ts(0x55U, 11U, ts0 + 180U)); // exact 0x00000000
    eng.on_packet(0, 4 * kMs, make_rtp_ts(0x55U, 12U, ts0 + 360U)); // +180
    eng.on_packet(0, 4 * kMs,
        make_rtp_ts(0x55U, 13U, ts0 + 360U)); // identical TS (dt==0)
    // Out-of-order late arrival before wrap while ts_ref already crossed 0
    eng.on_packet(0, 6 * kMs, make_rtp_ts(0x55U, 15U, ts0 + 540U));
    eng.on_packet(
        1, 7 * kMs, make_rtp_ts(0x55U, 14U, ts0 + 450U)); // +1 ms after 13

    CHECK(emitted.empty());
    CHECK(eng.next_deadline_ns().has_value());
    CHECK(*eng.next_deadline_ns() == 100 * kMs);

    // Step virtual clock through scheduled deadlines
    for (int64_t t = 99 * kMs; t <= 110 * kMs; t += 1 * kMs) {
        eng.on_tick(t);
    }

    CHECK(emitted.size() == 6U);
    CHECK(emitted[0].first == 10 && emitted[0].second == 100 * kMs);
    CHECK(emitted[1].first == 11 && emitted[1].second == 102 * kMs);
    CHECK(emitted[2].first == 12 && emitted[2].second == 104 * kMs);
    CHECK(emitted[3].first == 13
        && emitted[3].second == 104 * kMs); // monotonic dt==0
    CHECK(emitted[4].first == 14 && emitted[4].second == 105 * kMs);
    CHECK(emitted[5].first == 15 && emitted[5].second == 106 * kMs);
    CHECK(eng.stats().ts_jump_rejected == 0U);
    CHECK(eng.stats().missing_skipped_total == 0U);
}

void test_rtp_ts_b3a_asymmetric_recovery_no_burst()
{
    // Simulate B3a: 20 Mbit/s CBR (~500 us / 45 ticks per pkt), Leg A = 0 ms skew,
    // Leg B = +200 ms skew. Leg A drops packets 200..599 (200 ms outage) and then
    // returns. In immediate mode this dumped ~400 packets in one burst; in rtp-ts
    // mode with playout_delay_ms = 250 ms, output pacing must remain smooth CBR!
    std::vector<int64_t> emit_times;
    std::vector<int64_t> emit_seqs;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 250;
    cfg.hold_ms = 350;
    cfg.max_window_pkts = 2048;
    cfg.drift_tracking = true;

    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t emit_ns, int64_t) {
        emit_times.push_back(emit_ns);
        emit_seqs.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    constexpr int kTotalPkts = 1200;
    constexpr int64_t kStepNs = 500 * kUs; // 2000 pps
    constexpr uint32_t kStepTicks = 45U; // 500 us @ 90 kHz
    constexpr int64_t kSkewB = 200 * kMs;

    struct Event {
        int64_t t_ns;
        int leg;
        int idx;
    };
    std::vector<Event> events;
    events.reserve(static_cast<size_t>(kTotalPkts) * 2U);
    for (int i = 0; i < kTotalPkts; ++i) {
        const int64_t t0 = static_cast<int64_t>(i) * kStepNs;
        if (i < 200 || i >= 600) {
            events.push_back({t0, 0, i});
        }
        events.push_back({t0 + kSkewB, 1, i});
    }
    std::sort(events.begin(), events.end(), [](const Event& a, const Event& b) {
        return a.t_ns < b.t_ns;
    });

    size_t ev_idx = 0;
    const int64_t end_ns =
        static_cast<int64_t>(kTotalPkts) * kStepNs + 300 * kMs;
    int64_t now = 0;
    while (now <= end_ns) {
        const auto dl = eng.next_deadline_ns();
        const int64_t next_ev =
            (ev_idx < events.size()) ? events[ev_idx].t_ns : end_ns + 1;
        const int64_t next_dl = dl.has_value() ? *dl : end_ns + 1;
        now = std::min(next_ev, next_dl);
        if (now > end_ns) {
            break;
        }
        while (ev_idx < events.size() && events[ev_idx].t_ns <= now) {
            const auto& e = events[ev_idx++];
            eng.on_packet(e.leg, e.t_ns,
                make_rtp_ts(0xB3AU, static_cast<uint16_t>(e.idx),
                    static_cast<uint32_t>(e.idx) * kStepTicks));
        }
        eng.on_tick(now);
    }

    CHECK(emit_seqs.size() == static_cast<size_t>(kTotalPkts));
    for (int i = 0; i < kTotalPkts; ++i) {
        CHECK(emit_seqs[static_cast<size_t>(i)] == i);
    }
    // Verify smooth CBR inter-packet spacing (no gap-closure micro-burst!)
    int64_t min_gap = kMs * 1000;
    int64_t max_gap = 0;
    for (size_t i = 1; i < emit_times.size(); ++i) {
        const int64_t gap = emit_times[i] - emit_times[i - 1U];
        if (gap < min_gap) {
            min_gap = gap;
        }
        if (gap > max_gap) {
            max_gap = gap;
        }
    }
    // Exact 500 us spacing across the entire 200 ms Leg A outage & recovery!
    CHECK(min_gap >= 490 * kUs && max_gap <= 510 * kUs);
    const auto s = eng.stats();
    CHECK(s.missing_skipped_total == 0U && s.playout_late_emissions == 0U);
}

void test_rtp_ts_drift_tracking_100ppm_and_outage_immunity()
{
    // Part 1: +100 ppm sender clock drift over 300 seconds (~60,000 packets at
    // 200 pps / 5 ms spacing). Without drift tracking, +30 ms of drift would
    // accumulate; with drift tracking, late emissions stay 0 and base tracks
    // cleanly within +/- 2 ms of the +30 ms total drift.
    {
        EngineConfig cfg;
        cfg.playout_mode = PlayoutMode::rtp_ts;
        cfg.playout_delay_ms = 80;
        cfg.hold_ms = 200;
        cfg.max_window_pkts = 1024;
        cfg.drift_tracking = true;
        RtpMergeEngine eng(cfg);

        constexpr int kPkts = 60000; // 300 s at 5 ms spacing
        constexpr int64_t kNominalStepNs = 5 * kMs;
        constexpr uint32_t kStepTicks = 450U; // 5 ms @ 90 kHz
        // Receiver monotonic clock runs +100 ppm faster than sender RTP clock
        // (arrival offset increases by +500 ns per 5 ms packet -> +30 ms total).
        constexpr int64_t kDriftPerPktNs = 500LL;

        for (int i = 0; i < kPkts; ++i) {
            const int64_t rx_ns =
                static_cast<int64_t>(i) * (kNominalStepNs + kDriftPerPktNs);
            eng.on_packet(0, rx_ns,
                make_rtp_ts(0xD1FU, static_cast<uint16_t>(i & 0xFFFF),
                    static_cast<uint32_t>(i) * kStepTicks));
            eng.on_tick(rx_ns);
        }
        eng.flush_eos(
            static_cast<int64_t>(kPkts) * (kNominalStepNs + kDriftPerPktNs)
            + 200 * kMs);
        const auto s = eng.stats();
        CHECK(s.emitted_total == static_cast<uint64_t>(kPkts));
        CHECK(s.missing_skipped_total == 0U);
        CHECK(s.playout_late_emissions == 0U);
        CHECK(s.drift_correction_count > 0U);
        CHECK(std::abs(s.total_drift_correction_ms - 30.0) < 2.5);
    }

    // Part 2: 800 ms fast-leg outage with +200 ms slower Leg B must not slew
    // the playout clock base by more than 1 ms.
    {
        EngineConfig cfg;
        cfg.playout_mode = PlayoutMode::rtp_ts;
        cfg.playout_delay_ms = 250;
        cfg.hold_ms = 350;
        cfg.max_window_pkts = 2048;
        cfg.drift_tracking = true;
        RtpMergeEngine eng(cfg);

        // 2000 pps (500 us / 45 ticks), 4000 packets = 2.0 s total;
        // Leg A out during [0.6 s, 1.4 s] (800 ms), Leg B at +200 ms.
        constexpr int kPkts = 4000;
        constexpr int64_t kStepNs = 500 * kUs;
        constexpr uint32_t kStepTicks = 45U;
        constexpr int64_t kSkewB = 200 * kMs;
        struct Ev {
            int64_t t;
            int leg;
            int i;
        };
        std::vector<Ev> evs;
        for (int i = 0; i < kPkts; ++i) {
            const int64_t t0 = static_cast<int64_t>(i) * kStepNs;
            if (i < 1200 || i >= 2800) {
                evs.push_back({t0, 0, i});
            }
            evs.push_back({t0 + kSkewB, 1, i});
        }
        std::sort(evs.begin(), evs.end(), [](const Ev& a, const Ev& b) {
            return a.t < b.t;
        });
        for (const auto& e : evs) {
            eng.on_packet(e.leg, e.t,
                make_rtp_ts(0x800U, static_cast<uint16_t>(e.i),
                    static_cast<uint32_t>(e.i) * kStepTicks));
            eng.on_tick(e.t);
        }
        eng.flush_eos(static_cast<int64_t>(kPkts) * kStepNs + 400 * kMs);
        const auto s = eng.stats();
        CHECK(s.emitted_total == static_cast<uint64_t>(kPkts));
        CHECK(s.missing_skipped_total == 0U);
        CHECK(std::abs(s.total_drift_correction_ms) <= 1.5);
    }
}

void test_rtp_ts_playout_gap_skip_and_ts_jump_reject()
{
    std::vector<int64_t> emitted;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 100;
    cfg.hold_ms = 500; // larger than playout_delay_ms
    cfg.max_ts_jump_ms = 5000;
    cfg.drift_tracking = false;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t, int64_t) {
        emitted.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    // Seq 10 at t=0, seq 11 missing permanently, seq 12 at t=10 ms (900 ticks).
    eng.on_packet(0, 0 * kMs, make_rtp_ts(1U, 10U, 90000U));
    eng.on_packet(0, 10 * kMs, make_rtp_ts(1U, 12U, 90900U));
    // Bogus +30 s timestamp jump on seq 13 -> rejected fail-closed.
    eng.on_packet(0, 20 * kMs, make_rtp_ts(1U, 13U, 90000U + 30U * 90000U));
    CHECK(eng.stats().ts_jump_rejected == 1U);

    eng.on_tick(100 * kMs); // emits seq 10
    CHECK((emitted == std::vector<int64_t> {10}));
    eng.on_tick(109 * kMs); // seq 12 not due until 110 ms
    CHECK((emitted == std::vector<int64_t> {10}));
    eng.on_tick(
        110 * kMs); // seq 12 reaches playout deadline -> skip 11, emit 12
    CHECK((emitted == std::vector<int64_t> {10, 12}));
    const auto s = eng.stats();
    CHECK(s.deadline_miss_playout == 1U && s.missing_skipped_total == 1U);
}

void test_rtp_ts_reanchor_resets_playout_clock()
{
    std::vector<int64_t> emitted;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 50;
    cfg.hold_ms = 100;
    cfg.reanchor_policy = ReanchorPolicy::confirm;
    cfg.reanchor_confirm_pkts = 2;
    cfg.drift_tracking = false;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t, int64_t) {
        emitted.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    // Old SSRC at TS=1000
    eng.on_packet(0, 0 * kMs, make_rtp_ts(0x1111U, 1U, 1000U));
    eng.on_tick(50 * kMs);
    CHECK((emitted == std::vector<int64_t> {1}));

    // New SSRC with totally different random initial RTP timestamp (+600 s away)
    const uint32_t new_ts = 1000U + 600U * 90000U;
    eng.on_packet(0, 60 * kMs, make_rtp_ts(0x2222U, 500U, new_ts));
    eng.on_packet(0, 65 * kMs, make_rtp_ts(0x2222U, 501U, new_ts + 450U));
    CHECK(
        eng.stats().reanchor_count == 1U && eng.stats().ts_jump_rejected == 0U);
    eng.on_tick(110 * kMs); // 60 ms + 50 ms playout -> emits 500
    CHECK((emitted == std::vector<int64_t> {1, 500}));
    eng.on_tick(115 * kMs); // emits 501
    CHECK((emitted == std::vector<int64_t> {1, 500, 501}));
}

void test_reanchor_confirm_survives_loss_with_skewed_legs()
{
    // Leg B runs three packets behind leg A. One packet lost on leg A while
    // the new SSRC is being confirmed must not let the two legs keep
    // resetting each other's candidate run.
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.reanchor_policy = ReanchorPolicy::confirm;
    RtpMergeEngine eng(cfg);
    int64_t t = 1000 * kMs;
    for (uint16_t i = 0U; i < 50U; ++i) {
        eng.on_packet(0, t, make_rtp_ts(1U, i, i * 90U));
        eng.on_packet(1, t + kMs / 2, make_rtp_ts(1U, i, i * 90U));
        t += kMs;
    }
    const uint16_t count = 400U;
    for (uint16_t i = 0U; i < count; ++i) {
        if (i != 5U) {
            eng.on_packet(0, t,
                make_rtp_ts(2U, static_cast<uint16_t>(1000U + i), i * 90U));
        }
        if (i >= 3U) {
            eng.on_packet(1, t + kMs / 2,
                make_rtp_ts(
                    2U, static_cast<uint16_t>(1000U + i - 3U), (i - 3U) * 90U));
        }
        t += kMs;
    }
    const auto s = eng.stats();
    CHECK(s.reanchor_count == 1U && s.active_ssrc == 2U);
    CHECK(s.emitted_total == 50U + count);
    CHECK(s.missing_skipped_total == 0U);
}

void test_rtp_ts_discontinuity_rebase_follows_reanchor_policy()
{
    const uint32_t jump = 20U * 90000U; // 20 s, beyond the 10 s default
    for (const bool confirm : {false, true}) {
        int rebases = 0;
        EngineConfig cfg;
        cfg.playout_delay_ms = 20;
        cfg.hold_ms = 20;
        cfg.drift_tracking = false;
        cfg.reanchor_policy =
            confirm ? ReanchorPolicy::confirm : ReanchorPolicy::reject;
        EngineCallbacks cb;
        cb.on_reanchor = [&](const ReanchorEvent& ev) {
            ++rebases;
            CHECK(
                ev.old_ssrc == 1U && ev.new_ssrc == 1U && ev.new_seq0 == 101U);
        };
        RtpMergeEngine eng(cfg, cb);
        int64_t t = 1000 * kMs;
        uint32_t ts = 5000U;
        auto feed = [&](uint16_t seq, uint32_t rtp_ts) {
            eng.on_packet(0, t, make_rtp_ts(1U, seq, rtp_ts));
            eng.on_tick(t);
            t += kMs;
        };
        for (uint16_t seq = 0U; seq < 50U; ++seq, ts += 90U) {
            feed(seq, ts);
        }
        // One packet with a wild timestamp is noise under either policy.
        feed(50U, ts + jump);
        ts += 90U;
        for (uint16_t seq = 51U; seq < 101U; ++seq, ts += 90U) {
            feed(seq, ts);
        }
        CHECK(rebases == 0 && eng.stats().ts_jump_rejected == 1U);
        // The source moves to a new timestamp base and stays there.
        ts += jump;
        for (uint16_t seq = 101U; seq < 301U; ++seq, ts += 90U) {
            feed(seq, ts);
        }
        eng.on_tick(t + 1000 * kMs);
        const auto s = eng.stats();
        if (confirm) {
            CHECK(rebases == 1 && s.reanchor_count == 1U);
            CHECK(s.active_ssrc == 1U && s.active_generation == 1U);
            CHECK(s.emitted_total == 300U); // all but the noise packet
            CHECK(s.stale_gen_rejected == 0U);
        } else {
            CHECK(rebases == 0 && s.reanchor_count == 0U);
            CHECK(s.emitted_total == 100U && s.ts_jump_rejected == 201U);
        }
    }
}

void test_rtp_ts_window_overflow_releases_only_the_excess()
{
    // 1,000 packets/s against a 64-packet window and a 300 ms playout delay:
    // the window fills long before the first packet is due.
    size_t burst = 0;
    size_t max_burst = 0;
    int64_t last_emit_ns = -1;
    int64_t max_gap_ns = 0;
    EngineConfig cfg;
    cfg.max_window_pkts = 64;
    cfg.drift_tracking = false;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t, bool,
                     int64_t emit_ns, int64_t) {
        if (emit_ns == last_emit_ns) {
            ++burst;
        } else {
            burst = 1U;
            if (last_emit_ns >= 0) {
                max_gap_ns = std::max(max_gap_ns, emit_ns - last_emit_ns);
            }
        }
        max_burst = std::max(max_burst, burst);
        last_emit_ns = emit_ns;
    };
    RtpMergeEngine eng(cfg, cb);
    int64_t t = 1000 * kMs;
    for (uint16_t i = 0U; i < 2000U; ++i) {
        eng.on_packet(0, t, make_rtp_ts(1U, i, i * 90U));
        eng.on_tick(t);
        t += kMs;
    }
    const auto s = eng.stats();
    CHECK(max_burst <= 2U && max_gap_ns <= 2 * kMs);
    CHECK(s.peak_queue_pkts <= 64U && s.current_queue_pkts <= 64U);
    CHECK(s.playout_window_evictions > 0U && s.missing_skipped_total == 0U);
    CHECK(s.emitted_total + s.current_queue_pkts == 2000U);
}

void test_same_ssrc_sequence_restart_reject_vs_confirm()
{
    for (const PlayoutMode mode :
        {PlayoutMode::immediate, PlayoutMode::rtp_ts}) {
        for (const bool confirm : {false, true}) {
            int reanchors = 0;
            EngineConfig cfg;
            cfg.playout_mode = mode;
            cfg.playout_delay_ms = 20;
            cfg.hold_ms = 20;
            cfg.max_seq_jump = 1000;
            cfg.reanchor_confirm_pkts = 4;
            cfg.drift_tracking = false;
            cfg.reanchor_policy =
                confirm ? ReanchorPolicy::confirm : ReanchorPolicy::reject;
            EngineCallbacks cb;
            cb.on_reanchor = [&](const ReanchorEvent& ev) {
                ++reanchors;
                CHECK(ev.old_ssrc == 0x5555U && ev.new_ssrc == 0x5555U
                    && ev.new_seq0 == 30000U);
            };
            RtpMergeEngine eng(cfg, cb);
            int64_t t = 1000 * kMs;
            uint32_t ts = 9000U;
            auto feed = [&](int leg, uint16_t seq, uint32_t rtp_ts) {
                eng.on_packet(leg, t, make_rtp_ts(0x5555U, seq, rtp_ts));
                eng.on_tick(t);
                t += kMs;
            };
            for (uint16_t seq = 10U; seq < 30U; ++seq, ts += 90U) {
                feed(0, seq, ts);
            }
            // A single stray sequence jump is noise under either policy.
            feed(0, 35000U, ts + 90U);
            CHECK(reanchors == 0 && eng.stats().ambiguous_jump_rejected == 1U);

            // Sustained restart on the same SSRC with a brand-new sequence base
            // and a brand-new timestamp base across both legs (with skew).
            uint32_t new_ts = ts + 600U * 90000U;
            for (uint16_t i = 0U; i < 40U; ++i, new_ts += 90U) {
                const uint16_t seq = static_cast<uint16_t>(30000U + i);
                if (i != 2U) {
                    feed(0, seq, new_ts);
                }
                if (i >= 1U) {
                    const uint16_t b_seq =
                        static_cast<uint16_t>(30000U + i - 1U);
                    eng.on_packet(
                        1, t, make_rtp_ts(0x5555U, b_seq, new_ts - 90U));
                    eng.on_tick(t);
                }
            }
            // Feed the final leg-1 packet for i=39 as well.
            eng.on_packet(1, t, make_rtp_ts(0x5555U, 30039U, new_ts - 90U));
            eng.on_tick(t + 1000 * kMs);
            const auto s = eng.stats();
            if (confirm) {
                CHECK(reanchors == 1 && s.reanchor_count == 1U);
                CHECK(s.active_ssrc == 0x5555U && s.active_generation == 1U);
                CHECK(s.emitted_total == 60U);
                CHECK(s.missing_skipped_total == 0U);
                CHECK(s.stale_gen_rejected == 0U);
            } else {
                CHECK(reanchors == 0 && s.reanchor_count == 0U);
                CHECK(s.emitted_total == 20U);
                CHECK(s.ambiguous_jump_rejected > 1U);
            }
        }
    }
}

void test_failover_reanchor_ssrc_and_sequence_restart()
{
    for (const bool confirm : {false, true}) {
        // 1. SSRC change in failover mode (primary leg healthy).
        {
            int reanchors = 0;
            EngineConfig cfg;
            cfg.strategy = Strategy::failover;
            cfg.primary_leg = 0;
            cfg.failover_silence_ms = 100;
            cfg.reanchor_confirm_pkts = 3;
            cfg.reanchor_policy =
                confirm ? ReanchorPolicy::confirm : ReanchorPolicy::reject;
            EngineCallbacks cb;
            cb.on_reanchor = [&](const ReanchorEvent& ev) {
                ++reanchors;
                CHECK(ev.old_ssrc == 0x1001U && ev.new_ssrc == 0x2002U
                    && ev.new_seq0 == 500U);
            };
            RtpMergeEngine eng(cfg, cb);
            int64_t t = 10 * kMs;
            for (uint16_t seq = 1U; seq <= 5U; ++seq, t += kMs) {
                eng.on_packet(0, t, make_rtp_ts(0x1001U, seq));
            }
            for (uint16_t i = 0U; i < 6U; ++i, t += kMs) {
                const uint16_t seq = static_cast<uint16_t>(500U + i);
                eng.on_packet(1, t, make_rtp_ts(0x2002U, seq));
                eng.on_packet(0, t + kMs / 2, make_rtp_ts(0x2002U, seq));
            }
            const auto s = eng.stats();
            if (confirm) {
                CHECK(reanchors == 1 && s.reanchor_count == 1U);
                CHECK(s.active_ssrc == 0x2002U && s.active_generation == 1U);
                CHECK(s.active_leg == 0 && s.failover_switches == 0U);
                CHECK(s.emitted_total == 11U && s.missing_skipped_total == 0U);
                // Retired old SSRC stays rejected.
                eng.on_packet(0, t + kMs, make_rtp_ts(0x1001U, 6U));
                CHECK(eng.stats().stale_gen_rejected == 1U);
            } else {
                CHECK(reanchors == 0 && s.reanchor_count == 0U);
                CHECK(s.emitted_total == 5U && s.stale_gen_rejected == 12U);
            }
        }

        // 2. Same-SSRC sequence restart in failover mode after primary silence.
        {
            int reanchors = 0;
            EngineConfig cfg;
            cfg.strategy = Strategy::failover;
            cfg.primary_leg = 0;
            cfg.failover_silence_ms = 100;
            cfg.max_seq_jump = 1000;
            cfg.reanchor_confirm_pkts = 3;
            cfg.reanchor_policy =
                confirm ? ReanchorPolicy::confirm : ReanchorPolicy::reject;
            EngineCallbacks cb;
            cb.on_reanchor = [&](const ReanchorEvent& ev) {
                ++reanchors;
                CHECK(ev.old_ssrc == 0x3003U && ev.new_ssrc == 0x3003U
                    && ev.new_seq0 == 25000U);
            };
            RtpMergeEngine eng(cfg, cb);
            int64_t t = 10 * kMs;
            for (uint16_t seq = 1U; seq <= 5U; ++seq, t += kMs) {
                eng.on_packet(0, t, make_rtp_ts(0x3003U, seq));
            }
            // Single stray jump packet stays noise.
            eng.on_packet(0, t, make_rtp_ts(0x3003U, 45000U));
            CHECK(reanchors == 0 && eng.stats().ambiguous_jump_rejected == 1U);

            // Primary goes silent beyond failover_silence_ms; backup brings a
            // restarted same-SSRC sequence base.
            t += 200 * kMs;
            for (uint16_t i = 0U; i < 6U; ++i, t += kMs) {
                eng.on_packet(1, t,
                    make_rtp_ts(0x3003U, static_cast<uint16_t>(25000U + i)));
            }
            const auto s = eng.stats();
            if (confirm) {
                CHECK(reanchors == 1 && s.reanchor_count == 1U);
                CHECK(s.active_ssrc == 0x3003U && s.active_generation == 1U);
                CHECK(s.active_leg == 1 && s.failover_switches == 1U);
                CHECK(s.emitted_total == 11U && s.missing_skipped_total == 0U);
            } else {
                CHECK(reanchors == 0 && s.reanchor_count == 0U);
                CHECK(s.emitted_total == 5U && s.ambiguous_jump_rejected == 7U);
            }
        }
    }
}

void test_sequence_restart_ignores_late_packets_of_the_old_base()
{
    // Leg 1 trails leg 0 by more than reanchor_confirm_pkts. Its remaining
    // old-base packets arrive after the restart was confirmed and must not
    // start another generation on the retired sequence base.
    int reanchors = 0;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 20;
    cfg.max_seq_jump = 1000;
    cfg.reanchor_confirm_pkts = 4;
    cfg.drift_tracking = false;
    cfg.reanchor_policy = ReanchorPolicy::confirm;
    EngineCallbacks cb;
    cb.on_reanchor = [&](const ReanchorEvent& ev) {
        ++reanchors;
        CHECK(ev.new_seq0 == (reanchors == 1 ? 30000U : 60U));
    };
    RtpMergeEngine eng(cfg, cb);
    int64_t t = 1000 * kMs;
    auto feed = [&](int leg, uint16_t seq) {
        eng.on_packet(leg, t, make_rtp_ts(0x7777U, seq));
        eng.on_tick(t);
        t += kMs;
    };
    for (uint16_t seq = 10U; seq < 50U; ++seq) {
        feed(0, seq);
        if (seq < 30U) {
            feed(1, seq);
        }
    }
    for (uint16_t i = 0U; i < 8U; ++i) {
        feed(0, static_cast<uint16_t>(30000U + i));
    }
    CHECK(reanchors == 1);
    for (uint16_t seq = 30U; seq < 50U; ++seq) {
        feed(1, seq);
    }
    for (uint16_t i = 8U; i < 20U; ++i) {
        feed(0, static_cast<uint16_t>(30000U + i));
    }
    eng.on_tick(t + 1000 * kMs);
    const auto s = eng.stats();
    CHECK(reanchors == 1 && s.reanchor_count == 1U);
    CHECK(s.active_generation == 1U);
    CHECK(s.emitted_total == 60U);

    // The retired base is only held back for a while: a later restart that
    // lands on it is confirmed again.
    t += 60'000 * kMs;
    for (uint16_t i = 0U; i < 8U; ++i) {
        feed(0, static_cast<uint16_t>(60U + i));
    }
    CHECK(reanchors == 2 && eng.stats().reanchor_count == 2U);
}

void test_ssrc_adoption_keeps_the_confirmed_run_after_a_distant_stray()
{
    int reanchors = 0;
    EngineConfig cfg;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 20;
    cfg.reanchor_confirm_pkts = 8;
    cfg.drift_tracking = false;
    cfg.reanchor_policy = ReanchorPolicy::confirm;
    EngineCallbacks cb;
    cb.on_reanchor = [&](const ReanchorEvent& ev) {
        ++reanchors;
        CHECK(ev.new_ssrc == 0x2002U && ev.new_seq0 == 1098U);
    };
    RtpMergeEngine eng(cfg, cb);
    int64_t t = 1000 * kMs;
    auto feed = [&](uint32_t ssrc, uint16_t seq) {
        eng.on_packet(0, t, make_rtp_ts(ssrc, seq));
        eng.on_tick(t);
        t += kMs;
    };
    for (uint16_t seq = 1U; seq <= 5U; ++seq) {
        feed(0x1001U, seq);
    }
    // One stray packet of the new SSRC far before the run that confirms it.
    feed(0x2002U, 1000U);
    // A reordered packet just before the run is kept.
    feed(0x2002U, 1098U);
    for (uint16_t i = 0U; i < 8U; ++i) {
        feed(0x2002U, static_cast<uint16_t>(1100U + i));
    }
    eng.on_tick(t + 1000 * kMs);
    const auto s = eng.stats();
    CHECK(reanchors == 1 && s.reanchor_count == 1U);
    CHECK(s.active_ssrc == 0x2002U);
    CHECK(s.emitted_total == 5U + 9U);
}

// ============================================================================
// Phase B: Static weighted striping and non-duplicated stripe reassembly tests
// ============================================================================

void test_weighted_splitter_ratios_and_smoothness()
{
    // 50/50 alternates strictly A, B, A, B...
    {
        WeightedSplitter sp(50, 50);
        int cnt_a = 0;
        int cnt_b = 0;
        int prev = -1;
        for (int i = 0; i < 100; ++i) {
            const int leg = sp.next_leg();
            CHECK(leg != prev);
            prev = leg;
            if (leg == 0) {
                ++cnt_a;
            } else {
                ++cnt_b;
            }
        }
        CHECK(cnt_a == 50 && cnt_b == 50);
    }

    // 70/30 delivers exact 70/30 over 100 packets with max run <= 3 on A, 1 on B
    {
        WeightedSplitter sp(70, 30);
        int cnt_a = 0;
        int cnt_b = 0;
        int run_a = 0;
        int run_b = 0;
        int max_run_a = 0;
        int max_run_b = 0;
        for (int i = 0; i < 100; ++i) {
            const int leg = sp.next_leg();
            if (leg == 0) {
                ++cnt_a;
                ++run_a;
                run_b = 0;
                max_run_a = std::max(max_run_a, run_a);
            } else {
                ++cnt_b;
                ++run_b;
                run_a = 0;
                max_run_b = std::max(max_run_b, run_b);
            }
        }
        CHECK(cnt_a == 70 && cnt_b == 30);
        CHECK(max_run_a <= 3 && max_run_b == 1);
    }
}

void test_stripe_asymmetric_rtt_reassembly_and_accounting()
{
    // 70/30 weighted split across Leg A (0 ms skew) and Leg B (+100 ms skew),
    // 20 Mbit/s CBR (500 us / 45 ticks per packet). RX --strategy stripe with
    // --playout-mode rtp-ts and playout_delay_ms=160 must reassemble 100%
    // lossless in smooth CBR order with duplicates_suppressed == 0 and
    // merge_recovered_from == 0 (non-duplicated accounting).
    std::vector<int64_t> emit_times;
    std::vector<int64_t> emit_seqs;
    EngineConfig cfg;
    cfg.strategy = Strategy::stripe;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 160;
    cfg.hold_ms = 250;
    cfg.max_window_pkts = 2048;
    cfg.drift_tracking = true;

    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t emit_ns, int64_t) {
        emit_times.push_back(emit_ns);
        emit_seqs.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    WeightedSplitter sp(70, 30);
    constexpr int kTotal = 1000;
    constexpr int64_t kStepNs = 500 * kUs;
    constexpr uint32_t kStepTicks = 45U;
    constexpr int64_t kSkewB = 100 * kMs;

    struct Ev {
        int64_t t_ns;
        int leg;
        int idx;
    };
    std::vector<Ev> evs;
    evs.reserve(kTotal);
    for (int i = 0; i < kTotal; ++i) {
        const int leg = sp.next_leg();
        const int64_t t_rx =
            static_cast<int64_t>(i) * kStepNs + (leg == 1 ? kSkewB : 0);
        evs.push_back({t_rx, leg, i});
    }
    std::sort(evs.begin(), evs.end(), [](const Ev& a, const Ev& b) {
        return a.t_ns < b.t_ns;
    });

    size_t idx = 0;
    const int64_t end_ns = static_cast<int64_t>(kTotal) * kStepNs + 300 * kMs;
    int64_t now = 0;
    while (now <= end_ns) {
        const auto dl = eng.next_deadline_ns();
        const int64_t next_ev = (idx < evs.size()) ? evs[idx].t_ns : end_ns + 1;
        const int64_t next_dl = dl.has_value() ? *dl : end_ns + 1;
        now = std::min(next_ev, next_dl);
        if (now > end_ns) {
            break;
        }
        while (idx < evs.size() && evs[idx].t_ns <= now) {
            const auto& e = evs[idx++];
            eng.on_packet(e.leg, e.t_ns,
                make_rtp_ts(0x57A1U, static_cast<uint16_t>(e.idx),
                    static_cast<uint32_t>(e.idx) * kStepTicks));
        }
        eng.on_tick(now);
    }

    CHECK(emit_seqs.size() == static_cast<size_t>(kTotal));
    for (int i = 0; i < kTotal; ++i) {
        CHECK(emit_seqs[static_cast<size_t>(i)] == i);
    }
    for (size_t i = 1; i < emit_times.size(); ++i) {
        const int64_t gap = emit_times[i] - emit_times[i - 1U];
        CHECK(gap >= 490 * kUs && gap <= 510 * kUs);
    }
    const auto s = eng.stats();
    CHECK(s.emitted_total == static_cast<uint64_t>(kTotal));
    CHECK(s.emitted_leg[0] == 700U && s.emitted_leg[1] == 300U);
    CHECK(s.emitted_only_seen[0] == 700U && s.emitted_only_seen[1] == 300U);
    CHECK(s.merge_recovered_from[0] == 0U && s.merge_recovered_from[1] == 0U);
    CHECK(s.duplicates_suppressed == 0U);
    CHECK(s.missing_skipped_total == 0U && s.playout_late_emissions == 0U);
}

void test_stripe_loss_gap_skip_and_wraparound()
{
    // Verify 16-bit rollover + single-leg loss gap skip bounded by playout_delay
    std::vector<uint16_t> emitted;
    EngineConfig cfg;
    cfg.strategy = Strategy::stripe;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 50;
    cfg.hold_ms = 100;
    cfg.max_window_pkts = 128;
    cfg.drift_tracking = false;

    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t* d, size_t, int, uint16_t, int64_t, bool,
                     int64_t, int64_t) {
        emitted.push_back(static_cast<uint16_t>(
            (static_cast<uint16_t>(d[2]) << 8U) | static_cast<uint16_t>(d[3])));
    };
    RtpMergeEngine eng(cfg, cb);

    // Send 65533..4 alternating legs, dropping seq 65535 (on leg 0)
    WeightedSplitter sp(50, 50);
    for (int i = 0; i < 8; ++i) {
        const int leg = sp.next_leg();
        const auto seq = static_cast<uint16_t>(65533 + i);
        if (seq == 65535U) {
            continue; // lost on Leg A
        }
        eng.on_packet(leg, static_cast<int64_t>(i) * 5 * kMs,
            make_rtp_ts(0x57A2U, seq, static_cast<uint32_t>(i) * 450U));
    }
    for (int64_t t = 0; t <= 120 * kMs; t += 5 * kMs) {
        eng.on_tick(t);
    }

    const std::vector<uint16_t> expect {65533U, 65534U, 0U, 1U, 2U, 3U, 4U};
    CHECK(emitted == expect);
    const auto s = eng.stats();
    CHECK(s.missing_skipped_total == 1U && s.deadline_miss_playout == 1U);
    CHECK(s.merge_recovered_from[0] == 0U && s.merge_recovered_from[1] == 0U);
}

void test_stripe_reanchor_confirm_single_and_dual_leg()
{
    // In stripe mode with --reanchor confirm, a sender SSRC restart must
    // confirm both when both legs deliver alternating packets AND when only one
    // leg is alive (delivering every 2nd seq: 100, 102, 104, 106...).
    int reanchors = 0;
    EngineConfig cfg;
    cfg.strategy = Strategy::stripe;
    cfg.playout_mode = PlayoutMode::immediate;
    cfg.hold_ms = 50;
    cfg.reanchor_policy = ReanchorPolicy::confirm;
    cfg.reanchor_confirm_pkts = 4;
    cfg.drift_tracking = false;

    EngineCallbacks cb;
    cb.on_reanchor = [&](const ReanchorEvent&) {
        ++reanchors;
    };
    RtpMergeEngine eng(cfg, cb);

    // Generation 0: alternating across both legs
    for (uint16_t s = 0; s < 6; ++s) {
        eng.on_packet(s % 2, static_cast<int64_t>(s) * 2 * kMs,
            make_rtp_ts(0x1111U, s, static_cast<uint32_t>(s) * 180U));
    }
    CHECK(eng.stats().emitted_total == 6U && reanchors == 0);

    // Generation 1: SSRC change while Leg B is completely dead (even seqs only)
    for (int i = 0; i < 4; ++i) {
        const auto seq = static_cast<uint16_t>(100 + i * 2);
        eng.on_packet(0, (20 + i * 2) * kMs,
            make_rtp_ts(0x2222U, seq, static_cast<uint32_t>(i) * 360U));
    }
    CHECK(reanchors == 1 && eng.stats().active_ssrc == 0x2222U
        && eng.stats().active_generation == 1U);

    // A wild scattered burst (step > 16) must NOT trigger a re-anchor.
    for (int i = 0; i < 6; ++i) {
        const auto seq = static_cast<uint16_t>(500 + i * 25);
        eng.on_packet(0, (100 + i * 2) * kMs,
            make_rtp_ts(0x3333U, seq, static_cast<uint32_t>(i) * 180U));
    }
    CHECK(reanchors == 1 && eng.stats().active_ssrc == 0x2222U);
}

void test_stripe_startup_leg_b_arrives_first_no_drop()
{
    // If Leg B's seq 101 arrives before Leg A's seq 100 during the initial
    // playout hold (before any packet in the generation is emitted), seq 100
    // must back-fill into the playout buffer rather than being late-discarded.
    std::vector<int64_t> emitted;
    EngineConfig cfg;
    cfg.strategy = Strategy::stripe;
    cfg.playout_mode = PlayoutMode::rtp_ts;
    cfg.playout_delay_ms = 80;
    cfg.hold_ms = 140;
    cfg.drift_tracking = false;
    EngineCallbacks cb;
    cb.on_emit = [&](const uint8_t*, size_t, int, uint16_t, int64_t ext, bool,
                     int64_t, int64_t) {
        emitted.push_back(ext);
    };
    RtpMergeEngine eng(cfg, cb);

    // Leg B delivers 101 and 103 slightly ahead of Leg A's 100 and 102
    eng.on_packet(1, 0 * kMs, make_rtp_ts(0x57A3U, 101U, 90180U));
    eng.on_packet(1, 4 * kMs, make_rtp_ts(0x57A3U, 103U, 90540U));
    eng.on_packet(0, 10 * kMs, make_rtp_ts(0x57A3U, 100U, 90000U));
    eng.on_packet(0, 14 * kMs, make_rtp_ts(0x57A3U, 102U, 90360U));
    for (int64_t t = 70 * kMs; t <= 100 * kMs; t += 1 * kMs) {
        eng.on_tick(t);
    }
    CHECK((emitted == std::vector<int64_t> {100, 101, 102, 103}));
    const auto s = eng.stats();
    CHECK(s.late_discards == 0U && s.missing_skipped_total == 0U);
}

} // namespace

int main()
{
    test_header_validation();
    test_wrap_dedup_and_reorder_immediate();
    test_isolated_time_bound_immediate();
    test_isolated_packet_window_bound_immediate();
    test_conflict_detection_buffered_and_post_emit();
    test_ssrc_restart_reject_vs_confirm();
    test_failover_primary_leg_and_failback();
    test_bounded_quantile_ring_and_ambiguous_jump();
    test_rtp_ts_32bit_wraparound_and_equal_ts();
    test_rtp_ts_b3a_asymmetric_recovery_no_burst();
    test_rtp_ts_drift_tracking_100ppm_and_outage_immunity();
    test_rtp_ts_playout_gap_skip_and_ts_jump_reject();
    test_rtp_ts_reanchor_resets_playout_clock();
    test_reanchor_confirm_survives_loss_with_skewed_legs();
    test_rtp_ts_discontinuity_rebase_follows_reanchor_policy();
    test_rtp_ts_window_overflow_releases_only_the_excess();
    test_same_ssrc_sequence_restart_reject_vs_confirm();
    test_failover_reanchor_ssrc_and_sequence_restart();
    test_sequence_restart_ignores_late_packets_of_the_old_base();
    test_ssrc_adoption_keeps_the_confirmed_run_after_a_distant_stray();
    test_weighted_splitter_ratios_and_smoothness();
    test_stripe_asymmetric_rtt_reassembly_and_accounting();
    test_stripe_loss_gap_skip_and_wraparound();
    test_stripe_reanchor_confirm_single_and_dual_leg();
    test_stripe_startup_leg_b_arrives_first_no_drop();
    std::cout << "ALL 25 rtp_merge_engine unit tests PASSED\n";
    return 0;
}
