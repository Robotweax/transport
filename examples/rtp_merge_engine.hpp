/* SPDX-License-Identifier: MIT */
#pragma once

// External bounded RTP-over-SRT deduplication, reordering, conflict detection,
// active-leg failover, and 90 kHz RTP-timestamp playout/dejitter engine.
// Operates strictly outside SRT core on raw RFC 3550 / RFC 2250 RTP datagrams
// carried one-per-SRT-Live-Message.
//
// Memory is strictly bounded for continuous 24/7 operation:
//   - reorder/playout buffer capped by max_window_pkts, playout deadline,
//     and hold_ms;
//   - post-emission exact-byte conflict ring capped by history_ring_cap;
//   - quantile sample buffers use fixed-size circular rings;
//   - drift estimation window is bounded (<= 2048 samples);
//   - retained conflict/missing/reanchor detail lists are ring-capped while
//     cumulative counters remain exact 64-bit totals.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <iomanip>
#include <limits>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace rtp_srt_gw {

struct RtpHeader {
    bool valid = false;
    uint8_t version = 0;
    bool padding = false;
    bool extension = false;
    uint8_t csrc_count = 0;
    bool marker = false;
    uint8_t payload_type = 0;
    uint16_t seq = 0;
    uint32_t timestamp = 0;
    uint32_t ssrc = 0;
    size_t header_bytes = 0;
    size_t payload_bytes = 0;
};

[[nodiscard]] inline RtpHeader parse_rtp_header(
    const uint8_t* data, size_t len, bool require_rfc2250_ts = false) noexcept
{
    RtpHeader h {};
    if (data == nullptr || len < 12U) {
        return h;
    }

    const uint8_t b0 = data[0];
    const uint8_t b1 = data[1];
    h.version = static_cast<uint8_t>((b0 >> 6U) & 0x03U);
    if (h.version != 2U) {
        return h;
    }

    h.padding = ((b0 >> 5U) & 0x01U) != 0U;
    h.extension = ((b0 >> 4U) & 0x01U) != 0U;
    h.csrc_count = static_cast<uint8_t>(b0 & 0x0FU);
    h.marker = ((b1 >> 7U) & 0x01U) != 0U;
    h.payload_type = static_cast<uint8_t>(b1 & 0x7FU);
    h.seq = static_cast<uint16_t>((static_cast<uint16_t>(data[2]) << 8U)
        | static_cast<uint16_t>(data[3]));
    h.timestamp = (static_cast<uint32_t>(data[4]) << 24U)
        | (static_cast<uint32_t>(data[5]) << 16U)
        | (static_cast<uint32_t>(data[6]) << 8U)
        | static_cast<uint32_t>(data[7]);
    h.ssrc = (static_cast<uint32_t>(data[8]) << 24U)
        | (static_cast<uint32_t>(data[9]) << 16U)
        | (static_cast<uint32_t>(data[10]) << 8U)
        | static_cast<uint32_t>(data[11]);

    size_t hdr = 12U + static_cast<size_t>(h.csrc_count) * 4U;
    if (hdr > len) {
        return h;
    }

    if (h.extension) {
        if (hdr + 4U > len) {
            return h;
        }
        const uint16_t ext_words =
            static_cast<uint16_t>((static_cast<uint16_t>(data[hdr + 2U]) << 8U)
                | static_cast<uint16_t>(data[hdr + 3U]));
        hdr += 4U + static_cast<size_t>(ext_words) * 4U;
        if (hdr > len) {
            return h;
        }
    }

    size_t pad_bytes = 0;
    if (h.padding) {
        if (hdr >= len) {
            return h;
        }
        pad_bytes = data[len - 1U];
        if (pad_bytes == 0U || hdr + pad_bytes > len) {
            return h;
        }
    }

    h.header_bytes = hdr;
    h.payload_bytes = len - hdr - pad_bytes;

    if (require_rfc2250_ts) {
        if (h.payload_type != 33U) {
            return h;
        }
        if (h.payload_bytes == 0U || (h.payload_bytes % 188U) != 0U) {
            return h;
        }
        for (size_t off = hdr; off < hdr + h.payload_bytes; off += 188U) {
            if (data[off] != 0x47U) {
                return h;
            }
        }
    }

    h.valid = true;
    return h;
}

// Portable overflow-safe conversion from signed RTP ticks to nanoseconds.
// Valid for clock_hz in [1000, 1'000'000] across multi-year uptimes.
[[nodiscard]] inline int64_t rtp_ticks_to_ns(
    int64_t ticks, uint32_t clock_hz) noexcept
{
    if (clock_hz == 0U) {
        return 0;
    }
    const int64_t hz = static_cast<int64_t>(clock_hz);
    const int64_t whole_sec = ticks / hz;
    const int64_t rem_ticks = ticks % hz;
    return whole_sec * 1'000'000'000LL + (rem_ticks * 1'000'000'000LL) / hz;
}

enum class Strategy { single, failover, merge, stripe };
enum class ReanchorPolicy { reject, confirm };
enum class PlayoutMode { rtp_ts, immediate };

// Purely static, deterministic smooth weighted round-robin packet splitter for
// non-duplicated dual-leg striping. No RTT, loss, or congestion feedback.
class WeightedSplitter {
public:
    WeightedSplitter(int weight_a, int weight_b) noexcept
        : wa_(weight_a > 0 ? weight_a : 1)
        , wb_(weight_b > 0 ? weight_b : 1)
        , total_(static_cast<int64_t>(wa_) + static_cast<int64_t>(wb_))
    {
    }

    [[nodiscard]] int next_leg() noexcept
    {
        cur_a_ += wa_;
        cur_b_ += wb_;
        if (cur_a_ >= cur_b_) {
            cur_a_ -= total_;
            return 0;
        }
        cur_b_ -= total_;
        return 1;
    }

    void reset() noexcept
    {
        cur_a_ = 0;
        cur_b_ = 0;
    }

    [[nodiscard]] int weight_a() const noexcept
    {
        return wa_;
    }
    [[nodiscard]] int weight_b() const noexcept
    {
        return wb_;
    }

private:
    int wa_;
    int wb_;
    int64_t total_;
    int64_t cur_a_ = 0;
    int64_t cur_b_ = 0;
};

struct EngineConfig {
    Strategy strategy = Strategy::merge;
    PlayoutMode playout_mode = PlayoutMode::rtp_ts;
    int playout_delay_ms =
        300; // target hold relative to fastest-leg lower envelope
    uint32_t rtp_clock_hz = 90000U;
    int max_ts_jump_ms =
        10000; // fail-closed guard on RTP timestamp discontinuities
    int hold_ms = 300; // upper wall-clock gap hold bound
    int max_window_pkts = 2048; // bounded reorder/playout window (packets)
    int failover_silence_ms = 150;
    int primary_leg = -1; // -1 = first arrival, 0 = Leg A, 1 = Leg B
    int failback_ms =
        0; // 0 = disabled; >0 = primary continuous active duration
    ReanchorPolicy reanchor_policy =
        ReanchorPolicy::reject; // fail-closed default
    int reanchor_confirm_pkts = 8;
    int max_seq_jump = 8192;
    size_t history_ring_cap = 4096U;
    size_t quantile_window = 4096U;
    bool strict_rfc2250_ts = false;
    bool drift_tracking = true;
};

struct MissingRange {
    uint16_t gen = 0;
    int64_t first_ext = 0;
    int64_t last_ext = 0;
    std::string reason;
};

struct ConflictEvent {
    uint16_t gen = 0;
    int64_t ext_seq = 0;
    int first_leg = 0;
    int second_leg = 0;
    size_t first_size = 0;
    size_t second_size = 0;
    size_t diff_offset = 0;
    bool after_emit = false;
};

struct ReanchorEvent {
    uint16_t old_gen = 0;
    uint16_t new_gen = 0;
    uint32_t old_ssrc = 0;
    uint32_t new_ssrc = 0;
    uint16_t new_seq0 = 0;
    int64_t at_ns = 0;
};

struct QuantileSummary {
    uint64_t total_count = 0;
    size_t window_count = 0;
    double min_ms = 0.0;
    double p50_ms = 0.0;
    double p95_ms = 0.0;
    double p99_ms = 0.0;
    double max_ms = 0.0;
};

class BoundedQuantileRing {
public:
    explicit BoundedQuantileRing(size_t cap)
        : cap_(std::max<size_t>(cap, 1U))
    {
        samples_.reserve(cap_);
    }

    void push(int64_t ns)
    {
        ++total_count_;
        if (ns > all_time_max_ns_) {
            all_time_max_ns_ = ns;
        }
        if (samples_.size() < cap_) {
            samples_.push_back(ns);
        } else {
            samples_[cursor_] = ns;
            cursor_ = (cursor_ + 1U) % cap_;
        }
    }

    [[nodiscard]] QuantileSummary summarize() const
    {
        QuantileSummary q {};
        q.total_count = total_count_;
        q.window_count = samples_.size();
        if (samples_.empty()) {
            return q;
        }
        std::vector<int64_t> tmp = samples_;
        std::sort(tmp.begin(), tmp.end());
        auto at = [&](double frac) -> double {
            const size_t idx = static_cast<size_t>(
                frac * static_cast<double>(tmp.size() - 1U));
            return static_cast<double>(tmp[idx]) / 1e6;
        };
        q.min_ms = static_cast<double>(tmp.front()) / 1e6;
        q.p50_ms = at(0.50);
        q.p95_ms = at(0.95);
        q.p99_ms = at(0.99);
        q.max_ms = static_cast<double>(all_time_max_ns_) / 1e6;
        return q;
    }

private:
    size_t cap_;
    size_t cursor_ = 0;
    uint64_t total_count_ = 0;
    int64_t all_time_max_ns_ = 0;
    std::vector<int64_t> samples_;
};

// Unwraps 32-bit RTP timestamps (e.g. 90 kHz RFC 2250 clock, 13.26 h wrap)
// into a monotonic nanosecond timeline and tracks sender-vs-receiver clock
// drift via a two-window lower-envelope estimator with bounded slew.
class RtpPlayoutClock {
public:
    static constexpr size_t kDriftWindowSamples = 1000U;
    static constexpr size_t kDriftWindowMaxSamples = 2048U;
    static constexpr int64_t kDriftMinThresholdNs = 250'000LL; // 250 us
    static constexpr int64_t kDriftMaxWindowStepNs = 5'000'000LL; // 5 ms
    static constexpr int64_t kMaxSlewPpm = 1000LL; // 1 ms / s

    struct MapResult {
        bool valid = false;
        int64_t media_ns = 0;
        int64_t release_ns = 0;
    };

    explicit RtpPlayoutClock(uint32_t clock_hz, int playout_delay_ms,
        int max_ts_jump_ms, bool drift_tracking)
        : clock_hz_(clock_hz > 0U ? clock_hz : 90000U)
        , playout_delay_ns_(
              static_cast<int64_t>(std::max(0, playout_delay_ms)) * 1'000'000LL)
        , max_ts_jump_ns_(
              static_cast<int64_t>(std::max(0, max_ts_jump_ms)) * 1'000'000LL)
        , drift_tracking_(drift_tracking)
    {
        window_samples_.reserve(kDriftWindowSamples);
    }

    void reset() noexcept
    {
        anchored_ = false;
        origin_ext_ticks_ = 0;
        ref_ext_ticks_ = 0;
        base_offset_ns_ = 0;
        last_slew_ns_ = 0;
        has_prev_env_ = false;
        prev_env_ns_ = 0;
        window_samples_.clear();
    }

    [[nodiscard]] bool anchored() const noexcept
    {
        return anchored_;
    }
    [[nodiscard]] uint64_t drift_correction_count() const noexcept
    {
        return drift_correction_count_;
    }
    [[nodiscard]] int64_t total_drift_correction_ns() const noexcept
    {
        return total_drift_correction_ns_;
    }

    // Validate and map a unique first-arrival RTP timestamp into a scheduled
    // local monotonic release time. Optionally feeds the drift estimator.
    [[nodiscard]] MapResult map_arrival(
        uint32_t ts_u32, int64_t rx_ns, bool sample_drift)
    {
        if (!anchored_) {
            anchored_ = true;
            origin_ext_ticks_ = static_cast<int64_t>(ts_u32);
            ref_ext_ticks_ = origin_ext_ticks_;
            base_offset_ns_ = rx_ns;
            last_slew_ns_ = rx_ns;
            has_prev_env_ = false;
            window_samples_.clear();
            return {true, 0, rx_ns + playout_delay_ns_};
        }

        const auto ref32 = static_cast<uint32_t>(
            static_cast<uint64_t>(ref_ext_ticks_) & 0xFFFF'FFFFULL);
        const auto delta32 = static_cast<int32_t>(ts_u32 - ref32);
        const int64_t ext_ticks =
            ref_ext_ticks_ + static_cast<int64_t>(delta32);
        const int64_t jump_ns =
            rtp_ticks_to_ns(static_cast<int64_t>(delta32), clock_hz_);
        const int64_t abs_jump_ns = jump_ns < 0 ? -jump_ns : jump_ns;
        if (max_ts_jump_ns_ > 0 && abs_jump_ns > max_ts_jump_ns_) {
            return {false, 0, 0};
        }
        if (ext_ticks > ref_ext_ticks_) {
            ref_ext_ticks_ = ext_ticks;
        }

        const int64_t media_ns =
            rtp_ticks_to_ns(ext_ticks - origin_ext_ticks_, clock_hz_);

        if (drift_tracking_ && sample_drift) {
            observe_drift_sample(rx_ns - media_ns, rx_ns);
        }

        const int64_t release_ns =
            base_offset_ns_ + media_ns + playout_delay_ns_;
        return {true, media_ns, release_ns};
    }

private:
    void observe_drift_sample(int64_t offset_ns, int64_t rx_ns)
    {
        if (window_samples_.size() < kDriftWindowMaxSamples) {
            window_samples_.push_back(offset_ns);
        }
        if (window_samples_.size() < kDriftWindowSamples) {
            return;
        }

        // Summarize window by 1st-percentile lower envelope so isolated ARQ
        // retries or scheduling spikes never bias the base clock.
        const size_t pct_idx = window_samples_.size() / 100U;
        std::nth_element(window_samples_.begin(),
            window_samples_.begin() + static_cast<std::ptrdiff_t>(pct_idx),
            window_samples_.end());
        const int64_t curr_env_ns = window_samples_[pct_idx];
        window_samples_.clear();

        if (!has_prev_env_) {
            prev_env_ns_ = curr_env_ns;
            has_prev_env_ = true;
            return;
        }

        const int64_t err_prev = prev_env_ns_ - base_offset_ns_;
        const int64_t err_curr = curr_env_ns - base_offset_ns_;
        prev_env_ns_ = curr_env_ns;

        // Require two consecutive windows in the same direction exceeding 250 us.
        int64_t target_delta = 0;
        if (err_prev > kDriftMinThresholdNs
            && err_curr > kDriftMinThresholdNs) {
            target_delta = std::min(err_prev, err_curr);
        } else if (err_prev < -kDriftMinThresholdNs
            && err_curr < -kDriftMinThresholdNs) {
            target_delta = std::max(err_prev, err_curr);
        } else {
            return;
        }

        const int64_t dt_ns = std::max<int64_t>(0, rx_ns - last_slew_ns_);
        const int64_t slew_budget_ns = std::min<int64_t>(kDriftMaxWindowStepNs,
            std::max<int64_t>(1'000LL, (dt_ns / 1'000'000LL) * kMaxSlewPpm));
        const int64_t applied =
            std::clamp(target_delta, -slew_budget_ns, slew_budget_ns);
        if (applied != 0) {
            base_offset_ns_ += applied;
            total_drift_correction_ns_ += applied;
            ++drift_correction_count_;
            last_slew_ns_ = rx_ns;
        }
    }

    uint32_t clock_hz_;
    int64_t playout_delay_ns_;
    int64_t max_ts_jump_ns_;
    bool drift_tracking_;

    bool anchored_ = false;
    int64_t origin_ext_ticks_ = 0;
    int64_t ref_ext_ticks_ = 0;
    int64_t base_offset_ns_ = 0;
    int64_t last_slew_ns_ = 0;
    bool has_prev_env_ = false;
    int64_t prev_env_ns_ = 0;
    std::vector<int64_t> window_samples_;
    uint64_t drift_correction_count_ = 0;
    int64_t total_drift_correction_ns_ = 0;
};

struct EngineStats {
    std::array<uint64_t, 2> rx_leg_pkts {0, 0};
    std::array<uint64_t, 2> rx_leg_bytes {0, 0};
    uint64_t invalid_rtp = 0;
    uint64_t emitted_total = 0;
    uint64_t emitted_bytes = 0;
    std::array<uint64_t, 2> emitted_leg {0, 0};
    std::array<uint64_t, 2> emitted_only_seen {0, 0};
    std::array<uint64_t, 2> merge_recovered_from {0, 0};
    uint64_t duplicates_suppressed = 0;
    uint64_t late_discards = 0;
    uint64_t stale_gen_rejected = 0;
    uint64_t ambiguous_jump_rejected = 0;
    uint64_t ts_jump_rejected = 0;
    uint64_t missing_skipped_total = 0;
    uint64_t deadline_miss_time = 0;
    uint64_t deadline_miss_playout = 0;
    uint64_t deadline_miss_window = 0;
    uint64_t deadline_miss_eos = 0;
    uint64_t playout_late_emissions = 0;
    uint64_t playout_window_evictions = 0;
    uint64_t drift_correction_count = 0;
    double total_drift_correction_ms = 0.0;
    uint64_t failover_switches = 0;
    uint64_t failback_switches = 0;
    uint64_t payload_conflict_count = 0;
    uint64_t reanchor_count = 0;
    bool anchored = false;
    uint16_t active_generation = 0;
    uint32_t active_ssrc = 0;
    int active_leg = -1;
    int initial_active_leg = -1;
    size_t current_queue_pkts = 0;
    size_t current_queue_bytes = 0;
    size_t peak_queue_pkts = 0;
    size_t peak_queue_bytes = 0;
    double peak_queue_age_ms = 0.0;
    QuantileSummary incremental_merge_delay_ms {};
    QuantileSummary observed_inter_leg_skew_ms {};
    QuantileSummary inter_emit_spacing_ms {};
};

struct EngineCallbacks {
    // Invoked synchronously when a packet is emitted in order.
    std::function<void(const uint8_t* data, size_t len, int leg, uint16_t gen,
        int64_t ext_seq, bool rescued, int64_t emit_ns, int64_t first_rx_ns)>
        on_emit;
    // Invoked immediately whenever identical (gen, ext_seq) arrives with differing bytes.
    std::function<void(const ConflictEvent&)> on_conflict;
    // Invoked immediately when explicit SSRC re-anchoring switches generation.
    std::function<void(const ReanchorEvent&)> on_reanchor;
    // Invoked when a missing range is skipped (deadline, playout, or failover gap).
    std::function<void(const MissingRange&)> on_missing;
};

[[nodiscard]] inline const char* strategy_name(Strategy s) noexcept
{
    switch (s) {
    case Strategy::single:
        return "single";
    case Strategy::failover:
        return "failover";
    case Strategy::merge:
        return "merge";
    case Strategy::stripe:
        return "stripe";
    }
    return "merge";
}

[[nodiscard]] inline const char* reanchor_policy_name(ReanchorPolicy p) noexcept
{
    switch (p) {
    case ReanchorPolicy::reject:
        return "reject";
    case ReanchorPolicy::confirm:
        return "confirm";
    }
    return "reject";
}

[[nodiscard]] inline const char* playout_mode_name(PlayoutMode m) noexcept
{
    switch (m) {
    case PlayoutMode::rtp_ts:
        return "rtp-ts";
    case PlayoutMode::immediate:
        return "immediate";
    }
    return "rtp-ts";
}

class RtpMergeEngine {
public:
    explicit RtpMergeEngine(EngineConfig cfg, EngineCallbacks cb = {})
        : cfg_(cfg)
        , cb_(std::move(cb))
        , playout_clock_(cfg.rtp_clock_hz, cfg.playout_delay_ms,
              cfg.max_ts_jump_ms, cfg.drift_tracking)
        , inc_delays_(cfg.quantile_window)
        , skew_abs_(cfg.quantile_window)
        , inter_emit_(cfg.quantile_window)
    {
    }

    void on_packet(int leg, int64_t rx_ns, std::vector<uint8_t> data)
    {
        if (leg != 0 && leg != 1) {
            return;
        }
        const auto uleg = static_cast<size_t>(leg);
        ++rx_leg_pkts_[uleg];
        rx_leg_bytes_[uleg] += data.size();
        last_leg_rx_ns_[uleg] = rx_ns;
        if (first_any_rx_ns_ == 0) {
            first_any_rx_ns_ = rx_ns;
        }
        last_any_rx_ns_ = rx_ns;

        const RtpHeader h =
            parse_rtp_header(data.data(), data.size(), cfg_.strict_rfc2250_ts);
        if (!h.valid) {
            ++invalid_rtp_;
            return;
        }

        if (cfg_.strategy == Strategy::single) {
            if (leg != 0) {
                return;
            }
            if (!anchored_) {
                active_leg_ = 0;
                initial_active_leg_ = 0;
                anchor_generation(h.ssrc, h.seq, rx_ns, false);
            }
            const int64_t ext = extend_seq(h.seq);
            if (ext > max_seen_seq_) {
                max_seen_seq_ = ext;
            }
            emit_raw(data.data(), data.size(), leg, rx_ns, rx_ns, false, ext);
            return;
        }

        if (cfg_.strategy == Strategy::failover) {
            handle_failover(leg, rx_ns, h, std::move(data));
            return;
        }

        handle_merge(leg, rx_ns, h, std::move(data));
    }

    void on_tick(int64_t now_ns)
    {
        if (uses_reorder_engine() && anchored_) {
            drain_ready_and_bounds(now_ns);
        }
    }

    // Earliest monotonic deadline (ns) at which on_tick() will have work to emit
    // or skip. Returns std::nullopt when no timed work is pending.
    [[nodiscard]] std::optional<int64_t> next_deadline_ns() const noexcept
    {
        if (!uses_reorder_engine() || !anchored_ || buf_.empty()) {
            return std::nullopt;
        }
        std::optional<int64_t> dl;
        auto consider = [&](int64_t t) {
            if (!dl.has_value() || t < *dl) {
                dl = t;
            }
        };
        if (cfg_.playout_mode == PlayoutMode::rtp_ts) {
            consider(buf_.begin()->second.release_ns);
        }
        if (cfg_.hold_ms >= 0 && buf_.begin()->first > next_emit_seq_) {
            consider(oldest_buffered_rx_ns()
                + static_cast<int64_t>(cfg_.hold_ms) * 1'000'000LL);
        }
        return dl;
    }

    void flush_eos(int64_t now_ns)
    {
        if (!uses_reorder_engine() || !anchored_) {
            return;
        }
        while (!buf_.empty()) {
            const int64_t first_avail = buf_.begin()->first;
            if (first_avail > next_emit_seq_) {
                record_missing(
                    next_emit_seq_, first_avail - 1, "eos_unrecoverable");
                next_emit_seq_ = first_avail;
            }
            emit_contiguous(now_ns, true);
        }
    }

    [[nodiscard]] EngineStats stats() const
    {
        EngineStats s {};
        s.rx_leg_pkts = {rx_leg_pkts_[0], rx_leg_pkts_[1]};
        s.rx_leg_bytes = {rx_leg_bytes_[0], rx_leg_bytes_[1]};
        s.invalid_rtp = invalid_rtp_;
        s.emitted_total = emitted_total_;
        s.emitted_bytes = emitted_bytes_;
        s.emitted_leg = {emitted_leg_[0], emitted_leg_[1]};
        s.emitted_only_seen = {count_only_seen(0), count_only_seen(1)};
        s.merge_recovered_from = {recovered_from_[0], recovered_from_[1]};
        s.duplicates_suppressed = duplicates_suppressed_;
        s.late_discards = late_discards_;
        s.stale_gen_rejected = stale_gen_rejected_;
        s.ambiguous_jump_rejected = ambiguous_jump_rejected_;
        s.ts_jump_rejected = ts_jump_rejected_;
        s.missing_skipped_total = missing_skipped_total_;
        s.deadline_miss_time = deadline_miss_time_;
        s.deadline_miss_playout = deadline_miss_playout_;
        s.deadline_miss_window = deadline_miss_window_;
        s.deadline_miss_eos = deadline_miss_eos_;
        s.playout_late_emissions = playout_late_emissions_;
        s.playout_window_evictions = playout_window_evictions_;
        s.drift_correction_count = playout_clock_.drift_correction_count();
        s.total_drift_correction_ms =
            static_cast<double>(playout_clock_.total_drift_correction_ns())
            / 1e6;
        s.failover_switches = failover_switches_;
        s.failback_switches = failback_switches_;
        s.payload_conflict_count = conflict_total_;
        s.reanchor_count = reanchor_total_;
        s.anchored = anchored_;
        s.active_generation = generation_;
        s.active_ssrc = active_ssrc_;
        s.active_leg = active_leg_;
        s.initial_active_leg = initial_active_leg_;
        s.current_queue_pkts = buf_.size();
        s.current_queue_bytes = buf_bytes_;
        s.peak_queue_pkts = peak_queue_pkts_;
        s.peak_queue_bytes = peak_queue_bytes_;
        s.peak_queue_age_ms = static_cast<double>(peak_queue_age_ns_) / 1e6;
        s.incremental_merge_delay_ms = inc_delays_.summarize();
        s.observed_inter_leg_skew_ms = skew_abs_.summarize();
        s.inter_emit_spacing_ms = inter_emit_.summarize();
        return s;
    }

    [[nodiscard]] const std::deque<ConflictEvent>&
    recent_conflicts() const noexcept
    {
        return recent_conflicts_;
    }

    [[nodiscard]] const std::deque<MissingRange>&
    recent_missing() const noexcept
    {
        return recent_missing_;
    }

    [[nodiscard]] const std::deque<ReanchorEvent>&
    recent_reanchors() const noexcept
    {
        return recent_reanchors_;
    }

    [[nodiscard]] const EngineConfig& config() const noexcept
    {
        return cfg_;
    }

    [[nodiscard]] std::string stats_json() const
    {
        const auto s = stats();
        auto qjson = [](const QuantileSummary& q) {
            std::ostringstream o;
            o << std::fixed << std::setprecision(3)
              << "{\"count\":" << q.total_count
              << ",\"window\":" << q.window_count << ",\"min_ms\":" << q.min_ms
              << ",\"p50_ms\":" << q.p50_ms << ",\"p95_ms\":" << q.p95_ms
              << ",\"p99_ms\":" << q.p99_ms << ",\"max_ms\":" << q.max_ms
              << "}";
            return o.str();
        };
        char ssrc_buf[16];
        std::snprintf(ssrc_buf, sizeof(ssrc_buf), "0x%08x", s.active_ssrc);
        std::ostringstream o;
        o << std::fixed << std::setprecision(3) << "{\"strategy\":\""
          << strategy_name(cfg_.strategy) << "\""
          << ",\"playout_mode\":\"" << playout_mode_name(cfg_.playout_mode)
          << "\""
          << ",\"playout_delay_ms\":" << cfg_.playout_delay_ms
          << ",\"rtp_clock_hz\":" << cfg_.rtp_clock_hz
          << ",\"hold_ms\":" << cfg_.hold_ms
          << ",\"max_window_pkts\":" << cfg_.max_window_pkts
          << ",\"failover_silence_ms\":" << cfg_.failover_silence_ms
          << ",\"primary_leg\":" << cfg_.primary_leg
          << ",\"failback_ms\":" << cfg_.failback_ms
          << ",\"reanchor_policy\":\""
          << reanchor_policy_name(cfg_.reanchor_policy) << "\""
          << ",\"anchored\":" << (s.anchored ? "true" : "false")
          << ",\"active_generation\":" << s.active_generation
          << ",\"active_ssrc\":\"" << ssrc_buf << "\""
          << ",\"active_leg\":" << s.active_leg
          << ",\"initial_active_leg\":" << s.initial_active_leg
          << ",\"rx_leg_a_pkts\":" << s.rx_leg_pkts[0]
          << ",\"rx_leg_b_pkts\":" << s.rx_leg_pkts[1]
          << ",\"rx_leg_a_bytes\":" << s.rx_leg_bytes[0]
          << ",\"rx_leg_b_bytes\":" << s.rx_leg_bytes[1]
          << ",\"invalid_rtp\":" << s.invalid_rtp
          << ",\"emitted_total\":" << s.emitted_total
          << ",\"emitted_bytes\":" << s.emitted_bytes
          << ",\"emitted_leg_a\":" << s.emitted_leg[0]
          << ",\"emitted_leg_b\":" << s.emitted_leg[1]
          << ",\"emitted_only_seen_a\":" << s.emitted_only_seen[0]
          << ",\"emitted_only_seen_b\":" << s.emitted_only_seen[1]
          << ",\"merge_recovered_from_a\":" << s.merge_recovered_from[0]
          << ",\"merge_recovered_from_b\":" << s.merge_recovered_from[1]
          << ",\"duplicates_suppressed\":" << s.duplicates_suppressed
          << ",\"merge_late_discards\":" << s.late_discards
          << ",\"stale_generation_rejected\":" << s.stale_gen_rejected
          << ",\"ambiguous_jump_rejected\":" << s.ambiguous_jump_rejected
          << ",\"ts_jump_rejected\":" << s.ts_jump_rejected
          << ",\"missing_skipped_total\":" << s.missing_skipped_total
          << ",\"deadline_miss_time\":" << s.deadline_miss_time
          << ",\"deadline_miss_playout\":" << s.deadline_miss_playout
          << ",\"deadline_miss_window\":" << s.deadline_miss_window
          << ",\"deadline_miss_eos\":" << s.deadline_miss_eos
          << ",\"playout_late_emissions\":" << s.playout_late_emissions
          << ",\"playout_window_evictions\":" << s.playout_window_evictions
          << ",\"drift_correction_count\":" << s.drift_correction_count
          << ",\"total_drift_correction_ms\":" << s.total_drift_correction_ms
          << ",\"failover_switches\":" << s.failover_switches
          << ",\"failback_switches\":" << s.failback_switches
          << ",\"payload_conflict_count\":" << s.payload_conflict_count
          << ",\"reanchor_count\":" << s.reanchor_count
          << ",\"current_queue_pkts\":" << s.current_queue_pkts
          << ",\"current_queue_bytes\":" << s.current_queue_bytes
          << ",\"peak_queue_pkts\":" << s.peak_queue_pkts
          << ",\"peak_queue_bytes\":" << s.peak_queue_bytes
          << ",\"peak_queue_age_ms\":" << s.peak_queue_age_ms
          << ",\"incremental_merge_delay_ms\":"
          << qjson(s.incremental_merge_delay_ms)
          << ",\"observed_inter_leg_skew_ms\":"
          << qjson(s.observed_inter_leg_skew_ms)
          << ",\"inter_emit_spacing_ms\":" << qjson(s.inter_emit_spacing_ms)
          << "}";
        return o.str();
    }

private:
    static constexpr size_t kMaxRecentEvents = 64U;
    static constexpr int64_t kPlayoutLateThresholdNs = 5'000'000LL; // 5 ms
    static constexpr int64_t kMaxStripeConfirmStep = 16;

    [[nodiscard]] bool uses_reorder_engine() const noexcept
    {
        return cfg_.strategy == Strategy::merge
            || cfg_.strategy == Strategy::stripe;
    }

    struct BufferedPkt {
        int first_leg = 0;
        int64_t first_rx_ns = 0;
        int64_t release_ns = 0;
        bool seen_a = false;
        bool seen_b = false;
        std::vector<uint8_t> data;
    };

    struct EmittedEntry {
        uint16_t gen = 0;
        int64_t ext_seq = 0;
        int first_leg = 0;
        int64_t first_rx_ns = 0;
        bool seen_a = false;
        bool seen_b = false;
        std::vector<uint8_t> data;
    };

    struct CandPkt {
        int leg = 0;
        int64_t rx_ns = 0;
        uint16_t seq = 0;
        uint32_t timestamp = 0;
        std::vector<uint8_t> data;
    };

    // Packets held while a new SSRC or a new RTP timestamp base is being
    // confirmed, keyed by sequence position so that two legs delivering the
    // same stream at different offsets extend one run instead of resetting
    // each other.
    using CandMap = std::map<int64_t, CandPkt>;

    [[nodiscard]] size_t confirm_pkts() const noexcept
    {
        return static_cast<size_t>(std::max(1, cfg_.reanchor_confirm_pkts));
    }

    [[nodiscard]] bool ts_step_ok(uint32_t from, uint32_t to) const noexcept
    {
        if (cfg_.max_ts_jump_ms <= 0) {
            return true;
        }
        const auto delta = static_cast<int32_t>(to - from);
        const int64_t ns =
            rtp_ticks_to_ns(static_cast<int64_t>(delta), cfg_.rtp_clock_hz);
        return (ns < 0 ? -ns : ns)
            <= static_cast<int64_t>(cfg_.max_ts_jump_ms) * 1'000'000LL;
    }

    // First key of a run of confirm_pkts() consecutive sequence positions
    // (or bounded increasing steps up to kMaxStripeConfirmStep in stripe mode,
    // so a single active leg can still confirm a restart if the peer leg is
    // down), with mutually plausible timestamps when check_ts is set, if any.
    [[nodiscard]] std::optional<int64_t> confirmed_run_start(
        const CandMap& cand, bool check_ts) const
    {
        const size_t need = confirm_pkts();
        const int64_t max_step =
            (cfg_.strategy == Strategy::stripe) ? kMaxStripeConfirmStep : 1;
        size_t run = 0;
        int64_t run_start = 0;
        int64_t prev_key = 0;
        const CandPkt* prev = nullptr;
        for (const auto& kv : cand) {
            const int64_t step = (prev != nullptr) ? (kv.first - prev_key) : 0;
            const bool extends = prev != nullptr && step >= 1
                && step <= max_step
                && (!check_ts
                    || ts_step_ok(prev->timestamp, kv.second.timestamp));
            if (extends) {
                ++run;
            } else {
                run = 1;
                run_start = kv.first;
            }
            if (run >= need) {
                return run_start;
            }
            prev = &kv.second;
            prev_key = kv.first;
        }
        return std::nullopt;
    }

    void trim_candidates(CandMap& cand) const
    {
        const size_t cap = std::max<size_t>(64U, confirm_pkts() * 4U);
        while (cand.size() > cap) {
            cand.erase(cand.begin());
        }
    }

    // Keep the confirmed run and any nearby reordered packets while discarding
    // earlier or distant unrelated noise packets.
    void prune_candidate_cluster(CandMap& cand, int64_t first_key) const
    {
        cand.erase(cand.begin(), cand.lower_bound(first_key));
        if (cand.empty()) {
            return;
        }
        const int64_t max_gap =
            static_cast<int64_t>(std::max<size_t>(64U, confirm_pkts() * 4U));
        auto it = cand.begin();
        int64_t prev_key = it->first;
        ++it;
        while (it != cand.end()) {
            if (it->first - prev_key > max_gap) {
                cand.erase(it, cand.end());
                break;
            }
            prev_key = it->first;
            ++it;
        }
    }

    // First key of the cluster that holds the confirmed run: the run start, or
    // an earlier held packet that is close enough to be reordered rather than
    // unrelated noise.
    [[nodiscard]] int64_t cluster_first_key(
        const CandMap& cand, int64_t run_start) const
    {
        const int64_t max_gap =
            static_cast<int64_t>(std::max<size_t>(64U, confirm_pkts() * 4U));
        int64_t first_key = run_start;
        auto it = cand.lower_bound(run_start);
        while (it != cand.begin()) {
            --it;
            if (first_key - it->first > max_gap) {
                break;
            }
            first_key = it->first;
        }
        return first_key;
    }

    // Start a new generation at first_key and replay the held packets from
    // there in arrival order, so the playout clock anchors on the earliest
    // arrival exactly as it would for a fresh stream.
    void adopt_candidates(
        CandMap cand, int64_t first_key, uint32_t ssrc, int64_t now_ns)
    {
        prune_candidate_cluster(cand, first_key);
        if (cand.empty()) {
            return;
        }
        const uint16_t seq0 = cand.begin()->second.seq;
        std::vector<CandPkt> replay;
        replay.reserve(cand.size());
        for (auto& kv : cand) {
            replay.push_back(std::move(kv.second));
        }
        std::stable_sort(replay.begin(), replay.end(),
            [](const CandPkt& a, const CandPkt& b) {
                return a.rx_ns < b.rx_ns;
            });
        flush_eos(now_ns);
        anchor_generation(ssrc, seq0, now_ns, true);
        for (auto& cp : replay) {
            const RtpHeader ch =
                parse_rtp_header(cp.data.data(), cp.data.size(), false);
            insert_merge_packet(cp.leg, cp.rx_ns, ch, std::move(cp.data));
        }
    }

    // Start a new generation in failover mode and emit the confirmed run in
    // sequence order. Preserve active_leg_ unless it did not participate and
    // has been silent long enough to fail over (or fail back).
    void adopt_failover_candidates(
        CandMap cand, int64_t first_key, uint32_t ssrc, int64_t now_ns)
    {
        prune_candidate_cluster(cand, first_key);
        if (cand.empty()) {
            return;
        }
        const uint16_t seq0 = cand.begin()->second.seq;
        bool active_leg_present = false;
        const int fallback_leg = cand.begin()->second.leg;
        for (const auto& kv : cand) {
            if (kv.second.leg == active_leg_) {
                active_leg_present = true;
                break;
            }
        }
        if (!active_leg_present && fallback_leg != active_leg_
            && active_leg_ >= 0) {
            const auto uactive = static_cast<size_t>(active_leg_);
            const bool active_silent = last_leg_rx_ns_[uactive] == 0
                || (now_ns - last_leg_rx_ns_[uactive])
                    >= static_cast<int64_t>(cfg_.failover_silence_ms)
                        * 1'000'000LL;
            if (active_silent) {
                if (cfg_.primary_leg >= 0 && fallback_leg == cfg_.primary_leg) {
                    ++failback_switches_;
                } else {
                    ++failover_switches_;
                }
                active_leg_ = fallback_leg;
                primary_healthy_since_ns_ = 0;
            }
        }
        anchor_generation(ssrc, seq0, now_ns, true);
        for (const auto& kv : cand) {
            const auto& cp = kv.second;
            const int64_t ext = extend_seq(cp.seq);
            if (ext > max_seen_seq_) {
                max_seen_seq_ = ext;
            }
            if (ext <= highest_emitted_seq_) {
                continue;
            }
            if (ext > highest_emitted_seq_ + 1) {
                record_missing(
                    highest_emitted_seq_ + 1, ext - 1, "failover_gap");
            }
            highest_emitted_seq_ = ext;
            next_emit_seq_ = ext + 1;
            emit_raw(cp.data.data(), cp.data.size(), cp.leg, cp.rx_ns, cp.rx_ns,
                false, ext);
        }
    }

    // Hold a candidate packet from a new SSRC under ReanchorPolicy::confirm.
    void hold_ssrc_candidate(int leg, int64_t rx_ns, const RtpHeader& h,
        std::vector<uint8_t> data, bool failover)
    {
        if (!cand_active_ || cand_ssrc_ != h.ssrc) {
            cand_active_ = true;
            cand_ssrc_ = h.ssrc;
            cand_base_seq_ = h.seq;
            cand_pkts_.clear();
        }
        auto offset =
            static_cast<int64_t>(static_cast<int16_t>(h.seq - cand_base_seq_));
        if (std::abs(offset) > cfg_.max_seq_jump) {
            // Unrelated numbering: start over from this packet.
            cand_base_seq_ = h.seq;
            cand_pkts_.clear();
            offset = 0;
        }
        const auto cit = cand_pkts_.find(offset);
        if (cit != cand_pkts_.end()) {
            if (cit->second.data != data) {
                record_conflict(static_cast<uint16_t>(generation_ + 1U), h.seq,
                    cit->second.leg, leg, cit->second.data, data, false);
            }
            if (failover && leg == active_leg_
                && cit->second.leg != active_leg_) {
                cit->second.leg = active_leg_;
            }
            ++duplicates_suppressed_;
            return;
        }
        cand_pkts_.emplace(
            offset, CandPkt {leg, rx_ns, h.seq, h.timestamp, std::move(data)});
        trim_candidates(cand_pkts_);
        const auto start = confirmed_run_start(cand_pkts_, false);
        if (start.has_value()) {
            CandMap confirmed = std::move(cand_pkts_);
            cand_pkts_.clear();
            const uint32_t new_ssrc = cand_ssrc_;
            if (failover) {
                adopt_failover_candidates(
                    std::move(confirmed), *start, new_ssrc, rx_ns);
            } else {
                const int64_t first_key = cluster_first_key(confirmed, *start);
                adopt_candidates(
                    std::move(confirmed), first_key, new_ssrc, rx_ns);
            }
        }
    }

    // How long the sequence base left by a same-SSRC restart stays rejected.
    // It covers the skew between the legs and ends, so that a later restart
    // may land on the same numbers.
    [[nodiscard]] int64_t seq_retire_ns() const noexcept
    {
        const int span_ms = std::max(
            {cfg_.hold_ms, cfg_.playout_delay_ms, cfg_.failover_silence_ms});
        return std::max<int64_t>(1000, static_cast<int64_t>(span_ms) * 4)
            * 1'000'000LL;
    }

    // Hold a same-SSRC packet whose sequence jumped beyond max_seq_jump.
    // A single stray jump packet stays rejected; under ReanchorPolicy::confirm
    // a sustained consecutive run on a new sequence base starts a new
    // generation.
    void hold_seq_candidate(int leg, int64_t rx_ns, const RtpHeader& h,
        std::vector<uint8_t> data, bool failover)
    {
        // Late packets of the sequence base that was just left, typically
        // from the slower leg, are not a new restart.
        if (rx_ns < seq_retired_until_ns_
            && std::abs(static_cast<int64_t>(
                   static_cast<int16_t>(h.seq - seq_retired_ref_)))
                <= cfg_.max_seq_jump) {
            return;
        }
        if (!seq_cand_active_) {
            seq_cand_active_ = true;
            seq_cand_base_seq_ = h.seq;
            seq_cand_pkts_.clear();
        }
        auto offset = static_cast<int64_t>(
            static_cast<int16_t>(h.seq - seq_cand_base_seq_));
        if (std::abs(offset) > cfg_.max_seq_jump) {
            seq_cand_base_seq_ = h.seq;
            seq_cand_pkts_.clear();
            offset = 0;
        }
        const auto cit = seq_cand_pkts_.find(offset);
        if (cit != seq_cand_pkts_.end()) {
            if (cit->second.data != data) {
                record_conflict(static_cast<uint16_t>(generation_ + 1U), h.seq,
                    cit->second.leg, leg, cit->second.data, data, false);
            }
            if (failover && leg == active_leg_
                && cit->second.leg != active_leg_) {
                cit->second.leg = active_leg_;
            }
            ++duplicates_suppressed_;
            return;
        }
        seq_cand_pkts_.emplace(
            offset, CandPkt {leg, rx_ns, h.seq, h.timestamp, std::move(data)});
        trim_candidates(seq_cand_pkts_);
        const bool check_ts =
            !failover && cfg_.playout_mode == PlayoutMode::rtp_ts;
        const auto start = confirmed_run_start(seq_cand_pkts_, check_ts);
        if (start.has_value()) {
            CandMap confirmed = std::move(seq_cand_pkts_);
            seq_cand_pkts_.clear();
            seq_cand_active_ = false;
            seq_retired_ref_ = static_cast<uint16_t>(
                static_cast<uint64_t>(max_seen_seq_) & 0xFFFFULL);
            seq_retired_until_ns_ = rx_ns + seq_retire_ns();
            if (failover) {
                adopt_failover_candidates(
                    std::move(confirmed), *start, active_ssrc_, rx_ns);
            } else {
                adopt_candidates(
                    std::move(confirmed), *start, active_ssrc_, rx_ns);
            }
        }
    }

    // A packet of the active SSRC whose RTP timestamp is beyond
    // max_ts_jump_ms. One such packet is noise and stays rejected; under the
    // confirm policy a sustained run on a new timestamp base is a source
    // discontinuity and starts a new generation.
    void hold_ts_candidate(int leg, int64_t rx_ns, const RtpHeader& h,
        int64_t ext, std::vector<uint8_t> data)
    {
        ts_cand_.erase(ts_cand_.begin(), ts_cand_.lower_bound(next_emit_seq_));
        const auto it = ts_cand_.find(ext);
        if (it != ts_cand_.end()) {
            if (it->second.data != data) {
                record_conflict(generation_, ext, it->second.leg, leg,
                    it->second.data, data, false);
            }
            ++duplicates_suppressed_;
            return;
        }
        ts_cand_.emplace(
            ext, CandPkt {leg, rx_ns, h.seq, h.timestamp, std::move(data)});
        trim_candidates(ts_cand_);
        const auto start = confirmed_run_start(ts_cand_, true);
        if (start.has_value()) {
            CandMap confirmed = std::move(ts_cand_);
            ts_cand_.clear();
            adopt_candidates(std::move(confirmed), *start, active_ssrc_, rx_ns);
        }
    }

    void anchor_generation(
        uint32_t ssrc, uint16_t seq, int64_t rx_ns, bool is_reanchor)
    {
        if (is_reanchor) {
            ReanchorEvent ev {generation_,
                static_cast<uint16_t>(generation_ + 1U), active_ssrc_, ssrc,
                seq, rx_ns};
            ++reanchor_total_;
            if (recent_reanchors_.size() == kMaxRecentEvents) {
                recent_reanchors_.pop_front();
            }
            recent_reanchors_.push_back(ev);
            if (cb_.on_reanchor) {
                cb_.on_reanchor(ev);
            }

            // A same-SSRC sequence or timestamp re-base keeps the SSRC usable.
            // An SSRC change retires the old SSRC and clears any sequence
            // retirement window carried from it.
            if (ssrc != active_ssrc_) {
                retired_ssrcs_[active_ssrc_] = generation_;
                if (retired_ssrcs_.size() > 256U) {
                    retired_ssrcs_.erase(retired_ssrcs_.begin());
                }
                seq_retired_until_ns_ = 0;
            }
            ++generation_;
            buf_.clear();
            buf_bytes_ = 0;
            for (const auto& entry : history_ring_) {
                if (entry.seen_a && !entry.seen_b) {
                    ++evicted_only_a_;
                }
                if (entry.seen_b && !entry.seen_a) {
                    ++evicted_only_b_;
                }
            }
            history_index_.clear();
            history_ring_.clear();
            playout_clock_.reset();
            has_last_emit_ns_ = false;
            last_emit_ns_ = 0;
        }
        anchored_ = true;
        active_ssrc_ = ssrc;
        generation_emitted_ = 0;
        next_emit_seq_ = seq;
        max_seen_seq_ = seq;
        highest_emitted_seq_ = static_cast<int64_t>(seq) - 1;
        seen_max_leg_[0] = -1;
        seen_max_leg_[1] = -1;
        cand_active_ = false;
        cand_pkts_.clear();
        seq_cand_active_ = false;
        seq_cand_pkts_.clear();
        ts_cand_.clear();
    }

    [[nodiscard]] int64_t extend_seq(uint16_t seq) const noexcept
    {
        const auto ref16 = static_cast<uint16_t>(
            static_cast<uint64_t>(max_seen_seq_) & 0xFFFFULL);
        const auto delta = static_cast<int16_t>(seq - ref16);
        return max_seen_seq_ + static_cast<int64_t>(delta);
    }

    void handle_failover(
        int leg, int64_t rx_ns, const RtpHeader& h, std::vector<uint8_t> data)
    {
        if (!anchored_) {
            if (cfg_.primary_leg >= 0 && leg != cfg_.primary_leg) {
                const int64_t wait_ns = rx_ns - first_any_rx_ns_;
                if (wait_ns < static_cast<int64_t>(cfg_.failover_silence_ms)
                        * 1'000'000LL) {
                    return;
                }
                ++failover_switches_;
            }
            active_leg_ = leg;
            initial_active_leg_ = leg;
            anchor_generation(h.ssrc, h.seq, rx_ns, false);
        }
        if (h.ssrc != active_ssrc_) {
            if (cfg_.reanchor_policy == ReanchorPolicy::reject
                || retired_ssrcs_.count(h.ssrc) != 0U) {
                ++stale_gen_rejected_;
                return;
            }
            hold_ssrc_candidate(leg, rx_ns, h, std::move(data), true);
            return;
        }
        const int64_t ext = extend_seq(h.seq);
        if (std::abs(ext - max_seen_seq_) > cfg_.max_seq_jump) {
            ++ambiguous_jump_rejected_;
            if (cfg_.reanchor_policy == ReanchorPolicy::confirm) {
                hold_seq_candidate(leg, rx_ns, h, std::move(data), true);
            }
            return;
        }
        if (ext > max_seen_seq_) {
            max_seen_seq_ = ext;
        }

        if (leg != active_leg_) {
            if (cfg_.failback_ms > 0 && cfg_.primary_leg >= 0
                && leg == cfg_.primary_leg) {
                if (primary_healthy_since_ns_ == 0) {
                    primary_healthy_since_ns_ = rx_ns;
                } else if (rx_ns - primary_healthy_since_ns_
                        >= static_cast<int64_t>(cfg_.failback_ms) * 1'000'000LL
                    && ext > highest_emitted_seq_) {
                    active_leg_ = leg;
                    primary_healthy_since_ns_ = 0;
                    ++failback_switches_;
                }
            }
            if (leg != active_leg_) {
                const auto uactive = static_cast<size_t>(active_leg_);
                const int64_t silence_ns = last_leg_rx_ns_[uactive] > 0
                    ? (rx_ns - last_leg_rx_ns_[uactive])
                    : 0;
                if (silence_ns >= static_cast<int64_t>(cfg_.failover_silence_ms)
                            * 1'000'000LL
                    && ext > highest_emitted_seq_) {
                    active_leg_ = leg;
                    primary_healthy_since_ns_ = 0;
                    ++failover_switches_;
                } else {
                    if (ext <= highest_emitted_seq_) {
                        ++duplicates_suppressed_;
                    }
                    return;
                }
            }
        } else {
            if (cfg_.failback_ms > 0 && cfg_.primary_leg >= 0
                && active_leg_ != cfg_.primary_leg) {
                const auto uprim = static_cast<size_t>(cfg_.primary_leg);
                if (last_leg_rx_ns_[uprim] > 0
                    && (rx_ns - last_leg_rx_ns_[uprim])
                        >= static_cast<int64_t>(cfg_.failover_silence_ms)
                            * 1'000'000LL) {
                    primary_healthy_since_ns_ = 0;
                }
            }
        }

        if (ext <= highest_emitted_seq_) {
            ++duplicates_suppressed_;
            return;
        }
        if (ext > highest_emitted_seq_ + 1) {
            record_missing(highest_emitted_seq_ + 1, ext - 1, "failover_gap");
        }
        highest_emitted_seq_ = ext;
        next_emit_seq_ = ext + 1;
        emit_raw(data.data(), data.size(), leg, rx_ns, rx_ns, false, ext);
    }

    void handle_merge(
        int leg, int64_t rx_ns, const RtpHeader& h, std::vector<uint8_t> data)
    {
        if (!anchored_) {
            anchor_generation(h.ssrc, h.seq, rx_ns, false);
        }

        if (h.ssrc != active_ssrc_) {
            if (cfg_.reanchor_policy == ReanchorPolicy::reject
                || retired_ssrcs_.count(h.ssrc) != 0U) {
                ++stale_gen_rejected_;
                return;
            }
            hold_ssrc_candidate(leg, rx_ns, h, std::move(data), false);
            return;
        }

        insert_merge_packet(leg, rx_ns, h, std::move(data));
    }

    void insert_merge_packet(
        int leg, int64_t rx_ns, const RtpHeader& h, std::vector<uint8_t> data)
    {
        const int64_t ext = extend_seq(h.seq);
        if (std::abs(ext - max_seen_seq_) > cfg_.max_seq_jump) {
            ++ambiguous_jump_rejected_;
            if (cfg_.reanchor_policy == ReanchorPolicy::confirm) {
                hold_seq_candidate(leg, rx_ns, h, std::move(data), false);
            }
            return;
        }

        const bool allow_pre_emit_backfill = (generation_emitted_ == 0U)
            && (ext < next_emit_seq_)
            && ((next_emit_seq_ - ext)
                <= static_cast<int64_t>(std::max(cfg_.max_window_pkts, 64)));
        if (ext < next_emit_seq_ && !allow_pre_emit_backfill) {
            const auto uleg = static_cast<size_t>(leg);
            if (ext > seen_max_leg_[uleg]) {
                seen_max_leg_[uleg] = ext;
            }
            const auto it = history_index_.find(ext);
            if (it != history_index_.end() && it->second >= history_base_idx_) {
                auto& entry = history_ring_[it->second - history_base_idx_];
                if (leg == 0) {
                    entry.seen_a = true;
                } else {
                    entry.seen_b = true;
                }
                if (leg != entry.first_leg) {
                    skew_abs_.push(std::abs(rx_ns - entry.first_rx_ns));
                }
                if (entry.data != data) {
                    record_conflict(generation_, ext, entry.first_leg, leg,
                        entry.data, data, true);
                }
                ++duplicates_suppressed_;
            } else if (ext <= highest_emitted_seq_
                && (highest_emitted_seq_ - ext)
                    >= static_cast<int64_t>(cfg_.history_ring_cap)) {
                ++duplicates_suppressed_;
            } else {
                ++late_discards_;
            }
            return;
        }

        const auto bit = buf_.find(ext);
        if (bit != buf_.end()) {
            const auto uleg = static_cast<size_t>(leg);
            if (ext > seen_max_leg_[uleg]) {
                seen_max_leg_[uleg] = ext;
            }
            auto& bp = bit->second;
            if (leg == 0) {
                bp.seen_a = true;
            } else {
                bp.seen_b = true;
            }
            if (leg != bp.first_leg) {
                skew_abs_.push(std::abs(rx_ns - bp.first_rx_ns));
            }
            if (bp.data != data) {
                record_conflict(
                    generation_, ext, bp.first_leg, leg, bp.data, data, false);
            }
            ++duplicates_suppressed_;
            return;
        }

        // Map unique first arrival through the RTP playout clock before mutating
        // sequence frontiers so invalid timestamp jumps fail closed cleanly.
        int64_t release_ns = rx_ns;
        if (cfg_.playout_mode == PlayoutMode::rtp_ts) {
            const bool forward_first = (ext >= max_seen_seq_);
            const auto mapped =
                playout_clock_.map_arrival(h.timestamp, rx_ns, forward_first);
            if (!mapped.valid) {
                ++ts_jump_rejected_;
                if (cfg_.reanchor_policy == ReanchorPolicy::confirm) {
                    hold_ts_candidate(leg, rx_ns, h, ext, std::move(data));
                }
                return;
            }
            release_ns = mapped.release_ns;
        }

        if (allow_pre_emit_backfill) {
            next_emit_seq_ = ext;
            highest_emitted_seq_ = ext - 1;
        }
        const auto uleg = static_cast<size_t>(leg);
        if (ext > max_seen_seq_) {
            max_seen_seq_ = ext;
        }
        if (ext > seen_max_leg_[uleg]) {
            seen_max_leg_[uleg] = ext;
        }

        BufferedPkt bp {};
        bp.first_leg = leg;
        bp.first_rx_ns = rx_ns;
        bp.release_ns = release_ns;
        bp.seen_a = (leg == 0);
        bp.seen_b = (leg == 1);
        buf_bytes_ += data.size();
        bp.data = std::move(data);
        buf_.emplace(ext, std::move(bp));

        drain_ready_and_bounds(rx_ns);

        if (buf_.size() > peak_queue_pkts_) {
            peak_queue_pkts_ = buf_.size();
        }
        if (buf_bytes_ > peak_queue_bytes_) {
            peak_queue_bytes_ = buf_bytes_;
        }
        if (!buf_.empty()) {
            const int64_t age = rx_ns - oldest_buffered_rx_ns();
            if (age > peak_queue_age_ns_) {
                peak_queue_age_ns_ = age;
            }
        }
    }

    void drain_ready_and_bounds(int64_t now_ns)
    {
        emit_contiguous(now_ns, false);
        enforce_bounds(now_ns);
    }

    void emit_contiguous(int64_t now_ns, bool force_flush,
        size_t max_pkts = std::numeric_limits<size_t>::max())
    {
        for (size_t emitted = 0; emitted < max_pkts && !buf_.empty();
            ++emitted) {
            auto it = buf_.begin();
            if (it->first != next_emit_seq_) {
                break;
            }
            if (!force_flush && cfg_.playout_mode == PlayoutMode::rtp_ts) {
                const int64_t effective_release = has_last_emit_ns_
                    ? std::max(it->second.release_ns, last_emit_ns_)
                    : it->second.release_ns;
                if (now_ns < effective_release) {
                    break;
                }
                if (now_ns - it->second.release_ns > kPlayoutLateThresholdNs) {
                    ++playout_late_emissions_;
                }
            }
            BufferedPkt bp = std::move(it->second);
            buf_bytes_ -= bp.data.size();
            buf_.erase(it);

            const int other = 1 - bp.first_leg;
            const bool rescued = (cfg_.strategy == Strategy::merge)
                && (seen_max_leg_[static_cast<size_t>(other)] > next_emit_seq_)
                && ((other == 0 && !bp.seen_a) || (other == 1 && !bp.seen_b));
            if (rescued) {
                ++recovered_from_[static_cast<size_t>(bp.first_leg)];
            }

            emit_raw(bp.data.data(), bp.data.size(), bp.first_leg, now_ns,
                bp.first_rx_ns, rescued, next_emit_seq_);

            if (cfg_.history_ring_cap > 0U) {
                if (history_ring_.size() == cfg_.history_ring_cap) {
                    const auto& old = history_ring_.front();
                    if (old.seen_a && !old.seen_b) {
                        ++evicted_only_a_;
                    }
                    if (old.seen_b && !old.seen_a) {
                        ++evicted_only_b_;
                    }
                    history_index_.erase(old.ext_seq);
                    history_ring_.pop_front();
                    ++history_base_idx_;
                }
                const size_t slot_id = history_base_idx_ + history_ring_.size();
                history_index_[next_emit_seq_] = slot_id;
                history_ring_.push_back(
                    {generation_, next_emit_seq_, bp.first_leg, bp.first_rx_ns,
                        bp.seen_a, bp.seen_b, std::move(bp.data)});
            } else {
                if (bp.seen_a && !bp.seen_b) {
                    ++evicted_only_a_;
                }
                if (bp.seen_b && !bp.seen_a) {
                    ++evicted_only_b_;
                }
            }

            highest_emitted_seq_ = next_emit_seq_;
            ++next_emit_seq_;
        }
    }

    void enforce_bounds(int64_t now_ns)
    {
        // 1. Packet-window bound (hard memory ceiling, independent of time).
        //    Only the overflow is released, oldest first, so a stream faster
        //    than max_window_pkts / playout_delay keeps a steady output at a
        //    shorter effective delay instead of emptying the queue in bursts.
        while (!buf_.empty() && cfg_.max_window_pkts > 0) {
            emit_contiguous(now_ns, false);
            if (buf_.empty()) {
                break;
            }
            const int64_t excess = buf_.rbegin()->first - next_emit_seq_
                - cfg_.max_window_pkts + 1;
            if (excess <= 0) {
                break;
            }
            const int64_t first_avail = buf_.begin()->first;
            if (first_avail > next_emit_seq_) {
                const int64_t skip_to =
                    std::min(next_emit_seq_ + excess, first_avail);
                record_missing(next_emit_seq_, skip_to - 1, "packet_window");
                next_emit_seq_ = skip_to;
                continue;
            }
            const uint64_t before = emitted_total_;
            emit_contiguous(now_ns, true, static_cast<size_t>(excess));
            playout_window_evictions_ += emitted_total_ - before;
        }

        // 2. RTP-timestamp playout deadline bound (rtp-ts mode): skip a gap once
        //    the earliest buffered packet behind it reaches its playout time.
        if (cfg_.playout_mode == PlayoutMode::rtp_ts) {
            while (!buf_.empty()) {
                const auto it = buf_.begin();
                if (it->first == next_emit_seq_) {
                    const int64_t effective_release = has_last_emit_ns_
                        ? std::max(it->second.release_ns, last_emit_ns_)
                        : it->second.release_ns;
                    if (now_ns < effective_release) {
                        break;
                    }
                    emit_contiguous(now_ns, false);
                    continue;
                }
                if (now_ns < it->second.release_ns) {
                    break;
                }
                record_missing(
                    next_emit_seq_, it->first - 1, "playout_deadline");
                next_emit_seq_ = it->first;
                emit_contiguous(now_ns, false);
            }
        }

        // 3. Wall-clock safety hold bound (protects against stalled RTP timestamps
        //    and defines the exact Gate B bound in immediate mode).
        const int64_t hold_ns =
            static_cast<int64_t>(cfg_.hold_ms) * 1'000'000LL;
        while (!buf_.empty() && cfg_.hold_ms >= 0) {
            if (buf_.begin()->first == next_emit_seq_) {
                break;
            }
            const int64_t oldest_rx = oldest_buffered_rx_ns();
            const int64_t age = now_ns - oldest_rx;
            if (age < hold_ns) {
                break;
            }
            if (age > peak_queue_age_ns_) {
                peak_queue_age_ns_ = age;
            }
            const int64_t first_avail = buf_.begin()->first;
            record_missing(next_emit_seq_, first_avail - 1, "time_hold");
            next_emit_seq_ = first_avail;
            emit_contiguous(
                now_ns, cfg_.playout_mode == PlayoutMode::immediate);
        }
    }

    [[nodiscard]] int64_t oldest_buffered_rx_ns() const noexcept
    {
        int64_t oldest = buf_.begin()->second.first_rx_ns;
        for (const auto& kv : buf_) {
            if (kv.second.first_rx_ns < oldest) {
                oldest = kv.second.first_rx_ns;
            }
        }
        return oldest;
    }

    void emit_raw(const uint8_t* data, size_t len, int leg, int64_t emit_ns,
        int64_t first_rx_ns, bool rescued, int64_t ext_seq)
    {
        if (has_last_emit_ns_) {
            inter_emit_.push(std::max<int64_t>(0, emit_ns - last_emit_ns_));
        }
        has_last_emit_ns_ = true;
        last_emit_ns_ = emit_ns;

        ++emitted_total_;
        ++generation_emitted_;
        emitted_bytes_ += len;
        ++emitted_leg_[static_cast<size_t>(leg)];
        inc_delays_.push(std::max<int64_t>(0, emit_ns - first_rx_ns));
        if (cb_.on_emit) {
            cb_.on_emit(data, len, leg, generation_, ext_seq, rescued, emit_ns,
                first_rx_ns);
        }
    }

    void record_missing(
        int64_t first_ext, int64_t last_ext, std::string_view reason)
    {
        if (last_ext < first_ext) {
            return;
        }
        const auto cnt = static_cast<uint64_t>(last_ext - first_ext + 1);
        missing_skipped_total_ += cnt;
        if (reason == "time_hold") {
            deadline_miss_time_ += cnt;
        } else if (reason == "playout_deadline") {
            deadline_miss_playout_ += cnt;
        } else if (reason == "packet_window") {
            deadline_miss_window_ += cnt;
        } else if (reason == "eos_unrecoverable") {
            deadline_miss_eos_ += cnt;
        }
        MissingRange mr {generation_, first_ext, last_ext, std::string(reason)};
        if (recent_missing_.size() == kMaxRecentEvents) {
            recent_missing_.pop_front();
        }
        recent_missing_.push_back(mr);
        if (cb_.on_missing) {
            cb_.on_missing(mr);
        }
    }

    void record_conflict(uint16_t gen, int64_t ext_seq, int first_leg,
        int second_leg, const std::vector<uint8_t>& a,
        const std::vector<uint8_t>& b, bool after_emit)
    {
        const size_t n = std::min(a.size(), b.size());
        size_t diff_off = n;
        for (size_t i = 0; i < n; ++i) {
            if (a[i] != b[i]) {
                diff_off = i;
                break;
            }
        }
        ConflictEvent ev {gen, ext_seq, first_leg, second_leg, a.size(),
            b.size(), diff_off, after_emit};
        ++conflict_total_;
        if (recent_conflicts_.size() == kMaxRecentEvents) {
            recent_conflicts_.pop_front();
        }
        recent_conflicts_.push_back(ev);
        if (cb_.on_conflict) {
            cb_.on_conflict(ev);
        }
    }

    [[nodiscard]] uint64_t count_only_seen(int leg) const noexcept
    {
        uint64_t total = (leg == 0) ? evicted_only_a_ : evicted_only_b_;
        for (const auto& e : history_ring_) {
            if (leg == 0 && e.seen_a && !e.seen_b) {
                ++total;
            }
            if (leg == 1 && e.seen_b && !e.seen_a) {
                ++total;
            }
        }
        return total;
    }

    EngineConfig cfg_;
    EngineCallbacks cb_;
    RtpPlayoutClock playout_clock_;

    bool anchored_ = false;
    uint16_t generation_ = 0;
    uint32_t active_ssrc_ = 0;
    uint64_t generation_emitted_ = 0;
    int64_t next_emit_seq_ = 0;
    int64_t max_seen_seq_ = 0;
    int64_t highest_emitted_seq_ = -1;
    std::array<int64_t, 2> seen_max_leg_ {-1, -1};
    int active_leg_ = -1;
    int initial_active_leg_ = -1;
    int64_t primary_healthy_since_ns_ = 0;
    bool has_last_emit_ns_ = false;
    int64_t last_emit_ns_ = 0;

    std::unordered_map<uint32_t, uint16_t> retired_ssrcs_;
    bool cand_active_ = false;
    uint32_t cand_ssrc_ = 0;
    uint16_t cand_base_seq_ = 0;
    CandMap cand_pkts_;
    bool seq_cand_active_ = false;
    uint16_t seq_cand_base_seq_ = 0;
    CandMap seq_cand_pkts_;
    uint16_t seq_retired_ref_ = 0;
    int64_t seq_retired_until_ns_ = 0;
    CandMap ts_cand_;

    std::map<int64_t, BufferedPkt> buf_;
    size_t buf_bytes_ = 0;
    std::deque<EmittedEntry> history_ring_;
    std::unordered_map<int64_t, size_t> history_index_;
    size_t history_base_idx_ = 0;
    uint64_t evicted_only_a_ = 0;
    uint64_t evicted_only_b_ = 0;

    std::array<uint64_t, 2> rx_leg_pkts_ {0, 0};
    std::array<uint64_t, 2> rx_leg_bytes_ {0, 0};
    std::array<int64_t, 2> last_leg_rx_ns_ {0, 0};
    int64_t first_any_rx_ns_ = 0;
    int64_t last_any_rx_ns_ = 0;
    uint64_t invalid_rtp_ = 0;
    uint64_t emitted_total_ = 0;
    uint64_t emitted_bytes_ = 0;
    std::array<uint64_t, 2> emitted_leg_ {0, 0};
    std::array<uint64_t, 2> recovered_from_ {0, 0};
    uint64_t duplicates_suppressed_ = 0;
    uint64_t late_discards_ = 0;
    uint64_t stale_gen_rejected_ = 0;
    uint64_t ambiguous_jump_rejected_ = 0;
    uint64_t ts_jump_rejected_ = 0;
    uint64_t missing_skipped_total_ = 0;
    uint64_t deadline_miss_time_ = 0;
    uint64_t deadline_miss_playout_ = 0;
    uint64_t deadline_miss_window_ = 0;
    uint64_t deadline_miss_eos_ = 0;
    uint64_t playout_late_emissions_ = 0;
    uint64_t playout_window_evictions_ = 0;
    uint64_t failover_switches_ = 0;
    uint64_t failback_switches_ = 0;
    uint64_t conflict_total_ = 0;
    uint64_t reanchor_total_ = 0;
    size_t peak_queue_pkts_ = 0;
    size_t peak_queue_bytes_ = 0;
    int64_t peak_queue_age_ns_ = 0;

    BoundedQuantileRing inc_delays_;
    BoundedQuantileRing skew_abs_;
    BoundedQuantileRing inter_emit_;
    std::deque<MissingRange> recent_missing_;
    std::deque<ConflictEvent> recent_conflicts_;
    std::deque<ReanchorEvent> recent_reanchors_;
};

} // namespace rtp_srt_gw
