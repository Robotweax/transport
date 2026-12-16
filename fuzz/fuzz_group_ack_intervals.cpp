// SPDX-License-Identifier: MIT
#include "robotweax/srt/session.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

using namespace robotweax::srt;
namespace {

constexpr std::size_t domain_size = 640U;
constexpr std::size_t max_fuzz_steps = 640U;

struct ReferenceIntervalSet {
    std::array<bool, domain_size> bits {};

    void insert(std::uint64_t start, std::uint64_t end) noexcept
    {
        if (start >= end || start >= domain_size) {
            return;
        }
        const std::size_t hi =
            static_cast<std::size_t>(std::min<std::uint64_t>(end, domain_size));
        for (std::size_t p = static_cast<std::size_t>(start); p < hi; ++p) {
            bits[p] = true;
        }
    }

    void insert_difference(std::uint64_t start, std::uint64_t end,
        const ReferenceIntervalSet& excluded) noexcept
    {
        if (start >= end || start >= domain_size) {
            return;
        }
        const std::size_t hi =
            static_cast<std::size_t>(std::min<std::uint64_t>(end, domain_size));
        for (std::size_t p = static_cast<std::size_t>(start); p < hi; ++p) {
            if (!excluded.bits[p]) {
                bits[p] = true;
            }
        }
    }

    void prune_before(std::uint64_t pos) noexcept
    {
        const std::size_t hi =
            static_cast<std::size_t>(std::min<std::uint64_t>(pos, domain_size));
        for (std::size_t p = 0; p < hi; ++p) {
            bits[p] = false;
        }
    }

    void erase(std::uint64_t start, std::uint64_t end) noexcept
    {
        if (start >= end || start >= domain_size) {
            return;
        }
        const std::size_t hi =
            static_cast<std::size_t>(std::min<std::uint64_t>(end, domain_size));
        for (std::size_t p = static_cast<std::size_t>(start); p < hi; ++p) {
            bits[p] = false;
        }
    }

    void clear() noexcept
    {
        bits.fill(false);
    }

    [[nodiscard]] std::uint64_t interval_end_containing(
        std::uint64_t pos) const noexcept
    {
        if (pos >= domain_size || !bits[static_cast<std::size_t>(pos)]) {
            return pos;
        }
        std::size_t cur = static_cast<std::size_t>(pos);
        while (cur < domain_size && bits[cur]) {
            ++cur;
        }
        return static_cast<std::uint64_t>(cur);
    }

    [[nodiscard]] std::uint64_t max_end() const noexcept
    {
        for (std::size_t p = domain_size; p > 0U; --p) {
            if (bits[p - 1U]) {
                return static_cast<std::uint64_t>(p);
            }
        }
        return 0U;
    }
};

void verify_structural_invariants(
    const CoalescedPositionIntervals& set) noexcept
{
    const auto entries = set.entries();
    if (entries.size() > CoalescedPositionIntervals::max_intervals) {
        std::abort();
    }
    if (set.empty() != (entries.empty())) {
        std::abort();
    }
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].start >= entries[i].end) {
            std::abort();
        }
        if (i > 0U && entries[i - 1U].end >= entries[i].start) {
            std::abort();
        }
    }
}

void verify_matches_reference(const CoalescedPositionIntervals& actual,
    const ReferenceIntervalSet& expected,
    bool verify_all_queries = false) noexcept
{
    verify_structural_invariants(actual);
    if (actual.max_end() != expected.max_end()) {
        std::abort();
    }
    std::size_t cursor = 0U;
    for (const auto& entry : actual.entries()) {
        if (entry.end > domain_size) {
            std::abort();
        }
        const auto start = static_cast<std::size_t>(entry.start);
        const auto end = static_cast<std::size_t>(entry.end);
        for (std::size_t p = cursor; p < start; ++p) {
            if (expected.bits[p]) {
                std::abort();
            }
        }
        for (std::size_t p = start; p < end; ++p) {
            if (!expected.bits[p]) {
                std::abort();
            }
        }
        cursor = end;
    }
    for (std::size_t p = cursor; p < domain_size; ++p) {
        if (expected.bits[p]) {
            std::abort();
        }
    }
    if (verify_all_queries) {
        for (std::size_t p = 0; p < domain_size; ++p) {
            const auto pos = static_cast<std::uint64_t>(p);
            if (actual.contains(pos) != expected.bits[p]) {
                std::abort();
            }
            if (actual.interval_end_containing(pos)
                != expected.interval_end_containing(pos)) {
                std::abort();
            }
        }
    }
}

void verify_point_queries(const CoalescedPositionIntervals& actual,
    const ReferenceIntervalSet& expected, std::uint64_t pos) noexcept
{
    if (pos >= domain_size) {
        return;
    }
    if (actual.contains(pos) != expected.bits[static_cast<std::size_t>(pos)]) {
        std::abort();
    }
    if (actual.interval_end_containing(pos)
        != expected.interval_end_containing(pos)) {
        std::abort();
    }
}

std::uint16_t read_u16(
    std::span<const std::byte> data, std::size_t& offset) noexcept
{
    if (offset + 2U > data.size()) {
        return 0U;
    }
    const auto hi = std::to_integer<std::uint16_t>(data[offset]);
    const auto lo = std::to_integer<std::uint16_t>(data[offset + 1U]);
    offset += 2U;
    return static_cast<std::uint16_t>((hi << 8U) | lo);
}

void fuzz_coalesced_intervals(std::span<const std::byte> input) noexcept
{
    CoalescedPositionIntervals actual;
    CoalescedPositionIntervals excluded;
    ReferenceIntervalSet ref_actual;
    ReferenceIntervalSet ref_excluded;

    std::size_t offset = 0U;
    std::size_t steps = 0U;
    while (offset + 5U <= input.size() && steps < max_fuzz_steps) {
        ++steps;
        const auto op = std::to_integer<std::uint8_t>(input[offset++]) & 0x07U;
        const std::uint64_t a = read_u16(input, offset) % domain_size;
        const std::uint64_t b = read_u16(input, offset) % (domain_size + 1U);

        if (op == 0U || op == 1U) {
            std::vector<CoalescedPositionIntervals::Interval> before(
                actual.entries().begin(), actual.entries().end());
            const bool ok = actual.insert(a, b);
            verify_structural_invariants(actual);
            if (ok) {
                ref_actual.insert(a, b);
                verify_matches_reference(actual, ref_actual);
            } else {
                // Overflow must not discard any existing interval.
                const auto after = actual.entries();
                if (after.size() != before.size()
                    || !std::equal(
                        before.begin(), before.end(), after.begin())) {
                    std::abort();
                }
            }
        } else if (op == 2U) {
            if (excluded.insert(a, b)) {
                ref_excluded.insert(a, b);
                verify_matches_reference(excluded, ref_excluded);
            } else {
                verify_structural_invariants(excluded);
            }
        } else if (op == 3U || op == 4U) {
            const bool ok = actual.insert_difference(a, b, excluded);
            verify_structural_invariants(actual);
            if (ok) {
                ref_actual.insert_difference(a, b, ref_excluded);
                verify_matches_reference(actual, ref_actual);
            } else {
                // Re-sync reference after partial overflow so subsequent ops
                // continue testing structural invariants.
                ref_actual.clear();
                for (const auto& entry : actual.entries()) {
                    ref_actual.insert(entry.start, entry.end);
                }
            }
        } else if (op == 5U) {
            actual.prune_before(a);
            ref_actual.prune_before(a);
            verify_matches_reference(actual, ref_actual);
        } else if (op == 6U) {
            std::vector<CoalescedPositionIntervals::Interval> before(
                actual.entries().begin(), actual.entries().end());
            const bool ok = actual.erase(a, b);
            verify_structural_invariants(actual);
            if (ok) {
                ref_actual.erase(a, b);
                verify_matches_reference(actual, ref_actual);
            } else {
                const auto after = actual.entries();
                if (after.size() != before.size()
                    || !std::equal(
                        before.begin(), before.end(), after.begin())) {
                    std::abort();
                }
            }
        } else {
            excluded.prune_before(a);
            ref_excluded.prune_before(a);
            verify_matches_reference(excluded, ref_excluded);
        }
        verify_point_queries(actual, ref_actual, a);
        verify_point_queries(excluded, ref_excluded, a);
    }
    verify_matches_reference(actual, ref_actual, true);
    verify_matches_reference(excluded, ref_excluded, true);
}

void fuzz_session_ack_tracking(std::span<const std::byte> input) noexcept
{
    ReliabilitySession::Configuration cfg {};
    cfg.local_initial_sequence = SequenceNumber {100U};
    cfg.peer_initial_sequence = SequenceNumber {100U};
    cfg.send_capacity_packets = 64U;
    cfg.receive_capacity_packets = 64U;
    ReliabilitySession session {cfg};
    session.enable_group_ack_tracking();

    ReferenceIntervalSet ref_clean;
    ReferenceIntervalSet ref_dropped;
    std::array<bool, domain_size> dropped_before_acked {};
    std::uint64_t ref_watermark = 0U;
    std::uint64_t ref_prune_floor = 0U;
    bool ref_overflow = false;
    std::uint64_t ref_overflow_high_water = 0U;
    std::uint64_t ref_overflow_events = 0U;

    std::size_t offset = 0U;
    std::size_t steps = 0U;
    while (offset + 5U <= input.size() && steps < max_fuzz_steps) {
        ++steps;
        const auto op = std::to_integer<std::uint8_t>(input[offset++]) % 3U;
        const std::uint64_t a = read_u16(input, offset) % domain_size;
        const std::uint64_t b = read_u16(input, offset) % (domain_size + 1U);

        if (op == 0U) {
            // Local sender TTL/DROPREQ drop range [a, b).
            const std::uint64_t clamped_start = std::max(a, ref_prune_floor);
            session.record_sender_dropped_range(a, b);
            if (clamped_start < b) {
                for (std::uint64_t p = clamped_start; p < b && p < domain_size;
                    ++p) {
                    if (p >= ref_watermark) {
                        dropped_before_acked[static_cast<std::size_t>(p)] =
                            true;
                    }
                }
                if (ref_overflow) {
                    ref_overflow_high_water =
                        std::max(ref_overflow_high_water, b);
                } else if (session.ack_interval_overflow()) {
                    ref_overflow = true;
                    ref_overflow_high_water =
                        std::max(ref_overflow_high_water, b);
                    ++ref_overflow_events;
                } else {
                    ref_dropped.insert(clamped_start, b);
                }
            }
        } else if (op == 1U) {
            // Authenticated peer Full ACK floor at `a`.
            const std::uint64_t prev_watermark = ref_watermark;
            session.record_authenticated_peer_ack(a);
            if (!session.authenticated_peer_ack_known()) {
                std::abort();
            }
            if (a > ref_watermark) {
                ref_watermark = a;
            }
            if (session.authenticated_peer_ack_watermark() != ref_watermark) {
                std::abort();
            }
            if (a > prev_watermark) {
                if (ref_overflow) {
                    ref_overflow_high_water =
                        std::max(ref_overflow_high_water, a);
                } else {
                    const std::uint64_t clean_start =
                        std::max(prev_watermark, ref_prune_floor);
                    if (session.ack_interval_overflow()) {
                        ref_overflow = true;
                        ref_overflow_high_water =
                            std::max(ref_overflow_high_water, a);
                        ++ref_overflow_events;
                    } else if (a > clean_start) {
                        ref_clean.insert_difference(
                            clean_start, a, ref_dropped);
                    }
                }
            }
        } else {
            // Sibling-driven shared replay prune before `a` (including P3-L5
            // overflow recovery once prune reaches the overflow high-water mark).
            session.prune_group_ack_tracking_before(a);
            if (a > ref_prune_floor) {
                ref_prune_floor = a;
            }
            ref_clean.prune_before(a);
            ref_dropped.prune_before(a);
            if (ref_overflow && ref_prune_floor >= ref_overflow_high_water) {
                ref_overflow = false;
                ref_overflow_high_water = 0U;
            }
        }

        verify_structural_invariants(session.clean_ack_ranges());
        verify_structural_invariants(session.sender_dropped_ranges());
        if (session.ack_interval_overflow() != ref_overflow
            || session.ack_interval_overflow_events() != ref_overflow_events) {
            std::abort();
        }

        if (ref_overflow) {
            continue;
        }

        verify_matches_reference(session.clean_ack_ranges(), ref_clean);
        verify_matches_reference(session.sender_dropped_ranges(), ref_dropped);
        verify_point_queries(session.clean_ack_ranges(), ref_clean, a);
        verify_point_queries(session.sender_dropped_ranges(), ref_dropped, a);

        // M-1 safety invariant: no position dropped before being ACKed may ever
        // be credited in clean_ack_ranges_, even after sibling-driven pruning
        // or overflow recovery.
        for (const auto& entry : session.clean_ack_ranges().entries()) {
            const auto hi = static_cast<std::size_t>(
                std::min<std::uint64_t>(entry.end, domain_size));
            for (std::size_t p = static_cast<std::size_t>(entry.start); p < hi;
                ++p) {
                if (dropped_before_acked[p]) {
                    std::abort();
                }
            }
        }
    }
    if (!ref_overflow) {
        verify_matches_reference(session.clean_ack_ranges(), ref_clean, true);
        verify_matches_reference(
            session.sender_dropped_ranges(), ref_dropped, true);
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size < 5U || size > 4096U) {
        return 0;
    }
    const auto input = std::as_bytes(std::span {data, size});
    fuzz_coalesced_intervals(input);
    fuzz_session_ack_tracking(input);
    return 0;
}
