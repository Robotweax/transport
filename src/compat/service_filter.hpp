#pragma once

#include "robotweax/srt/packet_filter.hpp"
#include "srt/srt.h"

namespace robotweax::srt::compat {

// One instance per sending runtime, protected by its queue mutex. Table updates
// are staged until the message has been accepted, including on blocking retries.
class ServiceFilter {
public:
    explicit ServiceFilter(const PidPacketFilter& configuration) noexcept;

    [[nodiscard]] std::size_t prepare(
        std::span<const std::byte> input, std::span<std::byte> output) noexcept;
    void commit() noexcept;
    void select(const PidPacketFilter& configuration) noexcept;
    [[nodiscard]] ROBOTWEAX_SRT_SERVICE_STATS statistics() const noexcept;

private:
    using Bytes = std::span<const std::uint8_t>;
    using Buffer = std::span<std::uint8_t>;
    using Pids = std::bitset<8192>;
    static constexpr auto capacity = PidPacketFilter::maximum_services;

    struct Section {
        std::array<std::uint8_t, 1024> data {};
        std::size_t size = 0;
        int continuity = -1;
    };

    // Input assembly and output continuity belong to the transport PID,
    // even when several selected programs share it.
    struct PmtPid {
        std::uint16_t pid = 0;
        Section section;
        std::uint8_t counter = 0;
    };

    struct Program {
        std::uint16_t pid = 0;
        std::uint16_t pcr_pid = 0;
        Pids streams;
        std::array<std::uint8_t, 1024> pending {};
        std::size_t length = 0;
        std::size_t offset = 0;
    };

    struct State {
        Section pat;
        std::uint8_t pat_counter = 0;
        int source_version = -1;
        std::uint8_t version = 0;
        bool selection_changed = false;
        std::array<std::uint8_t, 4> identity {};
        std::bitset<256> seen;
        std::array<std::uint16_t, capacity> mappings {};
        std::array<Program, capacity> programs {};
        // Each service may reference its own PMT and one other program's
        // PMT as its clock source. Only a complete PAT changes ownership.
        Pids collecting_pids;
        Pids pat_pids;
        Pids managed_pids;
        std::array<PmtPid, 2 * capacity> pmt_pids {};
        std::size_t next_program = 0;
        Pids streams;
        std::bitset<capacity> pending;
        std::uint16_t transport_id = 0;
    };

    std::array<std::uint16_t, capacity> ids_ {};
    std::size_t count_ = 0;
    std::array<State, 2> states_ {};
    unsigned active_ = 0;
    bool staged_ = false;
    ROBOTWEAX_SRT_SERVICE_STATS totals_ {};
    ROBOTWEAX_SRT_SERVICE_STATS next_ {};

    void update_pmt_pids(State& state) const noexcept;
    void update_streams(State& state) const noexcept;
    bool read_pat(State& state, Bytes section, Buffer output,
        std::uint8_t& counter) const noexcept;
    void read_pmt(
        State& state, std::uint16_t pid, Bytes section) const noexcept;
    bool emit_pending(
        State& state, Buffer output, Bytes pcr_packet = {}) noexcept;
    bool process(State& state, Bytes packet, Buffer output) noexcept;
};
} // namespace robotweax::srt::compat
