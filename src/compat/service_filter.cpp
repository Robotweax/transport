#include "compat/service_filter.hpp"

#include <algorithm>
#include <cstring>

namespace robotweax::srt::compat {
namespace {
using Bytes = std::span<const std::uint8_t>;
using Buffer = std::span<std::uint8_t>;
constexpr std::size_t packet_size = 188;

std::uint16_t word(Bytes bytes, std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>((bytes[offset] << 8) | bytes[offset + 1]);
}

std::uint16_t pid_at(Bytes bytes, std::size_t offset) noexcept
{
    return word(bytes, offset) & 0x1fffU;
}

std::uint32_t crc32_mpeg(Bytes data) noexcept
{
    std::uint32_t crc = 0xffffffffU;
    for (auto byte : data) {
        crc ^= static_cast<std::uint32_t>(byte) << 24U;
        for (int i = 0; i < 8; ++i) {
            crc = (crc << 1U) ^ ((crc & 0x80000000U) ? 0x04c11db7U : 0U);
        }
    }
    return crc;
}

void finish_section(Buffer data) noexcept
{
    const auto length = data.size() - 3;
    data[1] = static_cast<std::uint8_t>(0xb0U | (length >> 8U));
    data[2] = static_cast<std::uint8_t>(length);
    const auto crc = crc32_mpeg(data.first(data.size() - 4));
    for (unsigned i = 0; i < 4; ++i) {
        data[data.size() - 4 + i] =
            static_cast<std::uint8_t>(crc >> (24U - 8U * i));
    }
}

std::size_t emit(Buffer out, std::uint16_t pid, std::uint8_t& counter,
    Bytes data, bool start) noexcept
{
    std::fill(out.begin(), out.end(), std::uint8_t {0xff});
    out[0] = 0x47;
    out[1] = static_cast<std::uint8_t>((start ? 0x40 : 0) | (pid >> 8));
    out[2] = static_cast<std::uint8_t>(pid);
    out[3] = static_cast<std::uint8_t>(0x10U | (counter++ & 15U));
    out[4] = 0;
    auto payload = out.subspan(start ? 5 : 4);
    const auto n = std::min(payload.size(), data.size());
    std::copy_n(data.begin(), n, payload.begin());
    return n;
}

bool has_pcr_adaptation(Bytes packet) noexcept
{
    if ((packet[1] & 0x80U) != 0U || (packet[3] & 0x20U) == 0U) {
        return false;
    }
    const std::size_t af_len = packet[4];
    return af_len >= 7U && af_len <= 183U && (packet[5] & 0x10U) != 0U;
}

std::size_t minimal_adaptation_length(Bytes packet) noexcept
{
    const std::size_t af_len = packet[4];
    if (af_len == 0U || af_len > 183U) {
        return 0U;
    }
    const std::uint8_t flags = packet[5];
    std::size_t used = 1U;
    if ((flags & 0x10U) != 0U) {
        used += 6U;
    }
    if ((flags & 0x08U) != 0U) {
        used += 6U;
    }
    if ((flags & 0x04U) != 0U) {
        used += 1U;
    }
    if ((flags & 0x02U) != 0U) {
        if (used >= af_len) {
            return af_len;
        }
        used += 1U + packet[5U + used];
    }
    if ((flags & 0x01U) != 0U) {
        if (used >= af_len) {
            return af_len;
        }
        used += 1U + packet[5U + used];
    }
    return std::min(used, af_len);
}

// A pointer field may finish a previous section before starting another.
// Never join fragments across a missing payload or discontinuity.
template <class Assembly, class Callback>
void assemble(Assembly& section, Bytes packet, Callback accept) noexcept
{
    if ((packet[1] & 0x80) || (packet[3] & 0xc0)) {
        section.size = 0;
        return;
    }
    auto payload = packet.subspan(4);
    if (packet[3] & 0x20) {
        const auto skip = 1U + payload[0];
        if (skip > payload.size()) {
            section.size = 0;
            return;
        }
        if (skip > 1 && (payload[1] & 0x80)) {
            section.size = 0;
            section.continuity = -1;
        }
        payload = payload.subspan(skip);
    }
    if (!(packet[3] & 0x10) || payload.empty()) {
        return;
    }
    const int cc = packet[3] & 15;
    if (cc == section.continuity) {
        return;
    }
    if (cc != ((section.continuity + 1) & 15)) {
        section.size = 0;
    }
    section.continuity = cc;
    auto consume = [&](Bytes bytes, bool starts) {
        while (!bytes.empty()) {
            if (!section.size && (!starts || bytes.front() == 0xff)) {
                break;
            }
            section.data[section.size++] = bytes.front();
            bytes = bytes.subspan(1);
            if (section.size < 3) {
                continue;
            }
            const auto length = 3U + (word(section.data, 1) & 0xfffU);
            if (length > section.data.size() || length < 12) {
                section.size = 0;
                break;
            }
            if (section.size == length) {
                auto data = Bytes(section.data).first(length);
                if ((data[1] & 0xf0) == 0xb0 && (data[5] & 1)
                    && crc32_mpeg(data) == 0) {
                    accept(data);
                }
                section.size = 0;
            }
        }
    };
    if (packet[1] & 0x40) {
        const auto pointer = payload.front();
        payload = payload.subspan(1);
        if (pointer < payload.size()) {
            consume(payload.first(pointer), false);
            section.size = 0;
            consume(payload.subspan(pointer), true);
        } else {
            section.size = 0;
        }
    } else {
        consume(payload, false);
    }
}
} // namespace

ServiceFilter::ServiceFilter(const PidPacketFilter& configuration) noexcept
{
    select(configuration);
}

void ServiceFilter::select(const PidPacketFilter& configuration) noexcept
{
    static_assert(capacity == ROBOTWEAX_SRT_MAX_SERVICES);
    const auto services = configuration.services();
    const auto& old = states_[active_];
    auto& state = states_[1 - active_];
    state = {};
    state.pat_counter = old.pat_counter;
    state.source_version = old.source_version;
    state.version = old.version;
    state.transport_id = old.transport_id;
    state.selection_changed = true;
    state.pmt_pids = old.pmt_pids;
    totals_ = {};
    totals_.service_count = static_cast<std::uint32_t>(services.size());
    totals_.cbr = configuration.cbr();
    for (std::size_t i = 0; i < services.size(); ++i) {
        totals_.services[i].service_id = services[i];
        // Keep uninterrupted media and PMT continuity for retained services.
        for (std::size_t j = 0; j < count_; ++j) {
            if (ids_[j] == services[i]) {
                state.programs[i] = old.programs[j];
                state.pending[i] = old.pending[j];
                if (old.next_program == j) {
                    state.next_program = i;
                }
                break;
            }
        }
    }
    count_ = services.size();
    std::copy_n(services.begin(), count_, ids_.begin());
    update_pmt_pids(state);
    update_streams(state);
    active_ = 1 - active_;
    staged_ = false;
}

ROBOTWEAX_SRT_SERVICE_STATS ServiceFilter::statistics() const noexcept
{
    auto result = totals_;
    for (std::size_t i = 0; i < count_; ++i) {
        result.services[i].pmt_pid = states_[active_].programs[i].pid;
    }
    return result;
}

void ServiceFilter::update_pmt_pids(State& state) const noexcept
{
    // Release unused slots first. At most one distinct PID per selected
    // service is needed, so every new PID has a free slot.
    for (auto& entry : state.pmt_pids) {
        if (entry.pid
            && std::none_of(state.programs.begin(), state.programs.end(),
                [&](const Program& program) {
                    return program.pid == entry.pid;
                })) {
            entry = {};
        }
    }
    for (const auto& program : state.programs) {
        if (!program.pid
            || std::any_of(state.pmt_pids.begin(), state.pmt_pids.end(),
                [&](const PmtPid& entry) {
                    return entry.pid == program.pid;
                })) {
            continue;
        }
        auto slot = std::find_if(state.pmt_pids.begin(), state.pmt_pids.end(),
            [](const PmtPid& entry) {
                return !entry.pid;
            });
        slot->pid = program.pid;
    }
}

void ServiceFilter::update_streams(State& state) const noexcept
{
    state.streams.reset();
    for (const auto& program : state.programs) {
        state.streams |= program.streams;
    }
    // Managed PMT PIDs are never passed through raw, even when PCR_PID equals
    // a PMT PID: PCR adaptation fields are preserved while rewriting/stripping
    // PMT payloads on the managed PID's own continuity sequence.
    for (const auto& entry : state.pmt_pids) {
        if (entry.pid) {
            state.streams.reset(entry.pid);
        }
    }
}

bool ServiceFilter::read_pat(
    State& state, Bytes data, Buffer out) const noexcept
{
    if (data[0] != 0 || data.size() % 4 != 0 || data[6] > data[7]) {
        return false;
    }
    const std::array identity {data[3], data[4], data[5], data[7]};
    if (state.identity != identity || state.seen.none()) {
        state.identity = identity;
        state.seen.reset();
        state.mappings.fill(0);
    }
    for (std::size_t pos = 8; pos < data.size() - 4; pos += 4) {
        const auto pid = pid_at(data, pos + 2);
        for (std::size_t i = 0; i < count_; ++i) {
            if (ids_[i] == word(data, pos) && pid >= 0x10 && pid < 0x1fff) {
                state.mappings[i] = pid;
            }
        }
    }
    state.seen[data[6]] = true;
    if (state.seen.count() != 1U + data[7]) {
        return false;
    }
    state.seen.reset();
    std::array<std::uint8_t, 12 + 4 * capacity> pat {};
    std::copy_n(data.begin(), 6, pat.begin());
    // Changing the selected programs changes the output PAT even if
    // the upstream multiplex continues repeating the same version.
    const int source_version = (data[5] >> 1) & 31;
    if (state.source_version < 0) {
        state.version = static_cast<std::uint8_t>(source_version);
    } else if (state.selection_changed
        || source_version != state.source_version) {
        state.version = (state.version + 1U) & 31U;
    }
    state.selection_changed = false;
    state.source_version = source_version;
    pat[5] = static_cast<std::uint8_t>(0xc1 | (state.version << 1));
    const auto transport_id = word(data, 3);
    std::size_t pos = 8;
    for (std::size_t i = 0; i < count_; ++i) {
        const auto pid = state.mappings[i];
        if (state.programs[i].pid != pid
            || state.transport_id != transport_id) {
            state.pending.reset(i);
            state.programs[i] = {};
            state.programs[i].pid = pid;
        }
        if (pid) {
            pat[pos++] = static_cast<std::uint8_t>(ids_[i] >> 8);
            pat[pos++] = static_cast<std::uint8_t>(ids_[i]);
            pat[pos++] = static_cast<std::uint8_t>(0xe0 | (pid >> 8));
            pat[pos++] = static_cast<std::uint8_t>(pid);
        }
    }
    if (state.transport_id != transport_id) {
        state.pmt_pids = {};
    }
    state.transport_id = transport_id;
    update_pmt_pids(state);
    update_streams(state);
    auto section = Buffer(pat).first(pos + 4);
    finish_section(section);
    emit(out, 0, state.pat_counter, section, true);
    return true;
}

void ServiceFilter::read_pmt(
    State& state, std::uint16_t pid, Bytes data) const noexcept
{
    if (data[0] != 2 || data.size() < 16 || data[6] || data[7]) {
        return;
    }
    for (std::size_t i = 0; i < count_; ++i) {
        auto& program = state.programs[i];
        if (program.pid != pid || ids_[i] != word(data, 3)) {
            continue;
        }
        Pids streams;
        const auto pcr = pid_at(data, 8);
        if (pcr < 0x10) {
            return;
        }
        if (pcr != 0x1fff) {
            streams[pcr] = true;
        }
        const auto end = data.size() - 4;
        std::size_t pos = 12U + (word(data, 10) & 0xfffU);
        while (pos < end) {
            if (end - pos < 5) {
                return;
            }
            const auto stream = pid_at(data, pos + 1);
            if (stream < 0x10 || stream == 0x1fff) {
                return;
            }
            streams[stream] = true;
            pos += 5U + (word(data, pos + 3) & 0xfffU);
        }
        if (pos != end) {
            return;
        }
        // Finish a section already on the wire before accepting a repeat.
        if (state.pending[i] && program.offset != 0) {
            return;
        }
        program.pcr_pid = pcr != 0x1fffU ? pcr : 0U;
        program.streams = streams;
        update_streams(state);
        // Keep the entire program, including program and ES descriptors.
        std::copy(data.begin(), data.end(), program.pending.begin());
        program.length = data.size();
        program.offset = 0;
        finish_section(Buffer(program.pending).first(program.length));
        state.pending.set(i);
        return;
    }
}

bool ServiceFilter::process(State& state, Bytes packet, Buffer output) noexcept
{
    const auto pid = pid_at(packet, 1);
    if (pid == 0) {
        bool written = false;
        assemble(state.pat, packet, [&](Bytes data) {
            written |= read_pat(state, data, output);
        });
        if (written) {
            return true;
        }
    } else {
        PmtPid* managed_pmt = nullptr;
        for (auto& entry : state.pmt_pids) {
            if (entry.pid == pid) {
                managed_pmt = &entry;
                assemble(entry.section, packet, [&](Bytes data) {
                    read_pmt(state, pid, data);
                });
                break;
            }
        }
        if (managed_pmt != nullptr && has_pcr_adaptation(packet)
            && std::any_of(state.programs.begin(), state.programs.end(),
                [pid](const Program& program) {
                    return program.pid != 0U && program.pcr_pid == pid;
                })) {
            return emit_pcr_on_pmt_pid(state, *managed_pmt, packet, output);
        }
        if (state.streams[pid]) {
            std::copy(packet.begin(), packet.end(), output.begin());
            return true;
        }
    }
    return emit_pending(state, output);
}

bool ServiceFilter::emit_pcr_on_pmt_pid(
    State& state, PmtPid& owner, Bytes packet, Buffer output) noexcept
{
    const std::size_t af_len = minimal_adaptation_length(packet);
    std::size_t pending_index = count_;
    if (state.pending.any()) {
        // Finish any section already mid-transmission on this PID first so two
        // multi-packet sections on the same PID never interleave.
        for (std::size_t i = 0; i < count_; ++i) {
            if (state.pending[i] && state.programs[i].pid == owner.pid
                && state.programs[i].offset != 0) {
                pending_index = i;
                break;
            }
        }
        if (pending_index == count_) {
            for (std::size_t step = 0; step < count_; ++step) {
                const std::size_t idx = (state.next_program + step) % count_;
                if (state.pending[idx]
                    && state.programs[idx].pid == owner.pid) {
                    pending_index = idx;
                    break;
                }
            }
        }
    }

    if (pending_index < count_) {
        auto& program = state.programs[pending_index];
        const bool start = program.offset == 0;
        const std::size_t payload_offset = 5U + af_len + (start ? 1U : 0U);
        if (payload_offset < packet_size) {
            std::fill(output.begin(), output.end(), std::uint8_t {0xff});
            output[0] = 0x47;
            output[1] = static_cast<std::uint8_t>(
                (start ? 0x40U : 0U) | (packet[1] & 0x20U) | (owner.pid >> 8U));
            output[2] = static_cast<std::uint8_t>(owner.pid);
            output[3] =
                static_cast<std::uint8_t>(0x30U | (owner.counter++ & 15U));
            output[4] = static_cast<std::uint8_t>(af_len);
            std::copy_n(packet.begin() + 5, af_len, output.begin() + 5);
            if (start) {
                output[5U + af_len] = 0;
            }
            const auto data = Bytes(program.pending).first(program.length);
            auto payload = output.subspan(payload_offset);
            const auto tail = data.subspan(program.offset);
            const auto n = std::min(payload.size(), tail.size());
            std::copy_n(tail.begin(), n, payload.begin());
            program.offset += n;
            next_.services[pending_index].pmt_bytes += packet_size;

            const bool other_in_flight = pending_index != state.next_program
                && state.pending[state.next_program]
                && state.programs[state.next_program].offset != 0;
            if (program.offset < program.length) {
                if (!other_in_flight) {
                    state.next_program = pending_index;
                }
                return true;
            }
            state.pending.reset(pending_index);
            const auto next = (pending_index + 1) % count_;
            if (start && state.pending.any()) {
                auto remaining = payload.subspan(n);
                for (std::size_t j = next; j != pending_index;
                    j = (j + 1) % count_) {
                    const auto& other = state.programs[j];
                    if (state.pending[j] && other.pid == owner.pid
                        && other.length <= remaining.size()) {
                        std::copy_n(other.pending.begin(), other.length,
                            remaining.begin());
                        remaining = remaining.subspan(other.length);
                        state.pending.reset(j);
                        next_.services[j].pmt_bytes += packet_size;
                    }
                }
            }
            if (!other_in_flight) {
                state.next_program = state.pending.any() ? next : 0;
            }
            return true;
        }
    }

    // No selected PMT payload to pack into this slot (e.g. adaptation-only PCR
    // packet, unselected program PMT on a shared PID, or incomplete fragment):
    // emit an ISO 13818-1 adaptation-only PCR packet without incrementing CC.
    std::fill(output.begin(), output.end(), std::uint8_t {0xff});
    output[0] = 0x47;
    output[1] =
        static_cast<std::uint8_t>((packet[1] & 0x20U) | (owner.pid >> 8U));
    output[2] = static_cast<std::uint8_t>(owner.pid);
    output[3] = static_cast<std::uint8_t>(0x20U | ((owner.counter - 1U) & 15U));
    output[4] = 183U;
    std::copy_n(packet.begin() + 5, af_len, output.begin() + 5);
    for (std::size_t i = 0; i < count_; ++i) {
        if (state.programs[i].pid != 0U
            && state.programs[i].pcr_pid == owner.pid) {
            next_.services[i].media_bytes += packet_size;
        }
    }
    return true;
}

bool ServiceFilter::emit_pending(State& state, Buffer output) noexcept
{
    if (state.pending.none()) {
        return false;
    }
    // Rotate at section boundaries. A continuation must finish before
    // another section starts on its PID, including after live reselection.
    std::size_t i = state.next_program;
    while (!state.pending[i]) {
        i = (i + 1) % count_;
    }
    auto& program = state.programs[i];
    auto& owner = *std::find_if(
        state.pmt_pids.begin(), state.pmt_pids.end(), [&](const PmtPid& entry) {
            return entry.pid == program.pid;
        });
    const auto data = Bytes(program.pending).first(program.length);
    const bool start = program.offset == 0;
    const auto written = emit(output, program.pid, owner.counter,
        data.subspan(program.offset), start);
    program.offset += written;
    next_.services[i].pmt_bytes += packet_size;
    if (program.offset < program.length) {
        state.next_program = i;
        return true;
    }
    state.pending.reset(i);
    const auto next = (i + 1) % count_;

    // A packet with a pointer field can carry several complete sections.
    // Preserve the input cadence even when CBR has no free stuffing slots.
    if (start && state.pending.any()) {
        auto remaining = output.subspan(5 + written);
        for (std::size_t j = next; j != i; j = (j + 1) % count_) {
            const auto& other = state.programs[j];
            if (state.pending[j] && other.pid == program.pid
                && other.length <= remaining.size()) {
                std::copy_n(
                    other.pending.begin(), other.length, remaining.begin());
                remaining = remaining.subspan(other.length);
                state.pending.reset(j);
                next_.services[j].pmt_bytes += packet_size;
            }
        }
    }
    // Rotate only if work remains. Repeated packed tables keep their order.
    state.next_program = state.pending.any() ? next : 0;
    return true;
}

std::size_t ServiceFilter::prepare(
    std::span<const std::byte> input, std::span<std::byte> output) noexcept
{
    staged_ = false;
    next_ = totals_;
    next_.input_bytes += input.size();
    if (totals_.cbr) {
        output = output.first(std::min(input.size(), output.size()));
    }
    std::size_t written = 0;
    auto* state = &states_[active_];
    while (input.size() >= packet_size && output.size() >= packet_size) {
        const Bytes packet {
            reinterpret_cast<const std::uint8_t*>(input.data()), packet_size};
        const auto pid = pid_at(packet, 1);
        const bool psi = pid == 0 || state->pending.any()
            || std::any_of(state->programs.begin(), state->programs.end(),
                [pid](const Program& program) {
                    return program.pid == pid;
                });
        const bool media = state->streams[pid];
        if (media) {
            for (std::size_t i = 0; i < count_; ++i) {
                if (state->programs[i].streams[pid]) {
                    next_.services[i].media_bytes += packet_size;
                }
            }
        }
        bool retained = false;
        if (psi) {
            if (!staged_) {
                states_[1 - active_] = *state;
                state = &states_[1 - active_];
                staged_ = true;
            }
            retained = process(*state, packet,
                {reinterpret_cast<std::uint8_t*>(output.data()), packet_size});
        } else if (media) {
            std::memcpy(output.data(), input.data(), packet_size);
            retained = true;
        }
        if (!retained && totals_.cbr) {
            PidPacketFilter::write_null_packet(output.first<packet_size>());
            next_.null_bytes += packet_size;
            retained = true;
        }
        if (retained) {
            written += packet_size;
            output = output.subspan(packet_size);
        }
        input = input.subspan(packet_size);
    }
    // Use remaining payload capacity for a reassembled multi-packet PMT.
    // If full, retain its tail for the next available slot.
    while (staged_ && output.size() >= packet_size && state->pending.any()) {
        emit_pending(*state,
            {reinterpret_cast<std::uint8_t*>(output.data()), packet_size});
        output = output.subspan(packet_size);
        written += packet_size;
    }
    next_.output_bytes += written;
    return written;
}

void ServiceFilter::commit() noexcept
{
    totals_ = next_;
    if (staged_) {
        active_ = 1 - active_;
        staged_ = false;
    }
}
} // namespace robotweax::srt::compat
