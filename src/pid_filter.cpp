#include "robotweax/srt/packet_filter.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>

namespace robotweax::srt {

std::optional<PidPacketFilter> PidPacketFilter::parse(
    std::string_view text) noexcept
{
    PidPacketFilter result;
    if (text.size() > result.text_.size()) {
        return std::nullopt;
    }
    result.keep_ = text.starts_with("pid,keep:");
    const bool service = text.starts_with("pid,service:");
    if (!service && !result.keep_ && !text.starts_with("pid,drop:")) {
        return std::nullopt;
    }
    std::copy(text.begin(), text.end(), result.text_.begin());
    result.text_size_ = text.size();
    constexpr std::string_view suffix = ",mode:cbr";
    if (text.ends_with(suffix)) {
        result.cbr_ = true;
        text.remove_suffix(suffix.size());
    }
    text.remove_prefix(text.find(':') + 1U);
    for (;;) {
        const auto comma = text.find(',');
        auto token = text.substr(0, comma);
        const bool hex = token.starts_with("0x") || token.starts_with("0X");
        if (hex) {
            token.remove_prefix(2);
        }
        unsigned pid = 0;
        const auto end = token.data() + token.size();
        const auto parsed =
            std::from_chars(token.data(), end, pid, hex ? 16 : 10);
        if (parsed.ec != std::errc {} || parsed.ptr != end) {
            return std::nullopt;
        }
        if (service) {
            const auto ids = result.services();
            if (pid == 0 || pid > 65535 || ids.size() == maximum_services
                || std::find(ids.begin(), ids.end(), pid) != ids.end()) {
                return std::nullopt;
            }
            result.services_[result.service_count_++] =
                static_cast<std::uint16_t>(pid);
        } else {
            if (pid >= result.selected_.size() || result.selected_[pid]) {
                return std::nullopt;
            }
            result.selected_[pid] = true;
        }
        if (comma == std::string_view::npos) {
            return result;
        }
        text.remove_prefix(comma + 1U);
    }
}

void PidPacketFilter::write_null_packet(
    std::span<std::byte, 188> packet) noexcept
{
    packet[0] = std::byte {0x47};
    packet[1] = std::byte {0x1f};
    packet[2] = std::byte {0xff};
    packet[3] = std::byte {0x10};
    std::fill(packet.begin() + 4, packet.end(), std::byte {0xff});
}

std::optional<std::size_t> PidPacketFilter::filter(
    std::span<const std::byte> input,
    std::span<std::byte> output) const noexcept
{
    constexpr std::size_t packet_size = 188;
    if (service_count_ != 0 || input.empty()
        || input.size() % packet_size != 0U) {
        return std::nullopt;
    }
    std::size_t written = 0;
    while (!input.empty()) {
        if (input[0] != std::byte {0x47}) {
            return std::nullopt;
        }
        const unsigned pid =
            ((std::to_integer<unsigned>(input[1]) & 0x1fU) << 8U)
            | std::to_integer<unsigned>(input[2]);
        const bool retain = selected_[pid] == keep_;
        if (retain || cbr_) {
            if (output.size() < packet_size) {
                return std::nullopt;
            }
            if (retain) {
                std::memmove(output.data(), input.data(), packet_size);
            } else {
                write_null_packet(output.first<packet_size>());
            }
            output = output.subspan(packet_size);
            written += packet_size;
        }
        input = input.subspan(packet_size);
    }
    return written;
}

} // namespace robotweax::srt
