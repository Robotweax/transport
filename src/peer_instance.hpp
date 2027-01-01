#pragma once

#include "robotweax/srt/handshake_datagram.hpp"

#include <array>
#include <cstddef>
#include <optional>

namespace robotweax::srt::handshake_detail {

// Opaque HSREQ discriminator, never an authenticated identity. Absence is
// distinct from an explicitly transmitted all-zero value.
inline constexpr std::size_t instance_size = 8;
using PeerInstance = std::optional<std::array<std::byte, instance_size>>;

[[nodiscard]] HandshakeDatagramDecodeResult decode_listener_datagram(
    std::span<const std::byte> datagram, PeerInstance& instance) noexcept;

} // namespace robotweax::srt::handshake_detail
