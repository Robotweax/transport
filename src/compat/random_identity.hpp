// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Robotweax GmbH and contributors
#pragma once

#include "srt/srt.h"
#include "robotweax/srt/standby_rtt.hpp"

#include <cstdint>
#include <optional>

namespace robotweax::srt::compat {

// Socket and group handles double as the SRT destination socket ID on the
// wire, and the initial sequence number bounds which DATA a receiver accepts.
// Neither may be predictable from values an observer has already seen. Both
// derive from keys drawn once from the cryptographic random source; without
// them, allocation fails closed instead of falling back to a predictable
// value.

// Handle bases occupy [1, SRTGROUP_MASK - 1]; group handles add SRTGROUP_MASK.
inline constexpr std::uint32_t registry_handle_space =
    static_cast<std::uint32_t>(SRTGROUP_MASK);

// Allocation positions cover 2^32 epochs of the 30-bit space. A registry that
// allocated a handle every nanosecond would need over a century to use them.
inline constexpr std::uint64_t registry_handle_positions =
    static_cast<std::uint64_t>(registry_handle_space) << 32U;

// True once `index` has left the first epoch: from there on a handle can
// repeat one issued in an earlier epoch, so the caller must skip candidates
// that are live or still in its closed-handle history.
[[nodiscard]] constexpr bool registry_handle_may_repeat(
    std::uint64_t index) noexcept
{
    return index > registry_handle_space;
}

enum class HandleSpace : std::uint8_t {
    socket = 1,
    group = 2,
};

// Seeds the generator from the calling thread if it is not seeded yet.
// Called on the application's path into the runtime so that seeding normally
// happens there rather than on a runtime worker thread. Returns false if the
// random source failed; a later call retries.
bool prepare_random_identity() noexcept;
[[nodiscard]] std::optional<StandbyRttNonce>
random_standby_rtt_nonce() noexcept;

// Returns the handle base at allocation position `index` and advances
// `index` past it. Within one epoch (registry_handle_space consecutive
// positions) the mapping is a keyed permutation of the 30-bit space:
// positions never repeat a handle, yet the sequence reveals nothing about
// the next handle. When an epoch is used up, allocation continues in the
// next one under an independent permutation instead of failing for the rest
// of the process lifetime; only then can a handle from an earlier epoch come
// back (see registry_handle_may_repeat). Returns SRT_INVALID_SOCK, leaving
// `index` unchanged, when the generator is not seeded.
[[nodiscard]] SRTSOCKET next_registry_handle(
    HandleSpace space, std::uint64_t& index) noexcept;

// Uniform over [0, SequenceNumber::mask); 0x7FFFFFFF is never returned.
[[nodiscard]] std::optional<std::uint32_t> random_initial_sequence() noexcept;
[[nodiscard]] std::optional<std::uint32_t> random_initial_sequence(
    std::optional<std::uint32_t> (*draw_word)(void*) noexcept,
    void* context) noexcept;

} // namespace robotweax::srt::compat
