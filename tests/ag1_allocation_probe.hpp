// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
namespace ag1_allocation_probe {
inline thread_local bool enabled = false;
inline thread_local std::size_t calls = 0;
// Fail only the selected allocation. Zero keeps counting without faults.
inline thread_local std::size_t fail_at = 0;
inline bool should_fail() noexcept
{
    return enabled && ++calls == fail_at;
}
}
