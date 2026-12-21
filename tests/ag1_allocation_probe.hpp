// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#if defined(_MSC_VER) && defined(_ITERATOR_DEBUG_LEVEL)                        \
    && _ITERATOR_DEBUG_LEVEL > 0
#include <vector>
#endif
namespace ag1_allocation_probe {
inline thread_local bool enabled = false;
inline thread_local std::size_t calls = 0;
// Fail only the selected allocation. Zero keeps counting without faults.
inline thread_local std::size_t fail_at = 0;
// Under MSVC Debug (_ITERATOR_DEBUG_LEVEL > 0), standard noexcept container
// default/move constructors allocate std::_Container_proxy. Faulting that
// proxy allocation throws out of a noexcept constructor into std::terminate().
inline thread_local bool ignore_debug_proxy = false;
inline bool should_fail(std::size_t size) noexcept
{
#if defined(_MSC_VER) && defined(_ITERATOR_DEBUG_LEVEL)                        \
    && _ITERATOR_DEBUG_LEVEL > 0
    if (ignore_debug_proxy && size == sizeof(std::_Container_proxy)) {
        return false;
    }
#else
    (void)size;
#endif
    return enabled && ++calls == fail_at;
}
}
