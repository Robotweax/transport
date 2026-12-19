#pragma once

#include <cstdint>
#include <semaphore>

namespace robotweax::srt::compat::registry_test {

struct Pause {
    std::binary_semaphore entered {0};
    std::binary_semaphore resume {0};

    void wait() noexcept
    {
        entered.release();
        resume.acquire();
    }
};

inline thread_local Pause* before_shard_drain = nullptr;
inline thread_local Pause* before_history_write = nullptr;
// When non-zero, the next socket allocation on this thread first advances
// the registry's allocation position to at least this value.
inline thread_local std::uint64_t advance_socket_index_to = 0;

} // namespace robotweax::srt::compat::registry_test
