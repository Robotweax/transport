#pragma once

#include <cstdint>
#include <optional>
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
// When set, the next allocation on this thread first writes the override into
// the registry's allocation position (optionally capturing the previous
// position) and clears the override.
inline thread_local std::optional<std::uint64_t> socket_index_override;
inline thread_local std::uint64_t* socket_index_saved = nullptr;
inline thread_local std::optional<std::uint64_t> group_index_override;
inline thread_local std::uint64_t* group_index_saved = nullptr;

} // namespace robotweax::srt::compat::registry_test
