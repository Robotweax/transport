/* SPDX-License-Identifier: MIT */

// P-256 key generation, public-key derivation and key-ID helper for
// experimental peer authentication (SRTO_ROBOTWEAX_PEERAUTH_KEY /
// SRTO_ROBOTWEAX_PEERAUTH_TRUSTED / SRTO_ROBOTWEAX_PEERAUTH_OFFERED).
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

using robotweax::srt::CryptoProvider;
using robotweax::srt::Error;
using robotweax::srt::P256Key;

void erase_bytes(std::span<std::byte> bytes) noexcept
{
    if (!bytes.empty()) {
        robotweax::srt::default_crypto_provider().secure_erase(bytes);
    }
}

// NIST P-256 subgroup order n (FIPS 186-4 / SEC 2 secp256r1).
constexpr std::array<std::uint8_t, 32> p256_order = {
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0x00U,
    0x00U,
    0x00U,
    0x00U,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xffU,
    0xbcU,
    0xe6U,
    0xfaU,
    0xadU,
    0xa7U,
    0x17U,
    0x9eU,
    0x84U,
    0xf3U,
    0xb9U,
    0xcaU,
    0xc2U,
    0xfcU,
    0x63U,
    0x25U,
    0x51U,
};

struct ScopedBytesErase {
    explicit ScopedBytesErase(std::span<std::byte> target) noexcept
        : bytes(target)
    {
    }
    std::span<std::byte> bytes;
    ~ScopedBytesErase()
    {
        erase_bytes(bytes);
    }
    ScopedBytesErase(const ScopedBytesErase&) = delete;
    ScopedBytesErase& operator=(const ScopedBytesErase&) = delete;
};

struct ScopedStringErase {
    explicit ScopedStringErase(std::string& target) noexcept
        : text(target)
    {
    }
    std::string& text;
    ~ScopedStringErase()
    {
        if (!text.empty()) {
            erase_bytes(std::as_writable_bytes(
                std::span<char> {text.data(), text.size()}));
        }
    }
    ScopedStringErase(const ScopedStringErase&) = delete;
    ScopedStringErase& operator=(const ScopedStringErase&) = delete;
};

#if defined(_WIN32)
struct ScopedWinHandle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit ScopedWinHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : value(handle)
    {
    }
    ~ScopedWinHandle()
    {
        if (value != INVALID_HANDLE_VALUE && value != nullptr) {
            CloseHandle(value);
        }
    }
    bool close() noexcept
    {
        if (value == INVALID_HANDLE_VALUE || value == nullptr) {
            return true;
        }
        const HANDLE closing = std::exchange(value, INVALID_HANDLE_VALUE);
        return CloseHandle(closing) != 0;
    }
    ScopedWinHandle(const ScopedWinHandle&) = delete;
    ScopedWinHandle& operator=(const ScopedWinHandle&) = delete;
};

struct OwnerOnlySecurityDescriptor {
    std::vector<std::byte> token_user_storage;
    std::vector<DWORD> acl_storage;
    SECURITY_DESCRIPTOR sd {};
    SECURITY_ATTRIBUTES sa {};

    void initialize()
    {
        HANDLE raw_token = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)
            == 0) {
            throw std::runtime_error(
                "cannot query current process token for private key ACL");
        }
        ScopedWinHandle token {raw_token};

        DWORD needed = 0U;
        if (GetTokenInformation(token.value, TokenUser, nullptr, 0U, &needed)
                == 0
            && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            throw std::runtime_error(
                "cannot size current user SID for private key ACL");
        }
        if (needed == 0U) {
            throw std::runtime_error(
                "empty user SID buffer for private key ACL");
        }
        token_user_storage.resize(needed);
        if (GetTokenInformation(token.value, TokenUser,
                token_user_storage.data(), needed, &needed)
            == 0) {
            throw std::runtime_error(
                "cannot read current user SID for private key ACL");
        }

        const auto* token_user =
            reinterpret_cast<const TOKEN_USER*>(token_user_storage.data());
        PSID user_sid = token_user->User.Sid;
        if (user_sid == nullptr || IsValidSid(user_sid) == 0) {
            throw std::runtime_error("invalid current user SID");
        }

        const DWORD sid_len = GetLengthSid(user_sid);
        const DWORD acl_size = static_cast<DWORD>(
            sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + sid_len);
        const std::size_t dword_count =
            (static_cast<std::size_t>(acl_size) + sizeof(DWORD) - 1U)
            / sizeof(DWORD);
        acl_storage.assign(dword_count, 0U);
        auto* acl = reinterpret_cast<PACL>(acl_storage.data());
        if (InitializeAcl(acl, acl_size, ACL_REVISION) == 0) {
            throw std::runtime_error("cannot initialize private key DACL");
        }
        if (AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, user_sid)
            == 0) {
            throw std::runtime_error(
                "cannot populate owner ACE in private key DACL");
        }
        if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)
            == 0) {
            throw std::runtime_error(
                "cannot initialize private key security descriptor");
        }
        if (SetSecurityDescriptorOwner(&sd, user_sid, FALSE) == 0) {
            throw std::runtime_error(
                "cannot set owner on private key security descriptor");
        }
        if (SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE) == 0) {
            throw std::runtime_error(
                "cannot attach DACL to private key security descriptor");
        }
        if (SetSecurityDescriptorControl(
                &sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
            == 0) {
            throw std::runtime_error(
                "cannot protect private key DACL from inheritance");
        }

        sa.nLength = sizeof(SECURITY_ATTRIBUTES);
        sa.lpSecurityDescriptor = &sd;
        sa.bInheritHandle = FALSE;
    }
};
#else
struct ScopedFd {
    int value = -1;
    explicit ScopedFd(int fd = -1) noexcept
        : value(fd)
    {
    }
    ~ScopedFd()
    {
        if (value >= 0) {
            ::close(value);
        }
    }
    bool close() noexcept
    {
        if (value < 0) {
            return true;
        }
        const int closing = std::exchange(value, -1);
        return ::close(closing) == 0;
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
};
#endif

[[nodiscard]] bool scalar_in_range(
    std::span<const std::byte, 32> scalar) noexcept
{
    bool non_zero = false;
    for (const std::byte b : scalar) {
        if (b != std::byte {0}) {
            non_zero = true;
            break;
        }
    }
    if (!non_zero) {
        return false;
    }
    for (std::size_t i = 0; i < 32U; ++i) {
        const auto byte = std::to_integer<std::uint8_t>(scalar[i]);
        if (byte < p256_order[i]) {
            return true;
        }
        if (byte > p256_order[i]) {
            return false;
        }
    }
    return false;
}

void encode_hex_into(std::span<const std::byte> bytes, std::span<char> output,
    bool trailing_newline) noexcept
{
    static constexpr char digits[] = "0123456789abcdef";
    const std::size_t hex_len = bytes.size() * 2U;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto value = std::to_integer<unsigned int>(bytes[i]);
        output[i * 2U] = digits[(value >> 4U) & 0x0fU];
        output[i * 2U + 1U] = digits[value & 0x0fU];
    }
    if (trailing_newline) {
        output[hex_len] = '\n';
    }
}

[[nodiscard]] std::string to_hex(std::span<const std::byte> bytes)
{
    std::string out(bytes.size() * 2U, '\0');
    encode_hex_into(bytes, out, false);
    return out;
}

[[nodiscard]] std::optional<std::uint8_t> hex_nibble(char ch) noexcept
{
    if (ch >= '0' && ch <= '9') {
        return static_cast<std::uint8_t>(ch - '0');
    }
    if (ch >= 'a' && ch <= 'f') {
        return static_cast<std::uint8_t>(10 + (ch - 'a'));
    }
    if (ch >= 'A' && ch <= 'F') {
        return static_cast<std::uint8_t>(10 + (ch - 'A'));
    }
    return std::nullopt;
}

[[nodiscard]] std::string_view trim_ascii(std::string_view text) noexcept
{
    while (!text.empty()
        && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
        text.remove_prefix(1U);
    }
    while (!text.empty()
        && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
        text.remove_suffix(1U);
    }
    return text;
}

[[nodiscard]] bool decode_exact_hex(
    std::string_view text, std::span<std::byte> output) noexcept
{
    const std::string_view trimmed = trim_ascii(text);
    if (trimmed.size() != output.size() * 2U) {
        return false;
    }
    for (std::size_t i = 0; i < output.size(); ++i) {
        const auto hi = hex_nibble(trimmed[i * 2U]);
        const auto lo = hex_nibble(trimmed[i * 2U + 1U]);
        if (!hi || !lo) {
            erase_bytes(output);
            return false;
        }
        output[i] = static_cast<std::byte>(((*hi) << 4U) | (*lo));
    }
    return true;
}

[[nodiscard]] bool read_env_into(const std::string& name, std::string& out)
{
#if defined(_WIN32)
    char* raw = nullptr;
    std::size_t length = 0U;
    if (_dupenv_s(&raw, &length, name.c_str()) != 0 || raw == nullptr) {
        return false;
    }
    const std::size_t text_len = std::strlen(raw);
    out.resize(text_len);
    std::memcpy(out.data(), raw, text_len);
    erase_bytes(std::as_writable_bytes(std::span<char> {raw, text_len}));
    std::free(raw);
    return true;
#else
    const char* raw = std::getenv(name.c_str());
    if (raw == nullptr) {
        return false;
    }
    const std::size_t text_len = std::strlen(raw);
    out.resize(text_len);
    std::memcpy(out.data(), raw, text_len);
    return true;
#endif
}

[[nodiscard]] std::size_t read_bounded_file(const std::string& path,
    std::span<std::byte> storage, std::size_t max_bytes, const char* label)
{
    if (storage.size() < max_bytes + 1U) {
        throw std::runtime_error("internal buffer too small for bounded read");
    }
#if defined(_WIN32)
    const std::wstring wide_path = std::filesystem::path(path).wstring();
    const HANDLE handle =
        CreateFileW(wide_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        throw std::runtime_error(
            std::string {"cannot open "} + label + " file: " + path);
    }
    ScopedWinHandle handle_guard {handle};
    std::size_t total = 0U;
    while (total <= max_bytes) {
        DWORD got = 0U;
        const auto chunk = static_cast<DWORD>((max_bytes + 1U) - total);
        if (ReadFile(handle, storage.data() + total, chunk, &got, nullptr)
            == 0) {
            erase_bytes(storage);
            throw std::runtime_error(
                std::string {"failed reading "} + label + " file: " + path);
        }
        if (got == 0U) {
            break;
        }
        total += static_cast<std::size_t>(got);
    }
    if (total > max_bytes) {
        erase_bytes(storage);
        throw std::runtime_error(
            std::string {label} + " file exceeds maximum expected size");
    }
    return total;
#else
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        throw std::runtime_error(
            std::string {"cannot open "} + label + " file: " + path);
    }
    ScopedFd fd_guard {fd};
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        throw std::runtime_error(
            std::string {"cannot inspect "} + label + " file: " + path);
    }
    if (S_ISDIR(st.st_mode)) {
        throw std::runtime_error(std::string {"cannot read directory as "}
            + label + " file: " + path);
    }
    std::size_t total = 0U;
    while (total <= max_bytes) {
        const ssize_t got =
            ::read(fd, storage.data() + total, (max_bytes + 1U) - total);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            erase_bytes(storage);
            throw std::runtime_error(
                std::string {"failed reading "} + label + " file: " + path);
        }
        if (got == 0) {
            break;
        }
        total += static_cast<std::size_t>(got);
    }
    if (total > max_bytes) {
        erase_bytes(storage);
        throw std::runtime_error(
            std::string {label} + " file exceeds maximum expected size");
    }
    return total;
#endif
}

[[nodiscard]] bool path_exists_no_follow(const std::string& path) noexcept
{
    if (path.empty()) {
        return false;
    }
#if defined(_WIN32)
    try {
        const std::wstring wide_path = std::filesystem::path(path).wstring();
        return GetFileAttributesW(wide_path.c_str()) != INVALID_FILE_ATTRIBUTES;
    } catch (...) {
        return false;
    }
#else
    struct stat st {};
    return ::lstat(path.c_str(), &st) == 0;
#endif
}

bool remove_output_file(const std::filesystem::path& path) noexcept
{
    if (path.empty()) {
        return true;
    }
#if defined(_WIN32)
    return DeleteFileW(path.c_str()) != 0
        || GetLastError() == ERROR_FILE_NOT_FOUND;
#else
    return ::unlink(path.c_str()) == 0 || errno == ENOENT;
#endif
}

#if !defined(_WIN32)
void fsync_directory_best_effort(const std::filesystem::path& dir_path) noexcept
{
    const int dir_fd =
        ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        return;
    }
    ScopedFd fd_guard {dir_fd};
    while (::fsync(dir_fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        break;
    }
}
#endif

void validate_output_target(const std::string& path, bool allow_overwrite)
{
    const std::filesystem::path fs_path {path};
    if (path.empty() || !fs_path.has_filename()) {
        throw std::runtime_error("invalid output file path: " + path);
    }
#if defined(_WIN32)
    const std::wstring wide_path = fs_path.wstring();
    const DWORD attrs = GetFileAttributesW(wide_path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
            throw std::runtime_error(
                "refusing to write through symbolic link or reparse point: "
                + path);
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
            throw std::runtime_error(
                "refusing to overwrite directory: " + path);
        }
        if (!allow_overwrite) {
            throw std::runtime_error(
                "refusing to overwrite existing file without --force: " + path);
        }
    }
#else
    struct stat st {};
    if (::lstat(path.c_str(), &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            throw std::runtime_error(
                "refusing to write through symbolic link: " + path);
        }
        if (!S_ISREG(st.st_mode)) {
            throw std::runtime_error(
                "refusing to overwrite non-regular file: " + path);
        }
        if (!allow_overwrite) {
            throw std::runtime_error(
                "refusing to overwrite existing file without --force: " + path);
        }
    } else if (errno != ENOENT) {
        throw std::runtime_error("cannot inspect output path: " + path);
    }
#endif
}

class StagedOutputFile {
public:
    StagedOutputFile() = default;
    StagedOutputFile(const StagedOutputFile&) = delete;
    StagedOutputFile& operator=(const StagedOutputFile&) = delete;

    StagedOutputFile(StagedOutputFile&& other) noexcept
        : target_path_(std::move(other.target_path_))
        , parent_dir_(std::move(other.parent_dir_))
        , tmp_path_(std::move(other.tmp_path_))
        , allow_overwrite_(other.allow_overwrite_)
        , committed_(std::exchange(other.committed_, true))
    {
        other.tmp_path_.clear();
    }

    StagedOutputFile& operator=(StagedOutputFile&& other) noexcept
    {
        if (this != &other) {
            cleanup();
            target_path_ = std::move(other.target_path_);
            parent_dir_ = std::move(other.parent_dir_);
            tmp_path_ = std::move(other.tmp_path_);
            allow_overwrite_ = other.allow_overwrite_;
            committed_ = std::exchange(other.committed_, true);
            other.tmp_path_.clear();
        }
        return *this;
    }

    ~StagedOutputFile()
    {
        cleanup();
    }

    [[nodiscard]] static StagedOutputFile stage(const std::string& path,
        std::span<const std::byte> data, bool secret, bool allow_overwrite,
        CryptoProvider& provider)
    {
        validate_output_target(path, allow_overwrite);

        StagedOutputFile staged;
        staged.target_path_ = std::filesystem::path {path};
        staged.parent_dir_ = staged.target_path_.parent_path().empty()
            ? std::filesystem::path {"."}
            : staged.target_path_.parent_path();
        staged.allow_overwrite_ = allow_overwrite;
        staged.committed_ = false;

#if defined(_WIN32)
        OwnerOnlySecurityDescriptor owner_sd;
        if (secret) {
            owner_sd.initialize();
        }
        HANDLE created = INVALID_HANDLE_VALUE;
        for (int attempt = 0; attempt < 64; ++attempt) {
            std::array<std::byte, 8> suffix {};
            if (provider.random_bytes(suffix) != Error::none) {
                throw std::runtime_error(
                    "cryptographic RNG failure creating temporary output file");
            }
            const std::filesystem::path candidate = staged.parent_dir_
                / (".peerauth_keygen." + to_hex(suffix) + ".tmp");
            const std::wstring wide_candidate = candidate.wstring();
            const HANDLE handle = CreateFileW(wide_candidate.c_str(),
                GENERIC_WRITE, 0U, secret ? &owner_sd.sa : nullptr, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (handle != INVALID_HANDLE_VALUE) {
                staged.tmp_path_ = candidate;
                created = handle;
                break;
            }
            const DWORD err = GetLastError();
            if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                continue;
            }
            throw std::runtime_error("cannot create output file: " + path);
        }
        if (created == INVALID_HANDLE_VALUE) {
            throw std::runtime_error(
                "cannot allocate unique temporary file for: " + path);
        }
        ScopedWinHandle handle_guard {created};
        std::size_t offset = 0U;
        while (offset < data.size()) {
            DWORD written = 0U;
            const auto chunk = static_cast<DWORD>(data.size() - offset);
            if (WriteFile(handle_guard.value, data.data() + offset, chunk,
                    &written, nullptr)
                == 0) {
                throw std::runtime_error("failed writing output file: " + path);
            }
            offset += static_cast<std::size_t>(written);
        }
        if (FlushFileBuffers(handle_guard.value) == 0) {
            throw std::runtime_error("failed flushing output file: " + path);
        }
        if (!handle_guard.close()) {
            throw std::runtime_error("failed closing output file: " + path);
        }
#else
        const mode_t mode = secret ? (S_IRUSR | S_IWUSR)
                                   : (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        int created = -1;
        for (int attempt = 0; attempt < 64; ++attempt) {
            std::array<std::byte, 8> suffix {};
            if (provider.random_bytes(suffix) != Error::none) {
                throw std::runtime_error(
                    "cryptographic RNG failure creating temporary output file");
            }
            const std::filesystem::path candidate = staged.parent_dir_
                / (".peerauth_keygen." + to_hex(suffix) + ".tmp");
            const int fd = ::open(candidate.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
            if (fd >= 0) {
                staged.tmp_path_ = candidate;
                created = fd;
                break;
            }
            if (errno == EEXIST) {
                continue;
            }
            throw std::runtime_error("cannot create output file: " + path);
        }
        if (created < 0) {
            throw std::runtime_error(
                "cannot allocate unique temporary file for: " + path);
        }
        ScopedFd fd_guard {created};
        if (secret) {
            if (::fchmod(fd_guard.value, S_IRUSR | S_IWUSR) != 0) {
                throw std::runtime_error(
                    "cannot restrict permissions on private key file: " + path);
            }
            struct stat st {};
            if (::fstat(fd_guard.value, &st) != 0 || !S_ISREG(st.st_mode)
                || (st.st_mode & 0777) != (S_IRUSR | S_IWUSR)) {
                throw std::runtime_error(
                    "cannot verify permissions on private key file: " + path);
            }
        }
        std::size_t offset = 0U;
        while (offset < data.size()) {
            const ssize_t written = ::write(
                fd_guard.value, data.data() + offset, data.size() - offset);
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw std::runtime_error("failed writing output file: " + path);
            }
            offset += static_cast<std::size_t>(written);
        }
        while (::fsync(fd_guard.value) != 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error("failed flushing output file: " + path);
        }
        if (!fd_guard.close()) {
            throw std::runtime_error("failed closing output file: " + path);
        }
#endif
        return staged;
    }

    // Keep the original public file (including its metadata) available
    // until the second publish succeeds. Never unlink a colliding name.
    [[nodiscard]] StagedOutputFile preserve_public_output() const
    {
        validate_output_target(target_path_.string(), true);
        StagedOutputFile previous;
        previous.target_path_ = target_path_;
        previous.parent_dir_ = parent_dir_;
        previous.tmp_path_ = tmp_path_;
        previous.tmp_path_ += ".rollback.tmp";
        previous.allow_overwrite_ = true;
        std::filesystem::create_hard_link(target_path_, previous.tmp_path_);
        previous.committed_ = false;
        return previous;
    }

    void restore_public_output()
    {
        try {
            publish();
        } catch (...) {
            // Leave the original available for manual recovery.
            committed_ = true;
            throw std::runtime_error(
                "public output rollback failed, original retained at "
                + tmp_path_.string());
        }
    }

    void publish()
    {
        if (committed_ || tmp_path_.empty()) {
            return;
        }
        // Re-check target immediately before publishing so symbolic links or
        // directories introduced after staging are refused.
        validate_output_target(target_path_.string(), allow_overwrite_);
#if defined(_WIN32)
        const std::wstring src = tmp_path_.wstring();
        const std::wstring dst = target_path_.wstring();
        const DWORD flags = MOVEFILE_WRITE_THROUGH
            | (allow_overwrite_ ? MOVEFILE_REPLACE_EXISTING : 0U);
        if (MoveFileExW(src.c_str(), dst.c_str(), flags) == 0) {
            const DWORD err = GetLastError();
            if (!allow_overwrite_
                && (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)) {
                throw std::runtime_error(
                    "refusing to overwrite existing file without --force: "
                    + target_path_.string());
            }
            throw std::runtime_error(
                "failed publishing output file: " + target_path_.string());
        }
        committed_ = true;
        tmp_path_.clear();
#else
        if (allow_overwrite_) {
            if (::rename(tmp_path_.c_str(), target_path_.c_str()) != 0) {
                throw std::runtime_error(
                    "failed publishing output file: " + target_path_.string());
            }
            committed_ = true;
            tmp_path_.clear();
        } else {
            if (::link(tmp_path_.c_str(), target_path_.c_str()) != 0) {
                if (errno == EEXIST) {
                    throw std::runtime_error(
                        "refusing to overwrite existing file without --force: "
                        + target_path_.string());
                }
                throw std::runtime_error(
                    "failed publishing output file: " + target_path_.string());
            }
            committed_ = true;
            (void)remove_output_file(tmp_path_);
            tmp_path_.clear();
        }
        fsync_directory_best_effort(parent_dir_);
#endif
    }

private:
    void cleanup() noexcept
    {
        if (!committed_ && !tmp_path_.empty()) {
            (void)remove_output_file(tmp_path_);
            tmp_path_.clear();
            committed_ = true;
        }
    }

    std::filesystem::path target_path_;
    std::filesystem::path parent_dir_;
    std::filesystem::path tmp_path_;
    bool allow_overwrite_ = false;
    bool committed_ = true;
};

// Resolve parent aliases even when the final file does not exist yet.
// Existing hard links also need a file identity check.
void require_distinct_paths(
    const std::string& private_path, const std::string& public_path)
{
    if (private_path.empty() || public_path.empty()) {
        return;
    }
    namespace fs = std::filesystem;
    const auto resolve = [](const fs::path& path) {
        const auto absolute = fs::absolute(path);
        if (fs::is_symlink(absolute) && !fs::exists(absolute)) {
            throw std::runtime_error("cannot use a dangling key file link");
        }
        return fs::weakly_canonical(absolute);
    };
    const auto key = resolve(private_path);
    const auto pub = resolve(public_path);
    if (key == pub
        || (fs::exists(key) && fs::exists(pub) && fs::equivalent(key, pub))) {
        throw std::runtime_error(
            "public and private keys require distinct files");
    }
}

enum class FileFormat { raw, hex };

[[nodiscard]] StagedOutputFile stage_key_material(const std::string& path,
    std::span<const std::byte> bytes, FileFormat format, bool secret,
    bool allow_overwrite, CryptoProvider& provider)
{
    if (format == FileFormat::raw) {
        return StagedOutputFile::stage(
            path, bytes, secret, allow_overwrite, provider);
    }
    // Allocate the exact final length (hex + trailing newline) up front so
    // secret encodings never reallocate an unwiped buffer.
    std::string encoded(bytes.size() * 2U + 1U, '\0');
    ScopedStringErase erase_guard {encoded};
    encode_hex_into(bytes, encoded, true);
    return StagedOutputFile::stage(path,
        std::as_bytes(std::span<const char> {encoded.data(), encoded.size()}),
        secret, allow_overwrite, provider);
}

void decode_raw_or_hex_bytes(std::span<const std::byte> input,
    std::span<std::byte> output, const char* label)
{
    if (input.size() == output.size()) {
        std::copy(input.begin(), input.end(), output.begin());
        return;
    }
    const std::string_view as_text {
        reinterpret_cast<const char*>(input.data()), input.size()};
    if (!decode_exact_hex(as_text, output)) {
        throw std::runtime_error(std::string {"invalid "} + label
            + " encoding (expected " + std::to_string(output.size())
            + " raw bytes or " + std::to_string(output.size() * 2U)
            + " hex characters)");
    }
}

void print_output(bool json_output,
    std::optional<std::span<const std::byte, 32>> private_key,
    std::span<const std::byte, 64> public_key,
    std::span<const std::byte, 32> key_id)
{
    const std::string pub_hex = to_hex(public_key);
    const std::string id_hex = to_hex(key_id);
    std::array<char, 64> priv_hex {};
    ScopedBytesErase erase_priv {
        std::as_writable_bytes(std::span<char> {priv_hex})};
    std::string_view priv_view;
    if (private_key.has_value()) {
        encode_hex_into(*private_key, priv_hex, false);
        priv_view = std::string_view {priv_hex.data(), priv_hex.size()};
    }
    if (json_output) {
        std::cout << "{\n";
        if (private_key.has_value()) {
            std::cout << "  \"private_key\": \"" << priv_view << "\",\n";
        }
        std::cout << "  \"public_key\": \"" << pub_hex << "\",\n"
                  << "  \"key_id\": \"" << id_hex << "\"\n"
                  << "}\n";
    } else {
        if (private_key.has_value()) {
            std::cout << "private_key=" << priv_view << '\n';
        }
        std::cout << "public_key=" << pub_hex << '\n'
                  << "key_id=" << id_hex << '\n';
    }
}

void usage()
{
    std::cout
        << "Usage:\n"
        << "  robotweax_srt_peer_auth_keygen generate [--key-out PATH] "
           "[--pub-out PATH]\n"
        << "                                          [--format raw|hex] "
           "[--json] [--force]\n"
        << "  robotweax_srt_peer_auth_keygen derive (--key-file PATH | "
           "--key-env VAR)\n"
        << "                                        [--pub-out PATH] "
           "[--format raw|hex]\n"
        << "                                        [--json] [--force]\n"
        << "  robotweax_srt_peer_auth_keygen key-id (--pub-file PATH | "
           "--pub-hex HEX)\n"
        << "                                        [--json]\n"
        << "\n"
        << "Formats:\n"
        << "  private_key : 32-byte big-endian P-256 scalar "
           "(SRTO_ROBOTWEAX_PEERAUTH_KEY)\n"
        << "  public_key  : 64-byte big-endian X || Y point "
           "(SRTO_ROBOTWEAX_PEERAUTH_TRUSTED)\n"
        << "  key_id      : 32-byte SHA-256(public_key) "
           "(SRTO_ROBOTWEAX_PEERAUTH_OFFERED)\n"
        << "\n"
        << "Notes:\n"
        << "  - --key-out restricts private key files to the current user "
           "(mode 0600 on\n"
        << "    POSIX, protected owner-only DACL on Windows), refuses symbolic "
           "links or\n"
        << "    reparse points, and omits private_key from stdout.\n"
        << "  - Existing output files are never overwritten unless --force "
           "is supplied.\n"
        << "  - Public and private keys require distinct files even with "
           "--force.\n";
}

[[nodiscard]] FileFormat parse_format(std::string_view value)
{
    if (value == "raw") {
        return FileFormat::raw;
    }
    if (value == "hex") {
        return FileFormat::hex;
    }
    throw std::runtime_error("--format must be raw or hex");
}

int cmd_generate(int argc, char** argv, CryptoProvider& provider)
{
    std::string key_out;
    std::string pub_out;
    FileFormat format = FileFormat::raw;
    bool json_output = false;
    bool force = false;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            json_output = true;
        } else if (arg == "--force") {
            force = true;
        } else if (arg == "--key-out" && i + 1 < argc) {
            key_out = argv[++i];
        } else if (arg == "--pub-out" && i + 1 < argc) {
            pub_out = argv[++i];
        } else if (arg == "--format" && i + 1 < argc) {
            format = parse_format(argv[++i]);
        } else {
            throw std::runtime_error(
                "unknown or incomplete option: " + std::string {arg});
        }
    }

    std::array<std::byte, 32> scalar {};
    ScopedBytesErase erase_scalar {scalar};
    std::unique_ptr<P256Key> key;
    require_distinct_paths(key_out, pub_out);
    // Track pre-existing targets before staging so we never overwrite a file
    // created by our own first publish (including case aliases on
    // case-insensitive volumes) and can roll back a newly created public file
    // if private-key publication fails.
    const bool key_existed = path_exists_no_follow(key_out);
    const bool pub_existed = path_exists_no_follow(pub_out);
    const bool replace_key = force && key_existed;
    const bool replace_public = force && pub_existed;
    bool generated = false;
    for (int attempt = 0; attempt < 64; ++attempt) {
        const Error rng_error = provider.random_bytes(scalar);
        if (rng_error != Error::none) {
            throw std::runtime_error("cryptographic RNG failure");
        }
        if (!scalar_in_range(scalar)) {
            continue;
        }
        const Error import_error = provider.import_p256_key(scalar, key);
        if (import_error == Error::unsupported) {
            throw std::runtime_error(
                "P-256 peer authentication is unsupported on the active "
                "crypto backend");
        }
        if (import_error == Error::none && key != nullptr) {
            generated = true;
            break;
        }
    }
    if (!generated) {
        throw std::runtime_error("failed to generate valid P-256 scalar");
    }

    std::array<std::byte, 64> public_key {};
    if (key->public_key(public_key) != Error::none) {
        throw std::runtime_error("failed to export P-256 public key");
    }
    std::array<std::byte, 32> key_id {};
    if (provider.sha256(public_key, key_id) != Error::none) {
        throw std::runtime_error("failed to compute SHA-256 key identifier");
    }

    // Stage both outputs before publishing either so a failure on --pub-out
    // never leaves a private key written or overwrites an existing key.
    std::optional<StagedOutputFile> staged_key;
    std::optional<StagedOutputFile> staged_pub;
    if (!key_out.empty()) {
        staged_key = stage_key_material(
            key_out, scalar, format, true, replace_key, provider);
    }
    if (!pub_out.empty()) {
        staged_pub = stage_key_material(
            pub_out, public_key, format, false, replace_public, provider);
    }
    std::optional<StagedOutputFile> previous_pub;
    if (staged_key && staged_pub && replace_public) {
        previous_pub = staged_pub->preserve_public_output();
    }
    bool pub_published = false;
    try {
        if (staged_pub.has_value()) {
            staged_pub->publish();
            pub_published = true;
        }
        if (staged_key.has_value()) {
#ifdef ROBOTWEAX_SRT_TEST_FAIL_KEY_PUBLISH
            if (pub_published) {
                throw std::runtime_error(
                    "injected private output publish failure");
            }
#endif
            staged_key->publish();
        }
    } catch (...) {
        bool case_alias_collision = false;
        if (pub_published && !key_existed && !pub_existed && !key_out.empty()
            && !pub_out.empty()) {
            std::error_code ec;
            case_alias_collision = std::filesystem::exists(key_out, ec) && !ec
                && std::filesystem::exists(pub_out, ec) && !ec
                && std::filesystem::equivalent(key_out, pub_out, ec) && !ec;
        }
        if (pub_published) {
            if (previous_pub) {
                previous_pub->restore_public_output();
            } else if (!remove_output_file(pub_out)) {
                throw std::runtime_error(
                    "failed removing new public output during rollback: "
                    + pub_out);
            }
        }
        if (case_alias_collision) {
            throw std::runtime_error(
                "public and private keys require distinct files");
        }
        throw;
    }

    const std::optional<std::span<const std::byte, 32>> stdout_private =
        key_out.empty() ? std::optional<std::span<const std::byte, 32>> {scalar}
                        : std::nullopt;
    print_output(json_output, stdout_private, public_key, key_id);
    return 0;
}

int cmd_derive(int argc, char** argv, CryptoProvider& provider)
{
    std::string key_file;
    std::string key_env;
    std::string pub_out;
    FileFormat format = FileFormat::raw;
    bool json_output = false;
    bool force = false;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            json_output = true;
        } else if (arg == "--force") {
            force = true;
        } else if (arg == "--key-file" && i + 1 < argc) {
            key_file = argv[++i];
        } else if (arg == "--key-env" && i + 1 < argc) {
            key_env = argv[++i];
        } else if (arg == "--pub-out" && i + 1 < argc) {
            pub_out = argv[++i];
        } else if (arg == "--format" && i + 1 < argc) {
            format = parse_format(argv[++i]);
        } else {
            throw std::runtime_error(
                "unknown or incomplete option: " + std::string {arg});
        }
    }
    if (key_file.empty() == key_env.empty()) {
        throw std::runtime_error(
            "derive requires exactly one of --key-file or --key-env");
    }
    require_distinct_paths(key_file, pub_out);

    std::array<std::byte, 32> scalar {};
    ScopedBytesErase erase_scalar {scalar};
    if (!key_file.empty()) {
        std::array<std::byte, 257> raw_storage {};
        ScopedBytesErase erase_raw {raw_storage};
        const std::size_t raw_size =
            read_bounded_file(key_file, raw_storage, 256U, "private key");
        decode_raw_or_hex_bytes(
            std::span<const std::byte> {raw_storage.data(), raw_size}, scalar,
            "private key");
    } else {
        std::string env_value;
        ScopedStringErase erase_env {env_value};
        if (!read_env_into(key_env, env_value)) {
            throw std::runtime_error(
                "private key environment variable is not set: " + key_env);
        }
        if (!decode_exact_hex(env_value, scalar)) {
            throw std::runtime_error(
                "invalid private key hex in environment variable: " + key_env);
        }
    }
    if (!scalar_in_range(scalar)) {
        throw std::runtime_error("private key scalar is outside [1, n-1]");
    }

    std::unique_ptr<P256Key> key;
    const Error import_error = provider.import_p256_key(scalar, key);
    if (import_error == Error::unsupported) {
        throw std::runtime_error(
            "P-256 peer authentication is unsupported on the active "
            "crypto backend");
    }
    if (import_error != Error::none || key == nullptr) {
        throw std::runtime_error("invalid P-256 private key");
    }

    std::array<std::byte, 64> public_key {};
    if (key->public_key(public_key) != Error::none) {
        throw std::runtime_error("failed to export P-256 public key");
    }
    std::array<std::byte, 32> key_id {};
    if (provider.sha256(public_key, key_id) != Error::none) {
        throw std::runtime_error("failed to compute SHA-256 key identifier");
    }

    if (!pub_out.empty()) {
        StagedOutputFile staged_pub = stage_key_material(
            pub_out, public_key, format, false, force, provider);
        staged_pub.publish();
    }
    print_output(json_output, std::nullopt, public_key, key_id);
    return 0;
}

int cmd_key_id(int argc, char** argv, CryptoProvider& provider)
{
    std::string pub_file;
    std::string pub_hex;
    bool json_output = false;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            json_output = true;
        } else if (arg == "--pub-file" && i + 1 < argc) {
            pub_file = argv[++i];
        } else if (arg == "--pub-hex" && i + 1 < argc) {
            pub_hex = argv[++i];
        } else {
            throw std::runtime_error(
                "unknown or incomplete option: " + std::string {arg});
        }
    }
    if (pub_file.empty() == pub_hex.empty()) {
        throw std::runtime_error(
            "key-id requires exactly one of --pub-file or --pub-hex");
    }

    std::array<std::byte, 64> public_key {};
    if (!pub_file.empty()) {
        std::array<std::byte, 513> raw_storage {};
        const std::size_t raw_size =
            read_bounded_file(pub_file, raw_storage, 512U, "public key");
        decode_raw_or_hex_bytes(
            std::span<const std::byte> {raw_storage.data(), raw_size},
            public_key, "public key");
    } else if (!decode_exact_hex(pub_hex, public_key)) {
        throw std::runtime_error(
            "invalid public key hex (expected 128 hex characters)");
    }

    const Error validate_error = provider.validate_p256_public_key(public_key);
    if (validate_error == Error::unsupported) {
        throw std::runtime_error(
            "P-256 peer authentication is unsupported on the active "
            "crypto backend");
    }
    if (validate_error != Error::none) {
        throw std::runtime_error("public key is not a valid P-256 point");
    }
    std::array<std::byte, 32> key_id {};
    if (provider.sha256(public_key, key_id) != Error::none) {
        throw std::runtime_error("failed to compute SHA-256 key identifier");
    }
    print_output(json_output, std::nullopt, public_key, key_id);
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        usage();
        return 2;
    }
    const std::string_view subcommand {argv[1]};
    if (subcommand == "--help" || subcommand == "-h") {
        usage();
        return 0;
    }
    try {
        CryptoProvider& provider = robotweax::srt::default_crypto_provider();
        if (subcommand == "generate") {
            return cmd_generate(argc, argv, provider);
        }
        if (subcommand == "derive") {
            return cmd_derive(argc, argv, provider);
        }
        if (subcommand == "key-id") {
            return cmd_key_id(argc, argv, provider);
        }
        throw std::runtime_error(
            "unknown subcommand: " + std::string {subcommand});
    } catch (const std::exception& error) {
        std::cerr << "ERROR " << error.what() << '\n';
        return 1;
    }
}
