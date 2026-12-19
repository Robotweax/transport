/* SPDX-License-Identifier: MIT */

// P-256 key generation, public-key derivation and key-ID helper for
// experimental peer authentication (SRTO_ROBOTWEAX_PEERAUTH_KEY /
// SRTO_ROBOTWEAX_PEERAUTH_TRUSTED / SRTO_ROBOTWEAX_PEERAUTH_OFFERED).
#include "peerauth_keygen_codec.hpp"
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
#include <cwchar>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#else
#include <csignal>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
#endif
#endif

namespace {

using robotweax::srt::CryptoProvider;
using robotweax::srt::Error;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
using robotweax::srt::P256Key;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
using robotweax::srt::MlKemKey;
using robotweax::srt::MlKemParameterSet;
using robotweax::srt::P384Key;
using robotweax::srt::X25519Key;
#endif
using robotweax::srt::keygen_codec::decode_exact_hex;
using robotweax::srt::keygen_codec::decode_raw_or_hex_bytes;
using robotweax::srt::keygen_codec::encode_hex_into;
using robotweax::srt::keygen_codec::erase_bytes;
using robotweax::srt::keygen_codec::scalar_in_range;
using robotweax::srt::keygen_codec::to_hex;

enum class KeySuite { p256, x25519_mlkem768, p384_mlkem1024 };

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
[[nodiscard]] std::string wide_to_utf8(std::wstring_view wide)
{
    if (wide.empty()) {
        return {};
    }
    const int needed =
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
            static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        throw std::runtime_error("invalid UTF-16 argument or path");
    }
    std::string utf8(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(),
            static_cast<int>(wide.size()), utf8.data(), needed, nullptr,
            nullptr)
        != needed) {
        throw std::runtime_error("failed converting UTF-16 argument or path");
    }
    return utf8;
}

[[nodiscard]] std::wstring utf8_to_wide(std::string_view utf8)
{
    if (utf8.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        throw std::runtime_error("invalid UTF-8 argument or path");
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
            static_cast<int>(utf8.size()), wide.data(), needed)
        != needed) {
        throw std::runtime_error("failed converting UTF-8 argument or path");
    }
    return wide;
}

[[nodiscard]] std::filesystem::path path_from_utf8(std::string_view utf8)
{
    return std::filesystem::path {utf8_to_wide(utf8)};
}

[[nodiscard]] std::string path_to_utf8(const std::filesystem::path& path)
{
    return wide_to_utf8(path.wstring());
}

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
[[nodiscard]] std::filesystem::path path_from_utf8(std::string_view utf8)
{
    return std::filesystem::path {utf8};
}

[[nodiscard]] std::string path_to_utf8(const std::filesystem::path& path)
{
    return path.string();
}

struct ScopedFd {
    int value = -1;
    explicit ScopedFd(int fd = -1) noexcept
        : value(fd)
    {
    }
    ScopedFd(ScopedFd&& other) noexcept
        : value(std::exchange(other.value, -1))
    {
    }
    ScopedFd& operator=(ScopedFd&& other) noexcept
    {
        if (this != &other) {
            if (value >= 0) {
                ::close(value);
            }
            value = std::exchange(other.value, -1);
        }
        return *this;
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

class ScopedSignalBlock {
public:
    ScopedSignalBlock() noexcept
    {
        sigset_t block_set {};
        sigemptyset(&block_set);
        sigaddset(&block_set, SIGINT);
        sigaddset(&block_set, SIGTERM);
        sigaddset(&block_set, SIGHUP);
        sigaddset(&block_set, SIGPIPE);
        if (::sigprocmask(SIG_BLOCK, &block_set, &saved_set_) == 0) {
            active_ = true;
        }
    }
    ~ScopedSignalBlock()
    {
        if (active_) {
            (void)::sigprocmask(SIG_SETMASK, &saved_set_, nullptr);
        }
    }
    ScopedSignalBlock(const ScopedSignalBlock&) = delete;
    ScopedSignalBlock& operator=(const ScopedSignalBlock&) = delete;

private:
    sigset_t saved_set_ {};
    bool active_ = false;
};
#endif

[[nodiscard]] bool read_env_into(const std::string& name, std::string& out)
{
#if defined(_WIN32)
    const std::wstring wide_name = utf8_to_wide(name);
    wchar_t* raw = nullptr;
    std::size_t length = 0U;
    if (_wdupenv_s(&raw, &length, wide_name.c_str()) != 0 || raw == nullptr) {
        return false;
    }
    const std::size_t wide_len = std::wcslen(raw);
    try {
        out = wide_to_utf8(std::wstring_view {raw, wide_len});
    } catch (...) {
        erase_bytes(std::as_writable_bytes(std::span<wchar_t> {raw, wide_len}));
        std::free(raw);
        throw;
    }
    erase_bytes(std::as_writable_bytes(std::span<wchar_t> {raw, wide_len}));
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
    const std::wstring wide_path = utf8_to_wide(path);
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
        const std::wstring wide_path = utf8_to_wide(path);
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
void fsync_fd_best_effort(int dir_fd) noexcept
{
    if (dir_fd < 0) {
        return;
    }
    while (::fsync(dir_fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        break;
    }
}

void validate_output_target_at(int dir_fd, const std::string& target_name,
    const std::string& display_path, bool allow_overwrite)
{
    if (target_name.empty() || target_name == "." || target_name == "..") {
        throw std::runtime_error("invalid output file path: " + display_path);
    }
    struct stat st {};
    if (::fstatat(dir_fd, target_name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) {
            throw std::runtime_error(
                "refusing to write through symbolic link: " + display_path);
        }
        if (!S_ISREG(st.st_mode)) {
            throw std::runtime_error(
                "refusing to overwrite non-regular file: " + display_path);
        }
        if (!allow_overwrite) {
            throw std::runtime_error(
                "refusing to overwrite existing file without --force: "
                + display_path);
        }
    } else if (errno != ENOENT) {
        throw std::runtime_error("cannot inspect output path: " + display_path);
    }
}
#else
void validate_output_target_win32(const std::filesystem::path& fs_path,
    const std::string& display_path, bool allow_overwrite)
{
    const std::wstring filename = fs_path.filename().wstring();
    if (display_path.empty() || filename.empty() || filename == L"."
        || filename == L"..") {
        throw std::runtime_error("invalid output file path: " + display_path);
    }
    const std::wstring wide_path = fs_path.wstring();
    const DWORD attrs = GetFileAttributesW(wide_path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
            throw std::runtime_error(
                "refusing to write through symbolic link or reparse point: "
                + display_path);
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
            throw std::runtime_error(
                "refusing to overwrite directory: " + display_path);
        }
        if (!allow_overwrite) {
            throw std::runtime_error(
                "refusing to overwrite existing file without --force: "
                + display_path);
        }
    }
}
#endif

class StagedOutputFile {
public:
    StagedOutputFile() = default;
    StagedOutputFile(const StagedOutputFile&) = delete;
    StagedOutputFile& operator=(const StagedOutputFile&) = delete;

    StagedOutputFile(StagedOutputFile&& other) noexcept
        : target_path_(std::move(other.target_path_))
        , target_display_(std::move(other.target_display_))
        , parent_dir_(std::move(other.parent_dir_))
        , tmp_path_(std::move(other.tmp_path_))
#if !defined(_WIN32)
        , dir_fd_(std::move(other.dir_fd_))
        , target_name_(std::move(other.target_name_))
        , tmp_name_(std::move(other.tmp_name_))
#endif
        , allow_overwrite_(other.allow_overwrite_)
        , committed_(std::exchange(other.committed_, true))
    {
        other.tmp_path_.clear();
#if !defined(_WIN32)
        other.tmp_name_.clear();
#endif
    }

    StagedOutputFile& operator=(StagedOutputFile&& other) noexcept
    {
        if (this != &other) {
            cleanup();
            target_path_ = std::move(other.target_path_);
            target_display_ = std::move(other.target_display_);
            parent_dir_ = std::move(other.parent_dir_);
            tmp_path_ = std::move(other.tmp_path_);
#if !defined(_WIN32)
            dir_fd_ = std::move(other.dir_fd_);
            target_name_ = std::move(other.target_name_);
            tmp_name_ = std::move(other.tmp_name_);
#endif
            allow_overwrite_ = other.allow_overwrite_;
            committed_ = std::exchange(other.committed_, true);
            other.tmp_path_.clear();
#if !defined(_WIN32)
            other.tmp_name_.clear();
#endif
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
        StagedOutputFile staged;
        staged.target_display_ = path;
        staged.target_path_ = path_from_utf8(path);
        if (path.empty() || !staged.target_path_.has_filename()) {
            throw std::runtime_error("invalid output file path: " + path);
        }
        staged.parent_dir_ = staged.target_path_.parent_path().empty()
            ? std::filesystem::path {"."}
            : staged.target_path_.parent_path();
        staged.allow_overwrite_ = allow_overwrite;
        staged.committed_ = false;

#if defined(_WIN32)
        validate_output_target_win32(
            staged.target_path_, staged.target_display_, allow_overwrite);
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
        staged.target_name_ = staged.target_path_.filename().string();
        if (staged.target_name_.empty() || staged.target_name_ == "."
            || staged.target_name_ == "..") {
            throw std::runtime_error("invalid output file path: " + path);
        }
        // Prefer a descriptor that supports directory fsync. Publishing by
        // name also works in directories that allow search but not listing.
        constexpr int directory_flags = O_DIRECTORY | O_CLOEXEC;
        const auto* parent = staged.parent_dir_.c_str();
        int dir_fd = ::open(parent, O_RDONLY | directory_flags);
#if defined(O_SEARCH) || defined(O_PATH)
        if (dir_fd < 0 && errno == EACCES) {
#if defined(O_SEARCH)
            dir_fd = ::open(parent, O_SEARCH | directory_flags);
#else
            dir_fd = ::open(parent, O_PATH | directory_flags);
#endif
        }
#endif
        if (dir_fd < 0) {
            throw std::runtime_error(
                "cannot open output directory for: " + path);
        }
        staged.dir_fd_ = ScopedFd {dir_fd};
        validate_output_target_at(staged.dir_fd_.value, staged.target_name_,
            staged.target_display_, allow_overwrite);

        const mode_t mode = secret ? (S_IRUSR | S_IWUSR)
                                   : (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        int created = -1;
        for (int attempt = 0; attempt < 64; ++attempt) {
            std::array<std::byte, 8> suffix {};
            if (provider.random_bytes(suffix) != Error::none) {
                throw std::runtime_error(
                    "cryptographic RNG failure creating temporary output file");
            }
            const std::string candidate_name =
                ".peerauth_keygen." + to_hex(suffix) + ".tmp";
            const int fd =
                ::openat(staged.dir_fd_.value, candidate_name.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
            if (fd >= 0) {
                staged.tmp_name_ = candidate_name;
                staged.tmp_path_ = staged.parent_dir_ / candidate_name;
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
        StagedOutputFile previous;
        previous.target_path_ = target_path_;
        previous.target_display_ = target_display_;
        previous.parent_dir_ = parent_dir_;
        previous.tmp_path_ = tmp_path_;
        previous.tmp_path_ += ".rollback.tmp";
        previous.allow_overwrite_ = true;
#if defined(_WIN32)
        validate_output_target_win32(target_path_, target_display_, true);
        std::filesystem::create_hard_link(target_path_, previous.tmp_path_);
#else
        const int dup_fd = ::fcntl(dir_fd_.value, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) {
            throw std::runtime_error(
                "cannot duplicate output directory handle for rollback: "
                + target_display_);
        }
        previous.dir_fd_ = ScopedFd {dup_fd};
        previous.target_name_ = target_name_;
        previous.tmp_name_ = tmp_name_ + ".rollback.tmp";
        validate_output_target_at(previous.dir_fd_.value, previous.target_name_,
            previous.target_display_, true);
        if (::linkat(previous.dir_fd_.value, previous.target_name_.c_str(),
                previous.dir_fd_.value, previous.tmp_name_.c_str(), 0)
            != 0) {
            throw std::runtime_error(
                "cannot preserve original public output for rollback: "
                + target_display_);
        }
#endif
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
                + path_to_utf8(tmp_path_));
        }
    }

    [[nodiscard]] bool remove_published() noexcept
    {
#if defined(_WIN32)
        return remove_output_file(target_path_);
#else
        if (dir_fd_.value >= 0 && !target_name_.empty()) {
            const bool removed =
                ::unlinkat(dir_fd_.value, target_name_.c_str(), 0) == 0
                || errno == ENOENT;
            if (removed) {
                fsync_fd_best_effort(dir_fd_.value);
            }
            return removed;
        }
        return remove_output_file(target_path_);
#endif
    }

    void publish()
    {
        if (committed_ || tmp_path_.empty()) {
            return;
        }
#if defined(_WIN32)
        // Re-check target immediately before publishing so symbolic links or
        // directories introduced after staging are refused.
        validate_output_target_win32(
            target_path_, target_display_, allow_overwrite_);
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
                    + target_display_);
            }
            throw std::runtime_error(
                "failed publishing output file: " + target_display_);
        }
        committed_ = true;
        tmp_path_.clear();
#else
        // Re-check target through the pinned parent directory handle so
        // symbolic links or directories introduced after staging are refused.
        validate_output_target_at(
            dir_fd_.value, target_name_, target_display_, allow_overwrite_);
        if (allow_overwrite_) {
            if (::renameat(dir_fd_.value, tmp_name_.c_str(), dir_fd_.value,
                    target_name_.c_str())
                != 0) {
                throw std::runtime_error(
                    "failed publishing output file: " + target_display_);
            }
            committed_ = true;
            tmp_name_.clear();
            tmp_path_.clear();
        } else {
            bool published_atomic = false;
#if defined(__APPLE__)
            if (::renameatx_np(dir_fd_.value, tmp_name_.c_str(), dir_fd_.value,
                    target_name_.c_str(), RENAME_EXCL)
                == 0) {
                published_atomic = true;
            } else if (errno == EEXIST) {
                throw std::runtime_error(
                    "refusing to overwrite existing file without --force: "
                    + target_display_);
            } else if (errno != ENOTSUP && errno != ENOSYS && errno != EINVAL) {
                throw std::runtime_error(
                    "failed publishing output file: " + target_display_);
            }
#elif defined(__linux__) && defined(SYS_renameat2)
            if (::syscall(SYS_renameat2, dir_fd_.value, tmp_name_.c_str(),
                    dir_fd_.value, target_name_.c_str(),
                    static_cast<unsigned int>(RENAME_NOREPLACE))
                == 0) {
                published_atomic = true;
            } else if (errno == EEXIST) {
                throw std::runtime_error(
                    "refusing to overwrite existing file without --force: "
                    + target_display_);
            } else if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP
                && errno != ENOTSUP) {
                throw std::runtime_error(
                    "failed publishing output file: " + target_display_);
            }
#endif
            if (published_atomic) {
                committed_ = true;
                tmp_name_.clear();
                tmp_path_.clear();
            } else {
                if (::linkat(dir_fd_.value, tmp_name_.c_str(), dir_fd_.value,
                        target_name_.c_str(), 0)
                    != 0) {
                    if (errno == EEXIST) {
                        throw std::runtime_error(
                            "refusing to overwrite existing file without "
                            "--force: "
                            + target_display_);
                    }
                    throw std::runtime_error(
                        "failed publishing output file: " + target_display_);
                }
                committed_ = true;
                if (::unlinkat(dir_fd_.value, tmp_name_.c_str(), 0) != 0
                    && errno != ENOENT) {
                    std::cerr << "WARNING failed removing temporary file after "
                                 "publish: "
                              << path_to_utf8(tmp_path_) << '\n';
                }
                tmp_name_.clear();
                tmp_path_.clear();
            }
        }
        fsync_fd_best_effort(dir_fd_.value);
#endif
    }

private:
    void cleanup() noexcept
    {
        if (!committed_ && !tmp_path_.empty()) {
#if defined(_WIN32)
            if (!remove_output_file(tmp_path_)) {
                std::cerr << "WARNING failed removing temporary file: "
                          << path_to_utf8(tmp_path_) << '\n';
            }
#else
            bool removed = false;
            if (dir_fd_.value >= 0 && !tmp_name_.empty()) {
                removed = ::unlinkat(dir_fd_.value, tmp_name_.c_str(), 0) == 0
                    || errno == ENOENT;
            } else {
                removed = remove_output_file(tmp_path_);
            }
            if (!removed) {
                std::cerr << "WARNING failed removing temporary file: "
                          << path_to_utf8(tmp_path_) << '\n';
            }
            tmp_name_.clear();
#endif
            tmp_path_.clear();
            committed_ = true;
        }
    }

    std::filesystem::path target_path_;
    std::string target_display_;
    std::filesystem::path parent_dir_;
    std::filesystem::path tmp_path_;
#if !defined(_WIN32)
    ScopedFd dir_fd_;
    std::string target_name_;
    std::string tmp_name_;
#endif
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
    const auto resolve = [](const std::string& raw_path) {
        const auto absolute = fs::absolute(path_from_utf8(raw_path));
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

void write_all_stdout(std::string_view text)
{
    const auto bytes =
        std::as_bytes(std::span<const char> {text.data(), text.size()});
#if defined(_WIN32)
    const HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("failed writing output to stdout");
    }
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        DWORD written = 0U;
        const auto chunk = static_cast<DWORD>(bytes.size() - offset);
        if (WriteFile(handle, bytes.data() + offset, chunk, &written, nullptr)
                == 0
            || written == 0U) {
            throw std::runtime_error("failed writing output to stdout");
        }
        offset += static_cast<std::size_t>(written);
    }
#else
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t written = ::write(
            STDOUT_FILENO, bytes.data() + offset, bytes.size() - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::runtime_error("failed writing output to stdout");
        }
        if (written == 0) {
            throw std::runtime_error("failed writing output to stdout");
        }
        offset += static_cast<std::size_t>(written);
    }
#endif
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

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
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
    // Pre-size a single wiped buffer and write it directly via OS stdout I/O
    // so secret hex never sits unwiped in iostream buffers and short/failed
    // writes (e.g. full disk or broken pipe) fail closed instead of exiting 0.
    std::string output;
    ScopedStringErase erase_output {output};
    output.reserve(512U);
    if (json_output) {
        output.append("{\n");
        if (private_key.has_value()) {
            output.append("  \"private_key\": \"");
            output.append(priv_view);
            output.append("\",\n");
        }
        output.append("  \"public_key\": \"");
        output.append(pub_hex);
        output.append("\",\n  \"key_id\": \"");
        output.append(id_hex);
        output.append("\"\n}\n");
    } else {
        if (private_key.has_value()) {
            output.append("private_key=");
            output.append(priv_view);
            output.push_back('\n');
        }
        output.append("public_key=");
        output.append(pub_hex);
        output.append("\nkey_id=");
        output.append(id_hex);
        output.push_back('\n');
    }
    write_all_stdout(output);
}
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
struct V2SuiteSpec {
    const char* name;
    const char* hex_id;
    std::uint16_t suite_id;
    std::size_t classical_priv_size;
    std::size_t classical_pub_size;
    std::size_t pq_seed_size;
    std::size_t pq_pub_size;
    MlKemParameterSet mlkem_params;

    [[nodiscard]] constexpr std::size_t total_priv_size() const noexcept
    {
        return classical_priv_size + pq_seed_size;
    }
    [[nodiscard]] constexpr std::size_t total_pub_size() const noexcept
    {
        return classical_pub_size + pq_pub_size;
    }
};

[[nodiscard]] constexpr V2SuiteSpec v2_suite_spec(KeySuite suite) noexcept
{
    if (suite == KeySuite::p384_mlkem1024) {
        return V2SuiteSpec {
            "p384-mlkem1024",
            "0x0003",
            0x0003U,
            48U,
            97U,
            64U,
            1568U,
            MlKemParameterSet::ml_kem_1024,
        };
    }
    return V2SuiteSpec {
        "x25519-mlkem768",
        "0x0002",
        0x0002U,
        32U,
        32U,
        64U,
        1184U,
        MlKemParameterSet::ml_kem_768,
    };
}

void compute_v2_key_id(CryptoProvider& provider, const V2SuiteSpec& spec,
    std::span<const std::byte> pk_t, std::span<const std::byte> ek_pq,
    std::span<std::byte, 32> key_id_out)
{
    if (pk_t.size() != spec.classical_pub_size
        || ek_pq.size() != spec.pq_pub_size) {
        throw std::runtime_error("unexpected PEERAUTH v2 public key length");
    }
    if (spec.suite_id == 0x0002U) {
        std::array<std::byte, 32> x25519_pk {};
        std::copy(pk_t.begin(), pk_t.end(), x25519_pk.begin());
        const Error err = provider.validate_x25519_static_public_key(x25519_pk);
        if (err == Error::unsupported) {
            throw std::runtime_error(
                "X25519 peer authentication is unsupported on the active "
                "crypto backend");
        }
        if (err != Error::none) {
            throw std::runtime_error(
                "public key is not a valid canonical X25519 static key");
        }
    } else {
        const Error err = provider.validate_p384_public_key(pk_t);
        if (err == Error::unsupported) {
            throw std::runtime_error(
                "P-384 peer authentication is unsupported on the active "
                "crypto backend");
        }
        if (err != Error::none) {
            throw std::runtime_error(
                "public key is not a valid uncompressed P-384 point");
        }
    }
    const Error pq_err =
        provider.validate_mlkem_encapsulation_key(spec.mlkem_params, ek_pq);
    if (pq_err == Error::unsupported) {
        throw std::runtime_error(
            "ML-KEM peer authentication is unsupported on the active crypto "
            "backend");
    }
    if (pq_err != Error::none) {
        throw std::runtime_error(
            "public key is not a valid ML-KEM encapsulation key");
    }

    static constexpr char label[] = "RWSRT-PEERAUTH-V2-KEYID";
    std::vector<std::byte> preimage;
    preimage.reserve(sizeof(label) + 6U + pk_t.size() + ek_pq.size());
    for (std::size_t i = 0; i < sizeof(label); ++i) {
        preimage.push_back(static_cast<std::byte>(label[i]));
    }
    const auto push_u16_be = [&](std::uint16_t v) {
        preimage.push_back(static_cast<std::byte>((v >> 8U) & 0xffU));
        preimage.push_back(static_cast<std::byte>(v & 0xffU));
    };
    push_u16_be(spec.suite_id);
    push_u16_be(static_cast<std::uint16_t>(pk_t.size()));
    preimage.insert(preimage.end(), pk_t.begin(), pk_t.end());
    push_u16_be(static_cast<std::uint16_t>(ek_pq.size()));
    preimage.insert(preimage.end(), ek_pq.begin(), ek_pq.end());

    std::array<std::byte, 48> digest {};
    ScopedBytesErase erase_digest {digest};
    if (provider.sha384(preimage, digest) != Error::none) {
        throw std::runtime_error("failed to compute SHA-384 key identifier");
    }
    std::copy_n(digest.begin(), key_id_out.size(), key_id_out.begin());
}

void derive_v2_public_from_private(CryptoProvider& provider,
    const V2SuiteSpec& spec, std::span<const std::byte> priv_bytes,
    std::vector<std::byte>& pub_out, std::span<std::byte, 32> key_id_out)
{
    if (priv_bytes.size() != spec.total_priv_size()) {
        throw std::runtime_error("unexpected PEERAUTH v2 private key length");
    }
    pub_out.assign(spec.total_pub_size(), std::byte {0});
    if (spec.suite_id == 0x0002U) {
        std::array<std::byte, 32> x_priv {};
        ScopedBytesErase erase_x {x_priv};
        std::copy_n(priv_bytes.begin(), 32U, x_priv.begin());
        std::unique_ptr<X25519Key> key;
        const Error err = provider.import_x25519_key(x_priv, key);
        if (err == Error::unsupported) {
            throw std::runtime_error(
                "X25519 peer authentication is unsupported on the active "
                "crypto backend");
        }
        if (err != Error::none || key == nullptr) {
            throw std::runtime_error("invalid X25519 private key");
        }
        std::array<std::byte, 32> pk {};
        if (key->public_key(pk) != Error::none) {
            throw std::runtime_error("failed to export X25519 public key");
        }
        std::copy(pk.begin(), pk.end(), pub_out.begin());
    } else {
        std::array<std::byte, 48> p_priv {};
        ScopedBytesErase erase_p {p_priv};
        std::copy_n(priv_bytes.begin(), 48U, p_priv.begin());
        std::unique_ptr<P384Key> key;
        const Error err = provider.import_p384_key(p_priv, key);
        if (err == Error::unsupported) {
            throw std::runtime_error(
                "P-384 peer authentication is unsupported on the active "
                "crypto backend");
        }
        if (err != Error::none || key == nullptr) {
            throw std::runtime_error("invalid P-384 private key");
        }
        std::array<std::byte, 97> pk {};
        if (key->public_key(pk) != Error::none) {
            throw std::runtime_error("failed to export P-384 public key");
        }
        std::copy(pk.begin(), pk.end(), pub_out.begin());
    }

    std::array<std::byte, 64> mlkem_seed {};
    ScopedBytesErase erase_seed {mlkem_seed};
    std::copy_n(priv_bytes.begin()
            + static_cast<std::ptrdiff_t>(spec.classical_priv_size),
        64U, mlkem_seed.begin());
    std::unique_ptr<MlKemKey> mlkem_key;
    const Error mlkem_err =
        provider.import_mlkem_seed(spec.mlkem_params, mlkem_seed, mlkem_key);
    if (mlkem_err == Error::unsupported) {
        throw std::runtime_error(
            "ML-KEM peer authentication is unsupported on the active crypto "
            "backend");
    }
    if (mlkem_err != Error::none || mlkem_key == nullptr) {
        throw std::runtime_error("invalid ML-KEM seed");
    }
    std::size_t ek_written = 0U;
    const auto ek_span =
        std::span<std::byte> {pub_out}.subspan(spec.classical_pub_size);
    if (mlkem_key->encapsulation_key(ek_span, ek_written) != Error::none
        || ek_written != spec.pq_pub_size) {
        throw std::runtime_error("failed to export ML-KEM encapsulation key");
    }

    const auto pk_span =
        std::span<const std::byte> {pub_out}.first(spec.classical_pub_size);
    const auto ek_const =
        std::span<const std::byte> {pub_out}.subspan(spec.classical_pub_size);
    compute_v2_key_id(provider, spec, pk_span, ek_const, key_id_out);
}

void print_v2_output(bool json_output, const V2SuiteSpec& spec,
    std::optional<std::span<const std::byte>> private_key,
    std::span<const std::byte> public_key,
    std::span<const std::byte, 32> key_id)
{
    const auto pk_t = public_key.first(spec.classical_pub_size);
    const auto ek_pq = public_key.subspan(spec.classical_pub_size);
    const std::string pub_hex = to_hex(public_key);
    const std::string pk_t_hex = to_hex(pk_t);
    const std::string ek_pq_hex = to_hex(ek_pq);
    const std::string id_hex = to_hex(key_id);
    std::string priv_hex;
    ScopedStringErase erase_priv {priv_hex};
    if (private_key.has_value()) {
        priv_hex.resize(private_key->size() * 2U, '\0');
        encode_hex_into(*private_key, priv_hex, false);
    }
    std::string output;
    ScopedStringErase erase_output {output};
    output.reserve(pub_hex.size() * 2U + priv_hex.size() + 512U);
    if (json_output) {
        output.append("{\n  \"suite\": \"");
        output.append(spec.name);
        output.append("\",\n  \"suite_id\": \"");
        output.append(spec.hex_id);
        output.append("\",\n");
        if (private_key.has_value()) {
            output.append("  \"private_key\": \"");
            output.append(priv_hex);
            output.append("\",\n");
        }
        output.append("  \"public_key\": \"");
        output.append(pub_hex);
        output.append("\",\n  \"classical_public_key\": \"");
        output.append(pk_t_hex);
        output.append("\",\n  \"pq_public_key\": \"");
        output.append(ek_pq_hex);
        output.append("\",\n  \"key_id\": \"");
        output.append(id_hex);
        output.append("\"\n}\n");
    } else {
        output.append("suite=");
        output.append(spec.name);
        output.append("\nsuite_id=");
        output.append(spec.hex_id);
        output.push_back('\n');
        if (private_key.has_value()) {
            output.append("private_key=");
            output.append(priv_hex);
            output.push_back('\n');
        }
        output.append("public_key=");
        output.append(pub_hex);
        output.append("\nclassical_public_key=");
        output.append(pk_t_hex);
        output.append("\npq_public_key=");
        output.append(ek_pq_hex);
        output.append("\nkey_id=");
        output.append(id_hex);
        output.push_back('\n');
    }
    write_all_stdout(output);
}
#endif

void usage()
{
    constexpr std::string_view text =
        "Usage:\n"
        "  robotweax_srt_peer_auth_keygen generate [--suite SUITE] [--key-out "
        "PATH]\n"
        "                                          [--pub-out PATH] [--format "
        "raw|hex]\n"
        "                                          [--json] [--force]\n"
        "  robotweax_srt_peer_auth_keygen derive [--suite SUITE]\n"
        "                                        (--key-file PATH | --key-env "
        "VAR)\n"
        "                                        [--pub-out PATH] "
        "[--format raw|hex]\n"
        "                                        [--json] [--force]\n"
        "  robotweax_srt_peer_auth_keygen key-id [--suite SUITE]\n"
        "                                        (--pub-file PATH | "
        "--pub-hex HEX)\n"
        "                                        [--json]\n"
        "\n"
        "Suites:\n"
        "  p256            (default) PEERAUTH v1 P-256 (32 B priv, 64 B pub, "
        "SHA-256 key_id)\n"
        "  x25519-mlkem768 (0x0002)  PEERAUTH v2 X25519+ML-KEM-768 (96 B "
        "priv, 1216 B pub, SHA-384[0..31] key_id)\n"
        "  p384-mlkem1024  (0x0003)  PEERAUTH v2 P-384+ML-KEM-1024 (112 B "
        "priv, 1665 B pub, SHA-384[0..31] key_id)\n"
        "\n"
        "Formats:\n"
        "  p256 private_key : 32-byte big-endian P-256 scalar "
        "(SRTO_ROBOTWEAX_PEERAUTH_KEY)\n"
        "  p256 public_key  : 64-byte big-endian X || Y point "
        "(SRTO_ROBOTWEAX_PEERAUTH_TRUSTED)\n"
        "  p256 key_id      : 32-byte SHA-256(public_key) "
        "(SRTO_ROBOTWEAX_PEERAUTH_OFFERED)\n"
        "  v2 private_key   : classical private key (32 B X25519 or 48 B "
        "P-384) || 64-byte FIPS 203 ML-KEM seed\n"
        "  v2 public_key    : static classical public key (32 B X25519 or "
        "97 B SEC1 P-384) || ML-KEM encapsulation key\n"
        "  v2 key_id        : first 32 bytes of "
        "SHA-384(\"RWSRT-PEERAUTH-V2-KEYID\\0\" || suite || LP16(pk_T) || "
        "LP16(ek_PQ))\n"
        "\n"
        "Notes:\n"
        "  - --key-out restricts private key files to the current user "
        "(mode 0600 on\n"
        "    POSIX, protected owner-only DACL on Windows), refuses symbolic "
        "links or\n"
        "    reparse points, and omits private_key from stdout.\n"
        "  - Existing output files are never overwritten unless --force "
        "is supplied.\n"
        "  - Public and private keys require distinct files even with "
        "--force.\n";
    write_all_stdout(text);
}

[[nodiscard]] KeySuite parse_suite(std::string_view value)
{
    if (value == "p256") {
        return KeySuite::p256;
    }
    if (value == "x25519-mlkem768" || value == "0x0002") {
        return KeySuite::x25519_mlkem768;
    }
    if (value == "p384-mlkem1024" || value == "0x0003") {
        return KeySuite::p384_mlkem1024;
    }
    throw std::runtime_error(
        "--suite must be p256, x25519-mlkem768, or p384-mlkem1024");
}

void assign_suite_once(std::optional<KeySuite>& slot, const char* value)
{
    if (slot.has_value()) {
        throw std::runtime_error("duplicate option: --suite");
    }
    const std::string_view text {value};
    if (text.empty()) {
        throw std::runtime_error("option requires a non-empty value: --suite");
    }
    slot = parse_suite(text);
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

void assign_once(
    std::optional<std::string>& slot, const char* option, const char* value)
{
    if (slot.has_value()) {
        throw std::runtime_error(std::string {"duplicate option: "} + option);
    }
    const std::string_view text {value};
    if (text.empty()) {
        throw std::runtime_error(
            std::string {"option requires a non-empty value: "} + option);
    }
    slot = std::string {text};
}

void set_flag_once(bool& slot, const char* option)
{
    if (slot) {
        throw std::runtime_error(std::string {"duplicate option: "} + option);
    }
    slot = true;
}

void assign_format_once(std::optional<FileFormat>& slot, const char* value)
{
    if (slot.has_value()) {
        throw std::runtime_error("duplicate option: --format");
    }
    const std::string_view text {value};
    if (text.empty()) {
        throw std::runtime_error("option requires a non-empty value: --format");
    }
    slot = parse_format(text);
}

int cmd_generate(int argc, char** argv, CryptoProvider& provider)
{
    std::optional<KeySuite> suite_opt;
    std::optional<std::string> key_out_opt;
    std::optional<std::string> pub_out_opt;
    std::optional<FileFormat> format_opt;
    bool json_output = false;
    bool force = false;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            set_flag_once(json_output, "--json");
        } else if (arg == "--force") {
            set_flag_once(force, "--force");
        } else if (arg == "--suite" && i + 1 < argc) {
            assign_suite_once(suite_opt, argv[++i]);
        } else if (arg == "--key-out" && i + 1 < argc) {
            assign_once(key_out_opt, "--key-out", argv[++i]);
        } else if (arg == "--pub-out" && i + 1 < argc) {
            assign_once(pub_out_opt, "--pub-out", argv[++i]);
        } else if (arg == "--format" && i + 1 < argc) {
            assign_format_once(format_opt, argv[++i]);
        } else {
            throw std::runtime_error(
                "unknown or incomplete option: " + std::string {arg});
        }
    }
    const KeySuite suite = suite_opt.value_or(KeySuite::p256);
    const FileFormat format = format_opt.value_or(FileFormat::raw);
    const std::string key_out = key_out_opt.value_or(std::string {});
    const std::string pub_out = pub_out_opt.value_or(std::string {});
    require_distinct_paths(key_out, pub_out);

    // Track pre-existing targets before staging so we never overwrite a file
    // created by our own first publish (including case aliases on
    // case-insensitive volumes) and can roll back a newly created public file
    // if private-key publication fails.
    const bool key_existed =
        key_out_opt.has_value() && path_exists_no_follow(key_out);
    const bool pub_existed =
        pub_out_opt.has_value() && path_exists_no_follow(pub_out);
    const bool replace_key = force && key_existed;
    const bool replace_public = force && pub_existed;

    const auto publish_pair = [&](std::span<const std::byte> priv_bytes,
                                  std::span<const std::byte> pub_bytes) {
#if !defined(_WIN32)
        ScopedSignalBlock signal_guard;
#endif
        std::optional<StagedOutputFile> staged_key;
        std::optional<StagedOutputFile> staged_pub;
        if (key_out_opt.has_value()) {
            staged_key = stage_key_material(
                key_out, priv_bytes, format, true, replace_key, provider);
        }
        if (pub_out_opt.has_value()) {
            staged_pub = stage_key_material(
                pub_out, pub_bytes, format, false, replace_public, provider);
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
            if (pub_published && !key_existed && !pub_existed
                && key_out_opt.has_value() && pub_out_opt.has_value()) {
                std::error_code ec;
                const auto key_fs = path_from_utf8(key_out);
                const auto pub_fs = path_from_utf8(pub_out);
                case_alias_collision = std::filesystem::exists(key_fs, ec)
                    && !ec && std::filesystem::exists(pub_fs, ec) && !ec
                    && std::filesystem::equivalent(key_fs, pub_fs, ec) && !ec;
            }
            if (pub_published) {
                if (previous_pub) {
                    previous_pub->restore_public_output();
                } else if (!staged_pub->remove_published()) {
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
    };

    if (suite != KeySuite::p256) {
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
        throw std::runtime_error(
            "PEERAUTH v2 suites require a build with "
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH_V2=ON");
#else
        const V2SuiteSpec spec = v2_suite_spec(suite);
        std::vector<std::byte> priv_bytes(spec.total_priv_size());
        ScopedBytesErase erase_priv {priv_bytes};
        std::vector<std::byte> pub_bytes;
        std::array<std::byte, 32> key_id {};
        bool generated = false;
        for (int attempt = 0; attempt < 64; ++attempt) {
            if (provider.random_bytes(priv_bytes) != Error::none) {
                throw std::runtime_error("cryptographic RNG failure");
            }
            try {
                derive_v2_public_from_private(
                    provider, spec, priv_bytes, pub_bytes, key_id);
                generated = true;
                break;
            } catch (const std::runtime_error& err) {
                if (std::string_view {err.what()}.find("unsupported")
                    != std::string_view::npos) {
                    throw;
                }
            }
        }
        if (!generated) {
            throw std::runtime_error(
                "failed to generate valid PEERAUTH v2 key pair");
        }
        publish_pair(priv_bytes, pub_bytes);
        const std::optional<std::span<const std::byte>> stdout_private =
            key_out_opt.has_value()
            ? std::nullopt
            : std::optional<std::span<const std::byte>> {priv_bytes};
        print_v2_output(json_output, spec, stdout_private, pub_bytes, key_id);
        return 0;
#endif
    }

#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    throw std::runtime_error("P-256 suite requires a build with "
                             "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON");
#else
    std::array<std::byte, 32> scalar {};
    ScopedBytesErase erase_scalar {scalar};
    std::unique_ptr<P256Key> key;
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

    publish_pair(scalar, public_key);

    const std::optional<std::span<const std::byte, 32>> stdout_private =
        key_out_opt.has_value()
        ? std::nullopt
        : std::optional<std::span<const std::byte, 32>> {scalar};
    print_output(json_output, stdout_private, public_key, key_id);
    return 0;
#endif
}

int cmd_derive(int argc, char** argv, CryptoProvider& provider)
{
    std::optional<KeySuite> suite_opt;
    std::optional<std::string> key_file_opt;
    std::optional<std::string> key_env_opt;
    std::optional<std::string> pub_out_opt;
    std::optional<FileFormat> format_opt;
    bool json_output = false;
    bool force = false;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            set_flag_once(json_output, "--json");
        } else if (arg == "--force") {
            set_flag_once(force, "--force");
        } else if (arg == "--suite" && i + 1 < argc) {
            assign_suite_once(suite_opt, argv[++i]);
        } else if (arg == "--key-file" && i + 1 < argc) {
            assign_once(key_file_opt, "--key-file", argv[++i]);
        } else if (arg == "--key-env" && i + 1 < argc) {
            assign_once(key_env_opt, "--key-env", argv[++i]);
        } else if (arg == "--pub-out" && i + 1 < argc) {
            assign_once(pub_out_opt, "--pub-out", argv[++i]);
        } else if (arg == "--format" && i + 1 < argc) {
            assign_format_once(format_opt, argv[++i]);
        } else {
            throw std::runtime_error(
                "unknown or incomplete option: " + std::string {arg});
        }
    }
    if (key_file_opt.has_value() == key_env_opt.has_value()) {
        throw std::runtime_error(
            "derive requires exactly one of --key-file or --key-env");
    }
    const KeySuite suite = suite_opt.value_or(KeySuite::p256);
    const FileFormat format = format_opt.value_or(FileFormat::raw);
    const std::string key_file = key_file_opt.value_or(std::string {});
    const std::string key_env = key_env_opt.value_or(std::string {});
    const std::string pub_out = pub_out_opt.value_or(std::string {});
    require_distinct_paths(key_file, pub_out);

    if (suite != KeySuite::p256) {
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
        throw std::runtime_error(
            "PEERAUTH v2 suites require a build with "
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH_V2=ON");
#else
        const V2SuiteSpec spec = v2_suite_spec(suite);
        std::vector<std::byte> priv_bytes(spec.total_priv_size());
        ScopedBytesErase erase_priv {priv_bytes};
        if (key_file_opt.has_value()) {
            std::array<std::byte, 513> raw_storage {};
            ScopedBytesErase erase_raw {raw_storage};
            const std::size_t raw_size =
                read_bounded_file(key_file, raw_storage, 512U, "private key");
            decode_raw_or_hex_bytes(
                std::span<const std::byte> {raw_storage.data(), raw_size},
                priv_bytes, "private key");
        } else {
            std::string env_value;
            ScopedStringErase erase_env {env_value};
            if (!read_env_into(key_env, env_value)) {
                throw std::runtime_error(
                    "private key environment variable is not set: " + key_env);
            }
            if (!decode_exact_hex(env_value, priv_bytes)) {
                throw std::runtime_error(
                    "invalid private key hex in environment variable: "
                    + key_env);
            }
        }
        std::vector<std::byte> pub_bytes;
        std::array<std::byte, 32> key_id {};
        derive_v2_public_from_private(
            provider, spec, priv_bytes, pub_bytes, key_id);
        if (pub_out_opt.has_value()) {
#if !defined(_WIN32)
            ScopedSignalBlock signal_guard;
#endif
            StagedOutputFile staged_pub = stage_key_material(
                pub_out, pub_bytes, format, false, force, provider);
            staged_pub.publish();
        }
        print_v2_output(json_output, spec, std::nullopt, pub_bytes, key_id);
        return 0;
#endif
    }

#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    throw std::runtime_error("P-256 suite requires a build with "
                             "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON");
#else
    std::array<std::byte, 32> scalar {};
    ScopedBytesErase erase_scalar {scalar};
    if (key_file_opt.has_value()) {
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

    if (pub_out_opt.has_value()) {
#if !defined(_WIN32)
        ScopedSignalBlock signal_guard;
#endif
        StagedOutputFile staged_pub = stage_key_material(
            pub_out, public_key, format, false, force, provider);
        staged_pub.publish();
    }
    print_output(json_output, std::nullopt, public_key, key_id);
    return 0;
#endif
}

int cmd_key_id(int argc, char** argv, CryptoProvider& provider)
{
    std::optional<KeySuite> suite_opt;
    std::optional<std::string> pub_file_opt;
    std::optional<std::string> pub_hex_opt;
    bool json_output = false;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            set_flag_once(json_output, "--json");
        } else if (arg == "--suite" && i + 1 < argc) {
            assign_suite_once(suite_opt, argv[++i]);
        } else if (arg == "--pub-file" && i + 1 < argc) {
            assign_once(pub_file_opt, "--pub-file", argv[++i]);
        } else if (arg == "--pub-hex" && i + 1 < argc) {
            assign_once(pub_hex_opt, "--pub-hex", argv[++i]);
        } else {
            throw std::runtime_error(
                "unknown or incomplete option: " + std::string {arg});
        }
    }
    if (pub_file_opt.has_value() == pub_hex_opt.has_value()) {
        throw std::runtime_error(
            "key-id requires exactly one of --pub-file or --pub-hex");
    }
    const KeySuite suite = suite_opt.value_or(KeySuite::p256);

    if (suite != KeySuite::p256) {
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH_V2
        throw std::runtime_error(
            "PEERAUTH v2 suites require a build with "
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH_V2=ON");
#else
        const V2SuiteSpec spec = v2_suite_spec(suite);
        std::vector<std::byte> pub_bytes(spec.total_pub_size());
        if (pub_file_opt.has_value()) {
            std::vector<std::byte> raw_storage(4097U);
            const std::size_t raw_size = read_bounded_file(
                *pub_file_opt, raw_storage, 4096U, "public key");
            decode_raw_or_hex_bytes(
                std::span<const std::byte> {raw_storage.data(), raw_size},
                pub_bytes, "public key");
        } else if (!decode_exact_hex(*pub_hex_opt, pub_bytes)) {
            throw std::runtime_error("invalid public key hex (expected "
                + std::to_string(spec.total_pub_size() * 2U)
                + " hex characters)");
        }
        std::array<std::byte, 32> key_id {};
        const auto pk_t = std::span<const std::byte> {pub_bytes}.first(
            spec.classical_pub_size);
        const auto ek_pq = std::span<const std::byte> {pub_bytes}.subspan(
            spec.classical_pub_size);
        compute_v2_key_id(provider, spec, pk_t, ek_pq, key_id);
        print_v2_output(json_output, spec, std::nullopt, pub_bytes, key_id);
        return 0;
#endif
    }

#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    throw std::runtime_error("P-256 suite requires a build with "
                             "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON");
#else
    std::array<std::byte, 64> public_key {};
    if (pub_file_opt.has_value()) {
        std::array<std::byte, 513> raw_storage {};
        const std::size_t raw_size =
            read_bounded_file(*pub_file_opt, raw_storage, 512U, "public key");
        decode_raw_or_hex_bytes(
            std::span<const std::byte> {raw_storage.data(), raw_size},
            public_key, "public key");
    } else if (!decode_exact_hex(*pub_hex_opt, public_key)) {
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
#endif
}

int run_main(int argc, char** argv)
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
    throw std::runtime_error("unknown subcommand: " + std::string {subcommand});
}

} // namespace

int main(int argc, char** argv)
{
#if !defined(_WIN32)
    (void)::signal(SIGPIPE, SIG_IGN);
#endif
    try {
#if defined(_WIN32)
        (void)argc;
        (void)argv;
        int wide_argc = 0;
        LPWSTR* wide_argv = CommandLineToArgvW(GetCommandLineW(), &wide_argc);
        if (wide_argv == nullptr || wide_argc <= 0) {
            throw std::runtime_error("failed reading UTF-16 command line");
        }
        struct ScopedLocalFree {
            LPWSTR* ptr = nullptr;
            ~ScopedLocalFree()
            {
                if (ptr != nullptr) {
                    LocalFree(ptr);
                }
            }
        } free_guard {wide_argv};
        std::vector<std::string> owned_args;
        owned_args.reserve(static_cast<std::size_t>(wide_argc));
        for (int i = 0; i < wide_argc; ++i) {
            owned_args.push_back(wide_to_utf8(wide_argv[i]));
        }
        std::vector<char*> utf8_argv;
        utf8_argv.reserve(owned_args.size());
        for (auto& arg : owned_args) {
            utf8_argv.push_back(arg.data());
        }
        return run_main(wide_argc, utf8_argv.data());
#else
        return run_main(argc, argv);
#endif
    } catch (const std::exception& error) {
        std::cerr << "ERROR " << error.what() << '\n';
        return 1;
    }
}
