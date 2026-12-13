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
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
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

[[nodiscard]] std::string to_hex(std::span<const std::byte> bytes)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.resize(bytes.size() * 2U);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto value = std::to_integer<unsigned int>(bytes[i]);
        out[i * 2U] = digits[(value >> 4U) & 0x0fU];
        out[i * 2U + 1U] = digits[value & 0x0fU];
    }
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

[[nodiscard]] std::optional<std::string> read_env(const std::string& name)
{
#if defined(_WIN32)
    char* raw = nullptr;
    std::size_t length = 0U;
    if (_dupenv_s(&raw, &length, name.c_str()) != 0 || raw == nullptr) {
        return std::nullopt;
    }
    std::string value {raw};
    erase_bytes(std::as_writable_bytes(std::span<char> {raw, value.size()}));
    std::free(raw);
    return value;
#else
    const char* raw = std::getenv(name.c_str());
    if (raw == nullptr) {
        return std::nullopt;
    }
    return std::string {raw};
#endif
}

[[nodiscard]] std::vector<std::byte> read_bounded_file(
    const std::string& path, std::size_t max_bytes, const char* label)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error(
            std::string {"cannot open "} + label + " file: " + path);
    }
    std::vector<std::byte> data;
    std::array<char, 512> chunk {};
    while (input.good()) {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const auto got = static_cast<std::size_t>(input.gcount());
        if (data.size() + got > max_bytes) {
            erase_bytes(data);
            throw std::runtime_error(
                std::string {label} + " file exceeds maximum expected size");
        }
        const auto raw =
            std::as_bytes(std::span<const char> {chunk.data(), got});
        data.insert(data.end(), raw.begin(), raw.end());
    }
    if (input.bad()) {
        erase_bytes(data);
        throw std::runtime_error(
            std::string {"failed reading "} + label + " file: " + path);
    }
    return data;
}

void write_file_atomic_mode(const std::string& path,
    std::span<const std::byte> data, bool secret, bool force)
{
#if defined(_WIN32)
    const DWORD disposition = force ? CREATE_ALWAYS : CREATE_NEW;
    const HANDLE handle = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr,
        disposition, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_EXISTS) {
            throw std::runtime_error(
                "refusing to overwrite existing file without --force: " + path);
        }
        throw std::runtime_error("cannot create output file: " + path);
    }
    std::size_t offset = 0U;
    while (offset < data.size()) {
        DWORD written = 0U;
        const auto chunk = static_cast<DWORD>(data.size() - offset);
        if (WriteFile(handle, data.data() + offset, chunk, &written, nullptr)
            == 0) {
            CloseHandle(handle);
            throw std::runtime_error("failed writing output file: " + path);
        }
        offset += static_cast<std::size_t>(written);
    }
    (void)secret;
    if (CloseHandle(handle) == 0) {
        throw std::runtime_error("failed closing output file: " + path);
    }
#else
    const int flags = O_WRONLY | O_CREAT | (force ? O_TRUNC : O_EXCL);
    const mode_t mode =
        secret ? (S_IRUSR | S_IWUSR) : (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    const int fd = ::open(path.c_str(), flags, mode);
    if (fd < 0) {
        if (errno == EEXIST) {
            throw std::runtime_error(
                "refusing to overwrite existing file without --force: " + path);
        }
        throw std::runtime_error("cannot create output file: " + path);
    }
    if (secret && ::fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        ::close(fd);
        throw std::runtime_error(
            "cannot restrict permissions on private key file: " + path);
    }
    std::size_t offset = 0U;
    while (offset < data.size()) {
        const ssize_t written =
            ::write(fd, data.data() + offset, data.size() - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            throw std::runtime_error("failed writing output file: " + path);
        }
        offset += static_cast<std::size_t>(written);
    }
    if (::close(fd) != 0) {
        throw std::runtime_error("failed closing output file: " + path);
    }
#endif
}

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

void write_key_material(const std::string& path,
    std::span<const std::byte> bytes, FileFormat format, bool secret,
    bool force)
{
    if (format == FileFormat::raw) {
        write_file_atomic_mode(path, bytes, secret, force);
        return;
    }
    std::string encoded = to_hex(bytes);
    ScopedStringErase erase_guard {encoded};
    encoded.push_back('\n');
    write_file_atomic_mode(path,
        std::as_bytes(std::span<const char> {encoded.data(), encoded.size()}),
        secret, force);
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
    std::string priv_hex;
    ScopedStringErase erase_priv {priv_hex};
    if (private_key.has_value()) {
        priv_hex = to_hex(*private_key);
    }
    if (json_output) {
        std::cout << "{\n";
        if (private_key.has_value()) {
            std::cout << "  \"private_key\": \"" << priv_hex << "\",\n";
        }
        std::cout << "  \"public_key\": \"" << pub_hex << "\",\n"
                  << "  \"key_id\": \"" << id_hex << "\"\n"
                  << "}\n";
    } else {
        if (private_key.has_value()) {
            std::cout << "private_key=" << priv_hex << '\n';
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
        << "  - --key-out creates mode 0600 files on POSIX and omits "
           "private_key from stdout.\n"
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
    // Never truncate a file created by our own first write, including
    // case aliases on a case-insensitive volume.
    const bool replace_public =
        force && !pub_out.empty() && std::filesystem::exists(pub_out);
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

    if (!key_out.empty()) {
        write_key_material(key_out, scalar, format, true, force);
    }
    if (!pub_out.empty()) {
        write_key_material(pub_out, public_key, format, false, replace_public);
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
        std::vector<std::byte> raw =
            read_bounded_file(key_file, 256U, "private key");
        ScopedBytesErase erase_raw {raw};
        decode_raw_or_hex_bytes(raw, scalar, "private key");
    } else {
        auto env_value = read_env(key_env);
        if (!env_value) {
            throw std::runtime_error(
                "private key environment variable is not set: " + key_env);
        }
        ScopedStringErase erase_env {*env_value};
        if (!decode_exact_hex(*env_value, scalar)) {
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
        write_key_material(pub_out, public_key, format, false, force);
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
        const std::vector<std::byte> raw =
            read_bounded_file(pub_file, 512U, "public key");
        decode_raw_or_hex_bytes(raw, public_key, "public key");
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
