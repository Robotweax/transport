// SPDX-License-Identifier: MIT
#include <srt/srt.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string_view>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

int t07_bridge(int argc, char** argv);

namespace {

std::filesystem::path loaded_library()
{
#ifdef _WIN32
    HMODULE module = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&srt_getversion), &module)) {
        wchar_t path[32768] {};
        const auto n = GetModuleFileNameW(module, path, 32768);
        if (n > 0 && n < 32768) {
            return path;
        }
    }
#else
    Dl_info info {};
    if (dladdr(dlsym(RTLD_DEFAULT, "srt_getversion"), &info)
        && info.dli_fname) {
        return info.dli_fname;
    }
#endif
    return {};
}

bool check_suite(SRTSOCKET socket, int suite, bool available)
{
    constexpr auto option = SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE;
    int value = -1;
    int size = sizeof(value);
    const int initial = srt_getsockflag(socket, option, &value, &size);
    if (!available) {
        return initial == SRT_ERROR && srt_getlasterror(nullptr) == SRT_EINVOP
            && srt_setsockflag(socket, option, &suite, sizeof(suite))
            == SRT_ERROR
            && srt_getlasterror(nullptr) == SRT_EINVOP
            && srt_getsockstate(socket) == SRTS_INIT;
    }
    return initial == 0 && value == ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF
        && srt_setsockflag(socket, option, &suite, sizeof(suite)) == 0
        && srt_getsockflag(socket, option, &value, &size) == 0
        && value == suite;
}

} // namespace

int main(int argc, char** argv)
{
    const char* expected = std::getenv("T07_LIBRARY");
    std::error_code ec;
    if (!expected
        || !std::filesystem::equivalent(loaded_library(), expected, ec)) {
        std::cerr << "Unexpected Transport runtime\n";
        return 2;
    }
    if (argc != 3 || std::string_view(argv[1]) != "--probe") {
        return t07_bridge(argc, argv);
    }
    const bool available = std::string_view(argv[2]) == "ON";
    if (srt_startup() != 0) {
        return 3;
    }
    bool ok = true;
    for (int suite : {ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384,
             ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_P384_MLKEM1024_SHA384}) {
        const auto socket = srt_create_socket();
        if (socket == SRT_INVALID_SOCK
            || !check_suite(socket, suite, available)) {
            ok = false;
        }
        if (socket != SRT_INVALID_SOCK) {
            srt_close(socket);
        }
    }
    srt_cleanup();
#ifdef ROBOTWEAX_SRT_PQC
    std::cout << "ON";
#else
    std::cout << "OFF";
#endif
    // Query the loaded provider, without linking the probe against libcrypto.
    using Version = const char* (*)(int);
#ifdef _WIN32
    auto crypto = GetModuleHandleW(L"libcrypto-3-x64.dll");
    if (!crypto) {
        crypto = GetModuleHandleW(L"libcrypto-3.dll");
    }
    const auto version = crypto
        ? reinterpret_cast<Version>(GetProcAddress(crypto, "OpenSSL_version"))
        : nullptr;
#else
    const auto version =
        reinterpret_cast<Version>(dlsym(RTLD_DEFAULT, "OpenSSL_version"));
#endif
    if (version) {
        std::cout << ' ' << version(0);
    }
    std::cout << '\n';
    return ok ? 0 : 4;
}
