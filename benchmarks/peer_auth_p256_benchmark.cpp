// SPDX-License-Identifier: MIT
#include "compat/listener_admission_budget.hpp"
#include "peer_authentication.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <span>
#include <string_view>

namespace {

using Clock = std::chrono::steady_clock;
using robotweax::srt::CryptoProvider;
using robotweax::srt::Error;
using robotweax::srt::P256Key;
using robotweax::srt::compat::ListenerAdmissionBudget;
namespace pa = robotweax::srt::peer_authentication;

[[nodiscard]] const char* backend_name() noexcept
{
#if defined(ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND)
#if ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 1
    return "openssl";
#elif ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 2
    return "mbedtls";
#elif ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 3
    return "bcrypt";
#else
    return "unknown";
#endif
#else
    return "default";
#endif
}

template <typename Fn>
[[nodiscard]] bool measure_us(
    std::size_t iterations, double& mean_us, Fn&& fn) noexcept
{
    for (std::size_t i = 0; i < 10U; ++i) {
        if (!fn()) {
            return false;
        }
    }
    const auto started = Clock::now();
    for (std::size_t i = 0; i < iterations; ++i) {
        if (!fn()) {
            return false;
        }
    }
    const auto elapsed = Clock::now() - started;
    const double total_us =
        std::chrono::duration<double, std::micro>(elapsed).count();
    mean_us = total_us / static_cast<double>(iterations);
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    std::size_t iterations = 500U;
    bool json_output = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            json_output = true;
        } else if (arg == "--iterations" && i + 1 < argc) {
            const long parsed = std::strtol(argv[++i], nullptr, 10);
            if (parsed < 10L || parsed > 1'000'000L) {
                std::cerr
                    << "invalid --iterations value (expected 10..1000000)\n";
                return 2;
            }
            iterations = static_cast<std::size_t>(parsed);
        } else {
            std::cerr << "usage: " << argv[0] << " [--iterations N] [--json]\n";
            return 2;
        }
    }

    CryptoProvider& provider = robotweax::srt::default_crypto_provider();

    std::unique_ptr<P256Key> listener_static;
    std::unique_ptr<P256Key> caller_static;
    std::unique_ptr<P256Key> caller_ephemeral;
    if (provider.generate_p256_key(listener_static) != Error::none
        || provider.generate_p256_key(caller_static) != Error::none
        || provider.generate_p256_key(caller_ephemeral) != Error::none) {
        std::cerr << "P-256 key generation unsupported on active backend ("
                  << backend_name() << ")\n";
        return 1;
    }

    std::array<std::byte, 64> caller_static_pub {};
    std::array<std::byte, 64> caller_ephemeral_pub {};
    if (caller_static->public_key(caller_static_pub) != Error::none
        || caller_ephemeral->public_key(caller_ephemeral_pub) != Error::none) {
        std::cerr << "failed to export P-256 public keys\n";
        return 1;
    }

    std::array<std::byte, 32> transcript {};
    transcript.fill(std::byte {0x5A});
    std::array<std::byte, 64> caller_sig {};
    if (caller_static->sign_sha256(transcript, caller_sig) != Error::none) {
        std::cerr << "failed to create baseline caller signature\n";
        return 1;
    }
    pa::canonicalize_signature(caller_sig);
    if (!pa::canonical_signature(caller_sig)
        || provider.verify_p256_sha256(
               caller_static_pub, transcript, caller_sig)
            != Error::none) {
        std::cerr << "baseline signature self-check failed\n";
        return 1;
    }

    std::uint64_t sink = 0;

    // 1. Ephemeral P-256 keygen + public-key export (listener M2 setup).
    double keygen_us = 0.0;
    if (!measure_us(iterations, keygen_us, [&]() noexcept {
            std::unique_ptr<P256Key> ephemeral;
            std::array<std::byte, 64> pub {};
            if (provider.generate_p256_key(ephemeral) != Error::none
                || ephemeral->public_key(pub) != Error::none) {
                return false;
            }
            sink += std::to_integer<std::uint8_t>(pub[0]);
            return true;
        })) {
        std::cerr << "keygen benchmark failed\n";
        return 1;
    }

    // 2. P-256 ECDH agreement + peer point validation.
    std::unique_ptr<P256Key> listener_ephemeral;
    if (provider.generate_p256_key(listener_ephemeral) != Error::none) {
        std::cerr << "failed to create listener ephemeral key\n";
        return 1;
    }
    double ecdh_us = 0.0;
    if (!measure_us(iterations, ecdh_us, [&]() noexcept {
            std::array<std::byte, 32> secret {};
            if (listener_ephemeral->agree(caller_ephemeral_pub, secret)
                != Error::none) {
                return false;
            }
            sink += std::to_integer<std::uint8_t>(secret[0]);
            return true;
        })) {
        std::cerr << "ecdh benchmark failed\n";
        return 1;
    }

    // 3. P-256 ECDSA sign + low-S canonicalization (listener M2 proof).
    double sign_us = 0.0;
    if (!measure_us(iterations, sign_us, [&]() noexcept {
            std::array<std::byte, 64> sig {};
            if (listener_static->sign_sha256(transcript, sig) != Error::none) {
                return false;
            }
            pa::canonicalize_signature(sig);
            sink += std::to_integer<std::uint8_t>(sig[0]);
            return true;
        })) {
        std::cerr << "sign benchmark failed\n";
        return 1;
    }

    // 4. P-256 ECDSA verify + low-S check (listener M3 verification).
    double verify_us = 0.0;
    if (!measure_us(iterations, verify_us, [&]() noexcept {
            if (!pa::canonical_signature(caller_sig)
                || provider.verify_p256_sha256(
                       caller_static_pub, transcript, caller_sig)
                    != Error::none) {
                return false;
            }
            ++sink;
            return true;
        })) {
        std::cerr << "verify benchmark failed\n";
        return 1;
    }

    // 5. Stage 2 hybrid-PSK PBKDF2-HMAC-SHA1 (4096 iterations, post-M3 only).
    constexpr std::string_view passphrase = "benchmark-admission-passphrase";
    std::array<std::byte, robotweax::srt::pbkdf2_salt_size> pbkdf_salt {};
    pbkdf_salt.fill(std::byte {0xA5});
    double pbkdf2_us = 0.0;
    if (!measure_us(iterations, pbkdf2_us, [&]() noexcept {
            std::array<std::byte, 32> kek {};
            if (provider.pbkdf2_hmac_sha1(std::as_bytes(std::span {passphrase}),
                    pbkdf_salt, robotweax::srt::srt_pbkdf2_iterations, kek)
                != Error::none) {
                return false;
            }
            sink += std::to_integer<std::uint8_t>(kek[0]);
            return true;
        })) {
        std::cerr << "pbkdf2 benchmark failed\n";
        return 1;
    }

    const double m1_m2_us = keygen_us + ecdh_us + sign_us;
    const double full_p256_us = m1_m2_us + verify_us;
    const double full_hybrid_us = full_p256_us + pbkdf2_us;
    const double global_rate =
        static_cast<double>(ListenerAdmissionBudget::global_per_second);
    const double source_rate =
        static_cast<double>(ListenerAdmissionBudget::source_per_second);
    const double global_p256_cpu_pct = (full_p256_us * global_rate) / 10'000.0;
    const double source_p256_cpu_pct = (full_p256_us * source_rate) / 10'000.0;
    const double global_unauth_cpu_pct = (m1_m2_us * global_rate) / 10'000.0;

    std::cout << std::fixed << std::setprecision(2);
    if (json_output) {
        std::cout << "{\n"
                  << "  \"backend\": \"" << backend_name() << "\",\n"
                  << "  \"iterations\": " << iterations << ",\n"
                  << "  \"keygen_us\": " << keygen_us << ",\n"
                  << "  \"ecdh_us\": " << ecdh_us << ",\n"
                  << "  \"sign_us\": " << sign_us << ",\n"
                  << "  \"verify_us\": " << verify_us << ",\n"
                  << "  \"pbkdf2_4096_us\": " << pbkdf2_us << ",\n"
                  << "  \"listener_m1_m2_us\": " << m1_m2_us << ",\n"
                  << "  \"listener_full_p256_us\": " << full_p256_us << ",\n"
                  << "  \"listener_full_hybrid_us\": " << full_hybrid_us
                  << ",\n"
                  << "  \"budget_global_per_sec\": "
                  << ListenerAdmissionBudget::global_per_second << ",\n"
                  << "  \"budget_source_per_sec\": "
                  << ListenerAdmissionBudget::source_per_second << ",\n"
                  << "  \"budget_global_burst\": "
                  << ListenerAdmissionBudget::global_burst << ",\n"
                  << "  \"budget_source_burst\": "
                  << ListenerAdmissionBudget::source_burst << ",\n"
                  << "  \"global_full_p256_single_core_pct\": "
                  << global_p256_cpu_pct << ",\n"
                  << "  \"source_full_p256_single_core_pct\": "
                  << source_p256_cpu_pct << ",\n"
                  << "  \"global_unauth_m1_m2_single_core_pct\": "
                  << global_unauth_cpu_pct << ",\n"
                  << "  \"sink\": " << sink << "\n"
                  << "}\n";
    } else {
        std::cout << "PEERAUTH P-256 admission CPU benchmark\n"
                  << "  backend=" << backend_name()
                  << " iterations=" << iterations << "\n"
                  << "  keygen       : " << keygen_us << " us/op\n"
                  << "  ecdh         : " << ecdh_us << " us/op\n"
                  << "  sign (low-S) : " << sign_us << " us/op\n"
                  << "  verify       : " << verify_us << " us/op\n"
                  << "  pbkdf2(4096) : " << pbkdf2_us << " us/op\n"
                  << "  listener M1->M2 (unauth M3) : " << m1_m2_us
                  << " us/handshake (" << (1'000'000.0 / m1_m2_us)
                  << " hs/s/core)\n"
                  << "  listener full P-256         : " << full_p256_us
                  << " us/handshake (" << (1'000'000.0 / full_p256_us)
                  << " hs/s/core)\n"
                  << "  listener full hybrid (+KDF) : " << full_hybrid_us
                  << " us/handshake (" << (1'000'000.0 / full_hybrid_us)
                  << " hs/s/core)\n"
                  << "  ListenerAdmissionBudget (global="
                  << ListenerAdmissionBudget::global_per_second
                  << "/s burst=" << ListenerAdmissionBudget::global_burst
                  << ", source=" << ListenerAdmissionBudget::source_per_second
                  << "/s burst=" << ListenerAdmissionBudget::source_burst
                  << "):\n"
                  << "    global full P-256 CPU : " << global_p256_cpu_pct
                  << "% of 1 core\n"
                  << "    source full P-256 CPU : " << source_p256_cpu_pct
                  << "% of 1 core\n"
                  << "    global unauth M2 CPU  : " << global_unauth_cpu_pct
                  << "% of 1 core (sink=" << sink << ")\n";
    }
    return 0;
}
