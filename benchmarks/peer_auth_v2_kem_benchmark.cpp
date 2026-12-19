// SPDX-License-Identifier: MIT
#include "compat/listener_admission_budget.hpp"
#include "peer_authentication_v2.hpp"
#include "peer_authentication_v2_handshake.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string_view>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using robotweax::srt::CryptoProvider;
using robotweax::srt::Error;
using robotweax::srt::compat::ListenerAdmissionBudget;
namespace pa2 = robotweax::srt::peer_authentication_v2;

[[nodiscard]] const char* backend_name() noexcept
{
#if defined(ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND)
#if ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 1
    return "openssl";
#elif ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 2
    return "bcrypt";
#elif ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND == 3
    return "mbedtls";
#else
    return "unknown";
#endif
#else
    return "default";
#endif
}

struct SuiteMetrics {
    const char* name = "";
    std::uint16_t suite_id = 0U;
    double caller_m1_us = 0.0;
    double listener_m1_m2_us = 0.0;
    double caller_m2_m3_us = 0.0;
    double listener_m3_us = 0.0;
    double caller_km_us = 0.0;
    double listener_km_us = 0.0;
    double listener_full_us = 0.0;
    double caller_full_us = 0.0;
    double global_full_cpu_pct = 0.0;
    double source_full_cpu_pct = 0.0;
    double global_unauth_m1_m2_cpu_pct = 0.0;
    std::uint64_t sink = 0U;
};

[[nodiscard]] bool measure_suite(CryptoProvider& provider, pa2::SuiteId suite,
    const char* name, std::size_t iterations, SuiteMetrics& out)
{
    std::shared_ptr<const pa2::PeerCredentialsV2> caller_creds;
    std::shared_ptr<const pa2::PeerCredentialsV2> listener_creds;
    if (pa2::MemoryPeerCredentialsV2::generate(provider, suite, caller_creds)
            != Error::none
        || pa2::MemoryPeerCredentialsV2::generate(
               provider, suite, listener_creds)
            != Error::none) {
        std::cerr << "failed to generate PEERAUTH v2 credentials for " << name
                  << " on backend " << backend_name() << "\n";
        return false;
    }

    pa2::TrustedPinV2 caller_pin {};
    pa2::TrustedPinV2 listener_pin {};
    if (pa2::TrustedPinV2::create(provider, suite,
            caller_creds->static_public_key_t(),
            caller_creds->static_encapsulation_key_pq(), caller_pin)
            != Error::none
        || pa2::TrustedPinV2::create(provider, suite,
               listener_creds->static_public_key_t(),
               listener_creds->static_encapsulation_key_pq(), listener_pin)
            != Error::none) {
        std::cerr << "failed to construct trusted pins for " << name << "\n";
        return false;
    }

    pa2::HandshakeV2Config caller_cfg {};
    caller_cfg.is_caller = true;
    caller_cfg.suite_id = suite;
    caller_cfg.local_credentials = caller_creds;
    caller_cfg.trusted_pins = {listener_pin};
    caller_cfg.local_socket_id = 0x10000001U;
    caller_cfg.listener_discovery_socket_id = 0x20000001U;
    caller_cfg.initial_seq_31 = 1000U;
    caller_cfg.syn_cookie = 0x13572468U;

    pa2::HandshakeV2Config listener_cfg {};
    listener_cfg.is_caller = false;
    listener_cfg.suite_id = suite;
    listener_cfg.local_credentials = listener_creds;
    listener_cfg.trusted_pins = {caller_pin};
    listener_cfg.local_socket_id = 0x20000001U;
    listener_cfg.listener_discovery_socket_id = 0x20000001U;
    listener_cfg.initial_seq_31 = 2000U;
    listener_cfg.syn_cookie = 0x13572468U;

    constexpr std::size_t warmup = 5U;
    double sum_caller_m1_us = 0.0;
    double sum_listener_m1_m2_us = 0.0;
    double sum_caller_m2_m3_us = 0.0;
    double sum_listener_m3_us = 0.0;
    double sum_caller_km_us = 0.0;
    double sum_listener_km_us = 0.0;
    std::uint64_t sink = 0U;

    for (std::size_t iter = 0; iter < warmup + iterations; ++iter) {
        pa2::PeerAuthenticationV2Handshake caller(provider);
        pa2::PeerAuthenticationV2Handshake listener(provider);
        if (caller.configure(caller_cfg) != Error::none
            || listener.configure(listener_cfg) != Error::none) {
            std::cerr << "handshake configure failed for " << name << "\n";
            return false;
        }

        const auto now = pa2::SteadyClock::now();
        const auto t0 = Clock::now();
        auto m1 = caller.start_caller(now);
        const auto t1 = Clock::now();
        if (m1.error != Error::none || m1.outgoing.empty()) {
            std::cerr << "start_caller failed for " << name << "\n";
            return false;
        }

        const auto t2 = Clock::now();
        auto m2 = listener.start_listener(m1.outgoing[0], 0x20000002U, now);
        for (std::size_t s = 1; s < m1.outgoing.size(); ++s) {
            if (m2.error != Error::none) {
                std::cerr << "listener M1 slice ingestion failed for " << name
                          << "\n";
                return false;
            }
            m2 = listener.receive(m1.outgoing[s], now);
        }
        const auto t3 = Clock::now();
        if (m2.error != Error::none || m2.outgoing.empty()
            || listener.state()
                != pa2::PeerAuthenticationV2Handshake::State::proofs) {
            std::cerr << "listener M1->M2 failed for " << name << "\n";
            return false;
        }

        const auto t4 = Clock::now();
        pa2::PeerAuthenticationV2Handshake::Result m3 {};
        for (const auto& dgram : m2.outgoing) {
            m3 = caller.receive(dgram, now);
            if (m3.error != Error::none) {
                std::cerr << "caller M2 slice ingestion failed for " << name
                          << "\n";
                return false;
            }
        }
        const auto t5 = Clock::now();
        if (m3.outgoing.size() != 2U
            || caller.state()
                != pa2::PeerAuthenticationV2Handshake::State::keys) {
            std::cerr << "caller M2->M3 failed for " << name << "\n";
            return false;
        }

        // A full-duplex caller emits M3 followed by its initial KMREQ.
        // Keep both listener replies and charge each receive to its own role.
        const auto t6 = Clock::now();
        const auto listener_request = listener.receive(m3.outgoing[0], now);
        const auto t7 = Clock::now();
        const auto listener_response = listener.receive(m3.outgoing[1], now);
        const auto t8 = Clock::now();
        const auto single_reply = [](const auto& result) {
            return !result.failed && result.error == Error::none
                && result.outgoing.size() == 1U;
        };
        if (!single_reply(listener_request)
            || !single_reply(listener_response)) {
            std::cerr << "listener M3/KM exchange failed for " << name << "\n";
            return false;
        }

        const auto t9 = Clock::now();
        const auto caller_response =
            caller.receive(listener_request.outgoing.front(), now);
        const auto caller_done =
            caller.receive(listener_response.outgoing.front(), now);
        const auto t10 = Clock::now();
        if (!single_reply(caller_response) || caller_done.failed
            || caller_done.error != Error::none || !caller_done.outgoing.empty()
            || !caller.connected()) {
            std::cerr << "caller KM exchange failed for " << name << "\n";
            return false;
        }
        const auto t11 = Clock::now();
        const auto listener_done =
            listener.receive(caller_response.outgoing.front(), now);
        const auto t12 = Clock::now();
        if (listener_done.failed || listener_done.error != Error::none
            || !listener_done.outgoing.empty() || !listener.connected()) {
            std::cerr << "listener KM exchange failed for " << name << "\n";
            return false;
        }

        sink += m3.outgoing.front().size() + m3.outgoing[1].size()
            + listener_request.outgoing.front().size()
            + listener_response.outgoing.front().size()
            + caller_response.outgoing.front().size();
        if (iter >= warmup) {
            sum_caller_m1_us +=
                std::chrono::duration<double, std::micro>(t1 - t0).count();
            sum_listener_m1_m2_us +=
                std::chrono::duration<double, std::micro>(t3 - t2).count();
            sum_caller_m2_m3_us +=
                std::chrono::duration<double, std::micro>(t5 - t4).count();
            sum_listener_m3_us +=
                std::chrono::duration<double, std::micro>(t7 - t6).count();
            sum_caller_km_us +=
                std::chrono::duration<double, std::micro>(t10 - t9).count();
            sum_listener_km_us += std::chrono::duration<double, std::micro>(
                (t8 - t7) + (t12 - t11))
                                      .count();
        }
    }

    const double denom = static_cast<double>(iterations);
    out.name = name;
    out.suite_id = static_cast<std::uint16_t>(suite);
    out.caller_m1_us = sum_caller_m1_us / denom;
    out.listener_m1_m2_us = sum_listener_m1_m2_us / denom;
    out.caller_m2_m3_us = sum_caller_m2_m3_us / denom;
    out.listener_m3_us = sum_listener_m3_us / denom;
    out.caller_km_us = sum_caller_km_us / denom;
    out.listener_km_us = sum_listener_km_us / denom;
    out.listener_full_us =
        out.listener_m1_m2_us + out.listener_m3_us + out.listener_km_us;
    out.caller_full_us =
        out.caller_m1_us + out.caller_m2_m3_us + out.caller_km_us;
    const double global_rate =
        static_cast<double>(ListenerAdmissionBudget::global_per_second);
    const double source_rate =
        static_cast<double>(ListenerAdmissionBudget::source_per_second);
    out.global_full_cpu_pct = (out.listener_full_us * global_rate) / 10'000.0;
    out.source_full_cpu_pct = (out.listener_full_us * source_rate) / 10'000.0;
    out.global_unauth_m1_m2_cpu_pct =
        (out.listener_m1_m2_us * global_rate) / 10'000.0;
    out.sink = sink;
    return true;
}

void print_suite_json(const SuiteMetrics& m, bool trailing_comma)
{
    std::cout << "    \"" << m.name << "\": {\n"
              << "      \"suite_id\": " << m.suite_id << ",\n"
              << "      \"caller_m1_us\": " << m.caller_m1_us << ",\n"
              << "      \"listener_m1_m2_us\": " << m.listener_m1_m2_us << ",\n"
              << "      \"caller_m2_m3_us\": " << m.caller_m2_m3_us << ",\n"
              << "      \"listener_m3_us\": " << m.listener_m3_us << ",\n"
              << "      \"caller_km_us\": " << m.caller_km_us << ",\n"
              << "      \"listener_km_us\": " << m.listener_km_us << ",\n"
              << "      \"listener_full_handshake_us\": " << m.listener_full_us
              << ",\n"
              << "      \"caller_full_handshake_us\": " << m.caller_full_us
              << ",\n"
              << "      \"global_full_single_core_pct\": "
              << m.global_full_cpu_pct << ",\n"
              << "      \"source_full_single_core_pct\": "
              << m.source_full_cpu_pct << ",\n"
              << "      \"global_unauth_m1_m2_single_core_pct\": "
              << m.global_unauth_m1_m2_cpu_pct << ",\n"
              << "      \"sink\": " << m.sink << "\n"
              << "    }" << (trailing_comma ? "," : "") << "\n";
}

void print_suite_text(const SuiteMetrics& m)
{
    std::cout
        << "  suite=" << m.name << " (0x" << std::hex << std::setw(4)
        << std::setfill('0') << m.suite_id << std::dec << std::setfill(' ')
        << ")\n"
        << "    caller M1 build          : " << m.caller_m1_us << " us/hs\n"
        << "    listener M1->M2          : " << m.listener_m1_m2_us
        << " us/hs (" << (1'000'000.0 / m.listener_m1_m2_us) << " hs/s/core)\n"
        << "    caller M2->M3            : " << m.caller_m2_m3_us << " us/hs\n"
        << "    listener M3+KM0          : " << m.listener_m3_us << " us/hs\n"
        << "    caller KM processing     : " << m.caller_km_us << " us/hs\n"
        << "    listener KM processing   : " << m.listener_km_us << " us/hs\n"
        << "    listener full handshake  : " << m.listener_full_us << " us/hs ("
        << (1'000'000.0 / m.listener_full_us) << " hs/s/core)\n"
        << "    caller full handshake    : " << m.caller_full_us << " us/hs ("
        << (1'000'000.0 / m.caller_full_us) << " hs/s/core)\n"
        << "    global full CPU          : " << m.global_full_cpu_pct
        << "% of 1 core\n"
        << "    source full CPU          : " << m.source_full_cpu_pct
        << "% of 1 core\n"
        << "    global unauth M1->M2 CPU : " << m.global_unauth_m1_m2_cpu_pct
        << "% of 1 core (sink=" << m.sink << ")\n";
}

} // namespace

int main(int argc, char** argv)
{
    std::size_t iterations = 200U;
    bool json_output = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg {argv[i]};
        if (arg == "--json") {
            json_output = true;
        } else if (arg == "--iterations" && i + 1 < argc) {
            const long parsed = std::strtol(argv[++i], nullptr, 10);
            if (parsed < 10L || parsed > 100'000L) {
                std::cerr
                    << "invalid --iterations value (expected 10..100000)\n";
                return 2;
            }
            iterations = static_cast<std::size_t>(parsed);
        } else {
            std::cerr << "usage: " << argv[0] << " [--iterations N] [--json]\n";
            return 2;
        }
    }

    CryptoProvider& provider = robotweax::srt::default_crypto_provider();
    SuiteMetrics m_x25519 {};
    SuiteMetrics m_p384 {};
    if (!measure_suite(provider, pa2::SuiteId::x25519_mlkem768_sha384,
            "x25519_mlkem768_sha384", iterations, m_x25519)
        || !measure_suite(provider, pa2::SuiteId::p384_mlkem1024_sha384,
            "p384_mlkem1024_sha384", iterations, m_p384)) {
        return 1;
    }

    std::cout << std::fixed << std::setprecision(2);
    if (json_output) {
        std::cout << "{\n"
                  << "  \"backend\": \"" << backend_name() << "\",\n"
                  << "  \"iterations\": " << iterations << ",\n"
                  << "  \"budget_global_per_sec\": "
                  << ListenerAdmissionBudget::global_per_second << ",\n"
                  << "  \"budget_source_per_sec\": "
                  << ListenerAdmissionBudget::source_per_second << ",\n"
                  << "  \"budget_global_burst\": "
                  << ListenerAdmissionBudget::global_burst << ",\n"
                  << "  \"budget_source_burst\": "
                  << ListenerAdmissionBudget::source_burst << ",\n"
                  << "  \"suites\": {\n";
        print_suite_json(m_x25519, true);
        print_suite_json(m_p384, false);
        std::cout << "  }\n"
                  << "}\n";
    } else {
        std::cout << "PEERAUTH v2-KEM admission CPU benchmark\n"
                  << "  backend=" << backend_name()
                  << " iterations=" << iterations << "\n"
                  << "  ListenerAdmissionBudget (global="
                  << ListenerAdmissionBudget::global_per_second
                  << "/s burst=" << ListenerAdmissionBudget::global_burst
                  << ", source=" << ListenerAdmissionBudget::source_per_second
                  << "/s burst=" << ListenerAdmissionBudget::source_burst
                  << "):\n";
        print_suite_text(m_x25519);
        print_suite_text(m_p384);
    }
    return 0;
}
