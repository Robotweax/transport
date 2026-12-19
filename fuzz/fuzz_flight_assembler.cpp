// SPDX-License-Identifier: MIT
#include "peer_authentication_v2.hpp"
#include "peer_authentication_v2_handshake.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>
#include <vector>

namespace {

using robotweax::srt::CryptoProvider;
using robotweax::srt::Error;
namespace pa2 = robotweax::srt::peer_authentication_v2;

[[noreturn]] void invariant_failed() noexcept
{
    std::abort();
}

struct PoolFixture {
    bool ready = false;
    pa2::SetupPoolConfigV2 pool_cfg {};

    explicit PoolFixture(CryptoProvider& provider) noexcept
    {
        std::array<std::byte, 32> c_x {};
        std::array<std::byte, 32> l_x {};
        std::array<std::byte, 64> c_pq {};
        std::array<std::byte, 64> l_pq {};
        c_x.fill(std::byte {0x15});
        l_x.fill(std::byte {0x25});
        c_pq.fill(std::byte {0x35});
        l_pq.fill(std::byte {0x45});

        std::shared_ptr<const pa2::PeerCredentialsV2> caller_creds;
        std::shared_ptr<const pa2::PeerCredentialsV2> listener_creds;
        pa2::TrustedPinV2 caller_pin {};
        if (pa2::MemoryPeerCredentialsV2::import_from_seeds(provider,
                pa2::SuiteId::x25519_mlkem768_sha384, c_x, c_pq, caller_creds)
                != Error::none
            || pa2::MemoryPeerCredentialsV2::import_from_seeds(provider,
                   pa2::SuiteId::x25519_mlkem768_sha384, l_x, l_pq,
                   listener_creds)
                != Error::none
            || pa2::TrustedPinV2::create(provider,
                   pa2::SuiteId::x25519_mlkem768_sha384,
                   caller_creds->static_public_key_t(),
                   caller_creds->static_encapsulation_key_pq(), caller_pin)
                != Error::none) {
            return;
        }

        pool_cfg.listener_template.is_caller = false;
        pool_cfg.listener_template.suite_id =
            pa2::SuiteId::x25519_mlkem768_sha384;
        pool_cfg.listener_template.local_credentials = listener_creds;
        pool_cfg.listener_template.trusted_pins = {caller_pin};
        pool_cfg.listener_template.local_socket_id = 0x20000001U;
        pool_cfg.listener_template.listener_discovery_socket_id = 0x20000001U;
        pool_cfg.listener_template.syn_cookie = 0x12345678U;
        pool_cfg.max_concurrent = 4U;
        pool_cfg.max_per_ip = 2U;
        pool_cfg.ipv6_prefix_bits = 64U;
        pool_cfg.stale_eviction_age = std::chrono::milliseconds {500};
        ready = true;
    }
};

void fuzz_single_slice_and_datagram(std::span<const std::byte> input) noexcept
{
    pa2::SliceHeader header {};
    if (pa2::decode_and_validate_slice_header(input, header, 0U)
        == Error::none) {
        std::array<std::byte, pa2::slice_header_size> reencoded {};
        if (pa2::encode_slice_header(header, reencoded) != Error::none
            || !std::equal(reencoded.begin(), reencoded.end(), input.begin())) {
            invariant_failed();
        }
    }

    pa2::HandshakeDatagramViewV2 view {};
    const Error inspect_err =
        pa2::inspect_v2_handshake_datagram(input, view, 0U);
    pa2::ParsedV2HandshakeDatagram parsed {};
    const Error decode_err =
        pa2::decode_v2_handshake_datagram(input, parsed, 0U);
    if (inspect_err != decode_err) {
        invariant_failed();
    }
    if (decode_err == Error::none) {
        if (view.slice_body.size() != parsed.slice_body.size()
            || !std::equal(view.slice_body.begin(), view.slice_body.end(),
                parsed.slice_body.begin())) {
            invariant_failed();
        }
    }
}

void fuzz_assembler_sequence(std::span<const std::byte> input) noexcept
{
    pa2::FlightAssemblerV2 assembler;
    std::size_t cursor = 0U;
    std::size_t steps = 0U;
    while (cursor + 2U <= input.size() && steps < 16U) {
        const std::size_t chunk_len =
            (std::to_integer<std::size_t>(input[cursor]) << 8U)
            | std::to_integer<std::size_t>(input[cursor + 1U]);
        cursor += 2U;
        const std::size_t avail = input.size() - cursor;
        const std::size_t len = std::min(chunk_len, avail);
        const auto chunk = input.subspan(cursor, len);
        cursor += len;
        ++steps;

        pa2::ParsedV2HandshakeDatagram parsed {};
        if (pa2::decode_v2_handshake_datagram(chunk, parsed,
                assembler.initialized() ? assembler.slice_total() : 0U)
            == Error::none) {
            const auto res = assembler.ingest(
                parsed.slice_header, parsed.slice_body, parsed.hsv5_env);
            if (res == pa2::FlightAssemblerV2::IngestResult::completed) {
                if (!assembler.complete()) {
                    invariant_failed();
                }
                const std::size_t expected = pa2::expected_flight_body_size(
                    assembler.msg_type(), assembler.suite_id());
                if (assembler.assembled_body().size() != expected) {
                    invariant_failed();
                }
                const std::uint8_t full_mask = static_cast<std::uint8_t>(
                    (1U << assembler.slice_total()) - 1U);
                if (assembler.received_bitmap() != full_mask) {
                    invariant_failed();
                }
            }
        } else if (chunk.size() >= pa2::slice_header_size) {
            pa2::SliceHeader raw_hdr {};
            if (pa2::decode_and_validate_slice_header(chunk, raw_hdr, 0U)
                == Error::none) {
                const auto raw_body = chunk.subspan(pa2::slice_header_size);
                const auto res = assembler.ingest(raw_hdr, raw_body);
                if (res == pa2::FlightAssemblerV2::IngestResult::completed) {
                    const std::size_t expected = pa2::expected_flight_body_size(
                        assembler.msg_type(), assembler.suite_id());
                    if (!assembler.complete()
                        || assembler.assembled_body().size() != expected) {
                        invariant_failed();
                    }
                }
            }
        }
    }
    assembler.reset();
    if (assembler.initialized() || assembler.complete()
        || assembler.received_bitmap() != 0U) {
        invariant_failed();
    }
}

void fuzz_setup_pool(CryptoProvider& provider, const PoolFixture& fixture,
    std::span<const std::byte> input) noexcept
{
    pa2::SetupContextPoolV2 pool(provider);
    if (pool.configure(fixture.pool_cfg) != Error::none) {
        invariant_failed();
    }

    auto now = pa2::SteadyClock::now();
    std::size_t cursor = 0U;
    std::size_t steps = 0U;
    while (cursor + 5U <= input.size() && steps < 12U) {
        const auto ep_flags = std::to_integer<std::uint8_t>(input[cursor]);
        const auto host_id = std::to_integer<std::uint8_t>(input[cursor + 1U]);
        const std::uint16_t port =
            static_cast<std::uint16_t>(10000U + (ep_flags & 0x0fU));
        const std::size_t chunk_len =
            (std::to_integer<std::size_t>(input[cursor + 2U]) << 8U)
            | std::to_integer<std::size_t>(input[cursor + 3U]);
        const auto dt_ms = std::to_integer<std::uint8_t>(input[cursor + 4U]);
        cursor += 5U;

        const std::size_t avail = input.size() - cursor;
        const std::size_t len = std::min(chunk_len, avail);
        const auto dgram = input.subspan(cursor, len);
        cursor += len;
        ++steps;

        pa2::PeerEndpointKey ep {};
        ep.port = port;
        if ((ep_flags & 0x80U) != 0U) {
            std::array<std::uint8_t, 16> v6 {};
            v6[0] = 0x20U;
            v6[1] = 0x01U;
            v6[7] = static_cast<std::uint8_t>(host_id & 0x07U);
            v6[15] = host_id;
            ep.raw_address = pa2::NormalizedPeerAddress::from_ipv6(v6, 128U);
        } else {
            ep.raw_address = pa2::NormalizedPeerAddress::from_ipv4(
                {192U, 0U, 2U, static_cast<std::uint8_t>(host_id & 0x07U)});
        }

        now += std::chrono::milliseconds {static_cast<int>(dt_ms) * 4};
        (void)pool.dispatch(ep, dgram, now);
        if (pool.active_count() > fixture.pool_cfg.max_concurrent) {
            invariant_failed();
        }
        if ((ep_flags & 0x40U) != 0U) {
            (void)pool.tick(now);
            if (pool.active_count() > fixture.pool_cfg.max_concurrent) {
                invariant_failed();
            }
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size == 0U || size > 32768U) {
        return 0;
    }
    auto& provider = robotweax::srt::default_crypto_provider();
    static const PoolFixture fixture(provider);
    if (!fixture.ready) {
        return 0;
    }

    const auto input = std::as_bytes(std::span {data, size});
    const std::uint8_t mode = static_cast<std::uint8_t>(data[0] % 3U);
    const auto body = input.subspan(1U);

    switch (mode) {
    case 0U:
        fuzz_single_slice_and_datagram(body);
        break;
    case 1U:
        fuzz_assembler_sequence(body);
        break;
    default:
        fuzz_setup_pool(provider, fixture, body);
        break;
    }
    return 0;
}
