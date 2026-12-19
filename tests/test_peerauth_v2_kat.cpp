// SPDX-License-Identifier: MIT

#include "test.hpp"

#include "peer_authentication_v2.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

using namespace robotweax::srt;
using namespace robotweax::srt::peer_authentication_v2;

namespace {

// Minimal strict JSON parser for the checked-in Draft-11 KAT fixture.
struct JsonValue {
    using Object = std::map<std::string, JsonValue>;
    using Array = std::vector<JsonValue>;
    using Storage = std::variant<std::nullptr_t, bool, std::uint64_t,
        std::string, Array, Object>;
    Storage value;

    [[nodiscard]] const Object& as_object() const
    {
        return std::get<Object>(value);
    }
    [[nodiscard]] const Array& as_array() const
    {
        return std::get<Array>(value);
    }
    [[nodiscard]] const std::string& as_string() const
    {
        return std::get<std::string>(value);
    }
    [[nodiscard]] std::uint64_t as_u64() const
    {
        return std::get<std::uint64_t>(value);
    }
    [[nodiscard]] const JsonValue& at(const std::string& key) const
    {
        const auto& obj = as_object();
        const auto it = obj.find(key);
        if (it == obj.end()) {
            throw std::runtime_error("missing JSON key: " + key);
        }
        return it->second;
    }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view text) noexcept
        : text_(text)
    {
    }

    [[nodiscard]] JsonValue parse()
    {
        skip_ws();
        JsonValue root = parse_value();
        skip_ws();
        if (pos_ != text_.size()) {
            throw std::runtime_error("trailing characters in JSON");
        }
        return root;
    }

private:
    void skip_ws() noexcept
    {
        while (pos_ < text_.size()
            && std::isspace(static_cast<unsigned char>(text_[pos_])) != 0) {
            ++pos_;
        }
    }

    [[nodiscard]] char peek() const
    {
        if (pos_ >= text_.size()) {
            throw std::runtime_error("unexpected end of JSON");
        }
        return text_[pos_];
    }

    char consume()
    {
        const char ch = peek();
        ++pos_;
        return ch;
    }

    void expect(char expected)
    {
        if (consume() != expected) {
            throw std::runtime_error(
                std::string("unexpected JSON char, expected ") + expected);
        }
    }

    [[nodiscard]] std::string parse_string()
    {
        expect('"');
        std::string out;
        while (true) {
            const char ch = consume();
            if (ch == '"') {
                return out;
            }
            if (ch == '\\') {
                const char esc = consume();
                switch (esc) {
                case '"':
                case '\\':
                case '/':
                    out.push_back(esc);
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                default:
                    throw std::runtime_error("unsupported JSON escape");
                }
            } else {
                out.push_back(ch);
            }
        }
    }

    [[nodiscard]] std::uint64_t parse_u64()
    {
        if (pos_ >= text_.size()
            || std::isdigit(static_cast<unsigned char>(text_[pos_])) == 0) {
            throw std::runtime_error("expected unsigned integer in JSON");
        }
        std::uint64_t value = 0U;
        while (pos_ < text_.size()
            && std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
            const auto digit = static_cast<std::uint64_t>(text_[pos_] - '0');
            if (value
                > (std::numeric_limits<std::uint64_t>::max() - digit) / 10ULL) {
                throw std::runtime_error("integer overflow in JSON");
            }
            value = value * 10ULL + digit;
            ++pos_;
        }
        return value;
    }

    [[nodiscard]] JsonValue parse_value()
    {
        skip_ws();
        const char ch = peek();
        if (ch == '{') {
            consume();
            JsonValue::Object obj;
            skip_ws();
            if (peek() == '}') {
                consume();
                return JsonValue {std::move(obj)};
            }
            while (true) {
                skip_ws();
                std::string key = parse_string();
                skip_ws();
                expect(':');
                JsonValue val = parse_value();
                obj.emplace(std::move(key), std::move(val));
                skip_ws();
                const char sep = consume();
                if (sep == '}') {
                    return JsonValue {std::move(obj)};
                }
                if (sep != ',') {
                    throw std::runtime_error("expected ',' or '}' in JSON");
                }
            }
        }
        if (ch == '[') {
            consume();
            JsonValue::Array arr;
            skip_ws();
            if (peek() == ']') {
                consume();
                return JsonValue {std::move(arr)};
            }
            while (true) {
                arr.push_back(parse_value());
                skip_ws();
                const char sep = consume();
                if (sep == ']') {
                    return JsonValue {std::move(arr)};
                }
                if (sep != ',') {
                    throw std::runtime_error("expected ',' or ']' in JSON");
                }
            }
        }
        if (ch == '"') {
            return JsonValue {parse_string()};
        }
        if (ch == 't') {
            if (text_.substr(pos_, 4U) != "true") {
                throw std::runtime_error("invalid literal in JSON");
            }
            pos_ += 4U;
            return JsonValue {true};
        }
        if (ch == 'f') {
            if (text_.substr(pos_, 5U) != "false") {
                throw std::runtime_error("invalid literal in JSON");
            }
            pos_ += 5U;
            return JsonValue {false};
        }
        if (ch == 'n') {
            if (text_.substr(pos_, 4U) != "null") {
                throw std::runtime_error("invalid literal in JSON");
            }
            pos_ += 4U;
            return JsonValue {nullptr};
        }
        return JsonValue {parse_u64()};
    }

    std::string_view text_;
    std::size_t pos_ = 0U;
};

[[nodiscard]] std::vector<std::byte> hex_to_bytes(std::string_view hex)
{
    REQUIRE_EQ(hex.size() % 2U, 0U);
    auto nibble = [](char ch) -> std::uint8_t {
        if (ch >= '0' && ch <= '9') {
            return static_cast<std::uint8_t>(ch - '0');
        }
        if (ch >= 'a' && ch <= 'f') {
            return static_cast<std::uint8_t>(ch - 'a' + 10);
        }
        if (ch >= 'A' && ch <= 'F') {
            return static_cast<std::uint8_t>(ch - 'A' + 10);
        }
        throw std::runtime_error("invalid hex digit");
    };
    std::vector<std::byte> out(hex.size() / 2U);
    for (std::size_t i = 0U; i < out.size(); ++i) {
        out[i] = static_cast<std::byte>(
            (nibble(hex[i * 2U]) << 4U) | nibble(hex[i * 2U + 1U]));
    }
    return out;
}

template <std::size_t N>
[[nodiscard]] std::array<std::byte, N> hex_to_array(std::string_view hex)
{
    const auto vec = hex_to_bytes(hex);
    REQUIRE_EQ(vec.size(), N);
    std::array<std::byte, N> out {};
    std::copy_n(vec.begin(), N, out.begin());
    return out;
}

[[nodiscard]] std::string bytes_to_hex(std::span<const std::byte> data)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2U);
    for (const std::byte value : data) {
        const auto byte_val = static_cast<std::uint8_t>(value);
        out.push_back(kHex[(byte_val >> 4U) & 0x0fU]);
        out.push_back(kHex[byte_val & 0x0fU]);
    }
    return out;
}

[[nodiscard]] std::vector<std::byte> ascii_bytes(std::string_view text)
{
    std::vector<std::byte> out;
    out.reserve(text.size());
    for (const char ch : text) {
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(ch)));
    }
    return out;
}

[[nodiscard]] std::string vector_file_path()
{
    return std::string(ROBOTWEAX_SRT_TEST_SOURCE_DIR)
        + "/tests/vectors/peerauth_v2_test_vectors.json";
}

[[nodiscard]] std::string read_vector_file_raw()
{
    std::ifstream input(vector_file_path(), std::ios::binary);
    REQUIRE(static_cast<bool>(input));
    std::ostringstream oss;
    oss << input.rdbuf();
    return oss.str();
}

[[nodiscard]] const JsonValue& kat_document()
{
    static const JsonValue parsed = []() {
        const std::string raw = read_vector_file_raw();
        return JsonParser(raw).parse();
    }();
    return parsed;
}

[[nodiscard]] const JsonValue& find_neg_vector(std::string_view id)
{
    for (const auto& item :
        kat_document().at("negative_test_vectors").as_array()) {
        if (item.at("id").as_string() == id) {
            return item;
        }
    }
    throw std::runtime_error("missing negative vector: " + std::string(id));
}

[[nodiscard]] std::vector<std::byte> deterministic_seed_kat(
    CryptoProvider& provider, const std::string& label, std::size_t length)
{
    Digest384 prk {};
    REQUIRE_EQ(provider.sha384(ascii_bytes(label), prk), Error::none);
    const std::string info_str = "RWSRT-PEERAUTH-V2-KAT-SEED:" + label;
    std::vector<std::byte> out(length);
    REQUIRE_EQ(provider.hkdf_expand_sha384(prk, ascii_bytes(info_str), out),
        Error::none);
    return out;
}

[[nodiscard]] std::array<std::byte, 16> make_data_hdr(std::uint32_t seq_31,
    std::uint8_t kk, bool rexmit, std::uint32_t msg_no, std::uint32_t ts,
    std::uint32_t dest_sock_id)
{
    std::array<std::byte, 16> hdr {};
    auto put32 = [&](std::size_t off, std::uint32_t v) {
        hdr[off] = static_cast<std::byte>((v >> 24U) & 0xffU);
        hdr[off + 1U] = static_cast<std::byte>((v >> 16U) & 0xffU);
        hdr[off + 2U] = static_cast<std::byte>((v >> 8U) & 0xffU);
        hdr[off + 3U] = static_cast<std::byte>(v & 0xffU);
    };
    const std::uint32_t word1 = (3U << 30U) | (1U << 29U)
        | (static_cast<std::uint32_t>(kk) << 27U) | (rexmit ? (1U << 26U) : 0U)
        | msg_no;
    put32(0U, seq_31 & 0x7fffffffU);
    put32(4U, word1);
    put32(8U, ts);
    put32(12U, dest_sock_id);
    return hdr;
}

void verify_positive_suite(const JsonValue& suite_json)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto raw_suite =
        static_cast<std::uint16_t>(suite_json.at("suite_id").as_u64());
    REQUIRE(is_supported_suite(raw_suite));
    const auto suite = static_cast<SuiteId>(raw_suite);
    const SuiteParameters params = suite_parameters(suite);
    const bool cat5 = (suite == SuiteId::p384_mlkem1024_sha384);

    // 1. Import static, ephemeral, and auth classical & ML-KEM keys from seeds
    //    and assert exact public key reproduction.
    auto import_classical =
        [&](const std::string& sk_hex, const std::string& exp_pk_hex,
            std::unique_ptr<X25519Key>& x_out, std::unique_ptr<P384Key>& p_out,
            std::vector<std::byte>& pk_out) {
            const auto sk = hex_to_bytes(sk_hex);
            const auto exp_pk = hex_to_bytes(exp_pk_hex);
            if (cat5) {
                REQUIRE_EQ(sk.size(), 48U);
                REQUIRE_EQ(
                    provider.import_p384_key(
                        std::span<const std::byte, 48>(sk.data(), 48U), p_out),
                    Error::none);
                std::array<std::byte, 97> pub {};
                REQUIRE_EQ(p_out->public_key(pub), Error::none);
                pk_out.assign(pub.begin(), pub.end());
            } else {
                REQUIRE_EQ(sk.size(), 32U);
                REQUIRE_EQ(
                    provider.import_x25519_key(
                        std::span<const std::byte, 32>(sk.data(), 32U), x_out),
                    Error::none);
                std::array<std::byte, 32> pub {};
                REQUIRE_EQ(x_out->public_key(pub), Error::none);
                pk_out.assign(pub.begin(), pub.end());
            }
            REQUIRE_EQ(pk_out, exp_pk);
        };

    auto agree_classical = [&](X25519Key* x_key, P384Key* p_key,
                               std::span<const std::byte> peer_pk) {
        std::vector<std::byte> ss(params.classical_ss_size);
        if (cat5) {
            REQUIRE_EQ(p_key->agree(
                           std::span<const std::byte, 97>(peer_pk.data(), 97U),
                           std::span<std::byte, 48>(ss.data(), 48U)),
                Error::none);
        } else {
            REQUIRE_EQ(x_key->agree(
                           std::span<const std::byte, 32>(peer_pk.data(), 32U),
                           std::span<std::byte, 32>(ss.data(), 32U)),
                Error::none);
        }
        return ss;
    };

    auto import_pq = [&](const std::string& seed_hex,
                         const std::string& exp_ek_hex,
                         std::unique_ptr<MlKemKey>& key_out,
                         std::vector<std::byte>& ek_out) {
        const auto seed = hex_to_array<64>(seed_hex);
        const auto exp_ek = hex_to_bytes(exp_ek_hex);
        REQUIRE_EQ(provider.import_mlkem_seed(params.mlkem, seed, key_out),
            Error::none);
        ek_out.resize(params.pq_ek_size);
        std::size_t written = 0U;
        REQUIRE_EQ(key_out->encapsulation_key(ek_out, written), Error::none);
        REQUIRE_EQ(written, params.pq_ek_size);
        REQUIRE_EQ(ek_out, exp_ek);
    };

    std::unique_ptr<X25519Key> stat_x_c, stat_x_l, eph_x_c, eph_x_l,
        auth_x_to_l, auth_x_to_c;
    std::unique_ptr<P384Key> stat_p_c, stat_p_l, eph_p_c, eph_p_l, auth_p_to_l,
        auth_p_to_c;
    std::vector<std::byte> stat_pk_t_c, stat_pk_t_l, eph_pk_t_c, eph_pk_t_l,
        auth_pk_t_to_l, auth_pk_t_to_c;

    import_classical(suite_json.at("static_sk_t_C_hex").as_string(),
        suite_json.at("static_pk_t_C_hex").as_string(), stat_x_c, stat_p_c,
        stat_pk_t_c);
    import_classical(suite_json.at("static_sk_t_L_hex").as_string(),
        suite_json.at("static_pk_t_L_hex").as_string(), stat_x_l, stat_p_l,
        stat_pk_t_l);
    import_classical(suite_json.at("eph_sk_t_C_hex").as_string(),
        suite_json.at("eph_pk_t_C_hex").as_string(), eph_x_c, eph_p_c,
        eph_pk_t_c);
    import_classical(suite_json.at("eph_sk_t_L_hex").as_string(),
        suite_json.at("eph_pk_t_L_hex").as_string(), eph_x_l, eph_p_l,
        eph_pk_t_l);
    import_classical(suite_json.at("auth_sk_t_to_L_hex").as_string(),
        suite_json.at("auth_pk_t_to_L_hex").as_string(), auth_x_to_l,
        auth_p_to_l, auth_pk_t_to_l);
    import_classical(suite_json.at("auth_sk_t_to_C_hex").as_string(),
        suite_json.at("auth_pk_t_to_C_hex").as_string(), auth_x_to_c,
        auth_p_to_c, auth_pk_t_to_c);

    std::unique_ptr<MlKemKey> stat_pq_c, stat_pq_l, eph_pq_c;
    std::vector<std::byte> stat_ek_pq_c, stat_ek_pq_l, eph_ek_pq_c;
    import_pq(suite_json.at("static_seed_pq_C_hex").as_string(),
        suite_json.at("static_ek_pq_C_hex").as_string(), stat_pq_c,
        stat_ek_pq_c);
    import_pq(suite_json.at("static_seed_pq_L_hex").as_string(),
        suite_json.at("static_ek_pq_L_hex").as_string(), stat_pq_l,
        stat_ek_pq_l);
    import_pq(suite_json.at("eph_seed_pq_C_hex").as_string(),
        suite_json.at("eph_ek_pq_C_hex").as_string(), eph_pq_c, eph_ek_pq_c);

    // 2. Canonical key_id derivation.
    KeyId kid_c {};
    KeyId kid_l {};
    REQUIRE_EQ(
        compute_key_id(provider, suite, stat_pk_t_c, stat_ek_pq_c, kid_c),
        Error::none);
    REQUIRE_EQ(
        compute_key_id(provider, suite, stat_pk_t_l, stat_ek_pq_l, kid_l),
        Error::none);
    REQUIRE_EQ(
        kid_c, hex_to_array<32>(suite_json.at("key_id_C_hex").as_string()));
    REQUIRE_EQ(
        kid_l, hex_to_array<32>(suite_json.at("key_id_L_hex").as_string()));

    // 3. Classical ECDH & ML-KEM deterministic encaps/decaps + implicit reject.
    const auto ss_t_stat_l_c =
        agree_classical(auth_x_to_l.get(), auth_p_to_l.get(), stat_pk_t_l);
    const auto ss_t_stat_l_l =
        agree_classical(stat_x_l.get(), stat_p_l.get(), auth_pk_t_to_l);
    REQUIRE_EQ(ss_t_stat_l_c, ss_t_stat_l_l);
    REQUIRE_EQ(ss_t_stat_l_c,
        hex_to_bytes(suite_json.at("ss_t_statL_hex").as_string()));

    std::vector<std::byte> ct_pq_stat_l(params.pq_ct_size);
    std::size_t ct_written = 0U;
    std::array<std::byte, 32> ss_pq_stat_l {};
    REQUIRE_EQ(
        provider.encapsulate_mlkem_deterministic(params.mlkem, stat_ek_pq_l,
            hex_to_array<32>(suite_json.at("ikme_pq_statL_hex").as_string()),
            ct_pq_stat_l, ct_written, ss_pq_stat_l),
        Error::none);
    REQUIRE_EQ(ct_written, params.pq_ct_size);
    REQUIRE_EQ(ct_pq_stat_l,
        hex_to_bytes(suite_json.at("ct_pq_statL_hex").as_string()));
    REQUIRE_EQ(ss_pq_stat_l,
        hex_to_array<32>(suite_json.at("ss_pq_statL_hex").as_string()));
    std::array<std::byte, 32> ss_pq_stat_l_dec {};
    REQUIRE_EQ(
        stat_pq_l->decapsulate(ct_pq_stat_l, ss_pq_stat_l_dec), Error::none);
    REQUIRE_EQ(ss_pq_stat_l_dec, ss_pq_stat_l);

    // Real FIPS 203 implicit rejection on tampered ciphertext.
    auto tampered_ct_stat_l = ct_pq_stat_l;
    tampered_ct_stat_l.at(0) ^= std::byte {0x01};
    std::array<std::byte, 32> implicit_reject_ss {};
    REQUIRE_EQ(stat_pq_l->decapsulate(tampered_ct_stat_l, implicit_reject_ss),
        Error::none);
    REQUIRE_EQ(implicit_reject_ss,
        hex_to_array<32>(
            suite_json.at("real_implicit_reject_ss_pq_statL_hex").as_string()));

    const auto ss_t_eph_l =
        agree_classical(eph_x_l.get(), eph_p_l.get(), eph_pk_t_c);
    const auto ss_t_eph_c =
        agree_classical(eph_x_c.get(), eph_p_c.get(), eph_pk_t_l);
    REQUIRE_EQ(ss_t_eph_l, ss_t_eph_c);
    REQUIRE_EQ(
        ss_t_eph_l, hex_to_bytes(suite_json.at("ss_t_eph_hex").as_string()));

    std::vector<std::byte> ct_pq_eph(params.pq_ct_size);
    std::array<std::byte, 32> ss_pq_eph {};
    REQUIRE_EQ(
        provider.encapsulate_mlkem_deterministic(params.mlkem, eph_ek_pq_c,
            hex_to_array<32>(suite_json.at("ikme_pq_eph_hex").as_string()),
            ct_pq_eph, ct_written, ss_pq_eph),
        Error::none);
    REQUIRE_EQ(
        ct_pq_eph, hex_to_bytes(suite_json.at("ct_pq_eph_hex").as_string()));
    REQUIRE_EQ(ss_pq_eph,
        hex_to_array<32>(suite_json.at("ss_pq_eph_hex").as_string()));
    std::array<std::byte, 32> ss_pq_eph_dec {};
    REQUIRE_EQ(eph_pq_c->decapsulate(ct_pq_eph, ss_pq_eph_dec), Error::none);
    REQUIRE_EQ(ss_pq_eph_dec, ss_pq_eph);

    const auto ss_t_stat_c_l =
        agree_classical(auth_x_to_c.get(), auth_p_to_c.get(), stat_pk_t_c);
    const auto ss_t_stat_c_c =
        agree_classical(stat_x_c.get(), stat_p_c.get(), auth_pk_t_to_c);
    REQUIRE_EQ(ss_t_stat_c_l, ss_t_stat_c_c);
    REQUIRE_EQ(ss_t_stat_c_l,
        hex_to_bytes(suite_json.at("ss_t_statC_hex").as_string()));

    std::vector<std::byte> ct_pq_stat_c(params.pq_ct_size);
    std::array<std::byte, 32> ss_pq_stat_c {};
    REQUIRE_EQ(
        provider.encapsulate_mlkem_deterministic(params.mlkem, stat_ek_pq_c,
            hex_to_array<32>(suite_json.at("ikme_pq_statC_hex").as_string()),
            ct_pq_stat_c, ct_written, ss_pq_stat_c),
        Error::none);
    REQUIRE_EQ(ct_pq_stat_c,
        hex_to_bytes(suite_json.at("ct_pq_statC_hex").as_string()));
    REQUIRE_EQ(ss_pq_stat_c,
        hex_to_array<32>(suite_json.at("ss_pq_statC_hex").as_string()));
    std::array<std::byte, 32> ss_pq_stat_c_dec {};
    REQUIRE_EQ(
        stat_pq_c->decapsulate(ct_pq_stat_c, ss_pq_stat_c_dec), Error::none);
    REQUIRE_EQ(ss_pq_stat_c_dec, ss_pq_stat_c);

    // 4. SP 800-56C Rev. 2 / SP 800-227 Combine_PQT.
    Secret48 z_eph {}, z_stat_l {}, z_stat_c {};
    REQUIRE_EQ(
        combine_pqt(provider, suite, KemPurpose::eph, ss_t_eph_c, eph_pk_t_l,
            eph_pk_t_c, ss_pq_eph, ct_pq_eph, eph_ek_pq_c, z_eph),
        Error::none);
    REQUIRE_EQ(combine_pqt(provider, suite, KemPurpose::stat_l, ss_t_stat_l_c,
                   auth_pk_t_to_l, stat_pk_t_l, ss_pq_stat_l, ct_pq_stat_l,
                   stat_ek_pq_l, z_stat_l),
        Error::none);
    REQUIRE_EQ(combine_pqt(provider, suite, KemPurpose::stat_c, ss_t_stat_c_c,
                   auth_pk_t_to_c, stat_pk_t_c, ss_pq_stat_c, ct_pq_stat_c,
                   stat_ek_pq_c, z_stat_c),
        Error::none);
    REQUIRE_EQ(z_eph, hex_to_array<48>(suite_json.at("z_eph_hex").as_string()));
    REQUIRE_EQ(
        z_stat_l, hex_to_array<48>(suite_json.at("z_statL_hex").as_string()));
    REQUIRE_EQ(
        z_stat_c, hex_to_array<48>(suite_json.at("z_statC_hex").as_string()));

    // 5. Encode/decode M1 and M2 wire bodies and context header.
    const auto caller_sock_id =
        static_cast<std::uint32_t>(suite_json.at("caller_sock_id").as_u64());
    const auto listener_disc_sock_id = static_cast<std::uint32_t>(
        suite_json.at("listener_discovery_sock_id").as_u64());
    const auto accepted_listener_sock_id = static_cast<std::uint32_t>(
        suite_json.at("accepted_listener_sock_id").as_u64());
    const auto mode_flags =
        static_cast<std::uint32_t>(suite_json.at("mode_flags").as_u64());
    const auto group_ctx_hash =
        hex_to_array<48>(suite_json.at("group_ctx_hash_hex").as_string());
    const auto hsv5_env_m1 =
        hex_to_bytes(suite_json.at("hsv5_env_M1_hex").as_string());
    const auto hsv5_env_m2 =
        hex_to_bytes(suite_json.at("hsv5_env_M2_hex").as_string());
    const auto hsv5_env_m3 =
        hex_to_bytes(suite_json.at("hsv5_env_M3_hex").as_string());
    const auto nonce_c =
        hex_to_array<32>(suite_json.at("nonce_C_hex").as_string());
    const auto nonce_l =
        hex_to_array<32>(suite_json.at("nonce_L_hex").as_string());
    const auto psk = ascii_bytes(suite_json.at("psk_ascii").as_string());

    std::array<std::byte, context_header_size> ctx_hdr {};
    REQUIRE_EQ(build_context_header(caller_sock_id, listener_disc_sock_id,
                   mode_flags, group_ctx_hash, ctx_hdr),
        Error::none);

    M1Body m1 {};
    m1.suite_id = suite;
    m1.mode_flags = mode_flags;
    m1.nonce_c = nonce_c;
    m1.key_id_c = kid_c;
    m1.key_id_l = kid_l;
    m1.eph_pk_t_c = eph_pk_t_c;
    m1.eph_ek_pq_c = eph_ek_pq_c;
    m1.auth_pk_t_to_l = auth_pk_t_to_l;
    m1.ct_pq_stat_l = ct_pq_stat_l;
    std::vector<std::byte> m1_wire;
    REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);
    REQUIRE_EQ(m1_wire.size(), suite_json.at("m1_wire_body_bytes").as_u64());
    M1Body m1_decoded {};
    REQUIRE_EQ(decode_m1_body(m1_wire, m1_decoded), Error::none);
    REQUIRE_EQ(m1_decoded.key_id_c, kid_c);
    REQUIRE_EQ(m1_decoded.ct_pq_stat_l, ct_pq_stat_l);
    // The decoder refuses mode flags the encoder would refuse (offset 2..5).
    auto m1_bad_flags = m1_wire;
    m1_bad_flags.at(2U) = std::byte {0x80};
    REQUIRE_EQ(decode_m1_body(m1_bad_flags, m1_decoded),
        Error::invalid_handshake_value);

    M2Body m2 {};
    m2.suite_id = suite;
    m2.nonce_l = nonce_l;
    m2.eph_pk_t_l = eph_pk_t_l;
    m2.ct_pq_eph = ct_pq_eph;
    m2.auth_pk_t_to_c = auth_pk_t_to_c;
    m2.ct_pq_stat_c = ct_pq_stat_c;
    std::vector<std::byte> m2_no_confirm;
    REQUIRE_EQ(encode_m2_body_without_confirm(m2, m2_no_confirm), Error::none);

    // 6. Full KeyScheduleV2 derivation & confirmation verification.
    KeyScheduleV2 ks(provider);
    Digest384 t1 {}, prk1 {}, t2 {}, k_conf_l {}, m2_conf {};
    REQUIRE_EQ(ks.compute_t1(ctx_hdr, hsv5_env_m1, m1_wire, t1), Error::none);
    REQUIRE_EQ(t1, hex_to_array<48>(suite_json.at("t1_hex").as_string()));
    REQUIRE_EQ(ks.extract_prk1(z_eph, z_stat_l, prk1), Error::none);
    REQUIRE_EQ(prk1, hex_to_array<48>(suite_json.at("prk1_hex").as_string()));
    REQUIRE_EQ(ks.compute_m2_confirm(
                   hsv5_env_m2, m2_no_confirm, t2, k_conf_l, m2_conf),
        Error::none);
    REQUIRE_EQ(t2, hex_to_array<48>(suite_json.at("t2_hex").as_string()));
    REQUIRE_EQ(k_conf_l,
        hex_to_array<48>(suite_json.at("k_confirm_L_hex").as_string()));
    REQUIRE_EQ(
        m2_conf, hex_to_array<48>(suite_json.at("m2_confirm_hex").as_string()));

    m2.m2_confirm = m2_conf;
    std::vector<std::byte> m2_wire;
    REQUIRE_EQ(encode_m2_body(m2, m2_wire), Error::none);
    REQUIRE_EQ(m2_wire.size(), suite_json.at("m2_wire_body_bytes").as_u64());
    M2Body m2_decoded {};
    REQUIRE_EQ(decode_m2_body(m2_wire, m2_decoded), Error::none);
    REQUIRE_EQ(m2_decoded.m2_confirm, m2_conf);

    KeyScheduleV2::MasterIntermediates master {};
    REQUIRE_EQ(
        ks.advance_to_master(z_stat_c, false, psk, nonce_c, nonce_l, &master),
        Error::none);
    REQUIRE_EQ(master.d_secret_1,
        hex_to_array<48>(suite_json.at("d_secret_1_hex").as_string()));
    REQUIRE_EQ(
        master.prk2, hex_to_array<48>(suite_json.at("prk2_hex").as_string()));
    REQUIRE_EQ(master.d_secret_2,
        hex_to_array<48>(suite_json.at("d_secret_2_hex").as_string()));
    REQUIRE_EQ(master.psk_extract,
        hex_to_array<48>(suite_json.at("psk_extract_hex").as_string()));
    REQUIRE_EQ(master.prk_master,
        hex_to_array<48>(suite_json.at("prk_master_hex").as_string()));

    // Verify PSK_EMPTY=1 reference derivation (48 zero bytes IKM).
    {
        KeyScheduleV2 ks_empty(provider);
        Digest384 tmp {};
        REQUIRE_EQ(ks_empty.compute_t1(ctx_hdr, hsv5_env_m1, m1_wire, tmp),
            Error::none);
        REQUIRE_EQ(ks_empty.extract_prk1(z_eph, z_stat_l, tmp), Error::none);
        REQUIRE_EQ(
            ks_empty.verify_m2_confirm(hsv5_env_m2, m2_no_confirm, m2_conf),
            Error::none);
        KeyScheduleV2::MasterIntermediates empty_master {};
        REQUIRE_EQ(ks_empty.advance_to_master(
                       z_stat_c, true, {}, nonce_c, nonce_l, &empty_master),
            Error::none);
        REQUIRE_EQ(empty_master.prk_master,
            hex_to_array<48>(
                suite_json.at("psk_empty_prk_master_hex").as_string()));
    }

    Digest384 t3 {}, k_conf_c {}, m3_conf {};
    REQUIRE_EQ(
        ks.compute_m3_confirm(hsv5_env_m3, t3, k_conf_c, m3_conf), Error::none);
    REQUIRE_EQ(m3_conf.size(), suite_json.at("m3_wire_body_bytes").as_u64());
    REQUIRE_EQ(t3, hex_to_array<48>(suite_json.at("t3_hex").as_string()));
    REQUIRE_EQ(k_conf_c,
        hex_to_array<48>(suite_json.at("k_confirm_C_hex").as_string()));
    REQUIRE_EQ(
        m3_conf, hex_to_array<48>(suite_json.at("m3_confirm_hex").as_string()));

    REQUIRE_EQ(ks.finalize_operational_keys(), Error::none);
    REQUIRE(ks.ready());
    const auto& keys = ks.keys();
    REQUIRE_EQ(
        keys.t_fin, hex_to_array<48>(suite_json.at("t_fin_hex").as_string()));
    REQUIRE_EQ(keys.k_session,
        hex_to_array<48>(suite_json.at("k_session_hex").as_string()));
    REQUIRE_EQ(keys.k_kek_c,
        hex_to_array<32>(suite_json.at("k_kek_C_hex").as_string()));
    REQUIRE_EQ(keys.k_kek_l,
        hex_to_array<32>(suite_json.at("k_kek_L_hex").as_string()));
    REQUIRE_EQ(keys.k_acp1_c,
        hex_to_array<48>(suite_json.at("k_acp1_C_hex").as_string()));
    REQUIRE_EQ(keys.k_acp1_l,
        hex_to_array<48>(suite_json.at("k_acp1_L_hex").as_string()));
    REQUIRE_EQ(keys.k_exporter,
        hex_to_array<48>(suite_json.at("k_exporter_hex").as_string()));

    // Verify verify_m2_confirm and verify_m3_confirm reject 1-bit flipped tags.
    {
        KeyScheduleV2 ks_bad(provider);
        Digest384 tmp {};
        REQUIRE_EQ(
            ks_bad.compute_t1(ctx_hdr, hsv5_env_m1, m1_wire, tmp), Error::none);
        REQUIRE_EQ(ks_bad.extract_prk1(z_eph, z_stat_l, tmp), Error::none);
        auto bad_m2 = m2_conf;
        bad_m2[0] ^= std::byte {0x01};
        REQUIRE_EQ(ks_bad.verify_m2_confirm(hsv5_env_m2, m2_no_confirm, bad_m2),
            Error::authentication_failure);
    }

    // 7. Even (km_seq=1) & odd (km_seq=2) AES-256-KW, HaiCrypt KM, KMREQ_V2 & KMRSP_V2.
    auto verify_km = [&](std::uint64_t km_seq, std::uint8_t kk,
                         const std::string& sek_k, const std::string& salt_k,
                         const std::string& wrap_k, const std::string& msg_k,
                         const std::string& req_mac_k,
                         const std::string& rsp_mac_k) {
        const auto sek = hex_to_array<32>(suite_json.at(sek_k).as_string());
        const auto salt = hex_to_array<16>(suite_json.at(salt_k).as_string());
        std::array<std::byte, 40> wrapped {};
        std::size_t written = 0U;
        REQUIRE_EQ(provider.wrap_key(keys.k_kek_c, sek, wrapped, written),
            Error::none);
        REQUIRE_EQ(written, 40U);
        REQUIRE_EQ(
            wrapped, hex_to_array<40>(suite_json.at(wrap_k).as_string()));

        std::array<std::byte, haicrypt_km_msg_size> km_msg {};
        REQUIRE_EQ(
            build_haicrypt_km_msg_v2(kk, salt, wrapped, km_msg), Error::none);
        REQUIRE_EQ(km_msg,
            hex_to_array<haicrypt_km_msg_size>(
                suite_json.at(msg_k).as_string()));

        HaiCryptKmV2 parsed_km {};
        REQUIRE_EQ(parse_haicrypt_km_msg_v2(km_msg, parsed_km), Error::none);
        REQUIRE_EQ(parsed_km.kk_flag, kk);
        REQUIRE_EQ(parsed_km.salt, salt);
        REQUIRE_EQ(parsed_km.wrapped_sek, wrapped);

        Key32 unwrapped {};
        REQUIRE_EQ(provider.unwrap_key(
                       keys.k_kek_c, parsed_km.wrapped_sek, unwrapped, written),
            Error::none);
        REQUIRE_EQ(written, 32U);
        REQUIRE_EQ(unwrapped, sek);

        std::array<std::byte, kmreq_v2_cif_size> req_cif {};
        REQUIRE_EQ(
            encode_kmreq_v2_cif(provider, keys.k_session, sender_role_caller,
                accepted_listener_sock_id, km_seq, km_msg, req_cif),
            Error::none);
        REQUIRE(
            constant_time_equal(std::span<const std::byte>(req_cif).last<48>(),
                hex_to_array<48>(suite_json.at(req_mac_k).as_string())));
        std::uint64_t dec_seq = 0U;
        std::array<std::byte, haicrypt_km_msg_size> dec_msg {};
        REQUIRE_EQ(decode_and_verify_kmreq_v2_cif(provider, keys.k_session,
                       sender_role_caller, accepted_listener_sock_id, req_cif,
                       dec_seq, dec_msg),
            Error::none);
        REQUIRE_EQ(dec_seq, km_seq);
        REQUIRE_EQ(dec_msg, km_msg);

        std::array<std::byte, kmrsp_v2_cif_size> rsp_cif {};
        REQUIRE_EQ(
            encode_kmrsp_v2_cif(provider, keys.k_session, sender_role_listener,
                caller_sock_id, km_seq, km_status_ok, rsp_cif),
            Error::none);
        REQUIRE(
            constant_time_equal(std::span<const std::byte>(rsp_cif).last<48>(),
                hex_to_array<48>(suite_json.at(rsp_mac_k).as_string())));
        std::uint64_t dec_rsp_seq = 0U;
        std::uint32_t dec_rsp_status = 99U;
        REQUIRE_EQ(decode_and_verify_kmrsp_v2_cif(provider, keys.k_session,
                       sender_role_listener, caller_sock_id, rsp_cif,
                       dec_rsp_seq, dec_rsp_status),
            Error::none);
        REQUIRE_EQ(dec_rsp_seq, km_seq);
        REQUIRE_EQ(dec_rsp_status, km_status_ok);
    };

    verify_km(1ULL, 0x01U, "sample_sek_hex", "sample_salt_hex",
        "sample_wrapped_sek_hex", "sample_haicrypt_km_msg_hex",
        "sample_kmreq_mac_hex", "sample_kmrsp_mac_hex");
    verify_km(2ULL, 0x02U, "sample_sek_odd_hex", "sample_salt_odd_hex",
        "sample_wrapped_sek_odd_hex", "sample_haicrypt_km_msg_odd_hex",
        "sample_kmreq_mac_odd_hex", "sample_kmrsp_mac_odd_hex");

    // 8. FEC_MAC_V2 (domain = 0x04).
    std::array<std::byte, 16> fec_hdr {};
    fec_hdr[3] = std::byte {0x2a};
    std::array<std::byte, 64> fec_parity {};
    fec_parity.fill(std::byte {0x3c});
    Tag32 fec_tag {};
    REQUIRE_EQ(compute_fec_mac_v2(provider, keys.k_session, sender_role_caller,
                   fec_hdr, 1ULL, fec_parity, fec_tag),
        Error::none);
    REQUIRE_EQ(fec_tag,
        hex_to_array<32>(suite_json.at("sample_fec_tag32_hex").as_string()));

    // 9. ACP1 v2 (0x7f05, envelope_version = 2) seal, tag match, open & replay.
    const auto acp1_prefix = hex_to_bytes(
        suite_json.at("sample_acp1_wire_before_tag_hex").as_string());
    const auto exp_acp1_tag =
        hex_to_array<32>(suite_json.at("sample_acp1_tag32_hex").as_string());
    const auto inner_ack =
        std::span<const std::byte>(acp1_prefix).subspan(acp1_v2_inner_offset);

    Acp1V2Authenticator caller_acp1(provider);
    Acp1V2Authenticator listener_acp1(provider);
    REQUIRE_EQ(
        caller_acp1.configure(keys.k_acp1_c, keys.k_acp1_l), Error::none);
    REQUIRE_EQ(
        listener_acp1.configure(keys.k_acp1_l, keys.k_acp1_c), Error::none);

    std::vector<std::byte> sealed(inner_ack.size() + acp1_v2_overhead);
    std::size_t sealed_len = 0U;
    REQUIRE_EQ(
        caller_acp1.seal_control(inner_ack, sealed, sealed_len), Error::none);
    REQUIRE_EQ(sealed_len, acp1_prefix.size() + acp1_v2_tag_size);
    REQUIRE(constant_time_equal(
        std::span<const std::byte>(sealed).first(acp1_prefix.size()),
        acp1_prefix));
    REQUIRE(constant_time_equal(
        std::span<const std::byte>(sealed).last<32>(), exp_acp1_tag));
    REQUIRE(Acp1V2Authenticator::is_allowed_unwrapped_control(sealed));

    std::span<const std::byte> opened_inner {};
    std::uint64_t opened_seq = 0U;
    REQUIRE_EQ(listener_acp1.open_control(sealed, opened_inner, &opened_seq),
        Error::none);
    REQUIRE_EQ(opened_seq, 1ULL);
    REQUIRE(constant_time_equal(opened_inner, inner_ack));
    // Replaying exact ctrl_seq=1 must fail closed.
    REQUIRE_EQ(listener_acp1.open_control(sealed, opened_inner, &opened_seq),
        Error::authentication_failure);

    // 10. Session Key Exporter (32B, 64B, explicit empty vs no context).
    const auto exp_ctx = ascii_bytes("metadata-session-v1");
    std::array<std::byte, 32> exp_32 {};
    std::array<std::byte, 64> exp_64 {};
    std::array<std::byte, 32> exp_has1_empty {};
    std::array<std::byte, 32> exp_has0_none {};
    REQUIRE_EQ(ks.export_keying_material(
                   "robotweax-metadata-v1", true, exp_ctx, exp_32),
        Error::none);
    REQUIRE_EQ(ks.export_keying_material(
                   "robotweax-metadata-v1", true, exp_ctx, exp_64),
        Error::none);
    REQUIRE_EQ(ks.export_keying_material(
                   "robotweax-metadata-v1", true, {}, exp_has1_empty),
        Error::none);
    REQUIRE_EQ(ks.export_keying_material(
                   "robotweax-metadata-v1", false, {}, exp_has0_none),
        Error::none);
    REQUIRE_EQ(exp_32,
        hex_to_array<32>(
            suite_json.at("sample_exporter_metadata_key32_hex").as_string()));
    REQUIRE_EQ(exp_64,
        hex_to_array<64>(
            suite_json.at("sample_exporter_metadata_key64_hex").as_string()));
    REQUIRE_EQ(exp_has1_empty,
        hex_to_array<32>(
            suite_json.at("sample_exporter_empty_ctx_has1_key32_hex")
                .as_string()));
    REQUIRE_EQ(exp_has0_none,
        hex_to_array<32>(suite_json.at("sample_exporter_no_ctx_has0_key32_hex")
                .as_string()));
    REQUIRE(!constant_time_equal(exp_has1_empty, exp_has0_none));

    // 11. SIM Enrollment Possession Proof v2 (SIM-PROOF-2).
    std::unique_ptr<X25519Key> sim_x;
    std::unique_ptr<P384Key> sim_p;
    std::vector<std::byte> sim_ct_t;
    import_classical(suite_json.at("sim_proof_sk_t_hex").as_string(),
        suite_json.at("sim_proof_ct_t_hex").as_string(), sim_x, sim_p,
        sim_ct_t);
    const auto sim_ss_t =
        agree_classical(stat_x_c.get(), stat_p_c.get(), sim_ct_t);
    REQUIRE_EQ(sim_ss_t,
        hex_to_bytes(suite_json.at("sim_proof_ss_t_hex").as_string()));
    std::vector<std::byte> sim_ct_pq(params.pq_ct_size);
    std::array<std::byte, 32> sim_ss_pq {};
    REQUIRE_EQ(
        provider.encapsulate_mlkem_deterministic(params.mlkem, stat_ek_pq_c,
            hex_to_array<32>(
                suite_json.at("sim_proof_ikme_pq_hex").as_string()),
            sim_ct_pq, ct_written, sim_ss_pq),
        Error::none);
    REQUIRE_EQ(sim_ct_pq,
        hex_to_bytes(suite_json.at("sim_proof_ct_pq_hex").as_string()));
    REQUIRE_EQ(sim_ss_pq,
        hex_to_array<32>(suite_json.at("sim_proof_ss_pq_hex").as_string()));
    Secret48 sim_z_chal {};
    REQUIRE_EQ(combine_pqt(provider, suite, KemPurpose::sim_proof_2, sim_ss_t,
                   sim_ct_t, stat_pk_t_c, sim_ss_pq, sim_ct_pq, stat_ek_pq_c,
                   sim_z_chal),
        Error::none);
    REQUIRE_EQ(sim_z_chal,
        hex_to_array<48>(suite_json.at("sim_proof_z_chal_hex").as_string()));
    Digest384 sim_mac {};
    REQUIRE_EQ(
        compute_sim_possession_proof_2_mac(provider, sim_z_chal,
            hex_to_bytes(
                suite_json.at("sim_proof_challenge_bytes_hex").as_string()),
            sim_mac),
        Error::none);
    REQUIRE_EQ(sim_mac,
        hex_to_array<48>(suite_json.at("sim_proof_mac_hex").as_string()));
}

[[nodiscard]] std::array<std::byte, 32> compute_sha256_local(
    std::span<const std::byte> data)
{
    static constexpr std::array<std::uint32_t, 64> k {0x428a2f98U, 0x71374491U,
        0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
        0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U,
        0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU,
        0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U,
        0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U,
        0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
        0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U,
        0x106aa070U, 0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU,
        0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU,
        0xbef9a3f7U, 0xc67178f2U};
    auto rotr = [](std::uint32_t v, unsigned n) -> std::uint32_t {
        return (v >> n) | (v << (32U - n));
    };
    std::array<std::uint32_t, 8> h {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U,
        0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::vector<std::uint8_t> msg(data.size());
    for (std::size_t i = 0U; i < data.size(); ++i) {
        msg[i] = std::to_integer<std::uint8_t>(data[i]);
    }
    const std::uint64_t bit_len =
        static_cast<std::uint64_t>(data.size()) * 8ULL;
    msg.push_back(0x80U);
    while ((msg.size() % 64U) != 56U) {
        msg.push_back(0U);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<std::uint8_t>(
            (bit_len >> (static_cast<unsigned>(i) * 8U)) & 0xffULL));
    }
    for (std::size_t off = 0U; off < msg.size(); off += 64U) {
        std::array<std::uint32_t, 64> w {};
        for (std::size_t i = 0U; i < 16U; ++i) {
            w[i] = (static_cast<std::uint32_t>(msg[off + i * 4U]) << 24U)
                | (static_cast<std::uint32_t>(msg[off + i * 4U + 1U]) << 16U)
                | (static_cast<std::uint32_t>(msg[off + i * 4U + 2U]) << 8U)
                | static_cast<std::uint32_t>(msg[off + i * 4U + 3U]);
        }
        for (std::size_t i = 16U; i < 64U; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15U], 7U)
                ^ rotr(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
            const std::uint32_t s1 = rotr(w[i - 2U], 17U) ^ rotr(w[i - 2U], 19U)
                ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (std::size_t i = 0U; i < 64U; ++i) {
            const std::uint32_t S1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    std::array<std::byte, 32> out {};
    for (std::size_t i = 0U; i < 8U; ++i) {
        out[i * 4U] = static_cast<std::byte>((h[i] >> 24U) & 0xffU);
        out[i * 4U + 1U] = static_cast<std::byte>((h[i] >> 16U) & 0xffU);
        out[i * 4U + 2U] = static_cast<std::byte>((h[i] >> 8U) & 0xffU);
        out[i * 4U + 3U] = static_cast<std::byte>(h[i] & 0xffU);
    }
    return out;
}

} // namespace

TEST(peerauth_v2_kat_vector_file_sha256)
{
    const std::string raw = read_vector_file_raw();
    const auto digest = compute_sha256_local(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(raw.data()), raw.size()));
    REQUIRE_EQ(bytes_to_hex(digest),
        std::string("92b24d87cfbdb4088c6bf019eac81cef65539c8b497de52db57e4f78ca"
                    "9acbf8"));
    REQUIRE_EQ(kat_document().at("specification").as_string(),
        std::string("RWSRT-SPEC-PEERAUTH-V2-DRAFT-11"));
}

TEST(peerauth_v2_crypto_provider_random_keygen_and_reusable_hmac)
{
    CryptoProvider& provider = default_crypto_provider();

    // Random X25519 keygen + static subgroup validation + agreement.
    std::unique_ptr<X25519Key> xa, xb;
    REQUIRE_EQ(provider.generate_x25519_key(xa), Error::none);
    REQUIRE_EQ(provider.generate_x25519_key(xb), Error::none);
    std::array<std::byte, 32> pka {}, pkb {}, ssa {}, ssb {};
    REQUIRE_EQ(xa->public_key(pka), Error::none);
    REQUIRE_EQ(xb->public_key(pkb), Error::none);
    REQUIRE_EQ(provider.validate_x25519_static_public_key(pka), Error::none);
    REQUIRE_EQ(provider.validate_x25519_static_public_key(pkb), Error::none);
    REQUIRE_EQ(xa->agree(pkb, ssa), Error::none);
    REQUIRE_EQ(xb->agree(pka, ssb), Error::none);
    REQUIRE_EQ(ssa, ssb);

    // Random P-384 keygen + canonical check + agreement.
    std::unique_ptr<P384Key> pa, pb;
    REQUIRE_EQ(provider.generate_p384_key(pa), Error::none);
    REQUIRE_EQ(provider.generate_p384_key(pb), Error::none);
    std::array<std::byte, 97> ppka {}, ppkb {};
    std::array<std::byte, 48> pssa {}, pssb {};
    REQUIRE_EQ(pa->public_key(ppka), Error::none);
    REQUIRE_EQ(pb->public_key(ppkb), Error::none);
    REQUIRE_EQ(ppka[0], std::byte {0x04});
    REQUIRE_EQ(provider.validate_p384_public_key(ppka), Error::none);
    REQUIRE_EQ(pa->agree(ppkb, pssa), Error::none);
    REQUIRE_EQ(pb->agree(ppka, pssb), Error::none);
    REQUIRE_EQ(pssa, pssb);

    // Random ML-KEM-768 and ML-KEM-1024 keygen + encaps + decaps.
    for (const auto pset :
        {MlKemParameterSet::ml_kem_768, MlKemParameterSet::ml_kem_1024}) {
        std::unique_ptr<MlKemKey> kem;
        REQUIRE_EQ(provider.generate_mlkem_key(pset, kem), Error::none);
        REQUIRE_EQ(kem->parameter_set(), pset);
        std::vector<std::byte> ek(mlkem_encapsulation_key_size(pset));
        std::size_t written = 0U;
        REQUIRE_EQ(kem->encapsulation_key(ek, written), Error::none);
        REQUIRE_EQ(written, ek.size());
        REQUIRE_EQ(
            provider.validate_mlkem_encapsulation_key(pset, ek), Error::none);
        std::vector<std::byte> ct(mlkem_ciphertext_size(pset));
        std::array<std::byte, 32> ss_enc {}, ss_dec {};
        REQUIRE_EQ(provider.encapsulate_mlkem(pset, ek, ct, written, ss_enc),
            Error::none);
        REQUIRE_EQ(written, ct.size());
        REQUIRE_EQ(kem->decapsulate(ct, ss_dec), Error::none);
        REQUIRE_EQ(ss_enc, ss_dec);
    }

    // Reusable MessageAuthenticator384 multi-chunk sequential consistency.
    std::array<std::byte, 48> key {};
    key.fill(std::byte {0x5a});
    std::unique_ptr<MessageAuthenticator384> mac;
    REQUIRE_EQ(provider.make_hmac_sha384(key, mac), Error::none);
    REQUIRE(mac != nullptr);
    for (const std::string_view msg :
        {"first-chunked-message", "second-chunked-message-longer"}) {
        const auto bytes = ascii_bytes(msg);
        const std::array<std::span<const std::byte>, 2> chunks {
            std::span<const std::byte>(bytes).first(5U),
            std::span<const std::byte>(bytes).subspan(5U),
        };
        Digest384 streamed {}, oneshot {};
        REQUIRE_EQ(mac->compute(chunks, streamed), Error::none);
        REQUIRE_EQ(provider.hmac_sha384(key, bytes, oneshot), Error::none);
        REQUIRE_EQ(streamed, oneshot);
    }

    // HKDF-SHA384 FIPS 112-bit IKM floor & output bounds.
    std::array<std::byte, 13> short_ikm {};
    Digest384 prk {};
    REQUIRE_EQ(provider.hkdf_extract_sha384(key, short_ikm, prk),
        Error::invalid_key_material);
    std::array<std::byte, 16> salt {};
    REQUIRE_EQ(provider.hkdf_extract_sha384(salt, key, prk), Error::none);
    REQUIRE_EQ(provider.hkdf_expand_sha384(prk, salt, {}),
        Error::invalid_key_material);
}

TEST(peerauth_v2_kat_positive_suites_0x0002_and_0x0003)
{
    const auto& suites = kat_document().at("positive_kat_suites").as_array();
    REQUIRE_EQ(suites.size(), 2U);
    verify_positive_suite(suites[0]);
    verify_positive_suite(suites[1]);
}

TEST(peerauth_v2_kat_group_backup_and_coord)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto& suites = kat_document().at("positive_kat_suites").as_array();

    auto verify_group_kat = [&](const JsonValue& grp_json,
                                const JsonValue& base_suite_json,
                                bool expect_coord) {
        const auto suite =
            static_cast<SuiteId>(grp_json.at("suite_id").as_u64());
        const auto mode_flags =
            static_cast<std::uint32_t>(grp_json.at("mode_flags").as_u64());
        const auto env_m1 =
            hex_to_bytes(grp_json.at("hsv5_env_M1_hex").as_string());
        const auto env_m2 =
            hex_to_bytes(grp_json.at("hsv5_env_M2_hex").as_string());
        const auto env_m3 =
            hex_to_bytes(base_suite_json.at("hsv5_env_M3_hex").as_string());

        Hsv5EnvelopeNegotiation m1_neg {}, m2_neg {};
        REQUIRE_EQ(parse_hsv5_env_negotiation(env_m1, 0x0001U, true, m1_neg),
            Error::none);
        REQUIRE_EQ(parse_hsv5_env_negotiation(env_m2, 0x0002U, true, m2_neg),
            Error::none);
        REQUIRE(m1_neg.group.present && m2_neg.group.present);
        REQUIRE_EQ(m1_neg.group.group_id,
            static_cast<std::uint32_t>(
                grp_json.at("caller_group_id").as_u64()));
        REQUIRE_EQ(m2_neg.group.group_id,
            static_cast<std::uint32_t>(
                grp_json.at("listener_group_id").as_u64()));
        REQUIRE_EQ(m1_neg.group.group_type,
            static_cast<std::uint8_t>(grp_json.at("group_type").as_u64()));
        REQUIRE_EQ(m1_neg.group.group_flags,
            static_cast<std::uint8_t>(grp_json.at("group_flags").as_u64()));
        REQUIRE_EQ(m1_neg.group.member_weight,
            static_cast<std::uint16_t>(grp_json.at("member_weight").as_u64()));
        REQUIRE_EQ(m1_neg.group.has_coord_tlv, expect_coord);
        REQUIRE_EQ(m1_neg.group.coord_tlv_value.size(),
            grp_json.at("group_coord_tlv_len").as_u64());
        if (expect_coord) {
            REQUIRE_EQ(m1_neg.group.coord_tlv_value,
                hex_to_bytes(
                    grp_json.at("group_coord_tlv_value_32B_hex").as_string()));
        }

        Digest384 grp_hash {};
        REQUIRE_EQ(compute_group_ctx_hash(provider, m1_neg.group.group_id,
                       m1_neg.group.group_type, m1_neg.group.group_flags,
                       m1_neg.group.member_weight, m1_neg.group.coord_tlv_value,
                       grp_hash),
            Error::none);
        REQUIRE_EQ(grp_hash,
            hex_to_array<48>(
                grp_json.at("group_ctx_hash_48B_hex").as_string()));

        std::array<std::byte, context_header_size> ctx_hdr {};
        REQUIRE_EQ(
            build_context_header(
                static_cast<std::uint32_t>(
                    base_suite_json.at("caller_sock_id").as_u64()),
                static_cast<std::uint32_t>(
                    base_suite_json.at("listener_discovery_sock_id").as_u64()),
                mode_flags, grp_hash, ctx_hdr),
            Error::none);
        REQUIRE_EQ(ctx_hdr,
            hex_to_array<60>(grp_json.at("ctx_hdr_60B_hex").as_string()));

        M1Body m1 {};
        m1.suite_id = suite;
        m1.mode_flags = mode_flags;
        m1.nonce_c =
            hex_to_array<32>(base_suite_json.at("nonce_C_hex").as_string());
        m1.key_id_c =
            hex_to_array<32>(base_suite_json.at("key_id_C_hex").as_string());
        m1.key_id_l =
            hex_to_array<32>(base_suite_json.at("key_id_L_hex").as_string());
        m1.eph_pk_t_c =
            hex_to_bytes(base_suite_json.at("eph_pk_t_C_hex").as_string());
        m1.eph_ek_pq_c =
            hex_to_bytes(base_suite_json.at("eph_ek_pq_C_hex").as_string());
        m1.auth_pk_t_to_l =
            hex_to_bytes(base_suite_json.at("auth_pk_t_to_L_hex").as_string());
        m1.ct_pq_stat_l =
            hex_to_bytes(base_suite_json.at("ct_pq_statL_hex").as_string());
        std::vector<std::byte> m1_wire;
        REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);

        M2Body m2 {};
        m2.suite_id = suite;
        m2.nonce_l =
            hex_to_array<32>(base_suite_json.at("nonce_L_hex").as_string());
        m2.eph_pk_t_l =
            hex_to_bytes(base_suite_json.at("eph_pk_t_L_hex").as_string());
        m2.ct_pq_eph =
            hex_to_bytes(base_suite_json.at("ct_pq_eph_hex").as_string());
        m2.auth_pk_t_to_c =
            hex_to_bytes(base_suite_json.at("auth_pk_t_to_C_hex").as_string());
        m2.ct_pq_stat_c =
            hex_to_bytes(base_suite_json.at("ct_pq_statC_hex").as_string());
        std::vector<std::byte> m2_no_confirm;
        REQUIRE_EQ(
            encode_m2_body_without_confirm(m2, m2_no_confirm), Error::none);

        KeyScheduleV2 ks(provider);
        Digest384 t1 {}, prk1 {}, t2 {}, k_conf_l {}, m2_conf {}, t3 {},
            k_conf_c {}, m3_conf {};
        REQUIRE_EQ(ks.compute_t1(ctx_hdr, env_m1, m1_wire, t1), Error::none);
        REQUIRE_EQ(t1, hex_to_array<48>(grp_json.at("t1_hex").as_string()));
        REQUIRE_EQ(
            ks.extract_prk1(
                hex_to_array<48>(base_suite_json.at("z_eph_hex").as_string()),
                hex_to_array<48>(base_suite_json.at("z_statL_hex").as_string()),
                prk1),
            Error::none);
        REQUIRE_EQ(
            ks.compute_m2_confirm(env_m2, m2_no_confirm, t2, k_conf_l, m2_conf),
            Error::none);
        REQUIRE_EQ(m2_conf,
            hex_to_array<48>(grp_json.at("m2_confirm_hex").as_string()));

        KeyScheduleV2::MasterIntermediates master {};
        REQUIRE_EQ(
            ks.advance_to_master(
                hex_to_array<48>(base_suite_json.at("z_statC_hex").as_string()),
                false, ascii_bytes(base_suite_json.at("psk_ascii").as_string()),
                m1.nonce_c, m2.nonce_l, &master),
            Error::none);
        REQUIRE_EQ(
            ks.compute_m3_confirm(env_m3, t3, k_conf_c, m3_conf), Error::none);
        REQUIRE_EQ(m3_conf,
            hex_to_array<48>(grp_json.at("m3_confirm_hex").as_string()));
        REQUIRE_EQ(ks.finalize_operational_keys(), Error::none);
        REQUIRE_EQ(ks.keys().t_fin,
            hex_to_array<48>(grp_json.at("t_fin_hex").as_string()));
        REQUIRE_EQ(ks.keys().k_session,
            hex_to_array<48>(grp_json.at("k_session_hex").as_string()));
        REQUIRE_EQ(ks.keys().k_exporter,
            hex_to_array<48>(grp_json.at("k_exporter_hex").as_string()));

        if (!expect_coord) {
            REQUIRE_EQ(
                prk1, hex_to_array<48>(grp_json.at("prk1_hex").as_string()));
            REQUIRE_EQ(t2, hex_to_array<48>(grp_json.at("t2_hex").as_string()));
            REQUIRE_EQ(master.d_secret_1,
                hex_to_array<48>(grp_json.at("d_secret_1_hex").as_string()));
            REQUIRE_EQ(master.prk2,
                hex_to_array<48>(grp_json.at("prk2_hex").as_string()));
            REQUIRE_EQ(master.d_secret_2,
                hex_to_array<48>(grp_json.at("d_secret_2_hex").as_string()));
            REQUIRE_EQ(master.prk_master,
                hex_to_array<48>(grp_json.at("prk_master_hex").as_string()));
            REQUIRE_EQ(t3, hex_to_array<48>(grp_json.at("t3_hex").as_string()));
            REQUIRE_EQ(ks.keys().k_kek_c,
                hex_to_array<32>(grp_json.at("k_kek_C_hex").as_string()));
            REQUIRE_EQ(ks.keys().k_kek_l,
                hex_to_array<32>(grp_json.at("k_kek_L_hex").as_string()));
            REQUIRE_EQ(ks.keys().k_acp1_c,
                hex_to_array<48>(grp_json.at("k_acp1_C_hex").as_string()));
            REQUIRE_EQ(ks.keys().k_acp1_l,
                hex_to_array<48>(grp_json.at("k_acp1_L_hex").as_string()));
        }
    };

    verify_group_kat(
        kat_document().at("group_backup_handshake_kat"), suites[0], false);
    verify_group_kat(
        kat_document().at("group_backup_with_coord_kat"), suites[1], true);
}

TEST(peerauth_v2_kat_aes_gcm_data_plane)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto& s2 = kat_document().at("positive_kat_suites").as_array()[0];
    const auto& gcm = kat_document().at("aes_gcm_data_plane_kat");

    REQUIRE_EQ(gcm.at("default_key_refresh_rate_packets").as_u64(),
        default_refresh_rate);
    REQUIRE_EQ(gcm.at("maximum_sequences_per_sek").as_u64(),
        maximum_sequences_per_sek);

    const auto sek_even = hex_to_array<32>(s2.at("sample_sek_hex").as_string());
    const auto salt_even =
        hex_to_array<16>(s2.at("sample_salt_hex").as_string());
    const auto hdr_r0 =
        hex_to_array<16>(gcm.at("even_wire_hdr_r0_hex").as_string());
    const auto hdr_r1 =
        hex_to_array<16>(gcm.at("even_wire_hdr_r1_retransmit_hex").as_string());
    const auto plain_even =
        hex_to_bytes(gcm.at("even_plaintext_hex").as_string());

    std::array<std::byte, 12> iv_even {};
    std::array<std::byte, 16> aad_r0 {}, aad_r1 {};
    REQUIRE_EQ(make_srt_gcm_iv_v2(
                   static_cast<std::uint32_t>(gcm.at("even_seq_31").as_u64()),
                   salt_even, iv_even),
        Error::none);
    REQUIRE_EQ(
        iv_even, hex_to_array<12>(gcm.at("even_iv_12B_hex").as_string()));
    REQUIRE_EQ(make_srt_gcm_aad_v2(hdr_r0, aad_r0), Error::none);
    REQUIRE_EQ(make_srt_gcm_aad_v2(hdr_r1, aad_r1), Error::none);
    REQUIRE_EQ(aad_r0, aad_r1);
    REQUIRE_EQ(
        aad_r0, hex_to_array<16>(gcm.at("even_aad_r0_masked_hex").as_string()));

    std::vector<std::byte> ct_even(plain_even.size());
    std::array<std::byte, 16> tag_even {};
    REQUIRE_EQ(seal_data_v2(provider, sek_even, salt_even, hdr_r0, plain_even,
                   ct_even, tag_even),
        Error::none);
    REQUIRE_EQ(
        ct_even, hex_to_bytes(gcm.at("even_ciphertext_hex").as_string()));
    REQUIRE_EQ(
        tag_even, hex_to_array<16>(gcm.at("even_gcm_tag_16B_hex").as_string()));

    std::vector<std::byte> dec_even(ct_even.size());
    REQUIRE_EQ(open_data_v2(provider, sek_even, salt_even, hdr_r1, ct_even,
                   tag_even, dec_even),
        Error::none);
    REQUIRE_EQ(dec_even, plain_even);

    // Rotated odd SEK packet.
    const auto sek_odd =
        hex_to_array<32>(s2.at("sample_sek_odd_hex").as_string());
    const auto salt_odd =
        hex_to_array<16>(s2.at("sample_salt_odd_hex").as_string());
    const auto hdr_odd =
        hex_to_array<16>(gcm.at("odd_wire_hdr_r0_hex").as_string());
    const auto plain_odd =
        hex_to_bytes(gcm.at("odd_plaintext_hex").as_string());
    std::array<std::byte, 12> iv_odd {};
    std::array<std::byte, 16> aad_odd {};
    REQUIRE_EQ(make_srt_gcm_iv_v2(
                   static_cast<std::uint32_t>(gcm.at("odd_seq_31").as_u64()),
                   salt_odd, iv_odd),
        Error::none);
    REQUIRE_EQ(iv_odd, hex_to_array<12>(gcm.at("odd_iv_12B_hex").as_string()));
    REQUIRE_EQ(make_srt_gcm_aad_v2(hdr_odd, aad_odd), Error::none);
    REQUIRE_EQ(
        aad_odd, hex_to_array<16>(gcm.at("odd_aad_r0_masked_hex").as_string()));

    std::vector<std::byte> ct_odd(plain_odd.size());
    std::array<std::byte, 16> tag_odd {};
    REQUIRE_EQ(seal_data_v2(provider, sek_odd, salt_odd, hdr_odd, plain_odd,
                   ct_odd, tag_odd),
        Error::none);
    REQUIRE_EQ(ct_odd, hex_to_bytes(gcm.at("odd_ciphertext_hex").as_string()));
    REQUIRE_EQ(
        tag_odd, hex_to_array<16>(gcm.at("odd_gcm_tag_16B_hex").as_string()));
}

TEST(peerauth_v2_kat_km_rotation_live_and_file_modes)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto& s2 = kat_document().at("positive_kat_suites").as_array()[0];
    const auto k_session = hex_to_array<48>(s2.at("k_session_hex").as_string());
    const auto k_kek_c = hex_to_array<32>(s2.at("k_kek_C_hex").as_string());
    const auto caller_id =
        static_cast<std::uint32_t>(s2.at("caller_sock_id").as_u64());
    const auto listener_id =
        static_cast<std::uint32_t>(s2.at("accepted_listener_sock_id").as_u64());
    const auto km_msg_1 = hex_to_array<haicrypt_km_msg_size>(
        s2.at("sample_haicrypt_km_msg_hex").as_string());
    const auto km_mac_1 =
        hex_to_array<48>(s2.at("sample_kmreq_mac_hex").as_string());
    const auto kmrsp_mac_1 =
        hex_to_array<48>(s2.at("sample_kmrsp_mac_hex").as_string());
    const auto km_msg_2 = hex_to_array<haicrypt_km_msg_size>(
        s2.at("sample_haicrypt_km_msg_odd_hex").as_string());
    const auto km_mac_2 =
        hex_to_array<48>(s2.at("sample_kmreq_mac_odd_hex").as_string());
    const auto kmrsp_mac_2 =
        hex_to_array<48>(s2.at("sample_kmrsp_mac_odd_hex").as_string());

    // 1. Live mode (Mode 2) rotation + M2 duplicate KMRSP + Trigger 1 & 2.
    {
        const auto& rot = kat_document().at("km_rotation_loss_recovery_kat");
        Hsv5EnvelopeNegotiation m1_neg {}, m2_neg {};
        REQUIRE_EQ(parse_hsv5_env_negotiation(
                       hex_to_bytes(s2.at("hsv5_env_M1_hex").as_string()),
                       0x0001U, false, m1_neg),
            Error::none);
        REQUIRE_EQ(parse_hsv5_env_negotiation(
                       hex_to_bytes(s2.at("hsv5_env_M2_hex").as_string()),
                       0x0002U, false, m2_neg),
            Error::none);
        const auto dir = derive_direction_retirement_params(m1_neg.flags,
            m1_neg.recv_delay_ms, m1_neg.send_delay_ms, m2_neg.flags,
            m2_neg.recv_delay_ms, m2_neg.send_delay_ms);
        REQUIRE(dir.c2l_late_drop_active);
        REQUIRE_EQ(dir.c2l_tsbpd, rot.at("tsbpd_enabled").as_u64() != 0U);
        REQUIRE_EQ(dir.c2l_eff_latency_ms, rot.at("srto_latency_ms").as_u64());
        const auto retention_ms = compute_live_retention_ms(
            dir.c2l_eff_latency_ms, rot.at("smoothed_rtt_ms").as_u64());
        REQUIRE_EQ(retention_ms, rot.at("retention_duration_ms").as_u64());
        REQUIRE_EQ(compute_live_retention_ms(15000ULL, 100ULL),
            rot.at("high_latency_15s_retention_ms").as_u64());

        const auto km_msg_3 = hex_to_array<haicrypt_km_msg_size>(
            rot.at("gen3_haicrypt_km_msg_hex").as_string());
        const auto km_mac_3 =
            hex_to_array<48>(rot.at("gen3_kmreq_mac_hex").as_string());
        const auto kmrsp_mac_3 =
            hex_to_array<48>(rot.at("gen3_kmrsp_mac_hex").as_string());
        Digest384 check_mac3 {}, check_rsp3 {};
        REQUIRE_EQ(compute_kmreq_v2_mac(provider, k_session, sender_role_caller,
                       listener_id, 3ULL, km_msg_3, check_mac3),
            Error::none);
        REQUIRE_EQ(check_mac3, km_mac_3);
        REQUIRE_EQ(
            compute_kmrsp_v2_mac(provider, k_session, sender_role_listener,
                caller_id, 3ULL, km_status_ok, check_rsp3),
            Error::none);
        REQUIRE_EQ(check_rsp3, kmrsp_mac_3);

        TxKeyRotationV2 tx {};
        tx.late_drop_active = true;
        tx.init_isn(100U);
        RxKeyRotationV2 rx {};
        rx.late_drop_active = true;
        rx.retention_duration_ms = retention_ms;

        REQUIRE_EQ(rx.on_kmreq(provider, 0U, k_session, k_kek_c, listener_id,
                       1ULL, km_msg_1, km_mac_1),
            KmProcessingResult::accepted);
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 1ULL,
                       km_status_ok, kmrsp_mac_1),
            KmProcessingResult::accepted);
        REQUIRE(tx.consume_positions(10ULL));
        // Duplicate KMRSP_V2(1,0) must not reset consumed counter.
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 1ULL,
                       km_status_ok, kmrsp_mac_1),
            KmProcessingResult::ignored);
        REQUIRE_EQ(tx.consumed_sequences_current_sek, 10ULL);

        REQUIRE(tx.consume_positions(61430ULL));
        REQUIRE(tx.start_next_kmreq());
        REQUIRE_EQ(rx.on_kmreq(provider, 900U, k_session, k_kek_c, listener_id,
                       2ULL, km_msg_2, km_mac_2),
            KmProcessingResult::accepted);
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 2ULL,
                       km_status_ok, kmrsp_mac_2),
            KmProcessingResult::accepted);
        REQUIRE(tx.consume_positions(61440ULL));
        REQUIRE(tx.start_next_kmreq());
        REQUIRE(tx.consume_positions(tx.ceiling_per_sek - 61440ULL));
        REQUIRE_EQ(tx.consumed_sequences_current_sek,
            rot.at("gen2_sender_consumed_at_pause").as_u64());
        REQUIRE(!tx.consume_positions(1ULL));

        // Gen 2 packet starts gen 1 retire timer at 1000 + 370 = 1370 ms.
        const auto sek_2 =
            hex_to_array<32>(s2.at("sample_sek_odd_hex").as_string());
        const auto salt_2 =
            hex_to_array<16>(s2.at("sample_salt_odd_hex").as_string());
        std::uint32_t authenticated = 0U;
        for (std::uint32_t i = 0; i < 2U; ++i) {
            const auto hdr_g2 = make_data_hdr(65636U + i, 0x02U, false, 4U + i,
                250000U + i * 1000U, listener_id);
            const auto pt_g2 =
                ascii_bytes("GEN2-PKT-" + std::to_string(65636U + i));
            std::vector<std::byte> ct_g2(pt_g2.size());
            std::array<std::byte, 16> tag_g2 {};
            REQUIRE_EQ(seal_data_v2(provider, sek_2, salt_2, hdr_g2, pt_g2,
                           ct_g2, tag_g2),
                Error::none);
            REQUIRE(rx.on_data(provider, 1000U + i, hdr_g2, ct_g2, tag_g2));
            ++authenticated;
        }
        REQUIRE_EQ(
            authenticated, rot.at("gen2_rx_authenticated_packets").as_u64());
        REQUIRE(rx.slots[0].retiring);
        REQUIRE_EQ(
            rx.slots[0].retire_at_ms, rot.at("gen1_retire_at_ms").as_u64());

        // Early KMREQ_V2(3) at t=1100 dropped.
        REQUIRE_EQ(rx.on_kmreq(provider, 1100U, k_session, k_kek_c, listener_id,
                       3ULL, km_msg_3, km_mac_3),
            KmProcessingResult::ignored);
        // Delayed gen-1 seq 101 at t=1200 decrypts cleanly.
        REQUIRE(rx.on_data(provider, 1200U,
            hex_to_array<16>(rot.at("gen1_delayed_seq101_hdr_hex").as_string()),
            hex_to_bytes(rot.at("gen1_delayed_seq101_ct_hex").as_string()),
            hex_to_array<16>(
                rot.at("gen1_delayed_seq101_tag_hex").as_string())));
        // Tick at t=1370 erases slot[0]; retry KMREQ_V2(3) at t=1400 installs gen 3.
        rx.tick(provider, 1370U);
        REQUIRE(!rx.slots[0].valid);
        REQUIRE_EQ(rx.on_kmreq(provider, 1400U, k_session, k_kek_c, listener_id,
                       3ULL, km_msg_3, km_mac_3),
            KmProcessingResult::accepted);
        REQUIRE_EQ(rx.slots[0].sek,
            hex_to_array<32>(rot.at("gen3_sek_hex").as_string()));
        REQUIRE_EQ(rx.slots[0].salt,
            hex_to_array<16>(rot.at("gen3_salt_hex").as_string()));
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 3ULL,
                       km_status_ok, kmrsp_mac_3),
            KmProcessingResult::accepted);
        REQUIRE(tx.consume_positions(500ULL));
        // Duplicate KMRSP_V2(3,0) preserves consumed == 500.
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 3ULL,
                       km_status_ok, kmrsp_mac_3),
            KmProcessingResult::ignored);
        REQUIRE_EQ(tx.consumed_sequences_current_sek,
            rot.at("gen3_consumed_preserved_on_dup_kmrsp").as_u64());
        // Late gen-1 seq 102 fails GCM tag under gen 3 and drops cleanly.
        REQUIRE(!rx.on_data(provider, 1450U,
            hex_to_array<16>(rot.at("gen1_late_seq102_hdr_hex").as_string()),
            hex_to_bytes(rot.at("gen1_late_seq102_ct_hex").as_string()),
            hex_to_array<16>(rot.at("gen1_late_seq102_tag_hex").as_string())));
        // Resumed gen-3 seq 196708 decrypts to exact plaintext.
        std::vector<std::byte> dec_g3;
        REQUIRE(rx.on_data(provider, 1460U,
            hex_to_array<16>(
                rot.at("gen3_resumed_seq196708_hdr_hex").as_string()),
            hex_to_bytes(rot.at("gen3_resumed_seq196708_ct_hex").as_string()),
            hex_to_array<16>(
                rot.at("gen3_resumed_seq196708_tag_hex").as_string()),
            &dec_g3));
        REQUIRE_EQ(dec_g3,
            hex_to_bytes(
                rot.at("gen3_resumed_seq196708_plain_hex").as_string()));
        rx.erase_all(provider);

        // Trigger 2 (0-packet gen-2 blackhole).
        RxKeyRotationV2 rx_zero {};
        rx_zero.late_drop_active = true;
        rx_zero.retention_duration_ms = retention_ms;
        REQUIRE_EQ(rx_zero.on_kmreq(provider, 0U, k_session, k_kek_c,
                       listener_id, 1ULL, km_msg_1, km_mac_1),
            KmProcessingResult::accepted);
        REQUIRE_EQ(rx_zero.on_kmreq(provider, 900U, k_session, k_kek_c,
                       listener_id, 2ULL, km_msg_2, km_mac_2),
            KmProcessingResult::accepted);
        REQUIRE_EQ(rx_zero.on_kmreq(provider, 1100U, k_session, k_kek_c,
                       listener_id, 3ULL, km_msg_3, km_mac_3),
            KmProcessingResult::ignored);
        REQUIRE(rx_zero.slots[0].retiring
            && rx_zero.slots[0].retire_at_ms == 1470U);
        REQUIRE_EQ(rx_zero.on_kmreq(provider, 1500U, k_session, k_kek_c,
                       listener_id, 3ULL, km_msg_3, km_mac_3),
            KmProcessingResult::accepted);
        rx_zero.erase_all(provider);
    }

    // 2. Reliable file mode (Mode 1) rotation across 15,200 ms burst loss.
    {
        const auto& fm = kat_document().at("km_rotation_file_mode_kat");
        const auto km_msg_3 = hex_to_array<haicrypt_km_msg_size>(
            fm.at("gen3_haicrypt_km_msg_hex").as_string());
        const auto km_mac_3 =
            hex_to_array<48>(fm.at("gen3_kmreq_mac_hex").as_string());
        const auto kmrsp_mac_3 =
            hex_to_array<48>(fm.at("gen3_kmrsp_mac_hex").as_string());

        TxKeyRotationV2 tx {};
        tx.late_drop_active = false;
        tx.init_isn(static_cast<std::uint32_t>(
            (100ULL + (1ULL << 31U) - 61436ULL) & 0x7fffffffULL));
        RxKeyRotationV2 rx {};
        rx.late_drop_active = false;

        REQUIRE_EQ(rx.on_kmreq(provider, 0U, k_session, k_kek_c, listener_id,
                       1ULL, km_msg_1, km_mac_1),
            KmProcessingResult::accepted);
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 1ULL,
                       km_status_ok, kmrsp_mac_1),
            KmProcessingResult::accepted);
        REQUIRE(tx.consume_positions(61436ULL, false));
        REQUIRE(tx.on_authenticated_ack(100U));
        REQUIRE(tx.consume_positions(4ULL, true));
        REQUIRE(tx.start_next_kmreq());
        REQUIRE(tx.on_authenticated_ack(101U));

        REQUIRE_EQ(rx.on_kmreq(provider, 80U, k_session, k_kek_c, listener_id,
                       2ULL, km_msg_2, km_mac_2),
            KmProcessingResult::accepted);
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 2ULL,
                       km_status_ok, kmrsp_mac_2),
            KmProcessingResult::accepted);
        REQUIRE(tx.consume_positions(2ULL, true));
        REQUIRE(tx.consume_positions(tx.ceiling_per_sek - 2ULL, false));
        REQUIRE(!tx.can_emit_next_kmreq());

        // Packet 101 is missing. Hold packets from both generations until
        // the retransmission closes the gap, then release them in order.
        RxDeliveryWindowV2 file_window {};
        REQUIRE_EQ(fm.at("tsbpd_enabled").as_u64(), 0U);
        REQUIRE_EQ(file_window.init(100U, 16U, false), Error::none);
        RxDeliveryWindowV2::DeliveryBatch delivered;
        auto receive_file_packet = [&](std::uint32_t seq) {
            const std::uint8_t kk = seq < 104U ? 1U : 2U;
            const auto& slot = rx.slots[kk - 1U];
            const auto hdr = make_data_hdr(
                seq, kk, false, seq - 99U, seq * 100U, listener_id);
            const auto pt = ascii_bytes("FILE-" + std::to_string(seq));
            std::vector<std::byte> ct(pt.size());
            std::array<std::byte, 16> tag {};
            REQUIRE_EQ(
                seal_data_v2(provider, slot.sek, slot.salt, hdr, pt, ct, tag),
                Error::none);
            REQUIRE(file_window.on_wire_data(
                provider, rx, seq, hdr, ct, tag, delivered));
        };
        receive_file_packet(100U);
        REQUIRE_EQ(delivered.size(), 1U);
        REQUIRE_EQ(delivered.front().seq, 100U);
        REQUIRE_EQ(delivered.front().payload, ascii_bytes("FILE-100"));
        std::size_t delivered_count = delivered.size();
        for (std::uint32_t seq = 102U; seq <= 105U; ++seq) {
            receive_file_packet(seq);
            REQUIRE(delivered.empty());
        }
        REQUIRE_EQ(file_window.rx_next_seq, 101U);

        // 15,200 ms elapses: Mode 1 never timer-erases slot[0].
        rx.tick(provider, fm.at("rexmit_arrival_ms").as_u64());
        REQUIRE(rx.slots[0].valid && rx.slots[0].km_seq == 1ULL);
        REQUIRE(file_window.on_wire_data(provider, rx,
            fm.at("rexmit_arrival_ms").as_u64(),
            hex_to_array<16>(
                fm.at("gen1_rexmit_seq101_r1_hdr_hex").as_string()),
            hex_to_bytes(fm.at("gen1_rexmit_seq101_ct_hex").as_string()),
            hex_to_array<16>(fm.at("gen1_rexmit_seq101_tag_hex").as_string()),
            delivered));
        REQUIRE_EQ(delivered.size(), 5U);
        delivered_count += delivered.size();
        REQUIRE_EQ(delivered.front().seq, 101U);
        REQUIRE_EQ(delivered.front().payload,
            hex_to_bytes(fm.at("gen1_rexmit_seq101_plain_hex").as_string()));
        for (std::size_t i = 1U; i < delivered.size(); ++i) {
            REQUIRE_EQ(delivered[i].seq, 101U + i);
            REQUIRE_EQ(delivered[i].payload,
                ascii_bytes("FILE-" + std::to_string(101U + i)));
        }
        REQUIRE(file_window.loss_list.empty() && file_window.rx_buf.empty());

        REQUIRE_EQ(file_window.rx_next_seq,
            fm.at("cumulative_ack_seq_unblocking_kmreq3").as_u64());
        REQUIRE(tx.on_authenticated_ack(file_window.rx_next_seq));
        REQUIRE(tx.old_gen_drained() && tx.start_next_kmreq());
        REQUIRE_EQ(rx.on_kmreq(provider, 15220U, k_session, k_kek_c,
                       listener_id, 3ULL, km_msg_3, km_mac_3),
            KmProcessingResult::accepted);
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 3ULL,
                       km_status_ok, kmrsp_mac_3),
            KmProcessingResult::accepted);
        REQUIRE_EQ(rx.slots[0].sek,
            hex_to_array<32>(fm.at("gen3_sek_hex").as_string()));
        REQUIRE_EQ(rx.slots[0].salt,
            hex_to_array<16>(fm.at("gen3_salt_hex").as_string()));
        REQUIRE(file_window.on_wire_data(provider, rx, 15230U,
            hex_to_array<16>(fm.at("gen3_seq106_hdr_hex").as_string()),
            hex_to_bytes(fm.at("gen3_seq106_ct_hex").as_string()),
            hex_to_array<16>(fm.at("gen3_seq106_tag_hex").as_string()),
            delivered));
        REQUIRE_EQ(delivered.size(), 1U);
        REQUIRE_EQ(delivered.front().seq, 106U);
        REQUIRE_EQ(delivered.front().payload,
            hex_to_bytes(fm.at("gen3_seq106_plain_hex").as_string()));
        delivered_count += delivered.size();
        REQUIRE_EQ(delivered_count, fm.at("delivered_in_order_count").as_u64());
        rx.erase_all(provider);
    }
}

TEST(peerauth_v2_kat_km_rotation_wrap_and_bidirectional)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto& s2 = kat_document().at("positive_kat_suites").as_array()[0];
    const auto& wb =
        kat_document().at("km_rotation_wrap_and_bidirectional_mode_kat");

    const auto caller_id =
        static_cast<std::uint32_t>(s2.at("caller_sock_id").as_u64());
    const auto disc_id = static_cast<std::uint32_t>(
        s2.at("listener_discovery_sock_id").as_u64());
    const auto listener_id =
        static_cast<std::uint32_t>(s2.at("accepted_listener_sock_id").as_u64());
    const auto env_m1 = hex_to_bytes(wb.at("hsv5_env_M1_hex").as_string());
    const auto env_m2 = hex_to_bytes(wb.at("hsv5_env_M2_hex").as_string());
    const auto env_m3 = hex_to_bytes(wb.at("hsv5_env_M3_hex").as_string());

    // 1. Wire-envelope parsing + negative parser boundary checks (D8-M-1, D9-L-2).
    Hsv5EnvelopeNegotiation m1_neg {}, m2_neg {}, tmp_neg {};
    REQUIRE_EQ(parse_hsv5_env_negotiation(env_m1, 0x0001U, false, m1_neg),
        Error::none);
    REQUIRE_EQ(parse_hsv5_env_negotiation(env_m2, 0x0002U, false, m2_neg),
        Error::none);
    REQUIRE_EQ(m1_neg.flags, wb.at("hsreq_flags_C").as_u64());
    REQUIRE_EQ(m2_neg.flags, wb.at("hsrsp_flags_L").as_u64());
    REQUIRE_EQ(m1_neg.initial_seq_31, wb.at("c2l_initial_isn").as_u64());
    REQUIRE_EQ(m2_neg.initial_seq_31, wb.at("l2c_initial_isn").as_u64());

    REQUIRE(parse_hsv5_env_negotiation(env_m1, 0x0002U, false, tmp_neg)
        != Error::none);
    REQUIRE(parse_hsv5_env_negotiation(env_m2, 0x0001U, false, tmp_neg)
        != Error::none);
    REQUIRE(parse_hsv5_env_negotiation(env_m3, 0x0001U, false, tmp_neg)
        != Error::none);
    auto bad_fc = env_m1;
    bad_fc.at(16) = std::byte {0x40};
    bad_fc.at(17) = bad_fc.at(18) = bad_fc.at(19) = std::byte {0x00};
    REQUIRE(parse_hsv5_env_negotiation(bad_fc, 0x0001U, false, tmp_neg)
        != Error::none);
    bad_fc.at(16) = std::byte {0x00};
    REQUIRE(parse_hsv5_env_negotiation(bad_fc, 0x0001U, false, tmp_neg)
        != Error::none);

    const auto dir = derive_direction_retirement_params(m1_neg.flags,
        m1_neg.recv_delay_ms, m1_neg.send_delay_ms, m2_neg.flags,
        m2_neg.recv_delay_ms, m2_neg.send_delay_ms);
    REQUIRE_EQ(dir.c2l_tsbpd, wb.at("c2l_tsbpd").as_u64() != 0U);
    REQUIRE_EQ(
        dir.c2l_late_drop_active, wb.at("c2l_late_drop_active").as_u64() != 0U);
    REQUIRE_EQ(dir.c2l_eff_latency_ms, wb.at("c2l_eff_latency_ms").as_u64());
    REQUIRE_EQ(dir.l2c_tsbpd, wb.at("l2c_tsbpd").as_u64() != 0U);
    REQUIRE_EQ(
        dir.l2c_late_drop_active, wb.at("l2c_late_drop_active").as_u64() != 0U);
    REQUIRE_EQ(dir.l2c_eff_latency_ms, wb.at("l2c_eff_latency_ms").as_u64());
    const auto l2c_ret_ms =
        compute_live_retention_ms(dir.l2c_eff_latency_ms, 25ULL);
    REQUIRE_EQ(l2c_ret_ms, wb.at("l2c_retention_duration_ms").as_u64());

    // 2. Derive full 0x33, 0x13, and 0x23 handshakes from the dedicated transcripts.
    auto derive_custom = [&](std::uint32_t mf) {
        std::array<std::byte, context_header_size> ctx_hdr {};
        REQUIRE_EQ(
            build_context_header(caller_id, disc_id, mf,
                hex_to_array<48>(s2.at("group_ctx_hash_hex").as_string()),
                ctx_hdr),
            Error::none);
        M1Body m1 {};
        m1.suite_id = SuiteId::x25519_mlkem768_sha384;
        m1.mode_flags = mf;
        m1.nonce_c = hex_to_array<32>(s2.at("nonce_C_hex").as_string());
        m1.key_id_c = hex_to_array<32>(s2.at("key_id_C_hex").as_string());
        m1.key_id_l = hex_to_array<32>(s2.at("key_id_L_hex").as_string());
        m1.eph_pk_t_c = hex_to_bytes(s2.at("eph_pk_t_C_hex").as_string());
        m1.eph_ek_pq_c = hex_to_bytes(s2.at("eph_ek_pq_C_hex").as_string());
        m1.auth_pk_t_to_l =
            hex_to_bytes(s2.at("auth_pk_t_to_L_hex").as_string());
        m1.ct_pq_stat_l = hex_to_bytes(s2.at("ct_pq_statL_hex").as_string());
        std::vector<std::byte> m1_wire;
        REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);

        M2Body m2 {};
        m2.suite_id = SuiteId::x25519_mlkem768_sha384;
        m2.nonce_l = hex_to_array<32>(s2.at("nonce_L_hex").as_string());
        m2.eph_pk_t_l = hex_to_bytes(s2.at("eph_pk_t_L_hex").as_string());
        m2.ct_pq_eph = hex_to_bytes(s2.at("ct_pq_eph_hex").as_string());
        m2.auth_pk_t_to_c =
            hex_to_bytes(s2.at("auth_pk_t_to_C_hex").as_string());
        m2.ct_pq_stat_c = hex_to_bytes(s2.at("ct_pq_statC_hex").as_string());
        std::vector<std::byte> m2_nc;
        REQUIRE_EQ(encode_m2_body_without_confirm(m2, m2_nc), Error::none);

        KeyScheduleV2 ks(provider);
        Digest384 t1 {}, prk1 {}, t2 {}, kcl {}, m2c {}, t3 {}, kcc {}, m3c {};
        REQUIRE_EQ(ks.compute_t1(ctx_hdr, env_m1, m1_wire, t1), Error::none);
        REQUIRE_EQ(
            ks.extract_prk1(hex_to_array<48>(s2.at("z_eph_hex").as_string()),
                hex_to_array<48>(s2.at("z_statL_hex").as_string()), prk1),
            Error::none);
        REQUIRE_EQ(
            ks.compute_m2_confirm(env_m2, m2_nc, t2, kcl, m2c), Error::none);
        REQUIRE_EQ(ks.advance_to_master(
                       hex_to_array<48>(s2.at("z_statC_hex").as_string()),
                       false, ascii_bytes(s2.at("psk_ascii").as_string()),
                       m1.nonce_c, m2.nonce_l),
            Error::none);
        REQUIRE_EQ(ks.compute_m3_confirm(env_m3, t3, kcc, m3c), Error::none);
        REQUIRE_EQ(ks.finalize_operational_keys(), Error::none);
        return std::tuple {m2c, m3c, ks.keys()};
    };

    const auto [m2_33, m3_33, keys_33] = derive_custom(0x33U);
    REQUIRE_EQ(m2_33, hex_to_array<48>(wb.at("m2_confirm_hex").as_string()));
    REQUIRE_EQ(m3_33, hex_to_array<48>(wb.at("m3_confirm_hex").as_string()));
    REQUIRE_EQ(keys_33.t_fin, hex_to_array<48>(wb.at("t_fin_hex").as_string()));
    REQUIRE_EQ(keys_33.k_session,
        hex_to_array<48>(wb.at("k_session_hex").as_string()));
    REQUIRE_EQ(
        keys_33.k_kek_c, hex_to_array<32>(wb.at("k_kek_C_hex").as_string()));
    REQUIRE_EQ(
        keys_33.k_kek_l, hex_to_array<32>(wb.at("k_kek_L_hex").as_string()));

    const auto [m2_13, m3_13, keys_13] = derive_custom(0x13U);
    const auto [m2_23, m3_23, keys_23] = derive_custom(0x23U);
    (void)m2_13;
    (void)m3_13;
    (void)m2_23;
    (void)m3_23;
    REQUIRE_EQ(keys_13.t_fin,
        hex_to_array<48>(wb.at("mode_0x13_t_fin_hex").as_string()));
    REQUIRE_EQ(keys_23.t_fin,
        hex_to_array<48>(wb.at("mode_0x23_t_fin_hex").as_string()));

    auto make_km = [&](std::span<const std::byte, 32> kek, std::uint8_t kk,
                       const std::string& sek_lbl,
                       const std::string& salt_lbl) {
        const auto sek_v = deterministic_seed_kat(provider, sek_lbl, 32U);
        const auto salt_v = deterministic_seed_kat(provider, salt_lbl, 16U);
        Key32 sek {};
        Salt16 salt {};
        std::copy_n(sek_v.begin(), 32U, sek.begin());
        std::copy_n(salt_v.begin(), 16U, salt.begin());
        std::array<std::byte, 40> wrapped {};
        std::size_t written = 0U;
        REQUIRE_EQ(provider.wrap_key(kek, sek, wrapped, written), Error::none);
        std::array<std::byte, haicrypt_km_msg_size> msg {};
        REQUIRE_EQ(
            build_haicrypt_km_msg_v2(kk, salt, wrapped, msg), Error::none);
        return std::tuple {sek, salt, msg};
    };

    const auto [sek_c1, salt_c1, msg_c1] = make_km(keys_33.k_kek_c, 0x01U,
        "S2:wrap_c2l:sek_even_1", "S2:wrap_c2l:salt_even_1");
    const auto [sek_c2, salt_c2, msg_c2] = make_km(keys_33.k_kek_c, 0x02U,
        "S2:wrap_c2l:sek_odd_2", "S2:wrap_c2l:salt_odd_2");
    const auto [sek_c3, salt_c3, msg_c3] = make_km(keys_33.k_kek_c, 0x01U,
        "S2:wrap_c2l:sek_even_3", "S2:wrap_c2l:salt_even_3");
    (void)sek_c2;
    (void)salt_c2;
    (void)sek_c3;
    (void)salt_c3;
    const auto [l2c_sek1, l2c_salt1, l2c_msg1] = make_km(
        keys_33.k_kek_l, 0x01U, "S2:wrap_l2c:sek1", "S2:wrap_l2c:salt1");
    const auto [l2c_sek2, l2c_salt2, l2c_msg2] = make_km(
        keys_33.k_kek_l, 0x02U, "S2:wrap_l2c:sek2", "S2:wrap_l2c:salt2");
    const auto [l2c_sek3, l2c_salt3, l2c_msg3] = make_km(
        keys_33.k_kek_l, 0x01U, "S2:wrap_l2c:sek3", "S2:wrap_l2c:salt3");
    (void)l2c_sek2;
    (void)l2c_salt2;
    (void)l2c_sek3;
    (void)l2c_salt3;

    REQUIRE_EQ(msg_c3,
        hex_to_array<haicrypt_km_msg_size>(
            wb.at("c2l_gen3_haicrypt_km_msg_hex").as_string()));
    REQUIRE_EQ(l2c_msg3,
        hex_to_array<haicrypt_km_msg_size>(
            wb.at("l2c_gen3_haicrypt_km_msg_hex").as_string()));

    auto kmreq_mac = [&](std::span<const std::byte, 48> ks_key,
                         std::uint8_t role, std::uint32_t dst,
                         std::uint64_t seq,
                         std::span<const std::byte, haicrypt_km_msg_size> msg) {
        Digest384 out {};
        REQUIRE_EQ(
            compute_kmreq_v2_mac(provider, ks_key, role, dst, seq, msg, out),
            Error::none);
        return out;
    };
    auto kmrsp_mac = [&](std::span<const std::byte, 48> ks_key,
                         std::uint8_t role, std::uint32_t dst,
                         std::uint64_t seq) {
        Digest384 out {};
        REQUIRE_EQ(compute_kmrsp_v2_mac(
                       provider, ks_key, role, dst, seq, km_status_ok, out),
            Error::none);
        return out;
    };

    REQUIRE_EQ(kmreq_mac(keys_33.k_session, sender_role_caller, listener_id,
                   3ULL, msg_c3),
        hex_to_array<48>(wb.at("c2l_gen3_kmreq_mac_hex").as_string()));
    REQUIRE_EQ(kmreq_mac(keys_33.k_session, sender_role_listener, caller_id,
                   3ULL, l2c_msg3),
        hex_to_array<48>(wb.at("l2c_gen3_kmreq_mac_hex").as_string()));

    // Verify 0x13 and 0x23 KM MACs and disabled-direction rejections.
    {
        const auto [u1, u2, m13_msg] = make_km(keys_13.k_kek_c, 0x01U,
            "S2:wrap_c2l:sek_even_1", "S2:wrap_c2l:salt_even_1");
        (void)u1;
        (void)u2;
        REQUIRE_EQ(kmreq_mac(keys_13.k_session, sender_role_caller, listener_id,
                       1ULL, m13_msg),
            hex_to_array<48>(wb.at("mode_0x13_kmreq_mac_hex").as_string()));
        REQUIRE_EQ(
            kmrsp_mac(keys_13.k_session, sender_role_listener, caller_id, 1ULL),
            hex_to_array<48>(wb.at("mode_0x13_kmrsp_mac_hex").as_string()));
        const auto [v1, v2, m23_msg] = make_km(
            keys_23.k_kek_l, 0x01U, "S2:wrap_l2c:sek1", "S2:wrap_l2c:salt1");
        (void)v1;
        (void)v2;
        REQUIRE_EQ(kmreq_mac(keys_23.k_session, sender_role_listener, caller_id,
                       1ULL, m23_msg),
            hex_to_array<48>(wb.at("mode_0x23_kmreq_mac_hex").as_string()));
        REQUIRE_EQ(
            kmrsp_mac(keys_23.k_session, sender_role_caller, listener_id, 1ULL),
            hex_to_array<48>(wb.at("mode_0x23_kmrsp_mac_hex").as_string()));
    }

    // 3. Asymmetric publication gate, early DATA drop in Keys, wrap-around Mode 1
    //    (C->L), Mode 2 contiguous & wrap DROPREQ (L->C), and 2^30-1 half-range.
    EndpointPublicationGate caller_pub(true, 0x33U);
    EndpointPublicationGate listener_pub(false, 0x33U);
    caller_pub.on_handshake_confirmed();
    listener_pub.on_handshake_confirmed();

    TxKeyRotationV2 tx_c2l {}, tx_l2c {};
    tx_c2l.late_drop_active = false;
    tx_c2l.init_isn(m1_neg.initial_seq_31);
    tx_c2l.publication_gate = &caller_pub;
    tx_l2c.late_drop_active = true;
    tx_l2c.init_isn(m2_neg.initial_seq_31);
    tx_l2c.publication_gate = &listener_pub;

    // D10-L-1: Mode 1 rejects ttl==0 and ttl>0; Mode 2 accepts all.
    REQUIRE(tx_c2l.can_queue_message(-1) && !tx_c2l.can_queue_message(0)
        && !tx_c2l.can_queue_message(50));
    REQUIRE(tx_l2c.can_queue_message(-1) && tx_l2c.can_queue_message(0)
        && tx_l2c.can_queue_message(50));

    RxKeyRotationV2 rx_c2l {}, rx_l2c {};
    rx_c2l.late_drop_active = false;
    rx_c2l.publication_gate = &listener_pub;
    rx_l2c.late_drop_active = true;
    rx_l2c.retention_duration_ms = l2c_ret_ms;
    rx_l2c.publication_gate = &caller_pub;

    RxDeliveryWindowV2 c2l_win {}, l2c_win {};
    REQUIRE_EQ(c2l_win.init(m1_neg.initial_seq_31, m2_neg.flow_window_size,
                   false, &listener_pub),
        Error::none);
    REQUIRE_EQ(l2c_win.init(m2_neg.initial_seq_31, m1_neg.flow_window_size,
                   true, &caller_pub),
        Error::none);

    REQUIRE_EQ(rx_c2l.on_kmreq(provider, 0U, keys_33.k_session, keys_33.k_kek_c,
                   listener_id, 1ULL, msg_c1,
                   kmreq_mac(keys_33.k_session, sender_role_caller, listener_id,
                       1ULL, msg_c1),
                   sender_role_caller),
        KmProcessingResult::accepted);
    REQUIRE_EQ(
        tx_c2l.on_kmrsp(provider, keys_33.k_session, caller_id, 1ULL,
            km_status_ok,
            kmrsp_mac(keys_33.k_session, sender_role_listener, caller_id, 1ULL),
            sender_role_listener),
        KmProcessingResult::accepted);
    REQUIRE_EQ(!caller_pub.connected() && !listener_pub.connected(),
        wb.at("full_duplex_premature_connected_blocked").as_u64() != 0U);
    REQUIRE(!tx_c2l.consume_positions(1ULL, true));

    // Caller installs L->C gen 1 -> Caller Connected, Listener still Keys.
    REQUIRE_EQ(rx_l2c.on_kmreq(provider, 2U, keys_33.k_session, keys_33.k_kek_l,
                   caller_id, 1ULL, l2c_msg1,
                   kmreq_mac(keys_33.k_session, sender_role_listener, caller_id,
                       1ULL, l2c_msg1),
                   sender_role_listener),
        KmProcessingResult::accepted);
    REQUIRE(caller_pub.connected() && !listener_pub.connected());

    // Early DATA dropped by still-Keys Listener with zero mutation.
    REQUIRE(tx_c2l.consume_positions(1ULL, true));
    const auto early_hdr =
        make_data_hdr(0x7fff1001U, 0x01U, false, 1U, 40000U, listener_id);
    const auto early_pt = ascii_bytes("EARLY-C2L-PKT-WHILE-LISTENER-KEYS-0");
    std::vector<std::byte> early_ct(early_pt.size());
    std::array<std::byte, 16> early_tg {};
    REQUIRE_EQ(seal_data_v2(provider, sek_c1, salt_c1, early_hdr, early_pt,
                   early_ct, early_tg),
        Error::none);
    RxDeliveryWindowV2::DeliveryBatch delivered;
    REQUIRE_EQ(!c2l_win.on_wire_data(provider, rx_c2l, 5U, early_hdr, early_ct,
                   early_tg, delivered),
        wb.at("early_data_in_keys_dropped").as_u64() != 0U);
    REQUIRE(delivered.empty() && c2l_win.rx_buf.empty()
        && c2l_win.loss_list.empty() && c2l_win.rx_next_seq == 0x7fff1001U);

    // Listener receives L->C KMRSP_V2(1,0) -> BOTH Connected.
    REQUIRE_EQ(
        tx_l2c.on_kmrsp(provider, keys_33.k_session, listener_id, 1ULL,
            km_status_ok,
            kmrsp_mac(keys_33.k_session, sender_role_caller, listener_id, 1ULL),
            sender_role_caller),
        KmProcessingResult::accepted);
    REQUIRE(listener_pub.connected());

    // Track the last two pre-wrap and first three post-wrap positions in gen 1.
    // ACK 0 must keep 0..2 outstanding until the post-wrap ACK drains them.
    REQUIRE(
        tx_c2l.consume_positions(seq_dist_31(tx_c2l.next_tx_seq, 0x7ffffffeU)));
    REQUIRE(tx_c2l.consume_positions(5U, true));
    REQUIRE(tx_c2l.start_next_kmreq());
    REQUIRE_EQ(rx_c2l.on_kmreq(provider, 10U, keys_33.k_session,
                   keys_33.k_kek_c, listener_id, 2ULL, msg_c2,
                   kmreq_mac(keys_33.k_session, sender_role_caller, listener_id,
                       2ULL, msg_c2)),
        KmProcessingResult::accepted);
    REQUIRE_EQ(tx_c2l.on_kmrsp(provider, keys_33.k_session, caller_id, 2ULL,
                   km_status_ok,
                   kmrsp_mac(keys_33.k_session, sender_role_listener, caller_id,
                       2ULL)),
        KmProcessingResult::accepted);
    REQUIRE(tx_c2l.on_authenticated_ack(
        static_cast<std::uint32_t>(wb.at("pre_wrap_ack_seq").as_u64())));
    REQUIRE_EQ(tx_c2l.unacked_prev_gen_seqs.size(), 5U);

    // Verify wrap-around R=1 retransmissions from JSON open cleanly at 5,000 ms & 15,200 ms.
    rx_c2l.tick(provider, wb.at("rexmit_7ffffffe_arrival_ms").as_u64());
    REQUIRE(rx_c2l.slots[0].valid);
    REQUIRE(rx_c2l.on_data(provider,
        wb.at("rexmit_7ffffffe_arrival_ms").as_u64(),
        hex_to_array<16>(wb.at("gen1_rexmit_7ffffffe_r1_hdr_hex").as_string()),
        hex_to_bytes(wb.at("gen1_rexmit_7ffffffe_ct_hex").as_string()),
        hex_to_array<16>(wb.at("gen1_rexmit_7ffffffe_tag_hex").as_string())));
    REQUIRE(rx_c2l.on_data(provider,
        wb.at("rexmit_00000000_arrival_ms").as_u64(),
        hex_to_array<16>(wb.at("gen1_rexmit_00000000_r1_hdr_hex").as_string()),
        hex_to_bytes(wb.at("gen1_rexmit_00000000_ct_hex").as_string()),
        hex_to_array<16>(wb.at("gen1_rexmit_00000000_tag_hex").as_string())));

    REQUIRE(tx_c2l.on_authenticated_ack(
        static_cast<std::uint32_t>(wb.at("exact_wrap_ack_seq").as_u64())));
    const std::set<std::uint32_t> outstanding {0U, 1U, 2U};
    REQUIRE_EQ(tx_c2l.unacked_prev_gen_seqs, outstanding);
    REQUIRE(tx_c2l.on_authenticated_ack(
        static_cast<std::uint32_t>(wb.at("post_wrap_drain_ack_seq").as_u64())));
    REQUIRE(tx_c2l.old_gen_drained());

    // Mode 1 receiver rejects DROPREQ; Mode 2 receiver enforces gap contiguity & wrap window edge.
    REQUIRE(
        !c2l_win.on_authenticated_dropreq(0x7fff1001U, 0x7fff1001U, delivered));

    const auto l2c_isn = m2_neg.initial_seq_31;
    auto seal_l2c = [&](std::uint32_t seq, bool rexmit, std::uint32_t msg_no) {
        const auto pt = ascii_bytes("L2C-MODE2-PKT-" + std::to_string(seq));
        const auto hdr = make_data_hdr(
            seq, 0x01U, rexmit, msg_no, 70000U + msg_no * 100U, caller_id);
        std::vector<std::byte> ct(pt.size());
        std::array<std::byte, 16> tg {};
        REQUIRE_EQ(seal_data_v2(provider, l2c_sek1, l2c_salt1, hdr, pt, ct, tg),
            Error::none);
        return std::tuple {hdr, ct, tg};
    };
    {
        const auto [h1, c1, t1] = seal_l2c(l2c_isn + 1U, false, 2U);
        REQUIRE(
            l2c_win.on_wire_data(provider, rx_l2c, 20U, h1, c1, t1, delivered));
        REQUIRE(delivered.empty());
        REQUIRE(
            l2c_win.on_wire_data(provider, rx_l2c, 21U, h1, c1, t1, delivered));
        REQUIRE(delivered.empty() && l2c_win.rx_buf.size() == 1U);
        REQUIRE(l2c_win.on_authenticated_dropreq(
            l2c_isn + 2U, l2c_isn + 3U, delivered));
        REQUIRE(delivered.empty());
        const auto [h2, c2, t2] = seal_l2c(l2c_isn + 2U, false, 3U);
        REQUIRE(
            l2c_win.on_wire_data(provider, rx_l2c, 22U, h2, c2, t2, delivered));
        REQUIRE(delivered.empty() && l2c_win.rx_buf.size() == 1U);
        REQUIRE_EQ(
            l2c_win.rx_next_seq, wb.at("mode2_dropreq_gap_held_seq").as_u64());
        const auto [h4, c4, t4] = seal_l2c(l2c_isn + 4U, false, 5U);
        const auto [h0, c0, t0] = seal_l2c(l2c_isn, true, 1U);
        REQUIRE(
            l2c_win.on_wire_data(provider, rx_l2c, 25U, h4, c4, t4, delivered));
        REQUIRE(delivered.empty());
        REQUIRE(
            l2c_win.on_wire_data(provider, rx_l2c, 30U, h0, c0, t0, delivered));
        REQUIRE_EQ(delivered.size(), 3U);
        REQUIRE_EQ(delivered[0].seq, l2c_isn);
        REQUIRE_EQ(delivered[1].seq, l2c_isn + 1U);
        REQUIRE_EQ(delivered[2].seq, l2c_isn + 4U);
        for (const auto& packet : delivered) {
            REQUIRE_EQ(packet.payload,
                ascii_bytes("L2C-MODE2-PKT-" + std::to_string(packet.seq)));
        }
        REQUIRE_EQ(l2c_win.rx_next_seq,
            wb.at("mode2_dropreq_contiguous_advance_seq").as_u64());
        REQUIRE(!l2c_win.on_wire_data(
            provider, rx_l2c, 31U, h0, c0, t0, delivered));
        REQUIRE(delivered.empty());
    }

    // A wrapping DROPREQ closes a gap and releases the buffered packet at 2.
    {
        REQUIRE_EQ(l2c_win.init(
                       0x7ffffffeU, m1_neg.flow_window_size, true, &caller_pub),
            Error::none);
        const auto [hdr, ct, tag] = seal_l2c(2U, false, 6U);
        REQUIRE(l2c_win.on_wire_data(
            provider, rx_l2c, 32U, hdr, ct, tag, delivered));
        REQUIRE(delivered.empty());
        REQUIRE(l2c_win.on_authenticated_dropreq(0x7ffffffeU, 1U, delivered));
        REQUIRE_EQ(delivered.size(), 1U);
        REQUIRE_EQ(delivered.front().seq, 2U);
        REQUIRE_EQ(delivered.front().payload, ascii_bytes("L2C-MODE2-PKT-2"));
        REQUIRE_EQ(l2c_win.rx_next_seq,
            wb.at("mode2_dropreq_wrap_contiguous_advance_seq").as_u64());
        REQUIRE(l2c_win.rx_buf.empty() && l2c_win.loss_list.empty()
            && l2c_win.dropped_seqs.empty());

        const auto edge = static_cast<std::uint32_t>(
            wb.at("mode2_window_edge_max_offset").as_u64());
        const auto last = l2c_win.rx_next_seq + edge;
        const auto [outside_hdr, outside_ct, outside_tag] =
            seal_l2c(last + 1U, false, 8U);
        REQUIRE(!l2c_win.on_wire_data(provider, rx_l2c, 33U, outside_hdr,
            outside_ct, outside_tag, delivered));
        REQUIRE(delivered.empty() && l2c_win.rx_buf.empty()
            && l2c_win.loss_list.empty());
        const auto [edge_hdr, edge_ct, edge_tag] = seal_l2c(last, false, 7U);
        REQUIRE(l2c_win.on_wire_data(
            provider, rx_l2c, 34U, edge_hdr, edge_ct, edge_tag, delivered));
        REQUIRE(delivered.empty() && l2c_win.rx_buf.count(last) == 1U);
        REQUIRE_EQ(l2c_win.loss_list.size(), edge);
    }

    // Half-range boundary 2^30 - 1 accepted vs 2^30 & UINT64_MAX rejected.
    TxKeyRotationV2 tx_hr {};
    tx_hr.late_drop_active = true;
    tx_hr.effective_refresh_rate = maximum_refresh_rate;
    tx_hr.effective_preannounce = minimum_preannounce;
    tx_hr.ceiling_per_sek = maximum_sequences_per_sek;
    tx_hr.init_isn(0x7ffffff0U);
    REQUIRE_EQ(tx_hr.on_kmrsp(provider, keys_33.k_session, caller_id, 1ULL,
                   km_status_ok,
                   kmrsp_mac(keys_33.k_session, sender_role_listener, caller_id,
                       1ULL)),
        KmProcessingResult::accepted);
    REQUIRE(tx_hr.consume_positions(1ULL, true));
    REQUIRE(tx_hr.consume_positions(maximum_refresh_rate - 1ULL, false));
    REQUIRE(tx_hr.start_next_kmreq());
    REQUIRE_EQ(tx_hr.on_kmrsp(provider, keys_33.k_session, caller_id, 2ULL,
                   km_status_ok,
                   kmrsp_mac(keys_33.k_session, sender_role_listener, caller_id,
                       2ULL)),
        KmProcessingResult::accepted);
    REQUIRE(tx_hr.consume_positions(maximum_refresh_rate - 1ULL, false));
    REQUIRE_EQ(seq_dist_31(tx_hr.snd_una_seq, tx_hr.next_tx_seq),
        wb.at("half_range_max_span_accepted").as_u64());
    REQUIRE_EQ(!tx_hr.consume_positions(1ULL, false),
        wb.at("half_range_overflow_rejected").as_u64() != 0U);
    REQUIRE(!tx_hr.consume_positions(
        std::numeric_limits<std::uint64_t>::max(), false));
    REQUIRE(!tx_hr.on_authenticated_ack(0x3ffffff0U));
    REQUIRE(tx_hr.on_authenticated_ack(0x3fffffefU) && tx_hr.old_gen_drained());
    REQUIRE(tx_hr.consume_positions(1ULL, false));

    rx_c2l.erase_all(provider);
    rx_l2c.erase_all(provider);
}

TEST(peerauth_v2_kat_sim_binding_set_2)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto& suites = kat_document().at("positive_kat_suites").as_array();
    const auto& bs_json = kat_document().at("sim_binding_set_2_kat");

    SimBindingSet2 bs {};
    bs.workspace_id = bs_json.at("workspace_id").as_string();
    bs.binding_set_id = bs_json.at("binding_set_id").as_string();
    bs.binding_generation = bs_json.at("binding_generation").as_u64();
    bs.state = 1U;
    bs.not_after_unix_sec = 1800000000ULL;

    SimBindingKeyEntry2 e2 {};
    e2.suite_id = SuiteId::x25519_mlkem768_sha384;
    e2.key_id = hex_to_array<32>(suites[0].at("key_id_C_hex").as_string());
    e2.static_pk_t =
        hex_to_bytes(suites[0].at("static_pk_t_C_hex").as_string());
    e2.static_ek_pq =
        hex_to_bytes(suites[0].at("static_ek_pq_C_hex").as_string());

    SimBindingKeyEntry2 e3 {};
    e3.suite_id = SuiteId::p384_mlkem1024_sha384;
    e3.key_id = hex_to_array<32>(suites[1].at("key_id_C_hex").as_string());
    e3.static_pk_t =
        hex_to_bytes(suites[1].at("static_pk_t_C_hex").as_string());
    e3.static_ek_pq =
        hex_to_bytes(suites[1].at("static_ek_pq_C_hex").as_string());

    bs.keys = {e2, e3};

    std::vector<std::byte> serialized;
    Digest384 digest {};
    REQUIRE_EQ(serialize_sim_binding_set_2(provider, bs, serialized, &digest),
        Error::none);
    REQUIRE_EQ(serialized.size(), bs_json.at("serialized_bytes").as_u64());
    REQUIRE_EQ(
        serialized, hex_to_bytes(bs_json.at("serialized_hex").as_string()));
    REQUIRE_EQ(digest,
        hex_to_array<48>(bs_json.at("canonical_sha384_hex").as_string()));

    SimBindingSet2 parsed {};
    Digest384 parsed_digest {};
    REQUIRE_EQ(parse_and_validate_sim_binding_set_2(
                   provider, serialized, parsed, &parsed_digest),
        Error::none);
    REQUIRE_EQ(parsed_digest, digest);
    REQUIRE_EQ(parsed.keys.size(), bs_json.at("key_count").as_u64());

    KeyId s2_t_eq {}, s2_pq {}, s3_t_eq {}, s3_pq {};
    REQUIRE_EQ(compute_classical_equiv_id(provider,
                   SuiteId::x25519_mlkem768_sha384, e2.static_pk_t, s2_t_eq),
        Error::none);
    REQUIRE_EQ(compute_pq_comp_id(provider, SuiteId::x25519_mlkem768_sha384,
                   e2.static_ek_pq, s2_pq),
        Error::none);
    REQUIRE_EQ(compute_classical_equiv_id(provider,
                   SuiteId::p384_mlkem1024_sha384, e3.static_pk_t, s3_t_eq),
        Error::none);
    REQUIRE_EQ(compute_pq_comp_id(provider, SuiteId::p384_mlkem1024_sha384,
                   e3.static_ek_pq, s3_pq),
        Error::none);
    REQUIRE_EQ(s2_t_eq,
        hex_to_array<32>(
            bs_json.at("suite_0x0002_classical_equiv_id_hex").as_string()));
    REQUIRE_EQ(s2_pq,
        hex_to_array<32>(
            bs_json.at("suite_0x0002_pq_comp_id_hex").as_string()));
    REQUIRE_EQ(s3_t_eq,
        hex_to_array<32>(
            bs_json.at("suite_0x0003_classical_equiv_id_hex").as_string()));
    REQUIRE_EQ(s3_pq,
        hex_to_array<32>(
            bs_json.at("suite_0x0003_pq_comp_id_hex").as_string()));
}

TEST(peerauth_v2_kat_negative_vectors_neg01_through_neg26)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto& suites = kat_document().at("positive_kat_suites").as_array();
    const auto& s2 = suites[0];
    const auto& s3 = suites[1];
    REQUIRE_EQ(
        kat_document().at("negative_test_vectors").as_array().size(), 26U);

    const auto kid_c = hex_to_array<32>(s2.at("key_id_C_hex").as_string());
    const auto kid_l = hex_to_array<32>(s2.at("key_id_L_hex").as_string());
    const auto nonce_c = hex_to_array<32>(s2.at("nonce_C_hex").as_string());
    const auto caller_id =
        static_cast<std::uint32_t>(s2.at("caller_sock_id").as_u64());
    const auto disc_id = static_cast<std::uint32_t>(
        s2.at("listener_discovery_sock_id").as_u64());
    const auto listener_id =
        static_cast<std::uint32_t>(s2.at("accepted_listener_sock_id").as_u64());
    const auto mode_flags =
        static_cast<std::uint32_t>(s2.at("mode_flags").as_u64());

    // NEG-01: Unpinned caller key_id rejected pre-crypto.
    {
        const auto& neg = find_neg_vector("NEG-01-UNPINNED-CALLER-KEY-ID");
        M1Prefix pfx {};
        pfx.suite_id = 0x0002U;
        pfx.mode_flags = mode_flags;
        pfx.nonce_c = nonce_c;
        pfx.key_id_c =
            hex_to_array<32>(neg.at("mutated_key_id_C_hex").as_string());
        pfx.key_id_l = kid_l;
        const std::array<KeyId, 1> pins {kid_c};
        M1PreAdmissionPolicy policy {};
        policy.expected_suite = SuiteId::x25519_mlkem768_sha384;
        policy.expected_mode_flags = mode_flags;
        policy.local_key_id = kid_l;
        policy.trusted_pins = pins;
        policy.caller_socket_id = caller_id;
        policy.listener_discovery_socket_id = disc_id;
        REQUIRE_EQ(validate_m1_pre_admission(pfx, policy, 0x0002U),
            Error::authentication_failure);
    }

    // NEG-02: Tampered ML-KEM ciphertext -> FIPS 203 implicit rejection -> M2_confirm mismatch.
    {
        const auto& neg = find_neg_vector(
            "NEG-02-TAMPERED-MLKEM-STAT-L-FIPS203-IMPLICIT-REJECT");
        auto bad_ct = hex_to_bytes(s2.at("ct_pq_statL_hex").as_string());
        bad_ct[0] ^= std::byte {0x01};
        REQUIRE(
            constant_time_equal(std::span<const std::byte>(bad_ct).first(16U),
                hex_to_bytes(
                    neg.at("tampered_ct_pq_statL_prefix16_hex").as_string())));
        Secret48 z_stat_l_imp {};
        REQUIRE_EQ(
            combine_pqt(provider, SuiteId::x25519_mlkem768_sha384,
                KemPurpose::stat_l,
                hex_to_bytes(s2.at("ss_t_statL_hex").as_string()),
                hex_to_bytes(s2.at("auth_pk_t_to_L_hex").as_string()),
                hex_to_bytes(s2.at("static_pk_t_L_hex").as_string()),
                hex_to_bytes(neg.at("fips203_implicit_reject_ss_pq_statL_hex")
                        .as_string()),
                bad_ct, hex_to_bytes(s2.at("static_ek_pq_L_hex").as_string()),
                z_stat_l_imp),
            Error::none);
        M1Body m1 {};
        m1.suite_id = SuiteId::x25519_mlkem768_sha384;
        m1.mode_flags = mode_flags;
        m1.nonce_c = nonce_c;
        m1.key_id_c = kid_c;
        m1.key_id_l = kid_l;
        m1.eph_pk_t_c = hex_to_bytes(s2.at("eph_pk_t_C_hex").as_string());
        m1.eph_ek_pq_c = hex_to_bytes(s2.at("eph_ek_pq_C_hex").as_string());
        m1.auth_pk_t_to_l =
            hex_to_bytes(s2.at("auth_pk_t_to_L_hex").as_string());
        m1.ct_pq_stat_l = bad_ct;
        std::vector<std::byte> m1_wire;
        REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);
        M2Body m2 {};
        m2.suite_id = SuiteId::x25519_mlkem768_sha384;
        m2.nonce_l = hex_to_array<32>(s2.at("nonce_L_hex").as_string());
        m2.eph_pk_t_l = hex_to_bytes(s2.at("eph_pk_t_L_hex").as_string());
        m2.ct_pq_eph = hex_to_bytes(s2.at("ct_pq_eph_hex").as_string());
        m2.auth_pk_t_to_c =
            hex_to_bytes(s2.at("auth_pk_t_to_C_hex").as_string());
        m2.ct_pq_stat_c = hex_to_bytes(s2.at("ct_pq_statC_hex").as_string());
        std::vector<std::byte> m2_nc;
        REQUIRE_EQ(encode_m2_body_without_confirm(m2, m2_nc), Error::none);
        std::array<std::byte, context_header_size> ctx_hdr {};
        REQUIRE_EQ(
            build_context_header(caller_id, disc_id, mode_flags,
                hex_to_array<48>(s2.at("group_ctx_hash_hex").as_string()),
                ctx_hdr),
            Error::none);
        KeyScheduleV2 ks(provider);
        Digest384 t1 {}, prk1 {}, t2 {}, kcl {}, m2_imp {};
        REQUIRE_EQ(ks.compute_t1(ctx_hdr,
                       hex_to_bytes(s2.at("hsv5_env_M1_hex").as_string()),
                       m1_wire, t1),
            Error::none);
        REQUIRE_EQ(
            ks.extract_prk1(hex_to_array<48>(s2.at("z_eph_hex").as_string()),
                z_stat_l_imp, prk1),
            Error::none);
        REQUIRE_EQ(ks.compute_m2_confirm(
                       hex_to_bytes(s2.at("hsv5_env_M2_hex").as_string()),
                       m2_nc, t2, kcl, m2_imp),
            Error::none);
        REQUIRE_EQ(m2_imp,
            hex_to_array<48>(neg.at("mutated_m2_confirm_hex").as_string()));
        REQUIRE(!constant_time_equal(
            m2_imp, hex_to_array<48>(s2.at("m2_confirm_hex").as_string())));
    }

    // NEG-03: X25519 bit-255 flip rejected by canonical gate AND diverges in Combine_PQT.
    {
        const auto& neg = find_neg_vector(
            "NEG-03-X25519-BIT255-NONCANONICAL-ALIAS-AND-CT-BINDING");
        const auto bad_pk = hex_to_array<32>(
            neg.at("bit255_flipped_eph_pk_t_L_hex").as_string());
        REQUIRE_EQ(provider.validate_x25519_public_key(bad_pk),
            Error::invalid_key_material);
        Secret48 z_div {};
        REQUIRE_EQ(
            combine_pqt(provider, SuiteId::x25519_mlkem768_sha384,
                KemPurpose::eph,
                hex_to_bytes(neg.at("unchanged_raw_ss_t_eph_hex").as_string()),
                bad_pk, hex_to_bytes(s2.at("eph_pk_t_C_hex").as_string()),
                hex_to_bytes(s2.at("ss_pq_eph_hex").as_string()),
                hex_to_bytes(s2.at("ct_pq_eph_hex").as_string()),
                hex_to_bytes(s2.at("eph_ek_pq_C_hex").as_string()), z_div),
            Error::none);
        REQUIRE_EQ(
            z_div, hex_to_array<48>(neg.at("diverged_z_eph_hex").as_string()));
    }

    // NEG-04: Mismatched 44-byte PSK produces exact mutated M3_confirm and fails verify_m3_confirm.
    {
        const auto& neg =
            find_neg_vector("NEG-04-MISMATCHED-44B-PSK-AT-M3-UNIFORM-ERROR");
        std::array<std::byte, context_header_size> ctx_hdr {};
        REQUIRE_EQ(
            build_context_header(caller_id, disc_id, mode_flags,
                hex_to_array<48>(s2.at("group_ctx_hash_hex").as_string()),
                ctx_hdr),
            Error::none);
        M1Body m1 {};
        m1.suite_id = SuiteId::x25519_mlkem768_sha384;
        m1.mode_flags = mode_flags;
        m1.nonce_c = nonce_c;
        m1.key_id_c = kid_c;
        m1.key_id_l = kid_l;
        m1.eph_pk_t_c = hex_to_bytes(s2.at("eph_pk_t_C_hex").as_string());
        m1.eph_ek_pq_c = hex_to_bytes(s2.at("eph_ek_pq_C_hex").as_string());
        m1.auth_pk_t_to_l =
            hex_to_bytes(s2.at("auth_pk_t_to_L_hex").as_string());
        m1.ct_pq_stat_l = hex_to_bytes(s2.at("ct_pq_statL_hex").as_string());
        std::vector<std::byte> m1_wire;
        REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);
        M2Body m2 {};
        m2.suite_id = SuiteId::x25519_mlkem768_sha384;
        m2.nonce_l = hex_to_array<32>(s2.at("nonce_L_hex").as_string());
        m2.eph_pk_t_l = hex_to_bytes(s2.at("eph_pk_t_L_hex").as_string());
        m2.ct_pq_eph = hex_to_bytes(s2.at("ct_pq_eph_hex").as_string());
        m2.auth_pk_t_to_c =
            hex_to_bytes(s2.at("auth_pk_t_to_C_hex").as_string());
        m2.ct_pq_stat_c = hex_to_bytes(s2.at("ct_pq_statC_hex").as_string());
        std::vector<std::byte> m2_nc;
        REQUIRE_EQ(encode_m2_body_without_confirm(m2, m2_nc), Error::none);

        KeyScheduleV2 ks(provider);
        Digest384 tmp {}, m3_wrong {};
        REQUIRE_EQ(ks.compute_t1(ctx_hdr,
                       hex_to_bytes(s2.at("hsv5_env_M1_hex").as_string()),
                       m1_wire, tmp),
            Error::none);
        REQUIRE_EQ(
            ks.extract_prk1(hex_to_array<48>(s2.at("z_eph_hex").as_string()),
                hex_to_array<48>(s2.at("z_statL_hex").as_string()), tmp),
            Error::none);
        REQUIRE_EQ(
            ks.verify_m2_confirm(
                hex_to_bytes(s2.at("hsv5_env_M2_hex").as_string()), m2_nc,
                hex_to_array<48>(s2.at("m2_confirm_hex").as_string())),
            Error::none);
        REQUIRE_EQ(
            ks.advance_to_master(
                hex_to_array<48>(s2.at("z_statC_hex").as_string()), false,
                hex_to_bytes(neg.at("wrong_psk_ascii_hex").as_string()),
                nonce_c, m2.nonce_l),
            Error::none);
        REQUIRE_EQ(ks.compute_m3_confirm(
                       hex_to_bytes(s2.at("hsv5_env_M3_hex").as_string()), tmp,
                       tmp, m3_wrong),
            Error::none);
        REQUIRE_EQ(m3_wrong,
            hex_to_array<48>(neg.at("mutated_m3_confirm_hex").as_string()));
    }

    // NEG-05: Standalone-to-group splice diverges T_1.
    {
        const auto& neg =
            find_neg_vector("NEG-05-STANDALONE-TO-GROUP-CONTEXT-SPLICE");
        std::array<std::byte, context_header_size> ctx_grp {};
        REQUIRE_EQ(build_context_header(caller_id, disc_id,
                       mode_flags | mode_flag_group_profile,
                       hex_to_array<48>(
                           neg.at("spliced_group_ctx_hash_hex").as_string()),
                       ctx_grp),
            Error::none);
        M1Body m1 {};
        m1.suite_id = SuiteId::x25519_mlkem768_sha384;
        m1.mode_flags = mode_flags;
        m1.nonce_c = nonce_c;
        m1.key_id_c = kid_c;
        m1.key_id_l = kid_l;
        m1.eph_pk_t_c = hex_to_bytes(s2.at("eph_pk_t_C_hex").as_string());
        m1.eph_ek_pq_c = hex_to_bytes(s2.at("eph_ek_pq_C_hex").as_string());
        m1.auth_pk_t_to_l =
            hex_to_bytes(s2.at("auth_pk_t_to_L_hex").as_string());
        m1.ct_pq_stat_l = hex_to_bytes(s2.at("ct_pq_statL_hex").as_string());
        std::vector<std::byte> m1_wire;
        REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);
        KeyScheduleV2 ks(provider);
        Digest384 t1_grp {};
        REQUIRE_EQ(ks.compute_t1(ctx_grp,
                       hex_to_bytes(s2.at("hsv5_env_M1_hex").as_string()),
                       m1_wire, t1_grp),
            Error::none);
        REQUIRE_EQ(
            t1_grp, hex_to_array<48>(neg.at("mutated_t1_hex").as_string()));
    }

    // NEG-06: Suite header (0x0002) vs M1 body suite (0x0003) mismatch.
    {
        const auto& neg =
            find_neg_vector("NEG-06-SUITE-DOWNGRADE-SLICE-HDR-VS-BODY");
        SliceHeader sh {};
        REQUIRE_EQ(
            decode_and_validate_slice_header(
                hex_to_bytes(neg.at("slice_hdr_16B_hex").as_string()), sh),
            Error::none);
        REQUIRE_EQ(sh.suite_id, 0x0002U);
        const auto m1_pfx_bytes =
            hex_to_bytes(neg.at("m1_body_prefix14B_hex").as_string());
        const auto body_suite = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(
                 static_cast<std::uint8_t>(m1_pfx_bytes[0]))
                << 8U)
            | static_cast<std::uint16_t>(
                static_cast<std::uint8_t>(m1_pfx_bytes[1])));
        REQUIRE_EQ(body_suite, 0x0003U);
        M1Prefix pfx {};
        pfx.suite_id = body_suite;
        pfx.mode_flags = mode_flags;
        pfx.nonce_c = nonce_c;
        pfx.key_id_c = kid_c;
        pfx.key_id_l = kid_l;
        const std::array<KeyId, 1> pins {kid_c};
        M1PreAdmissionPolicy policy {};
        policy.expected_suite = SuiteId::x25519_mlkem768_sha384;
        policy.expected_mode_flags = mode_flags;
        policy.local_key_id = kid_l;
        policy.trusted_pins = pins;
        policy.caller_socket_id = caller_id;
        policy.listener_discovery_socket_id = disc_id;
        REQUIRE_EQ(validate_m1_pre_admission(pfx, policy, sh.suite_id),
            Error::invalid_extension);
    }

    // NEG-07: Malformed slice header (slice_total=9 > 8, total_body_len=2440 != 2446).
    {
        const auto& neg =
            find_neg_vector("NEG-07-SLICE-HEADER-OVERFLOW-AND-LENGTH-MISMATCH");
        SliceHeader sh {};
        REQUIRE_EQ(
            decode_and_validate_slice_header(
                hex_to_bytes(neg.at("malformed_slice_hdr_16B_hex").as_string()),
                sh),
            Error::invalid_extension);
    }

    // NEG-08: Pre-auth 3x UDP payload budget + valid SLICE_ACK header decoding.
    {
        const auto& neg = find_neg_vector(
            "NEG-08-PREAUTH-3X-UDP-PAYLOAD-AMPLIFICATION-BUDGET");
        SliceHeader ack_hdr {};
        REQUIRE_EQ(decode_and_validate_slice_header(
                       hex_to_bytes(
                           neg.at("sample_slice_ack_hdr_16B_hex").as_string()),
                       ack_hdr, 2U),
            Error::none);
        REQUIRE(ack_hdr.msg_type == SliceMessageType::slice_ack);
        REQUIRE_EQ(ack_hdr.ack_bitmap, 0x01U);
        const auto rx_bytes =
            neg.at("unauthenticated_rx_udp_payload_bytes").as_u64();
        REQUIRE_EQ(rx_bytes * 3ULL,
            neg.at("max_permitted_tx_udp_payload_bytes").as_u64());
        REQUIRE(
            neg.at("blocked_tx_udp_payload_bytes").as_u64() > rx_bytes * 3ULL);
    }

    // NEG-09: HaiCrypt KM KK tamper rejected by HMAC + stale km_seq=1 silently dropped.
    {
        const auto& neg = find_neg_vector(
            "NEG-09-HAICRYPT-KM-KK-TAMPER-AND-STALE-KM-SEQ-REORDER");
        const auto k_session =
            hex_to_array<48>(s2.at("k_session_hex").as_string());
        const auto k_kek_c = hex_to_array<32>(s2.at("k_kek_C_hex").as_string());
        const auto tampered_msg = hex_to_array<haicrypt_km_msg_size>(
            neg.at("tampered_haicrypt_km_msg_hex").as_string());
        Digest384 recomp {};
        REQUIRE_EQ(compute_kmreq_v2_mac(provider, k_session, sender_role_caller,
                       listener_id, 1ULL, tampered_msg, recomp),
            Error::none);
        REQUIRE_EQ(recomp,
            hex_to_array<48>(
                neg.at("recomputed_mac_on_tampered_kk_hex").as_string()));
        RxKeyRotationV2 rx {};
        REQUIRE_EQ(
            rx.on_kmreq(provider, 0U, k_session, k_kek_c, listener_id, 1ULL,
                tampered_msg,
                hex_to_array<48>(neg.at("wire_kmreq_mac_hex").as_string())),
            KmProcessingResult::ignored);
        // Install gen 1 and gen 2, then feed stale km_seq=1 CIF -> silently dropped.
        REQUIRE_EQ(
            rx.on_kmreq(provider, 0U, k_session, k_kek_c, listener_id, 1ULL,
                hex_to_array<haicrypt_km_msg_size>(
                    s2.at("sample_haicrypt_km_msg_hex").as_string()),
                hex_to_array<48>(s2.at("sample_kmreq_mac_hex").as_string())),
            KmProcessingResult::accepted);
        REQUIRE_EQ(
            rx.on_kmreq(provider, 10U, k_session, k_kek_c, listener_id, 2ULL,
                hex_to_array<haicrypt_km_msg_size>(
                    s2.at("sample_haicrypt_km_msg_odd_hex").as_string()),
                hex_to_array<48>(
                    s2.at("sample_kmreq_mac_odd_hex").as_string())),
            KmProcessingResult::accepted);
        const auto stale_cif = hex_to_bytes(
            neg.at("reordered_stale_kmreq_seq1_cif_128B_hex").as_string());
        std::uint64_t stale_seq = 0U;
        std::array<std::byte, haicrypt_km_msg_size> stale_msg {};
        REQUIRE_EQ(decode_and_verify_kmreq_v2_cif(provider, k_session,
                       sender_role_caller, listener_id, stale_cif, stale_seq,
                       stale_msg),
            Error::none);
        REQUIRE_EQ(stale_seq, 1ULL);
        REQUIRE_EQ(rx.on_kmreq(provider, 20U, k_session, k_kek_c, listener_id,
                       stale_seq, stale_msg,
                       std::span<const std::byte>(stale_cif).last<48>()),
            KmProcessingResult::ignored);
        REQUIRE_EQ(rx.highest_accepted_km_seq,
            neg.at("highest_accepted_km_seq").as_u64());
        rx.erase_all(provider);
    }

    // NEG-10: Revoked key re-introduction rejected by transition validator.
    {
        const auto& neg = find_neg_vector(
            "NEG-10-SIM-BINDING-SET-2-REVOKED-KEY-REINTRODUCTION");
        SimBindingSet2 gen2 {}, gen3 {};
        REQUIRE_EQ(
            parse_and_validate_sim_binding_set_2(provider,
                hex_to_bytes(
                    neg.at("gen2_revoked_set_serialized_hex").as_string()),
                gen2),
            Error::none);
        REQUIRE_EQ(
            parse_and_validate_sim_binding_set_2(provider,
                hex_to_bytes(
                    neg.at("gen3_reintroduced_set_serialized_hex").as_string()),
                gen3),
            Error::none);
        REQUIRE_EQ(validate_sim_binding_set_2_transition(provider, gen2, gen3),
            Error::invalid_key_material);
    }

    // NEG-11: Outer HSv5 word-swapped StreamID tamper diverges T_1.
    {
        const auto& neg = find_neg_vector(
            "NEG-11-OUTER-HSV5-WORDSWAPPED-STREAMID-MITM-TAMPER");
        std::array<std::byte, context_header_size> ctx_hdr {};
        REQUIRE_EQ(
            build_context_header(caller_id, disc_id, mode_flags,
                hex_to_array<48>(s2.at("group_ctx_hash_hex").as_string()),
                ctx_hdr),
            Error::none);
        M1Body m1 {};
        m1.suite_id = SuiteId::x25519_mlkem768_sha384;
        m1.mode_flags = mode_flags;
        m1.nonce_c = nonce_c;
        m1.key_id_c = kid_c;
        m1.key_id_l = kid_l;
        m1.eph_pk_t_c = hex_to_bytes(s2.at("eph_pk_t_C_hex").as_string());
        m1.eph_ek_pq_c = hex_to_bytes(s2.at("eph_ek_pq_C_hex").as_string());
        m1.auth_pk_t_to_l =
            hex_to_bytes(s2.at("auth_pk_t_to_L_hex").as_string());
        m1.ct_pq_stat_l = hex_to_bytes(s2.at("ct_pq_statL_hex").as_string());
        std::vector<std::byte> m1_wire;
        REQUIRE_EQ(encode_m1_body(m1, m1_wire), Error::none);
        KeyScheduleV2 ks(provider);
        Digest384 t1_tamp {};
        REQUIRE_EQ(
            ks.compute_t1(ctx_hdr,
                hex_to_bytes(neg.at("tampered_hsv5_env_M1_hex").as_string()),
                m1_wire, t1_tamp),
            Error::none);
        REQUIRE_EQ(
            t1_tamp, hex_to_array<48>(neg.at("mutated_t1_hex").as_string()));
    }

    // NEG-12: Reflected KMRSP_V2 (sender_role=0x01) fails MAC against expected role 0x02.
    {
        const auto& neg =
            find_neg_vector("NEG-12-BIDIRECTIONAL-KMRSP-DIRECTION-REFLECTION");
        const auto k_session =
            hex_to_array<48>(s2.at("k_session_hex").as_string());
        Digest384 refl {};
        REQUIRE_EQ(compute_kmrsp_v2_mac(provider, k_session, sender_role_caller,
                       caller_id, 1ULL, km_status_ok, refl),
            Error::none);
        REQUIRE_EQ(refl,
            hex_to_array<48>(neg.at("reflected_kmrsp_mac_hex").as_string()));
        TxKeyRotationV2 tx {};
        REQUIRE_EQ(tx.on_kmrsp(provider, k_session, caller_id, 1ULL,
                       km_status_ok, refl, sender_role_listener),
            KmProcessingResult::ignored);
    }

    // NEG-13: Tampered inner ACK inside 0x7f05 ACP1 v2 drops without advancing replay window.
    {
        const auto& neg =
            find_neg_vector("NEG-13-ACP1-V2-INNER-ACK-CIF-TAMPER");
        Acp1V2Authenticator auth(provider);
        REQUIRE_EQ(
            auth.configure(hex_to_array<48>(s2.at("k_acp1_L_hex").as_string()),
                hex_to_array<48>(s2.at("k_acp1_C_hex").as_string())),
            Error::none);
        auto env = hex_to_bytes(
            neg.at("tampered_acp1_wire_before_tag_hex").as_string());
        Tag32 mutated_tag {};
        REQUIRE_EQ(auth.compute_tag_for_wire_prefix(false, env, mutated_tag),
            Error::none);
        REQUIRE_EQ(mutated_tag,
            hex_to_array<32>(neg.at("mutated_acp1_tag32_hex").as_string()));
        const auto orig_tag = hex_to_array<32>(
            neg.at("expected_valid_acp1_tag32_hex").as_string());
        env.insert(env.end(), orig_tag.begin(), orig_tag.end());
        std::span<const std::byte> inner {};
        REQUIRE_EQ(
            auth.open_control(env, inner), Error::authentication_failure);
        REQUIRE_EQ(auth.rx_highest_ctrl_seq(), 0ULL);
    }

    // NEG-14: Non-canonical ML-KEM-768/1024 ek (coeff >= 3329) & all non-canonical/low-order X25519.
    {
        const auto& neg = find_neg_vector("NEG-14-NON-CANONICAL-MLKEM-768-1024-"
                                          "AND-X25519-U-GE-P-OR-LOW-ORDER");
        auto bad_ek768 = hex_to_bytes(s2.at("static_ek_pq_C_hex").as_string());
        const auto bad768_pfx = hex_to_bytes(
            neg.at("non_canonical_mlkem768_ek_prefix32_hex").as_string());
        std::copy(bad768_pfx.begin(), bad768_pfx.end(), bad_ek768.begin());
        REQUIRE_EQ(provider.validate_mlkem_encapsulation_key(
                       MlKemParameterSet::ml_kem_768, bad_ek768),
            Error::invalid_key_material);

        auto bad_ek1024 = hex_to_bytes(s3.at("static_ek_pq_C_hex").as_string());
        const auto bad1024_pfx = hex_to_bytes(
            neg.at("non_canonical_mlkem1024_ek_prefix32_hex").as_string());
        std::copy(bad1024_pfx.begin(), bad1024_pfx.end(), bad_ek1024.begin());
        REQUIRE_EQ(provider.validate_mlkem_encapsulation_key(
                       MlKemParameterSet::ml_kem_1024, bad_ek1024),
            Error::invalid_key_material);

        for (const char* field : {
                 "non_reduced_x25519_u_eq_p_hex",
                 "low_order_x25519_order8_hex",
                 "low_order_x25519_zero_hex",
                 "low_order_x25519_one_hex",
                 "low_order_x25519_order8_second_hex",
                 "low_order_x25519_p_minus_1_hex",
                 "non_reduced_x25519_2_255_minus_1_hex",
             }) {
            const auto bad_x = hex_to_array<32>(neg.at(field).as_string());
            REQUIRE_EQ(provider.validate_x25519_public_key(bad_x),
                Error::invalid_key_material);
            REQUIRE_EQ(provider.validate_x25519_static_public_key(bad_x),
                Error::invalid_key_material);
        }
    }

    // NEG-15: Rogue-agent SIM-PROOF-2 challenge forwarding produces distinct MAC.
    {
        const auto& neg = find_neg_vector(
            "NEG-15-SIM-POSSESSION-PROOF-2-ROGUE-AGENT-FORWARDING");
        Digest384 rogue_mac {};
        REQUIRE_EQ(
            compute_sim_possession_proof_2_mac(provider,
                hex_to_array<48>(s2.at("sim_proof_z_chal_hex").as_string()),
                hex_to_bytes(neg.at("mutated_challenge_bytes_hex").as_string()),
                rogue_mac),
            Error::none);
        REQUIRE_EQ(rogue_mac,
            hex_to_array<48>(neg.at("rogue_proof_mac_hex").as_string()));
        REQUIRE(!constant_time_equal(rogue_mac,
            hex_to_array<48>(
                neg.at("expected_valid_proof_mac_hex").as_string())));
    }

    // NEG-16: Self-reflection loopback (same key_id AND active outbound nonce_C).
    {
        const auto& neg = find_neg_vector(
            "NEG-16-SELF-REFLECTION-SAME-KEY-ID-AND-OUTBOUND-NONCE");
        M1Prefix pfx {};
        REQUIRE_EQ(
            parse_m1_prefix(
                hex_to_bytes(neg.at("reflected_m1_prefix102B_hex").as_string()),
                pfx),
            Error::none);
        const std::array<KeyId, 1> pins {kid_l};
        const std::array<Nonce, 1> active_nonces {hex_to_array<32>(
            neg.at("active_outbound_nonce_C_hex").as_string())};
        M1PreAdmissionPolicy policy {};
        policy.expected_suite = SuiteId::x25519_mlkem768_sha384;
        policy.expected_mode_flags = mode_flags;
        policy.local_key_id = kid_l;
        policy.trusted_pins = pins;
        policy.caller_socket_id = caller_id;
        policy.listener_discovery_socket_id = disc_id;
        // Same key_id rejected by default.
        policy.allow_self_key = false;
        REQUIRE_EQ(validate_m1_pre_admission(pfx, policy, 0x0002U),
            Error::authentication_failure);
        // Even with allow_self_key=true, matching active outbound nonce_C rejected.
        policy.allow_self_key = true;
        policy.active_outbound_caller_nonces = active_nonces;
        REQUIRE_EQ(validate_m1_pre_admission(pfx, policy, 0x0002U),
            Error::authentication_failure);
    }

    // NEG-17: Unwrapped ACK dropped by ACP1 v2 allow-list.
    {
        const auto& neg =
            find_neg_vector("NEG-17-ACP1-V2-WRAPPER-STRIPPING-UNWRAPPED-ACK");
        REQUIRE(!Acp1V2Authenticator::is_allowed_unwrapped_control(hex_to_bytes(
            neg.at("stripped_unwrapped_ack_44B_hex").as_string())));
    }

    // NEG-18: P-384 hybrid (0x06/0x07), compressed (49B), off-curve, infinity rejected.
    {
        const auto& neg = find_neg_vector(
            "NEG-18-P384-HYBRID-COMPRESSED-OFFCURVE-AND-INFINITY-ENCODINGS");
        for (const char* field : {
                 "hybrid_sec1_97B_hex",
                 "compressed_sec1_49B_hex",
                 "off_curve_uncompressed_97B_hex",
                 "point_at_infinity_1B_hex",
             }) {
            REQUIRE_EQ(provider.validate_p384_public_key(
                           hex_to_bytes(neg.at(field).as_string())),
                Error::invalid_key_material);
        }
    }

    // NEG-19: Non-Slice-0 slice header valid while Slice-0 envelope governs MTU=1400.
    {
        const auto& neg =
            find_neg_vector("NEG-19-NON-SLICE0-OUTER-CIF-MTU-MUTATION-IGNORED");
        SliceHeader s1_hdr {};
        REQUIRE_EQ(
            decode_and_validate_slice_header(
                hex_to_bytes(neg.at("slice1_hdr_16B_hex").as_string()), s1_hdr),
            Error::none);
        REQUIRE_EQ(s1_hdr.slice_idx, 1U);
        Hsv5EnvelopeNegotiation s0_neg {};
        REQUIRE_EQ(parse_hsv5_env_negotiation(
                       hex_to_bytes(s2.at("hsv5_env_M1_hex").as_string()),
                       0x0001U, false, s0_neg),
            Error::none);
        REQUIRE_EQ(s0_neg.mtu, neg.at("authenticated_slice0_mtu").as_u64());
    }

    // NEG-20: Tampering O bit in SRT DATA header fails GCM open and erases plaintext.
    {
        const auto& neg = find_neg_vector(
            "NEG-20-HAICRYPT-AES256-GCM-DATA-HEADER-ORDER-BIT-TAMPER");
        const auto ct = hex_to_bytes(neg.at("ciphertext_hex").as_string());
        std::vector<std::byte> scratch(ct.size(), std::byte {0xa5});
        REQUIRE_EQ(
            open_data_v2(provider,
                hex_to_array<32>(s2.at("sample_sek_hex").as_string()),
                hex_to_array<16>(s2.at("sample_salt_hex").as_string()),
                hex_to_array<16>(
                    neg.at("tampered_wire_data_hdr16_hex").as_string()),
                ct, hex_to_array<16>(neg.at("gcm_tag_16B_hex").as_string()),
                scratch),
            Error::authentication_failure);
        REQUIRE(constant_time_is_zero(scratch));
    }

    // NEG-21: Receive-only listener (mode_flags=0x13) rejects unexpected L->C KMREQ_V2.
    {
        const auto& neg =
            find_neg_vector("NEG-21-RECEIVE-ONLY-LISTENER-REJECTS-UNNEGOTIATED-"
                            "DIRECTION-KMREQ");
        EndpointPublicationGate caller_0x13(true,
            static_cast<std::uint32_t>(
                neg.at("negotiated_mode_flags").as_u64()));
        caller_0x13.on_handshake_confirmed();
        RxKeyRotationV2 caller_rx {};
        caller_rx.publication_gate = &caller_0x13;
        const auto k_session =
            hex_to_array<48>(s2.at("k_session_hex").as_string());
        const auto k_kek_l = hex_to_array<32>(s2.at("k_kek_L_hex").as_string());
        const auto unexp_msg = hex_to_array<haicrypt_km_msg_size>(
            neg.at("unexpected_listener_tx_haicrypt_km_msg_hex").as_string());
        Digest384 valid_mac {};
        REQUIRE_EQ(
            compute_kmreq_v2_mac(provider, k_session, sender_role_listener,
                caller_id, 1ULL, unexp_msg, valid_mac),
            Error::none);
        REQUIRE_EQ(
            caller_rx.on_kmreq(provider, 0U, k_session, k_kek_l, caller_id,
                1ULL, unexp_msg, valid_mac, sender_role_listener),
            KmProcessingResult::abort);
    }

    // NEG-22: Explicit has_context=1 ("") vs has_context=0 (none) divergence.
    {
        const auto& neg = find_neg_vector(
            "NEG-22-EXPORTER-HAS-CONTEXT-EXPLICIT-EMPTY-VS-NONE-SEPARATION");
        const auto k_exp =
            hex_to_array<48>(s2.at("k_exporter_hex").as_string());
        std::array<std::byte, 32> out1 {}, out0 {};
        REQUIRE_EQ(export_keying_material_with_root(provider, k_exp,
                       "robotweax-metadata-v1", true, {}, out1),
            Error::none);
        REQUIRE_EQ(export_keying_material_with_root(provider, k_exp,
                       "robotweax-metadata-v1", false, {}, out0),
            Error::none);
        REQUIRE_EQ(out1,
            hex_to_array<32>(
                neg.at("exporter_has_context_1_empty_len0_hex").as_string()));
        REQUIRE_EQ(out0,
            hex_to_array<32>(
                neg.at("exporter_has_context_0_none_hex").as_string()));
        REQUIRE(!constant_time_equal(out1, out0));
    }

    // NEG-23: Static X25519 torsion aliases (+order 2, 4, 8) and twist point rejected.
    {
        const auto& neg = find_neg_vector(
            "NEG-23-X25519-STATIC-KEY-OUTSIDE-PRIME-ORDER-SUBGROUP");
        const auto valid_pk =
            hex_to_array<32>(neg.at("valid_static_pk_t_C_hex").as_string());
        REQUIRE_EQ(
            provider.validate_x25519_static_public_key(valid_pk), Error::none);
        const auto stat_ek =
            hex_to_bytes(s2.at("static_ek_pq_C_hex").as_string());
        for (const char* field : {
                 "alias_plus_order2_hex",
                 "alias_plus_order4_hex",
                 "alias_plus_order8_hex",
                 "twist_point_u2_hex",
             }) {
            const auto bad_static = hex_to_array<32>(neg.at(field).as_string());
            REQUIRE_EQ(
                provider.validate_x25519_public_key(bad_static), Error::none);
            REQUIRE_EQ(provider.validate_x25519_static_public_key(bad_static),
                Error::invalid_key_material);
            KeyId rejected_kid {};
            REQUIRE_EQ(compute_key_id(provider, SuiteId::x25519_mlkem768_sha384,
                           bad_static, stat_ek, rejected_kid),
                Error::invalid_key_material);
        }
    }

    // NEG-24: SIM enrollment competing challenge B & C MAC verification + binding-set capacity cap (4 active keys).
    {
        const auto& neg = find_neg_vector("NEG-24-SIM-ENROLLMENT-CONCURRENT-"
                                          "COMMIT-AND-INTERVENING-REVOCATION");
        Digest384 mac_b {}, mac_c {};
        REQUIRE_EQ(
            compute_sim_possession_proof_2_mac(provider,
                hex_to_array<48>(s2.at("sim_proof_z_chal_hex").as_string()),
                hex_to_bytes(
                    neg.at("competing_challenge_b_bytes_hex").as_string()),
                mac_b),
            Error::none);
        REQUIRE_EQ(mac_b,
            hex_to_array<48>(
                neg.at("competing_challenge_b_valid_mac_hex").as_string()));
        REQUIRE_EQ(compute_sim_possession_proof_2_mac(provider,
                       hex_to_array<48>(s2.at("z_statL_hex").as_string()),
                       hex_to_bytes(
                           neg.at("revoked_during_window_challenge_c_bytes_hex")
                               .as_string()),
                       mac_c),
            Error::none);
        REQUIRE_EQ(mac_c,
            hex_to_array<48>(
                neg.at("revoked_during_window_challenge_c_valid_mac_hex")
                    .as_string()));
        REQUIRE_EQ(neg.at("active_keys_after_rejected_g").as_u64(),
            max_sim_binding_set_active_keys);
    }

    // NEG-25: SIM :8444 bidirectional PQ mTLS policy vector integrity.
    {
        const auto& neg =
            find_neg_vector("NEG-25-SIM-MTLS-8444-CLASSICAL-CLIENT-OR-SERVER-"
                            "CERT-VERIFY-REJECTED");
        REQUIRE_EQ(neg.at("required_cat5_kex_group").as_u64(), 0x11edU);
        REQUIRE_EQ(
            neg.at("required_cat5_cert_verify_scheme").as_u64(), 0x0906U);
        REQUIRE_EQ(neg.at("resumed_or_0rtt_result").as_string(),
            std::string("REJECT_TLS_RESUMPTION_OR_0RTT"));
        REQUIRE_EQ(neg.at("tickets_or_cache_enabled_result").as_string(),
            std::string("REJECT_TLS_TICKETS_OR_CACHE_ENABLED"));
    }

    // NEG-26: P-384 negated point -P Option A classical_equiv_id equality,
    // Combine_PQT divergence, and component-reuse transition rejection.
    {
        const auto& neg = find_neg_vector(
            "NEG-26-P384-NEGATED-POINT-AND-HYBRID-COMPONENT-REUSE-REVOCATION");
        const auto orig_pk =
            hex_to_bytes(neg.at("revoked_static_pk_t_C_hex").as_string());
        const auto neg_pk =
            hex_to_bytes(neg.at("negated_static_pk_t_C_hex").as_string());
        REQUIRE_EQ(provider.validate_p384_public_key(neg_pk), Error::none);

        KeyId orig_eq {}, neg_eq {}, shared_pq {};
        REQUIRE_EQ(compute_classical_equiv_id(provider,
                       SuiteId::p384_mlkem1024_sha384, orig_pk, orig_eq),
            Error::none);
        REQUIRE_EQ(compute_classical_equiv_id(provider,
                       SuiteId::p384_mlkem1024_sha384, neg_pk, neg_eq),
            Error::none);
        REQUIRE_EQ(orig_eq, neg_eq);
        REQUIRE_EQ(neg_eq,
            hex_to_array<32>(
                neg.at("shared_p384_x_classical_equiv_id_hex").as_string()));
        REQUIRE_EQ(compute_pq_comp_id(provider, SuiteId::p384_mlkem1024_sha384,
                       hex_to_bytes(s3.at("static_ek_pq_C_hex").as_string()),
                       shared_pq),
            Error::none);
        REQUIRE_EQ(shared_pq,
            hex_to_array<32>(neg.at("shared_pq_comp_id_hex").as_string()));

        // Combine_PQT diverges on negated static_pk_T despite identical ss_T.
        Secret48 z_div {};
        REQUIRE_EQ(
            combine_pqt(provider, SuiteId::p384_mlkem1024_sha384,
                KemPurpose::stat_c,
                hex_to_bytes(
                    neg.at("unchanged_raw_ss_t_statC_hex").as_string()),
                hex_to_bytes(s3.at("auth_pk_t_to_C_hex").as_string()), neg_pk,
                hex_to_bytes(s3.at("ss_pq_statC_hex").as_string()),
                hex_to_bytes(s3.at("ct_pq_statC_hex").as_string()),
                hex_to_bytes(s3.at("static_ek_pq_C_hex").as_string()), z_div),
            Error::none);
        REQUIRE_EQ(z_div,
            hex_to_array<48>(
                neg.at("diverged_combiner_z_statC_hex").as_string()));

        // Workspace transition validator rejects both -P negation and ML-KEM reuse.
        SimBindingSet2 prev {};
        prev.workspace_id = "ws-prod-eu-broadcast";
        prev.binding_set_id = "bs-ingest-tier-pq-01";
        prev.binding_generation = 1U;
        prev.revoked_key_ids = {
            hex_to_array<32>(s3.at("key_id_C_hex").as_string())};

        SimBindingSet2 next_reused_pq = prev;
        next_reused_pq.binding_generation = 2U;
        SimBindingKeyEntry2 reused_entry {};
        reused_entry.suite_id = SuiteId::p384_mlkem1024_sha384;
        reused_entry.static_pk_t =
            hex_to_bytes(s3.at("eph_pk_t_C_hex").as_string());
        reused_entry.static_ek_pq =
            hex_to_bytes(s3.at("static_ek_pq_C_hex").as_string());
        REQUIRE_EQ(compute_key_id(provider, SuiteId::p384_mlkem1024_sha384,
                       reused_entry.static_pk_t, reused_entry.static_ek_pq,
                       reused_entry.key_id),
            Error::none);
        REQUIRE_EQ(reused_entry.key_id,
            hex_to_array<32>(
                neg.at("would_be_key_id_fresh_p_reused_pq_hex").as_string()));
        next_reused_pq.keys = {reused_entry};

        const std::array<KeyId, 1> forbidden_eq {orig_eq};
        const std::array<KeyId, 1> forbidden_pq {shared_pq};
        REQUIRE_EQ(validate_sim_binding_set_2_transition(provider, prev,
                       next_reused_pq, forbidden_eq, forbidden_pq),
            Error::invalid_key_material);

        // Also reject -P paired with fresh ML-KEM-1024 key.
        std::unique_ptr<MlKemKey> fresh_pq;
        REQUIRE_EQ(provider.generate_mlkem_key(
                       MlKemParameterSet::ml_kem_1024, fresh_pq),
            Error::none);
        std::vector<std::byte> fresh_ek(1568U);
        std::size_t ek_written = 0U;
        REQUIRE_EQ(
            fresh_pq->encapsulation_key(fresh_ek, ek_written), Error::none);
        SimBindingSet2 next_neg_p = prev;
        next_neg_p.binding_generation = 2U;
        SimBindingKeyEntry2 neg_entry {};
        neg_entry.suite_id = SuiteId::p384_mlkem1024_sha384;
        neg_entry.static_pk_t = neg_pk;
        neg_entry.static_ek_pq = fresh_ek;
        REQUIRE_EQ(compute_key_id(provider, SuiteId::p384_mlkem1024_sha384,
                       neg_entry.static_pk_t, neg_entry.static_ek_pq,
                       neg_entry.key_id),
            Error::none);
        next_neg_p.keys = {neg_entry};
        REQUIRE_EQ(validate_sim_binding_set_2_transition(
                       provider, prev, next_neg_p, forbidden_eq, forbidden_pq),
            Error::invalid_key_material);
    }
}
