// SPDX-License-Identifier: GPL-3.0-only
#include "cl/enr.hpp"
#include "cl/light.hpp"
#include <arpa/inet.h>
#include <ethash/keccak.h>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#ifdef CL_LIGHT_LAZY_CRYPTO
#include "light_crypto.hpp"
#endif

namespace cl {
namespace {
constexpr usize max_record = 300;
View take(View &input, usize n) {
    ensure(n <= input.size(), "truncated ENR");
    auto value = input.first(n);
    input = input.subspan(n);
    return value;
}
u64 number(View bytes) {
    ensure(bytes.size() <= 8 && (bytes.empty() || bytes[0]), "invalid ENR integer");
    u64 n = 0;
    for (auto b : bytes)
        n = (n << 8) | b;
    return n;
}
u16 port(View input) {
    auto n = number(input);
    ensure(n && n <= 65535, "invalid ENR port");
    return u16(n);
}
template <usize N> Bytes<N> fixed(View input) {
    ensure(input.size() == N, "invalid ENR field length");
    Bytes<N> bytes;
    std::copy(input.begin(), input.end(), bytes.begin());
    return bytes;
}
View item(View &input, bool list = false) {
    ensure(!input.empty(), "missing ENR field");
    auto tag = input.front();
    ensure((tag >= 0xc0) == list, "wrong ENR field type");
    if (tag < 128)
        return take(input, 1);
    input = input.subspan(1);
    usize n = tag - (list ? 0xc0 : 0x80);
    if (n > 55) {
        // A 300-byte record needs at most two length bytes.
        ensure(n <= 57, "oversized ENR field");
        n = number(take(input, n - 55));
        ensure(n >= 56, "noncanonical ENR length");
    }
    auto result = take(input, n);
    ensure(list || n != 1 || result[0] >= 128, "noncanonical ENR byte");
    return result;
}
void skip_extension(View &input, usize depth = 0) {
    // Unknown fields, including the execution layer's nested eth list,
    // are covered by the signature and must still be canonical RLP.
    ensure(depth < 32, "ENR extension nesting limit");
    if (input.empty() || input.front() < 0xc0) {
        item(input);
        return;
    }
    auto nested = item(input, true);
    while (!nested.empty())
        skip_extension(nested, depth + 1);
}
Root digest(View raw) {
    auto hash = ethash_keccak256(raw.data(), raw.size());
    return fixed<32>(View(hash.bytes, 32));
}
Root content_hash(View content) {
    // EIP-778 signs the RLP list [seq, k, v, ...] without the signature.
    Buffer bytes;
    bytes.reserve(3 + content.size());
    if (content.size() < 56)
        bytes.push_back(u8(0xc0 + content.size()));
    else {
        bytes.push_back(content.size() < 256 ? 0xf8 : 0xf9);
        if (content.size() >= 256)
            bytes.push_back(u8(content.size() >> 8));
        bytes.push_back(u8(content.size()));
    }
    append(bytes, content);
    return digest(bytes);
}
using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Integer = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
Integer parameter(EVP_PKEY *key, const char *name) {
    BIGNUM *value = nullptr;
    ensure(EVP_PKEY_get_bn_param(key, name, &value) == 1, "missing ENR key parameter");
    return Integer(value, BN_free);
}
Root verify(Bytes<33> compressed, View signature, const Root &hash) {
    ensure(compressed[0] == 2 || compressed[0] == 3, "invalid ENR key prefix");
    char group[] = "secp256k1";
    OSSL_PARAM params[]{
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, compressed.data(), compressed.size()),
        OSSL_PARAM_construct_end()};
    Context loader(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *pub = nullptr;
    ensure(loader && EVP_PKEY_fromdata_init(loader.get()) == 1 &&
               EVP_PKEY_fromdata(loader.get(), &pub, EVP_PKEY_PUBLIC_KEY, params) == 1,
           "invalid ENR public key");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(pub, EVP_PKEY_free);
    Context verifier(EVP_PKEY_CTX_new(pub, nullptr), EVP_PKEY_CTX_free);
    ensure(verifier && EVP_PKEY_public_check(verifier.get()) == 1, "invalid ENR point");

    // OpenSSL verifies the prehashed message with a DER-encoded ECDSA signature.
    ensure(signature.size() == 64, "invalid ENR signature length");
    Integer r(BN_bin2bn(signature.data(), 32, nullptr), BN_free);
    Integer s(BN_bin2bn(signature.data() + 32, 32, nullptr), BN_free);
    auto half = parameter(pub, OSSL_PKEY_PARAM_EC_ORDER);
    ensure(r && s && BN_rshift1(half.get(), half.get()) && BN_cmp(s.get(), half.get()) <= 0,
           "noncanonical ENR signature");
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(ECDSA_SIG_new(), ECDSA_SIG_free);
    ensure(sig && ECDSA_SIG_set0(sig.get(), r.get(), s.get()) == 1, "invalid ENR signature");
    r.release();
    s.release();
    Bytes<72> der{};
    auto *out = der.data();
    auto n = i2d_ECDSA_SIG(sig.get(), &out);
    ensure(n > 0 && EVP_PKEY_verify_init(verifier.get()) == 1 &&
               EVP_PKEY_verify(verifier.get(), der.data(), n, hash.data(), hash.size()) == 1,
           "invalid ENR signature");
    Bytes<64> raw{};
    auto x = parameter(pub, OSSL_PKEY_PARAM_EC_PUB_X);
    auto y = parameter(pub, OSSL_PKEY_PARAM_EC_PUB_Y);
    ensure(BN_bn2binpad(x.get(), raw.data(), 32) == 32 &&
               BN_bn2binpad(y.get(), raw.data() + 32, 32) == 32,
           "invalid ENR coordinates");
    return digest(raw);
}
} // namespace

Enr Enr::read(View raw) {
    ensure(raw.size() <= max_record, "oversized ENR");
    auto data = item(raw, true);
    ensure(raw.empty(), "trailing ENR data");
    auto signature = item(data);
    ensure(signature.size() == 64, "invalid ENR signature length");
    auto content = data;
    Enr result;
    result.sequence = number(item(data));
    std::string_view previous;
    bool identity = false;
    while (!data.empty()) {
        auto name = item(data);
        std::string_view key(reinterpret_cast<const char *>(name.data()), name.size());
        ensure(key > previous, "unordered or duplicate ENR keys");
        previous = key;
        if (key == "id") {
            ensure(fixed<2>(item(data)) == Bytes<2>{'v', '4'}, "unsupported ENR identity scheme");
            identity = true;
        } else if (key == "secp256k1")
            result.public_key = fixed<33>(item(data));
        else if (key == "eth2") {
            auto id = item(data);
            ensure(id.size() == 16, "invalid eth2 fork ID");
            EnrForkId fork;
            fork.digest = fixed<4>(take(id, 4));
            fork.next_version = fixed<4>(take(id, 4));
            fork.next_epoch = 0;
            for (usize i = 0; i < 8; ++i)
                fork.next_epoch |= u64(id[i]) << (8 * i);
            result.eth2 = fork;
        } else if (key == "attnets")
            result.attnets = fixed<8>(item(data));
        else if (key == "syncnets") {
            result.syncnets = fixed<1>(item(data))[0];
            ensure(*result.syncnets < 16, "invalid ENR syncnets");
        } else if (key == "cgc")
            result.custody_group_count = number(item(data));
        else if (key == "nfd")
            result.next_fork_digest = fixed<4>(item(data));
        else if (key == "ip")
            result.ip = fixed<4>(item(data));
        else if (key == "ip6")
            result.ip6 = fixed<16>(item(data));
        else if (key == "tcp")
            result.tcp = port(item(data));
        else if (key == "tcp6")
            result.tcp6 = port(item(data));
        else if (key == "udp")
            result.udp = port(item(data));
        else if (key == "udp6")
            result.udp6 = port(item(data));
        else if (key == "quic")
            result.quic = port(item(data));
        else if (key == "quic6")
            result.quic6 = port(item(data));
        else
            skip_extension(data);
    }
    ensure(identity, "missing ENR identity");
    result.node_id = verify(result.public_key, signature, content_hash(content));
    return result;
}

Enr Enr::parse(std::string_view text) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    ensure(text.starts_with("enr:") && text.size() <= 404, "invalid ENR text");
    text.remove_prefix(4);
    ensure(!text.empty() && text.size() % 4 != 1, "invalid ENR base64 length");
    Buffer raw;
    raw.reserve(max_record);
    u32 bits = 0, count = 0;
    for (auto c : text) {
        auto index = alphabet.find(c);
        ensure(index != alphabet.npos, "invalid ENR base64 character");
        bits = (bits << 6) | u32(index);
        count += 6;
        if (count >= 8) {
            count -= 8;
            raw.push_back(u8(bits >> count));
        }
    }
    ensure(!(bits & ((1u << count) - 1)), "noncanonical ENR base64 tail");
    return read(raw);
}

std::string Enr::peer_id() const {
    // libp2p identity multihash of protobuf PublicKey{Secp256k1, data}.
    Buffer encoded{0, 37, 8, 2, 18, 33};
    append(encoded, public_key);
    constexpr std::string_view alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    Buffer digits;
    for (auto byte : encoded) {
        unsigned carry = byte;
        for (auto &digit : digits) {
            carry += 256u * digit;
            digit = u8(carry % 58);
            carry /= 58;
        }
        while (carry) {
            digits.push_back(u8(carry % 58));
            carry /= 58;
        }
    }
    std::string result = "1"; // One leading zero byte.
    for (auto it = digits.rbegin(); it != digits.rend(); ++it)
        result.push_back(alphabet[*it]);
    return result;
}

static std::string address_prefix(int family, const auto &address) {
    char buf[INET6_ADDRSTRLEN];
    ensure(inet_ntop(family, address.data(), buf, sizeof(buf)), "invalid ENR address");
    return std::string(family == AF_INET ? "/ip4/" : "/ip6/") + buf;
}

std::vector<std::string> Enr::discovery_addresses() const {
    std::vector<std::string> output;
    const auto suffix = "/p2p/" + peer_id();
    if (ip && udp)
        output.push_back(address_prefix(AF_INET, *ip) + "/udp/" + std::to_string(udp) + suffix);
    if (ip6 && (udp6 || udp))
        output.push_back(address_prefix(AF_INET6, *ip6) + "/udp/" + std::to_string(udp6 ? udp6 : udp) +
                         suffix);
    return output;
}

std::vector<std::string> Enr::multiaddrs() const {
    std::vector<std::string> output;
    const auto suffix = "/p2p/" + peer_id();
    auto emit = [&](int family, const auto &address, u16 stream, u16 datagram) {
        auto prefix = address_prefix(family, address);
        if (stream)
            output.push_back(prefix + "/tcp/" + std::to_string(stream) + suffix);
        if (datagram)
            output.push_back(prefix + "/udp/" + std::to_string(datagram) + "/quic-v1" + suffix);
    };
    if (ip)
        emit(AF_INET, *ip, tcp, quic);
    if (ip6)
        emit(AF_INET6, *ip6, tcp6 ? tcp6 : tcp, quic6 ? quic6 : quic);
    return output;
}

EnrMatch enr_match(const Enr &record, const Spec &s, u64 epoch, const Root &genesis) {
    if (!record.eth2 || record.eth2->digest != fork_digest(s, epoch, genesis))
        return EnrMatch::Incompatible;
    u64 next = FAR_FUTURE;
    for (auto activation : s.epochs)
        if (activation > epoch)
            next = std::min(next, activation);
    for (auto item : s.blob_schedule)
        if (item.first > epoch && item.first >= s.start_of(Fork::Fulu))
            next = std::min(next, item.first);
    if (s.unsupported_epoch <= next && s.unsupported_epoch != FAR_FUTURE)
        return EnrMatch::Current;
    if (record.eth2->next_epoch != next ||
        record.eth2->next_version != s.version(s.fork_at(next == FAR_FUTURE ? epoch : next)))
        return EnrMatch::Current;
    if (s.start_of(Fork::Fulu) != FAR_FUTURE) {
        auto expected = next == FAR_FUTURE ? Bytes<4>{} : fork_digest(s, next, genesis);
        if (record.next_fork_digest != expected)
            return EnrMatch::Current;
    }
    return EnrMatch::CurrentAndNext;
}

static bool metadata_matches(const Enr &record, const Spec &s, u64 epoch, bool explicit_hint) {
    if (!record.eth2)
        return false;
    if (s.fork_at(epoch) >= Fork::Izar) {
        if (record.attnets != Bytes<8>{1})
            return false;
        if (record.syncnets && (!explicit_hint || *record.syncnets != 0))
            return false;
    }
    if (s.start_of(Fork::Fulu) == FAR_FUTURE)
        return true;
    // Check advertised capacity against the peer minimum, not the larger
    // minimum for validators. A mismatching nfd remains advisory.
    const auto groups = s.number_of_custody_groups;
    return record.next_fork_digest && record.custody_group_count && s.custody_requirement &&
           *record.custody_group_count >= s.custody_requirement &&
           *record.custody_group_count <= groups && groups && groups <= s.number_of_columns &&
           s.number_of_columns % groups == 0;
}

bool enr_metadata_valid(const Enr &record, const Spec &s, u64 epoch) {
    return metadata_matches(record, s, epoch, false);
}

bool enr_explicit_custody_hint(const Enr &record, const Spec &s, u64 epoch, const Root &genesis) {
    return epoch >= s.start_of(Fork::Fulu) && metadata_matches(record, s, epoch, true) &&
           enr_match(record, s, epoch, genesis) != EnrMatch::Incompatible;
}

bool enr_custody_eligible(const Enr &record, const Spec &s, u64 epoch, const Root &genesis) {
    return epoch >= s.start_of(Fork::Fulu) && enr_metadata_valid(record, s, epoch) &&
           enr_match(record, s, epoch, genesis) != EnrMatch::Incompatible;
}
} // namespace cl
