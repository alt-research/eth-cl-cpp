// SPDX-License-Identifier: GPL-3.0-only
// Izar leanXMSS signing following eth-cl-rattle crates/xmss/{hash,keys,sign}.
// See NOTICE. This is an interoperability implementation for devnet testing.
#include "cl/xmss_sign.hpp"
#include "cl/transition.hpp"
#include <ethash/keccak.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace cl {
namespace {
using Node = Bytes<20>;
using Path = std::array<Node, 32>;
constexpr unsigned part_height = 10;
constexpr unsigned chains = 80;
constexpr char frame[] = "\0\x12leanXMSS:160-v1\0\0\0";
static_assert(sizeof(frame) - 1 == 20);
static_assert(sizeof(PqSignature) == 4 + sizeof(Node) * (1 + chains + 32));

template <usize N> struct Sensitive {
    Bytes<N> data{};
    Sensitive() = default;
    Sensitive(const Sensitive &) = delete;
    Sensitive &operator=(const Sensitive &) = delete;
    ~Sensitive() { OPENSSL_cleanse(data.data(), data.size()); }
};
void put(u8 *to, u32 x) {
    for (int i = 3; i >= 0; --i) {
        to[i] = u8(x);
        x >>= 8;
    }
}
void prefix(u8 *out, const Node &own, u8 kind, u32 a, u32 b, u32 c) {
    std::copy(own.begin(), own.end(), out);
    std::fill_n(out + 20, 9, 0);
    out[29] = kind;
    put(out + 30, a);
    put(out + 34, b);
    put(out + 38, c);
}
Node digest(View bytes) {
    auto h = ethash_keccak256(bytes.data(), bytes.size());
    Node result;
    std::copy_n(h.bytes, result.size(), result.begin());
    return result;
}
class Derive {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};

  public:
    void operator()(const Root &seed, const Node &own, u8 kind, u32 a, u32 b, u32 c,
                    std::span<u8> result) {
        Sensitive<74> scratch;
        auto &data = scratch.data;
        prefix(data.data(), own, kind, a, b, c);
        std::copy(seed.begin(), seed.end(), data.begin() + 42);
        ensure(ctx && EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr) == 1 &&
                   EVP_DigestUpdate(ctx.get(), data.data(), data.size()) == 1 &&
                   EVP_DigestFinalXOF(ctx.get(), result.data(), result.size()) == 1,
               "XMSS derivation failed");
    }
};
// At the signing leaf also copy the requested point of each chain. The
// authentication path calculation always completes all three steps.
Node one_time(Derive &derive, const Root &seed, const Node &own, u32 index, const Bytes<chains> &digits,
              u8 *signature) {
    Sensitive<42 + chains * 20> scratch;
    auto &ends = scratch.data;
    prefix(ends.data(), own, 1, index, 0, 0);
    derive(seed, own, 5, index, 0, 0, std::span(ends).subspan(42));
    Sensitive<62> chain_input;
    auto &step = chain_input.data;
    for (u32 i = 0; i < chains; ++i) {
        prefix(step.data(), own, 0, index, i, 0);
        auto *here = ends.data() + 42 + 20 * i;
        std::copy_n(here, 20, step.data() + 42);
        for (u8 j = 0; j <= 3; ++j) {
            if (signature && digits[i] == j)
                std::copy_n(step.data() + 42, 20, signature + 20 * i);
            if (j != 3) {
                step[41] = j;
                auto hash = ethash_keccak256(step.data(), step.size());
                std::copy_n(hash.bytes, 20, step.data() + 42);
            }
        }
        std::copy_n(step.data() + 42, 20, here);
    }
    return digest(ends);
}
Node parent(const Node &own, unsigned height, u32 index, const Node &left, const Node &right) {
    Bytes<82> pair;
    prefix(pair.data(), own, 2, 0, height, index);
    std::copy(left.begin(), left.end(), pair.begin() + 42);
    std::copy(right.begin(), right.end(), pair.begin() + 62);
    return digest(pair);
}
// Return the first admissible randomized digest, using the scheme's fixed
// deterministic counter. The Izar message is the zero-extended signing root.
Bytes<chains> sign_digits(View prf, const PqPubkey &key, u32 leaf, const Root &root, u8 *random) {
    Sensitive<116> first;
    std::copy(prf.begin(), prf.end(), first.data.begin());
    std::copy_n(key.begin(), 20, first.data.begin() + 32);
    std::copy_n(frame, 20, first.data.begin() + 52);
    std::copy(root.begin(), root.end(), first.data.begin() + 72);
    put(first.data.data() + 112, leaf);
    auto start = digest(first.data);
    Bytes<124> buf{};
    std::copy(start.begin(), start.end(), buf.begin());
    std::copy(key.begin(), key.end(), buf.begin() + 20);
    std::copy_n(frame, 20, buf.begin() + 60);
    std::copy(root.begin(), root.end(), buf.begin() + 80);
    put(buf.data() + 120, leaf);
    for (u64 attempt = 0; attempt < (u64{1} << 32); ++attempt) {
        auto hash = digest(buf);
        unsigned sum = 0;
        for (auto byte : hash)
            sum += (byte >> 6) + ((byte >> 4) & 3) + ((byte >> 2) & 3) + (byte & 3);
        if (sum == 160) {
            Bytes<chains> digits;
            for (usize i = 0; i < digits.size(); ++i)
                digits[i] = (hash[i / 4] >> (6 - 2 * (i % 4))) & 3;
            std::copy_n(buf.begin(), 20, random);
            return digits;
        }
        for (int i = 19; i >= 0; --i)
            if (++buf[i] != 0)
                break;
    }
    throw Invalid("XMSS signing attempts exhausted");
}
// Reduce one complete level at a time. For a subtree whose leaves begin
// at first, parent addresses must still use absolute tree indices.
Node climb(const Node &own, std::vector<Node> &nodes, u32 first, unsigned level, u32 leaf, Path &path) {
    while (nodes.size() > 1) {
        path.at(level) = nodes.at(((leaf >> level) - first) ^ 1);
        first >>= 1;
        ++level;
        for (usize i = 0; i < nodes.size() / 2; ++i)
            nodes[i] = parent(own, level, first + u32(i), nodes[2 * i], nodes[2 * i + 1]);
        nodes.resize(nodes.size() / 2);
    }
    return nodes.at(0);
}
} // namespace

PqSignature sign_xmss(const Root &seed, const PqPubkey &key, View cache, u32 leaf,
                      const Root &signing_root) {
    ensure(cache.size() >= 8 && offset_at(cache, 0) == 0, "invalid XMSS cache header");
    const u32 last = offset_at(cache, 4);
    const unsigned height = std::bit_width(last);
    ensure(u64(last) + 1 == (u64{1} << height) && leaf <= last, "invalid XMSS leaf range");
    const unsigned low = std::min(height, part_height);
    const usize count = usize{1} << (height - low);
    ensure(cache.size() == 8 + count * 20, "expected a level-10 XMSS cache");
    Node tag{};
    std::copy_n("leanXMSS", 8, tag.begin());
    put(tag.data() + 16, last);
    Sensitive<52> material;
    Derive derive;
    derive(seed, tag, 9, 0, 0, 0, material.data);
    Node own;
    std::copy_n(material.data.begin(), 20, own.begin());
    ensure(std::equal(own.begin(), own.end(), key.begin()), "XMSS seed mismatch");

    Sensitive<sizeof(PqSignature)> work;
    auto &sig = work.data;
    put(sig.data(), leaf);
    auto digits = sign_digits(View(material.data).subspan(20), key, leaf, signing_root, sig.data() + 4);
    const u32 first = (leaf >> low) << low;
    Path path;
    std::vector<Node> nodes(usize{1} << low);
    parallel_for(nodes.size(), [&](usize start, usize end) {
        Derive local;
        for (usize i = start; i < end; ++i) {
            auto index = first + u32(i);
            nodes[i] =
                one_time(local, seed, own, index, digits, index == leaf ? sig.data() + 24 : nullptr);
        }
    });
    Node current = climb(own, nodes, first, 0, leaf, path);
    if (height >= part_height) {
        ensure(std::equal(current.begin(), current.end(), cache.begin() + 8 + 20 * (leaf >> low)),
               "XMSS subtree mismatch");
        nodes.resize(count);
        std::memcpy(nodes.data(), cache.data() + 8, count * 20);
        current = climb(own, nodes, 0, low, leaf, path);
    }
    for (unsigned i = height; i < 32; ++i) {
        if (i == part_height && height < part_height)
            ensure(std::equal(current.begin(), current.end(), cache.begin() + 8),
                   "XMSS short cache mismatch");
        derive(seed, own, 8, 0, i, 1, path[i]);
        current = parent(own, i + 1, 0, current, path[i]);
    }
    ensure(std::equal(current.begin(), current.end(), key.begin() + 20), "XMSS public root mismatch");
    std::memcpy(sig.data() + 24 + chains * 20, path.data(), sizeof(path));
    ensure(PqCheck{key, signing_root, sig}.valid(), "XMSS self-check failed");
    return sig;
}
} // namespace cl
