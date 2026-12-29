// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "spec.hpp"
#include <bit>
#include <cstring>
#include <functional>

namespace cl {
static_assert(std::endian::native == std::endian::little);
template <class T> inline Bytes<sizeof(T)> little(T x) {
    return std::bit_cast<Bytes<sizeof(T)>>(x);
}
inline u64 ceil_div(u64 n, u64 d) {
    return n / d + (n % d != 0);
}
inline Root chunk(View data) {
    ensure(data.size() <= 32, "oversize SSZ chunk");
    Root r{};
    if (!data.empty())
        std::memcpy(r.data(), data.data(), data.size());
    return r;
}
inline Root number_chunk(u64 n) {
    return chunk(little(n));
}
Root sha256(View);
Root pair_hash(const Root &, const Root &);
const Root &zero_hash(unsigned depth);
void parallel_for(usize n, const std::function<void(usize, usize)> &f);
void set_threads(unsigned n);
inline void set_bit(std::span<u8> bits, usize i, bool value) {
    ensure(i / 8 < bits.size(), "bit index outside field");
    auto mask = u8(1u << (i % 8));
    auto &b = bits[i / 8];
    b = value ? u8(b | mask) : u8(b & ~mask);
}
// SSZ tree of a prefix. Implicit padding takes one lookup per missing subtree.
template <class Leaf>
Root subtree(usize start, usize count, unsigned depth, const Leaf &leaf, unsigned base = 0) {
    if (start >= count)
        return zero_hash(depth + base);
    if (depth == 0)
        return leaf(start);
    return pair_hash(subtree(start, count, depth - 1, leaf, base),
                     subtree(start + (usize(1) << (depth - 1)), count, depth - 1, leaf, base));
}
template <class Tree> Root merkle(usize count, u64 limit, bool progressive, const Tree &tree) {
    if (!progressive) {
        ensure(count <= limit, "too many SSZ chunks");
        return tree(0, limit > 1 ? std::bit_width(limit - 1) : 0);
    }
    std::array<Root, 32> spine{};
    usize n = 0;
    for (usize i = 0; i < count; ++n) {
        ensure(n < 32, "SSZ list too long");
        spine[n] = tree(i, unsigned(2 * n));
        i += usize(1) << (2 * n);
    }
    Root r{};
    while (n)
        r = pair_hash(spine[--n], r);
    return r;
}
template <class Leaf> Root tree_root(usize n, u64 limit, bool progressive, const Leaf &leaf) {
    return merkle(n, limit, progressive, [&](usize i, unsigned d) { return subtree(i, n, d, leaf); });
}
inline Root merkleize(std::span<const Root> r, u64 limit, bool progressive = false) {
    return tree_root(r.size(), limit, progressive, [r](usize i) { return r[i]; });
}
inline Root bytes_root(View data, u64 limit, bool progressive = false) {
    return tree_root(ceil_div(data.size(), 32), ceil_div(limit, 32), progressive, [data](usize i) {
        return chunk(data.subspan(i * 32, std::min<usize>(32, data.size() - i * 32)));
    });
}
// Cache 64-chunk subtrees. The progressive tree's pages have a common
// offset of 1 + 4 + 16. The prefix before that offset is always hashed directly.
using Page = std::array<Root, 64>;
void hash_pairs(Root *out, const Root *in, usize pairs);
struct Validator;
void validator_leaves(std::span<const Validator>, Page &);
inline Root page_root(Page &page) {
    std::array<Root, 32> scratch;
    for (usize n = 32; n; n /= 4) {
        hash_pairs(scratch.data(), page.data(), n);
        hash_pairs(page.data(), scratch.data(), n / 2);
    }
    return page.front();
}
Root page_tree(std::span<const Root> roots, unsigned depth);
struct Pages {
    std::optional<Root> cached;
    u64 last_limit = 0;

    std::vector<Root> roots;
    std::vector<u8> dirty;
    std::optional<Fork> fork;
    usize offset = 0;
    void reset() {
        cached.reset();
        fork.reset();
        roots.clear();
        dirty.clear();
    }
    void touch(usize i) {
        cached.reset();
        if (i >= offset && (i - offset) / 64 < dirty.size())
            dirty[(i - offset) / 64] = 1;
    }
    template <class Leaf, class Batch>
    Root root(const Spec &s, usize count, u64 limit, bool progressive, const Leaf &leaf,
              const Batch &batch) {
        if (cached && s.fork == fork && limit == last_limit)
            return *cached;
        last_limit = limit;
        if (fork != s.fork) {
            reset();
            fork = s.fork;
            offset = progressive ? 21 : 0;
        }
        auto n = count <= offset ? 0 : ceil_div(count - offset, 64);
        dirty.resize(n, 1);
        roots.resize(n);
        auto compute = [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                if (dirty[i]) {
                    Page page;
                    usize start = offset + i * 64;
                    usize len = std::min<usize>(64, count - start);
                    batch(page, start, len);
                    std::fill(page.begin() + len, page.end(), Root{});
                    roots[i] = page_root(page);
                    dirty[i] = 0;
                }
        };
        if (n > 128 && std::count(dirty.begin(), dirty.end(), u8(1)) > 128)
            parallel_for(n, compute);
        else
            compute(0, n);
        cached = merkle(count, limit, progressive, [&](usize i, unsigned depth) {
            if (depth < 6)
                return subtree(i, count, depth, leaf);
            auto start = (i - offset) / 64;
            if (start >= n)
                return zero_hash(depth);
            auto len = std::min<usize>(n - start, usize(1) << (depth - 6));
            return page_tree(std::span(roots).subspan(start, len), depth - 6);
        });
        return *cached;
    }
};
} // namespace cl
