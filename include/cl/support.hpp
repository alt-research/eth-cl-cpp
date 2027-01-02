// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"
#include <blst.h>
#include <deque>
#include <unordered_map>
#include <cmath>

namespace cl {
inline u64 add(u64 a, u64 b) {
    ensure(a <= UINT64_MAX - b, "addition overflow");
    return a + b;
}
inline u64 subtract(u64 a, u64 b) {
    ensure(a >= b, "negative result");
    return a - b;
}
inline u64 multiply(u64 a, u64 b) {
    u64 v;
    ensure(!__builtin_mul_overflow(a, b, &v), "product overflow");
    return v;
}
inline u64 divide(u64 a, u64 b) {
    ensure(b, "division by zero");
    return a / b;
}
inline u64 remainder(u64 a, u64 b) {
    ensure(b, "modulo by zero");
    return a % b;
}
inline u64 min(u64 a, u64 b) {
    return std::min(a, b);
}
inline u64 max(u64 a, u64 b) {
    return std::max(a, b);
}
inline u64 saturating_sub(u64 a, u64 b) {
    return a >= b ? a - b : 0;
}
inline u64 saturating_add(u64 a, u64 b) {
    return a <= UINT64_MAX - b ? a + b : UINT64_MAX;
}
inline u64 saturating_mul(u64 a, u64 b) {
    u64 v;
    return __builtin_mul_overflow(a, b, &v) ? UINT64_MAX : v;
}
inline u8 wrapping_shr(u8 a, u32 b) {
    return a >> (b % 8);
}
inline u64 scale(u64 a, u64 b, u64 c) {
    ensure(c, "zero divisor");
    auto v = static_cast<unsigned __int128>(a) * b / c;
    ensure(v <= UINT64_MAX, "quotient overflow");
    return u64(v);
}
inline u64 square_root(u64 x) {
    u64 y = std::min<u64>(UINT32_MAX, u64(std::sqrt(double(x))));
    while (y * y > x)
        --y;
    while (y < UINT32_MAX && (y + 1) * (y + 1) <= x)
        ++y;
    return y;
}
template <class T> const auto &at(const T &items, usize i) {
    ensure(i < items.size(), "list too short");
    return items[i];
}
template <class T> auto rest(std::vector<T> items, usize n) {
    items.erase(items.begin(), items.begin() + std::min(n, items.size()));
    return items;
}
template <class T, class V> void extend(T &x, const V &y) {
    x.insert(x.end(), y.begin(), y.end());
}
template <class T> auto copy_vector(std::span<const T> xs) {
    return std::vector<T>(xs.begin(), xs.end());
}
template <class T> auto slice(T &x, usize start, usize end = dynamic) {
    ensure(start <= x.size() && (end == dynamic || (end >= start && end <= x.size())), "invalid slice");
    return std::span(x).subspan(start, end == dynamic ? end : end - start);
}
template <class T> auto slice(const T &x, usize start, usize end = dynamic) {
    ensure(start <= x.size() && (end == dynamic || (end >= start && end <= x.size())), "invalid slice");
    return std::span(x).subspan(start, end == dynamic ? end : end - start);
}
inline bool operator==(View a, View b) {
    return std::ranges::equal(a, b);
}
inline void copy_from_slice(std::span<u8> dst, View src) {
    ensure(dst.size() == src.size(), "wrong byte count");
    std::copy(src.begin(), src.end(), dst.begin());
}
inline void sort_unique(std::vector<u64> &a) {
    std::sort(a.begin(), a.end());
}
inline void mark(std::span<u8> dst, usize i, bool holds) {
    ensure(i < dst.size(), "invalid validator index");
    dst[i] |= holds;
}
inline void put(std::span<u64> dst, usize i, u64 val) {
    ensure(i < dst.size(), "invalid delta index");
    dst[i] = val;
}
inline bool is_valid_branch(Root leaf, std::span<const Root> branch, usize depth, u64 i,
                            const Root &root) {
    if (depth > 63 || branch.size() != depth)
        return false;
    for (auto &other : branch) {
        leaf = i & 1 ? pair_hash(other, leaf) : pair_hash(leaf, other);
        i >>= 1;
    }
    return leaf == root;
}
struct Hasher {
    Bytes<128> bytes;
    usize used = 0;
    void update(View data) {
        ensure(data.size() <= bytes.size() - used, "input too large");
        std::copy(data.begin(), data.end(), bytes.begin() + used);
        used += data.size();
    }
    Root finish() const { return sha256({bytes.data(), used}); }
};
inline Root compute_domain(const Spec &, Bytes<4> purpose, Bytes<4> version, const Root &genesis) {
    Root data = pair_hash(chunk(version), genesis), result{};
    std::copy(purpose.begin(), purpose.end(), result.begin());
    std::copy_n(data.begin(), 28, result.begin() + 4);
    return result;
}
template <class T> Root signing_root(const Spec &s, const T &x, const Root &domain) {
    return pair_hash(hash_tree_root(s, x), domain);
}
struct Shuffle {
    Root seed;
    u64 count;
    std::vector<u64> pivots;
    Shuffle(const Root &, u64, u64);
    u64 at(u64) const;
    void apply(std::span<u64>) const;
    Root source(u8 round, u32 bucket) const;
};
struct Randomness {
    Root seed;
    u64 block = UINT64_MAX;
    Root bytes{};
    void load(u64 i) {
        if (block != i) {
            block = i;
            Hasher h;
            h.update(seed);
            h.update(little(i));
            bytes = h.finish();
        }
    }
    u64 byte(u64 i) {
        load(i / 32);
        return bytes[i % 32];
    }
    u64 pair(u64 i) {
        load(i / 16);
        auto j = i % 16 * 2;
        return bytes[j] | u64(bytes[j + 1]) << 8;
    }
};
struct Committees {
    u64 epoch;
    Root decision;
    u64 per_slot;
    std::vector<u64> members;
    std::span<const u64> get(const Spec &s, u64 slot, u64 index) const;
};
struct KeyHash {
    usize operator()(const Pubkey &k) const noexcept {
        usize h;
        // A padded Izar key always starts with eight zeros.
        std::memcpy(&h, k.data() + 8, sizeof h);
        return h;
    }
};
struct SignatureSet {
    blst_p1_affine key;
    Root message;
    Signature signature;
    bool valid() const;
};
// Only decoded signer points can cross replay boundaries. Each use still
// compares the full compressed key against the current validator registry.
class SignerPoints {
    friend class Shared;
    // Like eth-cl-rattle's HalfKey, keep the validated y beside the original bytes.
    struct Entry {
        Pubkey encoded;
        blst_fp y;
    };
    static_assert(sizeof(Entry) == sizeof(blst_p1_affine));
    std::vector<Entry> points;
    // Zero means unseen. Only keys which passed unpack have a one-based slot.
    std::vector<u32> point_slots;

  public:
    usize size() const { return points.size(); }
};
// The open-addressed table and scan cursor refer to one append-only
// history. A different branch can have the same length but different keys.
class ValidatorIndex {
    friend class Shared;
    std::vector<u32> slots;
    usize scanned = 0;
    bool pq = false;

  public:
    usize size() const { return scanned; }
};
class Shared {
    std::unordered_map<Pubkey, blst_p1_affine, KeyHash> keys;
    ValidatorIndex index;
    SignerPoints signers;
    blst_p1_affine sum(std::span<const Pubkey>);

  public:
    std::deque<Committees> cache;
    void swap_index(ValidatorIndex &other) noexcept { std::swap(index, other); }
    void swap_signers(SignerPoints &other) noexcept { std::swap(signers, other); }
    blst_p1_affine sum_indices(const Validators &, std::span<const u64>);
    std::optional<usize> place(const Validators &, const Pubkey &, bool pq = false);
    std::vector<usize> places(const Validators &, std::span<const Pubkey>);
    bool is_signed(const Pubkey &, const Root &, const Signature &);
    Pubkey aggregate_key(std::span<const Pubkey>);
    SignatureSet signature_set(std::span<const Pubkey>, const Root &, const Signature &);
};
} // namespace cl
