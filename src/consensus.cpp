// SPDX-License-Identifier: GPL-3.0-only
#include "cl/transition.hpp"
#include <atomic>
#include <bitset>
namespace cl {
Shuffle::Shuffle(const Root &key, u64 n, u64 rounds) : seed(key), count(n) {
    ensure(n > 0 && n < (1ull << 40) && rounds <= 256, "invalid shuffle parameters");
    for (u64 i = 0; i < rounds; ++i) {
        Bytes<33> data;
        std::copy(seed.begin(), seed.end(), data.begin());
        data[32] = u8(i);
        auto digest = sha256(data);
        u64 pivot;
        std::memcpy(&pivot, digest.data(), 8);
        pivots.push_back(pivot % n);
    }
}
Root Shuffle::source(u8 round, u32 bucket) const {
    Bytes<37> data;
    std::memcpy(data.data(), seed.data(), 32);
    data[32] = round;
    std::memcpy(data.data() + 33, &bucket, 4);
    return sha256(data);
}
u64 Shuffle::at(u64 index) const {
    ensure(index < count, "shuffle index out of range");
    for (usize i = 0; i < pivots.size(); ++i) {
        u64 flip = pivots[i] >= index ? pivots[i] - index : pivots[i] + count - index;
        u64 pos = std::max(index, flip);
        auto bits = source(u8(i), u32(pos >> 8));
        if ((bits[(pos >> 3) & 31] >> (pos & 7)) & 1)
            index = flip;
    }
    return index;
}
// Reverse round order for the full permutation. In each half, visit the
// larger index in descending order to reuse all 256 bits of a digest.
void Shuffle::apply(std::span<u64> items) const {
    ensure(items.size() == count, "shuffle length mismatch");
    for (usize i = pivots.size(); i > 0; --i) {
        auto pivot = pivots[i - 1];
        const usize first = (pivot + 1) / 2, total = first + (count - pivot - 1) / 2;
        // Each pair in a round touches two distinct entries, with no overlap
        // across workers. The pool barrier separates successive rounds.
        auto swap_pairs = [&](usize l, usize h, usize pairs) {
            const auto end = l + pairs;
            while (l < end) {
                const auto bits = source(u8(i - 1), u32(h >> 8));
                const auto base = h & ~usize(255);
                while (l < end && h >= base) {
                    auto bit = (bits[(h >> 3) & 31] >> (h & 7)) & 1;
                    const u64 mask = u64(0) - bit;
                    const u64 d = (items[l] ^ items[h]) & mask;
                    items[l++] ^= d;
                    items[h--] ^= d;
                }
            }
        };
        auto round = [&](usize lo, usize hi) {
            if (lo < first)
                swap_pairs(lo, pivot - lo, std::min(first, hi) - lo);
            if (hi > first) {
                auto j = std::max(first, lo);
                swap_pairs(pivot + 1 + (j - first), count - 1 - (j - first), hi - j);
            }
        };
        if (total >= 65536)
            parallel_for(total, round);
        else
            round(0, total);
    }
}
std::span<const u64> Committees::get(const Spec &s, u64 slot, u64 index) const {
    ensure(index < per_slot, "committee out of range");
    auto count = multiply(per_slot, s.slots_per_epoch);
    auto i = (slot % s.slots_per_epoch) * per_slot + index;
    auto first = multiply(members.size(), i) / count, end = multiply(members.size(), i + 1) / count;
    return std::span(members).subspan(first, end - first);
}
std::optional<Root> Step::decision_root(u64 epoch) {
    const auto late = s.has(Fork::Izar) && epoch == s.start_of(Fork::Izar);
    const auto slot = start_of(saturating_sub(epoch, late ? 0 : s.min_seed_lookahead));
    if (!slot)
        return state.genesis_validators_root;
    if (slot > state.slot || state.slot - slot >= s.slots_per_historical_root)
        return {};
    return block_root_at(slot - 1);
}
const Committees &Step::committees(u64 epoch) {
    auto id = decision_root(epoch);
    ensure(id.has_value(), "unknown committee epoch");
    for (const auto &c : shared.cache)
        if (c.epoch == epoch && c.decision == *id)
            return c;
    if (shared.cache.size() == 8)
        shared.cache.pop_front();
    shared.cache.push_back(shuffle_committees(epoch, *id));
    return shared.cache.back();
}
std::vector<u64> Step::slot_committee(u64 slot) {
    auto epoch = epoch_of(slot);
    Committees tmp{};
    const auto &group =
        knows_committees(epoch) ? committees(epoch) : (tmp = shuffle_committees(epoch, {}));
    std::vector<u64> indices;
    for (usize i = 0; i < group.per_slot; ++i)
        extend(indices, group.get(s, slot, i));
    return indices;
}
std::optional<usize> Shared::place(const Validators &vals, const Pubkey &key, bool pq) {
    if (pq_registry != pq) {
        registry.clear();
        scanned = 0;
        pq_registry = pq;
    }
    auto key_at = [&](usize i) { return pq ? as_pubkey(vals[i].pq().pq_pubkey) : vals[i].pubkey; };
    ensure(vals.size() < UINT32_MAX, "validator index capacity");
    if (scanned > vals.size() || vals.size() * 3 > registry.size() * 2 || registry.empty()) {
        scanned = 0;
        registry.assign(std::bit_ceil(vals.size() * 2 + 1), 0);
    }
    auto mask = registry.size() - 1;
    auto locate = [&](const Pubkey &k) {
        auto j = KeyHash{}(k)&mask;
        while (registry[j] != 0 && key_at(registry[j] - 1) != k)
            j = (j + 1) & mask;
        return j;
    };
    while (scanned < vals.size()) {
        auto j = locate(key_at(scanned));
        if (!registry[j])
            registry[j] = u32(scanned + 1);
        ++scanned;
    }
    auto found = registry[locate(key)];
    if (!found)
        return {};
    return found - 1;
}
std::vector<usize> Shared::places(const Validators &vals, std::span<const Pubkey> pubs) {
    if (pubs.empty())
        return {};
    ensure(vals.size() < UINT32_MAX, "validator index capacity");
    if (committee_places.size() == pubs.size() &&
        std::equal(committee_places.begin(), committee_places.end(), pubs.begin(),
                   [&](usize i, const Pubkey &key) { return i < vals.size() && vals[i].pubkey == key; }))
        return committee_places;
    std::vector<usize> ids;
    ids.reserve(pubs.size());
    if (registry.empty() || pq_registry) {
        // One scan on a cold registry, as in Rattle's batched lookup.
        // The filter only skips impossible matches. Resolve collisions
        // using the full key and retain the first matching validator.
        std::bitset<65536> candidates;
        auto prefix = [](const Pubkey &key) { return usize(key[1]) | (usize(key[2]) << 8); };
        std::unordered_map<Pubkey, usize, KeyHash> wanted;
        wanted.reserve(pubs.size());
        for (const auto &key : pubs) {
            candidates.set(prefix(key));
            wanted.emplace(key, vals.size());
        }
        auto left = wanted.size();
        for (usize i = 0; i < vals.size() && left; ++i) {
            const auto &key = vals[i].pubkey;
            if (!candidates[prefix(key)])
                continue;
            auto entry = wanted.find(key);
            if (entry != wanted.end() && entry->second == vals.size()) {
                entry->second = i;
                --left;
            }
        }
        ensure(!left, "sync committee key missing from state");
        for (const auto &key : pubs)
            ids.push_back(wanted.at(key));
        committee_places = ids;
        return ids;
    }
    for (auto &k : pubs) {
        auto i = place(vals, k);
        ensure(i.has_value(), "sync committee key missing from state");
        ids.push_back(*i);
    }
    committee_places = ids;
    return ids;
}
static blst_p1_affine unpack(const Pubkey &encoded) {
    blst_p1_affine p;
    ensure(blst_p1_uncompress(&p, encoded.data()) == BLST_SUCCESS && !blst_p1_affine_is_inf(&p) &&
               blst_p1_affine_in_g1(&p),
           "invalid BLS public key");
    return p;
}
// Indices are sorted before aggregation. A single branch only appends
// validators and keeps their public keys immutable through Heze.
blst_p1_affine Shared::sum_indices(const Validators &vals, std::span<const u64> indices) {
    ensure(!indices.empty(), "no signers");
    ensure(vals.size() < UINT32_MAX, "validator index capacity");
    auto &points = signers.points;
    auto &point_slots = signers.point_slots;
    if (point_slots.size() < vals.size())
        point_slots.resize(vals.size());
    // A registry may have many retired validators. Store their index only,
    // and pack verified points densely in order of first use. Keep new slots
    // private until all of this call's key checks have succeeded.
    const auto cached = points.size();
    usize missing = 0;
    std::vector<u32> slots;
    slots.reserve(indices.size());
    u64 previous = UINT64_MAX;
    for (auto i : indices) {
        ensure(i < vals.size() && (previous == UINT64_MAX || i > previous), "invalid signer indices");
        const auto pos = point_slots[i];
        slots.push_back(pos ? pos - 1 : u32(cached + missing++));
        previous = i;
    }
    // All indices are unique. Keep disjoint chunks small for cold keys,
    // whose validation dominates cache hits and varies across CPU cores.
    const usize count = indices.size();
    const bool cold = missing >= 64;
    const usize chunk = cold ? 16 : 256;
    const usize parts = ceil_div(count, chunk);
    std::vector<blst_p1> sums(parts);
    std::atomic<usize> next{0};
    auto load = [&](usize, usize) {
        for (;;) {
            const auto j = next.fetch_add(1, std::memory_order_relaxed);
            if (j >= parts)
                return;
            blst_p1 acc{};
            const usize end = std::min(count, (j + 1) * chunk);
            for (usize k = j * chunk; k < end; ++k) {
                auto i = indices[k];
                auto &point = points[slots[k]];
                const auto &encoded = vals[i].pubkey;
                if (slots[k] >= cached) {
                    point = unpack(encoded);
                } else {
                    // A reused cache must never substitute a different key
                    // at this index after a registry change.
                    Pubkey prior;
                    blst_p1_affine_compress(prior.data(), &point);
                    if (prior != encoded)
                        point = unpack(encoded);
                }
                blst_p1_add_or_double_affine(&acc, &acc, &point);
            }
            sums[j] = acc;
        }
    };
    if (!points.capacity())
        points.reserve(vals.size());
    points.resize(cached + missing);
    try {
        if ((cold || count >= 512) && parts > 1)
            parallel_for(parts, load);
        else
            load(0, parts);
    } catch (...) {
        points.resize(cached);
        throw;
    }
    if (missing)
        for (usize k = 0; k < count; ++k)
            if (slots[k] >= cached)
                point_slots[indices[k]] = slots[k] + 1;

    auto acc = sums.front();
    for (usize i = 1; i < parts; ++i)
        blst_p1_add_or_double(&acc, &acc, &sums[i]);
    blst_p1_affine sum;
    blst_p1_to_affine(&sum, &acc);
    return sum;
}
blst_p1_affine Shared::sum(std::span<const Pubkey> pubs) {
    ensure(!pubs.empty(), "missing signers");
    std::vector<Pubkey> missing;
    for (auto &key : pubs)
        if (!keys.contains(key))
            missing.push_back(key);
    if (!missing.empty()) {
        std::vector<blst_p1_affine> fresh(missing.size());
        auto work = [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                fresh[i] = unpack(missing[i]);
        };
        if (missing.size() >= 128)
            parallel_for(missing.size(), work);
        else
            work(0, missing.size());
        for (usize i = 0; i < missing.size(); ++i)
            keys.emplace(missing[i], fresh[i]);
    }
    blst_p1 acc{};
    for (const auto &key : pubs)
        blst_p1_add_or_double_affine(&acc, &acc, &keys.at(key));
    blst_p1_affine result;
    blst_p1_to_affine(&result, &acc);
    return result;
}
Pubkey Shared::aggregate_key(std::span<const Pubkey> pubs) {
    auto p = sum(pubs);
    Pubkey out;
    blst_p1_affine_compress(out.data(), &p);
    return out;
}
SignatureSet Shared::signature_set(std::span<const Pubkey> pubs, const Root &msg, const Signature &sig) {
    return {sum(pubs), msg, sig};
}
bool SignatureSet::valid() const {
    static constexpr char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    blst_p2_affine p;
    return !blst_p1_affine_is_inf(&key) && blst_p2_uncompress(&p, signature.data()) == BLST_SUCCESS &&
           !blst_p2_affine_is_inf(&p) && blst_p2_affine_in_g2(&p) &&
           blst_core_verify_pk_in_g1(&key, &p, true, message.data(), message.size(),
                                     reinterpret_cast<const u8 *>(dst), sizeof(dst) - 1, nullptr,
                                     0) == BLST_SUCCESS;
}
bool Shared::is_signed(const Pubkey &key, const Root &msg, const Signature &sig) {
    try {
        return SignatureSet{unpack(key), msg, sig}.valid();
    } catch (const Invalid &) {
        return false;
    }
}
void Step::expect_signature(std::span<const Pubkey> pubs, const Root &msg, const Signature &sig) {
    if (s.checks_signatures)
        signatures.push_back(shared.signature_set(pubs, msg, sig));
}
void Step::expect_attestation(const Attestation &att, std::span<const u64> indices) {
    if (s.has(Fork::Izar))
        return expect_pq_attesters(indices, att.data, att.pq_signatures.items());
    if (!s.checks_signatures)
        return;
    auto key = shared.sum_indices(state.validators, indices);
    auto msg = message(att.data, DOMAIN_BEACON_ATTESTER, att.data.target.epoch);
    signatures.push_back({key, msg, att.signature});
}
void Step::settle() {
    auto pq = std::exchange(pq_checks, {});
    if (!pq.empty())
        parallel_for(pq.size(), [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                ensure(pq[i].valid(), "invalid XMSS signature");
        });
    auto pending = std::exchange(signatures, {});
    parallel_for(pending.size(), [&](usize lo, usize hi) {
        for (usize i = lo; i < hi; ++i)
            ensure(pending[i].valid(), "invalid BLS signature");
    });
}
} // namespace cl
