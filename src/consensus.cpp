// SPDX-License-Identifier: GPL-3.0-only
#include "cl/transition.hpp"
#include <atomic>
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
                const auto stop = std::min(end, l + (h & 255) + 1);
                auto exchange = [&](usize a, usize b, unsigned bit) {
                    const u64 mask = u64(0) - (bit & 1);
                    const u64 d = (items[a] ^ items[b]) & mask;
                    items[a] ^= d;
                    items[b] ^= d;
                };
                // A pivot or worker boundary can split a byte. Once aligned,
                // use all eight decisions in descending order, as in Lighthouse.
                auto single = [&] {
                    exchange(l, h, bits[(h >> 3) & 31] >> (h & 7));
                    ++l;
                    --h;
                };
                while (l < stop && (h & 7) != 7)
                    single();
                while (stop - l >= 8) {
                    const auto byte = bits[(h >> 3) & 31];
                    for (usize k = 0; k < 8; ++k)
                        exchange(l + k, h - k, byte >> (7 - k));
                    l += 8;
                    h -= 8;
                }
                while (l < stop)
                    single();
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
    auto &registry = index.slots;
    auto &scanned = index.scanned;
    if (index.pq != pq) {
        registry.clear();
        scanned = 0;
        index.pq = pq;
    }
    auto key_at = [&](usize i) { return pq ? as_pubkey(vals.lookup(i).pq().pq_pubkey) : vals.lookup(i).pubkey; };
    ensure(vals.size() < UINT32_MAX, "validator index capacity");
    if (scanned > vals.size() || vals.size() * 3 > registry.size() * 2 || registry.empty()) {
        scanned = 0;
        // Match the two-thirds occupancy threshold above. Even a one-row
        // table needs an empty bucket to terminate an unsuccessful search.
        registry.assign(std::bit_ceil((vals.size() * 3 + 1) / 2), 0);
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
    std::vector<usize> ids;
    ids.reserve(pubs.size());
    for (auto &k : pubs) {
        auto i = place(vals, k);
        ensure(i.has_value(), "sync committee key missing from state");
        ids.push_back(*i);
    }
    return ids;
}
static blst_p1_affine unpack(const Pubkey &encoded) {
    blst_p1_affine p;
    ensure(blst_p1_uncompress(&p, encoded.data()) == BLST_SUCCESS && !blst_p1_affine_is_inf(&p) &&
               blst_p1_affine_in_g1(&p),
           "invalid BLS public key");
    return p;
}
// Only after the full encoding, including its sign, matched a validated
// key. Clear the three encoding flags only for conversion.
static blst_p1_affine restore_point(Pubkey x, const blst_fp &y) {
    blst_p1_affine point;
    x[0] &= 0x1f;
    blst_fp_from_bendian(&point.x, x.data());
    point.y = y;
    return point;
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
    constexpr usize warm_chunk = 256;
    const usize chunk = cold ? 16 : warm_chunk;
    const usize parts = ceil_div(count, chunk);
    std::vector<blst_p1> sums(parts);
    std::atomic<usize> next{0};
    auto validated = [&](usize k) {
        auto &entry = points[slots[k]];
        const auto &encoded = vals.lookup(indices[k]).pubkey;
        if (slots[k] < cached && entry.encoded == encoded)
            return restore_point(entry.encoded, entry.y);
        auto point = unpack(encoded);
        entry = {encoded, point.y};
        return point;
    };
    auto load = [&](usize, usize) {
        std::array<blst_p1_affine, warm_chunk> batch;
        for (;;) {
            const auto j = next.fetch_add(1, std::memory_order_relaxed);
            if (j >= parts)
                return;
            const usize begin = j * chunk;
            const usize end = std::min(count, (j + 1) * chunk);
            if (end - begin >= 128) {
                // Like Rattle's msm::add_up, amortize inversions across
                // public points. blst takes a null-terminated contiguous
                // run here. Every entry still needs its own key check.
                for (usize k = begin; k < end; ++k)
                    batch[k - begin] = validated(k);
                const blst_p1_affine *run[] = {batch.data(), nullptr};
                blst_p1s_add(&sums[j], run, end - begin);
            } else {
                blst_p1 acc{};
                for (usize k = begin; k < end; ++k) {
                    const auto point = validated(k);
                    blst_p1_add_or_double_affine(&acc, &acc, &point);
                }
                sums[j] = acc;
            }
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
        // As in Lighthouse's ValidatorPubkeyCache::get_or_decompress,
        // sync committee keys can reuse points validated for attestations.
        // The index is only a hint: it and the sparse points can come from
        // different branches. Limit collision work before normal validation.
        auto resolve = [&](const Pubkey &key) {
            if (!index.pq && !index.slots.empty() && !signers.points.empty()) {
                const auto mask = index.slots.size() - 1;
                const auto start = KeyHash{}(key) & mask;
                for (usize j = 0; j < 8; ++j) {
                    auto row = index.slots[(start + j) & mask];
                    if (!row)
                        break;
                    if (row > signers.point_slots.size())
                        continue;
                    auto slot = signers.point_slots[row - 1];
                    if (!slot)
                        continue;
                    const auto &entry = signers.points[slot - 1];
                    if (entry.encoded == key)
                        return restore_point(entry.encoded, entry.y);
                }
            }
            return unpack(key);
        };
        auto work = [&](usize lo, usize hi) {
            for (usize i = lo; i < hi; ++i)
                fresh[i] = resolve(missing[i]);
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
