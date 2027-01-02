// SPDX-License-Identifier: GPL-3.0-only
#include "cl/node.hpp"
#include "cl/execution.hpp"
#include "cl/builder.hpp"
#include <atomic>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <numeric>
#include <thread>

using namespace cl;
template <class F> void rejects(F f) {
    try {
        f();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("bad input was accepted");
}

#include "orb2_requests.inc"
#include "orb2_core.inc"
#include "orb2_payload.inc"
#include "orb2_pending.inc"
#include "orb2_withdraw.inc"
#include "orb2_committees.inc"
#include "orb2_attestations.inc"

void check_checkpoint_reader(const fs::path &file, const Spec &s, const Buffer &raw) {
    // The slot must determine the schema even if the caller last read another fork.
    const auto initial = s.at(s.fork == Fork::Phase0 ? Fork::Izar : Fork::Phase0);
    auto buffered_spec = initial, file_spec = initial;
    const auto expected = load_state(buffered_spec, raw);
    auto loaded = load_state_file(file_spec, file);
    ensure(buffered_spec.fork == s.fork && file_spec.fork == s.fork && loaded == expected &&
               encode(s, loaded) == raw && hash_tree_root(s, loaded) == hash_tree_root(s, expected),
           "file checkpoint differs from buffered checkpoint");
    if (s.fork != Fork::Fulu && s.fork != Fork::Izar)
        return;

    // The first deposit after restart must not copy the whole registry.
    const auto *rows = loaded.validators.data();
    loaded.validators.push_back(expected.validators[0]);
    auto updated = expected.validators;
    updated.push_back(expected.validators[0]);
    ensure(rows == loaded.validators.data() &&
               hash_tree_root(s, loaded.validators) == hash_tree_root(s, updated),
           "checkpoint registry reallocated or returned a stale root on append");

    const auto invalid = file.parent_path() / "invalid.ssz";
    auto reject_both = [&](View bytes) {
        std::ofstream out(invalid, std::ios::binary);
        out.write(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        out.close();
        ensure(bool(out), "cannot write invalid checkpoint fixture");
        auto a = initial, b = initial;
        rejects([&] { load_state(a, bytes); });
        rejects([&] { load_state_file(b, invalid); });
    };

    // historical_roots follows the two fixed root vectors. Heze removed
    // eth1_data, the eth1_data_votes offset and eth1_deposit_index.
    const usize first = 48 + Codec<ForkRecord>::fixed(s) + Codec<BeaconBlockHeader>::fixed(s) +
                        2 * s.slots_per_historical_root * 32;
    const usize registry = first + 4 + (s.has(Fork::Heze) ? 0 : Codec<Eth1Data>::fixed(s) + 4 + 8);
    const usize head = Codec<BeaconState>::layout(s, expected).size;
    const usize begin = offset_at(raw, registry), end = offset_at(raw, registry + 4);
    const auto width = Codec<Validator>::fixed(s);
    const auto n = expected.validators.size();
    ensure(offset_at(raw, first) == head && begin > head && n > 4096 &&
               end == begin + n * width && end <= raw.size(),
           "unexpected checkpoint layout");
    for (auto size : {usize(47), head - 1, end - 1, raw.size() - 1})
        reject_both(View(raw).first(size));
    auto bad = raw;
    auto bad_offset = [&](usize pos, usize value) {
        offset_to(bad, pos, value);
        reject_both(bad);
        offset_to(bad, pos, offset_at(raw, pos));
    };
    bad_offset(first, head + 1);
    bad_offset(registry + 4, begin - 1);
    bad_offset(registry + 4, end - 1);
    bad_offset(registry + 4, raw.size() + 1);
    // The four trailing epochs follow the slashed flag in both schemas.
    for (auto row : {usize(4095), usize(4096), n - 1}) {
        const auto flag = begin + (row + 1) * width - 33;
        bad[flag] = 2;
        reject_both(bad);
        bad[flag] = raw[flag];
    }
    auto wrong = expected;
    wrong.fork.current_version[0] ^= 1;
    reject_both(encode(s, wrong));
    wrong.fork = expected.fork;
    wrong.balances.push_back(0);
    reject_both(encode(s, wrong)); // Valid SSZ, inconsistent validator and balance counts.
}

void check_checkpoint_writer() {
    auto name = (fs::temp_directory_path() / "checkpoint.XXXXXX").string();
    ensure(mkdtemp(name.data()), "cannot create checkpoint test directory");
    struct Temporary {
        fs::path path;
        ~Temporary() {
            std::error_code ignored;
            fs::remove_all(path, ignored);
        }
    } tmp{name};
    auto file = tmp.path / "state.ssz";
    for (auto fork : FORKS) {
        Spec s(true, fork);
        std::iota(s.epochs.begin(), s.epochs.end(), u64(0));
        auto state = zero<BeaconState>(s);
        const auto previous = fork == Fork::Phase0 ? fork : FORKS[usize(fork) - 1];
        state.slot = s.start_of(fork) * s.slots_per_epoch + 1;
        state.fork = {s.version(previous), s.version(fork), s.start_of(fork)};
        if (fork == Fork::Fulu || fork == Fork::Izar)
            state.historical_roots.push_back(Root{42}); // A nonempty list before the registry.
        if (fork == Fork::Izar)
            state.attesting_sets.set(0, AttestingSet{state.fork.epoch, std::vector<u64>{0, 4096},
                                                     std::vector<u64>{1, 4095}, 4});
        if (s.has(Fork::Bellatrix) && !s.has(Fork::Gloas))
            state.latest_execution_payload_header.extra_data.push_back(42);
        // Exercise empty lists, exact batches and a one-record final batch.
        const usize n = fork == Fork::Fulu ? 8193 : fork == Fork::Izar ? 8192 : 7;
        for (usize i = 0; i < n; ++i) {
            Validator v{};
            v.pubkey[0] = u8(i);
            v.withdrawal_credentials[31] = u8(i + 1);
            v.effective_balance = (24 + i % 9) * s.effective_balance_increment;
            if (s.has(Fork::Izar) && i % 3) {
                auto fields = std::make_shared<IzarValidator>();
                fields->version = u8(i);
                fields->pq_pubkey[39] = u8(i + 1);
                fields->vrf_root[12] = u8(i + 2);
                fields->execution_address[19] = u8(i + 3);
                fields->max_effective_balance = 2048000000000ULL - i;
                v.izar.data = fields;
            }
            v.activation_epoch = i;
            v.slashed = i % 3 == 0;
            state.validators.push_back(v);
            state.balances.push_back(i * 1000000000ULL);
            if (s.has(Fork::Altair)) {
                state.inactivity_scores.push_back(2 * i);
                state.previous_epoch_participation.push_back(u8(i % 8));
                state.current_epoch_participation.push_back(0);
            }
        }
        auto expected = encode(s, state);
        save_state(file, s, state);
        ensure(read_file(file) == expected, "streamed checkpoint differs from SSZ");
        check_checkpoint_reader(file, s, expected);
        if (fork == Fork::Phase0) {
            const auto candidate = tmp.path / "candidate.ssz";
            save_state(candidate, s, state, true);
            ++state.slot;
            rejects([&] { save_state(candidate, s, state, true); });
            --state.slot;
            ensure(read_file(candidate) == expected && fs::hard_link_count(candidate) == 1,
                   "exclusive checkpoint replaced an existing file or leaked its staging link");
            fs::remove(candidate);
            auto target = tmp.path / "directory";
            fs::create_directory(target);
            try {
                save_state(target, s, state);
                throw Invalid("checkpoint replaced directory");
            } catch (const fs::filesystem_error &) {
                ensure(fs::is_directory(target), "failed save deleted directory");
            }
            for (auto &entry : fs::directory_iterator(tmp.path))
                ensure(entry.path() == file || entry.path() == target, "temporary checkpoint left behind");
        }
        if (fork == Fork::Fulu) {
            s.validator_registry_limit = n - 1;
            rejects([&] { load_state_file(s, file); });
            rejects([&] { save_state(file, s, state); });
            ensure(read_file(file) == expected, "invalid registry replaced a checkpoint");
        }
    }
}

void check_epoch_rewards(Fork fork, usize count) {
    const Spec s(true, fork);
    auto st = zero<BeaconState>(s);
    st.slot = 8 * s.slots_per_epoch;
    for (usize i = 0; i < count; ++i) {
        Validator v{};
        v.effective_balance = (24 + i % 9) * s.effective_balance_increment;
        v.exit_epoch = i % 11 == 9 ? 4 : FAR_FUTURE;
        v.withdrawable_epoch = FAR_FUTURE;
        v.slashed = i % 13 == 8;
        st.validators.push_back(v);
        st.balances.push_back(i == 2 ? 1 : v.effective_balance);
        st.previous_epoch_participation.push_back(u8(i % 8));
        st.current_epoch_participation.push_back(0);
        st.inactivity_scores.push_back(i * 3);
    }
    if (fork == Fork::Izar)
        for (u64 epoch : {7, 8})
            st.attesting_sets.set(
                epoch % s.attesting_set_epochs,
                AttestingSet{epoch, std::vector<u64>{0, 1, 3, 5}, std::vector<u64>{2, 7}, 9});
    const auto old = st.balances;
    Shared shared;
    for (bool leak : {false, true}) {
        st.finalized_checkpoint.epoch = leak ? 0 : 7;
        // Apply the individual components in spec order, including zero
        // clamping between a missed source and a successful target.
        auto expected = old.to_vec();
        const auto parts = Step(s, st, shared).reward_parts();
        for (const auto &part : parts)
            for (usize i = 0; i < count; ++i)
                expected[i] = saturating_sub(add(expected[i], part.rewards.at(i)), part.penalties.at(i));
        if (!leak)
            ensure(expected[2] > 0 && expected[2] == parts.at(1).rewards.at(2),
                   "reward fixture lacks intermediate clamping");
        for (unsigned threads : {1, 4}) {
            set_threads(threads);
            st.balances = old;
            Step(s, st, shared).process_rewards_and_penalties();
            ensure(st.balances.items() == expected, "epoch balances differ from reward components");
        }
        st.balances = old;
    }
    if (fork == Fork::Fulu) {
        st.finalized_checkpoint.epoch = 7;
        const auto last = count - 1;
        st.validators.edit(last).exit_epoch = FAR_FUTURE;
        st.validators.edit(last).slashed = false;
        st.previous_epoch_participation.set(last, 7);
        st.balances.set(last, UINT64_MAX);
        const auto before = st.balances;
        rejects([&] { Step(s, st, shared).process_rewards_and_penalties(); });
        ensure(st.balances == before, "partial balances published on reward overflow");
    }
}

void check_committee_selection() {
    for (auto fork : {Fork::Deneb, Fork::Fulu, Fork::Izar}) {
        const Spec s(true, fork);
        auto state = zero<BeaconState>(s);
        Shared shared;
        Committees group{0, state.genesis_validators_root, 4, {}};
        // Nine members put the second selected committee across a byte boundary.
        for (u64 i = 4 * s.slots_per_epoch * 9; i > 0; --i)
            group.members.push_back(i - 1);
        shared.cache.push_back(std::move(group));
        Step step(s, state, shared);
        Attestation vote{};
        const bool multi = s.has(Fork::Electra);
        if (multi) {
            vote.committee_bits = Bits<Shape::CommitteeBits>::zeros(4);
            vote.committee_bits.set(0, true);
            vote.committee_bits.set(2, true);
        } else {
            vote.data.index = 2;
        }
        auto &bits = vote.aggregation_bits;
        bits = Bits<Shape::AggregationBits>::zeros(multi ? 18 : 9);
        bits.set(0, true);
        bits.set(8, true);
        auto first = step.committee(0, multi ? 0 : 2);
        std::vector<u64> want{first[0], first[8]};
        if (multi) {
            rejects([&] { step.attesters(vote); });
            bits.set(9, true);
            want.push_back(step.committee(0, 2)[0]);
        }
        std::sort(want.begin(), want.end());
        ensure(step.attesters(vote) == want, "wrong participants across committee boundaries");
        auto length = bits.size();
        bits = Bits<Shape::AggregationBits>::zeros(length - 1);
        bits.set(0, true);
        if (multi)
            bits.set(9, true);
        rejects([&] { step.attesters(vote); });
        bits = Bits<Shape::AggregationBits>::zeros(length + 1);
        bits.set(0, true);
        if (multi)
            bits.set(9, true);
        rejects([&] { step.attesters(vote); });
    }
}

void check_registry_growth() {
    Validators vals;
    Shared shared;
    Pubkey missing{};
    missing[8] = 0xff;
    ensure(!shared.place(vals, missing), "unexpected validator on empty registry");
    // The keys share a hash. Probe past the last bucket and grow through
    // several powers of two, checking that duplicates keep the first ID.
    for (usize i = 0; i < 96; ++i) {
        Validator row{};
        row.pubkey = missing;
        row.pubkey[0] = u8(1 + i % 43);
        vals.push_back(row);
        ensure(shared.place(vals, row.pubkey) == i % 43, "validator index after append");
        ensure(!shared.place(vals, missing), "missing key matched a hash collision");
        for (usize j = 0; j <= i; ++j)
            ensure(shared.place(vals, vals.lookup(j).pubkey) == j % 43, "validator index after resize");
    }
}

void check_dense_attesters() {
    const Spec s(true, Fork::Fulu);
    auto state = zero<BeaconState>(s);
    constexpr usize count = 2049;
    const auto validators = count * s.slots_per_epoch + 1;
    state.validators = Validators(std::vector<Validator>(validators));
    Shared shared;
    Committees group{0, state.genesis_validators_root, 1, {}};
    group.members.resize(validators - 1);
    std::iota(group.members.rbegin(), group.members.rend(), u64{1});
    shared.cache.push_back(std::move(group));
    Step step(s, state, shared);
    Attestation vote{};
    vote.committee_bits = Bits<Shape::CommitteeBits>::zeros(s.max_committees_per_slot);
    vote.committee_bits.set(0, true);
    vote.aggregation_bits = Bits<Shape::AggregationBits>::zeros(count);
    for (usize i = 0; i < count; ++i)
        vote.aggregation_bits.set(i, true);
    auto &members = shared.cache.front().members;
    auto check = [&] {
        std::vector<u64> expected(members.begin(), members.begin() + count);
        std::sort(expected.begin(), expected.end());
        ensure(step.attesters(vote) == expected, "dense attester ordering changed");
    };
    check();
    members[count - 1] = members[0];
    check();
    members[count - 1] = validators;
    check();
}

void check_signer_cache() {
    Pubkey key;
    blst_p1_affine_compress(key.data(), blst_p1_affine_generator());
    Validator validator;
    validator.pubkey = key;
    {
        // A direct child can inherit an index and a different set of
        // validated points. Opposite signs collide in the index.
        auto opposite = key;
        opposite[0] ^= 0x20;
        Validators both(std::vector<Validator>(2, validator));
        both.edit(1).pubkey = opposite;
        constexpr std::array<u64, 1> first{0};
        constexpr std::array<u64, 2> pair{0, 1};
        for (bool complete : {false, true}) {
            Shared previous;
            ensure(previous.place(both, opposite) == 1, "missing colliding sync key");
            if (complete)
                previous.sum_indices(both, pair);
            else
                previous.sum_indices(Validators(std::vector<Validator>(1, validator)), first);
            ValidatorIndex index;
            SignerPoints points;
            previous.swap_index(index);
            previous.swap_signers(points);
            Shared child;
            child.swap_index(index);
            child.swap_signers(points);
            // Exercise the parallel lookup and preserve repeated positions.
            std::vector<Pubkey> committee(129, opposite);
            std::fill_n(committee.begin(), 64, key);
            ensure(child.aggregate_key(committee) == opposite, "wrong cached sync aggregate");
            // The invalid encoding also has the same hash as a cached key.
            committee.back()[0] &= 0x7f;
            rejects([&] { return child.aggregate_key(committee); });
        }
    }
    {
        // Compare one cold or replaced point and its warm hit against blst.
        Validators single(std::vector<Validator>(1, validator));
        constexpr std::array<u64, 1> index{0};
        Shared cache;
        auto point = *blst_p1_generator();
        for (unsigned i = 0; i < 32; ++i) {
            Pubkey encoded;
            blst_p1_compress(encoded.data(), &point);
            for (unsigned sign = 0; sign < 2; ++sign) {
                encoded[0] ^= 0x20;
                single.edit(0).pubkey = encoded;
                blst_p1_affine reference;
                ensure(blst_p1_uncompress(&reference, encoded.data()) == BLST_SUCCESS,
                       "invalid signer cache fixture");
                for (unsigned hit = 0; hit < 2; ++hit) {
                    const auto actual = cache.sum_indices(single, index);
                    ensure(blst_p1_affine_is_equal(&actual, &reference), "wrong cached signer point");
                }
            }
            blst_p1_double(&point, &point);
        }
    }
    for (unsigned threads : {1, 4}) {
        set_threads(threads);
        Validators vals(std::vector<Validator>(2048, validator));
        std::vector<u64> indices;
        for (u64 i = 1; i < vals.size(); i += 3)
            indices.push_back(i);
        Shared cache;
        auto aggregate = [&] {
            auto point = cache.sum_indices(vals, indices);
            Pubkey result;
            blst_p1_affine_compress(result.data(), &point);
            return result;
        };
        auto expected = [&] {
            std::vector<Pubkey> keys;
            for (auto i : indices)
                keys.push_back(vals[i].pubkey);
            return Shared{}.aggregate_key(keys);
        };
        // A late failure must leave no unverified point visible on retry.
        auto last = indices.back();
        vals.edit(last).pubkey = {};
        rejects(aggregate);
        rejects(aggregate);
        vals.edit(last).pubkey = key;
        auto answer = expected();
        ensure(aggregate() == answer && aggregate() == answer, "cold or warm signer cache");
        SignerPoints saved;
        cache.swap_signers(saved);
        ensure(saved.size() == indices.size(), "signer cache export");
        cache = Shared{};
        cache.swap_signers(saved);
        ensure(!saved.size() && aggregate() == answer, "signer cache import");
        // The opposite point has the same KeyHash and differs in only one bit.
        auto first = indices.front();
        auto replacement = key;
        replacement[0] ^= 0x20;
        vals.edit(first).pubkey = replacement;
        auto changed = expected();
        ensure(changed != answer && aggregate() == changed && aggregate() == changed,
               "valid replacement in signer cache");
        vals.edit(first).pubkey[0] &= 0x7f; // Missing compression flag.
        rejects(aggregate);
        rejects(aggregate);
        vals.edit(first).pubkey = replacement;
        ensure(aggregate() == changed, "invalid replacement damaged signer cache");
        // Switch back while a different chunk fails, then retry both branches.
        vals.edit(first).pubkey = key;
        vals.edit(last).pubkey = {};
        rejects(aggregate);
        vals.edit(last).pubkey = key;
        vals.edit(first).pubkey = replacement;
        ensure(aggregate() == changed, "failed cache refresh");
        vals.edit(first).pubkey = key;
        ensure(aggregate() == answer, "restored original signer cache");
        for (usize i = 0; i < 128; ++i) {
            indices.push_back(vals.size());
            vals.push_back(validator);
        }
        ensure(aggregate() == expected(), "mixed cached and appended signers");
        indices.push_back(indices.back());
        rejects(aggregate);
        indices.back() = vals.size();
        rejects(aggregate);
    }
}
void check_signer_reduction() {
    // Distinct public points expose a dropped or duplicated chunk even when
    // the total number of additions stays the same.
    Validators vals;
    std::vector<u64> indices, warm;
    auto point = *blst_p1_generator();
    for (usize i = 0; i < 2 * 513; ++i) {
        Validator v{};
        blst_p1_compress(v.pubkey.data(), &point);
        vals.push_back(v);
        blst_p1_double(&point, &point);
        if (i % 2) {
            indices.push_back(i);
            if (indices.size() <= 511 && indices.size() % 8)
                warm.push_back(i);
        }
    }
    Shared reference;
    auto expected = [&](std::span<const u64> ids) {
        std::vector<Pubkey> keys;
        for (auto i : ids)
            keys.push_back(vals[i].pubkey);
        return reference.aggregate_key(keys);
    };
    auto aggregate = [&](Shared &cache, std::span<const u64> ids) {
        auto sum = cache.sum_indices(vals, ids);
        Pubkey key;
        blst_p1_affine_compress(key.data(), &sum);
        return key;
    };
    // Eight workers outnumber both the four cold chunks at 64 and the two
    // warm chunks at 512. The partial cache leaves gaps throughout the input.
    for (unsigned threads : {1, 4, 8}) {
        set_threads(threads);
        Shared partial;
        ensure(aggregate(partial, warm) == expected(warm), "sparse signer cache");
        for (usize count : {63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513}) {
            // The last three cases also have exactly 63, 64 and 65 cold keys.
            Shared cache = count < 511 ? Shared{} : partial;
            auto ids = std::span<const u64>(indices).first(count);
            auto run = [&] { return aggregate(cache, ids); };
            const auto answer = expected(ids);
            if (count == 513) {
                auto last = ids.back();
                auto saved = vals[last].pubkey;
                vals.edit(last).pubkey[0] &= 0x7f; // missing compression flag
                rejects(run);
                rejects(run);
                ensure(aggregate(cache, warm) == expected(warm), "damaged cache after worker failure");
                vals.edit(last).pubkey = saved;
            }
            ensure(run() == answer, "cold or mixed signer reduction");
            ensure(run() == answer, "warm signer reduction");
            if (count == 512) {
                auto index = ids[256];
                auto saved = vals[index].pubkey;
                Pubkey infinity{};
                infinity[0] = 0xc0;
                vals.edit(index).pubkey = infinity;
                rejects(run);
                vals.edit(index).pubkey = vals[0].pubkey;
                ensure(run() == expected(ids), "replaced cached signer after worker failure");
                vals.edit(index).pubkey = saved;
                ensure(run() == answer, "restored cached signer");
            }
        }
    }
    // A full warm batch can cancel to infinity, including at intermediate
    // nodes of the reduction. Its nonempty tail must still contribute.
    for (usize i = 1; i < 256; i += 2) {
        auto opposite = vals[indices[i - 1]].pubkey;
        opposite[0] ^= 0x20;
        vals.edit(indices[i]).pubkey = opposite;
    }
    Shared cache;
    const auto ids = std::span<const u64>(indices);
    ensure(aggregate(cache, ids.first(257)) == vals[indices[256]].pubkey, "cold cancellation");
    const auto cancelled = cache.sum_indices(vals, ids.first(256));
    ensure(blst_p1_affine_is_inf(&cancelled), "warm cancellation");
    ensure(aggregate(cache, ids.first(257)) == vals[indices[256]].pubkey, "lost warm signer tail");
}
void check_validator_encoding() {
    for (auto fork : {Fork::Phase0, Fork::Fulu, Fork::Heze, Fork::Izar}) {
        const Spec s(false, fork);
        const usize width = s.has(Fork::Izar) ? 150 : 121;
        Validators registry;
        Buffer reference;
        // Compare the list writer with the single-record codec on both sides
        // of the threshold and across eight-row batches with a short tail.
        for (usize n : {0, 1, 127, 128, 129, 135, 136, 137, 256, 4097}) {
            while (registry.size() < n) {
                const auto i = registry.size();
                Validator v{};
                if (s.has(Fork::Izar)) {
                    auto pq = std::make_shared<IzarValidator>();
                    pq->version = u8(i);
                    pq->pq_pubkey.fill(u8(i + 1));
                    pq->vrf_root.fill(u8(i + 2));
                    pq->execution_address.fill(u8(i + 3));
                    pq->max_effective_balance = 32000000000ULL + i;
                    v.izar.data = pq;
                } else {
                    std::iota(v.pubkey.begin(), v.pubkey.end(), u8(i));
                    std::iota(v.withdrawal_credentials.begin(), v.withdrawal_credentials.end(),
                              u8(i + 48));
                }
                v.effective_balance = 0x0102030405060708ULL + i;
                v.slashed = i % 2;
                v.activation_eligibility_epoch = i;
                v.activation_epoch = i + 1;
                v.exit_epoch = UINT64_MAX - i;
                v.withdrawable_epoch = UINT64_MAX - i - 1;
                Codec<Validator>::write(s, reference, v);
                registry.push_back(v);
            }
            auto bytes = encode(s, registry);
            ensure(bytes.size() == n * width && bytes == reference, "validator list encoding");
            ensure(decode<Validators>(s, bytes) == registry, "validator list round trip");
            // A checkpoint appends its registry after an existing header.
            Buffer prefixed{0xf0, 0x0d, 0x55};
            auto expected = prefixed;
            append(expected, reference);
            prefixed.reserve(expected.size());
            Codec<Validators>::write(s, prefixed, registry);
            ensure(prefixed == expected, "validator list changed checkpoint prefix");
            if (n == 4097 && fork == Fork::Fulu)
                parallel_for(8, [&](usize lo, usize hi) {
                    for (usize i = lo; i < hi; ++i)
                        ensure(encode(s, registry) == reference, "validator list inside worker");
                });
            if (!n)
                continue;
            // Four uint64 epochs follow the canonical slashed byte in both schemas.
            auto flag = bytes.size() - 33;
            ensure(bytes[flag] == u8(registry[n - 1].slashed), "validator slashed byte");
            bytes[flag] = 2;
            rejects([&] { decode<Validators>(s, bytes); });
            bytes[flag] = reference[flag];
            bytes.pop_back();
            rejects([&] { decode<Validators>(s, bytes); });
        }
    }
}
void check_validator_leaves() {
    const Spec s(false, Fork::Fulu);
    Page actual, expected;
    std::array<Validator, Page{}.size()> rows{};
    auto compare = [&] {
        for (usize i = 0; i < rows.size(); ++i)
            expected[i] = hash_tree_root(s, rows[i]);
        for (usize n = 0; n <= rows.size(); ++n) {
            actual.fill({});
            validator_leaves(std::span(rows).first(n), actual);
            ensure(std::equal(expected.begin(), expected.begin() + n, actual.begin()),
                   "validator leaf differs from scalar SSZ");
        }
    };
    // All six numeric fields are identical, while identities vary.
    for (usize i = 0; i < rows.size(); ++i) {
        auto &v = rows[i];
        v.pubkey.back() = u8(i);
        v.withdrawal_credentials.front() = u8(255 - i);
        v.effective_balance = 32000000000ULL;
        v.exit_epoch = v.withdrawable_epoch = FAR_FUTURE;
    }
    compare();
    // Interrupt a run by changing just one member of each pair in turn.
    rows[1].slashed = true;
    rows[7].activation_eligibility_epoch = 1;
    rows[9].exit_epoch = 123;
    rows[16].effective_balance = 0;
    rows[31].activation_epoch = 1;
    rows[63].withdrawable_epoch = 456;
    compare();
    // Every pair changes at every row, filling both scratch buffers.
    for (usize i = 0; i < rows.size(); ++i) {
        rows[i].effective_balance = i;
        rows[i].activation_epoch = i;
        rows[i].exit_epoch = i;
    }
    compare();
    rejects([&] { validator_leaves(std::vector<Validator>(rows.size() + 1), actual); });
}
template <class T>
concept HasTransitionEdit = requires(T &x) { x.edit_in_step(0); };
static_assert(!HasTransitionEdit<Validators>);

void check_pages() {
    {
        Spec s(false, Fork::Fulu);
        BeaconState st;
        Shared cache;
        Validator v{};
        v.effective_balance = s.min_activation_balance;
        v.activation_epoch = v.exit_epoch = FAR_FUTURE;
        for (usize i = 0; i < 2048; ++i) {
            v.activation_eligibility_epoch = i == 255 || i == 256 ? FAR_FUTURE : 1;
            st.validators.push_back(v);
        }
        auto parent = st.validators;
        Step step(s, st, cache);
        step.leave(4, 12);
        ensure(st.validators.items()[4].exit_epoch == 12, "missing exit before admission");
        step.process_registry_updates();
        for (usize i : {255, 256})
            ensure(st.validators.lookup(i).activation_eligibility_epoch == 1 &&
                       parent.lookup(i).activation_eligibility_epoch == FAR_FUTURE,
                   "sparse admission crossed snapshot boundary");
        st.validators.set(5, st.validators.lookup(4));
        ensure(st.validators[5].exit_epoch == 12 && parent[5].exit_epoch == FAR_FUTURE,
               "validator assignment lost its source page");
    }
    for (auto fork : {Fork::Phase0, Fork::Gloas, Fork::Heze, Fork::Izar}) {
        Spec s(false, fork);
        Validators registry;
        auto compare = [&] {
            Seq<Validator, Shape::Registry> plain(registry.to_vec());
            ensure(hash_tree_root(s, registry) == hash_tree_root(s, plain), "validator cache mismatch");
        };
        for (usize i = 0; i < 10257; ++i) {
            Validator v{};
            if (s.has(Fork::Izar)) {
                auto pq = std::make_shared<IzarValidator>();
                pq->pq_pubkey[11] = u8(i);
                v.izar.data = pq;
            } else
                v.pubkey[12] = u8(i);
            v.slashed = i % 2;
            v.effective_balance = i * 1000;
            registry.push_back(v);
            if (i == 0 || i == 20 || i == 21 || i == 63 || i == 84 || i == 85 || i == 256 || i == 8191)
                compare();
        }
        compare();
        const auto original = hash_tree_root(s, registry);
        auto sibling = registry;
        Validators child;
        child = registry;
        ensure(sibling.data() == registry.data() && child.data() == registry.data(),
               "unchanged registry allocated twice");
        auto first = registry[0];
        first.exit_epoch = 142;
        sibling.set(0, first);
        ensure(sibling.data() != registry.data() && sibling[0] == first && registry[0] != first &&
                   hash_tree_root(s, sibling) != original,
               "shared registry write changed its parent");
        child.push_back(first);
        ensure(child.size() == registry.size() + 1 && child.pop() == first &&
                   hash_tree_root(s, child) == original && registry.data() != child.data(),
               "shared registry append");
        child = registry;
        ensure(child.pop() == registry[registry.size() - 1] && child.size() + 1 == registry.size(),
               "shared registry pop");
        child = registry;
        // An edit or an imported vector may have a writable alias long after
        // the first root computation. Exercise a cached page beyond the prefix.
        auto check_alias = [&](const Validators &rows) {
            auto expected = hash_tree_root(s, Seq<Validator, Shape::Registry>(rows.to_vec()));
            ensure(expected != original && hash_tree_root(s, rows) == expected, "stale validator root");
            auto detached = rows;
            ensure(hash_tree_root(s, detached) == expected, "stale copied validator root");
        };
        auto &borrow = child.edit(147);
        ensure(hash_tree_root(s, child) == original, "validator edit changed initial root");
        auto isolated = child;
        borrow.slashed = !borrow.slashed;
        check_alias(child);
        ensure(isolated[147] == registry[147] && hash_tree_root(s, isolated) == original,
               "mutable validator reference escaped to a copy");
        auto incoming = registry.to_vec();
        auto &external = incoming[146];
        child.replace(std::move(incoming));
        ensure(hash_tree_root(s, child) == original, "validator import changed initial root");
        isolated = child;
        external.exit_epoch = 31;
        check_alias(child);
        ensure(isolated[146] == registry[146] && hash_tree_root(s, isolated) == original,
               "borrowed input vector escaped to a copy");

        BeaconState st;
        Shared cache;
        st.validators = registry;
        Step(s, st, cache).leave(147, 12);
        check_alias(st.validators);
        auto snapshot = st.validators;
        ensure(snapshot.data() == st.validators.data() && snapshot[147].exit_epoch == 12 &&
                   hash_tree_root(s, registry) == original,
               "transition edit escaped or disabled registry sharing");
        {
            auto &rows = st.validators;
            rows = registry;
            Seq<Validator, Shape::Registry> plain(registry.to_vec());
            auto leave = [&](usize i, u64 epoch) {
                Step(s, st, cache).leave(i, epoch);
                plain.edit(i).exit_epoch = epoch;
                plain.edit(i).withdrawable_epoch = epoch + s.min_validator_withdrawability_delay;
                ensure(hash_tree_root(s, rows) == hash_tree_root(s, plain), "sparse validator root");
            };
            leave(147, 12);
            auto branch = rows;
            ensure(&rows.lookup(147) == &branch.lookup(147) &&
                       &rows.lookup(147) != &registry.lookup(147) &&
                       &rows.lookup(256) == &registry.lookup(256),
                   "first validator edit failed to share unchanged pages");
            leave(148, 13);
            leave(10256, 14); // Last, partially filled page.
            ensure(&rows.lookup(147) != &branch.lookup(147) &&
                       branch.lookup(148) == registry.lookup(148) &&
                       branch.lookup(10256) == registry.lookup(10256) &&
                       &rows.lookup(8192) == &branch.lookup(8192) &&
                       &branch.lookup(8192) == &registry.lookup(8192),
                   "sparse validator edits escaped or detached an untouched page");
            const auto root = hash_tree_root(s, plain);
            ensure(rows.items() == plain.items() && &rows.at(148) == rows.data() + 148 &&
                       hash_tree_root(s, rows) == root && branch == snapshot,
                   "contiguous validator read lost sparse edits");
            auto contiguous = rows;
            leave(8192, 15);
            auto growing = rows;
            growing.push_back(first);
            ensure(growing.pop() == first && growing.items() == plain.items() &&
                       hash_tree_root(s, growing) == hash_tree_root(s, plain),
                   "sparse validator append");
            rows.edit(147).slashed = false;
            plain.edit(147).slashed = false;
            ensure(hash_tree_root(s, rows) == hash_tree_root(s, plain) && rows.items() == plain.items() &&
                       hash_tree_root(s, contiguous) == root && hash_tree_root(s, registry) == original,
                   "validator mutation after contiguous read corrupted a snapshot");
        }
        child = registry;
        const auto encoded = encode(s, sibling);
        Codec<Validators>::read(s, encoded, child);
        ensure(child == sibling && hash_tree_root(s, child) == hash_tree_root(s, sibling) &&
                   hash_tree_root(s, registry) == original,
               "registry decode corrupted previous snapshot");
        child = registry;
        child.replace({});
        ensure(child.empty() && registry.size() == 10257, "shared registry replaced its parent");
        compare();
        for (usize i : {0, 20, 21, 64, 85, 1019, 10256})
            registry.edit(i).exit_epoch = 91;
        compare();
        for (usize n = 0; n < 104; ++n)
            registry.pop();
        compare();
        auto clone = registry;
        if (s.has(Fork::Izar)) {
            auto pq = std::make_shared<IzarValidator>(clone[55].pq());
            pq->pq_pubkey[20] = 3;
            clone.edit(55).izar.data = pq;
        } else
            clone.edit(55).pubkey[20] = 3;
        ensure(hash_tree_root(s, clone) != hash_tree_root(s, registry), "stale clone");
        compare();
        Tracked<u64, Shape::Registry> balances;
        for (usize i = 0; i < 10007; ++i)
            balances.push_back(10 * i + 3);
        for (usize i : {0, 5, 81, 82, 83, 338, 10006}) {
            balances.set(i, 900);
            Seq<u64, Shape::Registry> plain(balances.to_vec());
            ensure(hash_tree_root(s, balances) == hash_tree_root(s, plain), "packed cache mismatch");
        }
        // A block should detach only the pages containing rewards or
        // withdrawals. Exercise both storage and progressive SSZ boundaries.
        const auto parent_root = hash_tree_root(s, balances);
        auto child_balances = balances;
        ensure(child_balances.data() == balances.data(), "copied all balances for a snapshot");
        Seq<u64, Shape::Registry> reference(balances.to_vec());
        for (usize i : {0, 83, 84, 255, 256, 339, 340, 511, 9999, 10006}) {
            const auto amount = UINT64_MAX - i;
            child_balances.set(i, amount);
            reference.set(i, amount);
        }
        ensure(&child_balances.lookup(85) != &balances.lookup(85) &&
                   &child_balances.lookup(512) == &balances.lookup(512) &&
                   child_balances.to_vec() == reference.items() &&
                   hash_tree_root(s, child_balances) == hash_tree_root(s, reference),
               "wrong sparse balance snapshot");
        auto sibling_balances = child_balances;
        sibling_balances.set(84, sibling_balances.lookup(255));
        ensure(child_balances.lookup(84) == reference[84] &&
                   sibling_balances.lookup(84) == reference[255] &&
                   &sibling_balances.lookup(256) == &child_balances.lookup(256),
               "balance page replacement leaked into sibling");
        ensure(encode(s, child_balances) == encode(s, reference) &&
                   &child_balances.at(256) == child_balances.data() + 256,
               "contiguous balance view differs");
        child_balances.set(84, child_balances.at(255));
        ensure(hash_tree_root(s, sibling_balances) == hash_tree_root(s, child_balances),
               "stale balance view after update");
        auto &escaped = child_balances.edit(84);
        const auto isolated_balances = child_balances;
        escaped = 7;
        ensure(isolated_balances.lookup(84) == reference[255] &&
                   hash_tree_root(s, isolated_balances) != hash_tree_root(s, child_balances),
               "escaped balance reference modified a snapshot");
        sibling_balances.push_back(71);
        ensure(sibling_balances.pop() == 71 && sibling_balances == isolated_balances &&
                   hash_tree_root(s, balances) == parent_root,
               "resizing a balance snapshot changed its ancestors");
    }
}
void check_attesting_set_cache() {
    const Spec s(false, Fork::Izar);
    using Members = decltype(AttestingSet::core);
    auto compare = [&](const Members &v) {
        Seq<u64, Shape::AttestingSetIndices> plain(v.to_vec());
        ensure(hash_tree_root(s, v) == hash_tree_root(s, plain) && encode(s, v) == encode(s, plain),
               "Izar attesting set indices differ from uncached SSZ");
    };
    Members original;
    // Four indices per chunk. Progressive pages start at chunk 21.
    for (usize count : {0, 1, 3, 4, 83, 84, 85, 339, 340, 341, 1024, 7168}) {
        while (original.size() < count)
            original.push_back(original.size() * 7);
        compare(original);
    }
    auto limited = s;
    limited.attesting_set_limit = original.size() - 1;
    rejects([&] { hash_tree_root(limited, original); });
    auto copy = original;
    ensure(copy.data() == original.data(), "attesting set duplicated unchanged indices");
    for (usize index : {0, 83, 84, 339, 340, 7167}) {
        copy.set(index, 101);
        compare(copy);
    }
    ensure(copy.data() != original.data() && original[84] == 588, "shared attesting set modified");
    auto &retained = copy.edit(340);
    compare(copy);
    auto detached = copy;
    retained = 500;
    compare(copy);
    compare(detached);
    ensure(detached[340] == 101, "attesting set edit escaped into a snapshot");
    auto imported = original.to_vec();
    auto &alias = imported[84];
    copy.replace(std::move(imported));
    compare(copy);
    detached = copy;
    alias = 999;
    compare(copy);
    ensure(copy[84] == 999 && detached == original, "moved attesting set aliased a copy");
    auto target = original;
    Codec<Members>::read(s, encode(s, copy), target);
    ensure(target == copy, "attesting set decode failed");
    compare(target);
    target.pop();
    compare(target);
    compare(original);

    // Exercise both sides of a fork. A writable core reference obtained
    // before copying must stay private, as must a later orbit edit.
    auto sets = zero<decltype(BeaconState::attesting_sets)>(s);
    sets.set(0, AttestingSet{0, original, std::vector<u64>{2}, 1});
    auto &core = sets.edit(0).core.edit(84);
    const auto before = hash_tree_root(s, sets);
    auto sibling = sets;
    ensure(sets[0].core.data() != sibling[0].core.data() &&
               sets[0].orbit.data() == sibling[0].orbit.data(),
           "nested attesting set ownership");
    auto &orbit = sibling.edit(0).orbit.edit(0);
    ensure(hash_tree_root(s, sibling) == before, "attesting set copy root");
    core = 9;
    const auto changed = hash_tree_root(s, sets);
    ensure(changed != before && hash_tree_root(s, sibling) == before, "stale nested core");
    orbit = 3;
    ensure(hash_tree_root(s, sibling) != before && hash_tree_root(s, sets) == changed,
           "stale nested orbit");
    compare(sets[0].core);
    compare(sibling[0].orbit);
}
void check_randao_snapshots() {
    using Mixes = decltype(BeaconState::randao_mixes);
    using PlainMixes = Seq<Root, Shape::RandaoMixes>;
    set_threads(2);
    for (usize count : {1, 63, 64, 65, 129, 8193}) {
        Spec s(true, Fork::Izar);
        s.epochs_per_historical_vector = count;
        const auto last = count - 1;
        PlainMixes expected;
        for (usize i = 0; i < count; ++i)
            expected.push_back(number_chunk(i));
        auto check = [&](const Mixes &x, const PlainMixes &ref) {
            ensure(hash_tree_root(s, x) == hash_tree_root(s, ref), "stale RANDAO root");
            Buffer bytes{5, 6, 7};
            Codec<Mixes>::write(s, bytes, x);
            auto plain = encode(s, ref);
            ensure(bytes.size() == plain.size() + 3 && bytes[0] == 5 && bytes[1] == 6 && bytes[2] == 7 &&
                       std::equal(plain.begin(), plain.end(), bytes.begin() + 3),
                   "RANDAO encoding changed");
            ensure(x.items() == ref.items() && x == decode<Mixes>(s, plain), "RANDAO values differ");
        };
        auto parent = decode<Mixes>(s, encode(s, expected));
        check(parent, expected);
        auto a = parent;
        ensure(a.data() == parent.data(), "unmodified RANDAO history was copied");
        a.set(last, number_chunk(9001));
        auto child = expected;
        child.set(last, number_chunk(9001));
        ensure(a.value_at(last) == child[last] && parent.value_at(last) == expected[last],
               "RANDAO replacement leaked");
        auto b = a;
        parallel_for(2, [&](usize lo, usize hi) {
            for (auto i = lo; i < hi; ++i)
                ensure((i ? a : b).items() == child.items(), "concurrent RANDAO read");
        });
        ensure(&a.at(last) == a.data() + last && &a[0] == a.data(), "non-contiguous RANDAO reference");
        auto reloaded = b;
        reloaded.set(last, reloaded[last]);
        View input{reinterpret_cast<const u8 *>(reloaded.data()), reloaded.size() * sizeof(Root)};
        Codec<Mixes>::read(s, input, reloaded);
        check(reloaded, child);
        a.set(last, number_chunk(9002));
        check(b, child);
        child.set(last, number_chunk(9002));
        check(a, child);
        // At the epoch change the new index can wrap to zero. Use a
        // reference into the history itself as the input to the setter.
        a.set(0, a[last]);
        child.set(0, child[last]);
        check(a, child);
        check(parent, expected);
        rejects([&] { a.set(count, Root{}); });
        rejects([&] { a.value_at(count); });
        auto &held = b.edit(0);
        const auto prior = hash_tree_root(s, b);
        auto c = b;
        held = number_chunk(9003);
        ensure(hash_tree_root(s, b) != prior && hash_tree_root(s, c) == prior,
               "RANDAO edit leaked into a snapshot");
        auto imported = expected.to_vec();
        auto &alias = imported[last];
        c.replace(std::move(imported));
        check(c, expected);
        auto independent = c;
        alias = number_chunk(9004);
        check(independent, expected);
        ensure(hash_tree_root(s, c) != hash_tree_root(s, independent), "stale moved RANDAO vector");
        Codec<Mixes>::read(s, encode(s, expected), a);
        check(a, expected);
        Codec<Mixes>::init(s, a);
        check(a, zero<PlainMixes>(s));
    }
    for (auto fork : {Fork::Phase0, Fork::Fulu, Fork::Izar}) {
        Spec s(true, fork);
        auto parent = zero<BeaconState>(s);
        const auto original = hash_tree_root(s, parent);
        auto branch = parent;
        auto flat = decode<BeaconState>(s, encode(s, parent));
        for (auto i : {0, 0, 1}) {
            const auto value = number_chunk(branch.slot + 1);
            ++branch.slot;
            ++flat.slot;
            branch.randao_mixes.set(i, value);
            flat.randao_mixes.set(i, value);
            ensure(hash_tree_root(s, branch) == hash_tree_root(s, flat) &&
                       encode(s, branch) == encode(s, flat) && branch == flat &&
                       hash_tree_root(s, parent) == original,
                   "RANDAO snapshot changed beacon state");
        }
    }
}
void check_plain_edits() {
    for (auto fork : {Fork::Altair, Fork::Fulu, Fork::Gloas, Fork::Izar}) {
        Spec s(true, fork);
        auto verify = [&]<class T>() {
            using Rows = Tracked<T, Shape::Registry>;
            auto check = [&](const Rows &rows) {
                auto expected = hash_tree_root(s, Seq<T, Shape::Registry>(rows.to_vec()));
                ensure(hash_tree_root(s, rows) == expected, "stale packed list root");
                auto copy = rows;
                ensure(hash_tree_root(s, copy) == expected, "stale packed list copy");
            };
            Rows original;
            for (usize i = 0; i < 3073; ++i)
                original.push_back(T(i));
            auto &ref = original.edit(2752);
            check(original);
            auto snapshot = original;
            ++ref;
            check(original);
            check(snapshot);
            ensure(snapshot[2752] != original[2752], "packed list edit leaked to copy");
            auto vector = original.to_vec();
            auto &external = vector.back();
            original.replace(std::move(vector));
            check(original);
            ++external;
            check(original);
            auto moved = std::move(original);
            ++external;
            check(moved);
            auto imported = moved.to_vec();
            auto &last = imported.back();
            Rows rows(std::move(imported));
            check(rows);
            ++last;
            check(rows);
        };
        verify.template operator()<u64>();
        verify.template operator()<u8>();
    }
}
void check_epoch_snapshots() {
    for (auto fork : {Fork::Altair, Fork::Fulu, Fork::Gloas, Fork::Izar}) {
        Spec s(true, fork);
        constexpr usize n = 1027;
        s.epochs_per_slashings_vector = n;
        auto exercise = [&]<Shape Expected, class Values>(Values parent) {
            using Plain = Seq<u64, Expected>;
            auto check = [&](const Values &v) {
                const Plain plain(v.to_vec());
                ensure(hash_tree_root(s, v) == hash_tree_root(s, plain) &&
                           encode(s, v) == encode(s, plain),
                       "epoch snapshot disagrees with uncached SSZ");
            };
            check(parent);
            auto copy = parent;
            ensure(parent.data() == copy.data(), "unchanged epoch data copied");
            // Fixed and progressive packed lists have different page boundaries.
            for (usize index : {0, 83, 84, 255, 256, 339, 340, 1026}) {
                copy.set(index, index + 1);
                ensure(parent[index] == 0, "epoch write changed parent");
                check(copy);
            }
            auto &held = copy.edit(340);
            check(copy);
            auto detached = copy;
            held = 99;
            ensure(detached[340] == 341, "epoch data reference escaped");
            check(copy);
            check(detached);
            auto imported = detached.to_vec();
            auto &alias = imported.back();
            copy.replace(std::move(imported));
            check(copy);
            detached = copy;
            alias = 97;
            ensure(detached[n - 1] == n, "imported epoch data reference escaped");
            check(copy);
            check(detached);
            const View input{reinterpret_cast<const u8 *>(copy.data()), n * sizeof(u64)};
            Codec<Values>::read(s, input, copy);
            check(copy);
            check(parent);
        };
        using Scores = decltype(BeaconState::inactivity_scores);
        exercise.template operator()<Shape::Registry>(Scores::zeros(n));
        exercise.template operator()<Shape::Slashings>(zero<decltype(BeaconState::slashings)>(s));
        auto scores = Scores::zeros(n);
        auto changed = scores;
        changed.push_back(42);
        ensure(changed.pop() == 42 && changed == scores, "epoch append changed parent");
        s.validator_registry_limit = n - 1;
        if (!s.has(Fork::Gloas))
            rejects([&] { hash_tree_root(s, scores); });
    }
}
void check_root_history() {
    using History = decltype(BeaconState::block_roots);
    using Plain = Seq<Root, Shape::HistoricalRootCount>;
    for (usize count : {1, 63, 64, 65, 129, 8192}) {
        Spec s(true, Fork::Izar);
        s.slots_per_historical_root = count;
        Plain plain;
        for (usize i = 0; i < count; ++i)
            plain.push_back(number_chunk(i));
        auto check = [&](const History &x, const Plain &expected) {
            ensure(hash_tree_root(s, x) == hash_tree_root(s, expected), "stale history root");
            ensure(encode(s, x) == encode(s, expected), "history encoding changed");
            for (usize i = 0; i < count; ++i)
                ensure(x.value_at(i) == expected[i], "wrong historical root");
        };
        auto parent = decode<History>(s, encode(s, plain));
        const auto original = plain;
        auto child = parent;
        ensure(parent.data() == child.data(), "history copied before first write");
        // Repeated and adjacent writes, page crossings in both directions,
        // a partial last page, and a wrap at the end of the ring.
        u64 slot = 9000;
        for (usize i : {0, 1, 1, 62, 63, 64, 65, 63, 126, 127, 128, 8191, 0}) {
            auto sibling = child;
            const auto before = plain;
            const auto value = number_chunk(++slot);
            child.set(i % count, value);
            plain.set(i % count, value);
            check(child, plain);
            check(sibling, before);
            check(parent, original);
        }
        auto next = child;
        next.set(count - 1, next.at(0));
        plain.set(count - 1, plain.at(0));
        check(next, plain);
        ensure(next.items() == plain.items(), "materialized history differs");
        const View input{reinterpret_cast<const u8 *>(next.data()), count * sizeof(Root)};
        Codec<History>::read(s, input, next);
        check(next, plain);
        auto &held = next.edit(0);
        check(next, plain);
        auto isolated = next;
        held = number_chunk(++slot);
        check(isolated, plain);
        plain.set(0, held);
        check(next, plain);
        auto imported = plain.to_vec();
        auto &external = imported.back();
        child.replace(std::move(imported));
        isolated = child;
        external = number_chunk(++slot);
        check(isolated, plain);
        plain.set(count - 1, external);
        check(child, plain);
    }
}
void check_nested_workers() {
    constexpr usize count = 4;
    set_threads(count);
    const auto owner = std::this_thread::get_id();
    struct NestedFailure {
        usize index;
    };
    // One outer index per slice. Exercise a normal run after each failure.
    for (usize fail : {count, usize(0), count, count - 1, count}) {
        std::array<std::atomic<unsigned>, count> calls{};
        bool failed = false;
        try {
            parallel_for(count, [&](usize lo, usize hi) {
                const auto thread = std::this_thread::get_id();
                ensure(hi == lo + 1 && (thread == owner) == (lo == 0), "wrong outer slice");
                parallel_for(13, [&, lo, thread](usize start, usize end) {
                    ensure(std::this_thread::get_id() == thread && start == 0 && end == 13,
                           "nested dispatch escaped its slice");
                    ++calls.at(lo);
                    if (lo == fail)
                        throw NestedFailure{lo};
                });
            });
        } catch (const NestedFailure &e) {
            ensure(e.index == fail, "wrong nested exception");
            failed = true;
        }
        ensure(failed == (fail < count), "nested exception propagation");
        for (const auto &n : calls)
            ensure(n == 1, "nested callback skipped or repeated");
    }
}
void check_workers() {
    check_nested_workers();
    for (unsigned threads : {1, 4, 7}) {
        set_threads(threads);
        for (usize n : {1, 7, 8, 9, 15, 16, 17, 32, 255, 256, 257, 511, 512, 513,
                        65537, 131085, 131086}) {
            std::vector<u64> items(n);
            std::iota(items.begin(), items.end(), 0);
            Shuffle shuffle(number_chunk(n), n, 10);
            shuffle.apply(items);
            for (usize i = 0; i < n; i += 1 + n / 512)
                ensure(items[i] == shuffle.at(i), "shuffle differs from indexed permutation");
            std::sort(items.begin(), items.end());
            for (usize i = 0; i < n; ++i)
                ensure(items[i] == i, "shuffle lost a validator");
        }
        rejects([] {
            parallel_for(100, [](usize lo, usize hi) { ensure(lo > 99 || hi <= 99, "worker failure"); });
        });
        std::array<u8, 13> visited{};
        parallel_for(visited.size(), [&](usize lo, usize hi) {
            for (auto i = lo; i < hi; ++i)
                ++visited.at(i);
        });
        for (auto i : visited)
            ensure(i == 1, "pool did not recover");
    }
}
// Known answers from eth-cl-rattle/tests/others_chain/tests/hashes.rs,
// using the Lodestar fixture with RLP indices on both sides of 0x80.
void check_execution() {
    NewPayloadRequest req{};
    auto &p = req.execution_payload;
    p.parent_hash.fill(0x11);
    p.fee_recipient.fill(0x22);
    p.state_root.fill(0x33);
    p.receipts_root.fill(0x44);
    for (usize i = 0; i < 256; ++i)
        p.logs_bloom[i] = u8(i);
    p.prev_randao.fill(0x55);
    p.block_number = 21000000;
    p.gas_limit = 36000000;
    p.gas_used = 12345678;
    p.timestamp = 1750000000;
    for (auto c : std::string_view("lodestar"))
        p.extra_data.push_back(u8(c));
    p.base_fee_per_gas = number_chunk(1234567890123);
    req.parent_beacon_block_root.fill(0x66);
    for (usize i = 0; i < 200; ++i) {
        Buffer tx(1 + (i % 9) * 11);
        for (usize j = 0; j < tx.size(); ++j)
            tx[j] = u8(i * 31 + j * 7);
        tx[0] = 2;
        p.transactions.push_back(Transaction(std::move(tx)));
    }
    auto check = [&](Fork fork, const char *expected) {
        const Spec s(false, fork);
        ensure(hex(execution_hash(s, req)) == expected, "execution header mismatch");
        auto body = zero<BeaconBlockBody>(s);
        if (s.has(Fork::Gloas)) {
            const ExecutionPayloadHeader header{};
            rejects([&] { hash_tree_root(s, builder::BlindedBodyView{body, header}); });
            return;
        }
        body.execution_payload = p;
        if (s.has(Fork::Deneb))
            body.blob_kzg_commitments.push_back(Pubkey{0x81});
        if (s.has(Fork::Electra))
            body.execution_requests = req.execution_requests;
        auto header = execution_header(s, body.execution_payload);
        const builder::BlindedBodyView view{body, header};
        const auto original = hash_tree_root(s, body);
        ensure(hash_tree_root(s, view) == original, "blinded body changed the SSZ root");

        body.execution_payload.transactions.edit(199).edit(1) ^= 1;
        const auto changed = hash_tree_root(s, body);
        ensure(changed != original && hash_tree_root(s, view) == original,
               "blinded body did not commit to the supplied transaction root");
        header = execution_header(s, body.execution_payload);
        ensure(hash_tree_root(s, view) == changed, "blinded body ignored the updated header");
    };
    check(Fork::Bellatrix, "0x33ae12e22cfee539420823b73464325df4d86120febe6eab2b91df89bf9247da");
    for (u64 i = 0; i < 16; ++i) {
        Withdrawal w{1000000 + i, 500000 + i * 3, {}, 17000000 + i * 1000};
        w.address.fill(u8(0x70 + i));
        p.withdrawals.push_back(w);
    }
    check(Fork::Capella, "0xb6f59257a3ce673b367c7ff2b40744e840d85ce6416e8710502242ed980a324c");
    p.blob_gas_used = 393216;
    p.excess_blob_gas = 1234;
    check(Fork::Deneb, "0xe4719330bc2498bf325ca88bd3a80baa9c250a9bbff7390c54d4cb68ffec3d68");
    auto &r = req.execution_requests;
    DepositRequest deposit{};
    deposit.amount = 32000000000;
    deposit.index = 7;
    r.deposits.push_back(deposit);
    r.deposits.push_back({});
    r.withdrawals.push_back({});
    r.consolidations.push_back({});
    for (auto fork : {Fork::Electra, Fork::Fulu})
        check(fork, "0x1941d61f1d59dc8efee161dfe1810bde75996f499087dccccf44bf34e432ce45");
    p.block_access_list.replace({0xc3, 1, 2, 3});
    p.slot_number = 13000000;
    r.builder_deposits.push_back({});
    r.builder_exits.push_back({});
    check(Fork::Gloas, "0x0384d7d2f4f88f1ac3927ae9059a08e063e6a5cf7a9088572b52a693ac71ce5f");
    r.validator_pq_registrations.push_back({});
    r.builder_pq_registrations.push_back({});
    check(Fork::Heze, "0x7e9eec301ec9ace56b872927044e9736ac6f90ca45b4a0fc82c53d292b16585e");
}
void check_pq_signature_roots() {
    const Spec s(true, Fork::Izar);
    auto check = [&](const PqSignature &sig) {
        auto expected = bytes_root(View(sig), sig.size());
        ensure(hash_tree_root(s, sig) == expected && hash_tree_root(s, sig) == expected,
               "Izar signature root differs from SSZ byte vector");
        return expected;
    };
    Seq<PqSignature, Shape::PqSignatures> signatures;
    PqSignature sig{};
    signatures.push_back(sig);
    auto empty = check(sig);
    sig.fill(0xff);
    signatures.push_back(sig);
    check(sig);
    for (usize i = 0; i < sig.size(); ++i)
        sig[i] = u8(i * 137 + i / 13);
    signatures.push_back(sig);
    auto original = check(sig);
    auto mutate = [&](usize i) {
        sig[i] ^= 0x80;
        ensure(check(sig) != original, "ignored Izar signature byte");
        sig[i] ^= 0x80;
    };
    // Exercise the 64-chunk boundary and every byte of the last partial chunk.
    for (usize i : {0, 31, 32, 2047, 2048, 2239})
        mutate(i);
    for (usize i = sig.size() / 32 * 32; i < sig.size(); ++i)
        mutate(i);
    ensure(check(sig) == original && check(signatures[0]) == empty, "stale signature root");

    signatures.push_back(sig);
    sig.back() ^= 1;
    signatures.push_back(sig);
    signatures.push_back({});
    std::vector<Root> leaves;
    Buffer raw;
    for (const auto &item : signatures) {
        leaves.push_back(bytes_root(item, item.size()));
        append(raw, item);
    }
    const auto limit = bounds(Shape::PqSignatures, s).limit;
    auto expected = pair_hash(merkleize(leaves, limit, true), number_chunk(leaves.size()));
    ensure(hash_tree_root(s, signatures) == expected, "Izar signature list root");
    ensure(encode(s, signatures) == raw && decode<decltype(signatures)>(s, raw) == signatures,
           "Izar signature list encoding");
}
void check_izar() {
    Spec s(true, Fork::Izar);
    Shared shared;
    auto state = zero<BeaconState>(s);
    Step step(s, state, shared);
    for (usize i = 0; i < 128; ++i) {
        auto pq = std::make_shared<IzarValidator>();
        pq->pq_pubkey[39] = u8(i);
        Validator v;
        v.izar.data = pq;
        state.validators.push_back(v);
    }
    for (usize i = 0; i < 128; ++i) {
        auto key = as_pubkey(state.validators[i].pq().pq_pubkey);
        ensure(step.find(key) == i, "Izar validator lookup");
        key[0] = 1;
        ensure(!step.find(key), "legacy validator key after Izar");
    }
    ensure(!PqCheck{}.valid(), "zero XMSS signature");
    rejects([&] { verified_mix({}, 0, VrfProof{}, {}); });
    rejects([&] { verified_mix({}, 0, zero<VrfProof>(s), {}); });
    rejects([&] { step.expect_pq_attesters(std::array<u64, 1>{0}, AttestationData{}, {}); });
    auto signed_block = zero<SignedBeaconBlock>(s);
    // Direct block construction bypasses the decoder. These extra operations
    // disappear on the wire, so both block and operation entry points reject.
    const auto original = encode(s, signed_block);
    auto check_absent = [&](auto member) {
        auto block = signed_block;
        (block.message.body.*member).push_back({});
        ensure(original == encode(s, block), "unexpected Izar list serialization");
        for (bool direct : {false, true}) {
            bool rejected = false;
            try {
                if (direct)
                    step.process_operations(block.message.body, 0);
                else
                    step.process_block(block.message);
            } catch (const Invalid &e) {
                rejected = std::string_view(e.what()).ends_with("absent from block schema");
            }
            ensure(rejected, "accepted operation omitted from signed block");
        }
    };
    check_absent(&BeaconBlockBody::payload_attestations);
    check_absent(&BeaconBlockBody::voluntary_exits);
    check_absent(&BeaconBlockBody::bls_to_execution_changes);
    check_absent(&BeaconBlockBody::deposits);
    ensure(offset_at(encode(s, signed_block), 0) == 2268, "wrong Izar signed block offset");
    ensure(offset_at(encode(s.at(Fork::Heze), zero<SignedBeaconBlock>(s.at(Fork::Heze))), 0) == 100,
           "wrong Heze offset");
}
// Adapted from the configuration tests in eth-cl-rattle.
void check_network() {
    // An accidental alias would silently change a second setting and make
    // the published configuration disagree with the supplied network.
    Spec settings;
    u64 marker = 0;
    for (auto [name, member] : Spec::numeric_settings) {
        ensure(!name.empty() && settings.set(name, ++marker) && settings.*member == marker,
               "unwritable numeric setting");
    }
    marker = 0;
    for (auto [name, member] : Spec::numeric_settings)
        ensure(settings.*member == ++marker, "aliased numeric setting");
    const auto saved = settings;
    ensure(!settings.set("checks_signatures", 0) && !settings.set("unsupported_epoch", 0) &&
               !settings.set("hegota_devnet_0", 1) && settings == saved,
           "internal replay option exposed as a numeric setting");
    const std::string base = "PRESET_BASE: 'mainnet'\n";
    const std::string pre = base + "ALTAIR_FORK_EPOCH: 0\nBELLATRIX_FORK_EPOCH: 0\nCAPELLA_FORK_EPOCH: "
                                   "0\nDENEB_FORK_EPOCH: 0\nELECTRA_FORK_EPOCH: 0\n";
    auto isolated = read_network(pre);
    const auto orbit = pre + "FULU_FORK_EPOCH: 0\nGLOAS_FORK_EPOCH: 0\nHEZE_FORK_EPOCH: 0\n"
                             "IZAR_FORK_EPOCH: 0\nDEPOSIT_CHAIN_ID: 708091751\nIZAR_FORK_VERSION: ";
    const auto orb1 = read_network(orbit + "0xa0882295").at(Fork::Izar);
    const auto orb2 = read_network(orbit + "0xa0335060").at(Fork::Izar);
    const auto profile = orbit + "0xa0335060\n";
    const auto paused = read_network(profile + "ATTESTER_SLASHINGS_DISABLED_EPOCH: 2");
    ensure(paused.permits_attester_slashings(63) && !paused.permits_attester_slashings(64) &&
               bounds(Shape::AttesterSlashings, orb2).limit == 1 &&
               bounds(Shape::AttesterSlashings, orb1).limit == 64,
           "Orb 2 inherited slashing limit and pause");
    auto tuned = read_network(profile + "CORE_SIZE_CYCLE_EPOCHS: 7\nCORE_SIZE_HOLD_EPOCHS: 3\n"
                                      "CORE_SIZE_MAX: 8192\nACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR: 128\n"
                                      "CORE_ENTRY_CHURN_LIMIT_QUOTIENT: 256");
    ensure(tuned.core_size == 4096 && tuned.core_size_cycle_epochs == 7 &&
               tuned.core_size_hold_epochs == 3 && tuned.core_size_max == 8192 &&
               tuned.activation_churn_limit_quotient_izar == 128 &&
               tuned.core_entry_churn_limit_quotient == 256, "Orb 2 configuration overrides");
    for (auto invalid : {"CORE_SIZE_CYCLE_EPOCHS: 0", "CORE_SIZE_HOLD_EPOCHS: 0",
                         "CORE_SIZE_MAX: 4097", "CORE_SIZE_MAX: 2048", "CORE_SIZE_MAX: 32768",
                         "CORE_ENTRY_CHURN_LIMIT_QUOTIENT: 0", "ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR: 0"})
        rejects([&] { read_network(profile + invalid); });
    ensure(!orb1.orb_devnet_2 && orb1.ptc_seats() == 32 && orb2.orb_devnet_2 &&
               orb2.ptc_seats() == 64 && orb2.attesting_set_limit == 32768,
           "wrong Orbit schema for shared chain ID");
    {
        auto state = zero<BeaconState>(orb2);
        PendingValidatorDeposit deposit{};
        deposit.amount = 42;
        state.pending_validator_deposits.push_back(deposit);
        const auto encoded = encode(orb2, state);
        auto decoded = decode<BeaconState>(orb2, encoded);
        ensure(decoded == state && hash_tree_root(orb2, decoded) == hash_tree_root(orb2, state),
               "Orb 2 deposit queue round trip");
        rejects([&] { decode<BeaconState>(orb1, encoded); });
        Shared cache;
        Step(orb2, state, cache).process_slots(1);
        ensure(state.slot == 1 && state.state_roots.at(0) == hash_tree_root(orb2, decoded),
               "Orb 2 slot transition lost the pre-state root");
    }
    ensure(isolated.fork_at(FAR_FUTURE - 1) == Fork::Electra && isolated.gas_limit_schedule.empty() &&
               isolated.blob_schedule.empty(),
           "inherited mainnet schedule");
    auto plan = read_network(
        pre + "FULU_FORK_EPOCH: 3\nGLOAS_FORK_EPOCH: 5\n"
              "GAS_LIMIT_SCHEDULE: [{EPOCH: 6, GAS_LIMIT: 200}, {GAS_LIMIT: 100, EPOCH: 5}]\n"
              "BLOB_SCHEDULE:\n  - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 6\n  - EPOCH: 3\n    "
              "MAX_BLOBS_PER_BLOCK: 4\n"
              "CONFIRMATION_BYZANTINE_THRESHOLD: 18\n");
    ensure(plan.max_blobs(2) == 9 && plan.max_blobs(3) == 4 && plan.max_blobs(22) == 6 &&
               !plan.scheduled_gas_limit(4) && plan.scheduled_gas_limit(5) == 100 &&
               plan.scheduled_gas_limit(6) == 200 && plan.confirmation_byzantine_threshold == 18,
           "schedule boundaries");
    ensure(read_network(base + "SECONDS_PER_SLOT: 6").slot_duration_ms == 6000 &&
               read_network(base + "SLOT_DURATION_MS: 4000\nSECONDS_PER_SLOT: 6").slot_duration_ms ==
                   4000,
           "slot override");
    for (auto bad : {"{}", "PRESET_BASE: other", "ALTAIR_FORK_EPOCH: 5\nBELLATRIX_FORK_EPOCH: 4",
                     "FULU_FORK_EPOCH: 5", "SLOT_DURATION_MS: 0", "EPOCHS_PER_SYNC_COMMITTEE_PERIOD: 0",
                     "SHARD_COMMITTEE_PERIOD: -1", "SHARD_COMMITTEE_PERIOD: 12#3",
                     "SHARD_COMMITTEE_PERIOD: 0x10", "SHARD_COMMITTEE_PERIOD: 18446744073709551616",
                     "CONFIRMATION_BYZANTINE_THRESHOLD: 101", "SLOTS_PER_EPOCH: 8\nslots_per_epoch: 8",
                     "---\nSLOTS_PER_EPOCH: 2", "BLOB_SCHEDULE: [{EPOCH: 3, MAX_BLOBS_PER_BLOCK: 4097}]",
                     "GAS_LIMIT_SCHEDULE: [{EPOCH: 3, GAS_LIMIT: 22}, {EPOCH: 3, GAS_LIMIT: 33}]",
                     "BLOB_SCHEDULE: [{EPOCH: 3}]"})
        rejects([&] { read_network(base + bad); });
    ensure(read_network(base + "GENESIS_FORK_VERSION: 0x10000910\nDEPOSIT_CHAIN_ID: 560048")
                   .attester_slashings_disabled_epoch == 148672,
           "Hoodi fallback");
    ensure(read_network(base + "GENESIS_FORK_VERSION: 0x90000069\nDEPOSIT_CHAIN_ID: 11155111")
                   .attester_slashings_disabled_epoch == 373880,
           "Sepolia fallback");
    ensure(
        read_network(base + "ATTESTER_SLASHINGS_DISABLED_EPOCH: 7").attester_slashings_disabled_epoch ==
            7,
        "explicit override");
    auto max = base + "TERMINAL_TOTAL_DIFFICULTY: "
                      "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    Root all;
    all.fill(255);
    ensure(read_network(max).terminal_total_difficulty == all, "maximum difficulty");
    rejects([&] { read_network(max + "0"); });
}
void check_wire() {
    Spec s(true, Fork::Deneb);
    ensure(hex(sha256({})) == "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "SHA-256");
    rejects([&] { decode<bool>(s, Buffer{2}); });
    rejects([&] { decode<Bits<Shape::AggregationBits>>(s, Buffer{0}); });
    rejects([&] { decode<Bits<Shape::JustificationBits>>(s, Buffer{16}); });
    using Transactions = Seq<Seq<u8, Shape::Transaction>, Shape::Transactions>;
    rejects([&] { decode<Transactions>(s, Buffer{8, 0, 0, 0, 7, 0, 0, 0}); });
    rejects([&] { decode<Transactions>(s, Buffer{0, 0, 0, 0}); });
    rejects([&] { decode<Transactions>(s, Buffer{8, 0, 0, 0, 10, 0, 0, 0}); });
    ensure(unsnappy(Buffer{6, 0, 'a', 18, 1, 0}) == Buffer(6, 'a'), "overlapping Snappy copy");
    rejects([] { unsnappy(Buffer{5, 18, 0, 0}); });
    rejects([] { unsnappy(Buffer{6, 0, 'a', 18, 2, 0}); });
    rejects([] { unsnappy(Buffer{2, 0, 'a'}); });
    rejects([] { set_threads(0); });
    rejects([] { add(UINT64_MAX, 1); });
    ensure(!Shared{}.is_signed(Pubkey{}, Root{}, Signature{}), "empty BLS key accepted");
    s.unsupported_epoch = 100;
    rejects([&] { s.fork_at(101); });
    auto st = zero<BeaconState>(s);
    st.fork.current_version = s.version(s.fork);
    Options opts;
    Chain chain(s, st, opts);
    rejects([&] { chain.apply(Buffer{}); });
    rejects([&] { chain.persist(); });
    s.checks_signatures = false;
    rejects([&] { Chain unsafe(s, st, opts); });
}
int main() {
    try {
        check_execution();
        check_network();
        check_orb2_requests();
        check_orb2_core();
        check_orb2_payload();
        check_orb2_pending();
        check_orb2_withdraw();
        check_orb2_committees();
        check_orb2_attestations();
        check_wire();
        check_pq_signature_roots();
        check_izar();
        check_workers();
        for (auto fork : {Fork::Altair, Fork::Gloas, Fork::Izar})
            check_epoch_rewards(fork, 37);
        for (usize n : {65535, 65536, 65537})
            check_epoch_rewards(Fork::Fulu, n);
        check_validator_encoding();
        check_validator_leaves();
        check_pages();
        check_attesting_set_cache();
        check_randao_snapshots();
        check_root_history();
        check_plain_edits();
        check_epoch_snapshots();
        check_checkpoint_writer();
        check_committee_selection();
        check_registry_growth();
        check_dense_attesters();
        check_signer_cache();
        check_signer_reduction();
        std::cout << "Execution headers, SSZ, hashing, workers, shuffle and rejection checks passed\n";
    } catch (const std::exception &ex) {
        std::cerr << ex.what() << "\n";
        return 1;
    }
}
