// SPDX-License-Identifier: GPL-3.0-only
// Replay signed blocks. Before each transition, split the block attestations
// into singles and recover their exact SSZ from a different arrival order.
#include "cl/izar_pool.hpp"
#include "cl/node.hpp"
#include <iostream>
#include <tuple>

using namespace cl;
namespace {
using Votes = std::vector<SingleAttestation>;
struct Counts {
    usize groups = 0, signatures = 0, orbit = 0, multi = 0, previous = 0, rewarded = 0;
    bool inputs = false, groups_limit = false, orbit_limit = false, stale = false;
};

void unpack(Step &step, const Attestation &att, Votes &out) {
    auto sorted = step.attesters(att);
    ensure(sorted.size() == att.pq_signatures.size(), "wrong number of signatures");
    auto &cs = step.committees(att.data.target.epoch);
    usize start = out.size(), bit = 0;
    for (u64 i = 0; i < cs.per_slot; ++i) {
        if (!att.committee_bits.get(i))
            continue;
        for (auto id : cs.get(step.s, att.data.slot, i)) {
            if (!att.aggregation_bits.get(bit++))
                continue;
            auto it = std::lower_bound(sorted.begin(), sorted.end(), id);
            ensure(it != sorted.end() && *it == id, "signer missing from attestation");
            out.push_back({.committee_index = i,
                           .attester_index = id,
                           .data = att.data,
                           .pq_signature = att.pq_signatures.at(usize(it - sorted.begin()))});
        }
    }
    ensure(bit == att.aggregation_bits.size() && out.size() - start == sorted.size(),
           "wrong committee bit count");
    std::reverse(out.begin() + start, out.end());
}

template <class F> void reject(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted an invalid proposal state or budget");
}

void check_inputs(Step &step, const SingleAttestation &a, const SingleAttestation &b) {
    const auto original = step.s;
    auto one = compute_izar_block_attestations(step, {&a, 1});
    ensure(one.signatures == 1 && one.attestations.size() == 1, "missing single");
    Votes bad;
    auto change = [&](auto mutate) {
        bad.push_back(a);
        mutate(bad.back());
    };
    change([](auto &v) { v.pq_signature.back() ^= 1; });
    change([](auto &v) { v.signature[0] = 1; });
    change([](auto &v) { v.data.index = 2; });
    change([](auto &v) { v.data.index = 1; });
    change([](auto &v) { v.data.source.root[0] ^= 1; });
    change([](auto &v) { v.data.target.root[0] ^= 1; });
    change([](auto &v) { v.data.beacon_block_root[0] ^= 1; });
    change([](auto &v) { v.data.target.epoch = UINT64_MAX; });
    change([&](auto &v) { v.data.slot = step.state.slot; });
    change([](auto &v) { v.data.slot = UINT64_MAX; });
    change([](auto &v) { v.committee_index = UINT64_MAX; });
    change([](auto &v) { v.attester_index = UINT64_MAX; });
    change([&](auto &v) { v.attester_index = b.attester_index; });
    change([&](auto &v) { v.committee_index = b.committee_index; });
    auto rejected = compute_izar_block_attestations(step, bad);
    ensure(rejected.invalid == bad.size() && rejected.attestations.empty(), "invalid singles selected");
    bad.insert(bad.end(), {a, a, b});
    step.s.max_attestation_signatures_per_block = 1;
    auto first = compute_izar_block_attestations(step, bad);
    ensure(first.attestations == one.attestations && first.invalid == bad.size() - 3 &&
               first.duplicates == 1 && first.over_budget == 1,
           "duplicates or invalid copies displaced a valid vote");

    // The caller owns slashing validation. Only the indexed signature
    // lengths reserve space here. These are synthetic budget fixtures.
    AttesterSlashing charge{};
    for (auto *side : {&charge.attestation_1, &charge.attestation_2}) {
        side->attesting_indices.push_back(a.attester_index);
        side->pq_signatures.push_back(a.pq_signature);
    }
    auto charged = [&] { return compute_izar_block_attestations(step, Votes{a, b}, {&charge, 1}); };
    reject(charged);
    step.s.max_attestation_signatures_per_block = 2;
    ensure(charged().attestations.empty(), "ignored full slashing budget");
    step.s.max_attestation_signatures_per_block = 3;
    ensure(charged().attestations == one.attestations, "wrong residual slashing budget");
    step.s.max_attester_slashing_signatures_per_block = 1;
    reject(charged);
    step.s.orb_devnet_2 = true;
    step.s.attester_slashings_disabled_epoch = FAR_FUTURE;
    step.s.max_attestation_signatures_per_block = 1;
    ensure(charged().attestations == one.attestations, "Orb 2 charged slashing witnesses");
    step.s.attester_slashings_disabled_epoch = 0;
    reject(charged);
    step.s = original;
    charge.attestation_2.pq_signatures.pop();
    reject(charged);
    step.s.checks_signatures = false;
    reject([&] { compute_izar_block_attestations(step, {&a, 1}); });
    step.s = original;
    step.s.fork = Fork::Heze;
    reject([&] { compute_izar_block_attestations(step, {&a, 1}); });
    step.s = original;

    auto &participation = a.data.target.epoch == step.current_epoch()
                              ? step.state.current_epoch_participation
                              : step.state.previous_epoch_participation;
    auto old = participation.at(a.attester_index);
    participation.set(a.attester_index, 7);
    auto rewarded = compute_izar_block_attestations(step, {&a, 1}, {}, IzarVoteOrder::Reward);
    participation.set(a.attester_index, old);
    ensure(rewarded.attestations.empty() && rewarded.no_new_flags == 1, "credited an earned flag twice");
}

void check_limits(Step &step, const Votes &votes, Counts &stats) {
    if (votes.empty())
        return;
    const auto &first = votes.front();
    const auto original = step.s;
    if (!stats.inputs && step.is_for_same_slot(first.data)) {
        for (const auto &other : votes) {
            if (other.data == first.data && first.committee_index != other.committee_index) {
                check_inputs(step, first, other);
                stats.inputs = true;
                break;
            }
        }
    }
    if (!stats.groups_limit && votes.size() > 2 && votes[1].data == first.data &&
        votes.back().data != first.data) {
        const auto &last = votes.back();
        const Votes interleaved{first, last, votes[1]};
        auto full = compute_izar_block_attestations(step, interleaved);
        ensure(full.attestations.size() == 2 && full.attestations[0].data == first.data &&
                   full.attestations[1].data == last.data,
               "wrong first-seen order");
        step.s.max_attestations_izar = 1;
        auto limited = compute_izar_block_attestations(step, interleaved);
        step.s = original;
        ensure(limited.attestations.size() == 1 && limited.attestations[0] == full.attestations[0] &&
                   limited.over_budget == 1,
               "group limit prevented filling an existing group");
        stats.groups_limit = true;
    }
    if (!stats.orbit_limit) {
        const SingleAttestation *core = nullptr, *orbit = nullptr;
        for (const auto &vote : votes) {
            const auto &members = step.attesting_set(vote.data.target.epoch).orbit;
            if (std::binary_search(members.begin(), members.end(), vote.attester_index))
                orbit = &vote;
            else
                core = &vote;
        }
        if (core && orbit) {
            step.s.max_orbit_attestation_signatures_per_block = 0;
            auto picked = compute_izar_block_attestations(step, Votes{*orbit, *core});
            step.s = original;
            ensure(picked.signatures == 1 && !picked.orbit_signatures && picked.over_budget == 1 &&
                       picked.attestations[0].pq_signatures[0] == core->pq_signature,
                   "orbit cap discarded a core vote");
            stats.orbit_limit = true;
        }
    }
}

void run(int argc, char **argv) {
    ensure(argc >= 5, "izar-pool-test CONFIG STATE STATE_ROOT SIGNED_BLOCK ...");
    const std::string_view root(argv[3]);
    ensure(root.size() == 66 && root.starts_with("0x"), "expected a 32-byte 0x root");
    auto anchor = chunk(unhex(root));
    auto s = read_network(text(argv[1]));
    auto state = load_state(s, read_file(argv[2]));
    ensure(s.fork == Fork::Izar, "expected Izar parent");
    Shared shared;
    Step step(s, state, shared);
    ensure(step.state_root() == anchor, "trusted parent state root mismatch");
    Counts stats{};
    std::optional<SingleAttestation> oldest;
    for (int i = 4; i < argc; ++i) {
        auto block = decode<SignedBeaconBlock>(step.s, read_file(argv[i]));
        const auto &body = block.message.body;
        auto slot = block.message.slot;
        ensure(slot > state.slot && slot - state.slot <= s.slots_per_historical_root,
               "invalid proposal slot");
        step.process_slots(slot);
        ensure(hash_tree_root(step.s, state.latest_block_header) == block.message.parent_root,
               "block does not extend checkpoint");
        Votes singles;
        for (const auto &att : body.attestations) {
            unpack(step, att, singles);
            stats.multi += att.committee_bits.count() > 1;
            stats.previous += att.data.target.epoch < step.current_epoch();
        }
        auto rebuilt = compute_izar_block_attestations(step, singles, body.attester_slashings.items());
        ensure(rebuilt.signatures == singles.size() && rebuilt.attestations == body.attestations &&
                   encode(step.s, rebuilt.attestations) == encode(step.s, body.attestations),
               "reconstructed Izar attestations differ from block");
        // Reverse group arrival as well. Reward order is independent of
        // first-seen order except for equal-priority ties.
        std::reverse(singles.begin(), singles.end());
        auto reward = compute_izar_block_attestations(step, singles, body.attester_slashings.items(),
                                                      IzarVoteOrder::Reward);
        ensure(reward.signatures + reward.no_new_flags == singles.size(), "reward selection mismatch");
        if (!reward.no_new_flags) {
            auto order = [&](const Attestation &att) {
                auto delay = slot - att.data.slot;
                int tier = delay == s.min_attestation_inclusion_delay     ? 0
                           : delay <= square_root(s.slots_per_epoch)      ? 1
                           : att.data.target.epoch < step.current_epoch() ? 2
                                                                          : 3;
                return std::tuple{tier, att.data.slot, SIZE_MAX - att.pq_signatures.size()};
            };
            ensure(std::ranges::is_sorted(reward.attestations, {}, order), "wrong reward priority");
        }
        std::reverse(singles.begin(), singles.end());
        stats.rewarded += reward.signatures;
        stats.groups += rebuilt.attestations.size();
        stats.signatures += rebuilt.signatures;
        stats.orbit += rebuilt.orbit_signatures;
        check_limits(step, singles, stats);
        if (!oldest && !singles.empty())
            oldest = singles.front();
        if (oldest && !stats.stale && oldest->data.target.epoch < step.previous_epoch()) {
            auto old = compute_izar_block_attestations(step, {&*oldest, 1});
            ensure(old.invalid == 1 && !old.signatures, "stale attestation included");
            stats.stale = true;
        }
        // Validate the reconstructed groups in the signed block, including
        // proposer, every operation, XMSS signatures and resulting state root.
        block.message.body.attestations = std::move(rebuilt.attestations);
        step.apply(block);
    }
    std::cout << "blocks " << argc - 4 << " groups " << stats.groups << " signatures "
              << stats.signatures << " orbit " << stats.orbit << " multi_committee " << stats.multi
              << " previous_epoch " << stats.previous << " reward_signatures " << stats.rewarded
              << " inputs " << stats.inputs << " groups_limit " << stats.groups_limit << " orbit_limit "
              << stats.orbit_limit << " stale " << stats.stale << " head "
              << hex(latest_root(step.s, state, step.state_root())) << " state "
              << hex(step.state_root()) << "\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "izar-pool-test: " << e.what() << "\n";
        return 1;
    }
}
