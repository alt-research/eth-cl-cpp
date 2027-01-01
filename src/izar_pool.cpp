// SPDX-License-Identifier: GPL-3.0-only
// consensus-specs/specs/izar/validator.md and Rattle pools/signed_votes.rs.
#include "cl/izar_pool.hpp"
#include <map>
#include <set>
#include <tuple>

namespace cl {
namespace {
u64 signature_budget(const Step &step, std::span<const AttesterSlashing> slashings) {
    const auto &s = step.s;
    ensure(s.permits_attester_slashings(step.state.slot) || slashings.empty(),
           "attester slashings disabled");
    bounds(Shape::AttesterSlashings, s).check(slashings.size());
    u64 used = 0;
    for (const auto &slashing : slashings) {
        for (const auto *att : {&slashing.attestation_1, &slashing.attestation_2}) {
            const auto &indices = att->attesting_indices;
            ensure(!indices.empty() && indices.size() == att->pq_signatures.size(),
                   "inconsistent Izar slashing signatures");
            if (!s.orb_devnet_2) {
                used = add(used, indices.size());
                ensure(used <= s.max_attester_slashing_signatures_per_block &&
                           used <= s.max_attestation_signatures_per_block,
                       "Izar slashing budget exceeded");
            }
            for (usize i = 0; i < indices.size(); ++i)
                ensure(indices[i] < step.state.validators.size() && (!i || indices[i - 1] < indices[i]),
                       "invalid Izar slashing indices");
        }
    }
    return s.max_attestation_signatures_per_block - used;
}

// Gossip eligibility is insufficient. Recheck the justified source, inclusion
// window and committee on the state that will process this particular block.
bool eligible(Step &step, const SingleAttestation &vote) {
    const auto &d = vote.data;
    auto epoch = d.target.epoch;
    auto slot = step.state.slot;
    if (vote.signature != Signature{} || epoch < step.previous_epoch() || epoch > step.current_epoch() ||
        epoch != step.epoch_of(d.slot) || d.slot >= slot ||
        slot - d.slot < step.s.min_attestation_inclusion_delay || d.index >= 2 ||
        (d.index && step.is_for_same_slot(d)))
        return false;
    const auto &source = epoch == step.current_epoch() ? step.state.current_justified_checkpoint
                                                       : step.state.previous_justified_checkpoint;
    if (d.source != source || vote.attester_index >= step.state.validators.size())
        return false;
    const auto &cs = step.committees(epoch);
    if (vote.committee_index >= cs.per_slot)
        return false;
    const auto members = cs.get(step.s, d.slot, vote.committee_index);
    return std::ranges::find(members, vote.attester_index) != members.end();
}

using Rank = std::tuple<int, u64, usize, usize>;
struct Group {
    AttestationData data;
    std::set<u64> seen;
    std::map<u64, const SingleAttestation *> selected;
    usize first = 0;
    Rank rank{};
    u8 flags = 0;
};

struct Candidate {
    const SingleAttestation *vote;
    Root data_root, signing;
    PqPubkey key;
    bool valid = false;
    Group *group = nullptr;
};

Rank priority_of(Step &step, const Group &group) {
    const auto &d = group.data;
    const auto delay = step.state.slot - d.slot;
    int priority = delay == step.s.min_attestation_inclusion_delay ? 0
                   : delay <= square_root(step.s.slots_per_epoch)  ? 1
                   : d.target.epoch < step.current_epoch()         ? 2
                                                                   : 3;
    return std::tuple{priority, d.slot, SIZE_MAX - group.seen.size(), group.first};
}

Attestation pack(Step &step, const Group &group) {
    auto out = zero<Attestation>(step.s);
    out.data = group.data;
    const auto &cs = step.committees(out.data.target.epoch);
    std::map<u64, usize> offsets;
    // The selected map is ordered by validator index, independently of
    // committee number or position in the committee.
    std::vector<PqSignature> signatures;
    signatures.reserve(group.selected.size());
    for (const auto &[index, vote] : group.selected) {
        offsets.emplace(vote->committee_index, 0);
        signatures.push_back(vote->pq_signature);
    }
    out.pq_signatures.replace(std::move(signatures));
    usize length = 0;
    for (auto &[index, offset] : offsets) {
        out.committee_bits.set(index, true);
        offset = length;
        length = add(length, cs.get(step.s, out.data.slot, index).size());
    }
    bounds(Shape::AggregationBits, step.s).check(length);
    out.aggregation_bits = Bits<Shape::AggregationBits>::zeros(length);
    for (auto [index, offset] : offsets) {
        for (auto member : cs.get(step.s, out.data.slot, index)) {
            out.aggregation_bits.set(offset, group.selected.contains(member));
            ++offset;
        }
    }
    ensure(out.aggregation_bits.count() == group.selected.size(), "ambiguous Izar committee members");
    return out;
}
} // namespace

IzarPoolResult compute_izar_block_attestations(Step &step, std::span<const SingleAttestation> singles,
                                               std::span<const AttesterSlashing> slashings,
                                               IzarVoteOrder order) {
    const auto &s = step.s;
    const auto &state = step.state;
    ensure(s.fork == Fork::Izar && s.checks_signatures && s.slots_per_epoch &&
               s.fork_at(step.current_epoch()) == Fork::Izar &&
               state.fork.current_version == s.version(Fork::Izar) &&
               state.fork.epoch == s.start_of(Fork::Izar) && state.latest_block_header.slot < state.slot,
           "expected an Izar proposal state with signature checks");
    const auto budget = signature_budget(step, slashings);
    IzarPoolResult result;
    std::vector<Candidate> candidates;
    candidates.reserve(singles.size());
    for (const auto &vote : singles) {
        if (!eligible(step, vote)) {
            ++result.invalid;
            continue;
        }
        // Votes frequently arrive together for identical data. Reuse only
        // the roots. Every key and signature is still checked separately.
        const auto &key = step.validator(vote.attester_index).pq().pq_pubkey;
        if (!candidates.empty() && candidates.back().vote->data == vote.data) {
            const auto &last = candidates.back();
            candidates.push_back({&vote, last.data_root, last.signing, key});
        } else {
            auto root = hash_tree_root(s, vote.data);
            auto domain = step.domain(DOMAIN_BEACON_ATTESTER, vote.data.target.epoch);
            candidates.push_back({&vote, root, pair_hash(root, domain), key});
        }
    }

    // Do not deduplicate on (validator, data) before verifying the exact
    // signature bytes. An invalid copy cannot crowd out a later valid vote.
    parallel_for(candidates.size(), [&](usize lo, usize hi) {
        for (usize i = lo; i < hi; ++i) {
            auto &c = candidates[i];
            c.valid = PqCheck{c.key, c.signing, c.vote->pq_signature}.valid();
        }
    });

    std::map<Root, Group> groups;
    std::vector<Candidate *> priority;
    for (auto &c : candidates) {
        if (!c.valid) {
            ++result.invalid;
            continue;
        }
        auto [it, fresh] = groups.try_emplace(c.data_root);
        auto &group = it->second;
        if (fresh) {
            group.data = c.vote->data;
            group.first = priority.size();
            if (order == IzarVoteOrder::Reward) {
                auto flags = step.earned_flags(group.data, state.slot - group.data.slot,
                                               state.latest_block_header.slot);
                for (usize i = 0; i < flags.size(); ++i)
                    if (flags[i])
                        group.flags |= u8(1 << i);
            }
        }
        ensure(group.data == c.vote->data, "inconsistent Izar group data");
        if (!group.seen.insert(c.vote->attester_index).second) {
            ++result.duplicates;
            continue;
        }
        c.group = &group;
        priority.push_back(&c);
    }
    if (order == IzarVoteOrder::Reward) {
        for (auto &[root, group] : groups)
            group.rank = priority_of(step, group);
        std::stable_sort(priority.begin(), priority.end(),
                         [](auto a, auto b) { return a->group->rank < b->group->rank; });
    }

    std::vector<Group *> selected;
    std::map<std::pair<u64, u64>, u8> credited;
    for (auto c : priority) {
        auto &g = *c->group;
        auto id = c->vote->attester_index;
        auto epoch = g.data.target.epoch;
        const auto &orbit = step.attesting_set(epoch).orbit;
        bool in_orbit = std::binary_search(orbit.begin(), orbit.end(), id);
        if (result.signatures >= budget ||
            (in_orbit && result.orbit_signatures >= s.max_orbit_attestation_signatures_per_block) ||
            (g.selected.empty() && selected.size() >= s.max_attestations_izar)) {
            ++result.over_budget;
            continue;
        }
        if (order == IzarVoteOrder::Reward) {
            const auto &known = epoch == step.current_epoch() ? state.current_epoch_participation
                                                              : state.previous_epoch_participation;
            auto &flags = credited.try_emplace({epoch, id}, known.at(id)).first->second;
            if (!(g.flags & ~flags)) {
                ++result.no_new_flags;
                continue;
            }
            flags |= g.flags;
        }
        if (g.selected.empty())
            selected.push_back(&g);
        g.selected.emplace(id, c->vote);
        ++result.signatures;
        result.orbit_signatures += in_orbit;
    }
    for (const auto *g : selected)
        result.attestations.push_back(pack(step, *g));
    return result;
}
} // namespace cl
