// SPDX-License-Identifier: GPL-3.0-only
// Adapted from eth-cl-rattle's light client. See NOTICE.
#include "cl/light.hpp"
#include <tuple>

namespace cl {
namespace {
using Update = LightClientUpdate;
u64 period(const Spec &s, u64 slot) {
    return slot / s.slots_per_epoch / s.epochs_per_sync_committee_period;
}
bool absent(std::span<const Root> branch) {
    return std::all_of(branch.begin(), branch.end(), [](const Root &r) { return r == Root{}; });
}
bool proved(const Root &leaf, std::span<const Root> branch, u64 index, const Root &root) {
    const usize depth = std::bit_width(index) - 1;
    if (branch.size() < depth || !absent(branch.first(branch.size() - depth)))
        return false;
    auto path = branch.last(depth);
    return Proof{leaf, index, MerkleBranch(path.begin(), path.end())}.verifies(root);
}
bool has_next(const Update &u) {
    return !absent(u.next_sync_committee_branch.items());
}
bool has_finality(const Update &u) {
    return !absent(u.finality_branch.items());
}
usize votes(const Update &u) {
    return u.sync_aggregate.sync_committee_bits.count();
}
bool enough(const Update &u) {
    return votes(u) * 3 >= u.sync_aggregate.sync_committee_bits.size() * 2;
}
// Consensus-specs generalized indices for each state layout. The branch
// depth follows the attested slot, even inside a newer update container.
u64 committee_index(Fork fork) {
    return fork >= Fork::Gloas ? 2945 : fork >= Fork::Electra ? 86 : 54;
}
u64 finalized_index(Fork fork) {
    return fork >= Fork::Gloas ? 735 : fork >= Fork::Electra ? 169 : 105;
}
LightHead verify_header(const Spec &s, const LightClientHeader &h) {
    const auto fork = s.fork_at(h.beacon.slot / s.slots_per_epoch);
    const auto &body = h.beacon.body_root;
    auto path = std::span(h.execution_branch.items());
    LightHead out{h.beacon, {}};
    if (fork < Fork::Capella) {
        ensure(h.execution == ExecutionPayloadHeader{} && h.execution_block_hash == Root{} &&
                   absent(path),
               "unexpected pre-Capella execution proof");
    } else if (s.has(Fork::Gloas)) {
        // The bid commits to the parent's execution block hash. For older
        // headers an upgraded witness passes through the old payload header.
        const u64 index = fork >= Fork::Gloas ? 2856 : fork >= Fork::Deneb ? 812 : 412;
        ensure(proved(h.execution_block_hash, path, index, body), "invalid execution block hash proof");
        out.execution = h.execution_block_hash;
        if (fork < Fork::Gloas) {
            usize depth = fork >= Fork::Deneb ? 5 : 4;
            auto siblings = path.last(depth + 4).first(depth);
            u64 pos = 12;
            for (auto &other : siblings) {
                out.execution =
                    (pos & 1) ? pair_hash(other, out.execution) : pair_hash(out.execution, other);
                pos >>= 1;
            }
        }
    } else {
        ensure(s.has(Fork::Capella) && fork < Fork::Gloas, "wrong execution header schema");
        ensure(fork >= Fork::Deneb || (!h.execution.blob_gas_used && !h.execution.excess_blob_gas),
               "pre-Deneb blob gas");
        out.execution = hash_tree_root(s.at(fork), h.execution);
        ensure(proved(out.execution, path, 25, body), "invalid execution payload proof");
    }
    return out;
}
} // namespace
bool better_update(const Spec &s, const Update &a, const Update &b) {
    auto rank = [&](const Update &u) {
        auto attested = u.attested_header.beacon.slot;
        auto p = period(s, attested);
        bool majority = enough(u);
        return std::tuple{majority,
                          majority ? usize(0) : votes(u),
                          has_next(u) && p == period(s, u.signature_slot),
                          has_finality(u),
                          has_finality(u) && period(s, u.finalized_header.beacon.slot) == p,
                          votes(u),
                          UINT64_MAX - attested,
                          UINT64_MAX - u.signature_slot};
    };
    return rank(a) > rank(b);
}
LightStore::LightStore(const Spec &s, const Root &genesis_root, const Root &trusted,
                       const LightClientBootstrap &bootstrap)
    : network(s), genesis(genesis_root), current(bootstrap.current_sync_committee) {
    ensure(s.checks_signatures && s.has(Fork::Altair), "signed Altair or later bootstrap required");
    ensure(!s.has(Fork::Izar) &&
               s.fork_at(bootstrap.header.beacon.slot / s.slots_per_epoch) < Fork::Izar,
           "Izar has no sync committee bootstrap");
    final_head = optimistic_head = verify_header(s, bootstrap.header);
    auto &h = final_head.beacon;
    ensure(hash_tree_root(s, h) == trusted, "bootstrap differs from trusted block");
    const auto fork = s.fork_at(h.slot / s.slots_per_epoch);
    ensure(fork >= Fork::Altair &&
               proved(hash_tree_root(s, current), bootstrap.current_sync_committee_branch.items(),
                      committee_index(fork), h.state_root),
           "invalid bootstrap committee proof");
}
// A trusted, verified state already commits to both committees. This store
// is private to a single proof check and never advances by timeout.
LightStore::LightStore(const Spec &s, const BeaconState &anchor, const Root &root)
    : network(s), genesis(anchor.genesis_validators_root), current(anchor.current_sync_committee),
      next(anchor.next_sync_committee), final_head{anchor.latest_block_header, {}} {
    final_head.beacon.state_root = root;
    optimistic_head = final_head;
}
LightHead verified_finality(const Spec &network, const BeaconState &anchor,
                            const Root &trusted_state_root, Fork schema, const Update &u, u64 now) {
    ensure(network.checks_signatures && network.slots_per_epoch &&
               network.epochs_per_sync_committee_period && network.sync_committee_size,
           "signed light client configuration required");
    const auto fork = network.fork_at(anchor.slot / network.slots_per_epoch);
    ensure(fork >= Fork::Altair && fork < Fork::Izar &&
               anchor.fork.current_version == network.version(fork),
           "unsupported or mismatched finality anchor fork");
    ensure(anchor.latest_block_header.slot == anchor.slot &&
               anchor.latest_block_header.state_root == Root{} && trusted_state_root != Root{},
           "finality requires an authenticated post-block state");
    ensure(anchor.current_sync_committee.pubkeys.size() == network.sync_committee_size &&
               anchor.next_sync_committee.pubkeys.size() == network.sync_committee_size,
           "wrong anchor sync committee size");
    ensure(schema >= Fork::Altair && schema < Fork::Izar &&
               schema == network.fork_at(u.attested_header.beacon.slot / network.slots_per_epoch),
           "wrong finality update version");
    const auto s = network.at(schema);
    const auto empty = zero<LightClientHeader>(s);
    bounds(Shape::FinalityBranch, s).check(u.finality_branch.size());
    bounds(Shape::NextSyncCommitteeBranch, s).check(u.next_sync_committee_branch.size());
    ensure(!has_next(u) && has_finality(u) && u.finalized_header != empty,
           "expected a finality proof for a concrete block");
    ensure(u.attested_header.execution_branch.size() == empty.execution_branch.size() &&
               u.finalized_header.execution_branch.size() == empty.execution_branch.size(),
           "wrong finality execution branch length");
    const auto &bits = u.sync_aggregate.sync_committee_bits;
    ensure(bits.size() == s.sync_committee_size && bits.bytes.size() == ceil_div(bits.size(), 8) &&
               (!(bits.size() % 8) || !(bits.bytes.back() >> (bits.size() % 8))),
           "invalid finality participation bits");
    if (!enough(u))
        throw InsufficientFinality(votes(u) ? "finality requires a sync committee supermajority"
                                            : "empty finality participation");

    LightStore store(network, anchor, trusted_state_root);
    auto head = store.verify(schema, u, now).finalized;
    // Watch polls may attest the same checkpoint repeatedly. A slot match
    // alone cannot establish that the finalized block is the one we trust.
    ensure(head.beacon.slot > anchor.slot || head.beacon == store.finalized().beacon,
           "stale or conflicting finalized block");
    return head;
}
LightStore::Verified LightStore::verify(Fork schema, const Update &u, u64 now) {
    ensure(schema < Fork::Izar &&
               network.fork_at(u.signature_slot / network.slots_per_epoch) < Fork::Izar,
           "Izar has no sync committee updates");
    const auto s = network.at(schema);
    const auto &a = u.attested_header.beacon;
    const auto &f = u.finalized_header.beacon;
    const auto p = period(s, final_head.beacon.slot);
    const auto signed_at = period(s, u.signature_slot);
    const auto attested_at = period(s, a.slot);
    ensure(schema >= Fork::Altair && votes(u) > 0 &&
               u.sync_aggregate.sync_committee_bits.size() == s.sync_committee_size,
           "invalid sync committee participation");
    ensure(now >= u.signature_slot && u.signature_slot > a.slot && a.slot >= f.slot,
           "invalid update slots");
    ensure(signed_at == p || (signed_at == p + 1 && next), "unknown signing committee");
    ensure(a.slot > final_head.beacon.slot || (!next && has_next(u) && attested_at == p),
           "stale update");
    Verified result{verify_header(s, u.attested_header), {}};
    auto fork = s.fork_at(a.slot / s.slots_per_epoch);
    const auto empty = zero<LightClientHeader>(s);
    if (has_finality(u)) {
        Root root{};
        // A real slot-zero block can be finalized after empty epochs.
        // Only the all-default header denotes the zero checkpoint root.
        if (u.finalized_header != empty) {
            result.finalized = verify_header(s, u.finalized_header);
            root = hash_tree_root(s, f);
        }
        ensure(proved(root, u.finality_branch.items(), finalized_index(fork), a.state_root),
               "invalid finality branch");
    } else
        ensure(u.finalized_header == empty, "finalized header without proof");
    if (has_next(u)) {
        if (attested_at == p && next)
            ensure(*next == u.next_sync_committee, "conflicting committee");
        ensure(proved(hash_tree_root(s, u.next_sync_committee), u.next_sync_committee_branch.items(),
                      committee_index(fork) + 1, a.state_root),
               "invalid next committee proof");
    } else
        ensure(u.next_sync_committee == zero<SyncCommittee>(s), "unproved next committee");
    const auto &committee = signed_at == p ? current : *next;
    std::vector<Pubkey> keys;
    for (usize i = 0; i < committee.pubkeys.size(); ++i)
        if (u.sync_aggregate.sync_committee_bits.get(i))
            keys.push_back(committee.pubkeys[i]);
    auto sign_fork = s.fork_at((u.signature_slot - 1) / s.slots_per_epoch);
    auto domain = compute_domain(s, DOMAIN_SYNC_COMMITTEE, s.version(sign_fork), genesis);
    auto msg = signing_root(s, a, domain);
    ensure(shared.signature_set(keys, msg, u.sync_aggregate.sync_committee_signature).valid(),
           "bad sync committee signature");
    return result;
}
void LightStore::advance(const Update &u, const Verified &candidate) {
    auto p = period(network, final_head.beacon.slot);
    auto to = period(network, candidate.finalized.beacon.slot);
    if (!next || to == p + 1) {
        ensure(next || to == p, "cannot skip sync committee");
        if (next) {
            current = *next;
            previous_max = current_max;
            current_max = 0;
            shared = Shared{};
        }
        next.reset();
        if (has_next(u) && u.next_sync_committee != zero<SyncCommittee>(network))
            next = u.next_sync_committee;
    }
    if (candidate.finalized.beacon.slot > final_head.beacon.slot)
        final_head = candidate.finalized;
    if (final_head.beacon.slot > optimistic_head.beacon.slot)
        optimistic_head = final_head;
}
void LightStore::apply(Fork schema, const Update &u, u64 now) {
    const auto candidate = verify(schema, u, now);
    const auto finalized = candidate.finalized.beacon.slot;
    const bool learned = !next && has_next(u) && has_finality(u) &&
                         period(network, finalized) == period(network, candidate.attested.beacon.slot);
    const bool apply_now = enough(u) && (finalized > final_head.beacon.slot || learned);
    // An immediately applied update clears best. Borrow its authenticated
    // committee and proofs instead of copying them just to discard them.
    if (!apply_now && (!best || better_update(network, u, best->update)))
        best = Candidate{u, candidate};
    current_max = std::max(current_max, votes(u));
    if (votes(u) > std::max(previous_max, current_max) / 2 &&
        candidate.attested.beacon.slot > optimistic_head.beacon.slot)
        optimistic_head = candidate.attested;
    if (apply_now) {
        advance(u, candidate);
        best.reset();
    }
}
// The timeout rule may force an optimistic checkpoint. The CLI never
// enables this weaker trust assumption implicitly.
void LightStore::timeout(u64 now) {
    auto delay = multiply(network.slots_per_epoch, network.epochs_per_sync_committee_period);
    if (!best || now <= saturating_add(final_head.beacon.slot, delay))
        return;
    auto candidate = best->heads;
    if (candidate.finalized.beacon.slot <= final_head.beacon.slot)
        candidate.finalized = candidate.attested;
    advance(best->update, candidate);
    best.reset();
}
} // namespace cl
