// SPDX-License-Identifier: GPL-3.0-only
// Izar fork-choice.md: on_payload_attestation_message and has_payload_vote_margin.
#include "cl/ptc_pool.hpp"

namespace cl {
void check_izar_ptc_body(const Spec &s, const BeaconBlockBody &body) {
    ensure(s.fork == Fork::Izar && body.payload_attestations.empty(),
           "Izar blocks cannot carry payload attestations");
}

IzarPtcPool::IzarPtcPool(Step &step, const Root &block_root) : slot(step.state.slot), head(block_root) {
    const auto &s = step.s;
    const auto &state = step.state;
    ensure(s.fork == Fork::Izar && s.checks_signatures && s.slots_per_epoch &&
               s.fork_at(step.current_epoch()) == Fork::Izar &&
               state.fork.current_version == s.version(Fork::Izar) &&
               state.fork.epoch == s.start_of(Fork::Izar),
           "expected verified Izar state");
    auto header = state.latest_block_header;
    ensure(header.slot == slot && header.state_root == Root{}, "expected a PTC post-block state");
    header.state_root = step.state_root();
    ensure(head != Root{} && hash_tree_root(s, header) == head, "PTC block root mismatch");
    const auto &ptc = step.ptc(slot);
    ensure(!ptc.empty() && ptc.size() == s.ptc_seats() && s.proposer_score_boost <= 100,
           "invalid PTC configuration");
    margin = multiply(ptc.size(), s.proposer_score_boost) / 100;
    // A single block and slot have exactly four possible signed data roots.
    for (usize i = 0; i < signing_roots.size(); ++i) {
        PayloadAttestationData data{head, slot, bool(i & 1), bool(i & 2)};
        signing_roots[i] = step.message(data, DOMAIN_PTC_ATTESTER, step.current_epoch());
    }
    votes.resize(ptc.size());
    for (usize i = 0; i < ptc.size(); ++i) {
        const auto &key = step.validator(ptc[i]).pq().pq_pubkey;
        ensure(key != PqPubkey{}, "unregistered PTC validator");
        auto &member = members[ptc[i]];
        member.key = key;
        member.seats.push_back(i);
    }
}

bool IzarPtcPool::record(const PayloadAttestationMessage &message, u64 current_slot) {
    const auto &data = message.data;
    ensure(data.beacon_block_root == head, "unknown PTC block");
    if (data.slot != slot)
        return false;
    const auto it = members.find(message.validator_index);
    ensure(it != members.end(), "not in the PTC");
    ensure(current_slot == slot, "not the current PTC slot");
    const auto &root = signing_roots[usize(data.payload_present) + 2 * usize(data.blob_data_available)];
    ensure(message.signature == Signature{} &&
               PqCheck{it->second.key, root, message.pq_signature}.valid(),
           "invalid PTC signature");
    for (auto seat : it->second.seats)
        votes[seat] = {{data.payload_present, data.blob_data_available}};
    return true;
}

PtcStatus IzarPtcPool::status(bool present, bool available) const {
    const auto wanted = std::pair{present, available};
    PtcStatus result;
    for (const auto &[id, member] : members)
        if (votes[member.seats.front()] == wanted)
            result.validators.push_back(id);
    for (usize i = 0; i < votes.size(); ++i)
        if (votes[i] == wanted)
            result.seats.push_back(i);
    return result;
}

bool IzarPtcPool::overrules_empty_child(bool payload_verified) const {
    if (!payload_verified)
        return false;
    usize cast = 0, present = 0, available = 0;
    for (const auto &vote : votes) {
        if (vote) {
            ++cast;
            present += vote->first;
            available += vote->second;
        }
    }
    auto support = [&](usize yes) {
        const auto against = cast - yes;
        return yes > votes.size() / 2 && yes > against + margin;
    };
    return support(present) && support(available);
}
} // namespace cl
