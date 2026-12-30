// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "journal.hpp"
#include "keystore.hpp"
#include "ptc_observation.hpp"
#include "transition.hpp"
#include "xmss_sign.hpp"

namespace cl {
// Offline observations for one locally validated post-block state, before
// envelope processing. Times are measured from the start of this slot.
// The caller must supply a verified envelope arrival (if any) and local
// data availability for this head. Neither is established by a beacon vote.
struct PtcObservation {
    u64 slot, validator_index;
    Root head;
    u64 elapsed_ms;
    std::optional<u64> envelope_ms;
    bool blob_data_available;
};

inline bool ptc_payload_present(const Spec &s, const PtcObservation &obs) {
    return ptc_payload_present(s, obs.elapsed_ms, obs.envelope_ms, obs.blob_data_available);
}

inline PayloadAttestationMessage assemble_izar_ptc(const Spec &s, const PtcObservation &obs) {
    return {.validator_index = obs.validator_index,
            .data = {obs.head, obs.slot, ptc_payload_present(s, obs), obs.blob_data_available}};
}

// Gloas validator.md, Izar EIP-8530 and validator_core::payload_vote.
// The index is outside the signed data, so bind it to the local duty and
// check the signer's identity against the state's actual PTC.
inline Root checked_ptc_root(Step &step, const PtcObservation &obs,
                             const PayloadAttestationMessage &vote) {
    const auto &s = step.s;
    const auto &state = step.state;
    const auto &data = vote.data;
    const auto epoch = step.epoch_of(obs.slot);
    ensure(s.checks_signatures && s.fork == Fork::Izar && s.fork_at(epoch) == Fork::Izar &&
               state.fork.current_version == s.version(Fork::Izar) &&
               state.fork.epoch == s.start_of(Fork::Izar),
           "wrong PTC fork");
    auto header = state.latest_block_header;
    ensure(state.slot == obs.slot && data.slot == obs.slot && header.slot == obs.slot &&
               header.state_root == Root{} && data.beacon_block_root == obs.head && obs.head != Root{} &&
               vote.validator_index == obs.validator_index && vote.signature == Signature{},
           "wrong PTC duty or block");
    const auto &validator = step.validator(obs.validator_index);
    ensure(is_active(validator, epoch) && !validator.slashed && validator.pq().pq_pubkey != PqPubkey{},
           "inactive PTC signer");
    const auto &members = step.ptc(obs.slot);
    ensure(members.size() == s.ptc_seats() &&
               std::ranges::find(members, obs.validator_index) != members.end(),
           "not on PTC");
    header.state_root = step.state_root();
    ensure(hash_tree_root(s, header) == obs.head, "PTC head mismatch");

    ensure(data == assemble_izar_ptc(s, obs).data, "wrong PTC payload status");
    return step.message(data, DOMAIN_PTC_ATTESTER, epoch);
}

inline void verify_izar_ptc(Step &step, const PtcObservation &obs,
                            const PayloadAttestationMessage &vote) {
    const auto root = checked_ptc_root(step, obs, vote);
    ensure(PqCheck{step.validator(obs.validator_index).pq().pq_pubkey, root, vote.pq_signature}.valid(),
           "invalid PTC signature");
}

inline PayloadAttestationMessage sign_izar_ptc(Step &step, const PtcObservation &obs,
                                               const PayloadAttestationMessage &unsigned_vote,
                                               const ValidatorKey &key, LeafJournal &journal,
                                               View cache) {
    ensure(unsigned_vote.pq_signature == PqSignature{} &&
               journal.matches(step.state.genesis_validators_root, key.public_key),
           "wrong unsigned PTC vote or journal");
    auto result = unsigned_vote;
    const auto root = checked_ptc_root(step, obs, result);
    const auto &identity = step.validator(obs.validator_index).pq();
    ensure(identity.pq_pubkey == key.public_key && identity.vrf_root == key.vrf_root,
           "PTC key mismatch");
    // Commit before touching the signing key. Failure burns both slot and leaf.
    const auto leaf = journal.reserve_ptc(result.data.slot);
    result.pq_signature = sign_xmss(key.key_seed, key.public_key, cache, u32(leaf), root);
    return result;
}
} // namespace cl
