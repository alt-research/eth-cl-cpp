// SPDX-License-Identifier: GPL-3.0-only
// Izar validator.md compute_new_state_root and Rattle produce/src/block.rs.
#include "cl/izar_proposal.hpp"

namespace cl {
IzarProposal assemble_izar_proposal(const Spec &s, BeaconState state, const Root &expected_parent,
                                    const IzarProposalInputs &input) {
    Shared cache;
    Step step(s, state, cache);
    ensure(s.checks_signatures && s.fork == Fork::Izar && s.slots_per_epoch &&
               s.fork_at(step.current_epoch()) == Fork::Izar &&
               state.fork.current_version == s.version(Fork::Izar) &&
               state.fork.epoch == s.start_of(Fork::Izar),
           "expected an Izar proposer state with signature checks");
    const auto &latest = state.latest_block_header;
    ensure(state.slot > latest.slot && latest.state_root != Root{} &&
               input.bid.message.slot == state.slot,
           "wrong Izar proposal slot");
    IzarProposal result{};
    auto &block = result.block;
    block.slot = state.slot;
    block.parent_root = hash_tree_root(s, latest);
    ensure(block.parent_root == expected_parent &&
               step.block_root_at(state.slot - 1) == expected_parent &&
               input.bid.message.parent_block_root == expected_parent,
           "wrong Izar proposal parent");
    block.proposer_index = step.proposer();
    const auto &proposer = step.validator(block.proposer_index);
    ensure(!proposer.slashed && proposer.pq().pq_pubkey != PqPubkey{}, "invalid Izar proposer");
    result.proposer_key = proposer.pq().pq_pubkey;

    auto &body = block.body;
    body.signed_execution_payload_bid = input.bid;
    body.vrf_reveal = input.reveal;
    body.graffiti = input.graffiti;
    body.parent_execution_requests = input.parent_requests;
    body.proposer_slashings = input.proposer_slashings;
    body.attester_slashings = input.attester_slashings;
    auto selected = compute_izar_block_attestations(step, input.singles, body.attester_slashings.items(),
                                                    input.order);
    body.attestations = std::move(selected.attestations);
    result.selected = selected.signatures;
    result.invalid = selected.invalid;
    result.duplicates = selected.duplicates;
    result.no_new_flags = selected.no_new_flags;
    result.over_budget = selected.over_budget;

    // Enforce SSZ bounds and reject hidden in-memory fields (e.g. a legacy
    // BLS signature on an Izar bid) before applying their operations.
    ensure(decode<BeaconBlockBody>(s, encode(s, body)) == body, "noncanonical Izar proposal body");
    // The block has no proposer signature yet. Process its operations, VRF,
    // bid, and request commitments with normal verification still enabled.
    step.process_block(block);
    step.settle();
    block.state_root = step.state_root();
    auto header = state.latest_block_header;
    header.state_root = block.state_root;
    result.block_root = hash_tree_root(s, block);
    ensure(result.block_root == hash_tree_root(s, header), "inconsistent Izar block commitment");
    result.signing_root = step.message(header, DOMAIN_BEACON_PROPOSER, step.current_epoch());
    return result;
}
} // namespace cl
