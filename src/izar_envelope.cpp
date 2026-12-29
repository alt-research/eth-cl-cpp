// SPDX-License-Identifier: GPL-3.0-only
// Gloas builder.md and fork-choice.md, Izar builder.md and beacon-chain.md.
#include "cl/izar_envelope.hpp"
#include "cl/node.hpp"
#include "cl/self_build.hpp"

namespace cl {
IzarEnvelope assemble_izar_envelope(const Spec &s, BeaconState state, const Root &trusted_state_root,
                                    const SignedBeaconBlock &signed_block,
                                    const NewPayloadRequest &request,
                                    const SignedExecutionPayloadEnvelope *captured) {
    ensure(s.checks_signatures && s.fork == Fork::Izar && s.slots_per_epoch &&
               s.fork_at(state.slot / s.slots_per_epoch) == Fork::Izar &&
               state.fork.current_version == s.version(Fork::Izar) &&
               state.fork.epoch == s.start_of(Fork::Izar) &&
               state.slot == state.latest_block_header.slot,
           "expected a verified Izar post-block checkpoint");
    const auto &block = signed_block.message;
    const auto &signed_bid = block.body.signed_execution_payload_bid;
    const auto &bid = signed_bid.message;
    ensure(bid.builder_index == SELF_BUILD, "expected an Izar self-build bid");
    Options opts;
    opts.quiet = true;
    Chain chain(s, state, opts);
    ensure(chain.root == trusted_state_root, "trusted parent state root mismatch");
    const auto &payload = request.execution_payload;
    ensure(block.parent_root == chain.head && request.parent_beacon_block_root == chain.head &&
               block.slot == payload.slot_number && block.slot > state.slot &&
               block.slot - state.slot <= opts.max_gap,
           "wrong envelope slot or parent");
    auto bytes = encode(s, signed_block);
    ensure(decode<SignedBeaconBlock>(s, bytes) == signed_block, "noncanonical Izar signed block");
    auto proposal_state = state;
    chain.apply(bytes, payload.slot_number);

    // Replay bid construction on the pre-block state. A matching hash alone
    // cannot bind the ordered versioned hashes or the requests to this bid.
    Shared cache;
    Step view(s, proposal_state, cache);
    view.process_slots(block.slot);
    const auto recipient =
        bid.fee_recipient == Address{} ? SelfBuildRecipient::Zero : SelfBuildRecipient::Payload;
    auto local = self_build_bid(view.s, std::move(proposal_state), block.parent_root,
                                block.body.parent_execution_requests, request,
                                bid.blob_kzg_commitments.items(), recipient);
    ensure(local == signed_bid, "local payload differs from signed self-build bid");
    ensure(chain.head == hash_tree_root(s, block) && state.latest_execution_payload_bid == bid &&
               payload.parent_hash == state.latest_block_hash &&
               payload.withdrawals == state.payload_expected_withdrawals,
           "envelope differs from signed post-state");
    auto &step = chain.step;
    IzarEnvelope out{};
    out.message = {.payload = payload,
                   .execution_requests = request.execution_requests,
                   .builder_index = SELF_BUILD,
                   .beacon_block_root = chain.head,
                   .parent_beacon_block_root = block.parent_root};
    out.signing_root = step.message(out.message, DOMAIN_BEACON_BUILDER, step.current_epoch());
    out.proposer_key = step.validator(state.latest_block_header.proposer_index).pq().pq_pubkey;
    if (captured) {
        ensure(captured->message == out.message && captured->signature == Signature{},
               "captured envelope differs from local envelope");
        ensure(verify_envelope(step, *captured, chain.head) == request,
               "captured envelope request differs");
    }
    return out;
}
} // namespace cl
