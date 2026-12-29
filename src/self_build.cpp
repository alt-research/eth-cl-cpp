// SPDX-License-Identifier: GPL-3.0-only
// Gloas builder.md and validator.md, Izar validator.md (EIP-8530).
#include "cl/self_build.hpp"
#include "cl/execution.hpp"

namespace cl {
SignedExecutionPayloadBid self_build_bid(const Spec &s, BeaconState state, const Root &expected_parent,
                                         const ExecutionRequests &parent_requests,
                                         const NewPayloadRequest &request,
                                         std::span<const Pubkey> commitments,
                                         SelfBuildRecipient recipient) {
    const auto &p = request.execution_payload;
    Shared cache;
    Step step(s, state, cache);
    ensure(s.checks_signatures && s.has(Fork::Gloas) && s.slots_per_epoch &&
               s.fork_at(step.current_epoch()) == s.fork &&
               state.fork.current_version == s.version(s.fork) && state.fork.epoch == s.start_of(s.fork),
           "expected a verified Gloas or later proposal state");
    const auto &latest = state.latest_block_header;
    ensure(state.slot > latest.slot && p.slot_number == state.slot && latest.state_root != Root{},
           "wrong self-build slot");
    ensure(request.parent_beacon_block_root == expected_parent &&
               hash_tree_root(s, latest) == expected_parent &&
               step.block_root_at(state.slot - 1) == expected_parent,
           "wrong self-build parent");
    ensure(recipient == SelfBuildRecipient::Payload || recipient == SelfBuildRecipient::Zero,
           "unknown self-build recipient");
    ensure(p.timestamp == step.time_at(state.slot) && p.gas_used <= p.gas_limit &&
               !p.block_access_list.empty() && has_whole_transactions(p),
           "invalid self-build execution fields");
    ensure(commitments.size() <= s.max_blobs(step.current_epoch()) &&
               commitments.size() == request.versioned_hashes.size() &&
               p.blob_gas_used == commitments.size() * 131072,
           "wrong self-build blob count");
    for (usize i = 0; i < commitments.size(); ++i)
        ensure(versioned_hash(commitments[i]) == request.versioned_hashes[i],
               "wrong self-build commitment");
    ensure(encode(s, request).size() <= s.max_payload_size &&
               decode<ExecutionRequests>(s, encode(s, request.execution_requests)) ==
                   request.execution_requests &&
               decode<ExecutionRequests>(s, encode(s, parent_requests)) == parent_requests,
           "invalid self-build request encoding");
    ensure(execution_hash(s, request) == p.block_hash, "wrong self-build execution hash");

    // Use the transition's full/empty parent decision, including request schema
    // changes at forks. Never transfer EL blockValue into a self-payment.
    BeaconBlock block;
    auto &out = block.body.signed_execution_payload_bid;
    auto &bid = out.message;
    bid.parent_block_hash = p.parent_hash;
    bid.parent_block_root = expected_parent;
    bid.block_hash = p.block_hash;
    bid.prev_randao = p.prev_randao;
    bid.fee_recipient = recipient == SelfBuildRecipient::Zero ? Address{} : p.fee_recipient;
    bid.gas_limit = p.gas_limit;
    bid.builder_index = SELF_BUILD;
    bid.slot = p.slot_number;
    for (const auto &c : commitments)
        bid.blob_kzg_commitments.push_back(c);
    bid.execution_requests_root = hash_tree_root(s, request.execution_requests);
    if (!s.has(Fork::Izar))
        out.signature = INFINITY_SIGNATURE;

    block.body.parent_execution_requests = parent_requests;
    step.process_parent_execution_payload(block);
    step.process_expected_withdrawals();
    ensure(p.withdrawals == state.payload_expected_withdrawals, "wrong self-build withdrawals");
    step.process_execution_payload_bid(out);
    step.settle();
    return std::move(out);
}
} // namespace cl
