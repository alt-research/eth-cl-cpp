// SPDX-License-Identifier: GPL-3.0-only
// Gloas and Izar p2p-interface.md, ExecutionPayloadEnvelopesByRange v1.
#include "cl/backfill.hpp"
#include "cl/execution.hpp"
#include "cl/transition.hpp"

namespace cl {
BackfillSignature verify_backfilled_envelope(const Spec &network, const BeaconState &state,
                                             const BeaconBlock &block, const BeaconBlock &next_block,
                                             const Root &trusted_child,
                                             const SignedExecutionPayloadEnvelope &envelope) {
    ensure(network.checks_signatures && network.slots_per_epoch, "invalid backfill configuration");
    ensure(block.slot && block.slot < next_block.slot && state.slot >= block.slot &&
               state.latest_block_header.slot <= state.slot,
           "invalid backfill slots");
    ensure(state.genesis_validators_root != Root{} && block.proposer_index < state.validators.size(),
           "invalid backfill validator registry");

    // Each SSZ object uses the fork active at its own slot. A child may
    // follow missed slots or a fork boundary, and the registry may be newer.
    const auto epoch = block.slot / network.slots_per_epoch;
    const auto s = network.at(network.fork_at(epoch));
    const auto child = network.at(network.fork_at(next_block.slot / network.slots_per_epoch));
    const auto registry = network.fork_at(state.slot / network.slots_per_epoch);
    ensure(s.has(Fork::Gloas) && state.fork.current_version == network.version(registry) &&
               state.fork.epoch == network.start_of(registry),
           "wrong backfill fork context");
    ensure(trusted_child != Root{} && hash_tree_root(child, next_block) == trusted_child,
           "backfill child root mismatch");
    const auto root = hash_tree_root(s, block);
    ensure(next_block.parent_root == root, "backfill block is not the child's parent");

    const auto &bid = block.body.signed_execution_payload_bid.message;
    const auto &next_bid = next_block.body.signed_execution_payload_bid.message;
    const auto &e = envelope.message;
    const auto &payload = e.payload;
    ensure(bid.slot == block.slot && bid.parent_block_root == block.parent_root &&
               next_bid.slot == next_block.slot && next_bid.parent_block_root == root,
           "backfill bid slot or parent mismatch");
    ensure(next_bid.parent_block_hash == payload.block_hash && bid.parent_block_hash != bid.block_hash,
           "child did not select the backfilled payload");
    ensure(e.beacon_block_root == root && e.parent_beacon_block_root == block.parent_root &&
               payload.slot_number == block.slot && payload.parent_hash == bid.parent_block_hash,
           "backfill envelope block mismatch");
    ensure(e.builder_index == bid.builder_index && payload.gas_limit == bid.gas_limit &&
               payload.prev_randao == bid.prev_randao && payload.block_hash == bid.block_hash,
           "backfill envelope disagrees with bid");
    ensure(hash_tree_root(s, e.execution_requests) == bid.execution_requests_root,
           "backfill execution requests mismatch");
    // Reject in-memory fields that would disappear in this fork's SSZ
    // schema, even when no historical key remains to check the signature.
    ensure(s.has(Fork::Izar) ? envelope.signature == Signature{}
                             : envelope.pq_signature == PqSignature{},
           "wrong backfill signature type");
    ensure(decode<ExecutionRequests>(s, encode(s, e.execution_requests)) == e.execution_requests,
           "noncanonical backfill execution requests");
    ensure(has_whole_transactions(payload), "empty backfill transaction");
    // Hash the message before either Unavailable return. SSZ hashing also
    // enforces the active schema's payload and transaction list bounds.
    const auto domain =
        compute_domain(s, DOMAIN_BEACON_BUILDER, s.version(s.fork), state.genesis_validators_root);
    const auto message = signing_root(s, e, domain);
    NewPayloadRequest request;
    request.execution_payload = payload;
    request.parent_beacon_block_root = e.parent_beacon_block_root;
    request.execution_requests = e.execution_requests;
    ensure(execution_hash(s, request) == payload.block_hash, "backfill execution hash mismatch");

    // An Izar registry no longer holds the original BLS keys. A builder
    // index is reusable, so only an earlier deposit proves key continuity.
    if (registry >= Fork::Izar && !s.has(Fork::Izar))
        return BackfillSignature::Unavailable;
    const auto index = e.builder_index;
    const bool self = index == SELF_BUILD;
    if (!self && (index >= state.builders.size() || state.builders[index].deposit_epoch >= epoch))
        return BackfillSignature::Unavailable;

    const auto &proposer = state.validators[block.proposer_index];
    if (s.has(Fork::Izar)) {
        const auto &key = self ? proposer.pq().pq_pubkey : state.builders[index].pq_pubkey;
        ensure(PqCheck{key, message, envelope.pq_signature}.valid(), "invalid backfill XMSS signature");
    } else {
        const auto &key = self ? proposer.pubkey : state.builders[index].pubkey;
        Shared shared;
        ensure(shared.is_signed(key, message, envelope.signature), "invalid backfill BLS signature");
    }
    return BackfillSignature::Verified;
}
} // namespace cl
