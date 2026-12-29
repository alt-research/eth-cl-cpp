// SPDX-License-Identifier: GPL-3.0-only
#include "cl/backfill_sync.hpp"

namespace cl {
namespace {
constexpr usize max_bytes = 64u << 20;

Spec registry(const Spec &network, const BeaconState &state, const Root &trusted_state) {
    ensure(network.checks_signatures && network.slots_per_epoch && network.slots_per_historical_root,
           "invalid backfill network");
    auto s = network.at(network.fork_at(state.slot / network.slots_per_epoch));
    ensure(s.has(Fork::Gloas) && state.fork.current_version == s.version(s.fork) &&
               state.fork.epoch == s.start_of(s.fork),
           "wrong backfill fork context");
    ensure(!state.validators.empty() && state.genesis_validators_root != Root{},
           "invalid backfill validator registry");
    check_state(s, state);
    ensure(hash_tree_root(s, state) == trusted_state, "registry state root mismatch");
    return s;
}

void check_child(const Spec &s, const BeaconState &state, const Root &trusted_state, u64 slot,
                 const Root &trusted_child) {
    ensure(slot <= state.slot, "child is newer than registry");
    ensure(slot && s.fork_at(slot / s.slots_per_epoch) >= Fork::Gloas,
           "expected a Gloas or later block");
    const auto history = s.slots_per_historical_root;
    if (slot == state.slot)
        ensure(latest_root(s, state, trusted_state) == trusted_child, "wrong registry head");
    else if (state.slot - slot <= history)
        ensure(state.block_roots.at(slot % history) == trusted_child, "wrong historical child");
    ensure(trusted_child != Root{}, "missing trusted child root");
}

struct Entry {
    Root root;
    BeaconBlock block;
    bool pending = false;
};
} // namespace

void check_backfill_anchor(const Spec &network, const BeaconState &state, const Root &trusted_state,
                           u64 child_slot, const Root &trusted_child) {
    const auto s = registry(network, state, trusted_state);
    check_child(s, state, trusted_state, child_slot, trusted_child);
}

void check_skipped_bid(const Spec &network, const BeaconBlock &parent, const BeaconBlock &child,
                       const Root &trusted_child) {
    ensure(network.checks_signatures && network.slots_per_epoch, "invalid backfill network");
    const auto s = network.at(network.fork_at(parent.slot / network.slots_per_epoch));
    const auto next_spec = network.at(network.fork_at(child.slot / network.slots_per_epoch));
    ensure(s.has(Fork::Gloas) && next_spec.has(Fork::Gloas), "expected a Gloas or later block");
    ensure(parent.slot && parent.slot < child.slot && trusted_child != Root{} &&
               hash_tree_root(next_spec, child) == trusted_child &&
               hash_tree_root(s, parent) == child.parent_root,
           "invalid skipped block link");
    const auto &bid = parent.body.signed_execution_payload_bid.message;
    const auto &next = child.body.signed_execution_payload_bid.message;
    ensure(next.slot == child.slot && next.parent_block_root == child.parent_root &&
               bid.slot == parent.slot && bid.parent_block_root == parent.parent_root &&
               next.parent_block_hash != bid.block_hash &&
               next.parent_block_hash == bid.parent_block_hash,
           "not a skipped bid");
}

BackfillResult sync_backfill(const Spec &spec, const BeaconState &state, const Root &trusted_state,
                             const Root &trusted_child, u64 parent_count,
                             const RangeExchange &exchange) {
    using enum rpc::Protocol;
    ensure(exchange && parent_count && parent_count <= 127 && trusted_child != Root{},
           "invalid backfill target");
    ensure(spec.max_request_blocks_deneb && spec.max_request_payloads && spec.max_payload_size &&
               spec.max_payload_size <= max_bytes,
           "invalid backfill bounds");
    const auto network = registry(spec, state, trusted_state);
    BackfillResult result;
    usize remaining = max_bytes;
    auto request = [&](rpc::Request query, auto receive) {
        auto bytes = query.write(network);
        rpc::Response response(network, state.genesis_validators_root, query);
        ++result.requests;
        exchange(query.method, bytes, [&](View packet) {
            const auto limit = network.max_payload_size;
            ensure(packet.size() <= limit + limit / 6 + 64, "oversize backfill response frame");
            auto reply = response.read(packet, {.remaining = &remaining});
            ensure(packet.empty(), "trailing backfill response bytes");
            if (auto error = std::get_if<rpc::Error>(&reply))
                throw Invalid("backfill peer returned error " + std::to_string(error->code));
            receive(reply);
        });
        response.finish();
    };

    // The codec checks the requested first root and all links within a
    // stream. Resume short replies at the last parent, checking descending
    // slots across stream boundaries too. Missed slots consume no count.
    std::vector<Entry> branch;
    branch.reserve(parent_count + 1);
    Root next = trusted_child;
    while (branch.size() < parent_count + 1) {
        const auto before = branch.size();
        const auto count = std::min<u64>(network.max_request_blocks_deneb, parent_count + 1 - before);
        request({BlocksByHead, rpc::Head{next, count}}, [&](rpc::Chunk &reply) {
            auto &signed_block = std::get<SignedBeaconBlock>(reply);
            auto &block = signed_block.message;
            if (branch.empty())
                check_child(network, state, trusted_state, block.slot, trusted_child);
            else
                ensure(block.slot && block.slot < branch.back().block.slot, "invalid backfill slots");
            ensure(block.proposer_index < state.validators.size(), "invalid backfill proposer");
            ensure(network.fork_at(block.slot / network.slots_per_epoch) >= Fork::Gloas,
                   "expected a Gloas or later block");
            branch.push_back({next, std::move(block)});
            next = branch.back().block.parent_root;
        });
        ensure(branch.size() > before, "required backfill block unavailable");
    }

    // A parent bid is full only when the child selects its execution hash.
    // A skipped bid must instead carry forward the preceding execution hash.
    for (usize i = 1; i < branch.size(); ++i) {
        auto &parent = branch[i];
        const auto &child = branch[i - 1];
        const auto &bid = parent.block.body.signed_execution_payload_bid.message;
        const auto &selected = child.block.body.signed_execution_payload_bid.message;
        if (selected.parent_block_hash == bid.block_hash)
            parent.pending = true;
        else {
            check_skipped_bid(network, parent.block, child.block, child.root);
            ++result.skipped;
        }
    }

    // By-root responses may be reordered. Only query unresolved selected
    // roots, requiring progress on every stream before opening another.
    for (;;) {
        rpc::Roots missing;
        for (const auto &entry : branch) {
            if (entry.pending)
                missing.push_back(entry.root);
            if (missing.size() == network.max_request_payloads)
                break;
        }
        if (missing.empty())
            break;
        const auto before = result.verified + result.unavailable;
        request({PayloadsByRoot, std::move(missing)}, [&](rpc::Chunk &reply) {
            const auto &envelope = std::get<SignedExecutionPayloadEnvelope>(reply);
            const auto &e = envelope.message;
            auto parent = std::ranges::find(branch, e.beacon_block_root, &Entry::root);
            ensure(parent != branch.end() && parent->pending, "unexpected backfill envelope");
            const auto &child = *(parent - 1);
            auto status = verify_backfilled_envelope(network, state, parent->block, child.block,
                                                     child.root, envelope);
            if (status == BackfillSignature::Verified)
                ++result.verified;
            else
                ++result.unavailable;
            parent->pending = false;
        });
        ensure(result.verified + result.unavailable > before, "required backfill envelope unavailable");
    }
    result.oldest_slot = branch.back().block.slot;
    result.oldest_root = branch.back().root;
    return result;
}
} // namespace cl
