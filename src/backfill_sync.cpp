// SPDX-License-Identifier: GPL-3.0-only
#include "cl/backfill_sync.hpp"

namespace cl {
namespace {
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
                             const Root &trusted_child, u64 parent_count, const RangeExchange &exchange,
                             const BackfillOptions &opts) {
    using enum rpc::Protocol;
    ensure(exchange && parent_count && parent_count <= 127 && trusted_child != Root{},
           "invalid backfill target");
    ensure(spec.max_request_blocks_deneb && spec.max_request_payloads && spec.max_payload_size &&
               spec.max_payload_size <= BackfillOptions::byte_limit && opts.max_bytes &&
               opts.max_bytes <= BackfillOptions::byte_limit,
           "invalid backfill bounds");
    ensure(opts.head_peers.size() <= RangeSyncOptions::max_head_peers, "too many head peers");
    ensure(opts.envelope_peers.size() <= RangeSyncOptions::max_envelope_peers,
           "too many envelope peers");
    for (const auto &peer : opts.head_peers)
        ensure(bool(peer), "missing head exchange");
    for (const auto &peer : opts.envelope_peers)
        ensure(bool(peer), "missing envelope exchange");
    const auto network = registry(spec, state, trusted_state);
    BackfillResult result;
    usize remaining = opts.max_bytes;
    auto request = [&](const rpc::Request &query, usize provider, auto commit) {
        ensure(remaining, "backfill byte limit exceeded");
        const bool head = query.method == BlocksByHead;
        const auto &extras = head ? opts.head_peers : opts.envelope_peers;
        const auto &source = provider ? extras.at(provider - 1) : exchange;
        auto &stats = head ? result.heads : result.envelopes;
        auto bytes = query.write(network);
        rpc::Response response(network, state.genesis_validators_root, query);
        std::vector<rpc::Chunk> staged;
        if (!extras.empty())
            staged.reserve(query.limit(network));
        ++result.requests;
        ++stats.requests;
        stats.fallbacks += provider != 0;
        try {
            source(query.method, bytes, [&](View packet) {
                const auto limit = network.max_payload_size;
                ensure(packet.size() <= limit + limit / 6 + 64, "oversize backfill response frame");
                auto reply = response.read(packet, {.remaining = &remaining});
                ensure(packet.empty(), "trailing backfill response bytes");
                if (auto error = std::get_if<rpc::Error>(&reply))
                    throw Invalid("backfill peer returned error " + std::to_string(error->code));
                if (extras.empty())
                    commit(reply);
                else
                    staged.push_back(std::move(reply));
            });
            response.finish();
        } catch (const Invalid &) {
            if (extras.empty())
                throw;
            // A failed attempt keeps no prefix and earns no byte refund.
            ++stats.rejected;
            return;
        }
        // Only complete streams reach application checks when retry is
        // enabled. A known root with a bad bid or signature is fatal.
        for (auto &reply : staged)
            commit(reply);
    };

    // The codec checks the requested first root and all links within a
    // stream. Resume short replies at the last parent, checking descending
    // slots across stream boundaries too. Missed slots consume no count.
    std::vector<Entry> branch;
    branch.reserve(parent_count + 1);
    Root next = trusted_child;
    const auto providers = opts.head_peers.size() + 1;
    usize first = 0;
    auto left = network.max_request_blocks_deneb;
    while (branch.size() < parent_count + 1) {
        const auto before = branch.size();
        const auto count = std::min<u64>(left, parent_count + 1 - before);
        const rpc::Request query{BlocksByHead, rpc::Head{next, count}};
        auto append = [&](rpc::Chunk &reply) {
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
        };
        // A clean prefix changes the missing root. Rotate to the next
        // provider for the remainder of this window, then restart at primary.
        for (usize attempt = 0; attempt < providers; ++attempt) {
            const auto peer = (first + attempt) % providers;
            request(query, peer, append);
            const auto added = branch.size() - before;
            if (!added)
                continue;
            const bool partial = providers > 1 && added < count;
            first = partial ? (peer + 1) % providers : 0;
            left = partial ? count - added : network.max_request_blocks_deneb;
            break;
        }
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

    // Verify selected envelopes immediately after each clean response. A
    // reply can be reordered and the codec already checked root uniqueness.
    auto verify = [&](rpc::Chunk &reply) {
        const auto &envelope = std::get<SignedExecutionPayloadEnvelope>(reply);
        auto parent = std::ranges::find(branch, envelope.message.beacon_block_root, &Entry::root);
        ensure(parent != branch.end() && parent != branch.begin() && parent->pending,
               "unexpected backfill envelope");
        const auto &child = *(parent - 1);
        auto status =
            verify_backfilled_envelope(network, state, parent->block, child.block, child.root, envelope);
        if (status == BackfillSignature::Verified)
            ++result.verified;
        else
            ++result.unavailable;
        parent->pending = false;
    };
    // With fallbacks, keep a fixed batch and send only its unresolved
    // roots to each successive provider. Never ask for a skipped bid.
    for (usize begin = 1; begin < branch.size();) {
        rpc::Roots missing;
        auto end = begin;
        while (end < branch.size() && missing.size() < network.max_request_payloads) {
            const auto &entry = branch[end++];
            if (entry.pending)
                missing.push_back(entry.root);
        }
        if (missing.empty())
            break;
        if (opts.envelope_peers.empty()) {
            // Preserve the original single-peer behavior, including filling
            // the next request up to the limit after a short response.
            const auto before = result.verified + result.unavailable;
            request({PayloadsByRoot, std::move(missing)}, 0, verify);
            ensure(result.verified + result.unavailable > before,
                   "required backfill envelope unavailable");
            continue;
        }
        for (usize peer = 0; !missing.empty(); ++peer) {
            ensure(peer <= opts.envelope_peers.size(), "required backfill envelope unavailable");
            request({PayloadsByRoot, std::move(missing)}, peer, verify);
            missing.clear();
            for (usize i = begin; i < end; ++i)
                if (branch[i].pending)
                    missing.push_back(branch[i].root);
        }
        begin = end;
    }
    ensure(result.verified + result.unavailable + result.skipped == parent_count,
           "incomplete backfill walk");
    result.oldest_slot = branch.back().block.slot;
    result.oldest_root = branch.back().root;
    return result;
}
} // namespace cl
