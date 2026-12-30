// SPDX-License-Identifier: GPL-3.0-only
// Fulu DataColumnSidecarsByRange/ByRoot and Gloas block-bound sidecars.
#include "cl/column_responder.hpp"
#include "cl/build_columns.hpp"

namespace cl {
ColumnResponder::ColumnResponder(Spec spec, const Root &genesis_root, usize max_columns, usize max_bytes,
                                 usize max_blocks)
    : network(std::move(spec)), genesis(genesis_root), column_limit(max_columns), byte_limit(max_bytes),
      block_limit(max_blocks) {
    ensure(network.checks_signatures && network.slots_per_epoch && network.number_of_columns == 128 &&
               network.max_request_blocks_deneb && network.max_payload_size &&
               network.epochs_per_sync_committee_period,
           "invalid column responder network");
    ensure(column_limit && byte_limit && block_limit, "invalid column responder limits");
}

usize ColumnResponder::size() const {
    std::lock_guard lock(mutex);
    return stored;
}

usize ColumnResponder::bytes() const {
    std::lock_guard lock(mutex);
    return used;
}

void ColumnResponder::add(const BeaconBlock &block, const Root &root,
                          std::span<const DataColumnSidecar> supplied, const Kzg &kzg) {
    const auto epoch = block.slot / network.slots_per_epoch;
    ensure(epoch < network.unsupported_epoch, "unsupported column fork");
    const auto s = network.at(network.fork_at(epoch));
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    check_column_block(s, block, root, keys.size());
    admit(s, block.slot, block.parent_root, root, keys, supplied, kzg);
}

void ColumnResponder::add_fulu(const SignedBeaconBlock &signed_block, const Root &root,
                               std::span<const DataColumnSidecar> supplied, const Kzg &kzg) {
    const auto &block = signed_block.message;
    const auto epoch = block.slot / network.slots_per_epoch;
    ensure(block.slot && root != Root{} && epoch < network.unsupported_epoch &&
               network.fork_at(epoch) == Fork::Fulu,
           "expected a checked Fulu block");
    const auto s = network.at(Fork::Fulu);
    const auto &keys = block.body.blob_kzg_commitments.items();
    if (!keys.empty())
        fulu_column_sidecar_width(s, root, block.slot, keys.size());
    const SignedBeaconBlockHeader header{{block.slot, block.proposer_index, block.parent_root,
                                          block.state_root, hash_tree_root(s, block.body)},
                                         signed_block.signature};
    ensure(hash_tree_root(s, header.message) == root, "wrong Fulu column block root");
    admit(s, block.slot, block.parent_root, root, keys, supplied, kzg, &header);
}

void ColumnResponder::add(const BeaconState &state, const Root &root,
                          std::span<const DataColumnSidecar> supplied, const Kzg &kzg) {
    const auto epoch = state.slot / network.slots_per_epoch;
    ensure(epoch < network.unsupported_epoch, "unsupported column fork");
    const auto s = network.at(network.fork_at(epoch));
    const auto &header = state.latest_block_header;
    const auto &bid = state.latest_execution_payload_bid;
    ensure(s.has(Fork::Gloas) && state.genesis_validators_root == genesis &&
               state.fork.current_version == s.version(s.fork) && root != Root{} && state.slot &&
               header.slot == state.slot && header.state_root == Root{} && bid.slot == state.slot &&
               bid.parent_block_root == header.parent_root &&
               bid.parent_block_hash == state.latest_block_hash &&
               bid.block_hash != bid.parent_block_hash,
           "expected a verified Gloas or later column post-state");
    ensure(s.cells_per_ext_blob == 128 && s.field_elements_per_blob == 4096 &&
               s.field_elements_per_ext_blob == 8192 && s.field_elements_per_cell == 64,
           "unsupported KZG column dimensions");
    const auto &keys = bid.blob_kzg_commitments.items();
    ensure(keys.size() <= s.max_blob_commitments_per_block && keys.size() <= s.max_blobs(epoch),
           "wrong column blob count");
    admit(s, state.slot, header.parent_root, root, keys, supplied, kzg);
}

void ColumnResponder::admit(const Spec &s, u64 block_slot, const Root &parent, const Root &root,
                            std::span<const Pubkey> keys, std::span<const DataColumnSidecar> supplied,
                            const Kzg &kzg, const SignedBeaconBlockHeader *fulu) {
    std::map<u64, Buffer> staged;
    usize amount = 0;
    std::vector<const DataColumnSidecar *> distinct;
    for (const auto &column : supplied) {
        if (fulu) {
            ensure(column.signed_block_header == *fulu && !column.slot &&
                       column.beacon_block_root == Root{},
                   "wrong signed Fulu column header");
            ensure(std::ranges::equal(column.kzg_commitments.items(), keys),
                   "wrong Fulu column commitments");
            ensure(column_included(s, column), "invalid Fulu commitments branch");
        } else {
            ensure(column.slot == block_slot && column.beacon_block_root == root,
                   "column belongs to another block");
            ensure(column.kzg_commitments.empty() &&
                       column.signed_block_header == SignedBeaconBlockHeader{} &&
                       column.kzg_commitments_inclusion_proof.empty(),
                   "unexpected legacy column fields");
        }
        ensure(column_dimensions(s, column, keys.size()), "wrong responder column dimensions");
        auto raw = encode(s, column);
        ensure(raw.size() <= s.max_payload_size, "column exceeds network payload limit");
        if (auto found = staged.find(column.index); found != staged.end()) {
            ensure(found->second == raw, "conflicting duplicate column");
            continue;
        }
        ensure(staged.size() < column_limit && raw.size() <= byte_limit - amount,
               "column responder capacity exceeded");
        amount += raw.size();
        staged.emplace(column.index, std::move(raw));
        distinct.push_back(&column);
    }
    // Keep expensive verification outside the lock. The stored SSZ is owned
    // by this batch and becomes visible only once every proof has passed.
    parallel_for(distinct.size(), [&](usize lo, usize hi) {
        if (lo == hi)
            return;
        if (distinct.size() == supplied.size()) {
            ensure(kzg.columns(s, supplied.subspan(lo, hi - lo), keys),
                   "invalid responder column proof");
        } else {
            for (usize i = lo; i < hi; ++i)
                ensure(kzg.column(s, *distinct[i], keys), "invalid responder column proof");
        }
    });

    std::lock_guard lock(mutex);
    auto slot = slots.find(block_slot);
    if (slot == slots.end()) {
        ensure(slots.size() < block_limit, "column block limit exceeded");
        ensure(slots.empty() ||
                   (block_slot > slots.rbegin()->first && parent == slots.rbegin()->second.root),
               "column block does not extend selected branch");
        ensure(!roots.contains(root), "repeated column block root");
    } else {
        ensure(slot->second.root == root, "conflicting column block at slot");
        for (auto it = staged.begin(); it != staged.end();) {
            auto found = slot->second.columns.find(it->first);
            if (found == slot->second.columns.end()) {
                ++it;
                continue;
            }
            ensure(found->second == it->second, "conflicting stored column");
            amount -= it->second.size();
            it = staged.erase(it);
        }
    }
    ensure(staged.size() <= column_limit - stored && amount <= byte_limit - used,
           "column responder capacity exceeded");
    if (slot == slots.end()) {
        auto inserted = roots.emplace(root, block_slot).first;
        try {
            slot = slots.emplace(block_slot, Entry{root, {}}).first;
        } catch (...) {
            roots.erase(inserted);
            throw;
        }
    }
    const auto added = staged.size();
    slot->second.columns.merge(staged);
    used += amount;
    stored += added;
}

void ColumnResponder::respond(rpc::Protocol method, View request, const std::function<void(View)> &send,
                              const std::function<bool(u64)> &in_range) const {
    using enum rpc::Protocol;
    ensure(method == ColumnsByRange || method == ColumnsByRoot, "unsupported column protocol");
    auto query = rpc::Request::read(network, method, request);
    rpc::Response response(network, genesis, query);
    // Stored buffers never move or change. Snapshot only the requested
    // pointers, then allow application callbacks to run without a lock.
    std::vector<std::pair<u64, const Buffer *>> selected;
    {
        std::lock_guard lock(mutex);
        auto select = [&](u64 slot, const Entry &entry, u64 index) {
            auto found = entry.columns.find(index);
            if (found != entry.columns.end())
                selected.emplace_back(slot, &found->second);
        };
        if (method == ColumnsByRoot) {
            std::set<std::pair<Root, u64>> seen;
            for (const auto &id : std::get<rpc::Columns>(query.params)) {
                auto it = roots.find(id.block_root);
                if (it == roots.end())
                    continue;
                const auto &entry = slots.at(it->second);
                for (auto index : id.columns)
                    if (seen.emplace(id.block_root, index).second)
                        select(it->second, entry, index);
            }
        } else {
            const auto &range = std::get<rpc::ColumnRange>(query.params);
            std::set<u64> wanted(range.columns.begin(), range.columns.end());
            auto [start, count] = range.slots;
            for (auto it = slots.lower_bound(start); it != slots.end() && it->first - start < count;
                 ++it)
                for (auto index : wanted)
                    select(it->first, it->second, index);
        }
    }
    // Evaluate caller policy outside the lock once per distinct range slot.
    std::optional<u64> last;
    bool visible = true;
    for (auto [slot, raw] : selected) {
        if (method == ColumnsByRange && in_range && last != slot) {
            last = slot;
            visible = in_range(slot);
        }
        if (!visible)
            continue;
        const auto s = network.at(network.fork_at(slot / network.slots_per_epoch));
        send(response.write(decode<DataColumnSidecar>(s, *raw)));
    }
    response.finish();
}
} // namespace cl
