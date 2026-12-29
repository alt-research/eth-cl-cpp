// SPDX-License-Identifier: GPL-3.0-only
// Based on ethereum/consensus-specs and eth-cl-rattle crates/light.
#include "cl/collection.hpp"
namespace cl {
namespace {
LightClientHeader make_header(const Spec &s, const BeaconBlock &b) {
    auto header = zero<LightClientHeader>(s);
    header.beacon = {b.slot, b.proposer_index, b.parent_root, b.state_root, hash_tree_root(s, b.body)};
    if (s.has(Fork::Capella)) {
        auto proof = execution_proof(s, b.body);
        if (s.has(Fork::Gloas))
            header.execution_block_hash = proof.leaf;
        else
            header.execution = execution_header(s, b.body.execution_payload);
        header.execution_branch = std::move(proof.branch);
    }
    return header;
}
LightClientHeader convert(const Spec &s, Fork from, const LightClientHeader &h) {
    if (from == s.fork)
        return h;
    auto out = zero<LightClientHeader>(s);
    out.beacon = h.beacon;
    if (from < Fork::Capella)
        return out;
    if (from >= Fork::Gloas || !s.has(Fork::Gloas))
        return h;
    // Gloas carries a proof to the hash instead of the whole EL header.
    auto proof = block_hash_proof(s.at(from), h.execution);
    out.execution_block_hash = proof.leaf;
    extend(proof.branch, h.execution_branch.items());
    ensure(proof.branch.size() <= out.execution_branch.size(), "execution branch too long");
    proof.branch.insert(proof.branch.begin(), out.execution_branch.size() - proof.branch.size(), Root{});
    out.execution_branch = std::move(proof.branch);
    return out;
}
} // namespace
LightCollector::Entry::Entry(const Spec &s, const BeaconBlock &b, const BeaconState &st)
    : fork(s.fork), slot(b.slot), header(make_header(s, b)), aggregate(b.body.sync_aggregate),
      current(st.current_sync_committee), next(st.next_sync_committee),
      current_path(state_proof(s, st, 22).branch), next_path(state_proof(s, st, 23).branch),
      finality_path(state_proof(s, st, 20).branch), finalized(st.finalized_checkpoint) {
    ensure(st.slot == slot && b.state_root == hash_tree_root(s, st), "invalid collector post-state");
    root = hash_tree_root(s, header.beacon);
}
Forked<LightClientBootstrap> LightCollector::Entry::bootstrap() const {
    return {fork, {header, current, current_path}};
}
LightCollector::LightCollector(const Spec &s, const BeaconBlock &b, const BeaconState &st)
    : network(s), finalized_(st.finalized_checkpoint) {
    ensure(s.has(Fork::Altair) && !s.has(Fork::Izar), "no sync committees at fork");
    auto &entry = entries.emplace_back(s, b, st);
    index.emplace(entry.root, 0);
    bootstraps_.emplace(entry.root, entry.bootstrap());
}
u64 LightCollector::period(u64 slot) const {
    return slot / network.slots_per_epoch / network.epochs_per_sync_committee_period;
}
Forked<LightClientUpdate> LightCollector::update(const Entry &sig, const Entry &a) const {
    auto s = network.at(a.fork);
    auto u = zero<LightClientUpdate>(s);
    u.attested_header = a.header;
    if (period(sig.slot) == period(a.slot)) {
        u.next_sync_committee = a.next;
        u.next_sync_committee_branch = a.next_path;
    }
    auto r = a.finalized.root;
    if (r == Root{})
        u.finality_branch = a.finality_path;
    else if (auto it = index.find(r); it != index.end()) {
        auto &e = entries[it->second];
        u.finalized_header = convert(s, e.fork, e.header);
        u.finality_branch = a.finality_path;
    } else if (auto it = bootstraps_.find(r); it != bootstraps_.end()) {
        u.finalized_header = convert(s, it->second.first, it->second.second.header);
        u.finality_branch = a.finality_path;
    }
    u.sync_aggregate = sig.aggregate;
    u.signature_slot = sig.slot;
    return {a.fork, std::move(u)};
}
void LightCollector::block(const BeaconBlock &b, const BeaconState &st) {
    auto fork = network.fork_at(b.slot / network.slots_per_epoch);
    ensure(fork < Fork::Izar, "no sync committees from Izar");
    Entry e(network.at(fork), b, st);
    if (index.contains(e.root))
        return;
    auto it = index.find(b.parent_root);
    ensure(it != index.end(), "unknown light client parent");
    e.parent = it->second;
    auto &p = entries[e.parent];
    ensure(e.slot > p.slot, "non-increasing slot");
    bool signed_parent = e.aggregate.sync_committee_bits.count() > 0;
    e.signature = signed_parent ? entries.size() : p.signature;
    if (period(e.slot) == period(p.slot)) {
        e.best = p.best;
        if (signed_parent) {
            auto candidate = update(e, p);
            if (!e.best || better_update(network, candidate.second, e.best->second))
                e.best = std::make_shared<const Forked<LightClientUpdate>>(std::move(candidate));
        }
    }
    index.emplace(e.root, entries.size());
    entries.push_back(std::move(e));
}
void LightCollector::prune(usize first) {
    std::vector<usize> kept(entries.size(), SIZE_MAX);
    auto moved = [&](usize i) { return i == SIZE_MAX ? i : kept[i]; };
    usize n = 0;
    index.clear();
    for (usize i = first; i < entries.size(); ++i) {
        auto &e = entries[i];
        auto parent = moved(e.parent);
        if (i != first && parent == SIZE_MAX)
            continue;
        kept[i] = n;
        e.parent = parent;
        e.signature = moved(e.signature);
        index.emplace(e.root, n);
        if (n != i)
            entries[n] = std::move(e);
        ++n;
    }
    entries.erase(entries.begin() + n, entries.end());
    head = moved(head);
    ensure(head != SIZE_MAX, "head does not descend from finalized checkpoint");
}
void LightCollector::select(const Root &root) {
    auto it = index.find(root);
    ensure(it != index.end(), "unknown light client head");
    head = it->second;
    auto p = UINT64_MAX;
    for (usize i = head; i != SIZE_MAX; i = entries[i].parent) {
        auto &e = entries[i];
        auto id = period(e.slot);
        if (p == id)
            continue;
        p = id;
        if (e.best)
            best_.insert_or_assign(id, e.best);
        else
            best_.erase(id);
    }
    auto cp = entries[head].finalized;
    if (cp.epoch <= finalized_.epoch)
        return;
    auto pos = index.find(cp.root);
    ensure(pos != index.end(), "missing finalized block");
    auto final = pos->second;
    u64 last = UINT64_MAX;
    for (usize i = final; i != SIZE_MAX; i = entries[i].parent) {
        auto &e = entries[i];
        auto epoch = ceil_div(e.slot, network.slots_per_epoch);
        if (epoch != last && !bootstraps_.contains(e.root))
            bootstraps_.emplace(e.root, e.bootstrap());
        last = epoch;
    }
    finalized_ = cp;
    prune(final);
}
std::optional<Forked<LightClientFinalityUpdate>> LightCollector::finality() const {
    auto i = entries[head].signature;
    if (i == SIZE_MAX || entries[i].parent == SIZE_MAX)
        return {};
    auto [fork, u] = update(entries[i], entries[entries[i].parent]);
    return Forked<LightClientFinalityUpdate>{
        fork,
        {u.attested_header, u.finalized_header, u.finality_branch, u.sync_aggregate, u.signature_slot}};
}
std::optional<Forked<LightClientOptimisticUpdate>> LightCollector::optimistic() const {
    auto u = finality();
    if (!u)
        return {};
    auto &v = u->second;
    return Forked<LightClientOptimisticUpdate>{u->first,
                                               {v.attested_header, v.sync_aggregate, v.signature_slot}};
}
} // namespace cl
