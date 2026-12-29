// SPDX-License-Identifier: GPL-3.0-only
// Based on ethereum/consensus-specs and eth-cl-rattle crates/light.
#pragma once
#include "light.hpp"
#include <map>
#include <memory>

namespace cl {
template <class T> using Forked = std::pair<Fork, T>;
// Produce light client responses from already verified blocks. Each tip
// has its own best update until fork choice selects a canonical head.
class LightCollector {
    using Best = std::shared_ptr<const Forked<LightClientUpdate>>;
    struct Entry {
        Fork fork;
        Root root;
        u64 slot;
        usize parent = SIZE_MAX, signature = SIZE_MAX;
        LightClientHeader header;
        SyncAggregate aggregate;
        SyncCommittee current, next;
        MerkleBranch current_path, next_path, finality_path;
        Checkpoint finalized;
        Best best;
        Entry(const Spec &, const BeaconBlock &, const BeaconState &);
        Forked<LightClientBootstrap> bootstrap() const;
    };
    Spec network;
    std::vector<Entry> entries;
    std::map<Root, usize> index;
    usize head = 0;
    Checkpoint finalized_;
    std::map<Root, Forked<LightClientBootstrap>> bootstraps_;
    std::map<u64, Best> best_;
    u64 period(u64 slot) const;
    Forked<LightClientUpdate> update(const Entry &, const Entry &) const;
    void prune(usize);

  public:
    LightCollector(const Spec &, const BeaconBlock &, const BeaconState &);
    void block(const BeaconBlock &, const BeaconState &);
    void select(const Root &);
    // Keep the authenticated committee of a selected block before a later
    // finality advance prunes the entry from the working set.
    Forked<LightClientBootstrap> indexed_bootstrap(const Root &root) const {
        const auto it = index.find(root);
        ensure(it != index.end(), "unknown bootstrap block");
        return entries[it->second].bootstrap();
    }
    const auto &bootstraps() const { return bootstraps_; }
    const auto &best() const { return best_; }
    const auto &finalized() const { return finalized_; }
    std::optional<Forked<LightClientFinalityUpdate>> finality() const;
    std::optional<Forked<LightClientOptimisticUpdate>> optimistic() const;
};
} // namespace cl
