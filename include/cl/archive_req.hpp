// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "reqresp.hpp"
#include "transition.hpp"
#include <functional>
#include <map>
#include <optional>

namespace cl {
// A read-only branch selected by the caller. Replay once when opening it,
// then authenticate each requested file against the checked byte digest.
class ArchiveResponder {
  public:
    struct RewardRecord {
        std::optional<BlockRewards> amounts; // Phase 0 has no per-block breakdown.
        bool execution_optimistic = false;
    };

  private:
    struct File {
        fs::path path;
        Root digest{};
        Buffer load(u64 limit) const;
    };
    struct Entry {
        File block, envelope;
        RewardRecord rewards;
        bool included = false;
    };
    Spec network;
    Root genesis;
    u64 anchor, clock_slot{};
    wire::Status advertised;
    std::map<u64, Root> finalized;
    std::map<u64, Entry> slots;
    std::map<Root, u64> roots;

  public:
    // Consume the verified block and its immediate post-state synchronously.
    // These views expire on return. Publish results only after the entire
    // constructor succeeds, including terminal head verification.
    using Replay = std::function<void(const Spec &, const BeaconState &, const Root &, View)>;
    // The optional negotiation clock defaults to the verified head slot.
    // Advancing it changes the fork digest, request bounds and retention,
    // while the advertised head and finality still come from verified replay.
    ArchiveResponder(Spec, BeaconState, const Root &trusted_state, const Root &selected_head,
                     std::span<const fs::path> ranges, const Replay &replay = {},
                     std::optional<u64> current_slot = {});
    const Spec &network_spec() const { return network; }
    // The selected canonical branch can skip slots. A parent lookup asks
    // for the first actual child, including the child of the unsigned anchor.
    std::optional<u64> block_slot(const Root &root, bool child = false) const {
        const auto it = roots.find(root);
        if (it == roots.end())
            return {};
        if (!child)
            return it->second;
        const auto next = slots.upper_bound(it->second);
        if (next == slots.end())
            return {};
        return next->first;
    }
    // Never expose manifest paths to readers. Authenticate every read against
    // the digest recorded during replay, including after a file is replaced.
    std::optional<Buffer> block_at(u64 slot) const {
        const auto it = slots.find(slot);
        if (it == slots.end() || it->second.block.path.empty())
            return {};
        return it->second.block.load(network.max_payload_size);
    }
    // Reward components come from the verified transition, never from a
    // standalone signed block. Recheck its file even when serving cached data.
    const RewardRecord *block_rewards_at(u64 slot) const {
        const auto it = slots.find(slot);
        if (it == slots.end() || it->second.block.path.empty())
            return nullptr;
        it->second.block.load(network.max_payload_size);
        return &it->second.rewards;
    }
    // Same lookup policy as PayloadsByRoot. A verified envelope can be
    // available before a child determines whether the payload was included.
    std::optional<Buffer> envelope_at(u64 slot) const {
        const auto it = slots.find(slot);
        if (it == slots.end() || it->second.envelope.path.empty())
            return {};
        return it->second.envelope.load(network.max_payload_size);
    }
    // Gloas column range walks follow the selected execution branch. A
    // terminal bid needs a checked envelope until the child is known.
    bool columns_in_range(u64 slot) const {
        const auto it = slots.find(slot);
        return it != slots.end() && (it->second.included || (slot == advertised.head_slot &&
                                                             !it->second.envelope.path.empty()));
    }
    // A complete negotiated request. The callback consumes one complete
    // response chunk synchronously. Abort the stream on any exception.
    void respond(rpc::Protocol, View, const std::function<void(View)> &send) const;
};
} // namespace cl
