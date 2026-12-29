// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "archive_req.hpp"
#include "collection.hpp"

namespace cl {
// Only open() can construct a responder. Both interfaces use the same
// verified archive branch and the same immutable light-client objects.
class LightResponder {
    Spec network;
    Root genesis;
    std::map<Root, Forked<LightClientBootstrap>> bootstraps;
    std::map<u64, std::shared_ptr<const Forked<LightClientUpdate>>> best;
    std::optional<Forked<LightClientFinalityUpdate>> latest_finality;
    std::optional<Forked<LightClientOptimisticUpdate>> latest_optimistic;
    LightResponder(const Spec &spec, const Root &validators) : network(spec), genesis(validators) {}

  public:
    static std::pair<ArchiveResponder, LightResponder> open(Spec, BeaconState, const Root &trusted_state,
                                                            const Root &selected_head,
                                                            std::span<const fs::path> ranges,
                                                            const ArchiveResponder::Replay &observe = {},
                                                            std::optional<u64> current_slot = {});
    bool available() const { return !bootstraps.empty(); }
    // Borrowed pointers remain valid for the lifetime of this responder.
    const Forked<LightClientBootstrap> *bootstrap(const Root &) const;
    std::vector<const Forked<LightClientUpdate> *> updates(u64 start, u64 count) const;
    const auto &finality() const { return latest_finality; }
    const auto &optimistic() const { return latest_optimistic; }
    // One complete request. The receiver consumes each framed chunk
    // synchronously. Abort the stream on any exception.
    void respond(rpc::Protocol, View, const std::function<void(View)> &send) const;
};
} // namespace cl
