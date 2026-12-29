// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "reqresp.hpp"
#include <functional>
#include <map>

namespace cl {
// A read-only branch selected by the caller. Replay once when opening it,
// then authenticate each requested file against the checked byte digest.
class ArchiveResponder {
    struct File {
        fs::path path;
        Root digest{};
        Buffer load(u64 limit) const;
    };
    struct Entry {
        File block, envelope;
        bool included = false;
    };
    Spec network;
    Root genesis;
    u64 anchor;
    std::map<u64, Entry> slots;
    std::map<Root, u64> roots;

  public:
    ArchiveResponder(Spec, BeaconState, const Root &trusted_state, const Root &selected_head,
                     std::span<const fs::path> ranges);
    // A complete negotiated request. The callback consumes one complete
    // response chunk synchronously. Abort the stream on any exception.
    void respond(rpc::Protocol, View, const std::function<void(View)> &send) const;
};
} // namespace cl
