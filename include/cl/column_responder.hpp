// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "kzg.hpp"
#include "reqresp.hpp"
#include <functional>
#include <map>
#include <mutex>

namespace cl {
// Bounded, append-only custody for a single verified Gloas-or-later branch.
// Callers select and verify the signed block and root before admitting columns.
class ColumnResponder {
    struct Entry {
        Root root;
        std::map<u64, Buffer> columns;
    };
    Spec network;
    Root genesis;
    usize column_limit, byte_limit, block_limit;
    mutable std::mutex mutex;
    std::map<u64, Entry> slots;
    std::map<Root, u64> roots;
    usize stored = 0, used = 0;

    void admit(const Spec &, u64 slot, const Root &parent, const Root &root,
               std::span<const Pubkey> commitments, std::span<const DataColumnSidecar>, const Kzg &);

  public:
    ColumnResponder(Spec network, const Root &genesis, usize max_columns = 1024,
                    usize max_bytes = 64u << 20, usize max_blocks = 1024);
    // New blocks must extend the last admitted root. Empty additions preserve
    // ancestry. Existing blocks may gain more columns. Each batch is atomic.
    void add(const BeaconBlock &, const Root &verified_block_root, std::span<const DataColumnSidecar>,
             const Kzg &);
    // A trusted post-block state or the immediate result of a verified
    // transition authenticates the bid even when its envelope is pending.
    void add(const BeaconState &, const Root &verified_block_root, std::span<const DataColumnSidecar>,
             const Kzg &);
    // The send callback consumes each complete response frame synchronously.
    // An archive can further restrict by-range replies to included payloads.
    // By-root lookups are independent of the current execution branch.
    void respond(rpc::Protocol, View, const std::function<void(View)> &send,
                 const std::function<bool(u64)> &in_range = {}) const;
    usize size() const;
    usize bytes() const;
};
} // namespace cl
