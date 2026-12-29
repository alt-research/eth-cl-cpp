// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "node.hpp"
#include "reqresp.hpp"

namespace cl {
// One negotiated request and zero or more complete response chunks. The
// exchange returns on clean EOF and propagates all I/O and callback errors.
using RangeExchange = std::function<void(rpc::Protocol, View, const std::function<void(View)> &receive)>;
struct RangeTarget {
    u64 slot;
    Root block, state;
};
struct RangeSyncOptions {
    fs::path output, archive_dir;
    u64 max_gap = 8192, slots_per_request = 16;
    usize max_buffered_bytes = 64u << 20;
    Execution execute;
    NotifyForkchoice notify;
    // Require the remote tip to equal the trusted target before downloading.
    bool check_status = false;
    // Resolve the selected ancestry first via descending BlocksByHead responses.
    bool by_head = false;
    fs::path post_block_state;
};
struct RangeSyncResult {
    BeaconState state;
    usize blocks, envelopes, requests, peak_buffered_bytes;
};
// Replay a branch into a private state. Publish only after checking the
// requested slot and both independently supplied target roots.
RangeSyncResult sync_range(const Spec &, BeaconState, const Root &trusted_state, RangeTarget,
                           const RangeExchange &, const RangeSyncOptions & = {});
} // namespace cl
