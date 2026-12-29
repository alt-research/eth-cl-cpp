// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "range_sync.hpp"
#include "recover_columns.hpp"

namespace cl {
// A transport supplies complete response chunks for a single negotiated stream.
// Each peer advertises the indices that it might serve, in preference order.
struct ColumnPeer {
    std::vector<u64> indices;
    RangeExchange exchange;
};
// Fetch one peer's subset. Return only after clean EOF and verification of all
// responses. Count bytes from rejected responses too. Indices must be distinct.
std::vector<DataColumnSidecar> fetch_columns(const Spec &, const Root &genesis, const BeaconBlock &,
                                             const Root &verified_block_root, const ColumnPeer &,
                                             const Kzg &, usize &received_bytes);
struct ColumnSyncResult {
    RecoveredColumns recovered;
    usize requests = 0, rejected = 0, received_bytes = 0;
};
// The caller authenticates the signed block and its message root. This function
// restricts each request to that root and uses only checked, complete streams.
ColumnSyncResult sync_columns(const Spec &, const Root &genesis, const BeaconBlock &,
                              const Root &verified_block_root, std::span<const ColumnPeer>, const Kzg &);
} // namespace cl
