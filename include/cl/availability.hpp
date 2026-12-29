// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "column_sync.hpp"
#include "get_blobs.hpp"

namespace cl {
struct AvailabilityResult {
    RecoveredColumns recovered;
    BlobMethod method{};
    bool engine_unavailable = false;
    // Count individual verified hits separately from complete columns.
    usize local_cells = 0, local_columns = 0, peer_columns = 0;
    usize requests = 0, rejected = 0, received_bytes = 0;
};

// The caller authenticates the block and independently checks its root. Use
// the Engine session serially. Only successful, complete reconstruction returns.
AvailabilityResult recover_availability(const Spec &, const Root &genesis, const BeaconBlock &,
                                        const Root &verified_block_root, BlobPool &,
                                        std::span<const ColumnPeer>, const Kzg &,
                                        BlobMethod method = BlobMethod::Auto);
} // namespace cl
