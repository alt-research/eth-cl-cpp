// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "kzg.hpp"

namespace cl {
struct RecoveredColumns {
    std::vector<Buffer> blobs;
    std::vector<DataColumnSidecar> columns;
    usize distinct = 0;
};

// The block and its independently verified root must come from a successful
// signed transition. The supplied full sidecars may arrive in arbitrary order.
RecoveredColumns recover_columns(const Spec &, const BeaconBlock &, const Root &verified_block_root,
                                 std::span<const DataColumnSidecar>, const Kzg &);
// Fulu requires the complete checked block, including the proposer signature,
// so each supplied header can be compared with the signed transition.
RecoveredColumns recover_fulu_columns(const Spec &, const SignedBeaconBlock &,
                                      const Root &verified_block_root,
                                      std::span<const DataColumnSidecar>, const Kzg &);
} // namespace cl
