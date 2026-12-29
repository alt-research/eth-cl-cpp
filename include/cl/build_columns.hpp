// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "kzg.hpp"

namespace cl {
struct BuiltPayload;

// Shared block association, fork and dimensions checks before column work.
// The caller provides an independently verified block message root.
void check_column_block(const Spec &, const BeaconBlock &, const Root &block_root, usize blobs);

// Supply the checked BeaconBlock message and its independently verified root.
// These builders bind data to that block. They do not verify a block signature,
// run an execution engine, select a head or publish to peers.
std::vector<DataColumnSidecar> build_columns(const Spec &, const BeaconBlock &, const Root &block_root,
                                             const BuiltPayload &, const Kzg &);

// Spec get_data_column_sidecars_from_block for already available blob rows.
// Validates the ordered commitments and every column proof before returning.
std::vector<DataColumnSidecar> columns_from_cells(const Spec &, const BeaconBlock &,
                                                  const Root &block_root,
                                                  std::span<const Kzg::Extension>, const Kzg &);
} // namespace cl
