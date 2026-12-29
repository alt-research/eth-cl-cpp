// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "kzg.hpp"

namespace cl {
// Encoded size of one Gloas+ sidecar for a verified bid, excluding any
// outer list offset, RPC status, context or framing.
usize column_sidecar_width(const Spec &, const Root &, u64 slot, std::span<const Pubkey>);
// Verify a Beacon API debug SSZ list against one authenticated Gloas+ block.
// The caller supplies the signed bid's commitments in order. Every requested
// index must be returned exactly once. This verifies only the selected cells.
Seq<DataColumnSidecar, Shape::Columns> verify_column_subset(const Spec &,
                                                            const Root &verified_block_root, u64 slot,
                                                            std::span<const Pubkey> commitments,
                                                            std::span<const u64> requested,
                                                            View response_ssz, const Kzg &);
// An RPC stream already supplies individually decoded chunks.
void verify_column_subset(const Spec &, const Root &verified_block_root, u64 slot,
                          std::span<const Pubkey> commitments, std::span<const u64> requested,
                          std::span<const DataColumnSidecar> columns, const Kzg &);
} // namespace cl
