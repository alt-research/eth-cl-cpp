// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "kzg.hpp"

namespace cl {
// Encoded size of one Gloas+ sidecar for a verified bid, excluding any
// outer list offset, RPC status, context or framing.
usize column_sidecar_width(const Spec &, const Root &, u64 slot, std::span<const Pubkey>);
// Verify a Beacon API debug SSZ list against one authenticated block. Supply
// the signed Fulu header and body commitments, or a Gloas+ bid's commitments
// and no header. Every requested index must occur exactly once. This verifies
// only the selected cells. The caller verifies the block signature first.
Seq<DataColumnSidecar, Shape::Columns>
verify_column_subset(const Spec &, const Root &verified_block_root, u64 slot,
                     std::span<const Pubkey> commitments, std::span<const u64> requested,
                     View response_ssz, const Kzg &, const SignedBeaconBlockHeader *fulu = nullptr);
// An RPC stream already supplies individually decoded chunks.
void verify_column_subset(const Spec &, const Root &verified_block_root, u64 slot,
                          std::span<const Pubkey> commitments, std::span<const u64> requested,
                          std::span<const DataColumnSidecar> columns, const Kzg &,
                          const SignedBeaconBlockHeader *fulu = nullptr);
} // namespace cl
