// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"
namespace cl {
u64 validator_custody_requirement(const Spec &, std::span<const u64> balances);
// node_id is the SSZ little-endian encoding of the discovery node ID.
std::vector<u64> custody_groups(const Spec &, Root node_id, u64 count);
std::vector<u64> custody_columns(const Spec &, u64 group);
// Inclusion and dimensions are independent of the KZG proof over the data.
bool blob_included(const Spec &, const BlobSidecar &);
bool column_included(const Spec &, const DataColumnSidecar &);
bool column_dimensions(const Spec &, const DataColumnSidecar &, usize commitments);
// SSZ size including the signed Fulu header and the commitments branch.
// The sizing overload is also used to budget unverified range replies.
usize fulu_column_sidecar_width(const Spec &, u64 slot, usize commitments);
usize fulu_column_sidecar_width(const Spec &, const Root &, u64 slot, usize commitments);
} // namespace cl
