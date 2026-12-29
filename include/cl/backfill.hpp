// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"

namespace cl {
enum class BackfillSignature { Verified, Unavailable };

// The caller authenticates the child root and a registry state on the same
// network at or after block.slot. Both results verify the selected parent
// payload and its execution hash. Unavailable means the state no longer
// identifies the historical signer. Retain the original signature for peers.
// Invalid data throws. This check does not execute transactions.
[[nodiscard]] BackfillSignature
verify_backfilled_envelope(const Spec &network, const BeaconState &state, const BeaconBlock &block,
                           const BeaconBlock &next_block, const Root &trusted_child,
                           const SignedExecutionPayloadEnvelope &envelope);
} // namespace cl
