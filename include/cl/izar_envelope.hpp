// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "transition.hpp"

namespace cl {
struct IzarEnvelope {
    ExecutionPayloadEnvelope message;
    Root signing_root;
    PqPubkey proposer_key;
};

// Recover an unsigned SELF_BUILD envelope only for a verified, matching
// signed beacon block. Supply the trusted parent post-state and an already
// execution-validated local payload request with verified blob commitments.
// An optional captured envelope must match and have a valid signature.
IzarEnvelope assemble_izar_envelope(const Spec &, BeaconState parent_state,
                                    const Root &trusted_state_root, const SignedBeaconBlock &,
                                    const NewPayloadRequest &,
                                    const SignedExecutionPayloadEnvelope *captured = nullptr);
} // namespace cl
