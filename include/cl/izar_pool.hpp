// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "transition.hpp"

namespace cl {
enum class IzarVoteOrder { InputPriority, Reward };
struct IzarPoolResult {
    Seq<Attestation, Shape::Attestations> attestations;
    usize signatures = 0, orbit_signatures = 0, invalid = 0, duplicates = 0;
    usize no_new_flags = 0, over_budget = 0;
};

// Supply the pre-block state advanced to the proposal slot and any already
// validated slashings. Every candidate signature is verified against this state.
// Invalid votes are discarded, as in Izar validator.md. Invalid state and
// inconsistent slashing budgets abort the build. No state mutation or signing.
IzarPoolResult compute_izar_block_attestations(Step &proposal,
                                               std::span<const SingleAttestation> singles,
                                               std::span<const AttesterSlashing> slashings = {},
                                               IzarVoteOrder order = IzarVoteOrder::InputPriority);
} // namespace cl
