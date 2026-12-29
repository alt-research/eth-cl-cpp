// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "transition.hpp"

namespace cl {
// With no builder payment both conventions occur on public devnets.
enum class SelfBuildRecipient { Payload, Zero };

// Use an already execution-validated request and verified KZG commitments,
// e.g. BuiltPayload::request and BuiltPayload::commitments. proposal_state
// is a verified parent advanced through slots, before applying parent requests.
// This binds the result to that state. It cannot establish EL validity by itself.
SignedExecutionPayloadBid self_build_bid(const Spec &, BeaconState proposal_state,
                                         const Root &expected_parent,
                                         const ExecutionRequests &parent_requests,
                                         const NewPayloadRequest &, std::span<const Pubkey> commitments,
                                         SelfBuildRecipient = SelfBuildRecipient::Payload);
} // namespace cl
