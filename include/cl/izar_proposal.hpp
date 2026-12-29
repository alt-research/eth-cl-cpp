// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "izar_pool.hpp"

namespace cl {
// The caller supplies the selected builder bid, proposer VRF proof, parent
// requests and operation candidates. No candidate roots or proposer signature.
struct IzarProposalInputs {
    SignedExecutionPayloadBid bid;
    VrfProof reveal;
    Root graffiti{};
    ExecutionRequests parent_requests;
    Seq<ProposerSlashing, Shape::ProposerSlashings> proposer_slashings;
    Seq<AttesterSlashing, Shape::AttesterSlashings> attester_slashings;
    std::span<const SingleAttestation> singles;
    IzarVoteOrder order = IzarVoteOrder::Reward;
};

struct IzarProposal {
    BeaconBlock block;
    Root block_root, signing_root;
    PqPubkey proposer_key;
    usize selected = 0, invalid = 0, duplicates = 0, no_new_flags = 0, over_budget = 0;
};

// Supply a verified parent state advanced to the intended proposal slot.
// The transition runs on a private copy. All embedded signatures are checked
// before returning the unsigned candidate and its proposer signing root.
IzarProposal assemble_izar_proposal(const Spec &, BeaconState proposal_state,
                                    const Root &expected_parent, const IzarProposalInputs &);
} // namespace cl
