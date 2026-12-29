// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "transition.hpp"
#include <map>

namespace cl {
// Izar EIP-8530 removes payload_attestations from the block. Keep these
// locally observed status pairs separate from BeaconBlockBody and SSZ.
using PtcSeatVote = std::optional<std::pair<bool, bool>>;
struct PtcStatus {
    std::vector<u64> validators; // distinct, ascending
    std::vector<usize> seats;    // ascending, including repeated validators
};

class IzarPtcPool {
    u64 slot, margin;
    Root head;
    std::array<Root, 4> signing_roots{};
    struct Member {
        PqPubkey key;
        std::vector<usize> seats;
    };
    std::map<u64, Member> members;
    std::vector<PtcSeatVote> votes;

  public:
    // The state must be the validated post-state of this block.
    IzarPtcPool(Step &step, const Root &block_root);
    // Fork-choice semantics. Apply the gossip gate first for messages from
    // gossip, where only the first valid message per (slot, validator) passes.
    // Returns false for a block-slot mismatch. Rejects invalid votes.
    bool record(const PayloadAttestationMessage &, u64 current_slot);
    const std::vector<PtcSeatVote> &seat_votes() const { return votes; }
    PtcStatus status(bool payload_present, bool blob_data_available) const;
    // The PTC condition in should_extend_payload, given a boosted child
    // building on an empty parent. A local execution verdict is essential.
    bool overrules_empty_child(bool payload_verified) const;
};

void check_izar_ptc_body(const Spec &, const BeaconBlockBody &);
} // namespace cl
