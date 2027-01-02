// SPDX-License-Identifier: GPL-3.0-only
// Adapted from the eth-cl-rattle light client. See NOTICE.
#pragma once
#include "transition.hpp"

namespace cl {
using MerkleBranch = std::vector<Root>;
struct Proof {
    Root leaf;
    u64 index;
    MerkleBranch branch;
    bool verifies(const Root &root) const;
};
// Generate state and body proofs from SSZ objects, independently of the
// indices and branches that a light client receives over the wire.
Proof state_proof(const Spec &, const BeaconState &, usize field);
Proof block_hash_proof(const Spec &, const ExecutionPayloadHeader &);
Proof execution_proof(const Spec &, const BeaconBlockBody &);
Proof commitments_proof(const Spec &, const BeaconBlockBody &, std::optional<usize> commitment);
Bytes<4> fork_digest(const Spec &, u64 epoch, const Root &genesis);
Fork digest_fork(const Spec &, const Bytes<4> &, const Root &genesis);
bool better_update(const Spec &, const LightClientUpdate &, const LightClientUpdate &);

struct LightHead {
    BeaconBlockHeader beacon;
    Root execution;
};
// Participation below the finality threshold, including zero. No header from
// such an update is authenticated or eligible for publication.
struct InsufficientFinality : Invalid {
    using Invalid::Invalid;
};
// The caller must already have authenticated the exact post-block state
// against trusted_state_root. A later head still needs an ancestry check.
LightHead verified_finality(const Spec &network, const BeaconState &anchor,
                            const Root &trusted_state_root, Fork schema,
                            const LightClientUpdate &finality, u64 now);

// Retain verified roots in a fork-independent representation. Proofs are
// checked with the wire schema before converting to this representation.
class LightStore {
    struct Verified {
        LightHead attested, finalized;
    };
    // Only a timeout can outlive the caller's update.
    struct Candidate {
        LightClientUpdate update;
        Verified heads;
    };
    Spec network;
    Root genesis;
    Shared shared;
    SyncCommittee current;
    std::optional<SyncCommittee> next;
    std::optional<Candidate> best;
    usize previous_max = 0, current_max = 0;
    LightHead final_head, optimistic_head;
    void advance(const LightClientUpdate &, const Verified &);
    Verified verify(Fork schema, const LightClientUpdate &, u64 now);
    LightStore(const Spec &, const BeaconState &, const Root &);
    friend LightHead verified_finality(const Spec &, const BeaconState &, const Root &, Fork,
                                       const LightClientUpdate &, u64);

  public:
    LightStore(const Spec &, const Root &genesis, const Root &trusted, const LightClientBootstrap &);
    void apply(Fork schema, const LightClientUpdate &, u64 now);
    void timeout(u64 now);
    bool has_next_committee() const { return next.has_value(); }
    const LightHead &finalized() const { return final_head; }
    const LightHead &optimistic() const { return optimistic_head; }
};
} // namespace cl
