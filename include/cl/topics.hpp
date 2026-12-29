// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"
#include <variant>
namespace cl::wire {
enum class Kind {
    Block,
    Aggregate,
    Exit,
    ProposerSlashing,
    AttesterSlashing,
    Change,
    Contribution,
    Payload,
    PayloadVote,
    Bid,
    Preferences,
    LightFinality,
    LightOptimistic,
    Blob,
    Column,
    Vote,
    SyncMessage
};
struct Topic {
    Bytes<4> digest;
    Kind kind;
    u64 subnet = 0;
    bool operator==(const Topic &) const = default;
    static Topic parse(std::string_view);
    std::string name() const;
    // Epoch identifies the subscription. A node can subscribe across a
    // boundary, including a blob schedule change within one fork.
    void validate(const Spec &, u64 epoch, const Root &genesis) const;
};
std::vector<u64> rotations(const Spec &, u64 first_epoch);
using GossipObject =
    std::variant<SignedBeaconBlock, SignedAggregateAndProof, SignedVoluntaryExit, ProposerSlashing,
                 AttesterSlashing, SignedBlsToExecutionChange, SignedContributionAndProof,
                 SignedExecutionPayloadEnvelope, PayloadAttestationMessage, SignedExecutionPayloadBid,
                 SignedProposerPreferences, LightClientFinalityUpdate, LightClientOptimisticUpdate,
                 BlobSidecar, DataColumnSidecar, Attestation, SingleAttestation, SyncCommitteeMessage>;
GossipObject decode_gossip(const Spec &, Kind, View ssz);
struct Packet {
    Topic topic;
    GossipObject object;
};
Packet receive(const Spec &, const Root &genesis, u64 epoch, std::string_view name, View raw);
} // namespace cl::wire
