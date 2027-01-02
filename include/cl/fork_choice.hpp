// SPDX-License-Identifier: GPL-3.0-only
// Ethereum consensus-specs fork choice, using eth-cl-rattle as a reference.
#pragma once
#include "node.hpp"
#include <map>
#include <set>

namespace cl {
enum class Branch : u8 { Empty, Full, Pending };
struct Verdict {
    enum Status { Valid, Syncing, Rejected };
    Status status;
    std::optional<Root> latest_valid{};
};
using ValidatePayload = std::function<Verdict(const Spec &, const NewPayloadRequest &)>;
struct Confirmation {
    Checkpoint previous, current, greatest;
    Root previous_head, current_head, confirmed, safe;
};
struct Tip {
    Root root;
    Branch status;
    u64 weight;
    auto operator<=>(const Tip &) const = default;
};
// Branches own state snapshots. A block can be visited first as Pending,
// then as one of its Empty/Full children in the ePBS tree.
class ForkChoice {
    friend class Gossip;
    friend struct ForkChoiceDebug;
    friend struct FixtureStore;
    friend struct PruneFixture;
    static constexpr usize none = SIZE_MAX;
    static constexpr usize pending = usize(Branch::Pending);
    struct Entry {
        std::vector<std::optional<std::pair<bool, bool>>> votes;
        Root root;
        usize parent = none, kind = pending;
        BeaconState state;
        Checkpoint justified, unrealized;
        u64 slot = 0, proposer = 0;
        bool optimistic = false, bad_payload = false, timely = false, ptc_timely = false,
             payload = false, invalid = false;
        Root execution{}, execution_parent{};
        // ePBS states commit to a parent hash but do not carry its timestamp.
        // Keep the envelope time through missed slots, empty bids and pruning.
        std::optional<u64> payload_time, inherited_time;
        std::vector<BuilderExitRequest> builder_exits;
    };
    struct Message {
        usize place = none;
        u64 slot = 0;
        bool full = false, equivocating = false;
        // A vote whose block was pruned still has a valid slot, including 0.
        bool detached = false;
    };
    struct Scores {
        std::array<u64, 3> weight{};
        std::array<bool, 3> viable{}, children{};
        std::array<usize, 3> best{none, none, none};
    };
    // One slot per lookup context. Gossip uses the current head, whereas
    // fork choice authenticates votes against the target checkpoint.
    struct VoteCommittees {
        struct Key {
            Root block, decision;
            u64 state_slot, vote_slot, epoch;
            Fork fork;
            bool operator==(const Key &) const = default;
        };
        std::optional<Key> source;
        std::vector<std::vector<u64>> members;
        std::span<const u64> get(Step &, const Root &, u64 slot, u64 committee);
    };
    VoteCommittees target_committees;
    // Shuffles own validator indices. Never retain a branch's state or key registry.
    Root shuffle_parent{};
    std::deque<Committees> recent_shuffles;
    ValidatorIndex block_index;
    // Each block checks the full key at its own validator index before reuse.
    SignerPoints block_signers;
    Spec spec;
    Confirmation confirmation_;
    std::optional<std::pair<u64, Branch>> observed_tip;
    std::map<Root, PowBlock> work;
    void merge(const BeaconBlock &) const;
    std::map<Root, usize> index;
    std::deque<Entry> entries;
    // Removed proposals by slot and proposer. The value records whether
    // at least one was timely for the payload timeliness committee.
    std::map<std::pair<u64, u64>, bool> prior_proposals;
    std::map<std::pair<Root, u64>, BeaconState> checkpoints;
    // Only validator IDs and exact balances survive a tally. A vote's entry
    // index may change on every prune, even with the same justification.
    std::optional<Checkpoint> balance_source;
    std::vector<std::pair<usize, u64>> voting_balances;
    std::vector<Message> messages;
    std::vector<Scores> scores;
    Checkpoint future_j{}, future_f{}, justified_{}, finalized_{};
    std::optional<Checkpoint> restored;
    u64 origin, now, per_slot = 0;
    usize boosted = none;
    bool dirty = true;
    usize find(const Root &) const;
    usize ancestor(usize, u64 slot) const;
    u64 epoch(u64 slot) const { return slot / spec.slots_per_epoch; }
    u64 first(u64 e) const { return multiply(e, spec.slots_per_epoch); }
    u64 due(u64 bps) const { return (multiply(spec.slot_duration_ms, bps) + 5000) / 10000; }
    u64 into_slot() const { return (now - origin) % spec.slot_duration_ms; }
    bool split() const { return spec.has(Fork::Gloas); }
    bool descends(usize, const Checkpoint &) const;
    BeaconState &checkpoint(const Checkpoint &);
    BeaconState &transition_state(usize);
    void update(Checkpoint, Checkpoint);
    void record(Entry &, u64, const PayloadAttestationData &);
    void stop(const AttesterSlashing &);
    usize vote_head(const AttestationData &, bool included) const;
    void record_vote(usize, const AttestationData &, std::span<const u64>);
    void included_votes(const BeaconBlock &, BeaconState &, Shared &);
    usize prior_payload(usize) const;
    void refresh_balances();
    void tally();
    bool equivocation(usize, bool timely_only = false) const;
    usize status(usize) const;
    usize best();
    ForkchoiceUpdate execution_update_impl(bool confirmed);
    u64 weight(usize, usize) const;
    void remember(const Root &, const BeaconBlock &, BeaconState &&, usize, usize, bool);

  public:
    ForkChoice(const Spec &, BeaconState, const BeaconBlock &);
    // When the boundary slot was missed, the authenticated earlier post
    // remains the block's state(). The checkpoint sets the clock and epoch.
    ForkChoice(const Spec &, BeaconState boundary, const BeaconBlock &, BeaconState post);
    usize size() const { return entries.size(); }
    // Keep the finalized block and its descendants. Defer if a required
    // checkpoint or confirmation would be lost or if the finalized block
    // has an optimistic payload of its own or inherits one. Returns the
    // number removed, or zero on deferral or no change. A nonzero result
    // invalidates all previously borrowed state() and votes() references
    // and pointers into them. Call only between complete store operations.
    usize prune();
    u64 slot() const { return (now - origin) / spec.slot_duration_ms; }
    u64 time_ms() const { return now; }
    u64 genesis_ms() const { return origin; }
    const Checkpoint &justified() const { return justified_; }
    const Checkpoint &finalized() const { return finalized_; }
    Root boost_root() const { return boosted == none ? Root{} : entries[boosted].root; }
    bool contains(const Root &r) const { return index.contains(r); }
    const BeaconState &state(const Root &r) const { return entries[find(r)].state; }
    void pow_block(const PowBlock &b) { work.insert_or_assign(b.block_hash, b); }
    void tick(u64 ms);
    void verdict(const Root &, Verdict);
    bool optimistic(const Root &) const;
    // Pending and Empty do not depend on the block's own ePBS envelope.
    bool optimistic(const Root &, Branch) const;
    void block(const SignedBeaconBlock &, bool available, const ValidatePayload &);
    void attest(const Attestation &);
    void attest(const SingleAttestation &);
    void slash(const AttesterSlashing &);
    void envelope(const SignedExecutionPayloadEnvelope &, bool available, const ValidatePayload &);
    void payload_vote(const PayloadAttestationMessage &);
    const auto &votes(const Root &root) const { return entries[find(root)].votes; }
    Tip head();
    // Select the execution payload of head(). Throws Invalid if its verdict
    // or timestamp is unavailable. Both safety labels use consensus finality.
    ForkchoiceUpdate execution_update();
    // Call immediately after confirm_slot() on a per-slot timeline. The
    // safe label uses the confirmed block, which must remain on this head.
    ForkchoiceUpdate confirmed_execution_update();
    // Unsigned data for the store's current slot, Electra and later.
    AttestationData attestation_data();
    const Confirmation &confirm_slot();
    Root proposer_head();
    std::vector<Tip> leaves();
};
} // namespace cl
