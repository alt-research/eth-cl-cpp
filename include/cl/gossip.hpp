// SPDX-License-Identifier: GPL-3.0-only
// Consensus gossip validation based on ethereum/consensus-specs and eth-cl-rattle.
#pragma once
#include "fork_choice.hpp"
#include "kzg.hpp"
#include "topics.hpp"
namespace cl {
// Each check either returns normally (accept), throws Ignore (insufficient
// information, early, stale or duplicate), or throws Invalid (reject).
struct Ignore : std::runtime_error {
    using std::runtime_error::runtime_error;
};
class Gossip {
    using Pair = std::pair<u64, u64>;
    using Triple = std::tuple<u64, u64, u64>;
    using Group = std::tuple<u64, Root, u64>;
    using BidKey = std::tuple<u64, Root, Root>;
    using Entry = ForkChoice::Entry;
    ForkChoice &fc;
    const Spec &s;
    u64 time;
    ForkChoice::VoteCommittees head_committees;
    std::map<Root, bool> failed;
    std::set<u64> exits, changes, proposer_slashings, attester_slashings;
    std::set<Pair> blocks, voters, aggregators, payload_voters;
    std::set<Triple> sync_messages, contributors, blobs, columns;
    std::set<Group> block_columns, envelopes;
    std::map<Group, std::vector<Bits<Shape::AggregationBits>>> aggregates;
    std::map<Group, std::vector<Bits<Shape::SyncSubcommittee>>> contributions;
    std::map<Root, PartialDataColumnHeader> partial_headers;
    std::map<std::pair<u64, Root>, ProposerPreferences> preferences;
    std::map<BidKey, u64> bids;
    std::map<std::pair<BidKey, u64>, u64> counts;
    std::map<Root, u64> gas_limits;
    u64 epoch(u64 slot) const { return fc.epoch(slot); }
    u64 start(u64 e) const { return saturating_mul(e, s.slots_per_epoch); }
    u64 start_ms(u64 slot) const {
        return saturating_add(fc.origin, saturating_mul(slot, s.slot_duration_ms));
    }
    bool future(u64 slot) const {
        return saturating_add(time, s.maximum_gossip_clock_disparity) < start_ms(slot);
    }
    bool within(u64 slot, u64 length = 1) const;
    bool izar(u64 e) const { return e >= s.start_of(Fork::Izar); }
    bool izar_now() const { return izar(epoch(fc.slot())); }
    Fork rules(u64 slot) const { return s.fork_at(epoch(slot)); }
    usize known(const Root &) const;
    usize head();
    void age(u64) const;
    usize signed_header_parent(const SignedBeaconBlockHeader &);
    void expect_proposer(usize parent, const BeaconBlockHeader &);
    void header(const SignedBeaconBlockHeader &);
    void vote_age(u64) const;
    void vote(const AttestationData &);
    void sign(Step &, u64, const Root &, const Signature &, const PqSignature &);
    void individual(const AttestationData &, u64, u64, const Signature &, const PqSignature &,
                    const Attestation *, u64);
    std::span<const Pubkey> subcommittee(Step &, u64, u64);
    template <class T> Root message(const T &obj, Bytes<4> domain, u64 e) const {
        auto fork = s.fork_at(e);
        auto spec = s.at(fork);
        return signing_root(spec, obj,
                            compute_domain(spec, domain, s.version(fork),
                                           fc.entries.front().state.genesis_validators_root));
    }
    template <class F> void at(usize i, F &&f) {
        Shared shared;
        Step st(s, fc.entries[i].state, shared);
        f(st);
        st.settle();
    }
    template <class F> void later(usize i, u64 slot, F &&f) {
        auto &base = fc.entries[i].state;
        if (base.slot >= slot)
            return at(i, std::forward<F>(f));
        auto state = base;
        Shared shared;
        Step st(s, state, shared);
        try {
            st.process_slots(slot);
        } catch (const Invalid &e) {
            throw Ignore(e.what());
        }
        f(st);
        st.settle();
    }
    template <class F> void duties(u64 vote_slot, u64 committee, F &&f) {
        const auto e = epoch(vote_slot);
        auto place = head();
        bool knows = false;
        at(place, [&](Step &st) { knows = st.knows_committees(e); });
        u64 slot = saturating_sub(time, fc.origin) / s.slot_duration_ms;
        later(place, knows ? 0 : start(izar(e) ? e : epoch(slot)), [&](Step &st) {
            if (!st.knows_committees(e))
                throw Ignore("unavailable committee");
            f(st, head_committees.get(st, fc.entries[place].root, vote_slot, committee));
        });
    }

  public:
    explicit Gossip(ForkChoice &store) : fc(store), s(fc.spec), time(fc.time_ms()) {}
    void time_ms(u64 ms) { time = ms; }
    void failed_block(const Root &root, bool checked_payload) { failed[root] = checked_payload; }
    void partial_header(const Root &root, const PartialDataColumnHeader &h) {
        partial_headers.insert_or_assign(root, h);
    }
    // Validate the topic and decode the message before changing seen sets.
    // Light-client topics go to the light store separately.
    wire::Packet receive(u64 subscription_epoch, std::string_view topic, View compressed,
                         const Kzg * = nullptr);
    void check(const wire::GossipObject &, u64 subnet, const Kzg *);
    void check(const SignedBeaconBlock &);
    void check(const SignedVoluntaryExit &);
    void check(const SignedBlsToExecutionChange &);
    void check(const ProposerSlashing &);
    void check(const AttesterSlashing &);
    void check(const Attestation &, u64);
    void check(const SingleAttestation &, u64);
    void check(const SignedAggregateAndProof &);
    void check(const SyncCommitteeMessage &, u64);
    void check(const SignedContributionAndProof &);
    void check(const SignedExecutionPayloadEnvelope &);
    void check(const SignedProposerPreferences &);
    void check(const SignedExecutionPayloadBid &);
    void check(const PayloadAttestationMessage &);
    void check(const BlobSidecar &, u64, const Kzg &);
    void check(const DataColumnSidecar &, u64, const Kzg &);
    void check(const PartialDataColumnSidecar &, const PartialDataColumnGroupId &, u64, const Kzg &);
};
} // namespace cl
