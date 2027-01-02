// SPDX-License-Identifier: GPL-3.0-only
// Fixture adapters for consensus-specs and Teku's ForkChoiceIntegrationTest.
#include "cl/fork_choice.hpp"
#include "cl/collection.hpp"
#include "cl/gossip.hpp"
#include "fixtures.hpp"
#include <tuple>
using namespace cl;
using namespace cl::fixtures;

namespace cl {
// Only the opt-in pass inspects internal indices. Run the official timeline
// unchanged before comparing its store with a compacted copy.
struct PruneFixture {
    static usize signer_count(const ForkChoice &store) { return store.block_signers.size(); }
    static void balance_probe(ForkChoice copy) {
        const auto tip = copy.head();
        const auto active = copy.voting_balances;
        const auto per_slot = copy.per_slot;
        ensure(copy.balance_source == copy.justified() && !active.empty(),
               "missing justified voting balances");
        // Model stale entries for a missed boundary and a sibling root.
        // Neither half of the checkpoint alone identifies the cached state.
        for (bool boundary : {true, false}) {
            if (boundary)
                copy.balance_source->epoch ^= 1;
            else
                copy.balance_source->root[0] ^= 1;
            copy.voting_balances.clear();
            copy.per_slot = 0;
            copy.dirty = true;
            ensure(copy.head() == tip && copy.balance_source == copy.justified() &&
                       copy.voting_balances == active && copy.per_slot == per_slot,
                   "stale justified voting balances");
        }

        // A synthetic one-vote tally isolates exact Gwei and live message
        // eligibility from subtree propagation and proposer boost.
        const auto id = active.front().first;
        const auto place = copy.find(copy.justified().root);
        const auto amount = add(copy.spec.effective_balance_increment, 1);
        copy.checkpoint(copy.justified()).validators.edit(id).effective_balance = amount;
        copy.balance_source.reset();
        copy.boosted = ForkChoice::none;
        copy.messages.clear();
        copy.messages.resize(id + 1);
        auto weight = [&] {
            copy.dirty = true;
            copy.tally();
            return copy.scores.at(place).weight[ForkChoice::pending];
        };
        ensure(weight() == 0, "weight without a vote");
        copy.messages[id].place = place;
        ensure(weight() == amount, "rounded or stale vote weight");
        copy.messages[id].equivocating = true;
        ensure(weight() == 0, "cached an equivocating vote");
    }
    static bool index_probe(const ForkChoice &store, const SignedBeaconBlock &block,
                            const ValidatePayload &valid) {
        const auto &b = block.message;
        if (store.shuffle_parent != b.parent_root || !store.block_index.size())
            return false;
        const auto root = hash_tree_root(store.spec, b);
        if (store.contains(root))
            return false;
        auto warm = store;
        warm.block(block, true, valid);
        ensure(warm.shuffle_parent == root &&
                   warm.block_index.size() == warm.state(root).validators.size(),
               "missing validator index after direct child");
        auto compare = [&](ForkChoice &copy) {
            copy.block(block, true, valid);
            ensure(copy.state(root) == warm.state(root) && copy.head() == warm.head() &&
                       copy.block_index.size() == warm.block_index.size(),
                   "validator index changed child import");
        };
        auto cold = store;
        cold.block_index = {};
        compare(cold);

        // The bad commitment fails after the sync committee lookup. The
        // rejected child must not publish the index it borrowed.
        auto retry = store;
        auto bad = block;
        bad.message.state_root[0] ^= 1;
        try {
            retry.block(bad, true, valid);
            throw std::runtime_error("accepted a changed child state root");
        } catch (const Invalid &) {
            ensure(!retry.block_index.size() && retry.size() == store.size(),
                   "failed child retained a borrowed validator index");
        }
        compare(retry);
        return true;
    }
    static auto observation(const Confirmation &c) {
        return std::tie(c.previous, c.current, c.greatest, c.previous_head, c.current_head, c.confirmed,
                        c.safe);
    }
    static const Confirmation &confirm(ForkChoice &store) {
        // Replay each minimal observation without the imported shuffles.
        // Leave the warm cache in place for the next signed block.
        auto cold = store;
        cold.recent_shuffles.clear();
        const auto &warm = store.confirm_slot();
        ensure(observation(warm) == observation(cold.confirm_slot()),
               "imported committees changed confirmation");
        ensure(store.recent_shuffles.size() <= 2 && store.shuffle_parent == cold.shuffle_parent,
               "confirmation changed shuffle ownership or exceeded cache bound");
        return warm;
    }
    static void reject_update(ForkChoice &store, std::string_view reason, bool confirmed = true) {
        try {
            if (confirmed)
                store.confirmed_execution_update();
            else
                store.execution_update();
        } catch (const Invalid &e) {
            ensure(e.what() == reason, "unexpected execution update rejection");
            return;
        }
        throw Invalid("accepted unusable execution update");
    }
    static void labels(ForkChoice &store, std::optional<Root> safe) {
        const auto tip = store.head();
        const auto i = store.find(tip.root);
        if (!store.entries.at(i).slot)
            return; // The genesis anchor itself has no envelope.
        const bool own = !store.split() || tip.status == Branch::Full;
        const auto payload = own ? i : store.prior_payload(i);
        if (payload == ForkChoice::none) {
            // The skip-slots timelines never import a single ePBS envelope.
            reject_update(store, "unknown execution payload timestamp", false);
            return;
        }
        const auto &p = store.entries.at(payload);
        const auto time = add(store.genesis_ms(), multiply(p.slot, store.spec.slot_duration_ms)) / 1000;
        const auto &anchor = store.state(store.finalized().root);
        const auto final = !store.finalized().epoch ? Root{}
                           : store.split() ? anchor.latest_execution_payload_bid.parent_block_hash
                                           : anchor.latest_execution_payload_header.block_hash;
        auto check = [&](const ForkchoiceUpdate &u, const Root &expected) {
            ensure(u.head == p.execution && u.timestamp == time && u.safe == expected &&
                       u.finalized == final,
                   "wrong execution labels or timestamp");
        };
        check(store.execution_update(), final);
        if (safe)
            check(store.confirmed_execution_update(), *safe);
    }
    static void confirmation_probes(ForkChoice copy) {
        auto &c = copy.confirmation_;
        const auto observed = c;
        const auto head = copy.find(c.current_head);
        const auto parent = copy.entries.at(head).parent;
        const auto &p = copy.entries.at(parent);
        c.confirmed = p.root;
        c.safe = copy.split() ? p.execution_parent : p.execution;
        auto &dependency = copy.entries.at(copy.split() ? copy.prior_payload(parent) : parent);
        dependency.optimistic = true;
        reject_update(copy, "optimistic execution dependency");
        dependency.optimistic = false;
        labels(copy, c.safe);

        // A retained sibling with the same execution commitment is not a
        // confirmed ancestor of the selected beacon head.
        auto sibling = p;
        sibling.root = {};
        sibling.root.back() = 1;
        c.confirmed = sibling.root;
        ensure(copy.index.emplace(sibling.root, copy.size()).second, "duplicate sibling");
        copy.entries.push_back(std::move(sibling));
        copy.dirty = true;
        reject_update(copy, "confirmed root outside finalized head ancestry");
        c = observed;
        if (copy.split()) {
            // Same slot and beacon root, but the selected envelope changed.
            auto &e = copy.entries.at(head);
            e.optimistic = true;
            copy.verdict(e.root, {Verdict::Rejected});
            ensure(copy.head().root == c.current_head && copy.head().status == Branch::Empty,
                   "rejected envelope discarded empty branch");
            labels(copy, std::nullopt);
            reject_update(copy, "stale fork-choice observation");
        }
    }
    static void rejected_chain(ForkChoice copy) {
        // Model two optimistic envelopes on the Empty side of the checkpoint.
        // The last validated payload lies immediately before the cut.
        const auto base = copy.find(copy.finalized().root);
        const auto &anchor = copy.entries.at(base);
        auto &first = copy.entries.at(base + 1), &child = copy.entries.at(base + 2);
        ensure(first.parent == base && child.parent == base + 1 && child.kind == usize(Branch::Full) &&
                   anchor.inherited_time,
               "expected consecutive payloads");
        first.kind = usize(Branch::Empty);
        first.state.latest_execution_payload_bid.parent_block_hash = first.state.latest_block_hash =
            first.execution_parent = anchor.execution_parent;
        first.inherited_time = anchor.inherited_time;
        first.optimistic = child.optimistic = true;
        auto check = [&](ForkChoice &store, const Root &latest, bool known) {
            store.verdict(child.root, {Verdict::Rejected, latest});
            const auto &p = store.entries.at(store.find(first.root));
            const auto &q = store.entries.at(store.find(child.root));
            ensure(p.bad_payload == known && p.optimistic != known && !p.invalid && q.bad_payload &&
                       q.invalid == known,
                   "wrong optimistic chain invalidation");
        };
        auto compact = copy;
        compact.entries.at(base).inherited_time.reset();
        ensure(!compact.prune(), "discarded execution parent without timestamp");
        compact.entries.at(base).inherited_time = anchor.inherited_time;
        ensure(compact.prune() > 0, "failed to compact optimistic branch");
        auto unknown = compact;
        auto unrelated = anchor.execution_parent;
        unrelated[0] ^= 1;
        check(unknown, unrelated, false);
        check(compact, anchor.execution_parent, true);
        check(copy, anchor.execution_parent, true);
    }
    static void dropped_vote(ForkChoice &original, const Attestation &vote) {
        Shared cache;
        Step step(original.spec, original.checkpoint(vote.data.target), cache);
        auto id = step.attesters(vote).at(0);
        // Model a lost side branch. A same-slot vote cannot replace a detached
        // message. A later vote can, unless the validator equivocated.
        for (auto [slot, equivocated] :
             {std::pair{vote.data.slot, false}, std::pair{u64(0), false}, std::pair{u64(0), true}}) {
            auto copy = original;
            usize place = 0;
            if (slot) {
                // A timely conflicting proposal outside the finalized subtree.
                auto sibling = copy.entries.at(copy.find(vote.data.beacon_block_root));
                sibling.root[0] ^= 1;
                sibling.parent = 0;
                sibling.ptc_timely = true;
                place = copy.size();
                ensure(copy.index.emplace(sibling.root, place).second, "duplicate probe root");
                copy.entries.push_back(std::move(sibling));
            }
            copy.messages.at(id) = {place, slot, false, equivocated};
            copy.dirty = true;
            ensure(copy.prune() > 0, "vote probe failed to prune");
            auto &m = copy.messages.at(id);
            ensure(m.place == ForkChoice::none && m.detached && m.slot == slot &&
                       m.equivocating == equivocated,
                   "lost latest vote or equivocation");
            copy.attest(vote);
            const auto &after = copy.messages.at(id);
            auto voted = copy.find(vote.data.beacon_block_root);
            if (slot)
                ensure(copy.equivocation(voted) && copy.equivocation(voted, true),
                       "lost timely proposal evidence");
            if (equivocated || slot == vote.data.slot)
                ensure(after.detached && after.place == ForkChoice::none, "revived discarded vote");
            else
                ensure(!after.detached && after.place == voted, "ignored newer vote after pruning");
        }
    }
    static void check(ForkChoice &original, const Attestation *last) {
        const auto tip = original.head();
        auto copy = original;
        const auto base = original.find(original.finalized().root);
        const auto &anchor = original.entries.at(base);
        const auto safe = last ? std::optional(original.confirmation_.safe) : std::nullopt;
        labels(original, safe);
        auto kept = [&](usize i) { return original.ancestor(i, anchor.slot) == base; };
        for (auto i : {base, original.prior_payload(base)}) {
            if (i == ForkChoice::none)
                continue;
            copy.entries.at(i).optimistic = true;
            ensure(copy.prune() == 0 && copy.size() == original.size() && copy.optimistic(anchor.root),
                   "pruned unresolved execution dependency");
            if (last && i == (copy.split() ? copy.prior_payload(base) : base))
                reject_update(copy, "optimistic execution dependency");
            copy.entries.at(i).optimistic = false;
        }
        const auto removed = copy.prune();
        ensure(removed && copy.size() + removed == original.size() && copy.prune() == 0,
               "wrong prune count or non-idempotent prune");
        ensure(signer_count(copy) == signer_count(original), "pruning changed the signer cache");
        ensure(copy.block_index.size() == original.block_index.size(),
               "pruning changed the validator index");
        ensure(copy.head() == tip && copy.leaves() == original.leaves() &&
                   copy.proposer_head() == original.proposer_head() &&
                   copy.boost_root() == original.boost_root() && copy.time_ms() == original.time_ms() &&
                   copy.finalized() == original.finalized() && copy.justified() == original.justified(),
               "prune changed fork choice");
        balance_probe(copy);
        labels(copy, safe);
        for (const auto &[root, i] : original.index) {
            ensure(copy.contains(root) == kept(i), "incorrect finalized subtree");
            if (!kept(i))
                continue;
            auto j = copy.find(root);
            ensure(copy.state(root) == original.state(root) &&
                       copy.votes(root) == original.votes(root) &&
                       copy.scores.at(j).weight == original.scores.at(i).weight &&
                       copy.equivocation(j) == original.equivocation(i) &&
                       copy.equivocation(j, true) == original.equivocation(i, true),
                   "changed snapshot, score or proposal evidence");
        }
        usize active = 0;
        for (usize i = 0; i < original.messages.size(); ++i) {
            const auto &m = original.messages[i], &next = copy.messages.at(i);
            ensure(next.equivocating == m.equivocating && next.slot == m.slot && next.full == m.full,
                   "changed latest message");
            if (m.place != ForkChoice::none && kept(m.place)) {
                ensure(next.place == copy.find(original.entries.at(m.place).root) && !next.detached,
                       "wrong vote destination");
                active += !m.equivocating;
            } else
                ensure(next.place == ForkChoice::none && next.detached == (m.place != ForkChoice::none),
                       "vote points outside retained subtree");
        }
        ensure(active, "fixture lacks active votes");
        if (last) {
            ensure(observation(copy.confirmation_) == observation(original.confirmation_),
                   "changed live confirmation");
            confirmation_probes(copy);
            if (copy.split())
                rejected_chain(original);
            dropped_vote(original, *last);
            auto time = add(original.time_ms(), original.spec.slot_duration_ms);
            original.tick(time);
            copy.tick(time);
            reject_update(copy, "stale fork-choice observation");
            ensure(observation(copy.confirm_slot()) == observation(original.confirm_slot()),
                   "confirmation diverged on next slot");
            labels(copy, original.confirmation_.safe);
        } else {
            const auto &c = copy.confirmation_;
            ensure(c.confirmed == anchor.root &&
                       c.safe == (copy.split() ? anchor.execution_parent : anchor.execution),
                   "stale confirmation after reanchoring");
        }
    }
};
} // namespace cl
namespace {
Checkpoint point(const J &v) {
    return {num(v.at("epoch")), fixed(v.at("root"))};
}
void check_attestation_data(const Spec &s, ForkChoice &store, const Tip &tip, const J &head) {
    const auto slot = store.slot(), block_slot = num(head.at("slot"));
    const auto root = fixed(head.at("root"));
    const auto &snapshot = store.state(root);
    const auto epoch = slot / s.slots_per_epoch;
    if (snapshot.slot != block_slot || slot < block_slot || epoch >= s.unsupported_epoch ||
        s.fork_at(epoch) != s.fork)
        return;
    // A same-slot vote is always for the pending variant. An earlier empty
    // variant likewise does not depend on this block's local envelope verdict.
    const auto selected = block_slot == slot ? Branch::Pending : tip.status;
    const auto optimistic = store.optimistic(root, selected);
    // With no viable path head() falls back to the justified root, which
    // cannot support an attestation. Neither rejection needs slot processing.
    const bool fallback = root == store.justified().root && store.leaves().empty();
    const bool reject = optimistic || fallback;
    if (!reject && slot - block_slot > std::min(s.slots_per_epoch, s.slots_per_historical_root))
        return;
    const auto boundary = epoch * s.slots_per_epoch;
    Root target = root;
    if (!reject && block_slot > boundary) {
        // The original post-state independently commits to the ancestor at
        // the boundary, including when the boundary slot itself was missed.
        if (block_slot - boundary > s.slots_per_historical_root)
            return;
        target = snapshot.block_roots.at(boundary % s.slots_per_historical_root);
        if (target == Root{} || !store.contains(target))
            return;
    }
    const auto time = store.time_ms();
    const auto justified = store.justified(), finalized = store.finalized();
    const auto header = snapshot.latest_block_header;
    const auto source = snapshot.current_justified_checkpoint;
    if (reject) {
        bool rejected = false;
        try {
            (void)store.attestation_data();
        } catch (const Invalid &) {
            rejected = true;
        }
        ensure(rejected, "attestation data for optimistic or nonviable head");
    } else {
        const auto data = store.attestation_data();
        const auto index =
            !s.has(Fork::Gloas) || block_slot == slot ? 0 : num(head.at("payload_status"));
        ensure(data.slot == slot && data.beacon_block_root == root && data.index == index,
               "attestation differs from fixture head or payload status");
        ensure(data.target == Checkpoint{epoch, target}, "wrong attestation boundary ancestor");
        // Empty slots can change the source only at an epoch transition.
        auto expected_source = source;
        if (block_slot < boundary) {
            auto advanced = snapshot;
            Shared cache;
            Step(s, advanced, cache).process_slots(boundary);
            expected_source = advanced.current_justified_checkpoint;
        }
        ensure(data.source == expected_source, "wrong attestation source");
    }
    ensure(store.time_ms() == time && store.head() == tip &&
               store.optimistic(root, selected) == optimistic && store.justified() == justified &&
               store.finalized() == finalized && snapshot.slot == block_slot &&
               snapshot.latest_block_header == header && snapshot.current_justified_checkpoint == source,
           "attestation data changed fork choice or head state");
}
void check(ForkChoice &store, const J &checks, const Spec *attestation_spec = nullptr,
           bool prune = false) {
    const Confirmation *c = nullptr;
    if (checks.contains("confirmed_root"))
        c = prune ? &PruneFixture::confirm(store) : &store.confirm_slot();
    for (auto &[name, v] : checks.items()) {
        bool ok = false;
        if (c && name == "previous_epoch_observed_justified_checkpoint")
            ok = c->previous == point(v);
        else if (c && name == "current_epoch_observed_justified_checkpoint")
            ok = c->current == point(v);
        else if (c && name == "previous_epoch_greatest_unrealized_checkpoint")
            ok = c->greatest == point(v);
        else if (c && name == "previous_slot_head")
            ok = c->previous_head == fixed(v);
        else if (c && name == "current_slot_head")
            ok = c->current_head == fixed(v);
        else if (c && name == "confirmed_root")
            ok = c->confirmed == fixed(v);
        else if (c && name == "safe_execution_block_hash")
            ok = c->safe == fixed(v);
        else if (name == "head") {
            auto tip = store.head();
            if (v.is_string())
                ok = tip.root == fixed(v);
            else {
                ok = tip.root == fixed(v.at("root")) &&
                     store.state(tip.root).latest_block_header.slot == num(v.at("slot"));
                if (v.contains("payload_status"))
                    ok &= usize(tip.status) == num(v.at("payload_status"));
                if (ok && attestation_spec &&
                    (!attestation_spec->has(Fork::Gloas) || v.contains("payload_status")))
                    check_attestation_data(*attestation_spec, store, tip, v);
            }
        } else if (name == "time")
            ok = store.time_ms() / 1000 == num(v);
        else if (name == "genesis_time")
            ok = store.genesis_ms() / 1000 == num(v);
        else if (name == "justified_checkpoint")
            ok = store.justified() == point(v);
        else if (name == "finalized_checkpoint")
            ok = store.finalized() == point(v);
        else if (name == "proposer_boost_root")
            ok = store.boost_root() == fixed(v);
        else if (name == "block_in_store")
            ok = store.contains(fixed(v));
        else if (name == "block_not_in_store")
            ok = !store.contains(fixed(v));
        else if (name == "justified_checkpoint_epoch")
            ok = store.justified().epoch == num(v);
        else if (name == "get_proposer_head")
            ok = store.proposer_head() == fixed(v);
        else if (name == "viable_for_head_roots_and_weights") {
            auto actual = store.leaves();
            std::vector<Tip> wanted;
            for (auto &leaf : v)
                wanted.push_back({fixed(leaf.at("root")),
                                  leaf.contains("payload_status")
                                      ? Branch(num(leaf.at("payload_status")))
                                      : Branch::Pending,
                                  num(leaf.at("weight"))});
            std::sort(actual.begin(), actual.end());
            std::sort(wanted.begin(), wanted.end());
            ok = actual == wanted;
            if (!ok) {
                for (auto &tip : actual)
                    std::cerr << "have " << hex(tip.root).substr(0, 12) << " " << usize(tip.status)
                              << " " << tip.weight << "\n";
                for (auto &tip : wanted)
                    std::cerr << "want " << hex(tip.root).substr(0, 12) << " " << usize(tip.status)
                              << " " << tip.weight << "\n";
            }
        } else if (name == "payload_timeliness_vote" || name == "payload_data_availability_vote") {
            auto &actual = store.votes(fixed(v.at("block_root")));
            const auto &votes = v.at("votes");
            ok = actual.size() == votes.size();
            for (usize i = 0; ok && i < actual.size(); ++i) {
                auto expected = votes[i].get<string>();
                if (!actual[i])
                    ok = expected == "null" || expected.empty();
                else
                    ok = (name == "payload_timeliness_vote" ? actual[i]->first : actual[i]->second)
                             ? expected == "true"
                             : expected == "false";
            }
        } else
            throw std::runtime_error("unsupported check " + name);
        if (!ok)
            throw std::runtime_error(name + " mismatch at slot " + std::to_string(store.slot()));
    }
}
template <class T> T load(const Spec &s, const fs::path &dir, const string &name) {
    ensure(!name.empty() && fs::path(name).filename() == name, "invalid case filename");
    return decode<T>(s, read_file(dir / (name + ".ssz_snappy")));
}
const Kzg &kzg() {
    static const Kzg setup(".deps/c-kzg/src/trusted_setup.txt");
    return setup;
}
bool available(const Spec &s, const J &row, const fs::path &dir, const Root &root,
               const Seq<Pubkey, Shape::BlobCommitments> &keys) {
    if (row.contains("columns")) {
        auto &columns = row.at("columns");
        if (columns.empty())
            return false;
        std::set<u64> seen;
        for (auto &name : columns) {
            auto column = load<DataColumnSidecar>(s, dir, name);
            if (!s.has(Fork::Gloas) && (!column_included(s, column) ||
                                        hash_tree_root(s, column.signed_block_header.message) != root))
                return false;
            if (!kzg().column(s, column, keys.items()))
                return false;
            seen.insert(column.index);
        }
        return s.has(Fork::Gloas) || seen.size() == s.number_of_columns;
    }
    if (row.contains("blobs")) {
        auto blobs = load<Seq<Seq<u8, Shape::Blob>, Shape::BlobCommitments>>(s, dir, row.at("blobs"));
        const auto &proofs = row.at("proofs");
        if (blobs.size() != keys.size() || proofs.size() != keys.size())
            return false;
        for (usize i = 0; i < keys.size(); ++i) {
            BlobSidecar sidecar;
            sidecar.blob = blobs[i];
            sidecar.kzg_commitment = keys[i];
            sidecar.kzg_proof = fixed<48>(proofs[i]);
            if (!kzg().blob(sidecar))
                return false;
        }
        return true;
    }
    return !s.has(Fork::Deneb) || s.has(Fork::Fulu) || keys.empty();
}
#include "gossip.inc"
#include "collection.inc"
void spec_case(Spec s, const fs::path &dir, bool check_attestations, bool prune = false) {
    if (fs::exists(dir / "config.yaml"))
        configure(s, dir / "config.yaml");
    else
        for (auto f : FORKS)
            if (f <= s.fork)
                s.epochs[usize(f)] = 0;
    if (fs::exists(dir / "meta.yaml")) {
        auto meta = yaml(dir / "meta.yaml");
        if (meta.contains("bls_setting"))
            s.checks_signatures = num(meta.at("bls_setting")) != 2;
        if (meta.contains("messages"))
            return gossip_case(s, dir, meta);
    }
    if (fs::exists(dir / "initial_state.ssz_snappy"))
        return collection_case(s, dir);
    auto state = load<BeaconState>(s, dir, "anchor_state");
    auto anchor = load<BeaconBlock>(s, dir, "anchor_block");
    ForkChoice store(s, std::move(state), anchor);
    auto steps = yaml(dir / "steps.yaml");
    ensure(steps.is_array() && !steps.empty(), "missing test steps");
    const auto *attestation_spec = check_attestations ? &s : nullptr;
    std::map<Root, Verdict> responses;
    auto valid = [&](const Spec &, const NewPayloadRequest &r) {
        auto it = responses.find(r.execution_payload.block_hash);
        return it == responses.end() ? Verdict{Verdict::Valid} : it->second;
    };
    usize i = 0;
    bool checked_index = false;
    for (auto &row : steps) {
        auto apply = [&]() {
            if (row.contains("payload_status")) {
                auto &status = row.at("payload_status");
                auto &name = status.at("status");
                Verdict result{Verdict::Valid};
                if (name == "SYNCING" || name == "ACCEPTED")
                    result.status = Verdict::Syncing;
                else if (name == "INVALID" || name == "INVALID_BLOCK_HASH")
                    result.status = Verdict::Rejected;
                else if (name != "VALID")
                    throw std::runtime_error("unknown Engine status");
                if (status.at("latest_valid_hash") != "null")
                    result.latest_valid = fixed(status.at("latest_valid_hash"));
                responses[fixed(row.at("block_hash"))] = result;
                return;
            }
            if (row.contains("tick"))
                return store.tick(multiply(num(row.at("tick")), 1000));
            if (row.contains("pow_block"))
                return store.pow_block(load<PowBlock>(s, dir, row.at("pow_block")));
            if (row.contains("block")) {
                auto signed_block = load<SignedBeaconBlock>(s, dir, row.at("block"));
                const auto &b = signed_block.message;
                bool ok = available(s, row, dir, hash_tree_root(s, b), b.body.blob_kzg_commitments);
                const auto before = prune ? PruneFixture::signer_count(store) : 0;
                const auto prior = store.size();
                if (prune && !checked_index && ok && !s.has(Fork::Izar) &&
                    (!row.contains("valid") || row.at("valid") == "true"))
                    checked_index = PruneFixture::index_probe(store, signed_block, valid);
                store.block(signed_block, ok, valid);
                if (prune && prior != store.size() && s.checks_signatures && !s.has(Fork::Izar) &&
                    s.fork_at(b.slot / s.slots_per_epoch) == s.fork) {
                    const auto count = PruneFixture::signer_count(store);
                    ensure(count >= before && (b.body.attestations.empty() || count),
                           "lost validated signer points on block import");
                }
                return;
            }
            if (row.contains("attestation"))
                return store.attest(load<Attestation>(s, dir, row.at("attestation")));
            if (row.contains("attester_slashing"))
                return store.slash(load<AttesterSlashing>(s, dir, row.at("attester_slashing")));
            if (row.contains("execution_payload")) {
                auto e = load<SignedExecutionPayloadEnvelope>(s, dir, row.at("execution_payload"));
                auto root = e.message.beacon_block_root;
                auto &bid = store.state(root).latest_execution_payload_bid;
                return store.envelope(e, available(s, row, dir, root, bid.blob_kzg_commitments), valid);
            }
            if (row.contains("payload_attestation_message"))
                return store.payload_vote(
                    load<PayloadAttestationMessage>(s, dir, row.at("payload_attestation_message")));
            throw std::runtime_error("unknown action " + row.begin().key());
        };
        try {
            if (row.contains("checks")) {
                const auto &checks = row.at("checks");
                check(store, checks, attestation_spec, prune);
                if (prune && checks.contains("safe_execution_block_hash"))
                    PruneFixture::labels(store, fixed(checks.at("safe_execution_block_hash")));
            } else {
                const bool expect = !row.contains("valid") || row.at("valid") == "true";
                bool accepted = true;
                try {
                    apply();
                } catch (const Invalid &) {
                    if (expect)
                        throw;
                    accepted = false;
                }
                if (accepted != expect)
                    throw std::runtime_error("accepted invalid operation");
            }
        } catch (const std::exception &e) {
            throw std::runtime_error("step " + std::to_string(i) + " " + e.what());
        }
        ++i;
    }
    if (prune) {
        ensure(s.has(Fork::Izar) || checked_index, "missing consecutive indexed block imports");
        std::optional<Attestation> last;
        if (steps.back().at("checks").contains("confirmed_root"))
            last = load<Attestation>(s, dir, steps.at(steps.size() - 2).at("attestation"));
        PruneFixture::check(store, last ? &*last : nullptr);
    }
}
void teku_case(const fs::path &dir, const fs::path &file) {
    Spec s(true);
    auto data = yaml(file);
    auto cache = dir / "cache";
    auto state = decode<BeaconState>(s, read_file(cache / data.at("genesis").get<string>()));
    auto anchor = zero<BeaconBlock>(s);
    anchor.state_root = hash_tree_root(s, state);
    ForkChoice store(s, std::move(state), anchor);
    std::vector<SignedBeaconBlock> blocks;
    std::vector<Attestation> votes;
    auto add = [&](auto &x) {
        try {
            store.block(x, true, {});
            return true;
        } catch (const Invalid &) {
            return false;
        }
    };
    auto attest = [&](auto &x) {
        try {
            store.attest(x);
            return true;
        } catch (const Invalid &) {
            return false;
        }
    };
    for (auto &row : data.at("steps")) {
        std::erase_if(blocks, add);
        std::erase_if(votes, attest);
        if (row.contains("slot"))
            store.tick(store.genesis_ms() + s.slot_duration_ms * num(row.at("slot")));
        else if (row.contains("block")) {
            auto b = decode<SignedBeaconBlock>(s, read_file(cache / row.at("block").get<string>()));
            for (auto &a : b.message.body.attestations.items())
                votes.push_back(a);
            if (!add(b))
                blocks.push_back(std::move(b));
        } else if (row.contains("attestation")) {
            auto a = decode<Attestation>(s, read_file(cache / row.at("attestation").get<string>()));
            if (!attest(a))
                votes.push_back(std::move(a));
        } else
            check(store, row.at("checks"));
    }
}
} // namespace
int main(int argc, char **argv) {
    if (argc < 3) {
        std::cerr << "usage: branches TESTS preset/fork/suite[/handler] | branches --teku RESOURCES"
                     " | branches --prune TESTS\n";
        return 2;
    }
    set_threads(1);
    usize passed = 0, failed = 0;
    auto run = [&](auto path, auto test) {
        try {
            test();
            ++passed;
        } catch (const std::exception &e) {
            ++failed;
            std::cerr << path.string() << " " << e.what() << "\n";
        }
    };
    if (string(argv[1]) == "--prune") {
        if (argc != 3)
            return 2;
        for (auto fork : {Fork::Fulu, Fork::Gloas, Fork::Izar})
            for (auto name : {"fork_choice/on_block/pyspec_tests/on_block_finalized_skip_slots",
                              "fast_confirmation/variables/pyspec_tests/"
                              "observed_justified_checkpoints_properties_across_epochs"}) {
                auto dir = fs::path(argv[2]) / "minimal" / names[usize(fork)] / name;
                run(dir, [&] { spec_case(Spec(true, fork), dir, false, true); });
            }
    } else if (string(argv[1]) == "--teku") {
        fs::path base = argv[2];
        for (auto kind : {"valid_block", "invalid_block", "valid_attestation", "invalid_attestation"})
            for (auto &f : fs::directory_iterator(base / kind))
                if (f.path().extension() == ".yaml")
                    run(f.path(), [&] { teku_case(base, f.path()); });
        if (passed + failed != 32)
            throw std::runtime_error("wrong Teku case count");
    } else
        for (int arg = 2; arg < argc; ++arg) {
            fs::path which = argv[arg];
            auto it = which.begin();
            bool minimal = *it == "minimal";
            Spec spec(minimal, parse_fork((++it)->string()));
            const bool attestations = minimal && spec.has(Fork::Electra) && ++it != which.end() &&
                                      (*it == "fork_choice" || *it == "sync");
            for (auto &f : fs::recursive_directory_iterator(fs::path(argv[1]) / which))
                if (f.path().filename() == "steps.yaml" ||
                    (f.path().filename() == "meta.yaml" &&
                     f.path().string().find("/networking/gossip_") != string::npos)) {
                    auto dir = f.path().parent_path();
                    run(dir, [&] { spec_case(spec, dir, attestations); });
                }
        }
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed || !passed;
}
