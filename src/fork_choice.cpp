// SPDX-License-Identifier: GPL-3.0-only
// Based on ethereum/consensus-specs and eth-cl-rattle crates/fork_choice. See NOTICE.
#include "cl/fork_choice.hpp"
#include <type_traits>
namespace cl {
namespace {
void advance(Checkpoint &dest, const Checkpoint &from) {
    if (from.epoch > dest.epoch)
        dest = from;
}
} // namespace
ForkChoice::ForkChoice(const Spec &s, BeaconState state, const BeaconBlock &anchor) : spec(s) {
    ensure(s.slots_per_epoch && s.slot_duration_ms && anchor.slot <= state.slot,
           "invalid fork-choice anchor");
    auto root = hash_tree_root(s, anchor);
    ensure(anchor.slot == state.slot ? anchor.state_root == hash_tree_root(s, state)
                                     : hash_tree_root(s, state.latest_block_header) == root,
           "anchor state mismatch");
    origin = multiply(state.genesis_time, 1000);
    now = add(origin, multiply(state.slot, s.slot_duration_ms));
    justified_ = finalized_ = future_j = future_f = {epoch(state.slot), root};
    entries.emplace_back();
    auto &entry = entries.back();
    entry.state = std::move(state);
    entry.slot = anchor.slot;
    if (split())
        entry.votes.resize(spec.ptc_seats());
    entry.root = root;
    entry.justified = entry.unrealized = justified_;
    entry.timely = entry.ptc_timely = true;
    entry.payload = !split();
    if (!split())
        entry.payload_time = entry.state.latest_execution_payload_header.timestamp;
    const auto &bid = anchor.body.signed_execution_payload_bid.message;
    entry.execution = split() ? bid.block_hash : anchor.body.execution_payload.block_hash;
    entry.execution_parent = split() ? bid.parent_block_hash : anchor.body.execution_payload.parent_hash;
    index.emplace(root, 0);
    confirmation_ = {finalized_, finalized_, finalized_, root, root, root, {}};
}
ForkChoice::ForkChoice(const Spec &s, BeaconState boundary, const BeaconBlock &anchor, BeaconState post)
    : ForkChoice(s, std::move(boundary), anchor) {
    auto &entry = entries.front();
    const auto &st = entry.state;
    ensure(s.has(Fork::Fulu) && anchor.slot && st.slot > anchor.slot &&
               st.slot % s.slots_per_epoch == 0 &&
               st.slot - anchor.slot <= std::min<u64>(8192, s.slots_per_historical_root) &&
               s.fork_at(epoch(anchor.slot)) == s.fork && s.fork_at(epoch(st.slot)) == s.fork,
           "expected a missed epoch boundary");
    if (split())
        ensure(st.latest_execution_payload_bid.block_hash != st.latest_block_hash &&
                   post.latest_execution_payload_bid.slot == anchor.slot &&
                   post.latest_execution_payload_bid == anchor.body.signed_execution_payload_bid.message,
               "expected a pending bid after missed slots");
    else
        ensure(post.latest_execution_payload_header ==
                   execution_header(s, anchor.body.execution_payload),
               "anchor execution header mismatch");
    ensure(post.slot == anchor.slot && post.latest_block_header.slot == anchor.slot &&
               post.latest_block_header.state_root == Root{} &&
               hash_tree_root(s, post) == anchor.state_root &&
               latest_root(s, post, anchor.state_root) == entry.root,
           "wrong post-block state");
    // The boundary header commits to the post, but does not authenticate
    // the intervening state changes. Reproduce them once in the checkpoint
    // cache. Envelope signatures and sidecars still use the earlier post.
    const auto trusted = hash_tree_root(s, st);
    entry.state = std::move(post);
    ensure(hash_tree_root(s, checkpoint(finalized_)) == trusted,
           "post-block state does not reproduce checkpoint");
    restored = finalized_;
}
usize ForkChoice::find(const Root &root) const {
    auto it = index.find(root);
    ensure(it != index.end(), "unknown beacon block");
    return it->second;
}
usize ForkChoice::prune() {
    const auto anchor = index.find(finalized_.root);
    if (anchor == index.end() || !contains(justified_.root))
        return 0;
    const auto base = anchor->second;
    // Empty ePBS branches can inherit a payload from several ancestors
    // back. A pending verdict on the anchor's own payload can also need
    // its predecessor when the Engine names the last valid execution hash.
    const auto inherited = prior_payload(base);
    if (entries[base].invalid || entries[base].optimistic)
        return 0;
    if (inherited != none) {
        const auto &p = entries[inherited];
        if (p.optimistic || p.invalid || p.bad_payload || !p.payload)
            return 0;
        // Once p is discarded, this pair is the only witness of its
        // validated execution ancestry through Empty branches.
        const auto &e = entries[base];
        if (split() && (!p.payload_time || p.payload_time != e.inherited_time ||
                        p.execution != e.execution_parent || p.execution != e.state.latest_block_hash))
            return 0;
    }

    // Insertion order is topological. Keep that order so the reverse tally
    // and forward best-child pass can still use the same traversal.
    std::vector<usize> moved(entries.size(), none);
    auto place = [&](usize i) { return i < moved.size() ? moved[i] : none; };
    usize kept = 0;
    for (usize i = base; i < entries.size(); ++i)
        if (i == base || place(entries[i].parent) != none)
            moved[i] = kept++;
    auto stays = [&](const Root &root) {
        auto it = index.find(root);
        return it != index.end() && place(it->second) != none;
    };
    if (!stays(justified_.root))
        return 0;
    auto next_j = future_j, next_f = future_f;
    auto preserve = [&](Checkpoint &next, const Checkpoint &realized) {
        if (next.epoch >= finalized_.epoch && stays(next.root))
            return true;
        if (next.epoch > realized.epoch)
            return false;
        next = realized;
        return true;
    };
    if (!preserve(next_j, justified_) || !preserve(next_f, finalized_))
        return 0;

    // confirm_slot() dereferences observations from earlier epochs and
    // slots. Only replace observations superseded by consensus finality.
    auto observed = confirmation_;
    for (auto cp : {&observed.previous, &observed.current, &observed.greatest}) {
        if (cp->epoch < finalized_.epoch)
            *cp = finalized_;
        else if (!stays(cp->root))
            return 0;
    }
    const auto boundary = first(finalized_.epoch);
    for (auto root : {&observed.previous_head, &observed.current_head, &observed.confirmed}) {
        if (stays(*root))
            continue;
        auto it = index.find(*root);
        if (it == index.end() || entries[it->second].slot >= boundary)
            return 0;
        *root = finalized_.root;
        if (root == &observed.confirmed)
            observed.safe = split() ? entries[base].execution_parent : entries[base].execution;
    }

    const auto removed = entries.size() - kept;
    // Retain only enough evidence to detect a second proposal, including
    // a sibling that first arrives after this call.
    const auto oldest = entries[base].slot;
    auto start = prior_proposals.lower_bound({oldest, 0});
    decltype(prior_proposals) proposals(start, prior_proposals.end());
    for (usize i = 0; i < entries.size(); ++i) {
        const auto &e = entries[i];
        if (moved[i] == none && e.slot >= oldest)
            proposals[{e.slot, e.proposer}] |= e.ptc_timely;
    }
    std::vector<decltype(checkpoints)::iterator> stale;
    for (auto it = checkpoints.begin(); it != checkpoints.end(); ++it)
        if (it->first.second < finalized_.epoch || !stays(it->first.first))
            stale.push_back(it);

    // All validation and allocation precede mutation. Discard the common
    // prefix cheaply and move only entries following a hole in the deque.
    static_assert(std::is_nothrow_move_assignable_v<Entry>);
    for (auto it : stale)
        checkpoints.erase(it);
    if (!removed)
        return 0;
    for (auto it = index.begin(); it != index.end();) {
        auto dest = place(it->second);
        if (dest == none)
            it = index.erase(it);
        else {
            it->second = dest;
            ++it;
        }
    }
    for (usize i = 0; i < base; ++i)
        entries.pop_front();
    for (usize i = 0; i < entries.size(); ++i) {
        auto dest = moved[base + i];
        if (dest == none)
            continue;
        entries[i].parent = place(entries[i].parent);
        if (dest != i)
            entries[dest] = std::move(entries[i]);
    }
    while (entries.size() > kept)
        entries.pop_back();
    entries.front().kind = pending;
    for (auto &m : messages)
        if (m.place != none) {
            m.place = place(m.place);
            m.detached = m.place == none;
        }
    boosted = place(boosted);
    prior_proposals.swap(proposals);
    future_j = next_j;
    future_f = next_f;
    confirmation_ = observed;
    scores.clear();
    dirty = true;
    return removed;
}
usize ForkChoice::ancestor(usize i, u64 target) const {
    while (i != none && entries[i].slot > target)
        i = entries[i].parent;
    return i;
}
bool ForkChoice::descends(usize i, const Checkpoint &cp) const {
    auto found = ancestor(i, first(cp.epoch));
    return found != none && entries[found].root == cp.root;
}
BeaconState &ForkChoice::checkpoint(const Checkpoint &cp) {
    auto &st = entries[find(cp.root)].state;
    const auto start = first(cp.epoch);
    if (st.slot >= start)
        return st;
    auto key = std::pair(cp.root, cp.epoch);
    auto it = checkpoints.find(key);
    if (it == checkpoints.end()) {
        auto copy = st;
        Shared shared;
        Step(spec, copy, shared).process_slots(start);
        it = checkpoints.emplace(key, std::move(copy)).first;
    }
    return it->second;
}
BeaconState &ForkChoice::transition_state(usize i) {
    auto &e = entries[i];
    if (restored && *restored == finalized_ && e.root == restored->root)
        return checkpoint(*restored);
    return e.state;
}
void ForkChoice::update(Checkpoint j, Checkpoint f) {
    advance(justified_, j);
    advance(finalized_, f);
    dirty = true;
}
void ForkChoice::tick(u64 ms) {
    if (ms < now)
        return;
    const auto old = slot();
    now = ms;
    if (slot() != old) {
        boosted = none;
        dirty = true;
        if (epoch(old) != epoch(slot()))
            update(future_j, future_f);
    }
}
void ForkChoice::stop(const AttesterSlashing &slashing) {
    const auto &a = slashing.attestation_1.attesting_indices.items();
    const auto &b = slashing.attestation_2.attesting_indices.items();
    for (auto id : a)
        if (std::binary_search(b.begin(), b.end(), id)) {
            if (id >= messages.size())
                messages.resize(id + 1);
            messages[id].equivocating = true;
        }
    dirty = true;
}
void ForkChoice::slash(const AttesterSlashing &slashing) {
    auto &a = slashing.attestation_1;
    auto &b = slashing.attestation_2;
    ensure(is_slashable_data(a.data, b.data), "not conflicting votes");
    Shared shared;
    Step st(spec, transition_state(find(justified_.root)), shared);
    st.check_indexed_attestation(a);
    st.check_indexed_attestation(b);
    st.settle();
    stop(slashing);
}
std::span<const u64> ForkChoice::VoteCommittees::get(Step &st, const Root &block, u64 slot,
                                                     u64 committee) {
    const auto epoch = st.epoch_of(slot);
    const auto decision = st.decision_root(epoch);
    ensure(decision.has_value(), "unknown committee epoch");
    const Key key{block, *decision, st.state.slot, slot, epoch, st.s.fork};
    if (source != key) {
        const auto &all = st.committees(epoch);
        ensure(committee < all.per_slot, "there is no such committee");
        // Retain only the slot's indices. The shuffle, validator caches and
        // state references belong to this call and cannot survive pruning.
        std::vector<std::vector<u64>> next;
        next.reserve(all.per_slot);
        for (u64 i = 0; i < all.per_slot; ++i) {
            const auto group = all.get(st.s, slot, i);
            next.emplace_back(group.begin(), group.end());
        }
        members = std::move(next);
        source = key;
    }
    ensure(committee < members.size(), "there is no such committee");
    return members[committee];
}
usize ForkChoice::vote_head(const AttestationData &d, bool included) const {
    auto e = epoch(slot());
    ensure(included || d.target.epoch == e || d.target.epoch == saturating_sub(e, 1),
           "attestation epoch outside window");
    ensure(d.target.epoch == epoch(d.slot) && contains(d.target.root), "invalid attestation target");
    auto i = find(d.beacon_block_root);
    const auto &b = entries[i];
    ensure(b.slot <= d.slot && slot() > d.slot && descends(i, d.target),
           "vote does not match branch or clock");
    if (split())
        ensure(!d.index || (d.index == 1 && b.slot < d.slot && b.payload), "unknown voted payload");
    return i;
}
void ForkChoice::attest(const SingleAttestation &a) {
    const auto &d = a.data;
    ensure(spec.has(Fork::Electra) && (split() || !d.index), "invalid single attestation index");
    const auto head = vote_head(d, false);
    Shared shared;
    Step st(spec, checkpoint(d.target), shared);
    // The subnet check used the gossip head. Independently establish that
    // this validator belongs to the named committee on the target branch.
    const auto members = target_committees.get(st, d.target.root, d.slot, a.committee_index);
    ensure(std::find(members.begin(), members.end(), a.attester_index) != members.end(),
           "single attester outside target committee");
    IndexedAttestation indexed;
    indexed.data = d;
    indexed.attesting_indices.push_back(a.attester_index);
    if (spec.has(Fork::Izar))
        indexed.pq_signatures.push_back(a.pq_signature);
    else
        indexed.signature = a.signature;
    st.check_indexed_attestation(indexed);
    st.settle();
    record_vote(head, d, indexed.attesting_indices.items());
}
void ForkChoice::attest(const Attestation &a) {
    const auto &d = a.data;
    const auto i = vote_head(d, false);
    Shared shared;
    Step st(spec, checkpoint(d.target), shared);
    auto indexed = st.index_attestation(a);
    st.check_indexed_attestation(indexed);
    st.settle();
    record_vote(i, d, indexed.attesting_indices.items());
}
void ForkChoice::included_votes(const BeaconBlock &b, BeaconState &post, Shared &shared) {
    if (b.body.attestations.empty())
        return;
    Step st(spec, post, shared);
    for (const auto &a : b.body.attestations.items()) {
        try {
            const auto i = vote_head(a.data, true);
            const auto ids = st.attesters(a);
            record_vote(i, a.data, ids);
        } catch (const Invalid &) {
            // A valid included vote may name a branch still unknown locally.
        }
    }
}
void ForkChoice::record_vote(usize i, const AttestationData &d, std::span<const u64> ids) {
    for (auto id : ids) {
        if (id >= messages.size())
            messages.resize(id + 1);
        auto &m = messages[id];
        if (!m.equivocating && ((m.place == none && !m.detached) ||
                                (split() ? m.slot < d.slot : epoch(m.slot) < d.target.epoch)))
            m = {i, d.slot, d.index == 1, false, false};
    }
    dirty = true;
}
void ForkChoice::merge(const BeaconBlock &b) const {
    auto &hash = b.body.execution_payload.parent_hash;
    if (spec.terminal_block_hash != Root{}) {
        ensure(epoch(b.slot) >= spec.terminal_block_hash_activation_epoch &&
                   hash == spec.terminal_block_hash,
               "wrong terminal block");
        return;
    }
    auto reached = [&](const Root &id) -> bool {
        ensure(work.contains(id), "missing proof of work ancestor");
        auto difficulty = work.at(id).total_difficulty, limit = spec.terminal_total_difficulty;
        return !std::lexicographical_compare(difficulty.rbegin(), difficulty.rend(), limit.rbegin(),
                                             limit.rend());
    };
    ensure(reached(hash), "terminal difficulty not reached");
    auto &prev = work.at(hash).parent_hash;
    ensure(prev == Root{} || !reached(prev), "passed terminal block");
}
void ForkChoice::block(const SignedBeaconBlock &signed_block, bool available,
                       const ValidatePayload &execute) {
    const auto &b = signed_block.message;
    auto root = hash_tree_root(spec, b);
    if (contains(root)) {
        // A previously unknown vote target may now be present.
        Shared shared;
        included_votes(b, entries[find(root)].state, shared);
        return;
    }
    auto parent = find(b.parent_root);
    const auto &prev = entries[parent];
    ensure(!prev.invalid && b.slot <= slot() && b.slot > prev.slot && b.slot > first(finalized_.epoch) &&
               descends(parent, finalized_),
           "block outside finalized branch or clock");
    ensure(spec.permits_attester_slashings(b.slot) || b.body.attester_slashings.empty(),
           "disabled attester slashing");
    ensure(available, "block data missing");
    if (spec.fork == Fork::Bellatrix &&
        prev.state.latest_execution_payload_header == zero<ExecutionPayloadHeader>(spec) &&
        b.body.execution_payload != zero<ExecutionPayload>(spec))
        merge(b);
    usize kind = pending;
    if (split()) {
        kind = b.body.signed_execution_payload_bid.message.parent_block_hash == prev.execution ? 1 : 0;
        ensure(!kind || prev.payload, "missing parent payload");
    }
    Shared shared;
    auto state = transition_state(parent);
    // Unlike shuffles, validated points are reusable across sibling branches.
    // sum_indices compares the entire compressed key, including its sign.
    shared.swap_signers(block_signers);
    // Only direct children inherit the last block's validator indices.
    // Full key checks on hits cannot detect a stale miss on a sibling.
    // Borrow by swap so a failed transition leaves no speculative entries.
    if (shuffle_parent == b.parent_root) {
        shared.cache.swap(recent_shuffles);
        shared.swap_index(block_index);
    } else {
        recent_shuffles.clear();
        block_index = {};
    }
    Step transition(spec, state, shared);
    transition.apply(signed_block);
    bool syncing = false;
    if (transition.payload_request) {
        ensure(has_whole_transactions(transition.payload_request->execution_payload),
               "empty transaction");
        ensure(bool(execute), "no Engine verdict");
        auto answer = execute(spec, *transition.payload_request);
        if (answer.status == Verdict::Rejected) {
            if (answer.latest_valid && prev.execution != *answer.latest_valid)
                verdict(prev.root, answer);
            throw Invalid("execution payload invalid");
        }
        syncing = answer.status == Verdict::Syncing;
    }
    const bool timely = b.slot == slot() && into_slot() < due(split() ? spec.attestation_due_bps_gloas
                                                                      : spec.attestation_due_bps);
    bool boost = timely && boosted == none;
    if (boost) {
        auto duty = saturating_sub(first(saturating_sub(epoch(slot()), spec.min_seed_lookahead)), 1);
        boost = ancestor(best(), duty) == ancestor(parent, duty);
    }
    remember(root, b, std::move(state), parent, kind, timely);
    entries.back().optimistic = syncing;
    if (!syncing && !split() && prev.optimistic)
        verdict(prev.root, {Verdict::Valid});
    if (boost)
        boosted = entries.size() - 1;
    for (const auto &a : b.body.payload_attestations.items()) {
        if (!contains(a.data.beacon_block_root))
            continue;
        auto &target = entries[find(a.data.beacon_block_root)];
        if (a.data.slot != target.state.slot)
            continue;
        Step st(spec, entries.back().state, shared);
        for (auto member : st.payload_attesters(a))
            record(target, member, a.data);
    }
    for (auto &slashing : b.body.attester_slashings.items())
        stop(slashing);
    // Rebind to the stored post-state after the move. Cached committees own
    // their indices and are keyed by epoch and decision root, but omit the fork.
    if (transition.s.fork != spec.fork)
        shared.cache.clear();
    included_votes(b, entries.back().state, shared);
    // Retain at most two epochs. Failed transitions and fork upgrades never
    // publish their cache, even if validation populated part of it.
    if (transition.s.fork == spec.fork) {
        while (shared.cache.size() > 2)
            shared.cache.pop_front();
        recent_shuffles.swap(shared.cache);
        shuffle_parent = root;
        // Through Heze, validator public keys are immutable after admission.
        // Izar can replace keys and uses a different lookup domain.
        if (!spec.has(Fork::Izar))
            shared.swap_index(block_index);
        shared.swap_signers(block_signers);
    }
}
void ForkChoice::remember(const Root &root, const BeaconBlock &block, BeaconState &&state, usize parent,
                          usize kind, bool timely) {
    auto j = state.current_justified_checkpoint, f = state.finalized_checkpoint;
    auto prev = state.previous_justified_checkpoint;
    auto bits = state.justification_bits;
    Shared shared;
    Step(spec, state, shared).process_justification_and_finalization();
    auto uj = state.current_justified_checkpoint, uf = state.finalized_checkpoint;
    state.current_justified_checkpoint = j;
    state.previous_justified_checkpoint = prev;
    state.finalized_checkpoint = f;
    state.justification_bits = std::move(bits);
    auto place = entries.size();
    auto &entry = entries.emplace_back();
    if (split())
        entry.votes.resize(spec.ptc_seats());
    entry.root = root;
    entry.parent = parent;
    entry.kind = kind;
    entry.state = std::move(state);
    entry.justified = j;
    entry.unrealized = uj;
    entry.slot = block.slot;
    entry.proposer = block.proposer_index;
    entry.timely = timely;
    entry.ptc_timely = slot() == block.slot && into_slot() < due(spec.payload_attestation_due_bps);
    entry.payload = !split();
    if (split()) {
        const auto &prev = entries[parent];
        entry.inherited_time = kind == usize(Branch::Full) ? prev.payload_time : prev.inherited_time;
    } else
        entry.payload_time = entry.state.latest_execution_payload_header.timestamp;
    const auto &bid = block.body.signed_execution_payload_bid.message;
    entry.execution = split() ? bid.block_hash : block.body.execution_payload.block_hash;
    entry.execution_parent = split() ? bid.parent_block_hash : block.body.execution_payload.parent_hash;
    index.emplace(root, place);
    update(j, f);
    advance(future_j, uj);
    advance(future_f, uf);
    if (epoch(entry.slot) < epoch(slot()))
        update(uj, uf);
}
void ForkChoice::record(Entry &e, u64 id, const PayloadAttestationData &data) {
    Shared cache;
    Step st(spec, e.state, cache);
    auto &ptc = st.ptc(data.slot);
    ensure(ptc.size() == e.votes.size(), "invalid payload committee");
    for (usize i = 0; i < ptc.size(); ++i)
        if (ptc[i] == id)
            e.votes[i] = {{data.payload_present, data.blob_data_available}};
    dirty = true;
}
void ForkChoice::payload_vote(const PayloadAttestationMessage &m) {
    ensure(split(), "unexpected payload vote");
    auto &e = entries[find(m.data.beacon_block_root)];
    if (m.data.slot != e.state.slot)
        return;
    ensure(m.data.slot == slot(), "late payload vote");
    Shared cache;
    Step st(spec, e.state, cache);
    auto &members = st.ptc(m.data.slot).items();
    ensure(std::find(members.begin(), members.end(), m.validator_index) != members.end(),
           "not a payload committee member");
    if (spec.has(Fork::Izar))
        st.expect_pq(st.validator(m.validator_index).pq().pq_pubkey,
                     st.message(m.data, DOMAIN_PTC_ATTESTER, epoch(m.data.slot)), m.pq_signature);
    else
        st.expect_payload_attesters(std::span(&m.validator_index, 1), m.data, m.signature);
    st.settle();
    record(e, m.validator_index, m.data);
}
void ForkChoice::envelope(const SignedExecutionPayloadEnvelope &signed_payload, bool available,
                          const ValidatePayload &execute) {
    ensure(split() && available && bool(execute), "payload missing or unsupported");
    auto root = signed_payload.message.beacon_block_root;
    auto &e = entries[find(root)];
    Shared shared;
    Step st(spec, e.state, shared);
    auto request = verify_envelope(st, signed_payload, root);
    ensure(!e.invalid && !e.bad_payload, "invalid payload branch");
    auto answer = execute(spec, request);
    ensure(answer.status != Verdict::Rejected, "invalid payload envelope");
    e.builder_exits = signed_payload.message.execution_requests.builder_exits.to_vec();
    e.payload_time = request.execution_payload.timestamp;
    e.payload = true;
    e.optimistic = true;
    verdict(root, answer);
    dirty = true;
}
usize ForkChoice::prior_payload(usize i) const {
    while (i != none && entries[i].kind == usize(Branch::Empty))
        i = entries[i].parent;
    return i == none ? none : entries[i].parent;
}
bool ForkChoice::optimistic(const Root &r) const {
    auto i = find(r);
    auto p = prior_payload(i);
    return entries[i].optimistic || (p != none && entries[p].optimistic);
}
bool ForkChoice::optimistic(const Root &r, Branch branch) const {
    ensure(usize(branch) <= pending, "unknown payload branch");
    if (!split())
        return optimistic(r);
    auto i = find(r);
    if (branch == Branch::Full)
        return entries[i].optimistic;
    auto p = prior_payload(i);
    return p != none && entries[p].optimistic;
}
void ForkChoice::verdict(const Root &r, Verdict answer) {
    auto place = find(r);
    if (answer.status == Verdict::Syncing)
        return;
    if (answer.status == Verdict::Valid) {
        while (place != none && entries[place].optimistic) {
            entries[place].optimistic = false;
            place = prior_payload(place);
        }
        return;
    }
    // An INVALID reply may invalidate several optimistic ancestors. A hash
    // outside this history supplies no evidence against earlier ancestors.
    auto first = place;
    if (answer.latest_valid) {
        while (true) {
            auto parent = prior_payload(first);
            bool matches;
            if (parent != none)
                matches = entries[parent].execution == *answer.latest_valid;
            else {
                // An Empty branch can share the verified execution parent
                // retained by prune(). A fresh checkpoint has no inherited time.
                const auto &e = entries[first], &anchor = entries.front();
                matches = split() && anchor.inherited_time &&
                          e.inherited_time == anchor.inherited_time &&
                          e.execution_parent == anchor.execution_parent &&
                          e.execution_parent == *answer.latest_valid;
            }
            if (parent == none || !entries[parent].optimistic || matches) {
                if (*answer.latest_valid != Root{} && !matches)
                    first = place;
                break;
            }
            first = parent;
        }
    }
    if (!entries[first].optimistic)
        return;
    for (usize i = first; i < entries.size(); ++i) {
        auto &e = entries[i];
        if (i > first) {
            const auto &p = entries[e.parent];
            if (!p.invalid && !(p.bad_payload && e.kind == usize(Branch::Full)))
                continue;
        }
        e.invalid = i != first || !split();
        e.bad_payload = true;
        e.payload = false;
        e.optimistic = false;
        if (e.invalid && boosted == i)
            boosted = none;
    }
    dirty = true;
}
bool ForkChoice::equivocation(usize i, bool timely_only) const {
    auto &e = entries[i];
    auto prior = prior_proposals.find({e.slot, e.proposer});
    if (prior != prior_proposals.end() && (!timely_only || prior->second))
        return true;
    for (auto &other : entries)
        if (&other != &e && other.proposer == e.proposer && other.slot == e.slot &&
            (!timely_only || other.ptc_timely))
            return true;
    return false;
}
void ForkChoice::refresh_balances() {
    // As in Lighthouse's JustifiedBalances, eligibility and effective
    // balance are properties of the checkpoint. A missed boundary can
    // reuse a block root at another epoch, so compare both fields.
    if (balance_source == justified_)
        return;
    auto &st = checkpoint(justified_);
    const auto &validators = st.validators;
    std::vector<bool> core;
    if (spec.has(Fork::Izar)) {
        Shared cache;
        auto &set = Step(spec, st, cache).attesting_set(epoch(st.slot));
        core.resize(validators.size());
        for (auto i : set.core.items())
            if (i < core.size())
                core[i] = true;
    }
    // Reuse the allocation. A failure must leave no valid key for a
    // partially rebuilt list. Keep full Gwei values without rounding.
    balance_source.reset();
    voting_balances.clear();
    u64 total = 0;
    for (usize i = 0; i < validators.size(); ++i) {
        const auto &v = validators.lookup(i);
        if (v.slashed || (spec.has(Fork::Izar) ? !core[i] : !is_active(v, justified_.epoch)))
            continue;
        total = add(total, v.effective_balance);
        if (v.effective_balance)
            voting_balances.emplace_back(i, v.effective_balance);
    }
    per_slot = std::max(total, spec.effective_balance_increment) / spec.slots_per_epoch;
    balance_source = justified_;
}
void ForkChoice::tally() {
    if (!dirty)
        return;
    scores.assign(entries.size(), {});
    refresh_balances();
    // Messages, equivocations and proposer boost remain live on each tally.
    for (const auto &[i, balance] : voting_balances) {
        if (i >= messages.size())
            break;
        const auto &m = messages[i];
        if (m.place == none || m.equivocating)
            continue;
        auto &w = scores[m.place].weight;
        w[pending] += balance;
        if (split() && m.slot > entries[m.place].slot)
            w[m.full] += balance;
    }
    for (usize i = entries.size(); i-- > 0;) {
        const auto &entry = entries[i];
        auto &score = scores[i];
        if (entry.invalid)
            continue;
        auto source = epoch(slot()) > epoch(entry.slot) ? entry.unrealized.epoch : entry.justified.epoch;
        bool viable = (!finalized_.epoch || descends(i, finalized_)) &&
                      (!justified_.epoch || source == justified_.epoch || source + 2 >= epoch(slot()));
        if (split()) {
            score.viable[0] |= !score.children[0] && viable;
            score.viable[1] |= !score.children[1] && viable;
            score.viable[1] &= entry.payload;
            score.viable[pending] = score.viable[0] || score.viable[1];
        } else
            score.viable[pending] |= !score.children[pending] && viable;
        if (entry.parent == none)
            continue;
        auto &up = scores[entry.parent];
        up.children[entry.kind] = true;
        up.viable[entry.kind] |= score.viable[pending];
        up.weight[pending] += score.weight[pending];
        if (split())
            up.weight[entry.kind] += score.weight[pending];
    }
    if (boosted != none) {
        auto parent = entries[boosted].parent;
        bool suppressed =
            parent != none && split() && entries[parent].slot + 1 == entries[boosted].slot &&
            scores[parent].weight[pending] < per_slot * spec.reorg_head_weight_threshold / 100 &&
            equivocation(parent, true);
        if (!suppressed) {
            auto bonus = per_slot * spec.proposer_score_boost / 100;
            for (usize i = boosted; i != none; i = entries[i].parent) {
                scores[i].weight[pending] += bonus;
                if (split() && entries[i].parent != none)
                    scores[entries[i].parent].weight[entries[i].kind] += bonus;
            }
        }
    }
    for (usize i = 1; i < entries.size(); ++i)
        if (scores[i].viable[pending]) {
            auto &e = entries[i];
            auto &winner = scores[e.parent].best[e.kind];
            if (winner == none || std::tie(scores[i].weight[pending], e.root) >
                                      std::tie(scores[winner].weight[pending], entries[winner].root))
                winner = i;
        }
    dirty = false;
}
u64 ForkChoice::weight(usize i, usize status) const {
    if (status != pending && entries[i].slot + 1 == slot())
        return 0;
    return scores[i].weight[status];
}
usize ForkChoice::status(usize i) const {
    if (!split())
        return pending;
    auto &w = scores[i];
    if (!w.viable[1])
        return 0;
    if (!w.viable[0] || weight(i, 1) > weight(i, 0))
        return 1;
    if (weight(i, 0) > weight(i, 1))
        return 0;
    usize present = 0, available = 0, cast = 0;
    auto &votes = entries[i].votes;
    for (auto &vote : votes)
        if (vote) {
            ++cast;
            present += vote->first;
            available += vote->second;
        }
    auto margin = votes.size() * spec.proposer_score_boost / 100;
    bool clear = !spec.has(Fork::Izar) || (2 * present > cast + margin && 2 * available > cast + margin);
    if (clear && present > votes.size() / 2 && available > votes.size() / 2)
        return 1;
    return !(entries[i].slot + 1 == slot() && boosted != none && entries[boosted].parent == i &&
             entries[boosted].kind == 0);
}
usize ForkChoice::best() {
    tally();
    auto i = find(justified_.root);
    while (true) {
        auto child = scores[i].best[status(i)];
        if (child == none)
            return i;
        i = child;
    }
}
Tip ForkChoice::head() {
    auto i = best(), kind = status(i);
    return {entries[i].root, Branch(kind), weight(i, kind)};
}
ForkchoiceUpdate ForkChoice::execution_update() {
    return execution_update_impl(false);
}
ForkchoiceUpdate ForkChoice::confirmed_execution_update() {
    return execution_update_impl(true);
}
ForkchoiceUpdate ForkChoice::execution_update_impl(bool confirmed) {
    const auto i = best(), kind = status(i);
    const auto &selected = entries[i];
    ensure(spec.has(Fork::Bellatrix) && scores[i].viable[kind] && selected.root != Root{},
           "no viable execution head");
    auto checked_hash = [&](usize place, bool own) {
        const auto &e = entries[place];
        const auto &hash = !split() ? e.state.latest_execution_payload_header.block_hash
                           : own    ? e.state.latest_execution_payload_bid.block_hash
                                    : e.state.latest_block_hash;
        ensure(!e.invalid && hash != Root{} && (own || !e.slot || hash == e.execution_parent),
               "unavailable execution commitment");
        // The parent may predate the trusted anchor. Otherwise require its
        // actual verdict, including across any number of skipped bids.
        const auto dependency = own ? place : prior_payload(place);
        if (dependency != none) {
            const auto &p = entries[dependency];
            ensure(!p.optimistic, "optimistic execution dependency");
            ensure(p.payload && !p.invalid && !p.bad_payload && p.execution == hash,
                   "unavailable execution payload");
        }
        return hash;
    };
    const bool own = !split() || kind == usize(Branch::Full);
    const auto hash = checked_hash(i, own);
    const auto time = own ? selected.payload_time : selected.inherited_time;
    // In particular, EL genesis may have preceded beacon genesis. A trusted
    // ePBS checkpoint alone cannot establish the previous payload's time.
    ensure(time.has_value(), "unknown execution payload timestamp");
    // Keep Bellatrix's zero finalized label until post-genesis finality,
    // even when a genesis ePBS bid already commits to a safe EL parent.
    const auto final = finalized_.epoch ? checked_hash(find(finalized_.root), !split()) : Root{};
    if (!confirmed)
        return {hash, final, final, *time};
    ensure(observed_tip && *observed_tip == std::pair{slot(), Branch(kind)} &&
               confirmation_.current_head == selected.root,
           "stale fork-choice observation");
    const auto at = find(confirmation_.confirmed);
    const auto &safe = entries[at];
    ensure(ancestor(i, safe.slot) == at && descends(at, finalized_),
           "confirmed root outside finalized head ancestry");
    // The genesis beacon block may carry a zero execution commitment. In
    // ePBS the safe commitment is the bid's parent, even for a Full head.
    const auto commitment = split() ? safe.execution_parent : safe.execution;
    ensure(confirmation_.safe == commitment &&
               ((!safe.slot && commitment == Root{}) || checked_hash(at, !split()) == commitment),
           "unavailable confirmed execution commitment");
    return {hash, commitment, final, *time};
}
AttestationData ForkChoice::attestation_data() {
    const auto current = slot(), target_epoch = epoch(current), boundary = first(target_epoch);
    ensure(spec.has(Fork::Electra) && spec.fork_at(target_epoch) == spec.fork,
           "attestation outside active fork");
    const auto i = best(), kind = status(i);
    const auto &e = entries[i];
    ensure(!e.invalid && scores[i].viable[kind] && e.root != Root{}, "no viable attestation head");
    const auto &st = transition_state(i);
    ensure(e.slot <= st.slot && st.slot <= current &&
               current - st.slot <= spec.slots_per_historical_root,
           "attestation head outside history");

    // A same-slot vote supports the pending node, even if its envelope arrived.
    const auto selected = split() && e.slot == current ? Branch::Pending : Branch(kind);
    ensure(!optimistic(e.root, selected), "optimistic attestation branch");
    const bool full = selected == Branch::Full;
    ensure(!full || (e.payload && !e.bad_payload), "unavailable attestation payload");

    // Only epoch transitions can change the source during skipped slots. Avoid
    // copying the head on the regular path, including skips within its epoch.
    auto source = st.current_justified_checkpoint;
    if (st.slot < boundary) {
        auto advanced = st;
        Shared shared;
        Step(spec, advanced, shared).process_slots(boundary);
        source = advanced.current_justified_checkpoint;
    }
    Root target = e.root;
    if (e.slot > boundary) {
        ensure(st.slot - boundary <= spec.slots_per_historical_root, "epoch boundary outside history");
        target = st.block_roots.value_at(boundary % spec.slots_per_historical_root);
    }
    ensure(target != Root{} && source.epoch <= target_epoch, "invalid attestation checkpoints");
    return {current, u64(full), e.root, source, {target_epoch, target}};
}
Root ForkChoice::proposer_head() {
    auto i = best();
    auto &e = entries[i];
    if (e.parent == none || i == boosted || e.slot + 1 != slot())
        return e.root;
    auto &p = entries[e.parent];
    const bool weak = scores[i].weight[pending] < per_slot * spec.reorg_head_weight_threshold / 100;
    bool late = !e.timely && (spec.has(Fork::Fulu) || slot() % spec.slots_per_epoch != 0) &&
                e.unrealized == p.unrealized &&
                epoch(slot()) <= finalized_.epoch + spec.reorg_max_epochs_since_finalization &&
                p.slot + 1 == e.slot && into_slot() <= due(spec.proposer_reorg_cutoff_bps) &&
                scores[e.parent].weight[pending] > per_slot * spec.reorg_parent_weight_threshold / 100;
    return weak && (late || equivocation(i)) ? p.root : e.root;
}
std::vector<Tip> ForkChoice::leaves() {
    tally();
    std::vector<Tip> tips;
    auto j = find(justified_.root);
    for (usize i = j; i < entries.size(); ++i) {
        if (ancestor(i, entries[j].slot) != j)
            continue;
        for (auto k : split() ? std::vector<usize>{0, 1} : std::vector<usize>{pending})
            if (scores[i].viable[k] && !scores[i].children[k])
                tips.push_back({entries[i].root, Branch(k), weight(i, k)});
    }
    return tips;
}
} // namespace cl
