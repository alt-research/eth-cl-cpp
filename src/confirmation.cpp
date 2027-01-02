// SPDX-License-Identifier: GPL-3.0-only
// Ethereum fast confirmation, adapted from eth-cl-rattle fork_choice/confirmation.
#include "cl/fork_choice.hpp"
namespace cl {
namespace {
struct BalanceView {
    // Slashed balances contribute to possible weight but never to votes.
    // Keep one exact Gwei amount per validator, even on a missed boundary.
    std::vector<u64> all, scores;
    std::vector<bool> slashed;
    u64 total = 0, per_slot = 0;
    u64 voting(usize id) const { return slashed[id] ? 0 : all[id]; }
};
struct Weight {
    u64 total = 0, known = 0;
    u64 dishonest(u64 percent) const { return saturating_sub(total / 100 * percent, known); }
};
} // namespace
// The caller invokes this at the observation point of each slot. This keeps
// candidate confirmation separate from the consensus finality checkpoint.
const Confirmation &ForkChoice::confirm_slot() {
    const auto percent = spec.confirmation_byzantine_threshold;
    ensure(percent <= 100, "invalid confirmation threshold");
    auto c = confirmation_;
    auto h = best();
    const auto current = slot(), e = epoch(current), slots = spec.slots_per_epoch;
    const auto end = saturating_sub(current, 1);
    const bool boundary = current % slots == 0;
    const bool izar = spec.has(Fork::Izar);
    c.previous_head = c.current_head;
    c.current_head = entries[h].root;
    if ((current + 1) % slots == 0)
        c.greatest = future_j;
    if (boundary) {
        c.previous = c.current;
        c.current = c.greatest;
    }
    auto recent = [&](u64 value) { return value + 1 >= e; };
    auto when = [&](usize i) { return epoch(entries[i].slot); };
    auto extends = [&](usize i, usize base) { return ancestor(i, entries[base].slot) == base; };
    auto source_recent = [&](usize i) {
        auto &n = entries[i];
        return (e > when(i) ? n.unrealized.epoch : n.justified.epoch) + 2 >= e;
    };
    auto path = [&](usize tip, usize base) {
        std::vector<usize> chain;
        if (base == none)
            return chain;
        while (tip != base) {
            if (tip == none) {
                chain.clear();
                return chain;
            }
            chain.push_back(tip);
            tip = entries[tip].parent;
        }
        std::reverse(chain.begin(), chain.end());
        return chain;
    };
    auto balances = [&](const Checkpoint &cp) {
        auto &state = checkpoint(cp);
        auto &v = state.validators;
        BalanceView b;
        b.all.resize(v.size());
        b.slashed.resize(v.size());
        b.scores.resize(entries.size());
        u64 active = 0;
        const auto at_epoch = epoch(state.slot);
        auto count = [&](usize i) {
            if (i >= v.size())
                return;
            // Read sparse checkpoint pages without flattening the registry.
            const auto &validator = v.lookup(i);
            if (!izar && !is_active(validator, at_epoch))
                return;
            auto amount = validator.effective_balance;
            b.all[i] = amount;
            b.total = add(b.total, amount);
            if (validator.slashed) {
                b.slashed[i] = true;
                return;
            }
            active = add(active, amount);
            if (i < messages.size() && !messages[i].equivocating && messages[i].place != none)
                b.scores[messages[i].place] += amount;
        };
        if (izar) {
            Shared shared;
            Step step(spec, state, shared);
            for (auto id : step.attesting_set(at_epoch).core.items())
                count(id);
        } else
            for (usize i = 0; i < v.size(); ++i)
                count(i);
        b.per_slot = std::max(active, spec.effective_balance_increment) / slots;
        b.total = std::max(b.total, spec.effective_balance_increment);
        for (usize i = entries.size(); i-- > 1;)
            b.scores[entries[i].parent] += b.scores[i];
        return b;
    };
    Shared committee_cache;
    // Like Lighthouse's shuffling cache, reuse the block import's work.
    // Step still checks epoch and decision root. Izar reads per-slot
    // checkpoints instead of this head state, so keep those lookups local.
    const bool borrow = !izar && shuffle_parent == entries[h].root;
    if (borrow)
        committee_cache.cache.swap(recent_shuffles);
    std::map<u64, std::vector<u64>> committees;
    auto members = [&](u64 first_slot, u64 last_slot, const auto &apply) {
        if (last_slot < first_slot)
            return;
        std::vector<bool> seen;
        for (auto t = first_slot; t <= last_slot; ++t) {
            auto [it, inserted] = committees.try_emplace(t);
            if (inserted) {
                auto i = izar ? ancestor(h, t) : h;
                ensure(i != none, "committee before anchor");
                auto &state = izar ? checkpoint({epoch(t), entries[i].root}) : entries[i].state;
                Step step(spec, state, committee_cache);
                it->second = step.slot_committee(t);
            }
            for (auto id : it->second) {
                if (id >= seen.size())
                    seen.resize(id + 1);
                if (!seen[id]) {
                    seen[id] = true;
                    apply(id);
                }
            }
        }
    };
    auto equiv = [&](usize id) { return id < messages.size() && messages[id].equivocating; };
    auto weigh = [&](const BalanceView &b, u64 start, u64 last, bool span = true) {
        Weight w;
        if (start > last)
            return w;
        members(start, last, [&](usize id) {
            if (id >= b.all.size())
                return;
            w.total += b.all[id];
            if (equiv(id))
                w.known += b.all[id];
        });
        if (span && !izar && epoch(start + slots - 1) < epoch(last + 1))
            w.total = b.total;
        else
            w.total = std::max(w.total, spec.effective_balance_increment);
        return w;
    };
    auto one_confirmed = [&](const BalanceView &b, usize i) {
        auto &block = entries[i];
        auto p = block.parent;
        ensure(p != none, "cannot confirm before anchor");
        auto start = entries[p].slot + 1;
        auto possible = weigh(b, start, end).total;
        u64 discount = 0;
        if (start < block.slot) {
            auto last = block.slot - 1;
            members(start, last, [&](usize id) {
                if (id >= messages.size() || id >= b.all.size())
                    return;
                auto &m = messages[id];
                if (!m.equivocating && m.place == p &&
                    (!split() || m.slot <= entries[p].slot || usize(m.full) == block.kind))
                    discount += b.voting(id);
            });
            discount = saturating_sub(discount, weigh(b, start, last).dishonest(percent));
        }
        auto since = when(i) > when(p) ? first(when(i)) : block.slot;
        auto dishonest = weigh(b, since, end).dishonest(percent);
        auto boost = b.per_slot * spec.proposer_score_boost / 100;
        auto threshold = (add(add(subtract(possible, discount), boost), multiply(dishonest, 2))) / 2;
        return b.scores[i] > threshold;
    };
    const auto target = ancestor(h, first(e));
    std::optional<std::pair<u64, u64>> cached;
    auto support = [&]() {
        if (!cached) {
            auto b = balances({e, entries[h].root});
            auto weight = weigh(b, first(e), end, false);
            u64 votes = 0;
            for (usize i = 0; i < std::min(b.all.size(), messages.size()); ++i) {
                auto &m = messages[i];
                if (m.place != none && !m.equivocating && epoch(m.slot) == e &&
                    (target == none || ancestor(m.place, first(e)) == target))
                    votes += b.voting(i);
            }
            auto left = saturating_sub(b.total, weight.total) / 100 * (100 - percent);
            cached = {{add(saturating_sub(votes, weight.dishonest(percent)), left), b.total}};
        }
        return *cached;
    };
    auto no_conflict = [&]() {
        if (future_j.epoch == e && target != none && entries[target].root == future_j.root)
            return true;
        auto [votes, total] = support();
        return multiply(votes, 3) > total;
    };
    usize at = find(c.confirmed), observed = find(c.current.root);
    auto safe = [&]() {
        if (!descends(at, c.current))
            return false;
        auto start = observed;
        if (!recent(c.current.epoch)) {
            auto previous = saturating_sub(e, 1);
            start = ancestor(at, first(previous));
            if (start == none)
                return false;
            if (when(start) == previous)
                start = entries[start].parent;
        }
        auto b = balances(c.previous);
        for (auto i : path(at, start))
            if (!one_confirmed(b, i))
                return false;
        return true;
    };
    if (!recent(when(at)) || !extends(h, at) || (boundary && !safe()))
        at = find(finalized_.root);
    if (boundary && when(observed) + 1 == e && entries[h].unrealized == c.current &&
        entries[at].slot < entries[observed].slot)
        at = observed;
    if (recent(when(at))) {
        auto b = balances(c.current);
        auto before = find(c.previous_head);
        if (when(at) + 1 == e && source_recent(before) &&
            (boundary ||
             ((recent(entries[before].unrealized.epoch) || recent(entries[h].unrealized.epoch)) &&
              no_conflict()))) {
            for (auto i : path(h, at)) {
                if (when(i) == e || !extends(before, i) || !one_confirmed(b, i))
                    break;
                at = i;
            }
        }
        if (boundary || recent(entries[h].unrealized.epoch)) {
            auto next = at;
            for (auto i : path(h, at)) {
                if (when(i) > when(next)) {
                    auto [votes, total] = support();
                    if (multiply(votes, 3) < multiply(total, 2))
                        break;
                }
                if (!one_confirmed(b, i))
                    break;
                next = i;
            }
            if (when(next) == e || (source_recent(next) && (boundary || no_conflict())))
                at = next;
        }
    }
    c.confirmed = entries[at].root;
    c.safe = split() ? entries[at].execution_parent : entries[at].execution;
    if (borrow) {
        while (committee_cache.cache.size() > 2)
            committee_cache.cache.pop_front();
        recent_shuffles.swap(committee_cache.cache);
    }
    confirmation_ = c;
    observed_tip = std::pair{current, Branch(status(h))};
    return confirmation_;
}
} // namespace cl
