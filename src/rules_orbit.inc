// SPDX-License-Identifier: GPL-3.0-only
// EIP-8558. Adapted from eth-cl-rattle, crates/transition/src/orbit.rs.
std::vector<u64> Step::rank_core(u64 epoch, const std::vector<u8> &incumbents) {
    auto salt = seed(epoch, DOMAIN_ORBIT);
    struct Rank {
        u64 deficit, lot, index;
        auto operator<=>(const Rank &) const = default;
    };
    std::vector<Rank> ranks;
    ranks.reserve(state.validators.size());
    for (usize i = 0; i < state.validators.size(); ++i) {
        const auto &v = state.validators[i];
        bool entrant = is_active(v, epoch) && !v.slashed && v.exit_epoch == FAR_FUTURE;
        if (!entrant && (incumbents.empty() || !incumbents[i]))
            continue;
        const auto digest = slot_seed(salt, i);
        u64 lot;
        std::memcpy(&lot, digest.data(), 8);
        ranks.push_back({saturating_sub(s.max_effective_balance_izar, v.effective_balance), lot, i});
    }
    std::sort(ranks.begin(), ranks.end());
    std::vector<u64> ordered;
    ordered.reserve(ranks.size());
    for (auto r : ranks)
        ordered.push_back(r.index);
    return ordered;
}

std::vector<u64> Step::next_core(u64 epoch) {
    std::vector<u64> core;
    std::vector<u8> in_core(state.validators.size());
    for (auto i : attesting_set(saturating_sub(epoch, 1)).core) {
        if (is_active(validator(i), epoch)) {
            core.push_back(i);
            in_core[i] = 1;
        }
    }
    if (is_leaking() && !core.empty())
        return core;
    auto budget = add(state.core_entry_balance, exit_churn());
    auto order = rank_core(epoch, in_core);
    std::vector<u64> staying;
    for (auto i : order)
        if (in_core[i])
            staying.push_back(i);
    usize size = staying.size();
    state.core_entry_balance = 0;
    // An entrant pays twice the balance of anyone it displaces, in addition
    // to its own balance. Only an incomplete entry carries budget forward.
    for (usize n = 0; n < std::min<usize>(s.core_size, order.size()); ++n) {
        auto i = order[n];
        if (in_core[i])
            continue;
        auto cost = validator(i).effective_balance;
        if (size >= s.core_size) {
            ensure(!staying.empty(), "invalid core size");
            cost = add(cost, multiply(validator(staying.back()).effective_balance, 2));
        }
        if (cost > budget) {
            state.core_entry_balance = budget;
            break;
        }
        if (size >= s.core_size) {
            in_core[staying.back()] = 0;
            staying.pop_back();
        } else
            ++size;
        in_core[i] = 1;
        budget -= cost;
    }
    core.clear();
    for (auto i : order)
        if (in_core[i])
            core.push_back(i);
    return core;
}
void Step::assign_orbit(u64 epoch, const std::vector<u64> &core) {
    std::vector<u8> in_core(state.validators.size());
    for (auto i : core)
        in_core[place(i)] = 1;
    std::vector<u64> candidates;
    for (usize i = 0; i < state.validators.size(); ++i) {
        const auto &v = state.validators[i];
        if (!in_core[i] && is_active(v, epoch) && !v.slashed)
            candidates.push_back(i);
    }
    auto count = candidates.size();
    if (count) {
        Shuffle(seed(epoch, DOMAIN_ORBIT), count, s.shuffle_round_count).apply(candidates);
        candidates.resize(std::min<usize>(s.orbit_size, count));
        std::sort(candidates.begin(), candidates.end());
    }
    state.attesting_sets.set(remainder(epoch, s.attesting_set_epochs),
                             AttestingSet{epoch, core, candidates, count});
}
void Step::process_attesting_set_update() {
    auto epoch = epoch_to_fix();
    assign_orbit(epoch, next_core(epoch));
}

const AttestingSet &Step::attesting_set(u64 epoch) const {
    const auto &set = state.attesting_sets.at(remainder(epoch, s.attesting_set_epochs));
    ensure(set.epoch == epoch, "attesting set not available");
    return set;
}
u64 Step::attester_reward(u64 epoch, u64 index, u64 balance) {
    auto base = base_reward(balance);
    if (!s.has(Fork::Izar))
        return base;
    const auto &set = attesting_set(epoch);
    if (!std::binary_search(set.orbit.begin(), set.orbit.end(), index))
        return base;
    return scale(base, set.orbit_candidate_count, set.orbit.size());
}
