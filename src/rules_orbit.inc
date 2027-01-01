// SPDX-License-Identifier: GPL-3.0-only
// EIP-8558. Adapted from eth-cl-rattle, crates/transition/src/orbit.rs.
u64 Step::core_size(u64 epoch) const {
    if (!s.orb_devnet_2)
        return s.core_size;
    const auto cycle = s.core_size_cycle_epochs;
    ensure(cycle && s.core_size_hold_epochs, "invalid core size schedule");
    if (cycle == 1)
        return s.core_size;
    const auto slots = s.slots_per_epoch;
    ensure(slots && s.core_size <= s.core_size_max && !(s.core_size % slots) &&
               !(s.core_size_max % slots),
           "invalid core size range");
    // Interpolate per slot before scaling back to a whole epoch.
    const auto phase = (epoch / s.core_size_hold_epochs) % cycle;
    const auto span = (s.core_size_max - s.core_size) / slots;
    return s.core_size + scale(span, phase, cycle - 1) * slots;
}

u64 Step::core_churn(u64 quotient, u64 least) {
    u64 stake = 0;
    for (auto i : attesting_set(current_epoch()).core)
        stake = add(stake, validator(i).effective_balance);
    const auto churn = max(least, divide(at_least_one_increment(stake), quotient));
    return churn - remainder(churn, s.effective_balance_increment);
}

std::vector<u64> Step::rank_core(u64 epoch, const std::vector<u8> &incumbents,
                                 std::optional<u64> select) {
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
    // Cyclic selection needs the best subset in index order. Churn processing
    // instead needs the complete rank order to price each displacement.
    if (select) {
        if (*select < ranks.size()) {
            std::nth_element(ranks.begin(), ranks.begin() + *select, ranks.end());
            ranks.resize(*select);
        }
    } else
        std::sort(ranks.begin(), ranks.end());
    std::vector<u64> ordered;
    ordered.reserve(ranks.size());
    for (auto r : ranks)
        ordered.push_back(r.index);
    if (select)
        std::sort(ordered.begin(), ordered.end());
    return ordered;
}

std::vector<u64> Step::next_core(u64 epoch) {
    if (s.orb_devnet_2 && s.core_size_cycle_epochs != 1) {
        if (remainder(epoch, s.core_size_hold_epochs))
            return attesting_set(subtract(epoch, 1)).core.to_vec();
        return rank_core(epoch, {}, core_size(epoch));
    }
    std::vector<u64> core;
    std::vector<u8> in_core(state.validators.size());
    for (auto i : attesting_set(saturating_sub(epoch, 1)).core) {
        if (is_active(validator(i), epoch) && (!s.orb_devnet_2 || !in_core[i])) {
            core.push_back(i);
            in_core[i] = 1;
        }
    }
    if (is_leaking() && !core.empty()) {
        // The fixed-size rule returns the surviving set in index order
        // even when no entrants are admitted.
        if (s.orb_devnet_2 && !std::is_sorted(core.begin(), core.end()))
            std::sort(core.begin(), core.end());
        return core;
    }
    auto limit = s.orb_devnet_2
                     ? core_churn(s.core_entry_churn_limit_quotient, s.min_per_epoch_churn_limit_electra)
                     : exit_churn();
    auto budget = add(state.core_entry_balance, limit);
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
    if (s.orb_devnet_2)
        std::sort(core.begin(), core.end());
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
