// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
bool Step::knows_committees(u64 epoch) {
    return this->decision_root(epoch).has_value();
}

Committees Step::shuffle_committees(u64 epoch, Root decision) {
    auto members = attesters_in(epoch);
    auto count = static_cast<u64>(members.size());
    if (count > 0) {
        auto seed = this->seed(epoch, DOMAIN_BEACON_ATTESTER);
        Shuffle(seed, count, this->s.shuffle_round_count).apply(members);
    }
    auto of_slot = divide(count, this->s.slots_per_epoch);
    auto per_slot = divide(of_slot, this->s.target_committee_size);
    return Committees{.epoch = epoch,
                      .decision = decision,
                      .per_slot = max(min(per_slot, this->s.max_committees_per_slot), 1),
                      .members = std::move(members)};
}

std::vector<u64> Step::select(std::span<const u64> candidates, const Root &seed, u64 size,
                              bool shuffles) {
    auto total = static_cast<u64>(candidates.size());
    ensure(total > 0, "there are no active validators");
    auto rounds = (shuffles ? this->s.shuffle_round_count : 0);
    auto order = Shuffle(seed, total, rounds);
    auto randomness = Randomness(seed);
    auto is_fine = this->s.has(Fork::Electra);
    std::vector<u64> selected;
    auto most = multiply(size, TRIES);
    u64 i = 0;
    while (i < most) {
        if (static_cast<u64>(selected.size()) >= size) {
            return selected;
        }
        auto candidate = at(candidates, static_cast<usize>(order.at(remainder(i, total))));
        auto balance = this->validator(candidate).effective_balance;
        auto is_selected = ([&]() {
            if (is_fine) {
                auto most = s.has(Fork::Izar) ? s.max_effective_balance_izar
                                              : this->s.max_effective_balance_electra;
                return (multiply(balance, 0xffff) >= multiply(most, randomness.pair(i)));
            } else {
                auto most = this->s.max_effective_balance;
                return (multiply(balance, 0xff) >= multiply(most, randomness.byte(i)));
            }
        }());
        if (is_selected) {
            selected.push_back(candidate);
        }
        i += 1;
    }
    ensure(static_cast<u64>(selected.size()) >= size, "the active validators have too little balance");
    return selected;
}

u64 Step::select_one(std::span<const u64> candidates, const Root &seed) {
    return at(this->select(candidates, seed, 1, true), 0);
}

u64 Step::find_proposer() {
    return this->proposer_at(this->state.slot);
}

u64 Step::proposer_at(u64 slot) {
    auto epoch = this->current_epoch();
    if (this->s.has(Fork::Fulu)) {
        auto start = this->start_of(epoch);
        auto length = static_cast<u64>(this->state.proposer_lookahead.size());
        ensure((slot >= start) && ((slot - start) < length), "the proposers aren't known");
        auto place = static_cast<usize>(saturating_sub(slot, start));
        return at(this->state.proposer_lookahead, place);
    }
    ensure(this->epoch_of(slot) == epoch, "the proposers aren't known yet");
    auto epoch_seed = this->seed(epoch, DOMAIN_BEACON_PROPOSER);
    auto seed = this->slot_seed(epoch_seed, slot);
    return this->select_one(this->active_indices(epoch), seed);
}

std::vector<u64> Step::find_proposers(u64 epoch) {
    auto candidates = this->active_indices(epoch);
    if (this->s.has(Fork::Gloas)) {
        std::vector<u64> kept;
        kept.reserve(candidates.size());
        for (const auto &candidate : candidates) {
            if (!this->validator(candidate).slashed) {
                kept.push_back(candidate);
            }
        }
        candidates = std::move(kept);
    }
    auto epoch_seed = this->seed(epoch, DOMAIN_BEACON_PROPOSER);
    auto start = this->start_of(epoch);
    std::vector<u64> proposers;
    u64 i = 0;
    while (i < this->s.slots_per_epoch) {
        auto seed = this->slot_seed(epoch_seed, add(start, i));
        proposers.push_back(this->select_one(candidates, seed));
        i += 1;
    }
    return proposers;
}

std::vector<Ptc> Step::find_ptcs(u64 epoch) {
    Committees pending{};
    const auto &committees =
        knows_committees(epoch) ? this->committees(epoch) : (pending = shuffle_committees(epoch, {}));
    auto epoch_seed = this->seed(epoch, DOMAIN_PTC_ATTESTER);
    auto start = this->start_of(epoch);
    std::vector<Ptc> ptcs;
    u64 i = 0;
    while (i < this->s.slots_per_epoch) {
        auto slot = add(start, i);
        std::vector<u64> candidates;
        u64 index = 0;
        while (index < committees.per_slot) {
            extend(candidates, committees.get(this->s, slot, index));
            index += 1;
        }
        auto seed = this->slot_seed(epoch_seed, slot);
        auto members = this->select(candidates, seed, this->s.ptc_seats(), false);
        ptcs.push_back(members);
        i += 1;
    }
    return ptcs;
}
