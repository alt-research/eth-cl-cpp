// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
void Step::forget() {
    this->cached_active = std::nullopt;
    this->cached_proposer = std::nullopt;
    this->exit_queue = std::nullopt;
}

void Step::expect_signature_of_any(std::span<const Pubkey> pubkeys, const Root &message,
                                   const Signature &signature) {
    if (pubkeys.empty()) {
        return ensure(!this->s.checks_signatures || (signature == INFINITY_SIGNATURE),
                      "a signature without signers isn't empty");
    }
    this->expect_signature(pubkeys, message, signature);
}

u64 Step::epoch_of(u64 slot) {
    return divide(slot, this->s.slots_per_epoch);
}

u64 Step::start_of(u64 epoch) {
    return multiply(epoch, this->s.slots_per_epoch);
}

u64 Step::current_epoch() {
    return this->epoch_of(this->state.slot);
}

u64 Step::previous_epoch() {
    return saturating_sub(this->current_epoch(), 1);
}

u64 Step::effective_epoch(u64 epoch) {
    return add(epoch, saturating_add(this->s.max_seed_lookahead, 1));
}

Root Step::block_root_at(u64 slot) {
    auto length = this->s.slots_per_historical_root;
    ensure((slot < this->state.slot) && (this->state.slot <= add(slot, length)),
           "a slot's block root isn't known");
    return this->state.block_roots.value_at(static_cast<usize>(remainder(slot, length)));
}

Root Step::block_root(u64 epoch) {
    return this->block_root_at(this->start_of(epoch));
}

Root Step::randao_mix(u64 epoch) {
    auto place = remainder(epoch, this->s.epochs_per_historical_vector);
    return this->state.randao_mixes.value_at(static_cast<usize>(place));
}

Root Step::seed(u64 epoch, std::array<u8, 4> purpose) {
    auto earlier = saturating_add(this->s.min_seed_lookahead, 1);
    auto distance = saturating_sub(this->s.epochs_per_historical_vector, earlier);
    auto mix = this->randao_mix(add(epoch, distance));
    Hasher hasher;
    hasher.update(purpose);
    hasher.update(little(epoch));
    hasher.update(mix);
    return hasher.finish();
}

Root Step::slot_seed(const Root &seed, u64 slot) {
    auto message = Bytes<40>{};
    copy_from_slice(slice(message, 0, 32), seed);
    copy_from_slice(slice(message, 32), little(slot));
    return sha256(message);
}

Root Step::domain(std::array<u8, 4> purpose, u64 epoch) {
    auto version = ((epoch < this->state.fork.epoch) ? this->state.fork.previous_version
                                                     : this->state.fork.current_version);
    return this->domain_of(purpose, version);
}

Root Step::domain_of(std::array<u8, 4> purpose, std::array<u8, 4> version) {
    return compute_domain(this->s, purpose, version, this->state.genesis_validators_root);
}

usize Step::place(u64 index) {
    ensure(index < static_cast<u64>(this->state.validators.size()), "there is no such validator");
    return static_cast<usize>(index);
}

const Validator &Step::validator(u64 index) {
    auto place = this->place(index);
    return this->state.validators.at(place);
}

std::vector<Pubkey> Step::pubkeys(std::span<const u64> indices) {
    std::vector<Pubkey> pubkeys;
    pubkeys.reserve(indices.size());
    for (const auto &index : indices) {
        pubkeys.push_back(this->validator(index).pubkey);
    }
    return pubkeys;
}

std::optional<usize> Step::find(const Pubkey &pubkey) {
    if (s.has(Fork::Izar) && !is_pq_key(pubkey))
        return std::nullopt;
    return shared.place(state.validators, pubkey, s.has(Fork::Izar));
}

void Step::increase_balance(usize place, u64 amount) {
    const auto &balance = add(this->state.balances.at(place), amount);
    this->state.balances.set(place, balance);
}

void Step::decrease_balance(usize place, u64 amount) {
    auto balance = saturating_sub(this->state.balances.at(place), amount);
    this->state.balances.set(place, balance);
}

Active Step::active() {
    if (auto opt = this->cached_active; opt.has_value()) {
        auto active = *opt;
        return active;
    }
    auto epoch = this->current_epoch();
    u64 balance = 0;
    u64 count = 0;
    {
        for (const auto &validator : this->state.validators) {
            if (is_active(validator, epoch)) {
                balance = saturating_add(balance, validator.effective_balance);
                count = saturating_add(count, 1);
            }
        }
    }
    balance = this->at_least_one_increment(balance);
    auto active = Active{.balance = balance, .root = square_root(balance), .count = count};
    if (s.has(Fork::Izar)) {
        auto members = attesters_in(epoch);
        u64 stake = 0;
        for (auto index : members)
            stake = add(stake, validator(index).effective_balance);
        active.count = members.size();
        active.balance = at_least_one_increment(stake);
    }
    this->cached_active = active;
    return active;
}

u64 Step::total_active_balance() {
    return this->active().balance;
}

u64 Step::at_least_one_increment(u64 balance) {
    return max(balance, this->s.effective_balance_increment);
}

std::vector<u64> Step::attesters_in(u64 epoch) {
    if (!s.has(Fork::Izar))
        return active_indices(epoch);
    const auto &set = attesting_set(epoch);
    auto who = set.core.to_vec();
    who.insert(who.end(), set.orbit.begin(), set.orbit.end());
    std::sort(who.begin(), who.end());
    return who;
}
std::vector<u64> Step::active_indices(u64 epoch) {
    std::vector<u64> indices;
    indices.reserve(state.validators.size());
    u64 i = 0;
    {
        for (const auto &validator : this->state.validators) {
            if (is_active(validator, epoch)) {
                indices.push_back(i);
            }
            i = saturating_add(i, 1);
        }
    }
    return indices;
}

u64 Step::proposer() {
    if (auto opt = this->cached_proposer; opt.has_value()) {
        auto proposer = *opt;
        return proposer;
    }
    auto proposer = this->find_proposer();
    this->place(proposer);
    this->cached_proposer = proposer;
    return proposer;
}
