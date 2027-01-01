// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
Deltas Deltas::make(usize count) {
    return Deltas{.rewards = std::vector<u64>(count), .penalties = std::vector<u64>(count)};
}

u64 Duty::reward(u64 share) const {
    if (this->is_leaking) {
        return 0;
    }
    return divide(multiply(share, this->participating), this->most);
}

u64 Duty::component_reward(u64 base) const {
    if (this->is_leaking) {
        return base;
    }
    return this->reward(base);
}

u64 Step::base_reward_per_increment() {
    auto increment = this->s.effective_balance_increment;
    auto whole = multiply(increment, this->s.base_reward_factor);
    return divide(whole, this->active().root);
}

u64 Step::base_reward(u64 effective_balance) {
    if (this->s.has(Fork::Altair)) {
        auto increments = divide(effective_balance, this->s.effective_balance_increment);
        return multiply(increments, this->base_reward_per_increment());
    }
    auto whole = multiply(effective_balance, this->s.base_reward_factor);
    return (divide(whole, this->active().root) / BASE_REWARDS_PER_EPOCH);
}

bool Step::is_eligible(const Validator &validator) {
    auto previous = this->previous_epoch();
    return (is_active(validator, previous) ||
            (validator.slashed && (saturating_add(previous, 1) < validator.withdrawable_epoch)));
}

Brief Step::brief() {
    auto previous = this->previous_epoch();
    auto current = this->current_epoch();
    auto count = this->state.validators.size();
    std::vector<u8> kinds;
    kinds.reserve(count);
    std::vector<u64> effective_balances;
    effective_balances.reserve(count);
    const bool izar = s.has(Fork::Izar);
    {
        for (usize row = 0; row < state.validators.size(); ++row) {
            const auto &validator = state.validators.lookup(row);
            effective_balances.push_back(validator.effective_balance);
            if (izar) {
                // The attesting set below determines eligibility. A slashed
                // validator remains liable even outside that set.
                kinds.push_back(validator.slashed &&
                                        saturating_add(previous, 1) < validator.withdrawable_epoch
                                    ? ELIGIBLE
                                    : 0);
                continue;
            }
            u64 kind = 0;
            if (this->is_eligible(validator)) {
                kind |= ELIGIBLE;
            }
            if (!validator.slashed) {
                if (is_active(validator, previous)) {
                    kind |= IN_PREVIOUS;
                }
                if (is_active(validator, current)) {
                    kind |= IN_CURRENT;
                }
            }
            kinds.push_back(kind);
        }
    }
    u64 previous_balance = 0;
    if (izar) {
        const auto &set = attesting_set(previous);
        auto mark = [&](u64 i, u8 flag) {
            auto index = place(i);
            kinds[index] |= ELIGIBLE;
            if (!state.validators[index].slashed)
                kinds[index] |= IN_PREVIOUS | flag;
            previous_balance = add(previous_balance, effective_balances[index]);
        };
        for (auto i : set.core)
            mark(i, 0);
        for (auto i : set.orbit)
            mark(i, IN_ORBIT);
        previous_balance = at_least_one_increment(previous_balance);
        if (s.orb_devnet_2) {
            const auto &now = attesting_set(current);
            for (const auto *members : {&now.core, &now.orbit})
                for (auto i : *members) {
                    const auto index = place(i);
                    if (!state.validators[index].slashed)
                        kinds[index] |= IN_CURRENT;
                }
        }
    }
    return Brief{.previous_balance = previous_balance,
                 .kinds = std::move(kinds),
                 .effective_balances = std::move(effective_balances),
                 .previous = this->state.previous_epoch_participation.to_vec(),
                 .current = this->state.current_epoch_participation.to_vec()};
}

bool Step::has_participated(const Brief &brief, usize i, u32 flag, bool in_previous) {
    auto kind = (in_previous ? IN_PREVIOUS : IN_CURRENT);
    const auto &participation = (in_previous ? brief.previous : brief.current);
    return (((at(brief.kinds, i) & kind) != 0) && ((wrapping_shr(at(participation, i), flag) & 1) == 1));
}

u64 Step::participating_balance(const Brief &brief, u32 flag, bool in_previous) {
    auto count = brief.kinds.size();
    u64 balance = 0;
    u64 i = 0;
    while (i < count) {
        if (this->has_participated(brief, i, flag, in_previous)) {
            balance = saturating_add(balance, at(brief.effective_balances, i));
        }
        i += 1;
    }
    return this->at_least_one_increment(balance);
}

u64 Step::balance_of(std::span<const u8> members) {
    u64 balance = 0;
    auto rest = members;
    {
        for (usize row = 0; row < state.validators.size(); ++row) {
            const auto &validator = state.validators.lookup(row);
            if (rest.empty()) {
                break;
            }
            auto is_member = rest[0];
            rest = rest.subspan(1);
            if (is_member) {
                balance = saturating_add(balance, validator.effective_balance);
            }
        }
    }
    return this->at_least_one_increment(balance);
}

Attesters Step::attesters_of(u64 epoch) {
    auto count = this->state.validators.size();
    auto attesters = Attesters{.source = std::vector<u8>(count),
                               .target = std::vector<u8>(count),
                               .head = std::vector<u8>(count),
                               .inclusion = std::vector<std::optional<std::pair<u64, u64>>>(count)};
    auto is_current = (epoch == this->current_epoch());
    auto length = (is_current ? this->state.current_epoch_attestations.size()
                              : this->state.previous_epoch_attestations.size());
    u64 i = 0;
    while (i < length) {
        auto attestation = (is_current ? this->state.current_epoch_attestations.at(i)
                                       : this->state.previous_epoch_attestations.at(i));
        i += 1;
        auto data = attestation.data;
        auto has_target = (data.target.root == this->block_root(epoch));
        auto has_head = has_target && data.slot < state.slot &&
                        state.slot - data.slot <= s.slots_per_historical_root &&
                        block_root_at(data.slot) == data.beacon_block_root;
        auto committee = this->committee(data.slot, data.index);
        u64 k = 0;
        while (k < committee.size()) {
            auto member = static_cast<usize>(committee[k]);
            auto has_attested = attestation.aggregation_bits.get(k);
            k += 1;
            if (!has_attested || this->state.validators.at(member).slashed) {
                continue;
            }
            mark(attesters.source, member, true);
            mark(attesters.target, member, has_target);
            mark(attesters.head, member, has_head);
            if (!attesters.inclusion[member].has_value() ||
                (attestation.inclusion_delay < attesters.inclusion[member].value().first)) {
                attesters.inclusion[member] =
                    std::pair{attestation.inclusion_delay, attestation.proposer_index};
            }
        }
    }
    return attesters;
}

Duty Step::component(std::span<const u8> attesters) {
    auto increment = this->s.effective_balance_increment;
    return Duty{.weight = 1,
                .participating = divide(this->balance_of(attesters), increment),
                .most = divide(this->active().balance, increment),
                .is_leaking = this->is_leaking()};
}

Deltas Step::component_deltas(std::span<const u8> attesters) {
    auto count = this->state.validators.size();
    auto deltas = Deltas::make(count);
    auto duty = this->component(attesters);
    u64 i = 0;
    while (i < count) {
        const auto &validator = this->state.validators.at(i);
        if (this->is_eligible(validator)) {
            auto reward = this->base_reward(validator.effective_balance);
            if (!at(attesters, i)) {
                put(deltas.penalties, i, reward);
            } else {
                put(deltas.rewards, i, duty.component_reward(reward));
            }
        }
        i += 1;
    }
    return deltas;
}

Deltas Step::inclusion_deltas(const Attesters &attesters, bool with_proposers) {
    auto count = this->state.validators.size();
    auto deltas = Deltas::make(count);
    u64 i = 0;
    while (i < count) {
        if (auto opt = at(attesters.inclusion, i); opt.has_value()) {
            auto pair = *opt;
            auto [delay, proposer] = pair;
            auto balance = this->state.validators.at(i).effective_balance;
            auto reward = this->base_reward(balance);
            auto proposer_part = divide(reward, this->s.proposer_reward_quotient);
            if (with_proposers) {
                this->place(proposer);
                auto sum = add(at(deltas.rewards, proposer), proposer_part);
                put(deltas.rewards, proposer, sum);
            }
            auto own_part = (saturating_sub(reward, proposer_part) / max(delay, 1));
            auto sum = add(at(deltas.rewards, i), own_part);
            put(deltas.rewards, i, sum);
        }
        i += 1;
    }
    return deltas;
}

Deltas Step::leak_deltas(const Attesters &attesters) {
    auto count = this->state.validators.size();
    auto deltas = Deltas::make(count);
    if (!this->is_leaking()) {
        return deltas;
    }
    auto delay = this->finality_delay();
    u64 i = 0;
    while (i < count) {
        const auto &validator = this->state.validators.at(i);
        auto balance = validator.effective_balance;
        if (this->is_eligible(validator)) {
            auto reward = this->base_reward(balance);
            auto proposer_part = divide(reward, this->s.proposer_reward_quotient);
            auto penalty = subtract(multiply(BASE_REWARDS_PER_EPOCH, reward), proposer_part);
            if (!at(attesters.target, i)) {
                auto more = scale(balance, delay, this->s.inactivity_penalty_quotient);
                penalty = add(penalty, more);
            }
            put(deltas.penalties, i, penalty);
        }
        i += 1;
    }
    return deltas;
}

Duty Step::duty(const Brief &brief, u32 flag) {
    auto increment = this->s.effective_balance_increment;
    auto active = divide(s.has(Fork::Izar) ? brief.previous_balance : this->active().balance, increment);
    return Duty{.weight =
                    at(s.has(Fork::Izar) ? FLAG_WEIGHTS_IZAR : FLAG_WEIGHTS, static_cast<usize>(flag)),
                .participating = divide(this->participating_balance(brief, flag, true), increment),
                .most = multiply(active, WEIGHT_DENOMINATOR),
                .is_leaking = this->is_leaking()};
}

namespace {
// Shared by the per-component API and the epoch transition. The caller
// checks eligibility and supplies the weighted base reward for this flag.
std::pair<u64, u64> flag_delta(Step &step, const Brief &brief, usize i, u32 flag, const Duty &duty,
                               u64 share) {
    u64 reward = 0, penalty = 0;
    if (step.has_participated(brief, i, flag, true))
        reward = duty.reward(share);
    else if (flag != TIMELY_HEAD)
        penalty = share / WEIGHT_DENOMINATOR;
    if ((brief.kinds[i] & IN_ORBIT) != 0) {
        const auto &set = step.attesting_set(step.previous_epoch());
        reward = scale(reward, set.orbit_candidate_count, set.orbit.size());
        penalty = scale(penalty, set.orbit_candidate_count, set.orbit.size());
    }
    return {reward, penalty};
}

u64 inactivity_denominator(const Spec &s) {
    return multiply(s.inactivity_score_bias, s.has(Fork::Bellatrix)
                                                 ? s.inactivity_penalty_quotient_bellatrix
                                                 : s.inactivity_penalty_quotient_altair);
}

u64 inactivity_penalty(Step &step, const Brief &brief, usize i, u64 denominator) {
    if (step.has_participated(brief, i, TIMELY_TARGET, true))
        return 0;
    return scale(at(brief.effective_balances, i), step.state.inactivity_scores.at(i), denominator);
}
} // namespace

Deltas Step::flag_deltas(const Brief &brief, u32 flag) {
    auto count = brief.kinds.size();
    auto deltas = Deltas::make(count);
    auto duty = this->duty(brief, flag);
    std::optional<std::pair<u64, u64>> last = std::nullopt;
    u64 i = 0;
    while (i < count) {
        if ((at(brief.kinds, i) & ELIGIBLE) != 0) {
            auto balance = at(brief.effective_balances, i);
            auto share = ((last.has_value() && (last.value().first == balance))
                              ? last.value().second
                              : multiply(this->base_reward(balance), duty.weight));
            last = std::pair{balance, share};
            const auto [reward, penalty] = flag_delta(*this, brief, i, flag, duty, share);
            deltas.rewards[i] = reward;
            deltas.penalties[i] = penalty;
        }
        i += 1;
    }
    return deltas;
}

Deltas Step::inactivity_deltas(const Brief &brief) {
    auto count = brief.kinds.size();
    auto deltas = Deltas::make(count);
    const auto denominator = inactivity_denominator(s);
    for (usize i = 0; i < count; ++i)
        if (brief.kinds[i] & ELIGIBLE)
            deltas.penalties[i] = inactivity_penalty(*this, brief, i, denominator);
    return deltas;
}

std::vector<Deltas> Step::reward_parts() {
    auto brief = this->brief();
    return this->reward_parts_of(brief);
}

std::vector<Deltas> Step::reward_parts_of(const Brief &brief) {
    if (this->s.has(Fork::Altair)) {
        return {this->flag_deltas(brief, 0), this->flag_deltas(brief, 1), this->flag_deltas(brief, 2),
                this->inactivity_deltas(brief)};
    }
    auto attesters = this->attesters_of(this->previous_epoch());
    return this->component_parts(attesters, true);
}

std::vector<Deltas> Step::component_parts(const Attesters &attesters, bool with_proposers) {
    return {this->component_deltas(attesters.source), this->component_deltas(attesters.target),
            this->component_deltas(attesters.head), this->inclusion_deltas(attesters, with_proposers),
            this->leak_deltas(attesters)};
}

void Step::process_rewards_and_penalties() {
    auto brief = this->brief();
    this->reward(brief);
}

void Step::reward(const Brief &brief) {
    if (this->current_epoch() == GENESIS_EPOCH) {
        return;
    }
    auto count = this->state.validators.size();
    if (this->state.balances.size() != count) {
        throw Invalid("short list");
    }
    auto balances = state.balances.to_vec();
    if (s.has(Fork::Altair)) {
        // Fuse the four components per validator. Keep each saturating
        // subtraction in spec order and publish only a completed buffer.
        ensure(brief.kinds.size() == count, "wrong reward summary length");
        const std::array duties{duty(brief, 0), duty(brief, 1), duty(brief, 2)};
        const auto denominator = inactivity_denominator(s);
        auto apply = [&](usize first, usize last) {
            std::optional<std::pair<u64, u64>> cached;
            for (usize i = first; i < last; ++i) {
                if (!(brief.kinds[i] & ELIGIBLE))
                    continue;
                const auto effective = at(brief.effective_balances, i);
                if (!cached || cached->first != effective)
                    cached = std::pair{effective, base_reward(effective)};
                auto balance = balances[i];
                for (u32 flag = 0; flag < duties.size(); ++flag) {
                    const auto &d = duties[flag];
                    const auto share = multiply(cached->second, d.weight);
                    const auto [reward, penalty] = flag_delta(*this, brief, i, flag, d, share);
                    balance = saturating_sub(add(balance, reward), penalty);
                }
                balances[i] = saturating_sub(balance, inactivity_penalty(*this, brief, i, denominator));
            }
        };
        // base_reward() reads the active-set cache. Never initialize that
        // cache concurrently (an Izar duty can use the prior set instead).
        if (count >= 65536 && cached_active)
            parallel_for(count, apply);
        else
            apply(0, count);
    } else {
        // Phase 0 applies all penalties together after all rewards.
        const auto parts = reward_parts_of(brief);
        for (usize i = 0; i < count; ++i) {
            u64 penalty = 0;
            for (const auto &part : parts) {
                balances[i] = add(balances[i], at(part.rewards, i));
                penalty = add(penalty, at(part.penalties, i));
            }
            balances[i] = saturating_sub(balances[i], penalty);
        }
    }
    this->state.balances.replace_in_step(std::move(balances));
}

void Step::process_inactivity_updates() {
    auto brief = this->brief();
    this->update_inactivity(brief);
}

void Step::update_inactivity(const Brief &brief) {
    if (this->current_epoch() == GENESIS_EPOCH) {
        return;
    }
    auto is_leaking = this->is_leaking();
    auto count = brief.kinds.size();
    u64 i = 0;
    while (i < count) {
        if ((at(brief.kinds, i) & ELIGIBLE) != 0) {
            auto old = this->state.inactivity_scores.at(i);
            auto score = (this->has_participated(brief, i, static_cast<u32>(TIMELY_TARGET), true)
                              ? saturating_sub(old, 1)
                              : add(old, this->s.inactivity_score_bias));
            if (!is_leaking) {
                score = saturating_sub(score, this->s.inactivity_score_recovery_rate);
            }
            if (score != old) {
                this->state.inactivity_scores.set(i, score);
            }
        }
        i += 1;
    }
}
