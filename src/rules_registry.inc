// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
std::vector<usize> Step::places_of(const std::function<bool(const Validator &)> &holds) {
    std::vector<usize> places;
    u64 i = 0;
    {
        for (const auto &validator : this->state.validators) {
            if (holds(validator)) {
                places.push_back(i);
            }
            i = saturating_add(i, 1);
        }
    }
    return places;
}

void Step::process_registry_updates() {
    auto epoch = this->current_epoch();
    auto is_electra = this->s.has(Fork::Electra);
    auto finalized = this->state.finalized_checkpoint.epoch;
    auto activation_epoch = this->effective_epoch(epoch);
    auto ejection_balance = this->s.ejection_balance;
    std::vector<std::pair<u64, usize>> queue;
    // Admission and ejection only update the current validator and queue counters.
    // Index into the live registry since the first write can detach shared rows.
    for (usize i = 0, count = state.validators.size(); i < count; ++i) {
        const auto &validator = state.validators.lookup(i);
        if (validator.activation_eligibility_epoch != FAR_FUTURE &&
            validator.activation_epoch != FAR_FUTURE && validator.effective_balance > ejection_balance)
            continue;
        auto has_enough = (is_electra ? (validator.effective_balance >= this->s.min_activation_balance)
                                      : (validator.effective_balance == this->s.max_effective_balance));
        auto is_new = ((validator.activation_eligibility_epoch == FAR_FUTURE) && has_enough);
        auto is_poor =
            (is_active(validator, epoch) && (validator.effective_balance <= ejection_balance));
        if (is_new) {
            auto eligible = saturating_add(epoch, 1);
            this->state.validators.edit_in_step(i).activation_eligibility_epoch = eligible;
        }
        if (is_poor && !(is_electra && is_new)) {
            this->initiate_exit(i);
        }
        // A write can replace the page. Reacquire the updated row.
        const auto &candidate = state.validators.lookup(i);
        if ((candidate.activation_eligibility_epoch <= finalized) &&
            (candidate.activation_epoch == FAR_FUTURE)) {
            if (!is_electra) {
                queue.push_back(std::pair{candidate.activation_eligibility_epoch, i});
            } else if (!is_new && !is_poor) {
                this->state.validators.edit_in_step(i).activation_epoch = activation_epoch;
            }
        }
    }
    if (is_electra) {
        return;
    }
    std::sort(queue.begin(), queue.end());
    auto limit = this->churn_limit();
    if (this->s.has(Fork::Deneb)) {
        limit = min(limit, this->s.max_per_epoch_activation_churn_limit);
    }
    u64 k = 0;
    while ((k < queue.size()) && ((static_cast<u64>(k)) < limit)) {
        auto place = queue[k].second;
        this->state.validators.edit_in_step(place).activation_epoch = activation_epoch;
        k += 1;
    }
}

void Step::process_slashings() {
    auto target = add(this->current_epoch(), this->s.epochs_per_slashings_vector / 2);
    auto total = this->active().balance;
    auto multiplier = ([&]() {
        if (this->s.has(Fork::Bellatrix)) {
            return this->s.proportional_slashing_multiplier_bellatrix;
        } else if (this->s.has(Fork::Altair)) {
            return this->s.proportional_slashing_multiplier_altair;
        } else {
            return this->s.proportional_slashing_multiplier;
        }
    }());
    u64 sum = 0;
    {
        for (const auto &slashed : this->state.slashings) {
            sum = add(sum, slashed);
        }
    }
    auto slashed = min(multiply(sum, multiplier), total);
    auto increment = this->s.effective_balance_increment;
    auto per_increment = divide(slashed, divide(total, increment));
    const auto &validators = state.validators;
    for (usize i = 0; i < validators.size(); ++i) {
        const auto &validator = validators.lookup(i);
        if (!validator.slashed || validator.withdrawable_epoch != target)
            continue;
        auto increments = divide(validator.effective_balance, increment);
        auto penalty =
            (this->s.has(Fork::Electra) ? multiply(per_increment, increments)
                                        : multiply(scale(increments, slashed, total), increment));
        this->decrease_balance(i, penalty);
    }
}

void Step::process_pending_consolidations() {
    auto next_epoch = saturating_add(this->current_epoch(), 1);
    auto count = this->state.pending_consolidations.size();
    u64 done = 0;
    while (done < count) {
        auto consolidation = this->state.pending_consolidations.at(done);
        auto source = this->place(consolidation.source_index);
        auto target = this->place(consolidation.target_index);
        const auto &validator = this->state.validators.lookup(source);
        if (!validator.slashed) {
            if (validator.withdrawable_epoch > next_epoch) {
                break;
            }
            auto balance = this->state.balances.lookup(source);
            auto amount = min(balance, validator.effective_balance);
            this->decrease_balance(source, amount);
            this->increase_balance(target, amount);
        }
        done += 1;
    }
    if (done > 0) {
        auto queue = this->state.pending_consolidations.to_vec();
        this->state.pending_consolidations.replace_in_step(rest(queue, done));
    }
}

void Step::process_effective_balance_updates() {
    auto increment = this->s.effective_balance_increment;
    auto step = divide(increment, this->s.hysteresis_quotient);
    auto down = multiply(step, this->s.hysteresis_downward_multiplier);
    auto up = multiply(step, this->s.hysteresis_upward_multiplier);
    const auto &balances = state.balances.items();
    std::vector<std::pair<usize, u64>> changes;
    {
        for (usize i = 0; i < state.validators.size(); ++i) {
            const auto &validator = state.validators.lookup(i);
            auto balance = at(balances, i);
            auto old = validator.effective_balance;
            if ((add(balance, down) < old) || (add(old, up) < balance)) {
                auto next_value =
                    s.has(Fork::Izar)
                        ? min(balance - remainder(balance, s.effective_balance_increment),
                              validator.pq().max_effective_balance)
                        : effective_balance(this->s, validator.withdrawal_credentials, balance);
                if (next_value != old) {
                    changes.push_back(std::pair{i, next_value});
                }
            }
        }
    }
    for (const auto &[i, next_value] : changes) {
        this->state.validators.edit_in_step(i).effective_balance = next_value;
    }
    this->cached_active = std::nullopt;
}
