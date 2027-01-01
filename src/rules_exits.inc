// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
u64 Step::churn_limit() {
    auto share = divide(this->active().count, this->s.churn_limit_quotient);
    return max(share, this->s.min_per_epoch_churn_limit);
}

u64 Step::balance_churn(u64 quotient, u64 least) {
    auto churn = max(divide(this->active().balance, quotient), least);
    return saturating_sub(churn, remainder(churn, this->s.effective_balance_increment));
}

u64 Step::activation_churn() {
    auto least = this->s.min_per_epoch_churn_limit_electra;
    if (s.has(Fork::Izar) && s.orb_devnet_2)
        return core_churn(s.activation_churn_limit_quotient_izar, least);
    if (this->s.has(Fork::Gloas)) {
        auto churn = this->balance_churn(this->s.churn_limit_quotient_gloas, least);
        return min(churn, this->s.max_per_epoch_activation_churn_limit_gloas);
    }
    auto churn = this->balance_churn(this->s.churn_limit_quotient, least);
    return min(churn, this->s.max_per_epoch_activation_exit_churn_limit);
}

u64 Step::exit_churn() {
    if (s.has(Fork::Izar) && s.orb_devnet_2)
        return core_churn(s.churn_limit_quotient_gloas, s.min_per_epoch_churn_limit_electra);
    if (this->s.has(Fork::Gloas)) {
        auto least = this->s.min_per_epoch_churn_limit_electra;
        return this->balance_churn(this->s.churn_limit_quotient_gloas, least);
    }
    return this->activation_churn();
}

u64 Step::consolidation_churn() {
    if (s.has(Fork::Izar) && s.orb_devnet_2)
        return core_churn(s.consolidation_churn_limit_quotient, 0);
    if (this->s.has(Fork::Gloas)) {
        return this->balance_churn(this->s.consolidation_churn_limit_quotient, 0);
    }
    auto least = this->s.min_per_epoch_churn_limit_electra;
    auto churn = this->balance_churn(this->s.churn_limit_quotient, least);
    return saturating_sub(churn, this->activation_churn());
}

std::pair<u64, u64> Step::queue_balance(u64 balance, u64 filled, u64 left, u64 per_epoch) {
    auto epoch = this->effective_epoch(this->current_epoch());

    if (filled < epoch) {
        left = per_epoch;
    } else {
        epoch = filled;
    }
    if (balance > left) {
        ensure(per_epoch > 0, "no balance can move");
        auto more = add(divide((balance - left) - 1, per_epoch), 1);
        epoch = add(epoch, more);
        left = add(left, multiply(more, per_epoch));
    }
    return std::pair{epoch, subtract(left, balance)};
}

u64 Step::queue_exit(u64 balance) {
    auto per_epoch = this->exit_churn();
    auto filled = this->state.earliest_exit_epoch;
    auto left = this->state.exit_balance_to_consume;
    auto [epoch, remaining] = this->queue_balance(balance, filled, left, per_epoch);
    this->state.earliest_exit_epoch = epoch;
    this->state.exit_balance_to_consume = remaining;
    return epoch;
}

u64 Step::queue_consolidation(u64 balance) {
    auto per_epoch = this->consolidation_churn();
    auto filled = this->state.earliest_consolidation_epoch;
    auto left = this->state.consolidation_balance_to_consume;
    auto [epoch, remaining] = this->queue_balance(balance, filled, left, per_epoch);
    this->state.earliest_consolidation_epoch = epoch;
    this->state.consolidation_balance_to_consume = remaining;
    return epoch;
}

u64 Step::queue_one_exit() {
    auto [last, count] = ([&]() {
        if (auto opt = this->exit_queue; opt.has_value()) {
            auto queue = *opt;
            return queue;
        } else {
            {
                u64 last = 0;
                u64 count = 0;
                {
                    for (const auto &validator : this->state.validators) {
                        auto epoch = validator.exit_epoch;
                        if (epoch != FAR_FUTURE) {
                            if (epoch > last) {
                                last = epoch;
                                count = 0;
                            }
                            if (epoch == last) {
                                count = saturating_add(count, 1);
                            }
                        }
                    }
                }
                return std::pair{last, count};
            }
        }
    }());
    auto first = this->effective_epoch(this->current_epoch());
    auto queue = ((first > last) ? std::pair{first, u64(0)} : std::pair{last, count});
    if (queue.second >= this->churn_limit()) {
        queue = std::pair{add(queue.first, 1), 0};
    }
    this->exit_queue = std::pair{queue.first, saturating_add(queue.second, 1)};
    return queue.first;
}

void Step::initiate_exit(usize place) {
    const auto &validator = this->state.validators.lookup(place);
    if (validator.exit_epoch != FAR_FUTURE) {
        return;
    }
    auto epoch = ([&]() {
        if (this->s.has(Fork::Electra)) {
            auto balance = validator.effective_balance;
            return this->queue_exit(balance);
        } else {
            return this->queue_one_exit();
        }
    }());
    this->leave(place, epoch);
}

void Step::leave(usize place, u64 epoch) {
    auto withdrawable_epoch = add(epoch, this->s.min_validator_withdrawability_delay);
    auto &validator = this->state.validators.edit_in_step(place);
    validator.exit_epoch = epoch;
    validator.withdrawable_epoch = withdrawable_epoch;
    if (s.hegota_devnet_0 && s.has(Fork::Heze)) {
        if (auto found = validator_registration(place)) {
            auto &registrations = state.validator_pq_registrations;
            auto last = registrations.pop();
            if (*found < registrations.size())
                registrations.set(*found, last);
        }
    }
}

void Step::initiate_consolidation(usize source, usize target) {
    auto balance = this->state.validators.lookup(source).effective_balance;
    auto epoch = this->queue_consolidation(balance);
    this->leave(source, epoch);
    this->state.pending_consolidations.push_back(PendingConsolidation{
        .source_index = static_cast<u64>(source), .target_index = static_cast<u64>(target)});
}

u64 Step::whistleblower_reward(u64 balance) {
    if (this->s.has(Fork::Electra)) {
        return divide(balance, this->s.whistleblower_reward_quotient_electra);
    } else {
        return divide(balance, this->s.whistleblower_reward_quotient);
    }
}

u64 Step::slash(usize place) {
    auto epoch = this->current_epoch();
    this->initiate_exit(place);
    auto vector = this->s.epochs_per_slashings_vector;
    auto &validator = this->state.validators.edit_in_step(place);
    validator.slashed = true;
    validator.withdrawable_epoch = max(validator.withdrawable_epoch, add(epoch, vector));
    auto balance = validator.effective_balance;
    auto entry = static_cast<usize>(remainder(epoch, vector));
    const auto &slashed = add(this->state.slashings.at(entry), balance);
    this->state.slashings.set(entry, slashed);
    auto reward = this->whistleblower_reward(balance);
    const auto &s = this->s;
    auto quotient = ([&]() {
        if (s.has(Fork::Electra)) {
            return s.min_slashing_penalty_quotient_electra;
        } else if (s.has(Fork::Bellatrix)) {
            return s.min_slashing_penalty_quotient_bellatrix;
        } else if (s.has(Fork::Altair)) {
            return s.min_slashing_penalty_quotient_altair;
        } else {
            return s.min_slashing_penalty_quotient;
        }
    }());
    this->decrease_balance(place, divide(balance, quotient));
    auto proposer_part =
        (this->s.has(Fork::Altair) ? (multiply(reward, PROPOSER_WEIGHT) / WEIGHT_DENOMINATOR)
                                   : divide(reward, this->s.proposer_reward_quotient));
    auto proposer = static_cast<usize>(this->proposer());
    this->increase_balance(proposer, proposer_part);
    this->increase_balance(proposer, subtract(reward, proposer_part));
    if (this->s.has(Fork::Gloas)) {
        this->cancel_payments(static_cast<u64>(place));
    }
    // The proposer also receives the whistleblower's share above.
    return reward;
}

void Step::cancel_payments(u64 proposer) {
    auto count = this->state.builder_pending_payments.size();
    u64 i = 0;
    while (i < count) {
        if (this->state.builder_pending_payments.at(i).proposer_index == proposer) {
            this->clear_payment(i);
        }
        i += 1;
    }
}
