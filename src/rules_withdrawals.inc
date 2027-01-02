// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
void Expected::push(u64 validator_index, Address address, u64 amount) {
    this->withdrawals.push_back(Withdrawal{.index = this->next_index,
                                           .validator_index = validator_index,
                                           .address = address,
                                           .amount = amount});
    this->next_index = add(this->next_index, 1);
}

u64 Expected::withdrawn(u64 validator_index) const {
    u64 amount = 0;
    for (const auto &withdrawal : this->withdrawals) {
        if (withdrawal.validator_index == validator_index) {
            amount = add(amount, withdrawal.amount);
        }
    }
    return amount;
}

Expected Step::expected_withdrawals() {
    auto expected = Expected{.withdrawals = {},
                             .next_index = this->state.next_withdrawal_index,
                             .builder_payments = 0,
                             .partials = 0,
                             .builders_seen = 0};
    if (this->s.has(Fork::Gloas)) {
        this->add_builder_payments(expected);
    }
    if (this->s.has(Fork::Electra)) {
        this->add_partial_withdrawals(expected);
    }
    if (this->s.has(Fork::Gloas)) {
        this->sweep_builders(expected);
    }
    this->sweep_validators(expected);
    return expected;
}

std::vector<Withdrawal> Step::withdrawals() {
    return this->expected_withdrawals().withdrawals;
}

usize Step::shared_places() {
    return saturating_sub(static_cast<usize>(this->s.max_withdrawals_per_payload), 1);
}

void Step::add_builder_payments(Expected &expected) {
    // EIP-8394 reserves at least half of each payload for later sweeps.
    const auto limit = s.has(Fork::Izar) && s.orb_devnet_2
                           ? s.max_withdrawals_per_payload / 2
                           : shared_places();
    const auto &payments = this->state.builder_pending_withdrawals;
    auto count = payments.size();
    u64 done = 0;
    while ((expected.withdrawals.size() < limit) && (done < count)) {
        const auto &payment = payments.at(done);
        expected.push(payment.builder_index | BUILDER_INDEX_FLAG, payment.fee_recipient, payment.amount);
        done += 1;
    }
    expected.builder_payments = done;
}

void Step::add_partial_withdrawals(Expected &expected) {
    auto epoch = this->current_epoch();
    auto most = static_cast<usize>(this->s.max_pending_partials_per_withdrawals_sweep);
    most = saturating_add(expected.withdrawals.size(), most);
    auto limit = min(this->shared_places(), most);
    const auto &requests = this->state.pending_partial_withdrawals;
    auto count = requests.size();
    u64 done = 0;
    while ((expected.withdrawals.size() < limit) && (done < count)) {
        const auto &request = requests.at(done);
        if (request.withdrawable_epoch > epoch) {
            break;
        }
        auto index = request.validator_index;
        const auto &validator = this->validator(index);
        auto balance = this->state.balances.lookup(static_cast<usize>(index));
        balance = subtract(balance, expected.withdrawn(index));
        auto least = this->s.min_activation_balance;
        if (((validator.exit_epoch == FAR_FUTURE) && (validator.effective_balance >= least)) &&
            (balance > least)) {
            auto address = s.has(Fork::Izar) ? validator.pq().execution_address
                                             : address_of(validator.withdrawal_credentials);
            expected.push(index, address, min(request.amount, balance - least));
        }
        done += 1;
    }
    expected.partials = done;
}

void Step::sweep_builders(Expected &expected) {
    auto epoch = this->current_epoch();
    auto limit = this->shared_places();
    auto count = static_cast<u64>(this->state.builders.size());
    auto most = min(count, this->s.max_builders_per_withdrawals_sweep);
    auto index = this->state.next_withdrawal_builder_index;
    // Exited builders may still owe payments beyond this payload. Only
    // total debts if a builder can withdraw, and scan both queues once.
    std::vector<u64> reserved;
    auto reserve_payments = [&, start = index] {
        reserved.resize(most);
        auto reserve = [&](const BuilderPendingWithdrawal &payment) {
            auto i = payment.builder_index;
            if (i >= count)
                return; // Includes the deposit refund sentinel.
            auto offset = i >= start ? i - start : count - start + i;
            if (offset < most)
                reserved[offset] = add(reserved[offset], payment.amount);
        };
        for (const auto &payment : state.builder_pending_withdrawals)
            reserve(payment);
        for (const auto &pending : state.builder_pending_payments)
            reserve(pending.withdrawal);
    };
    u64 seen = 0;
    while ((seen < most) && (expected.withdrawals.size() < limit)) {
        const auto &builder = this->builder(index);
        auto name = (index | BUILDER_INDEX_FLAG);
        if (builder.withdrawable_epoch <= epoch && builder.balance) {
            const bool orb2 = s.has(Fork::Izar) && s.orb_devnet_2;
            if (orb2 && reserved.empty())
                reserve_payments();
            const auto debt = orb2 ? reserved[seen] : expected.withdrawn(name);
            const auto balance = saturating_sub(builder.balance, debt);
            if (balance)
                expected.push(name, builder.execution_address, balance);
        }
        index = remainder(saturating_add(index, 1), count);
        seen += 1;
    }
    expected.builders_seen = seen;
}

void Step::sweep_validators(Expected &expected) {
    auto epoch = this->current_epoch();
    auto limit = static_cast<usize>(this->s.max_withdrawals_per_payload);
    auto count = static_cast<u64>(this->state.validators.size());
    auto most = min(count, this->s.max_validators_per_withdrawals_sweep);
    auto index = this->state.next_withdrawal_validator_index;
    u64 seen = 0;
    while ((seen < most) && (expected.withdrawals.size() < limit)) {
        const auto &validator = this->validator(index);
        auto balance = this->state.balances.lookup(static_cast<usize>(index));
        balance = subtract(balance, expected.withdrawn(index));
        if (has_execution_credentials(this->s, validator)) {
            const auto &credentials = validator.withdrawal_credentials;
            auto address =
                s.has(Fork::Izar) ? validator.pq().execution_address : address_of(credentials);
            auto most = s.has(Fork::Izar) ? validator.pq().max_effective_balance
                                          : max_effective_balance(this->s, credentials);
            if ((validator.withdrawable_epoch <= epoch) && (balance > 0)) {
                expected.push(index, address, balance);
            } else if ((validator.effective_balance == most) && (balance > most)) {
                expected.push(index, address, balance - most);
            }
        }
        index = remainder(saturating_add(index, 1), count);
        seen += 1;
    }
}

void Step::apply_withdrawals(const Expected &expected) {
    const auto &withdrawals = expected.withdrawals;
    for (const auto &withdrawal : withdrawals) {
        auto index = withdrawal.validator_index;
        auto amount = withdrawal.amount;
        if (this->s.has(Fork::Gloas) && ((index & BUILDER_INDEX_FLAG) != 0)) {
            index &= ~BUILDER_INDEX_FLAG;
            if (s.has(Fork::Izar) && s.orb_devnet_2 && index == BUILDER_INDEX_DEPOSIT_REFUND)
                continue;
            auto balance = saturating_sub(this->builder(index).balance, amount);
            this->state.builders.edit_in_step(static_cast<usize>(index)).balance = balance;
        } else {
            auto place = this->place(index);
            this->decrease_balance(place, amount);
        }
    }
    this->state.next_withdrawal_index = expected.next_index;
    if (expected.builder_payments > 0) {
        auto queue = this->state.builder_pending_withdrawals.to_vec();
        this->state.builder_pending_withdrawals.replace_in_step(rest(queue, expected.builder_payments));
    }
    if (expected.partials > 0) {
        auto queue = this->state.pending_partial_withdrawals.to_vec();
        this->state.pending_partial_withdrawals.replace_in_step(rest(queue, expected.partials));
    }
    auto builders = static_cast<u64>(this->state.builders.size());
    if (this->s.has(Fork::Gloas) && (builders > 0)) {
        auto next = add(this->state.next_withdrawal_builder_index, expected.builders_seen);
        this->state.next_withdrawal_builder_index = remainder(next, builders);
    }
    auto validators = static_cast<u64>(this->state.validators.size());
    ensure(validators > 0, "there are no validators");
    auto is_full = (static_cast<u64>(withdrawals.size()) == this->s.max_withdrawals_per_payload);
    auto next = ((!withdrawals.empty() && is_full) ? add(withdrawals.back().validator_index, 1)
                                                   : add(this->state.next_withdrawal_validator_index,
                                                         this->s.max_validators_per_withdrawals_sweep));
    this->state.next_withdrawal_validator_index = remainder(next, validators);
}

void Step::process_withdrawals(const ExecutionPayload &payload) {
    auto expected = this->expected_withdrawals();
    if (payload.withdrawals != expected.withdrawals) {
        throw Invalid("a payload has the wrong withdrawals");
    }
    this->apply_withdrawals(expected);
}

void Step::process_expected_withdrawals() {
    if (this->state.latest_block_hash != this->state.latest_execution_payload_bid.block_hash) {
        return;
    }
    auto expected = this->expected_withdrawals();
    this->apply_withdrawals(expected);
    this->state.payload_expected_withdrawals = expected.withdrawals;
}
