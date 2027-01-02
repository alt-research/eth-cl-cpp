// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
u64 Step::pending_withdrawal(u64 index) {
    u64 amount = 0;
    {
        for (const auto &withdrawal : this->state.pending_partial_withdrawals) {
            if (withdrawal.validator_index == index) {
                amount = add(amount, withdrawal.amount);
            }
        }
    }
    return amount;
}

void Step::process_deposit_request(const DepositRequest &request) {
    if (s.has(Fork::Izar) && !is_pq_key(request.pubkey))
        return;
    if (!this->s.has(Fork::Fulu) &&
        (this->state.deposit_requests_start_index == UNSET_DEPOSIT_REQUESTS_START)) {
        this->state.deposit_requests_start_index = request.index;
    }
    this->state.pending_deposits.push_back(
        PendingDeposit{.pubkey = request.pubkey,
                       .withdrawal_credentials = request.withdrawal_credentials,
                       .amount = request.amount,
                       .signature = request.signature,
                       .slot = this->state.slot});
}

bool Step::is_staying(usize place) {
    const auto &validator = this->state.validators.lookup(place);
    auto epoch = this->current_epoch();
    return (is_active(validator, epoch) && (validator.exit_epoch == FAR_FUTURE));
}

bool Step::has_served(usize place) {
    auto since = this->state.validators.lookup(place).activation_epoch;
    return ((since <= this->current_epoch()) &&
            ((this->current_epoch() - since) >= this->s.shard_committee_period));
}

void Step::process_withdrawal_request(const WithdrawalRequest &request) {
    auto is_full_exit = (request.amount == FULL_EXIT_REQUEST_AMOUNT);
    auto waiting = static_cast<u64>(this->state.pending_partial_withdrawals.size());
    if ((waiting == this->s.pending_partial_withdrawals_limit) && !is_full_exit) {
        return;
    }
    auto maybe_place = this->find(request.validator_pubkey);
    if (!maybe_place) {
        return;
    }
    auto place = *maybe_place;
    const auto &validator = this->state.validators.lookup(place);
    bool owner = s.has(Fork::Izar)
                     ? validator.pq().execution_address == request.source_address
                     : has_execution_credentials(s, validator) &&
                           address_of(validator.withdrawal_credentials) == request.source_address;
    if (!owner || !is_staying(place) || !has_served(place)) {
        return;
    }
    auto pending = this->pending_withdrawal(static_cast<u64>(place));
    if (is_full_exit) {
        if (pending == 0) {
            this->initiate_exit(place);
        }
        return;
    }
    auto balance = this->state.balances.lookup(place);
    auto least = this->s.min_activation_balance;
    auto bound = add(least, pending);
    if (((s.has(Fork::Izar) || is_compounding(validator.withdrawal_credentials)) &&
         (validator.effective_balance >= least)) &&
        (balance > bound)) {
        auto amount = min(saturating_sub(balance, bound), request.amount);
        auto epoch = this->queue_exit(amount);
        auto withdrawable_epoch = add(epoch, this->s.min_validator_withdrawability_delay);
        this->state.pending_partial_withdrawals.push_back(
            PendingPartialWithdrawal{.validator_index = static_cast<u64>(place),
                                     .amount = amount,
                                     .withdrawable_epoch = withdrawable_epoch});
    }
}

void Step::queue_excess_balance(usize place) {
    auto least = this->s.min_activation_balance;
    auto balance = this->state.balances.lookup(place);
    if (balance > least) {
        this->state.balances.set(place, least);
        this->queue_balance_as_deposit(place, balance - least);
    }
}

void Step::queue_balance_as_deposit(usize place, u64 amount) {
    const auto &validator = this->state.validators.lookup(place);
    auto deposit = PendingDeposit{.pubkey = validator.pubkey,
                                  .withdrawal_credentials = validator.withdrawal_credentials,
                                  .amount = amount,
                                  .signature = INFINITY_SIGNATURE,
                                  .slot = GENESIS_SLOT};
    this->state.pending_deposits.push_back(deposit);
}

void Step::process_consolidation_request(const ConsolidationRequest &request) {
    auto maybe_source = this->find(request.source_pubkey);
    if (!maybe_source) {
        return;
    }
    auto source = *maybe_source;
    const auto &validator = this->state.validators.lookup(source);
    if (s.has(Fork::Izar)) {
        if (request.source_pubkey == request.target_pubkey ||
            state.pending_consolidations.size() == s.pending_consolidations_limit ||
            validator.pq().execution_address != request.source_address)
            return;
        auto target = find(request.target_pubkey);
        if (!target || !is_staying(*target) || !is_staying(source) || !has_served(source) ||
            consolidation_churn() <= s.min_activation_balance || pending_withdrawal(source))
            return;
        // Orbit measurements v1.7.5 removes the combined balance cap at admission.
        if (!s.orb_devnet_2 &&
            add(state.balances.lookup(source), state.balances.lookup(*target)) >
                add(state.validators[*target].pq().max_effective_balance, s.effective_balance_increment))
            return;
        return initiate_consolidation(source, *target);
    }
    auto is_owner = (address_of(validator.withdrawal_credentials) == request.source_address);
    if (request.source_pubkey == request.target_pubkey) {
        if ((is_owner && has_eth1_credentials(validator)) && this->is_staying(source)) {
            auto &validator = this->state.validators.edit_in_step(source);
            validator.withdrawal_credentials[0] = COMPOUNDING_WITHDRAWAL;
            this->queue_excess_balance(source);
        }
        return;
    }
    if (!is_owner || !has_execution_credentials(this->s, validator)) {
        return;
    }
    auto waiting = static_cast<u64>(this->state.pending_consolidations.size());
    if ((waiting == this->s.pending_consolidations_limit) ||
        (this->consolidation_churn() <= this->s.min_activation_balance)) {
        return;
    }
    auto maybe_target = this->find(request.target_pubkey);
    if (!maybe_target) {
        return;
    }
    auto target = *maybe_target;
    if ((((!is_compounding(this->state.validators.lookup(target).withdrawal_credentials) ||
           !this->is_staying(source)) ||
          !this->is_staying(target)) ||
         !this->has_served(source)) ||
        (this->pending_withdrawal(static_cast<u64>(source)) > 0)) {
        return;
    }
    this->initiate_consolidation(source, target);
}
