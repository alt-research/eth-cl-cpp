// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
bool Step::is_deposit_signed(const Pubkey &pubkey, const Root &credentials, u64 amount,
                             const Signature &signature, bool is_builder) {
    if (!this->s.checks_signatures) {
        return true;
    }
    auto deposit_message =
        DepositMessage{.pubkey = pubkey, .withdrawal_credentials = credentials, .amount = amount};
    auto purpose = (is_builder ? DOMAIN_BUILDER_DEPOSIT : DOMAIN_DEPOSIT);
    auto domain = compute_domain(this->s, purpose, this->s.version(Fork::Phase0), Bytes<32>{});
    auto message = signing_root(this->s, deposit_message, domain);
    return this->shared.is_signed(pubkey, message, signature);
}

void Step::add_validator(const Pubkey &pubkey, const Root &credentials, u64 amount) {
    auto validator = new_validator(this->s, pubkey, credentials, amount);
    register_validator(validator, amount);
}
void Step::register_validator(const Validator &validator, u64 amount) {
    this->state.validators.push_back(validator);
    this->state.balances.push_back(amount);
    if (this->s.has(Fork::Altair)) {
        this->state.previous_epoch_participation.push_back(0);
        this->state.current_epoch_participation.push_back(0);
        this->state.inactivity_scores.push_back(0);
    }
}

void Step::process_deposit(const Deposit &deposit) {
    ensure(is_valid_branch(hash_tree_root(this->s, deposit.data), deposit.proof, DEPOSIT_TREE_DEPTH + 1,
                           this->state.eth1_deposit_index, this->state.eth1_data.deposit_root),
           "a deposit isn't in the deposit tree");
    this->state.eth1_deposit_index = add(this->state.eth1_deposit_index, 1);
    const auto &data = deposit.data;
    auto place = this->find(data.pubkey);
    auto is_electra = this->s.has(Fork::Electra);
    if (!place.has_value()) {
        const auto &credentials = data.withdrawal_credentials;
        if (!this->is_deposit_signed(data.pubkey, credentials, data.amount, data.signature, false)) {
            return;
        }
        auto amount = (is_electra ? 0 : data.amount);
        this->add_validator(data.pubkey, credentials, amount);
    }
    if (is_electra) {
        this->state.pending_deposits.push_back(
            PendingDeposit{.pubkey = data.pubkey,
                           .withdrawal_credentials = data.withdrawal_credentials,
                           .amount = data.amount,
                           .signature = data.signature,
                           .slot = GENESIS_SLOT});
    } else if (auto opt = place; opt.has_value()) {
        auto place = *opt;
        this->increase_balance(place, data.amount);
    }
}

std::optional<usize> Step::find_depositor(const PendingDeposit &deposit) {
    if (!s.has(Fork::Izar))
        return find(deposit.pubkey);
    return find(as_pubkey(deposit_key(deposit.pubkey, deposit.withdrawal_credentials)));
}
void Step::apply_pending_deposit(const PendingDeposit &deposit) {
    if (auto opt = find_depositor(deposit); opt.has_value()) {
        auto place = *opt;
        return this->increase_balance(place, deposit.amount);
    }
    if (this->s.has(Fork::Heze) && (deposit.withdrawal_credentials[0] == BLS_WITHDRAWAL)) {
        return;
    }
    if (s.has(Fork::Izar)) {
        const auto &c = deposit.withdrawal_credentials;
        const auto wanted = saturating_mul(u64(c[1]) + (u64(c[2]) << 8), s.effective_balance_increment);
        const auto most = wanted < s.min_activation_balance ? s.max_effective_balance_izar
                                                            : min(wanted, s.max_effective_balance_izar);
        IzarValidator fields;
        fields.pq_pubkey = deposit_key(deposit.pubkey, c);
        fields.max_effective_balance = most;
        fields.execution_address = address_of(c);
        Validator v{};
        v.activation_eligibility_epoch = v.activation_epoch = v.exit_epoch = v.withdrawable_epoch =
            FAR_FUTURE;
        if (is_pq_key(deposit.pubkey))
            std::copy_n(deposit.signature.begin(), 40, fields.vrf_root.begin());
        else {
            fields.vrf_root = legacy_key(deposit.pubkey, 1);
            v.exit_epoch = current_epoch();
            v.withdrawable_epoch = add(v.exit_epoch, s.min_validator_withdrawability_delay);
        }
        v.izar.data = std::make_shared<IzarValidator>(fields);
        v.effective_balance =
            min(most, deposit.amount - remainder(deposit.amount, s.effective_balance_increment));
        return register_validator(v, deposit.amount);
    }
    if (this->is_deposit_signed(deposit.pubkey, deposit.withdrawal_credentials, deposit.amount,
                                deposit.signature, false)) {
        this->add_validator(deposit.pubkey, deposit.withdrawal_credentials, deposit.amount);
    }
}

void Step::process_pending_deposits() {
    auto next_epoch = saturating_add(this->current_epoch(), 1);
    auto available = add(this->state.deposit_balance_to_consume, this->activation_churn());
    auto finalized_slot = this->start_of(this->state.finalized_checkpoint.epoch);
    auto waits_for_bridge = (!this->s.has(Fork::Fulu) && (this->state.eth1_deposit_index <
                                                          this->state.deposit_requests_start_index));
    auto deposits = this->state.pending_deposits.to_vec();
    u64 processed = 0;
    auto is_full = false;
    std::vector<PendingDeposit> postponed;
    u64 next = 0;
    while ((next < deposits.size()) &&
           ((static_cast<u64>(next)) < this->s.max_pending_deposits_per_epoch)) {
        const auto &deposit = deposits[next];
        if ((waits_for_bridge && (deposit.slot > GENESIS_SLOT)) || (deposit.slot > finalized_slot)) {
            break;
        }
        auto [is_exited, is_withdrawn] = ([&]() {
            if (auto opt = find_depositor(deposit); opt.has_value()) {
                auto place = *opt;
                {
                    const auto &validator = this->state.validators.at(place);
                    return std::pair{(validator.exit_epoch < FAR_FUTURE),
                                     (validator.withdrawable_epoch < next_epoch)};
                }
            } else {
                return std::pair{false, false};
            }
        }());
        if (is_withdrawn) {
            this->apply_pending_deposit(deposit);
        } else if (is_exited) {
            postponed.push_back(deposit);
        } else {
            auto sum = add(processed, deposit.amount);
            if (sum > available) {
                is_full = true;
                break;
            }
            processed = sum;
            this->apply_pending_deposit(deposit);
        }
        next += 1;
    }
    auto left = rest(deposits, next);
    extend(left, postponed);
    this->state.pending_deposits.replace_in_step(left);
    this->state.deposit_balance_to_consume = (is_full ? saturating_sub(available, processed) : 0);
}
