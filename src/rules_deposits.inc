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

static Validator orb2_validator(const Spec &s, const PendingValidatorDeposit &deposit) {
    constexpr u8 pq_validator_version = 3;
    auto maximum = deposit.max_effective_balance;
    if (maximum < s.min_activation_balance || maximum > s.max_effective_balance_izar)
        maximum = s.max_effective_balance_izar;
    else
        maximum -= remainder(maximum, s.effective_balance_increment);
    Validator v{};
    v.izar.data = std::make_shared<IzarValidator>(IzarValidator{
        pq_validator_version, deposit.pubkey, deposit.vrf_root, deposit.execution_address, maximum});
    v.effective_balance =
        min(maximum, deposit.amount - remainder(deposit.amount, s.effective_balance_increment));
    v.activation_eligibility_epoch = v.activation_epoch = v.exit_epoch = v.withdrawable_epoch =
        FAR_FUTURE;
    return v;
}

void Step::process_pending_deposits() {
    const auto next_epoch = saturating_add(current_epoch(), 1);
    const auto available = add(state.deposit_balance_to_consume, activation_churn());
    const auto finalized_slot = start_of(state.finalized_checkpoint.epoch);
    const auto waits_for_bridge = !s.has(Fork::Fulu) &&
                                  state.eth1_deposit_index < state.deposit_requests_start_index;
    auto process = [&]<class D, Shape S>(Tracked<D, S> &queue, u64 limit, auto lookup) {
        u64 processed = 0;
        bool full = false;
        std::vector<D> postponed;
        usize next = 0;
        for (; next < queue.size() && next < limit; ++next) {
            const auto &deposit = queue[next];
            if ((waits_for_bridge && deposit.slot > GENESIS_SLOT) || deposit.slot > finalized_slot)
                break;
            const auto index = lookup(deposit);
            if (index) {
                const auto &v = state.validators[*index];
                if (v.withdrawable_epoch < next_epoch) {
                    increase_balance(*index, deposit.amount);
                    continue;
                }
                if (v.exit_epoch < FAR_FUTURE) {
                    postponed.push_back(deposit);
                    continue;
                }
            }
            const auto sum = add(processed, deposit.amount);
            if (sum > available) {
                full = true;
                break;
            }
            processed = sum;
            if (index)
                increase_balance(*index, deposit.amount);
            else if constexpr (std::is_same_v<D, PendingValidatorDeposit>)
                register_validator(orb2_validator(s, deposit), deposit.amount);
            else
                apply_pending_deposit(deposit);
        }
        if (next) {
            std::vector<D> left;
            left.reserve(queue.size() - next + postponed.size());
            left.insert(left.end(), queue.begin() + next, queue.end());
            extend(left, postponed);
            queue.replace_in_step(std::move(left));
        }
        state.deposit_balance_to_consume = full ? available - processed : 0;
    };
    if (s.has(Fork::Izar) && s.orb_devnet_2)
        process(state.pending_validator_deposits, s.max_pending_deposits_per_epoch_izar,
                [&](const auto &deposit) { return find(as_pubkey(deposit.pubkey)); });
    else
        process(state.pending_deposits, s.max_pending_deposits_per_epoch,
                [&](const auto &deposit) { return find_depositor(deposit); });
}
