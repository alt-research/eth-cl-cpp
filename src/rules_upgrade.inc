// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
void Step::upgrade(Fork fork) {
    ensure(usize(this->s.fork) + 1 == usize(fork), "forks can't be left out");
    u64 quorum = 0;
    if (fork == Fork::Izar) {
        const auto [part, whole] = BUILDER_PAYMENT_THRESHOLD;
        quorum = scale(divide(active().balance, s.slots_per_epoch), part, whole);
    }
    this->s = this->s.at(fork);
    this->forget();
    this->state.fork = ForkRecord{.previous_version = this->state.fork.current_version,
                                  .current_version = this->s.version(fork),
                                  .epoch = this->current_epoch()};
    switch (fork) {
    case Fork::Altair: {
        this->upgrade_to_altair();
        break;
    }
    case Fork::Bellatrix: {
        {
            this->state.latest_execution_payload_header = zero<ExecutionPayloadHeader>(this->s);
        }
        break;
    }
    case Fork::Electra: {
        this->upgrade_to_electra();
        break;
    }
    case Fork::Fulu: {
        this->upgrade_to_fulu();
        break;
    }
    case Fork::Gloas: {
        this->upgrade_to_gloas();
        break;
    }
    case Fork::Izar:
        upgrade_to_izar(quorum);
        break;
    case Fork::Heze: {
        {
            auto empty = zero<BeaconState>(this->s);
            this->state.eth1_data = empty.eth1_data;
            this->state.eth1_data_votes = empty.eth1_data_votes;
            this->state.eth1_deposit_index = 0;
            this->state.deposit_requests_start_index = 0;
        }
        break;
    }
    default: {
        break;
    }
    }
}

void Step::upgrade_to_altair() {
    auto count = this->state.validators.size();
    this->state.current_epoch_participation = decltype(state.current_epoch_participation)::zeros(count);
    this->state.inactivity_scores = decltype(this->state.inactivity_scores)::zeros(count);
    this->state.current_epoch_attestations.replace({});
    auto pending = this->state.previous_epoch_attestations.to_vec();
    this->state.previous_epoch_attestations.replace({});
    auto participation = std::vector<u8>(count);
    for (const auto &attestation : pending) {
        const auto &data = attestation.data;
        auto flags = this->earned_flags(data, attestation.inclusion_delay, 0);
        auto committee = this->committee(data.slot, data.index);
        u64 k = 0;
        while (k < committee.size()) {
            if (attestation.aggregation_bits.get(k)) {
                auto earned = ((static_cast<u8>(flags[0]) | ((static_cast<u8>(flags[1])) << 1ULL)) |
                               ((static_cast<u8>(flags[2])) << 2));
                participation[static_cast<usize>(committee[k])] |= earned;
            }
            k += 1;
        }
    }
    this->state.previous_epoch_participation.replace_in_step(participation);
    auto committee = this->next_sync_committee();
    this->state.current_sync_committee = committee;
    this->state.next_sync_committee = committee;
}

void Step::upgrade_to_electra() {
    auto first = this->effective_epoch(this->current_epoch());
    auto last = first;
    std::vector<std::pair<u64, usize>> waiting;
    auto count = this->state.validators.size();
    u64 i = 0;
    while (i < count) {
        const auto &validator = this->state.validators.at(i);
        if (validator.exit_epoch != FAR_FUTURE) {
            last = max(last, validator.exit_epoch);
        }
        if (validator.activation_epoch == FAR_FUTURE) {
            waiting.push_back(std::pair{validator.activation_eligibility_epoch, i});
        }
        i += 1;
    }
    this->state.deposit_requests_start_index = UNSET_DEPOSIT_REQUESTS_START;
    this->state.earliest_exit_epoch = add(last, 1);
    this->state.earliest_consolidation_epoch = first;
    this->state.exit_balance_to_consume = this->exit_churn();
    this->state.consolidation_balance_to_consume = this->consolidation_churn();
    std::sort(waiting.begin(), waiting.end());
    for (const auto &[eligibility, place] : waiting) {
        auto balance = this->state.balances.lookup(place);
        this->state.balances.set(place, 0);
        auto &validator = this->state.validators.edit_in_step(place);
        validator.effective_balance = 0;
        validator.activation_eligibility_epoch = FAR_FUTURE;
        this->queue_balance_as_deposit(place, balance);
    }
    count = this->state.validators.size();
    i = 0;
    while (i < count) {
        if (is_compounding(this->state.validators.at(i).withdrawal_credentials)) {
            this->queue_excess_balance(i);
        }
        i += 1;
    }
}

void Step::upgrade_to_fulu() {
    std::vector<u64> lookahead;
    auto epochs = saturating_add(this->s.min_seed_lookahead, 1);
    u64 i = 0;
    while (i < epochs) {
        extend(lookahead, this->find_proposers(add(this->current_epoch(), i)));
        i += 1;
    }
    this->state.proposer_lookahead = lookahead;
}

void Step::upgrade_to_gloas() {
    auto empty = zero<BeaconState>(this->s);
    const auto &header = this->state.latest_execution_payload_header;
    auto block_hash = header.block_hash;
    auto bid = zero<ExecutionPayloadBid>(this->s);
    bid.parent_block_hash = header.parent_hash;
    bid.parent_block_root = this->state.latest_block_header.parent_root;
    bid.block_hash = block_hash;
    bid.prev_randao = header.prev_randao;
    bid.gas_limit = header.gas_limit;
    bid.builder_index = SELF_BUILD;
    bid.slot = this->state.latest_block_header.slot;
    bid.execution_requests_root = hash_tree_root(this->s, zero<ExecutionRequests>(this->s));
    this->state.latest_execution_payload_bid = bid;
    this->state.latest_block_hash = block_hash;
    this->state.latest_execution_payload_header = empty.latest_execution_payload_header;
    this->state.execution_payload_availability = empty.execution_payload_availability;
    this->state.builder_pending_payments = empty.builder_pending_payments;
    auto length = this->s.slots_per_historical_root;
    auto now = remainder(this->state.slot, length);
    u64 slot = 0;
    while (slot < length) {
        this->state.execution_payload_availability.set(static_cast<usize>(slot), slot != now);
        slot += 1;
    }
    auto slots = static_cast<usize>(this->s.slots_per_epoch);
    auto window = empty.ptc_window.to_vec();
    window.resize(slots);
    auto epochs = saturating_add(this->s.min_seed_lookahead, 1);
    u64 i = 0;
    while (i < epochs) {
        extend(window, this->find_ptcs(add(this->current_epoch(), i)));
        i += 1;
    }
    this->state.ptc_window.replace_in_step(window);
    this->onboard_builders();
}

void Step::onboard_builders() {
    auto deposits = this->state.pending_deposits.to_vec();
    std::vector<PendingDeposit> kept;
    for (const auto &deposit : deposits) {
        if (deposit.withdrawal_credentials[0] != BUILDER_WITHDRAWAL) {
            kept.push_back(deposit);
            continue;
        }
        if (auto opt = this->find_builder(deposit.pubkey); opt.has_value()) {
            auto place = *opt;
            auto &builder = this->state.builders.edit_in_step(place);
            builder.balance = add(builder.balance, deposit.amount);
        } else if (this->is_pending_deposit_signed(deposit)) {
            auto address = address_of(deposit.withdrawal_credentials);
            this->add_builder(deposit.pubkey, address, deposit.amount, deposit.slot);
        } else if (this->find(deposit.pubkey).has_value() || this->is_pending_validator(kept, deposit)) {
            kept.push_back(deposit);
        }
    }
    this->state.pending_deposits.replace_in_step(kept);
}

bool Step::is_pending_deposit_signed(const PendingDeposit &deposit) {
    return this->is_deposit_signed(deposit.pubkey, deposit.withdrawal_credentials, deposit.amount,
                                   deposit.signature, false);
}

bool Step::is_pending_validator(std::span<const PendingDeposit> pending, const PendingDeposit &deposit) {
    for (const auto &other : pending) {
        if ((other.pubkey == deposit.pubkey) && this->is_pending_deposit_signed(other)) {
            return true;
        }
    }
    return false;
}
