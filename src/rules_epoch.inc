// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
void Step::process_epoch() {
    auto s = this->s;
    auto brief = this->brief();
    this->justify(brief);
    if (s.has(Fork::Altair)) {
        this->update_inactivity(brief);
    }
    this->reward(brief);
    brief = {};
    this->process_registry_updates();
    this->process_slashings();
    if (!s.has(Fork::Heze)) {
        this->process_eth1_data_reset();
    }
    if (s.has(Fork::Electra)) {
        this->process_pending_deposits();
        this->process_pending_consolidations();
    }
    if (s.has(Fork::Gloas)) {
        this->process_builder_pending_payments();
    }
    this->process_effective_balance_updates();
    this->process_slashings_reset();
    this->process_randao_mixes_reset();
    this->process_historical_update();
    if (s.has(Fork::Altair)) {
        this->process_participation_flag_updates();
        if (!s.has(Fork::Izar))
            this->process_sync_committee_updates();
    } else {
        this->process_participation_record_updates();
    }
    if (s.has(Fork::Fulu)) {
        this->process_proposer_lookahead();
    }
    if (s.has(Fork::Gloas)) {
        if (s.has(Fork::Izar))
            process_attesting_set_update();
        this->process_ptc_window();
    }
}

bool Step::ends(u64 period) {
    return (remainder(saturating_add(this->current_epoch(), 1), period) == 0);
}

void Step::process_eth1_data_reset() {
    if (this->ends(this->s.epochs_per_eth1_voting_period)) {
        this->state.eth1_data_votes.replace({});
    }
}

void Step::process_slashings_reset() {
    auto next = saturating_add(this->current_epoch(), 1);
    auto place = remainder(next, this->s.epochs_per_slashings_vector);
    this->state.slashings.set(static_cast<usize>(place), 0);
}

void Step::process_randao_mixes_reset() {
    auto epoch = this->current_epoch();
    auto next = saturating_add(epoch, 1);
    auto place = remainder(next, this->s.epochs_per_historical_vector);
    auto mix = this->randao_mix(epoch);
    this->state.randao_mixes.set(static_cast<usize>(place), mix);
}

void Step::process_historical_update() {
    auto epochs = divide(this->s.slots_per_historical_root, this->s.slots_per_epoch);
    if (!this->ends(epochs)) {
        return;
    }

    auto blocks = hash_tree_root(this->s, this->state.block_roots);
    auto states = hash_tree_root(this->s, this->state.state_roots);
    if (this->s.has(Fork::Capella)) {
        this->state.historical_summaries.push_back(
            HistoricalSummary{.block_summary_root = blocks, .state_summary_root = states});
    } else {
        this->state.historical_roots.push_back(pair_hash(blocks, states));
    }
}

void Step::process_participation_record_updates() {
    auto &state = this->state;
    decltype(this->state.current_epoch_attestations) none = {};
    state.previous_epoch_attestations = std::exchange(state.current_epoch_attestations, none);
}

void Step::process_participation_flag_updates() {
    auto &state = this->state;
    using Flags = decltype(state.current_epoch_participation);
    state.previous_epoch_participation = std::exchange(
        state.current_epoch_participation, Flags::zeros(state.current_epoch_participation.size()));
}

void Step::process_sync_committee_updates() {
    if (this->ends(this->s.epochs_per_sync_committee_period)) {
        auto next = this->next_sync_committee();
        this->state.current_sync_committee = this->state.next_sync_committee;
        this->state.next_sync_committee = next;
    }
}

u64 Step::epoch_to_fix() {
    return saturating_add(saturating_add(this->current_epoch(), this->s.min_seed_lookahead), 1);
}

void Step::process_proposer_lookahead() {
    auto epoch = this->epoch_to_fix();
    auto slots = static_cast<usize>(this->s.slots_per_epoch);
    auto lookahead = rest(this->state.proposer_lookahead.to_vec(), slots);
    extend(lookahead, this->find_proposers(epoch));
    this->state.proposer_lookahead = lookahead;
}

void Step::process_ptc_window() {
    auto epoch = this->epoch_to_fix();
    auto slots = static_cast<usize>(this->s.slots_per_epoch);
    auto window = rest(this->state.ptc_window.to_vec(), slots);
    extend(window, this->find_ptcs(epoch));
    this->state.ptc_window.replace_in_step(window);
}

void Step::process_builder_pending_payments() {
    auto slots = static_cast<usize>(this->s.slots_per_epoch);
    auto [part, whole] = BUILDER_PAYMENT_THRESHOLD;
    auto per_slot = divide(this->active().balance, this->s.slots_per_epoch);
    auto quorum = scale(per_slot, part, whole);
    auto old = this->state.builder_pending_payments.to_vec();
    std::vector<BuilderPendingPayment> payments;
    payments.reserve(old.size());
    u64 i = 0;
    while (i < slots) {
        auto payment = at(old, i);
        if (payment.weight >= quorum) {
            this->state.builder_pending_withdrawals.push_back(payment.withdrawal);
        }
        payments.push_back(at(old, saturating_add(slots, i)));
        i += 1;
    }
    for (u64 iteration = 0; iteration < slots; ++iteration) {
        payments.push_back(zero<BuilderPendingPayment>(this->s));
    }
    this->state.builder_pending_payments.replace_in_step(payments);
}
