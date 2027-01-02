// SPDX-License-Identifier: GPL-3.0-only
// Heze to Izar migration, adapted from eth-cl-rattle. See NOTICE.
void Step::upgrade_to_izar(u64 quorum) {
    ensure(!s.hegota_devnet_0, "legacy Heze registrations cannot be upgraded to Izar");
    const auto epoch = current_epoch();
    const auto final_slot = start_of(state.finalized_checkpoint.epoch);
    const auto heze = s.at(Fork::Heze);

    std::unordered_map<Pubkey, PqPubkey, KeyHash> builder_keys;
    for (const auto &r : state.builder_pq_registrations)
        builder_keys[r.builder_pubkey] = r.pq_data;
    std::vector<u8> registered_builder(state.builders.size());
    for (usize i = 0; i < state.builders.size(); ++i) {
        auto &b = state.builders.edit_in_step(i);
        auto it = builder_keys.find(b.pubkey);
        if (it != builder_keys.end() && b.withdrawable_epoch == FAR_FUTURE) {
            b.pq_pubkey = it->second;
            registered_builder[i] = 1;
        } else {
            b.withdrawable_epoch = min(b.withdrawable_epoch, epoch);
            b.pq_pubkey = legacy_key(b.pubkey, 0);
        }
        b.pubkey = {};
    }
    for (usize i = 0; i < state.builder_pending_payments.size(); ++i) {
        auto &p = state.builder_pending_payments.edit_in_step(i);
        if (!p.withdrawal.amount || at(registered_builder, p.withdrawal.builder_index))
            continue;
        if (p.weight >= quorum)
            state.builder_pending_withdrawals.push_back(p.withdrawal);
        p = {};
    }

    // Record the old public keys for queued deposits before replacing any key.
    auto deposits = state.pending_deposits.to_vec();
    std::vector<std::optional<usize>> depositors;
    for (const auto &d : deposits)
        depositors.push_back(shared.place(state.validators, d.pubkey));
    std::vector<u8> registered(state.validators.size());
    for (usize i = 0; i < state.validators.size(); ++i) {
        auto &v = state.validators.edit_in_step(i);
        auto fields = std::make_shared<IzarValidator>();
        fields->pq_pubkey = legacy_key(v.pubkey, 0);
        fields->vrf_root = legacy_key(v.pubkey, 1);
        if (has_execution_credentials(heze, v))
            fields->execution_address = address_of(v.withdrawal_credentials);
        fields->max_effective_balance = max_effective_balance(heze, v.withdrawal_credentials);
        v.izar.data = std::move(fields);
        v.pubkey = {};
        v.withdrawal_credentials = {};
    }
    auto consolidations = state.pending_consolidations.to_vec();
    for (const auto &r : state.validator_pq_registrations) {
        if (r.slot > final_slot)
            continue;
        auto &v = state.validators.edit_in_step(place(r.validator_index));
        if (r.target_index != r.validator_index) {
            if (v.exit_epoch == FAR_FUTURE)
                consolidations.push_back({r.validator_index, r.target_index});
            continue;
        }
        auto fields = std::make_shared<IzarValidator>(v.pq());
        std::copy_n(r.pq_data.begin(), 40, fields->pq_pubkey.begin());
        std::copy_n(r.pq_data.begin() + 40, 40, fields->vrf_root.begin());
        registered[r.validator_index] = fields->pq_pubkey != v.pq().pq_pubkey;
        auto threshold = multiply(r.sweep_threshold, s.effective_balance_increment);
        if (threshold >= s.min_activation_balance && threshold <= s.max_effective_balance_izar)
            fields->max_effective_balance = threshold;
        fields->max_effective_balance = max(fields->max_effective_balance, v.effective_balance);
        v.izar.data = std::move(fields);
    }
    // Protect funds already reserved for withdrawals while settling pending
    // consolidations against the new per-validator balance limits.
    std::unordered_map<u64, u64> reserved;
    auto withdrawals = state.pending_partial_withdrawals.to_vec();
    for (const auto &w : withdrawals) {
        auto &amount = reserved[w.validator_index];
        amount = add(amount, w.amount);
    }
    for (const auto &c : consolidations) {
        auto source = place(c.source_index), target = place(c.target_index);
        const auto &a = state.validators[source], &b = state.validators[target];
        if (a.activation_epoch > epoch || a.slashed || b.exit_epoch != FAR_FUTURE || !registered[target])
            continue;
        auto room = saturating_sub(b.pq().max_effective_balance, state.balances.lookup(target));
        auto free = saturating_sub(state.balances.lookup(source), reserved[source]);
        auto amount = min(room, free);
        decrease_balance(source, amount);
        increase_balance(target, amount);
    }
    state.pending_deposits.replace({});
    for (usize i = 0; i < deposits.size(); ++i) {
        auto &d = deposits[i];
        if (depositors[i])
            d.pubkey = as_pubkey(state.validators[*depositors[i]].pq().pq_pubkey);
        else if (is_pq_key(d.pubkey))
            continue;
        state.pending_deposits.push_back(d);
    }
    std::erase_if(withdrawals, [&](const auto &w) { return !at(registered, w.validator_index); });
    state.pending_partial_withdrawals.replace_in_step(withdrawals);
    auto delay = add(epoch, s.unregistered_validator_withdrawability_delay);
    for (usize i = 0; i < registered.size(); ++i) {
        if (registered[i])
            continue;
        auto &v = state.validators.edit_in_step(i);
        if (v.slashed || v.withdrawable_epoch < epoch)
            continue;
        v.withdrawable_epoch = v.exit_epoch == FAR_FUTURE ? delay : max(delay, v.withdrawable_epoch);
        v.exit_epoch = min(epoch, v.exit_epoch);
    }
    process_effective_balance_updates();
    state.current_sync_committee = {};
    state.next_sync_committee = {};
    state.pending_consolidations.replace({});
    state.validator_pq_registrations.replace({});
    state.builder_pq_registrations.replace({});
    state.core_entry_balance = 0;
    state.attesting_sets = std::vector<AttestingSet>(s.attesting_set_epochs);
    if (epoch > 0)
        state.attesting_sets.edit(remainder(epoch - 1, s.attesting_set_epochs)).epoch = epoch - 1;
    auto core = rank_core(epoch, {});
    core.resize(std::min<usize>(core.size(), s.core_size));
    assign_orbit(epoch, core);
    assign_orbit(add(epoch, 1), core);
    shared.cache.clear();
    std::vector<Ptc> window;
    for (usize i = 0; i < s.slots_per_epoch; ++i) {
        auto ptc = state.ptc_window.at(i).to_vec();
        ensure(ptc.size() >= s.ptc_size_izar, "short Heze payload committee");
        ptc.resize(s.ptc_size_izar);
        window.emplace_back(std::move(ptc));
    }
    std::vector<u64> proposers;
    for (u64 offset = 0; offset <= s.min_seed_lookahead; ++offset) {
        auto next = add(epoch, offset);
        extend(proposers, find_proposers(next));
        extend(window, find_ptcs(next));
    }
    state.proposer_lookahead = std::move(proposers);
    state.ptc_window.replace_in_step(window);
}
