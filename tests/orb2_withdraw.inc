// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_withdraw() {
    Spec s(true, Fork::Izar);
    s.orb_devnet_2 = true;
    s.shard_committee_period = 0;
    s.pending_partial_withdrawals_limit = 2;
    s.consolidation_churn_limit_quotient = 1;
    const auto inc = s.effective_balance_increment;
    const auto stake = s.min_activation_balance;
    auto initial = zero<BeaconState>(s);
    for (u8 i = 1; i <= 2; ++i) {
        auto pq = std::make_shared<IzarValidator>();
        pq->pq_pubkey.back() = i;
        pq->execution_address.back() = i;
        pq->max_effective_balance = stake;
        Validator v{};
        v.izar.data = pq;
        v.effective_balance = stake;
        v.exit_epoch = v.withdrawable_epoch = FAR_FUTURE;
        initial.validators.push_back(v);
        initial.balances.push_back(stake + 2 * inc);
    }
    initial.attesting_sets.set(0, AttestingSet{0, std::vector<u64>{0, 1}, {}, 0});
    const auto source = as_pubkey(initial.validators[0].pq().pq_pubkey);
    const auto target = as_pubkey(initial.validators[1].pq().pq_pubkey);
    const auto owner = initial.validators[0].pq().execution_address;
    const auto other = initial.validators[1].pq().execution_address;
    auto legacy = source;
    legacy[0] = 1;
    {
        Shared shared;
        auto state = initial;
        Step step(s, state, shared);
        step.process_withdrawal_request({owner, legacy, inc});
        step.process_withdrawal_request({other, source, inc});
        ensure(state.pending_partial_withdrawals.size() == 0, "Orb 2 invalid withdrawal");
        step.process_withdrawal_request({owner, source, inc});
        step.process_withdrawal_request({owner, source, 3 * inc});
        step.process_withdrawal_request({other, target, inc});
        const auto &queue = state.pending_partial_withdrawals;
        ensure(queue.size() == 2 && queue[0].amount == inc && queue[1].amount == inc &&
                   queue[1].validator_index == 0 &&
                   queue[1].withdrawable_epoch ==
                       state.earliest_exit_epoch + s.min_validator_withdrawability_delay,
               "Orb 2 pending amounts or partial withdrawal queue limit");
        step.process_consolidation_request({owner, source, target});
        step.process_withdrawal_request({owner, source, FULL_EXIT_REQUEST_AMOUNT});
        step.process_withdrawal_request({other, target, FULL_EXIT_REQUEST_AMOUNT});
        ensure(state.pending_consolidations.size() == 0 &&
                   state.validators[0].exit_epoch == FAR_FUTURE &&
                   state.validators[1].exit_epoch != FAR_FUTURE,
               "Orb 2 pending withdrawals must block only their own validator's exit");
    }
    for (bool orb2 : {false, true}) {
        s.orb_devnet_2 = orb2;
        Shared shared;
        auto state = initial;
        Step step(s, state, shared);
        step.process_consolidation_request({owner, source, source});
        step.process_consolidation_request({owner, legacy, target});
        step.process_consolidation_request({other, target, legacy});
        step.process_consolidation_request({other, source, target});
        step.s.consolidation_churn_limit_quotient = 2;
        step.process_consolidation_request({owner, source, target});
        ensure(state.pending_consolidations.size() == 0, "Izar invalid or low-churn consolidation");
        step.s.consolidation_churn_limit_quotient = 1;
        step.process_consolidation_request({owner, source, target});
        // Only Orb 2 accepts the combined balance above the target's cap.
        const auto &queue = state.pending_consolidations;
        ensure(queue.size() == (orb2 ? 1u : 0u) &&
                   (!orb2 || (queue[0] == PendingConsolidation{0, 1} &&
                              state.consolidation_balance_to_consume == stake &&
                              state.validators[0].exit_epoch == state.earliest_consolidation_epoch &&
                              state.validators[1].exit_epoch == FAR_FUTURE)),
               "Izar consolidation admission or churn accounting");
    }
}
