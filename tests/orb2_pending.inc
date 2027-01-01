// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_pending() {
    Spec s(true, Fork::Izar);
    s.orb_devnet_2 = true;
    const auto inc = s.effective_balance_increment;
    s.min_per_epoch_churn_limit_electra = 64 * inc;
    s.max_pending_deposits_per_epoch_izar = 2;
    s.max_pending_deposits_per_epoch = 1;
    Shared shared;
    auto state = zero<BeaconState>(s);
    auto &queue = state.pending_validator_deposits;
    Step step(s, state, shared);
    PendingValidatorDeposit first{};
    first.pubkey[39] = 1;
    first.vrf_root[39] = 2;
    first.execution_address[19] = 3;
    first.max_effective_balance = 35 * inc + 1;
    first.amount = 39 * inc + 1;
    auto topup = first;
    topup.amount = inc;
    topup.vrf_root = {};
    topup.execution_address = {};
    topup.max_effective_balance = 0;
    auto second = topup;
    second.pubkey[39] = 2;
    second.amount = 24 * inc + 2;
    queue.push_back(first);
    queue.push_back(topup);
    queue.push_back(second);
    step.process_pending_deposits();
    ensure(queue.size() == 1 && queue[0] == second && state.deposit_balance_to_consume == 0,
           "Orb 2 deposit count limit or carry");
    const auto &v = state.validators[0];
    ensure(state.validators.size() == 1 && state.balances[0] == first.amount + topup.amount &&
               v.pq().version == 3 && v.pq().pq_pubkey == first.pubkey &&
               v.pq().vrf_root == first.vrf_root && v.pq().execution_address == first.execution_address &&
               v.pq().max_effective_balance == 35 * inc && v.effective_balance == 35 * inc &&
               !v.slashed && v.activation_eligibility_epoch == FAR_FUTURE &&
               v.activation_epoch == FAR_FUTURE && v.exit_epoch == FAR_FUTURE &&
               v.withdrawable_epoch == FAR_FUTURE && state.current_epoch_participation[0] == 0 &&
               state.previous_epoch_participation[0] == 0 && state.inactivity_scores[0] == 0,
           "Orb 2 validator registration or same-epoch top-up");

    auto third = second;
    third.pubkey[39] = 3;
    third.amount = 40 * inc;
    third.max_effective_balance = s.max_effective_balance_izar + 1;
    queue.push_back(third);
    step.process_pending_deposits();
    ensure(state.validators[1].effective_balance == 24 * inc &&
               state.validators[1].pq().max_effective_balance == s.max_effective_balance_izar &&
               queue.size() == 1 && queue[0] == third &&
               state.deposit_balance_to_consume == 40 * inc - 2,
           "Orb 2 deposit rounding or churn rollover");
    auto unfinalized = topup;
    unfinalized.slot = 1;
    queue.push_back(unfinalized);
    step.process_pending_deposits();
    ensure(state.validators[2].pq().max_effective_balance == s.max_effective_balance_izar &&
               queue.size() == 1 && queue[0] == unfinalized && state.deposit_balance_to_consume == 0,
           "Orb 2 deposit finalization boundary");

    state.slot = s.slots_per_epoch;
    state.attesting_sets.edit(1).epoch = 1;
    state.finalized_checkpoint.epoch = 1;
    state.validators.edit(0).exit_epoch = 0;
    state.validators.edit(0).withdrawable_epoch = 2;
    state.validators.edit(1).exit_epoch = 0;
    state.validators.edit(1).withdrawable_epoch = 1;
    auto withdrawn = second;
    withdrawn.amount = 100 * inc;
    queue.push_back(withdrawn);
    queue.push_back(third);
    step.process_pending_deposits();
    ensure(queue.size() == 2 && queue[0] == third && queue[1] == unfinalized &&
               state.balances[1] == second.amount + withdrawn.amount &&
               state.deposit_balance_to_consume == 0,
           "Orb 2 exiting deposit order or withdrawn deposit consumed churn");
}
