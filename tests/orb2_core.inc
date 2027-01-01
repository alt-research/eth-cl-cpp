// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_core() {
    Spec s(true, Fork::Izar);
    s.orb_devnet_2 = true;
    s.core_size = 8;
    s.core_size_max = 40;
    s.core_size_cycle_epochs = 4;
    s.core_size_hold_epochs = 2;
    const auto inc = s.effective_balance_increment;
    Shared shared;
    auto state = zero<BeaconState>(s);
    Step step(s, state, shared);
    ensure(step.core_size(0) == 8 && step.core_size(1) == 8 &&
               step.core_size(2) == 16 && step.core_size(4) == 24 &&
               step.core_size(6) == 40 && step.core_size(7) == 40 && step.core_size(8) == 8,
           "Orb 2 core schedule rounding or wrap");
    for (u64 i = 0; i < 24; ++i) {
        Validator v{};
        v.activation_epoch = i == 21 ? 10 : 0;
        v.exit_epoch = i == 22 ? 10 : FAR_FUTURE;
        v.slashed = i == 23;
        v.effective_balance = (i + 1) * inc;
        state.validators.push_back(v);
    }
    state.core_entry_balance = inc;
    step.process_attesting_set_update();
    std::vector<u64> ranked(16);
    std::iota(ranked.begin(), ranked.end(), u64{5});
    const auto &selected = step.attesting_set(2);
    ensure(selected.core.items() == ranked && selected.orbit_candidate_count == 6 &&
               selected.orbit.items() == std::vector<u64>{0, 1, 2, 3, 4, 22},
           "Orb 2 eligibility, ranking or orbit exclusion");
    state.slot = s.slots_per_epoch;
    state.validators.edit(0).effective_balance = 1000 * inc;
    step.process_attesting_set_update();
    ensure(step.attesting_set(3).core.items() == ranked && state.core_entry_balance == inc,
           "Orb 2 hold epoch changed core or consumed churn");

    // All three churn rules count the current core only. The orbit member
    // would more than double the stake if included.
    s.core_size_cycle_epochs = 1;
    s.core_size = 2;
    s.activation_churn_limit_quotient_izar = 2;
    s.churn_limit_quotient_gloas = 3;
    s.consolidation_churn_limit_quotient = 4;
    s.core_entry_churn_limit_quotient = 5;
    s.min_per_epoch_churn_limit_electra = 8 * inc;
    s.max_per_epoch_activation_churn_limit_gloas = 10 * inc;
    auto fixed = zero<BeaconState>(s);
    for (u64 stake : {1, 100, 110}) {
        Validator v{};
        v.exit_epoch = FAR_FUTURE;
        v.effective_balance = stake * inc;
        fixed.validators.push_back(v);
    }
    for (u64 epoch : {0, 1})
        fixed.attesting_sets.set(epoch, AttestingSet{epoch, std::vector<u64>{0, 1},
                                                     std::vector<u64>{2}, 1});
    Step churn(s, fixed, shared);
    ensure(churn.activation_churn() == 50 * inc && churn.exit_churn() == 33 * inc &&
               churn.consolidation_churn() == 25 * inc,
           "Orb 2 churn bounds use the wrong stake or quotient");
    // Index 2 costs 110 plus twice the displaced stake. Entry adds 20.
    fixed.core_entry_balance = 91 * inc;
    ensure(churn.next_core(2) == std::vector<u64>{0, 1} && fixed.core_entry_balance == 111 * inc,
           "Orb 2 incomplete displacement lost its budget");
    fixed.core_entry_balance = 92 * inc;
    ensure(churn.next_core(2) == std::vector<u64>{1, 2} && fixed.core_entry_balance == 0,
           "Orb 2 exact displacement failed");
}
