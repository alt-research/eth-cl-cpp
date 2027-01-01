// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_committees() {
    Spec s(true, Fork::Izar);
    s.orb_devnet_2 = true;
    s.target_committee_size = 1;
    s.ptc_size_izar = 64;
    s.core_size_cycle_epochs = 1;
    auto state = zero<BeaconState>(s);
    Shared shared;
    Step step(s, state, shared);
    std::vector<u64> candidates;
    for (u64 i = 0; i < 32; ++i) {
        Validator v{};
        v.effective_balance = s.max_effective_balance_izar;
        v.activation_epoch = i == 3 ? 3 : 0;
        v.slashed = i == 7;
        v.exit_epoch = i == 29 ? 3 : FAR_FUTURE;
        state.validators.push_back(v);
        if (i != 3 && i != 7)
            candidates.push_back(i);
    }
    state.attesting_sets.set(2, AttestingSet{2, std::vector<u64>{0, 4, 8, 12, 16, 20, 24, 28},
                                             std::vector<u64>{2, 6, 10, 14, 18, 22, 26, 30}, 22});
    const auto proposers = step.find_proposers(2);
    const auto ptcs = step.find_ptcs(2);
    const auto proposer_seed = step.seed(2, DOMAIN_BEACON_PROPOSER);
    const Shuffle attesters(step.seed(2, DOMAIN_BEACON_ATTESTER), 16, s.shuffle_round_count);
    ensure(proposers.size() == 8 && ptcs.size() == 8, "Orb 2 duty count");
    // Full effective balances accept every draw. Proposers can be outside
    // the attesting set, while PTCs cycle through each slot's two committees.
    for (u64 i = 0; i < 8; ++i) {
        const Shuffle draw(step.slot_seed(proposer_seed, 16 + i), candidates.size(),
                           s.shuffle_round_count);
        ensure(proposers[i] == candidates[draw.at(0)], "Orb 2 proposer candidate pool");
        ensure(ptcs[i].size() == 64, "Orb 2 PTC size");
        for (u64 j = 0; j < 64; ++j)
            ensure(ptcs[i][j] == 2 * attesters.at(2 * i + j % 2), "Orb 2 PTC committee order");
    }
    state.slot = 11 * s.slots_per_epoch;
    state.core_entry_balance = s.effective_balance_increment;
    state.attesting_sets.set(0, AttestingSet{12, std::vector<u64>{10, 7, 5, 10, 29}, {}, 0});
    ensure(step.next_core(13) == std::vector<u64>{5, 7, 10} &&
               state.core_entry_balance == s.effective_balance_increment,
           "Orb 2 leak must return the sorted active core without changing its budget");
}
