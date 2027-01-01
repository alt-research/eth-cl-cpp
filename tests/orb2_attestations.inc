// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_attestations() {
    Spec s(true, Fork::Izar);
    s.orb_devnet_2 = true;
    s.checks_signatures = false;
    s.max_attestation_signatures_per_block = 1;
    s.max_orbit_attestation_signatures_per_block = 1;
    s.max_attester_slashing_signatures_per_block = 1;
    const auto stake = s.min_activation_balance;
    auto initial = zero<BeaconState>(s);
    initial.slot = 1;
    for (u8 i = 0; i < 8; ++i) {
        Validator v{};
        auto fields = std::make_shared<IzarValidator>();
        fields->pq_pubkey.back() = i;
        v.izar.data = fields;
        v.effective_balance = stake;
        v.exit_epoch = v.withdrawable_epoch = FAR_FUTURE;
        initial.validators.push_back(v);
        initial.balances.push_back(stake);
        initial.previous_epoch_participation.push_back(0);
        initial.current_epoch_participation.push_back(0);
        initial.inactivity_scores.push_back(0);
    }
    initial.attesting_sets.set(0, AttestingSet{0, std::vector<u64>{1, 2, 3, 4, 5, 6, 7},
                                               std::vector<u64>{0}, 1});
    Shared shared;
    shared.cache.push_back(Committees{0, initial.genesis_validators_root, 1, {0, 1, 2, 3, 4, 5, 6, 7}});
    Attestation vote{};
    vote.committee_bits = Bits<Shape::CommitteeBits>::zeros(s.max_committees_per_slot);
    vote.committee_bits.set(0, true);
    vote.aggregation_bits = Bits<Shape::AggregationBits>::zeros(1);
    vote.aggregation_bits.set(0, true);
    vote.pq_signatures.push_back({});
    AttesterSlashing slashing{};
    slashing.attestation_2.data.beacon_block_root[0] = 1;
    for (auto *side : {&slashing.attestation_1, &slashing.attestation_2}) {
        side->attesting_indices.push_back(1);
        side->pq_signatures.push_back({});
    }
    BeaconBlockBody body{};
    body.attester_slashings.push_back(slashing);
    body.attestations.push_back(vote);
    auto process = [&](const Spec &spec) {
        auto state = initial;
        Step(spec, state, shared).process_operations(body, 0);
        return state;
    };
    auto strict = s;
    strict.orb_devnet_2 = false;
    rejects([&] { process(strict); });
    strict = s;
    strict.max_orbit_attestation_signatures_per_block = 0;
    rejects([&] { process(strict); });
    strict = s;
    strict.max_attestation_signatures_per_block = 0;
    rejects([&] { process(strict); });
    const auto accepted = process(s);
    ensure(accepted.validators[1].slashed && accepted.current_epoch_participation[0] == 7,
           "Orb 2 slashing witnesses must not consume the attestation budget");
    body.attester_slashings.edit(0).attestation_2.pq_signatures.pop();
    rejects([&] { process(s); });

    auto state = initial;
    state.slot = s.slots_per_epoch;
    state.attesting_sets.set(0, AttestingSet{0, std::vector<u64>{0}, std::vector<u64>{1, 2}, 6});
    state.attesting_sets.set(1, AttestingSet{1, std::vector<u64>{5}, std::vector<u64>{6}, 4});
    for (usize i : {2, 3, 4})
        state.validators.edit(i).slashed = true;
    state.validators.edit(4).withdrawable_epoch = 1;
    for (usize i = 0; i < 8; ++i) {
        state.previous_epoch_participation.set(i, 2);
        state.current_epoch_participation.set(i, 2);
    }
    Step step(s, state, shared);
    const auto summary = step.brief();
    ensure(summary.previous_balance == 3 * stake &&
               step.participating_balance(summary, TIMELY_TARGET, true) == 2 * stake &&
               step.participating_balance(summary, TIMELY_TARGET, false) == 2 * stake &&
               step.has_participated(summary, 6, TIMELY_TARGET, false) &&
               !step.has_participated(summary, 1, TIMELY_TARGET, false),
           "Orb 2 participation must use each epoch's unslashed attesting set");
    const auto base = (stake / s.effective_balance_increment) *
                      (s.effective_balance_increment * s.base_reward_factor / square_root(8 * stake));
    const auto target = step.flag_deltas(summary, TIMELY_TARGET);
    const auto reward = base * 26 * 2 / (3 * WEIGHT_DENOMINATOR);
    const auto penalty = base * 26 / WEIGHT_DENOMINATOR;
    ensure(target.rewards[0] == reward && target.rewards[1] == 3 * reward &&
               target.penalties[2] == penalty && target.penalties[3] == penalty &&
               target.penalties[4] == 0 && target.rewards[5] == 0 &&
               step.attester_reward(0, 1, stake) == 3 * base && step.attester_reward(1, 1, stake) == base,
           "Orb 2 stake denominator, orbit scaling or slashed eligibility");
}
