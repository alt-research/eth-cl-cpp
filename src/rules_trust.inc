// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
void check_state(const Spec &s, const BeaconState &state) {
    auto count = state.validators.size();
    auto same = (state.balances.size() == count);
    if (s.has(Fork::Altair)) {
        same = (((same && (state.previous_epoch_participation.size() == count)) &&
                 (state.current_epoch_participation.size() == count)) &&
                (state.inactivity_scores.size() == count));
    }
    ensure(same, "a state's lists don't have the same length");
    auto most = s.has(Fork::Izar)
                    ? s.max_effective_balance_izar
                    : (s.has(Fork::Electra) ? s.max_effective_balance_electra : s.max_effective_balance);
    {
        for (const auto &validator : state.validators) {
            ensure(validator.effective_balance <= most, "a validator's effective balance is too large");
        }
    }
    if (s.has(Fork::Izar)) {
        // Vote counting binary-searches the orbit. Verify its ordering and
        // disjointness from the core when loading the checkpoint.
        for (const auto &set : state.attesting_sets) {
            ensure(set.orbit_candidate_count >= set.orbit.size() && set.orbit_candidate_count <= count,
                   "invalid Orbit candidate count");
            std::vector<u64> indices = set.core.to_vec();
            ensure(std::is_sorted(set.orbit.begin(), set.orbit.end()), "unsorted orbit");
            indices.insert(indices.end(), set.orbit.begin(), set.orbit.end());
            std::sort(indices.begin(), indices.end());
            ensure((indices.empty() || indices.back() < count) &&
                       std::adjacent_find(indices.begin(), indices.end()) == indices.end(),
                   "invalid attesting set");
        }
    }
    auto epoch = divide(state.slot, s.slots_per_epoch);
    ensure((((state.latest_block_header.slot <= state.slot) &&
             (state.current_justified_checkpoint.epoch <= epoch)) &&
            (state.previous_justified_checkpoint.epoch <= epoch)) &&
               (state.finalized_checkpoint.epoch <= epoch),
           "a state knows something from later than its slot");
}
