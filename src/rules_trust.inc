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
    auto most = (s.has(Fork::Electra) ? s.max_effective_balance_electra : s.max_effective_balance);
    {
        for (const auto &validator : state.validators) {
            ensure(validator.effective_balance <= most, "a validator's effective balance is too large");
        }
    }
    auto epoch = divide(state.slot, s.slots_per_epoch);
    ensure((((state.latest_block_header.slot <= state.slot) &&
             (state.current_justified_checkpoint.epoch <= epoch)) &&
            (state.previous_justified_checkpoint.epoch <= epoch)) &&
               (state.finalized_checkpoint.epoch <= epoch),
           "a state knows something from later than its slot");
}
