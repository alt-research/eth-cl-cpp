// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
SyncCommittee Step::next_sync_committee() {
    auto epoch = saturating_add(this->current_epoch(), 1);
    auto seed = this->seed(epoch, DOMAIN_SYNC_COMMITTEE);
    auto candidates = this->active_indices(epoch);
    auto members = this->select(candidates, seed, this->s.sync_committee_size, true);
    auto pubkeys = this->pubkeys(members);
    auto aggregate_pubkey = this->shared.aggregate_key(pubkeys);
    return SyncCommittee{.pubkeys = pubkeys, .aggregate_pubkey = aggregate_pubkey};
}

const SyncCommittee &Step::sync_committee_of(u64 slot) {
    auto length = this->s.epochs_per_sync_committee_period;
    auto period = divide(this->epoch_of(saturating_add(slot, 1)), length);
    if (period == divide(this->current_epoch(), length)) {
        return this->state.current_sync_committee;
    } else {
        return this->state.next_sync_committee;
    }
}

std::pair<u64, u64> Step::sync_rewards() {
    auto increments = divide(this->active().balance, this->s.effective_balance_increment);
    auto rewards = multiply(this->base_reward_per_increment(), increments);
    auto of_epoch = (multiply(rewards, SYNC_REWARD_WEIGHT) / WEIGHT_DENOMINATOR);
    auto of_slot = divide(of_epoch, this->s.slots_per_epoch);
    auto reward = divide(of_slot, this->s.sync_committee_size);
    auto proposer_reward = (multiply(reward, PROPOSER_WEIGHT) / (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT));
    return std::pair{reward, proposer_reward};
}

void Step::process_sync_aggregate(const SyncAggregate &aggregate) {
    const auto &committee = this->state.current_sync_committee.pubkeys.items();
    const auto &bits = aggregate.sync_committee_bits;
    std::vector<Pubkey> participants;
    participants.reserve(bits.count());
    u64 i = 0;
    while (i < committee.size()) {
        if (bits.get(i)) {
            participants.push_back(committee[i]);
        }
        i += 1;
    }
    auto previous_slot = saturating_sub(this->state.slot, 1);
    auto root = this->block_root_at(previous_slot);
    auto domain = this->domain(DOMAIN_SYNC_COMMITTEE, this->epoch_of(previous_slot));
    auto message = signing_root(this->s, root, domain);
    this->expect_signature_of_any(participants, message, aggregate.sync_committee_signature);
    auto [reward, proposer_reward] = this->sync_rewards();
    auto places = this->shared.places(this->state.validators, committee);
    auto proposer = static_cast<usize>(this->proposer());
    i = 0;
    while (i < places.size()) {
        if (bits.get(i)) {
            this->increase_balance(places[i], reward);
            this->increase_balance(proposer, proposer_reward);
            if (pending_rewards)
                pending_rewards->sync_aggregate = add(pending_rewards->sync_aggregate, proposer_reward);
        } else {
            this->decrease_balance(places[i], reward);
        }
        i += 1;
    }
}
