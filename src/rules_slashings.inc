// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
usize Step::check_proposer_slashing(const ProposerSlashing &slashing) {
    const auto &first = slashing.signed_header_1;
    const auto &second = slashing.signed_header_2;
    ensure(first.message.slot == second.message.slot, "two headers are for different slots");
    ensure(first.message.proposer_index == second.message.proposer_index,
           "two headers have different proposers");
    ensure(first.message != second.message, "two headers are the same");
    auto place = this->place(first.message.proposer_index);
    const auto &validator = this->state.validators.lookup(place);
    ensure(is_slashable(validator, this->current_epoch()), "a proposer can't be slashed");
    auto pubkey = std::array<Pubkey, 1>{validator.pubkey};
    auto epoch = this->epoch_of(first.message.slot);
    auto domain = this->domain(DOMAIN_BEACON_PROPOSER, epoch);
    auto message = signing_root(this->s, first.message, domain);
    if (s.has(Fork::Izar))
        expect_pq(validator.pq().pq_pubkey, message, first.pq_signature);
    else
        this->expect_signature(pubkey, message, first.signature);
    message = signing_root(this->s, second.message, domain);
    if (s.has(Fork::Izar))
        expect_pq(validator.pq().pq_pubkey, message, second.pq_signature);
    else
        this->expect_signature(pubkey, message, second.signature);
    return place;
}

void Step::process_proposer_slashing(const ProposerSlashing &slashing) {
    auto place = this->check_proposer_slashing(slashing);
    const auto paid = this->slash(place);
    if (pending_rewards)
        pending_rewards->proposer_slashings = add(pending_rewards->proposer_slashings, paid);
}

std::vector<usize> Step::check_attester_slashing(const AttesterSlashing &slashing) {
    const auto &first = slashing.attestation_1;
    const auto &second = slashing.attestation_2;
    ensure(is_slashable_data(first.data, second.data), "two attestations don't exclude each other");
    this->check_indexed_attestation(first);
    this->check_indexed_attestation(second);
    const auto &ones = first.attesting_indices;
    const auto &others = second.attesting_indices;
    auto epoch = this->current_epoch();
    std::vector<usize> slashable;
    u64 i = 0;
    u64 k = 0;
    while ((i < ones.size()) && (k < others.size())) {
        if (ones[i] < others[k]) {
            i += 1;
        } else if (ones[i] > others[k]) {
            k += 1;
        } else {
            auto place = this->place(ones[i]);
            if (is_slashable(this->state.validators.lookup(place), epoch)) {
                slashable.push_back(place);
            }
            i += 1;
            k += 1;
        }
    }
    ensure(!slashable.empty(), "nobody can be slashed");
    return slashable;
}

void Step::process_attester_slashing(const AttesterSlashing &slashing) {
    auto slashable = this->check_attester_slashing(slashing);
    for (const auto &place : slashable) {
        const auto paid = this->slash(place);
        if (pending_rewards)
            pending_rewards->attester_slashings = add(pending_rewards->attester_slashings, paid);
    }
}

usize Step::check_voluntary_exit(const SignedVoluntaryExit &signed_block) {
    ensure(this->current_epoch() >= signed_block.message.epoch, "an exit isn't valid yet");
    return this->check_exit_now(signed_block);
}

usize Step::check_exit_now(const SignedVoluntaryExit &signed_block) {
    const auto &exit = signed_block.message;
    auto place = this->place(exit.validator_index);
    const auto &validator = this->state.validators.lookup(place);
    auto epoch = this->current_epoch();
    ensure(is_active(validator, epoch), "an inactive validator can't leave");
    ensure(validator.exit_epoch == FAR_FUTURE, "a validator is leaving already");
    ensure(epoch >= add(validator.activation_epoch, this->s.shard_committee_period),
           "a validator hasn't been active for long enough");
    auto pubkey = std::array<Pubkey, 1>{validator.pubkey};
    ensure(!this->s.has(Fork::Electra) || (this->pending_withdrawal(exit.validator_index) == 0),
           "a validator still waits for withdrawals");
    auto domain = ([&]() {
        if (this->s.has(Fork::Deneb)) {
            auto version = this->s.version(Fork::Capella);
            return this->domain_of(DOMAIN_VOLUNTARY_EXIT, version);
        } else {
            return this->domain(DOMAIN_VOLUNTARY_EXIT, exit.epoch);
        }
    }());
    auto message = signing_root(this->s, exit, domain);
    this->expect_signature(pubkey, message, signed_block.signature);
    return place;
}

void Step::process_voluntary_exit(const SignedVoluntaryExit &signed_block) {
    auto place = this->check_voluntary_exit(signed_block);
    this->initiate_exit(place);
}

usize Step::check_credentials_change(const SignedBlsToExecutionChange &signed_block) {
    const auto &change = signed_block.message;
    auto place = this->place(change.validator_index);
    const auto &credentials = this->state.validators.lookup(place).withdrawal_credentials;
    ensure(credentials[0] == BLS_WITHDRAWAL, "a validator has a withdrawal address already");
    ensure(slice(credentials, 1) == slice(sha256(change.from_bls_pubkey), 1),
           "a key doesn't belong to a validator's credentials");
    auto domain = this->domain_of(DOMAIN_BLS_TO_EXECUTION_CHANGE, this->s.version(Fork::Phase0));
    auto message = signing_root(this->s, change, domain);
    this->expect_signature(std::array<Pubkey, 1>{change.from_bls_pubkey}, message,
                           signed_block.signature);
    return place;
}

void Step::process_bls_to_execution_change(const SignedBlsToExecutionChange &signed_block) {
    auto place = this->check_credentials_change(signed_block);
    this->state.validators.edit_in_step(place).withdrawal_credentials =
        credentials_for(ETH1_WITHDRAWAL, signed_block.message.to_execution_address);
}
