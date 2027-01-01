// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
std::optional<usize> Step::find_builder(const Pubkey &pubkey) {
    u64 i = 0;
    {
        for (const auto &builder : this->state.builders) {
            if ((s.has(Fork::Izar) ? as_pubkey(builder.pq_pubkey) : builder.pubkey) == pubkey) {
                return i;
            }
            i = saturating_add(i, 1);
        }
    }
    return std::nullopt;
}

const Builder &Step::builder(u64 index) {
    return this->state.builders.at(static_cast<usize>(index));
}

bool Step::is_active_builder(const Builder &builder) {
    return ((builder.deposit_epoch < this->state.finalized_checkpoint.epoch) &&
            (builder.withdrawable_epoch == FAR_FUTURE));
}

u64 Step::builder_debt(u64 index) {
    u64 amount = 0;
    {
        for (const auto &withdrawal : this->state.builder_pending_withdrawals) {
            if (withdrawal.builder_index == index) {
                amount = add(amount, withdrawal.amount);
            }
        }
    }
    {
        for (const auto &payment : this->state.builder_pending_payments) {
            if (payment.withdrawal.builder_index == index) {
                amount = add(amount, payment.withdrawal.amount);
            }
        }
    }
    return amount;
}

bool Step::can_cover(u64 index, u64 amount) {
    auto bound = add(this->builder_debt(index), this->s.min_deposit_amount);
    return (this->builder(index).balance >= add(bound, amount));
}

usize Step::add_builder(const Pubkey &pubkey, const Address &execution_address, u64 amount, u64 slot,
                        const PqPubkey &pq_key) {
    auto epoch = this->current_epoch();
    auto builder = Builder{.pubkey = pubkey,
                           .version = PAYLOAD_BUILDER_VERSION,
                           .execution_address = execution_address,
                           .balance = amount,
                           .deposit_epoch = this->epoch_of(slot),
                           .withdrawable_epoch = FAR_FUTURE,
                           .pq_pubkey = pq_key};
    auto count = this->state.builders.size();
    u64 i = 0;
    while (i < count) {
        const auto &old = this->state.builders.at(i);
        if ((old.withdrawable_epoch <= epoch) && (old.balance == 0)) {
            this->state.builders.set(i, builder);
            return i;
        }
        i += 1;
    }
    this->state.builders.push_back(builder);
    return count;
}

void Step::credit_builder(usize index, u64 amount) {
    auto &builder = state.builders.edit_in_step(index);
    if (builder.withdrawable_epoch != FAR_FUTURE && builder.balance == 0)
        builder.withdrawable_epoch = add(current_epoch(), s.min_builder_withdrawability_delay);
    builder.balance = add(builder.balance, amount);
}

void Step::process_pq_builder_deposit(const PqBuilderDepositRequest &request) {
    if (auto existing = find_builder(as_pubkey(request.pubkey)))
        credit_builder(*existing, request.amount);
    else
        add_builder({}, request.execution_address, request.amount, state.slot, request.pubkey);
}

void Step::process_builder_deposit_request(const BuilderDepositRequest &request) {
    if (request.withdrawal_credentials[0] != BUILDER_WITHDRAWAL) {
        return;
    }
    const bool pq = s.has(Fork::Izar);
    const bool legacy = pq && !is_pq_key(request.pubkey);
    auto key = pq ? deposit_key(request.pubkey, request.withdrawal_credentials) : PqPubkey{};
    auto address = address_of(request.withdrawal_credentials);
    if (auto opt = find_builder(pq ? as_pubkey(key) : request.pubkey); opt.has_value()) {
        if (legacy && state.builders[*opt].execution_address != address)
            return;
        credit_builder(*opt, request.amount);
        return;
    }
    if (pq) {
        auto index = add_builder({}, address, request.amount, state.slot, key);
        if (legacy)
            state.builders.edit_in_step(index).withdrawable_epoch =
                add(current_epoch(), s.min_builder_withdrawability_delay);
        return;
    }
    if (this->is_deposit_signed(request.pubkey, request.withdrawal_credentials, request.amount,
                                request.signature, true)) {
        this->add_builder(request.pubkey, address, request.amount, this->state.slot);
    }
}

void Step::process_builder_exit_request(const BuilderExitRequest &request) {
    auto maybe_place = this->find_builder(request.pubkey);
    if (!maybe_place) {
        return;
    }
    auto place = *maybe_place;
    const auto &builder = this->state.builders.at(place);
    if ((!this->is_active_builder(builder) || (builder.execution_address != request.source_address)) ||
        (this->builder_debt(static_cast<u64>(place)) != 0)) {
        return;
    }
    auto epoch = add(this->current_epoch(), this->s.min_builder_withdrawability_delay);
    this->state.builders.edit_in_step(place).withdrawable_epoch = epoch;
    if (s.hegota_devnet_0 && s.has(Fork::Heze)) {
        if (auto found = builder_registration(request.pubkey)) {
            auto &registrations = state.builder_pq_registrations;
            auto last = registrations.pop();
            if (*found < registrations.size())
                registrations.set(*found, last);
        }
    }
}

void Step::settle_payment(usize place) {
    auto payment = this->state.builder_pending_payments.at(place);
    if (payment.withdrawal.amount > 0) {
        this->state.builder_pending_withdrawals.push_back(payment.withdrawal);
    }
    this->clear_payment(place);
}

void Step::clear_payment(usize place) {
    this->state.builder_pending_payments.set(
        place, BuilderPendingPayment{.weight = 0,
                                     .withdrawal = BuilderPendingWithdrawal{.fee_recipient = Bytes<20>{},
                                                                            .amount = 0,
                                                                            .builder_index = 0},
                                     .proposer_index = 0});
}

void Step::expect_bid_signature(const SignedExecutionPayloadBid &signed_block) {
    if (s.has(Fork::Izar))
        return expect_pq(builder(signed_block.message.builder_index).pq_pubkey,
                         message(signed_block.message, DOMAIN_BEACON_BUILDER, current_epoch()),
                         signed_block.pq_signature);
    auto pubkey = this->builder(signed_block.message.builder_index).pubkey;
    auto message = this->message(signed_block.message, DOMAIN_BEACON_BUILDER, this->current_epoch());
    this->expect_signature(std::array<Pubkey, 1>{pubkey}, message, signed_block.signature);
}

void Step::expect_envelope_signature(const SignedExecutionPayloadEnvelope &signed_block) {
    auto index = signed_block.message.builder_index;
    if (s.has(Fork::Izar)) {
        const auto &key = index == SELF_BUILD
                              ? validator(state.latest_block_header.proposer_index).pq().pq_pubkey
                              : builder(index).pq_pubkey;
        return expect_pq(key, message(signed_block.message, DOMAIN_BEACON_BUILDER, current_epoch()),
                         signed_block.pq_signature);
    }
    auto pubkey =
        ((index == SELF_BUILD) ? this->validator(this->state.latest_block_header.proposer_index).pubkey
                               : this->builder(index).pubkey);
    auto message = this->message(signed_block.message, DOMAIN_BEACON_BUILDER, this->current_epoch());
    this->expect_signature(std::array<Pubkey, 1>{pubkey}, message, signed_block.signature);
}

void Step::process_execution_payload_bid(const SignedExecutionPayloadBid &signed_block) {
    const auto &bid = signed_block.message;
    if (bid.builder_index == SELF_BUILD) {
        ensure(bid.value == 0, "a proposer can't pay itself");
        ensure(s.has(Fork::Izar) ? signed_block.pq_signature == PqSignature{}
                                 : signed_block.signature == INFINITY_SIGNATURE,
               "a proposer's own bid isn't signed");
    } else {
        auto builder = this->builder(bid.builder_index);
        ensure(this->is_active_builder(builder), "a builder isn't active");
        ensure(builder.version == PAYLOAD_BUILDER_VERSION, "a builder isn't for payloads");
        ensure(this->can_cover(bid.builder_index, bid.value), "a builder can't pay its bid");
        this->expect_bid_signature(signed_block);
    }
    auto epoch = this->current_epoch();
    auto slot = this->state.slot;
    ensure(static_cast<u64>(bid.blob_kzg_commitments.size()) <= this->s.blob_parameters(epoch).second,
           "a bid has too many blobs");
    ensure((bid.slot == slot) && (slot > 0), "a bid is for another slot");
    ensure(bid.parent_block_hash == this->state.latest_block_hash, "a bid builds on another payload");
    ensure(bid.block_hash != bid.parent_block_hash, "a bid's payload is its own parent");
    ensure(bid.parent_block_root == this->block_root_at(saturating_sub(slot, 1)),
           "a bid builds on another block");
    ensure(bid.prev_randao == this->randao_mix(epoch), "a bid has the wrong randomness");
    if (bid.value > 0) {
        auto slots = this->s.slots_per_epoch;
        auto proposer_index = this->proposer();
        auto place = saturating_add(slots, remainder(slot, slots));
        this->state.builder_pending_payments.set(
            static_cast<usize>(place),
            BuilderPendingPayment{.weight = 0,
                                  .withdrawal =
                                      BuilderPendingWithdrawal{.fee_recipient = bid.fee_recipient,
                                                               .amount = bid.value,
                                                               .builder_index = bid.builder_index},
                                  .proposer_index = proposer_index});
    }
    this->state.latest_execution_payload_bid = bid;
}
