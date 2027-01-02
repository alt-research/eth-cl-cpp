// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
Root versioned_hash(const Pubkey &commitment) {
    auto hash = sha256(commitment);
    hash[0] = BLOB_HASH_VERSION;
    return hash;
}

bool has_whole_transactions(const ExecutionPayload &payload) {
    for (const auto &transaction : payload.transactions) {
        if (transaction.empty()) {
            return false;
        }
    }
    return true;
}

u64 Step::time_at(u64 slot) {
    auto start = multiply(this->state.genesis_time, 1000);
    return (add(start, multiply(slot, this->s.slot_duration_ms)) / 1000);
}

bool Step::is_merge_complete() {
    return (this->s.has(Fork::Capella) ||
            (this->state.latest_execution_payload_header != zero<ExecutionPayloadHeader>(this->s)));
}

bool Step::is_execution_enabled(const BeaconBlockBody &body) {
    return (this->is_merge_complete() || (body.execution_payload != zero<ExecutionPayload>(this->s)));
}

void Step::process_execution_payload(const BeaconBlockBody &body) {
    prepare_execution_payload(body);
    state.latest_execution_payload_header = header_of(body.execution_payload);
}

void Step::prepare_execution_payload(const BeaconBlockBody &body) {
    const auto &payload = body.execution_payload;
    auto epoch = this->current_epoch();
    if (this->is_merge_complete()) {
        ensure(payload.parent_hash == this->state.latest_execution_payload_header.block_hash,
               "a payload builds on another one");
    }
    ensure(payload.prev_randao == this->randao_mix(epoch), "a payload has the wrong randomness");
    ensure(payload.timestamp == this->time_at(this->state.slot), "a payload has the wrong time");
    auto request = zero<NewPayloadRequest>(this->s);
    if (this->s.has(Fork::Deneb)) {
        auto most = ([&]() {
            if (this->s.has(Fork::Fulu)) {
                return this->s.blob_parameters(epoch).second;
            } else if (this->s.has(Fork::Electra)) {
                return this->s.max_blobs_per_block_electra;
            } else {
                return this->s.max_blobs_per_block;
            }
        }());
        const auto &commitments = body.blob_kzg_commitments;
        ensure(static_cast<u64>(commitments.size()) <= most, "a block has too many blobs");
        for (const auto &commitment : commitments) {
            request.versioned_hashes.push_back(versioned_hash(commitment));
        }
        request.parent_beacon_block_root = this->state.latest_block_header.parent_root;
    }
    request.execution_requests = body.execution_requests;
    request.execution_payload = payload;
    this->payload_request = std::move(request);
}

ExecutionPayloadHeader execution_header(const Spec &s, const ExecutionPayload &payload) {
    return ExecutionPayloadHeader{
        .parent_hash = payload.parent_hash,
        .fee_recipient = payload.fee_recipient,
        .state_root = payload.state_root,
        .receipts_root = payload.receipts_root,
        .logs_bloom = payload.logs_bloom,
        .prev_randao = payload.prev_randao,
        .block_number = payload.block_number,
        .gas_limit = payload.gas_limit,
        .gas_used = payload.gas_used,
        .timestamp = payload.timestamp,
        .extra_data = payload.extra_data,
        .base_fee_per_gas = payload.base_fee_per_gas,
        .block_hash = payload.block_hash,
        .transactions_root = hash_tree_root(s, payload.transactions),
        .withdrawals_root =
            (s.has(Fork::Capella) ? hash_tree_root(s, payload.withdrawals) : Bytes<32>{}),
        .blob_gas_used = payload.blob_gas_used,
        .excess_blob_gas = payload.excess_blob_gas};
}
ExecutionPayloadHeader Step::header_of(const ExecutionPayload &payload) {
    return execution_header(s, payload);
}

void Step::process_parent_execution_payload(const BeaconBlock &block) {
    const auto &bid = block.body.signed_execution_payload_bid.message;
    const auto &parent = this->state.latest_execution_payload_bid;
    const auto &requests = block.body.parent_execution_requests;
    if (bid.parent_block_hash != parent.block_hash) {
        return ensure(requests == zero<ExecutionRequests>(this->s),
                      "a missing payload can't have requests");
    }
    auto is_older =
        (this->s.has(Fork::Heze) && (this->epoch_of(parent.slot) < this->s.start_of(Fork::Heze)));
    auto root = ([&]() {
        if (is_older) {
            ensure(requests.validator_pq_registrations.empty() &&
                       requests.builder_pq_registrations.empty(),
                   "an older payload can't have new requests");
            return hash_tree_root(this->s.at(Fork::Gloas), requests);
        } else {
            return hash_tree_root(this->s, requests);
        }
    }());
    ensure(root == parent.execution_requests_root, "a payload's requests aren't those of its bid");
    this->apply_parent_execution_payload(requests);
}

void Step::apply_parent_execution_payload(const ExecutionRequests &requests) {
    auto parent_slot = this->state.latest_block_header.slot;
    auto parent_epoch = this->epoch_of(parent_slot);
    auto slots = this->s.slots_per_epoch;
    auto in_epoch = remainder(parent_slot, slots);
    const auto &bid = this->state.latest_execution_payload_bid;
    auto block_hash = bid.block_hash;
    if (parent_epoch == this->current_epoch()) {
        this->settle_payment(static_cast<usize>(saturating_add(slots, in_epoch)));
    } else if (parent_epoch == this->previous_epoch()) {
        this->settle_payment(static_cast<usize>(in_epoch));
    } else if (bid.value > 0) {
        auto withdrawal = BuilderPendingWithdrawal{
            .fee_recipient = bid.fee_recipient, .amount = bid.value, .builder_index = bid.builder_index};
        this->state.builder_pending_withdrawals.push_back(withdrawal);
    }
    this->process_requests(requests);
    auto place = remainder(parent_slot, this->s.slots_per_historical_root);
    this->state.execution_payload_availability.set(static_cast<usize>(place), true);
    this->state.latest_block_hash = block_hash;
}

void Step::process_requests(const ExecutionRequests &requests) {
    const bool orb2 = s.has(Fork::Izar) && s.orb_devnet_2;
    // EIP-8394 refunds both legacy request types in payload order. Only
    // credentials with an execution address have a refund destination.
    auto refund = [&](const Root &credentials, u64 amount) {
        const auto prefix = credentials[0];
        if (prefix == ETH1_WITHDRAWAL || prefix == COMPOUNDING_WITHDRAWAL || prefix == BUILDER_WITHDRAWAL)
            state.builder_pending_withdrawals.push_back(
                BuilderPendingWithdrawal{address_of(credentials), amount, BUILDER_INDEX_DEPOSIT_REFUND});
    };
    for (const auto &request : requests.deposits) {
        if (orb2)
            refund(request.withdrawal_credentials, request.amount);
        else
            process_deposit_request(request);
    }
    for (const auto &request : requests.withdrawals) {
        this->process_withdrawal_request(request);
    }
    for (const auto &request : requests.consolidations) {
        this->process_consolidation_request(request);
    }
    for (const auto &request : requests.builder_deposits) {
        if (orb2)
            refund(request.withdrawal_credentials, request.amount);
        else
            process_builder_deposit_request(request);
    }
    for (const auto &request : requests.builder_exits) {
        this->process_builder_exit_request(request);
    }
    if (orb2) {
        for (const auto &r : requests.validator_deposits)
            state.pending_validator_deposits.push_back(PendingValidatorDeposit{
                r.pubkey, r.vrf_root, r.execution_address, r.max_effective_balance, r.amount, state.slot});
        for (const auto &r : requests.pq_builder_deposits)
            process_pq_builder_deposit(r);
    }
    if (s.has(Fork::Izar))
        return;
    for (const auto &request : requests.validator_pq_registrations) {
        this->process_validator_pq_registration(request);
    }
    for (const auto &request : requests.builder_pq_registrations) {
        this->process_builder_pq_registration(request);
    }
}
