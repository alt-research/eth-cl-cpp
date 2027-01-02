// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
void Step::expect_block_signature(const SignedBeaconBlock &signed_block) {
    auto pubkey = this->validator(signed_block.message.proposer_index).pubkey;
    auto epoch = this->current_epoch();
    // process_block_header already committed the body root. Reconstruct the
    // signed header with the advertised state root to avoid hashing the body twice.
    auto header = state.latest_block_header;
    header.state_root = signed_block.message.state_root;
    auto message = this->message(header, DOMAIN_BEACON_PROPOSER, epoch);
    if (s.has(Fork::Izar))
        return expect_pq(validator(signed_block.message.proposer_index).pq().pq_pubkey, message,
                         signed_block.pq_signature);
    this->expect_signature(std::array<Pubkey, 1>{pubkey}, message, signed_block.signature);
}

// In-memory proposers can set fields that a fork's SSZ schema omits. Never
// execute an operation if the block signature cannot commit to its list.
static void check_operation_lists(const Spec &s, const BeaconBlockBody &body) {
    if (s.has(Fork::Heze))
        ensure(body.deposits.empty(), "deposits absent from block schema");
    if (s.has(Fork::Izar))
        ensure(body.voluntary_exits.empty(), "voluntary exits absent from block schema");
    if (!s.has(Fork::Capella) || s.has(Fork::Izar))
        ensure(body.bls_to_execution_changes.empty(), "BLS changes absent from block schema");
    if (!s.has(Fork::Gloas) || s.has(Fork::Izar))
        ensure(body.payload_attestations.empty(), "payload attestations absent from block schema");
}

void Step::process_block(const BeaconBlock &block) {
    check_operation_lists(s, block.body);
    const auto &body = block.body;
    auto parent_slot = this->state.latest_block_header.slot;
    if (this->s.has(Fork::Gloas)) {
        this->process_parent_execution_payload(block);
    }
    auto payload_header = this->commit_block_header(block);
    if (this->s.has(Fork::Gloas)) {
        this->process_expected_withdrawals();
        this->process_execution_payload_bid(body.signed_execution_payload_bid);
    } else if (payload_header && this->is_execution_enabled(body)) {
        if (this->s.has(Fork::Capella)) {
            this->process_withdrawals(body.execution_payload);
        }
        this->prepare_execution_payload(body);
        state.latest_execution_payload_header = std::move(*payload_header);
    }
    this->process_randao(body);
    if (!this->s.has(Fork::Heze)) {
        this->process_eth1_data(body.eth1_data);
    }
    this->process_operations(body, parent_slot);
    if (this->s.has(Fork::Altair) && !s.has(Fork::Izar)) {
        this->process_sync_aggregate(body.sync_aggregate);
    }
}

void Step::process_block_header(const BeaconBlock &block) {
    commit_block_header(block);
}

std::optional<ExecutionPayloadHeader> Step::commit_block_header(const BeaconBlock &block) {
    ensure(block.slot == this->state.slot, "a block is for another slot");
    ensure(block.slot > this->state.latest_block_header.slot, "a block isn't newer than the last one");
    ensure(block.proposer_index == this->proposer(), "a block has the wrong proposer");
    ensure(block.parent_root == hash_tree_root(this->s, this->state.latest_block_header),
           "a block has another parent");
    ensure(!this->validator(block.proposer_index).slashed, "a block's proposer is slashed");
    // Only Bellatrix through Fulu embed the payload. Bind both roots to the
    // same immutable block during this call, before any execution checks.
    std::optional<ExecutionPayloadHeader> header;
    if (s.has(Fork::Bellatrix) && !s.has(Fork::Gloas))
        header = header_of(block.body.execution_payload);
    auto body_root = header ? hash_tree_root(s, builder::BlindedBodyView{block.body, *header})
                            : hash_tree_root(s, block.body);
    this->state.latest_block_header =
        BeaconBlockHeader{.slot = block.slot,
                          .proposer_index = block.proposer_index,
                          .parent_root = block.parent_root,
                          .state_root = Bytes<32>{},
                          .body_root = body_root};
    return header;
}

void Step::process_randao(const BeaconBlockBody &body) {
    auto epoch = this->current_epoch();
    auto proposer = this->proposer();
    if (s.has(Fork::Izar)) {
        auto mix = verified_mix(validator(proposer).pq().vrf_root, state.slot, body.vrf_reveal,
                                randao_mix(epoch));
        return state.randao_mixes.set(remainder(epoch, s.epochs_per_historical_vector), mix);
    }
    auto pubkey = this->validator(proposer).pubkey;
    auto message = this->message(epoch, DOMAIN_RANDAO, epoch);
    this->expect_signature(std::array<Pubkey, 1>{pubkey}, message, body.randao_reveal);
    auto mix = this->randao_mix(epoch);
    auto reveal = sha256(body.randao_reveal);
    u64 i = 0;
    while (i < 32) {
        mix[i] ^= reveal[i];
        i += 1;
    }
    auto place = static_cast<usize>(remainder(epoch, this->s.epochs_per_historical_vector));
    this->state.randao_mixes.set(place, mix);
}

void Step::process_eth1_data(const Eth1Data &vote) {
    this->state.eth1_data_votes.push_back(vote);
    u64 count = 0;
    {
        for (const auto &other : this->state.eth1_data_votes) {
            if (other == vote) {
                count = saturating_add(count, 1);
            }
        }
    }
    auto slots = this->s.slots_per_epoch;
    auto period = saturating_mul(this->s.epochs_per_eth1_voting_period, slots);
    if (saturating_mul(count, 2) > period) {
        this->state.eth1_data = vote;
    }
}

u64 Step::expected_deposits() {
    if (this->s.has(Fork::Fulu)) {
        return 0;
    }
    auto limit = this->state.eth1_data.deposit_count;
    if (this->s.has(Fork::Electra)) {
        limit = min(limit, this->state.deposit_requests_start_index);
    }
    return min(saturating_sub(limit, this->state.eth1_deposit_index), this->s.max_deposits);
}

void Step::process_operations(const BeaconBlockBody &body, u64 parent_slot) {
    check_operation_lists(s, body);
    ensure(static_cast<u64>(body.deposits.size()) == this->expected_deposits(),
           "a block has the wrong number of deposits");
    if (s.has(Fork::Izar)) {
        u64 count = 0, orbit_votes = 0;
        // Orb 2 counts only aggregation bits. Indexed slashing witnesses
        // still require one signature per index in check_indexed_attestation.
        if (!s.orb_devnet_2) {
            for (const auto &it : body.attester_slashings)
                count += it.attestation_1.attesting_indices.size() +
                         it.attestation_2.attesting_indices.size();
            ensure(count <= s.max_attester_slashing_signatures_per_block, "too many slashing signatures");
        }
        for (const auto &att : body.attestations) {
            count += att.aggregation_bits.count();
            ensure(count <= s.max_attestation_signatures_per_block, "too many attestation signatures");
            const auto &orbit = attesting_set(att.data.target.epoch).orbit;
            for (auto index : attesters(att))
                orbit_votes += std::binary_search(orbit.begin(), orbit.end(), index);
        }
        ensure(count <= s.max_attestation_signatures_per_block &&
                   orbit_votes <= s.max_orbit_attestation_signatures_per_block,
               "too many Izar votes");
    }
    for (const auto &slashing : body.proposer_slashings) {
        this->process_proposer_slashing(slashing);
    }
    for (const auto &slashing : body.attester_slashings) {
        this->process_attester_slashing(slashing);
    }
    for (const auto &attestation : body.attestations) {
        this->process_attestation(attestation, parent_slot);
    }
    for (const auto &deposit : body.deposits) {
        this->process_deposit(deposit);
    }
    for (const auto &exit : body.voluntary_exits) {
        this->process_voluntary_exit(exit);
    }
    for (const auto &change : body.bls_to_execution_changes) {
        this->process_bls_to_execution_change(change);
    }
    for (const auto &attestation : body.payload_attestations) {
        this->process_payload_attestation(attestation);
    }
    if (this->s.has(Fork::Electra) && !this->s.has(Fork::Gloas)) {
        this->process_requests(body.execution_requests);
    }
}
