// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
std::vector<u64> Step::committee(u64 slot, u64 index) {
    const auto &s = this->s;
    const auto &committees = this->committees(divide(slot, s.slots_per_epoch));
    ensure(index < committees.per_slot, "there is no such committee");
    return copy_vector(committees.get(s, slot, index));
}

// Rattle's Ordered uses a bit per validator to order large aggregates.
// Limit scratch space to eight words per participant. For small or sparse
// votes, comparison sorting avoids scanning most of an empty bitmap.
static bool order_dense_attesters(std::vector<u64> &indices, usize validators) {
    if (indices.size() < 2048 || ceil_div(validators, 512) > indices.size())
        return false;
    std::vector<u64> words(ceil_div(validators, 64));
    for (auto i : indices) {
        if (i >= validators)
            return false;
        auto &word = words[i / 64];
        const auto bit = u64{1} << (i % 64);
        // Keep every occurrence for downstream checks, even if the
        // supplied committee contains a duplicate.
        if (word & bit)
            return false;
        word |= bit;
    }
    usize out = 0;
    for (usize j = 0; j < words.size(); ++j)
        for (auto word = words[j]; word; word &= word - 1)
            indices[out++] = j * 64 + std::countr_zero(word);
    return true;
}

std::vector<u64> Step::attesters(const Attestation &attestation) {
    const auto &data = attestation.data;
    const auto &bits = attestation.aggregation_bits;
    std::vector<u64> attesters;
    const bool multi = s.has(Fork::Electra);
    if (multi)
        ensure(data.index < (s.has(Fork::Gloas) ? 2u : 1u), "an attestation's index is too large");

    // Resolve the epoch once. No further cache lookup can evict the borrowed
    // committees while we select participants from their contiguous slices.
    const Committees *group = nullptr;
    usize offset = 0;
    auto select = [&](u64 index) {
        if (!group) {
            group = &committees(divide(data.slot, s.slots_per_epoch));
            attesters.reserve(bits.count());
        }
        ensure(index < group->per_slot, "there is no such committee");
        const auto members = group->get(s, data.slot, index);
        ensure(members.size() <= bits.size() - offset, "an attestation's bits don't fit its committees");
        const auto before = attesters.size();
        for (auto member : members)
            if (bits.get(offset++))
                attesters.push_back(member);
        if (multi)
            ensure(attesters.size() > before, "nobody in a committee attested");
    };
    if (multi) {
        const auto &selected = attestation.committee_bits;
        for (usize i = 0; i < selected.size(); ++i)
            if (selected.get(i))
                select(i);
    } else {
        select(data.index);
    }
    ensure(bits.size() == offset, "an attestation's bits don't fit its committees");
    if (!order_dense_attesters(attesters, state.validators.size()))
        sort_unique(attesters);
    return attesters;
}

void Step::expect_attesters(std::span<const u64> indices, const AttestationData &data,
                            const Signature &signature) {
    auto pubkeys = this->pubkeys(indices);
    auto message = this->message(data, DOMAIN_BEACON_ATTESTER, data.target.epoch);
    this->expect_signature(pubkeys, message, signature);
}

void Step::check_indexed_attestation(const IndexedAttestation &attestation) {
    const auto &indices = attestation.attesting_indices;
    u64 i = 1;
    while (i < indices.size()) {
        ensure(indices[(i - 1)] < indices[i], "an attestation's indices aren't in order");
        i += 1;
    }
    ensure(!indices.empty(), "an attestation has no attesters");
    if (s.has(Fork::Izar))
        return expect_pq_attesters(indices, attestation.data, attestation.pq_signatures.items());
    this->expect_attesters(indices, attestation.data, attestation.signature);
}

bool Step::is_for_same_slot(const AttestationData &data) {
    if (data.slot == 0) {
        return true;
    }
    auto root = data.beacon_block_root;
    return ((root == this->block_root_at(data.slot)) && (root != this->block_root_at(data.slot - 1)));
}

std::array<bool, 3> Step::earned_flags(const AttestationData &data, u64 delay, u64 parent_slot) {
    auto justified =
        ((data.target.epoch == this->current_epoch()) ? this->state.current_justified_checkpoint
                                                      : this->state.previous_justified_checkpoint);
    ensure(data.source == justified, "an attestation's source isn't the justified checkpoint");
    auto has_target = (data.target.root == this->block_root(data.target.epoch));
    auto has_head = (has_target && (data.beacon_block_root == this->block_root_at(data.slot)));
    if (this->s.has(Fork::Gloas)) {
        if (this->is_for_same_slot(data)) {
            ensure(data.index == 0, "an attestation to a new block can't know its payload");
        } else {
            auto place = static_cast<usize>(remainder(parent_slot, this->s.slots_per_historical_root));
            auto was_there = this->state.execution_payload_availability.get(place);
            has_head = (has_head && ((data.index == 1) == was_there));
        }
    }
    auto flags = std::array<bool, 3>{};
    flags[TIMELY_SOURCE] = (delay <= square_root(this->s.slots_per_epoch));
    flags[TIMELY_TARGET] =
        (has_target && (this->s.has(Fork::Deneb) || (delay <= this->s.slots_per_epoch)));
    flags[TIMELY_HEAD] = (has_head && (delay == this->s.min_attestation_inclusion_delay));
    return flags;
}

void Step::process_attestation(const Attestation &attestation, u64 parent_slot) {
    auto data = attestation.data;
    auto is_current = (data.target.epoch == this->current_epoch());
    ensure(is_current || (data.target.epoch == this->previous_epoch()),
           "an attestation is for another epoch");
    ensure(data.target.epoch == this->epoch_of(data.slot), "an attestation's slot isn't in its epoch");
    ensure(add(data.slot, this->s.min_attestation_inclusion_delay) <= this->state.slot,
           "an attestation is included too soon");
    auto delay = saturating_sub(this->state.slot, data.slot);
    ensure(this->s.has(Fork::Deneb) || (delay <= this->s.slots_per_epoch),
           "an attestation is included too late");
    auto attesters = this->attesters(attestation);
    ensure(!attesters.empty(), "an attestation has no attesters");
    if (this->s.has(Fork::Altair)) {
        auto flags = this->earned_flags(data, delay, parent_slot);
        this->expect_attestation(attestation, attesters);
        return this->count_attestation(data, attesters, flags, is_current);
    }
    this->expect_attestation(attestation, attesters);
    auto pending = PendingAttestation{.aggregation_bits = attestation.aggregation_bits,
                                      .data = data,
                                      .inclusion_delay = delay,
                                      .proposer_index = this->proposer()};
    constexpr const char *WRONG_SOURCE = "an attestation's source isn't the justified checkpoint";
    if (is_current) {
        ensure(data.source == this->state.current_justified_checkpoint, WRONG_SOURCE);
        this->state.current_epoch_attestations.push_back(pending);
    } else {
        ensure(data.source == this->state.previous_justified_checkpoint, WRONG_SOURCE);
        this->state.previous_epoch_attestations.push_back(pending);
    }
}

void Step::count_attestation(const AttestationData &data, std::span<const u64> attesters,
                             const std::array<bool, 3> &flags, bool is_current) {
    auto slots = this->s.slots_per_epoch;
    auto payment_place = remainder(data.slot, slots);
    if (is_current) {
        payment_place = saturating_add(payment_place, slots);
    }

    auto counts_for_builder =
        ((this->s.has(Fork::Gloas) &&
          (this->state.builder_pending_payments.at(payment_place).withdrawal.amount > 0)) &&
         this->is_for_same_slot(data));
    u64 builder_weight = 0;
    u64 numerator = 0;
    for (const auto &attester : attesters) {
        auto place = static_cast<usize>(attester);
        auto old = (is_current ? this->state.current_epoch_participation.at(place)
                               : this->state.previous_epoch_participation.at(place));
        auto next_value = old;
        u64 weight = 0;
        u64 flag = 0;
        while (flag < 3) {
            if (flags[flag] && (((old >> flag) & 1) == 0)) {
                next_value |= (1ULL << flag);
                weight =
                    saturating_add(weight, (s.has(Fork::Izar) ? FLAG_WEIGHTS_IZAR : FLAG_WEIGHTS)[flag]);
            }
            flag += 1;
        }
        if (next_value == old) {
            continue;
        }
        auto balance = this->state.validators.lookup(place).effective_balance;
        auto reward = multiply(attester_reward(data.target.epoch, attester, balance), weight);
        numerator = add(numerator, reward);
        if (old == 0) {
            builder_weight = add(builder_weight, balance);
        }
        if (is_current) {
            this->state.current_epoch_participation.set(place, next_value);
        } else {
            this->state.previous_epoch_participation.set(place, next_value);
        }
    }
    auto denominator = (((WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR) / PROPOSER_WEIGHT);
    auto proposer = static_cast<usize>(this->proposer());
    const auto paid = numerator / denominator;
    this->increase_balance(proposer, paid);
    if (pending_rewards)
        pending_rewards->attestations = add(pending_rewards->attestations, paid);
    if (counts_for_builder && (builder_weight > 0)) {
        auto &payment = this->state.builder_pending_payments.edit_in_step(payment_place);
        payment.weight = add(payment.weight, builder_weight);
    }
}

const Ptc &Step::ptc(u64 slot) {
    auto epoch = this->epoch_of(slot);
    auto current = this->current_epoch();
    ensure(((this->s.has(Fork::Gloas) && (epoch >= this->s.start_of(Fork::Gloas))) &&
            (saturating_add(epoch, 1) >= current)) &&
               (epoch <= saturating_add(current, this->s.min_seed_lookahead)),
           "the payload committee isn't known");
    auto slots = this->s.slots_per_epoch;
    auto first = multiply(saturating_sub(saturating_add(epoch, 1), current), slots);
    auto place = add(first, remainder(slot, slots));
    return this->state.ptc_window.at(static_cast<usize>(place));
}

void Step::expect_payload_attesters(std::span<const u64> indices, const PayloadAttestationData &data,
                                    const Signature &signature) {
    ensure(!indices.empty(), "a payload attestation has no attesters");
    auto pubkeys = this->pubkeys(indices);
    auto message = this->message(data, DOMAIN_PTC_ATTESTER, this->epoch_of(data.slot));
    this->expect_signature(pubkeys, message, signature);
}

void Step::process_payload_attestation(const PayloadAttestation &attestation) {
    const auto &data = attestation.data;
    ensure(data.beacon_block_root == this->state.latest_block_header.parent_root,
           "a payload attestation isn't for the parent block");
    ensure(add(data.slot, 1) == this->state.slot, "a payload attestation isn't for the last slot");
    auto indices = this->payload_attesters(attestation);
    this->expect_payload_attesters(indices, data, attestation.signature);
}

std::vector<u64> Step::payload_attesters(const PayloadAttestation &attestation) {
    const auto &ptc = this->ptc(attestation.data.slot);
    std::vector<u64> indices;
    u64 i = 0;
    while (i < ptc.size()) {
        if (attestation.aggregation_bits.get(i)) {
            indices.push_back(ptc[i]);
        }
        i += 1;
    }
    std::sort(indices.begin(), indices.end());
    return indices;
}

IndexedAttestation Step::index_attestation(const Attestation &attestation) {
    auto attesters = this->attesters(attestation);
    if (attesters.empty()) {
        throw Invalid("an attestation has no attesters");
    }
    return IndexedAttestation{.attesting_indices = attesters,
                              .data = attestation.data,
                              .signature = attestation.signature,
                              .pq_signatures = attestation.pq_signatures};
}
