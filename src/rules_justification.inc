// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
std::pair<u64, u64> Step::target_balances(const Brief &brief) {
    if (!this->s.has(Fork::Altair)) {
        auto previous = this->attesters_of(this->previous_epoch());
        auto current = this->attesters_of(this->current_epoch());
        return std::pair{this->balance_of(previous.target), this->balance_of(current.target)};
    }
    auto flag = static_cast<u32>(TIMELY_TARGET);
    return std::pair{this->participating_balance(brief, flag, true),
                     this->participating_balance(brief, flag, false)};
}

void Step::process_justification_and_finalization() {
    auto brief = this->brief();
    this->justify(brief);
}

void Step::justify(const Brief &brief) {
    if (this->current_epoch() <= (GENESIS_EPOCH + 1)) {
        return;
    }
    auto total = this->active().balance;
    auto [previous_balance, current_balance] = this->target_balances(brief);
    auto previous = this->previous_epoch();
    auto current = this->current_epoch();
    auto old_previous = this->state.previous_justified_checkpoint;
    auto old_current = this->state.current_justified_checkpoint;
    this->state.previous_justified_checkpoint = old_current;
    u64 i = 3;
    while (i > 0) {
        auto bit = this->state.justification_bits.get(i - 1);
        this->state.justification_bits.set(i, bit);
        i -= 1;
    }
    this->state.justification_bits.set(0, false);
    if (multiply(previous_balance, 3) >= multiply(total, 2)) {
        this->state.current_justified_checkpoint =
            Checkpoint{.epoch = previous, .root = this->block_root(previous)};
        this->state.justification_bits.set(1, true);
    }
    if (multiply(current_balance, 3) >= multiply(total, 2)) {
        this->state.current_justified_checkpoint =
            Checkpoint{.epoch = current, .root = this->block_root(current)};
        this->state.justification_bits.set(0, true);
    }
    const auto &bits = this->state.justification_bits;
    auto [first, second] = std::pair{bits.get(0), bits.get(1)};
    auto [third, fourth] = std::pair{bits.get(2), bits.get(3)};
    auto since_previous = [&](u64 epochs) { return (add(old_previous.epoch, epochs) == current); };
    auto since_current = [&](u64 epochs) { return (add(old_current.epoch, epochs) == current); };
    if (((second && third) && fourth) && since_previous(3)) {
        this->state.finalized_checkpoint = old_previous;
    }
    if ((second && third) && since_previous(2)) {
        this->state.finalized_checkpoint = old_previous;
    }
    if (((first && second) && third) && since_current(2)) {
        this->state.finalized_checkpoint = old_current;
    }
    if ((first && second) && since_current(1)) {
        this->state.finalized_checkpoint = old_current;
    }
}

bool Step::is_leaking() {
    return (this->finality_delay() > this->s.min_epochs_to_inactivity_penalty);
}

u64 Step::finality_delay() {
    return saturating_sub(this->previous_epoch(), this->state.finalized_checkpoint.epoch);
}
