// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
Root Step::state_root() {

    return hash_tree_root(this->s, this->state);
}

void Step::process_slot() {
    auto length = this->s.slots_per_historical_root;
    auto place = static_cast<usize>(remainder(this->state.slot, length));
    auto root = this->state_root();
    this->state.state_roots.set(place, root);
    if (this->state.latest_block_header.state_root == Bytes<32>{}) {
        this->state.latest_block_header.state_root = root;
    }
    auto block = hash_tree_root(this->s, this->state.latest_block_header);
    this->state.block_roots.set(place, block);
    if (this->s.has(Fork::Gloas)) {
        auto next = static_cast<usize>(remainder(saturating_add(this->state.slot, 1), length));
        this->state.execution_payload_availability.set(next, false);
    }
}

void Step::process_slots(u64 slot) {
    ensure(!s.orb_devnet_2, "Orb devnet 2 supports checkpoint inspection only");
    ensure(this->state.slot < slot, "a state can't go back in time");
    ensure(epoch_of(slot) < s.unsupported_epoch, "unsupported fork activated");
    auto now = this->state.slot;
    while (now < slot) {
        auto next = (now + 1);
        auto is_last = (remainder(next, this->s.slots_per_epoch) == 0);
        this->process_slot();
        if (is_last) {
            this->process_epoch();
        }
        this->state.slot = next;
        // Registry activation and effective balances change at epoch boundaries.
        this->cached_proposer.reset();
        this->exit_queue.reset();
        if (is_last) {
            this->cached_active.reset();
            this->upgrade_if_due();
        }
        now = next;
    }
}

void Step::upgrade_if_due() {
    auto epoch = this->current_epoch();
    auto now = this->s.fork;
    for (const auto &fork : FORKS) {
        if (fork > now) {
            if (this->s.start_of(fork) != epoch) {
                break;
            }
            this->upgrade(fork);
        }
    }
}

void Step::apply(const SignedBeaconBlock &signed_block) {
    block_rewards.reset();
    const auto &block = signed_block.message;
    if (this->state.slot < block.slot) {
        this->process_slots(block.slot);
    }
    // Determine the fork after crossing any upgrade boundary. Phase 0
    // pays inclusion rewards later, during epoch processing.
    if (s.has(Fork::Altair))
        pending_rewards.emplace().proposer_index = block.proposer_index;
    try {
        this->process_block(block);
        this->expect_block_signature(signed_block);
        this->settle();
        ensure(block.state_root == this->state_root(), "a block has the wrong state root");
    } catch (...) {
        pending_rewards.reset();
        throw;
    }
    block_rewards = std::exchange(pending_rewards, std::nullopt);
}
