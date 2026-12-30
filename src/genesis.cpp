// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
#include "cl/transition.hpp"
namespace cl {
BeaconState genesis(const Spec &s, const Root &block_hash, u64 timestamp,
                    std::span<const Deposit> deposits) {
    ensure(s.fork == Fork::Phase0, "expected Phase 0 genesis");
    auto state = zero<BeaconState>(s);
    state.genesis_time = add(timestamp, s.genesis_delay);
    state.fork = {s.version(s.fork), s.version(s.fork), 0};
    state.eth1_data.deposit_count = deposits.size();
    state.eth1_data.block_hash = block_hash;
    state.latest_block_header.body_root = hash_tree_root(s, zero<BeaconBlockBody>(s));
    state.randao_mixes.replace(std::vector<Root>(s.epochs_per_historical_vector, block_hash));
    Shared shared;
    Step step(s, state, shared);
    // Partial deposit-contract tree. Each proof refers to a different prefix.
    std::array<Root, DEPOSIT_TREE_DEPTH> frontier{};
    u64 count = 0;
    for (const auto &d : deposits) {
        auto node = hash_tree_root(s, d.data);
        auto index = count++;
        for (usize i = 0; i < frontier.size(); ++i, index >>= 1) {
            if (index & 1)
                node = pair_hash(frontier[i], node);
            else {
                frontier[i] = node;
                node = pair_hash(node, zero_hash(i));
            }
        }
        state.eth1_data.deposit_root = pair_hash(node, number_chunk(count));
        step.process_deposit(d);
    }
    for (usize i = 0; i < state.validators.size(); ++i) {
        auto v = state.validators[i];
        v.effective_balance = effective_balance(s, v.withdrawal_credentials, state.balances[i]);
        if (v.effective_balance == s.max_effective_balance)
            v.activation_epoch = v.activation_eligibility_epoch = 0;
        state.validators.set(i, v);
    }
    state.genesis_validators_root = hash_tree_root(s, state.validators);
    return state;
}
bool valid_genesis(const Spec &s, const BeaconState &state) {
    u64 active = 0;
    for (const auto &v : state.validators)
        active += is_active(v, 0);
    return state.genesis_time >= s.min_genesis_time && active >= s.min_genesis_active_validator_count;
}
} // namespace cl
