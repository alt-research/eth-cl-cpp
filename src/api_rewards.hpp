// SPDX-License-Identifier: GPL-3.0-only
// Previous-epoch attestation breakdown. See eth-cl-rattle's
// transition/src/rewards.rs and Lighthouse's beacon_chain/attestation_rewards.rs.
#pragma once
#include "cl/node.hpp"

namespace cl {
// A snapshot's first reward query runs just the epoch prefix that fixes
// attester rewards. Decode private working data since justification and
// inactivity updates mutate state. Keep the immutable SSZ available to readers.
inline AttestationRewards epoch_rewards(Spec s, View snapshot) {
    auto state = load_state(s, snapshot);
    ensure(state.slot / s.slots_per_epoch && state.slot % s.slots_per_epoch == s.slots_per_epoch - 1,
           "attestation rewards require the end of the next epoch");
    Shared cache;
    Step step(s, state, cache);
    auto brief = step.brief();
    step.justify(brief);
    AttestationRewards result;
    result.is_eligible.reserve(brief.kinds.size());
    for (auto kind : brief.kinds)
        result.is_eligible.push_back((kind & ELIGIBLE) != 0);

    const bool flags = s.has(Fork::Altair);
    std::array<Duty, 3> duties{};
    if (flags) {
        step.update_inactivity(brief);
        for (u32 i = 0; i < duties.size(); ++i) {
            duties[i] = step.duty(brief, i);
            result.parts.push_back(step.flag_deltas(brief, i));
        }
        result.parts.push_back(step.inactivity_deltas(brief));
    } else {
        const auto voters = step.attesters_of(step.previous_epoch());
        duties = {step.component(voters.source), step.component(voters.target),
                  step.component(voters.head)};
        // A proposer can also be an attester. Exclude its proposer income.
        result.parts = step.component_parts(voters, false);
    }
    // Before streaming, check every delta against the API's signed 64-bit range.
    for (const auto &part : result.parts) {
        ensure(part.rewards.size() == brief.kinds.size() && part.penalties.size() == brief.kinds.size(),
               "wrong attestation reward count");
        for (usize i = 0; i < brief.kinds.size(); ++i) {
            const auto reward = part.rewards[i], penalty = part.penalties[i];
            ensure(reward >= penalty ? reward - penalty <= INT64_MAX
                                     : penalty - reward <= u64(INT64_MAX) + 1,
                   "attestation reward overflow");
        }
    }
    const auto cap = s.has(Fork::Izar)      ? s.max_effective_balance_izar
                     : s.has(Fork::Electra) ? s.max_effective_balance_electra
                                            : s.max_effective_balance;
    const auto steps = divide(cap, s.effective_balance_increment);
    ensure(steps <= 8192, "too many ideal reward increments");
    result.ideal.reserve(steps);
    for (u64 i = 1; i <= steps; ++i) {
        const auto balance = multiply(i, s.effective_balance_increment);
        const auto base = step.base_reward(balance);
        auto amount = [&](const Duty &duty) {
            const auto value =
                flags ? duty.reward(multiply(base, duty.weight)) : duty.component_reward(base);
            ensure(value <= INT64_MAX, "ideal reward overflow");
            return value;
        };
        IdealReward row{balance, amount(duties[0]), amount(duties[1]), amount(duties[2]), {}};
        if (!flags)
            row.inclusion = saturating_sub(base, divide(base, s.proposer_reward_quotient));
        result.ideal.push_back(row);
    }
    return result;
}
} // namespace cl
