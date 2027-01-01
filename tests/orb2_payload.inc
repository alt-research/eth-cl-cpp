// SPDX-License-Identifier: GPL-3.0-only
void check_orb2_payload() {
    Spec s(true, Fork::Izar);
    s.orb_devnet_2 = true;
    s.max_withdrawals_per_payload = 4;
    Shared shared;
    auto state = zero<BeaconState>(s);
    state.slot = 6 * s.slots_per_epoch + 1;
    state.latest_block_header.slot = state.slot - 2;
    state.finalized_checkpoint.epoch = 4;
    state.validators.push_back({});
    state.balances.push_back(0);
    Step step(s, state, shared);
    ExecutionRequests requests;
    for (u8 prefix : {ETH1_WITHDRAWAL, BLS_WITHDRAWAL, COMPOUNDING_WITHDRAWAL, u8(0xff)}) {
        DepositRequest legacy{};
        legacy.withdrawal_credentials[0] = prefix;
        legacy.withdrawal_credentials[12] = prefix;
        legacy.amount = 10 + prefix;
        requests.deposits.push_back(legacy);
    }
    BuilderDepositRequest legacy{};
    legacy.withdrawal_credentials[0] = BUILDER_WITHDRAWAL;
    legacy.withdrawal_credentials.back() = 99;
    legacy.amount = 13;
    requests.builder_deposits.push_back(legacy);
    legacy.withdrawal_credentials[0] = BLS_WITHDRAWAL;
    requests.builder_deposits.push_back(legacy);
    ValidatorDepositRequest deposit{{1}, {2}, {3}, 31, 32};
    requests.validator_deposits.push_back(deposit);
    PqBuilderDepositRequest builder{{4}, {5}, 20};
    requests.pq_builder_deposits.push_back(builder);
    step.apply_parent_execution_payload(requests);
    const auto &refunds = state.builder_pending_withdrawals;
    Address last{};
    last.back() = 99;
    ensure(refunds.size() == 3 &&
               refunds[0] == BuilderPendingWithdrawal{{1}, 11, BUILDER_INDEX_DEPOSIT_REFUND} &&
               refunds[1] == BuilderPendingWithdrawal{{2}, 12, BUILDER_INDEX_DEPOSIT_REFUND} &&
               refunds[2] == BuilderPendingWithdrawal{last, 13, BUILDER_INDEX_DEPOSIT_REFUND},
           "legacy refund filtering, address or order");
    ensure(state.pending_deposits.empty() && state.pending_validator_deposits.size() == 1 &&
               state.pending_validator_deposits[0] ==
                   PendingValidatorDeposit{{1}, {2}, {3}, 31, 32, state.slot},
           "validator deposit not queued at child slot");
    ensure(state.builders.size() == 1 && state.builders[0].pq_pubkey == builder.pubkey &&
               state.builders[0].balance == 20 && state.builders[0].deposit_epoch == 6 &&
               state.builders[0].withdrawable_epoch == FAR_FUTURE,
           "Orb 2 builder registration");
    auto expected = step.expected_withdrawals();
    ensure(expected.withdrawals.size() == 2 && expected.withdrawals[0].validator_index ==
               (BUILDER_INDEX_FLAG | BUILDER_INDEX_DEPOSIT_REFUND) &&
               expected.withdrawals[1].amount == 12, "legacy refund sweep limit");
    step.apply_withdrawals(expected);
    ensure(refunds.size() == 1 && refunds[0].fee_recipient == last &&
               state.builders[0].balance == 20 && state.next_withdrawal_index == 2,
           "refund debited a builder or drained too many rows");
    builder.execution_address = {7};
    step.process_pq_builder_deposit(builder);
    ensure(state.builders.size() == 1 && state.builders[0].execution_address == Address{5} &&
               state.builders[0].balance == 40, "builder top-up changed owner");
    state.builders.edit(0).balance = 0;
    state.builders.edit(0).withdrawable_epoch = 3;
    step.process_pq_builder_deposit(builder);
    ensure(state.builders[0].balance == 20 &&
               state.builders[0].withdrawable_epoch == 6 + s.min_builder_withdrawability_delay,
           "withdrawn builder top-up did not restart withdrawal delay");

    // Start on an active builder and wrap to the exiting one. Leave one
    // payment queued and another unsettled outside this payload.
    step.s.max_withdrawals_per_payload = 5;
    step.add_builder({}, Address{8}, 55, state.slot, PqPubkey{8});
    state.next_withdrawal_builder_index = 1;
    state.builders.edit(0).withdrawable_epoch = 0;
    state.builder_pending_withdrawals.push_back(BuilderPendingWithdrawal{{9}, 3, 0});
    state.builder_pending_withdrawals.push_back(BuilderPendingWithdrawal{{9}, 4, 0});
    state.builder_pending_payments.edit(0).withdrawal = BuilderPendingWithdrawal{{9}, 5, 0};
    expected = step.expected_withdrawals();
    ensure(expected.builder_payments == 2 && expected.withdrawals.size() == 3 &&
               expected.withdrawals[2].validator_index == BUILDER_INDEX_FLAG &&
               expected.withdrawals[2].amount == 8, "Orb 2 swept reserved builder payments");
    step.apply_withdrawals(expected);
    ensure(state.builders[0].balance == 9 && refunds.size() == 1 && step.builder_debt(0) == 9,
           "Orb 2 remaining builder debt lost after sweep");
}
