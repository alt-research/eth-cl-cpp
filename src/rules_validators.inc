// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
bool is_active(const Validator &validator, u64 epoch) {
    return ((validator.activation_epoch <= epoch) && (epoch < validator.exit_epoch));
}

bool is_slashable(const Validator &validator, u64 epoch) {
    return ((!validator.slashed && (validator.activation_epoch <= epoch)) &&
            (epoch < validator.withdrawable_epoch));
}

bool is_slashable_data(const AttestationData &first, const AttestationData &second) {
    auto is_double = ((first != second) && (first.target.epoch == second.target.epoch));
    auto surrounds =
        ((first.source.epoch < second.source.epoch) && (second.target.epoch < first.target.epoch));
    return (is_double || surrounds);
}

bool has_eth1_credentials(const Validator &validator) {
    return (validator.withdrawal_credentials[0] == ETH1_WITHDRAWAL);
}

bool is_compounding(const Root &credentials) {
    return (credentials[0] == COMPOUNDING_WITHDRAWAL);
}

bool has_execution_credentials(const Spec &s, const Validator &validator) {
    if (s.has(Fork::Izar))
        return validator.pq().execution_address != Address{};
    return (has_eth1_credentials(validator) ||
            (s.has(Fork::Electra) && is_compounding(validator.withdrawal_credentials)));
}

Address address_of(const Root &credentials) {
    auto address = Bytes<20>{};
    copy_from_slice(address, slice(credentials, 12));
    return address;
}

Root credentials_for(u8 kind, const Address &address) {
    auto credentials = Bytes<32>{};
    credentials[0] = kind;
    copy_from_slice(slice(credentials, 12), address);
    return credentials;
}

u64 max_effective_balance(const Spec &s, const Root &credentials) {
    if (!s.has(Fork::Electra)) {
        return s.max_effective_balance;
    } else if (is_compounding(credentials)) {
        return s.max_effective_balance_electra;
    } else {
        return s.min_activation_balance;
    }
}

u64 effective_balance(const Spec &s, const Root &credentials, u64 balance) {
    auto whole = saturating_sub(balance, remainder(balance, s.effective_balance_increment));
    return min(whole, max_effective_balance(s, credentials));
}

Validator new_validator(const Spec &s, const Pubkey &pubkey, const Root &credentials, u64 amount) {
    return Validator{.pubkey = pubkey,
                     .withdrawal_credentials = credentials,
                     .effective_balance = effective_balance(s, credentials, amount),
                     .slashed = false,
                     .activation_eligibility_epoch = FAR_FUTURE,
                     .activation_epoch = FAR_FUTURE,
                     .exit_epoch = FAR_FUTURE,
                     .withdrawable_epoch = FAR_FUTURE};
}
