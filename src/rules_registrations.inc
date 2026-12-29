// SPDX-License-Identifier: GPL-3.0-only
// C++ port of eth-cl-rattle consensus rules. See NOTICE.
std::optional<usize> Step::validator_registration(u64 index) {
    u64 i = 0;
    {
        for (const auto &registration : this->state.validator_pq_registrations) {
            if (registration.validator_index == index) {
                return i;
            }
            i = saturating_add(i, 1);
        }
    }
    return std::nullopt;
}

std::optional<usize> Step::builder_registration(const Pubkey &pubkey) {
    u64 i = 0;
    {
        for (const auto &registration : this->state.builder_pq_registrations) {
            if (registration.builder_pubkey == pubkey) {
                return i;
            }
            i = saturating_add(i, 1);
        }
    }
    return std::nullopt;
}

bool Step::is_key_taken(const ValidatorPqRegistrationRequest &request, u64 index) {
    {
        for (const auto &registration : this->state.validator_pq_registrations) {
            if ((registration.validator_index != index) &&
                (slice(registration.pq_data, 0, s.hegota_devnet_0 ? 36 : 40) ==
                 slice(request.pq_data, 0, s.hegota_devnet_0 ? 36 : 40))) {
                return true;
            }
        }
    }
    return false;
}

bool Step::has_own_key(u64 index) {
    {
        for (const auto &registration : this->state.validator_pq_registrations) {
            if (registration.validator_index == index) {
                return (registration.target_index == index);
            }
        }
    }
    return false;
}

void Step::process_validator_pq_registration(const ValidatorPqRegistrationRequest &request) {
    auto maybe_place = this->find(request.validator_pubkey);
    if (!maybe_place) {
        return;
    }
    auto place = *maybe_place;
    auto index = static_cast<u64>(place);
    const auto &validator = this->state.validators.at(place);
    if (((validator.exit_epoch != FAR_FUTURE) || !has_execution_credentials(this->s, validator)) ||
        (address_of(validator.withdrawal_credentials) != request.source_address)) {
        return;
    }
    auto pq_data = request.pq_data;
    auto target_index = index;
    if (s.hegota_devnet_0 || slice(request.pq_data, 0, 32) != Bytes<32>{}) {
        if (this->is_key_taken(request, index)) {
            return;
        }
    } else {
        auto pubkey = Bytes<48>{};
        copy_from_slice(pubkey, slice(request.pq_data, 32));
        auto maybe_target = this->find(pubkey);
        if (!maybe_target) {
            return;
        }
        auto target = *maybe_target;
        if ((((target == place) || (request.sweep_threshold != 0)) ||
             !is_active(this->state.validators.at(target), this->current_epoch())) ||
            this->state.validators.at(target).exit_epoch != FAR_FUTURE ||
            !this->has_own_key(static_cast<u64>(target))) {
            return;
        }
        target_index = static_cast<u64>(target);
        pq_data = {};
    }
    auto registration = ValidatorPqRegistration{.validator_index = index,
                                                .pq_data = pq_data,
                                                .target_index = target_index,
                                                .sweep_threshold = request.sweep_threshold,
                                                .slot = this->state.slot};
    if (auto opt = this->validator_registration(index); opt.has_value()) {
        auto i = *opt;
        this->state.validator_pq_registrations.set(i, registration);
    } else {
        {
            this->state.validator_pq_registrations.push_back(registration);
        }
    }
}

void Step::process_builder_pq_registration(const BuilderPqRegistrationRequest &request) {
    auto maybe_place = this->find_builder(request.builder_pubkey);
    if (!maybe_place) {
        return;
    }
    auto place = *maybe_place;
    const auto &builder = this->state.builders.at(place);
    if ((builder.withdrawable_epoch != FAR_FUTURE) ||
        (builder.execution_address != request.source_address)) {
        return;
    }
    {
        for (const auto &registration : this->state.builder_pq_registrations) {
            if (registration.pq_data == request.pq_data) {
                return;
            }
        }
    }
    auto registration = BuilderPqRegistration{
        .builder_pubkey = request.builder_pubkey, .pq_data = request.pq_data, .slot = this->state.slot};
    if (auto opt = this->builder_registration(request.builder_pubkey); opt.has_value()) {
        auto i = *opt;
        this->state.builder_pq_registrations.set(i, registration);
    } else {
        {
            this->state.builder_pq_registrations.push_back(registration);
        }
    }
}
