// SPDX-License-Identifier: GPL-3.0-only
// Beacon API getSpec. Use the same effective network values as replay. Keep the
// public fields explicit, separate from implementation switches and unknown YAML.
string render_spec(const Spec &s, const NetworkIdentity &identity) {
    Json data = Json::object();
    data["PRESET_BASE"] = identity.preset_base;
    if (!identity.config_name.empty())
        data["CONFIG_NAME"] = identity.config_name;

    auto uppercase = [](std::string_view name) {
        string key(name);
        for (auto &c : key)
            if (c >= 'a' && c <= 'z')
                c -= 'a' - 'A';
        return key;
    };
    for (auto [key, member] : Spec::numeric_settings)
        data[uppercase(key)] = to_string(s.*member);

    const std::pair<const char *, u64> numbers[] = {
        // Constants from consensus-specs phase0 through Izar.
        {"GENESIS_SLOT", GENESIS_SLOT},
        {"GENESIS_EPOCH", GENESIS_EPOCH},
        {"FAR_FUTURE_EPOCH", FAR_FUTURE},
        {"BASE_REWARDS_PER_EPOCH", BASE_REWARDS_PER_EPOCH},
        {"DEPOSIT_CONTRACT_TREE_DEPTH", DEPOSIT_TREE_DEPTH},
        {"JUSTIFICATION_BITS_LENGTH", bounds(Shape::JustificationBits, s).limit},
        {"BASIS_POINTS", 10000},
        {"NODE_ID_BITS", 256},
        {"MAX_CONCURRENT_REQUESTS", 2},
        {"TARGET_AGGREGATORS_PER_COMMITTEE", TARGET_AGGREGATORS_PER_COMMITTEE},
        {"TIMELY_SOURCE_FLAG_INDEX", TIMELY_SOURCE},
        {"TIMELY_TARGET_FLAG_INDEX", TIMELY_TARGET},
        {"TIMELY_HEAD_FLAG_INDEX", TIMELY_HEAD},
        {"TIMELY_SOURCE_WEIGHT", FLAG_WEIGHTS[TIMELY_SOURCE]},
        {"TIMELY_TARGET_WEIGHT", FLAG_WEIGHTS[TIMELY_TARGET]},
        {"TIMELY_HEAD_WEIGHT", FLAG_WEIGHTS[TIMELY_HEAD]},
        {"SYNC_REWARD_WEIGHT", SYNC_REWARD_WEIGHT},
        {"PROPOSER_WEIGHT", PROPOSER_WEIGHT},
        {"WEIGHT_DENOMINATOR", WEIGHT_DENOMINATOR},
        {"TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE", TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE},
        {"SYNC_COMMITTEE_SUBNET_COUNT", SYNC_COMMITTEE_SUBNET_COUNT},
        {"BYTES_PER_FIELD_ELEMENT", 32},
        {"UNSET_DEPOSIT_REQUESTS_START_INDEX", UNSET_DEPOSIT_REQUESTS_START},
        {"FULL_EXIT_REQUEST_AMOUNT", FULL_EXIT_REQUEST_AMOUNT},
        {"BUILDER_INDEX_FLAG", BUILDER_INDEX_FLAG},
        {"BUILDER_INDEX_SELF_BUILD", SELF_BUILD},
        {"BUILDER_PAYMENT_THRESHOLD_NUMERATOR", BUILDER_PAYMENT_THRESHOLD.first},
        {"BUILDER_PAYMENT_THRESHOLD_DENOMINATOR", BUILDER_PAYMENT_THRESHOLD.second},
        {"PAYLOAD_BUILDER_VERSION", PAYLOAD_BUILDER_VERSION},
        {"GAS_LIMIT_ADJUSTMENT_FACTOR", 1024},
        {"TIMELY_SOURCE_WEIGHT_IZAR", FLAG_WEIGHTS_IZAR[TIMELY_SOURCE]},
        {"TIMELY_HEAD_WEIGHT_IZAR", FLAG_WEIGHTS_IZAR[TIMELY_HEAD]},
        {"XMSS_SIGNATURE_SIZE", PqSignature{}.size()},
        {"VRF_TREE_DEPTH", bounds(Shape::VrfProofLength, s).limit - 1},
    };
    for (auto [key, value] : numbers)
        data[key] = to_string(value);

    data["TERMINAL_TOTAL_DIFFICULTY"] = BlockJson::decimal256(s.terminal_total_difficulty);
    data["TERMINAL_BLOCK_HASH"] = hex(s.terminal_block_hash);
    data["DEPOSIT_CONTRACT_ADDRESS"] = hex(s.deposit_contract_address);
    data["MESSAGE_DOMAIN_INVALID_SNAPPY"] = hex(s.message_domain_invalid_snappy);
    data["MESSAGE_DOMAIN_VALID_SNAPPY"] = hex(s.message_domain_valid_snappy);

    // Phase 0 has a genesis version, while later forks have an epoch as well.
    // Include known unscheduled forks with their actual FAR_FUTURE_EPOCH value.
    data["GENESIS_FORK_VERSION"] = hex(s.version(Fork::Phase0));
    for (auto f : FORKS) {
        if (f == Fork::Phase0)
            continue;
        auto prefix = uppercase(names[usize(f)]);
        data[prefix + "_FORK_VERSION"] = hex(s.version(f));
        data[prefix + "_FORK_EPOCH"] = to_string(s.start_of(f));
    }
    auto schedule = [](const auto &entries, const char *key) {
        auto rows = Json::array();
        for (auto [epoch, value] : entries)
            rows.push_back({{"EPOCH", to_string(epoch)}, {key, to_string(value)}});
        return rows;
    };
    data["BLOB_SCHEDULE"] = schedule(s.blob_schedule, "MAX_BLOBS_PER_BLOCK");
    data["GAS_LIMIT_SCHEDULE"] = schedule(s.gas_limit_schedule, "GAS_LIMIT");

    // Some clients still request these derived fields. Do not truncate a
    // fractional slot duration or publish an overflowing request bound.
    if (s.slot_duration_ms % 1000 == 0)
        data["SECONDS_PER_SLOT"] = to_string(s.slot_duration_ms / 1000);
    if (s.attestation_subnet_count) {
        const u64 bits = std::bit_width(s.attestation_subnet_count - 1);
        if (s.attestation_subnet_extra_bits <= UINT64_MAX - bits)
            data["ATTESTATION_SUBNET_PREFIX_BITS"] = to_string(bits + s.attestation_subnet_extra_bits);
    }
    auto max_request = [&](const char *key, u64 count) {
        if (!count || s.max_request_blocks_deneb <= UINT64_MAX / count)
            data[key] = to_string(s.max_request_blocks_deneb * count);
    };
    max_request("MAX_REQUEST_BLOB_SIDECARS", s.max_blobs_per_block);
    max_request("MAX_REQUEST_BLOB_SIDECARS_ELECTRA", s.max_blobs_per_block_electra);
    max_request("MAX_REQUEST_DATA_COLUMN_SIDECARS", s.number_of_columns);

    data["ENDIANNESS"] = "little";
    data["EMPTY_BLOCK_HASH"] = hex(Root{});
    data["G2_POINT_AT_INFINITY"] = hex(INFINITY_SIGNATURE);
    data["BLS_WITHDRAWAL_PREFIX"] = hex(Bytes<1>{BLS_WITHDRAWAL});
    data["ETH1_ADDRESS_WITHDRAWAL_PREFIX"] = hex(Bytes<1>{ETH1_WITHDRAWAL});
    data["COMPOUNDING_WITHDRAWAL_PREFIX"] = hex(Bytes<1>{COMPOUNDING_WITHDRAWAL});
    data["BUILDER_WITHDRAWAL_PREFIX"] = hex(Bytes<1>{BUILDER_WITHDRAWAL});
    data["VERSIONED_HASH_VERSION_KZG"] = hex(Bytes<1>{BLOB_HASH_VERSION});
    data["DEPOSIT_REQUEST_TYPE"] = "0x00";
    data["WITHDRAWAL_REQUEST_TYPE"] = "0x01";
    data["CONSOLIDATION_REQUEST_TYPE"] = "0x02";
    data["BUILDER_DEPOSIT_REQUEST_TYPE"] = "0x03";
    if (s.orb_devnet_2) {
        data.erase("MAX_ATTESTER_SLASHINGS_IZAR");
        data.erase("MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK");
        for (auto [key, member] : Spec::orbit_settings)
            data[uppercase(key)] = to_string(s.*member);
        data["LEGACY_BUILDER_DEPOSIT_REQUEST_TYPE"] = "0x03";
        data["BUILDER_INDEX_DEPOSIT_REFUND"] = to_string(BUILDER_INDEX_DEPOSIT_REFUND);
        data["VALIDATOR_DEPOSIT_REQUEST_TYPE"] = "0x07";
        data["BUILDER_DEPOSIT_REQUEST_TYPE"] = "0x08";
    }
    data["BUILDER_EXIT_REQUEST_TYPE"] = "0x04";
    data["VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE"] = "0x05";
    data["BUILDER_PQ_REGISTRATION_REQUEST_TYPE"] = "0x06";
    data["DOMAIN_BEACON_PROPOSER"] = hex(DOMAIN_BEACON_PROPOSER);
    data["DOMAIN_BEACON_ATTESTER"] = hex(DOMAIN_BEACON_ATTESTER);
    data["DOMAIN_RANDAO"] = hex(DOMAIN_RANDAO);
    data["DOMAIN_DEPOSIT"] = hex(DOMAIN_DEPOSIT);
    data["DOMAIN_VOLUNTARY_EXIT"] = hex(DOMAIN_VOLUNTARY_EXIT);
    data["DOMAIN_SELECTION_PROOF"] = hex(DOMAIN_SELECTION_PROOF);
    data["DOMAIN_AGGREGATE_AND_PROOF"] = hex(DOMAIN_AGGREGATE_AND_PROOF);
    data["DOMAIN_APPLICATION_MASK"] = "0x00000001";
    data["DOMAIN_APPLICATION_BUILDER"] = "0x00000001";
    data["DOMAIN_SYNC_COMMITTEE"] = hex(DOMAIN_SYNC_COMMITTEE);
    data["DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF"] = hex(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF);
    data["DOMAIN_CONTRIBUTION_AND_PROOF"] = hex(DOMAIN_CONTRIBUTION_AND_PROOF);
    data["DOMAIN_BLS_TO_EXECUTION_CHANGE"] = hex(DOMAIN_BLS_TO_EXECUTION_CHANGE);
    data["DOMAIN_BEACON_BUILDER"] = hex(DOMAIN_BEACON_BUILDER);
    data["DOMAIN_PTC_ATTESTER"] = hex(DOMAIN_PTC_ATTESTER);
    data["DOMAIN_PROPOSER_PREFERENCES"] = hex(DOMAIN_PROPOSER_PREFERENCES);
    data["DOMAIN_BUILDER_DEPOSIT"] = hex(DOMAIN_BUILDER_DEPOSIT);
    data["DOMAIN_ORBIT"] = hex(DOMAIN_ORBIT);
    auto weights = [](const auto &values) {
        auto list = Json::array();
        for (auto weight : values)
            list.push_back(to_string(weight));
        return list;
    };
    data["PARTICIPATION_FLAG_WEIGHTS"] = weights(FLAG_WEIGHTS);
    data["PARTICIPATION_FLAG_WEIGHTS_IZAR"] = weights(FLAG_WEIGHTS_IZAR);
    return Json{{"data", std::move(data)}}.dump();
}
