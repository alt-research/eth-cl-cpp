// SPDX-License-Identifier: GPL-3.0-only
// Adapted from eth-cl-rattle. See NOTICE.
#pragma once
#include <array>
#include <cstdint>
#include <string_view>
#include <vector>
#include <algorithm>
#include <optional>
#include <span>
#include <stdexcept>
#include <limits>
namespace cl {
using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using usize = size_t;
template <size_t N> using Bytes = std::array<u8, N>;
using Root = Bytes<32>;
using Pubkey = Bytes<48>;
using Signature = Bytes<96>;
using Address = Bytes<20>;
using View = std::span<const u8>;
using Buffer = std::vector<u8>;
constexpr u64 FAR_FUTURE = UINT64_MAX;
struct Invalid : std::runtime_error {
    using std::runtime_error::runtime_error;
};
inline void ensure(bool ok, const char *why) {
    if (!ok)
        throw Invalid(why);
}
enum class Fork { Phase0, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas, Heze, Izar };
constexpr std::array FORKS = {Fork::Phase0,  Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb,
                              Fork::Electra, Fork::Fulu,   Fork::Gloas,     Fork::Heze,    Fork::Izar};
constexpr std::array<std::string_view, FORKS.size()> names = {
    "phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas", "heze", "izar"};
inline Fork parse_fork(std::string_view name) {
    for (auto f : FORKS)
        if (names[usize(f)] == name)
            return f;
    throw Invalid("unsupported fork");
}
struct Spec {
    Fork fork{};
    std::array<Bytes<4>, FORKS.size()> versions{};
    std::array<u64, FORKS.size()> epochs{0,      74240,  144896, 194048,     269568,
                                         364032, 411392, 505600, FAR_FUTURE, FAR_FUTURE};
    std::vector<std::pair<u64, u64>> blob_schedule{{412672, 15}, {419072, 21}};
    std::vector<std::pair<u64, u64>> gas_limit_schedule{{505600, 200000000}};
    Address deposit_contract_address{0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c,
                                     0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30, 0x3d, 0x77, 0x05, 0xfa};
    Bytes<4> message_domain_valid_snappy{1, 0, 0, 0}, message_domain_invalid_snappy{};
    u64 confirmation_byzantine_threshold = 25;
    u64 attester_slashings_disabled_epoch = 501248;
    bool operator==(const Spec &) const = default;
    std::optional<u64> scheduled_gas_limit(u64 epoch) const {
        std::optional<u64> result;
        u64 start = 0;
        for (auto [since, limit] : gas_limit_schedule)
            if (since <= epoch && since >= start) {
                start = since;
                result = limit;
            }
        return result;
    }
    u64 unsupported_epoch = FAR_FUTURE;
    bool checks_signatures = true;
    bool hegota_devnet_0 = false;
    bool orb_devnet_2 = false;
    u64 max_committees_per_slot = 64ULL;
    u64 target_committee_size = 128ULL;
    u64 max_validators_per_committee = 2048ULL;
    u64 shuffle_round_count = 90ULL;
    u64 hysteresis_quotient = 4ULL;
    u64 hysteresis_downward_multiplier = 1ULL;
    u64 hysteresis_upward_multiplier = 5ULL;
    u64 min_deposit_amount = 1000000000ULL;
    u64 max_effective_balance = 32000000000ULL;
    u64 effective_balance_increment = 1000000000ULL;
    u64 min_attestation_inclusion_delay = 1ULL;
    u64 slots_per_epoch = 32ULL;
    u64 min_seed_lookahead = 1ULL;
    u64 max_seed_lookahead = 4ULL;
    u64 epochs_per_eth1_voting_period = 64ULL;
    u64 slots_per_historical_root = 8192ULL;
    u64 min_epochs_to_inactivity_penalty = 4ULL;
    u64 epochs_per_historical_vector = 65536ULL;
    u64 epochs_per_slashings_vector = 8192ULL;
    u64 historical_roots_limit = 16777216ULL;
    u64 validator_registry_limit = 1099511627776ULL;
    u64 base_reward_factor = 64ULL;
    u64 whistleblower_reward_quotient = 512ULL;
    u64 proposer_reward_quotient = 8ULL;
    u64 inactivity_penalty_quotient = 67108864ULL;
    u64 min_slashing_penalty_quotient = 128ULL;
    u64 proportional_slashing_multiplier = 1ULL;
    u64 max_proposer_slashings = 16ULL;
    u64 max_attester_slashings = 2ULL;
    u64 max_attestations = 128ULL;
    u64 max_deposits = 16ULL;
    u64 max_voluntary_exits = 16ULL;
    u64 inactivity_penalty_quotient_altair = 50331648ULL;
    u64 min_slashing_penalty_quotient_altair = 64ULL;
    u64 proportional_slashing_multiplier_altair = 2ULL;
    u64 sync_committee_size = 512ULL;
    u64 epochs_per_sync_committee_period = 256ULL;
    u64 min_sync_committee_participants = 1ULL;
    u64 update_timeout = 8192ULL;
    u64 inactivity_penalty_quotient_bellatrix = 16777216ULL;
    u64 min_slashing_penalty_quotient_bellatrix = 32ULL;
    u64 proportional_slashing_multiplier_bellatrix = 3ULL;
    u64 max_bytes_per_transaction = 1073741824ULL;
    u64 max_transactions_per_payload = 1048576ULL;
    u64 bytes_per_logs_bloom = 256ULL;
    u64 max_extra_data_bytes = 32ULL;
    u64 max_bls_to_execution_changes = 16ULL;
    u64 max_withdrawals_per_payload = 16ULL;
    u64 max_validators_per_withdrawals_sweep = 16384ULL;
    u64 max_blob_commitments_per_block = 4096ULL;
    u64 kzg_commitment_inclusion_proof_depth = 17ULL;
    u64 field_elements_per_blob = 4096ULL;
    u64 min_activation_balance = 32000000000ULL;
    u64 max_effective_balance_electra = 2048000000000ULL;
    u64 min_slashing_penalty_quotient_electra = 4096ULL;
    u64 whistleblower_reward_quotient_electra = 4096ULL;
    u64 pending_deposits_limit = 134217728ULL;
    u64 pending_partial_withdrawals_limit = 134217728ULL;
    u64 pending_consolidations_limit = 262144ULL;
    u64 max_attester_slashings_electra = 1ULL;
    u64 max_attestations_electra = 8ULL;
    u64 max_deposit_requests_per_payload = 8192ULL;
    u64 max_withdrawal_requests_per_payload = 16ULL;
    u64 max_consolidation_requests_per_payload = 2ULL;
    u64 max_pending_partials_per_withdrawals_sweep = 8ULL;
    u64 max_pending_deposits_per_epoch = 16ULL;
    u64 kzg_commitments_inclusion_proof_depth = 4ULL;
    u64 field_elements_per_cell = 64ULL;
    u64 field_elements_per_ext_blob = 8192ULL;
    u64 cells_per_ext_blob = 128ULL;
    u64 number_of_columns = 128ULL;
    u64 ptc_size = 512ULL;
    u64 max_payload_attestations = 4ULL;
    u64 max_builder_deposit_requests_per_payload = 64ULL;
    u64 max_builder_exit_requests_per_payload = 16ULL;
    u64 max_builders_per_withdrawals_sweep = 16384ULL;
    u64 max_validator_pq_registration_requests_per_payload = 1024ULL;
    u64 max_builder_pq_registration_requests_per_payload = 1024ULL;
    Root terminal_block_hash{};
    Root terminal_total_difficulty{0, 0, 0x38, 0xd7, 0x28, 0xa1, 0x08, 0xd8, 0x70, 0x0c};
    bool permits_attester_slashings(u64 slot) const {
        auto epoch = slot / slots_per_epoch;
        return epoch < attester_slashings_disabled_epoch ||
               (!orb_devnet_2 && epoch >= start_of(Fork::Izar));
    }
    u64 terminal_block_hash_activation_epoch = UINT64_MAX;
    u64 min_genesis_active_validator_count = 16384ULL;
    u64 min_genesis_time = 1606824000ULL;
    u64 genesis_delay = 604800ULL;
    u64 slot_duration_ms = 12000ULL;
    u64 seconds_per_eth1_block = 14ULL;
    u64 min_validator_withdrawability_delay = 256ULL;
    u64 shard_committee_period = 256ULL;
    u64 eth1_follow_distance = 2048ULL;
    u64 proposer_reorg_cutoff_bps = 1667ULL;
    u64 attestation_due_bps = 3333ULL;
    u64 aggregate_due_bps = 6667ULL;
    u64 sync_message_due_bps = 3333ULL;
    u64 contribution_due_bps = 6667ULL;
    u64 min_builder_withdrawability_delay = 64ULL;
    u64 attestation_due_bps_gloas = 2500ULL;
    u64 aggregate_due_bps_gloas = 5000ULL;
    u64 sync_message_due_bps_gloas = 2500ULL;
    u64 contribution_due_bps_gloas = 5000ULL;
    u64 payload_due_bps = 5000ULL;
    u64 payload_attestation_due_bps = 7500ULL;
    u64 inactivity_score_bias = 4ULL;
    u64 inactivity_score_recovery_rate = 16ULL;
    u64 ejection_balance = 16000000000ULL;
    u64 min_per_epoch_churn_limit = 4ULL;
    u64 churn_limit_quotient = 65536ULL;
    u64 max_per_epoch_activation_churn_limit = 8ULL;
    u64 min_per_epoch_churn_limit_electra = 128000000000ULL;
    u64 max_per_epoch_activation_exit_churn_limit = 256000000000ULL;
    u64 churn_limit_quotient_gloas = 32768ULL;
    u64 consolidation_churn_limit_quotient = 65536ULL;
    u64 max_per_epoch_activation_churn_limit_gloas = 256000000000ULL;
    u64 proposer_score_boost = 40ULL;
    u64 reorg_head_weight_threshold = 20ULL;
    u64 reorg_parent_weight_threshold = 160ULL;
    u64 reorg_max_epochs_since_finalization = 2ULL;
    u64 deposit_chain_id = 1ULL;
    u64 deposit_network_id = 1ULL;
    u64 max_payload_size = 10485760ULL;
    u64 max_request_blocks = 1024ULL;
    u64 epochs_per_subnet_subscription = 256ULL;
    u64 attestation_propagation_slot_range = 32ULL;
    u64 maximum_gossip_clock_disparity = 500ULL;
    u64 subnets_per_node = 2ULL;
    u64 attestation_subnet_count = 64ULL;
    u64 attestation_subnet_extra_bits = 0ULL;
    u64 max_request_blocks_deneb = 128ULL;
    u64 min_epochs_for_blob_sidecars_requests = 4096ULL;
    u64 blob_sidecar_subnet_count = 6ULL;
    u64 max_blobs_per_block = 6ULL;
    u64 blob_sidecar_subnet_count_electra = 9ULL;
    u64 max_blobs_per_block_electra = 9ULL;
    u64 number_of_custody_groups = 128ULL;
    u64 data_column_sidecar_subnet_count = 128ULL;
    u64 samples_per_slot = 8ULL;
    u64 custody_requirement = 4ULL;
    u64 validator_custody_requirement = 8ULL;
    u64 balance_per_additional_custody_group = 32000000000ULL;
    u64 min_epochs_for_data_column_sidecars_requests = 4096ULL;
    u64 max_request_payloads = 128ULL;
    u64 min_transaction_gas = 4096ULL;
    u64 ptc_size_izar = 32ULL;
    u64 attesting_set_epochs = 3ULL;
    u64 attesting_set_limit = 16384ULL;
    u64 max_effective_balance_izar = 8192000000000ULL;
    u64 max_attestations_izar = 16ULL;
    u64 max_attestation_signatures_per_block = 1024ULL;
    u64 max_attester_slashing_signatures_per_block = 128ULL;
    u64 max_orbit_attestation_signatures_per_block = 128ULL;
    u64 max_attester_slashings_izar = 64ULL;
    u64 unregistered_validator_withdrawability_delay = 16384ULL;
    u64 core_size = 7168ULL;
    u64 core_size_max = 19456;
    u64 core_size_cycle_epochs = 16;
    u64 core_size_hold_epochs = 2;
    u64 core_entry_churn_limit_quotient = 32768;
    u64 activation_churn_limit_quotient_izar = 2048;
    u64 max_legacy_builder_deposit_requests_per_payload = 64;
    u64 max_validator_deposit_requests_per_payload = 64;
    u64 max_pending_deposits_per_epoch_izar = 128;
    u64 orbit_size = 1024ULL;
    u64 attestation_subnet_count_izar = 1ULL;
    u64 subnets_per_node_izar = 1ULL;
    u64 ptc_seats() const { return has(Fork::Izar) ? ptc_size_izar : ptc_size; }
    explicit Spec(bool minimal = false, Fork f = Fork::Phase0) : fork(f) {
        for (usize i = 0; i < FORKS.size(); ++i)
            versions[i] = {u8(i), 0, 0, u8(minimal)};
        if (minimal) {
            terminal_total_difficulty.fill(0xff);
            terminal_total_difficulty[0] = 0;
            terminal_total_difficulty[1] = 0xfc;
            ptc_size_izar = 8ULL;
            max_attestation_signatures_per_block = 128ULL;
            max_attester_slashing_signatures_per_block = 64ULL;
            max_orbit_attestation_signatures_per_block = 16ULL;
            max_attester_slashings_izar = 32ULL;
            epochs.fill(FAR_FUTURE);
            epochs[0] = 0;
            blob_schedule.clear();
            gas_limit_schedule.clear();
            deposit_contract_address = {0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90,
                                        0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90};
            attester_slashings_disabled_epoch = FAR_FUTURE;
            max_committees_per_slot = 4ULL;
            target_committee_size = 4ULL;
            shuffle_round_count = 10ULL;
            slots_per_epoch = 8ULL;
            epochs_per_eth1_voting_period = 4ULL;
            slots_per_historical_root = 64ULL;
            epochs_per_historical_vector = 64ULL;
            epochs_per_slashings_vector = 64ULL;
            inactivity_penalty_quotient = 33554432ULL;
            min_slashing_penalty_quotient = 64ULL;
            proportional_slashing_multiplier = 2ULL;
            sync_committee_size = 32ULL;
            epochs_per_sync_committee_period = 8ULL;
            update_timeout = 64ULL;
            max_withdrawals_per_payload = 4ULL;
            max_validators_per_withdrawals_sweep = 16ULL;
            pending_partial_withdrawals_limit = 64ULL;
            pending_consolidations_limit = 64ULL;
            max_pending_partials_per_withdrawals_sweep = 2ULL;
            ptc_size = 16ULL;
            max_builders_per_withdrawals_sweep = 16ULL;
            min_genesis_active_validator_count = 64ULL;
            min_genesis_time = 1578009600ULL;
            genesis_delay = 300ULL;
            slot_duration_ms = 6000ULL;
            shard_committee_period = 64ULL;
            eth1_follow_distance = 16ULL;
            min_builder_withdrawability_delay = 2ULL;
            min_per_epoch_churn_limit = 2ULL;
            churn_limit_quotient = 32ULL;
            max_per_epoch_activation_churn_limit = 4ULL;
            min_per_epoch_churn_limit_electra = 64000000000ULL;
            max_per_epoch_activation_exit_churn_limit = 128000000000ULL;
            churn_limit_quotient_gloas = 16ULL;
            consolidation_churn_limit_quotient = 32ULL;
            max_per_epoch_activation_churn_limit_gloas = 128000000000ULL;
            deposit_chain_id = 5ULL;
            deposit_network_id = 5ULL;
        }
    }
    Spec at(Fork f) const {
        auto copy = *this;
        copy.fork = f;
        return copy;
    }
    bool has(Fork f) const { return fork >= f; }
    u64 start_of(Fork f) const { return epochs[usize(f)]; }
    Bytes<4> version(Fork f) const { return versions[usize(f)]; }
    Fork fork_at(u64 epoch) const {
        ensure(epoch < unsupported_epoch, "unsupported fork activated");
        Fork f = Fork::Phase0;
        for (auto i : FORKS)
            if (epoch >= start_of(i))
                f = i;
        return f;
    }
    std::pair<u64, u64> blob_parameters(u64 epoch) const {
        std::pair<u64, u64> best{start_of(Fork::Electra), max_blobs_per_block_electra};
        for (auto p : blob_schedule)
            if (p.first <= epoch && p.first >= best.first)
                best = p;
        return best;
    }
    u64 max_blobs(u64 epoch) const {
        auto f = fork_at(epoch);
        if (f < Fork::Deneb)
            return 0;
        if (f == Fork::Deneb)
            return max_blobs_per_block;
        if (f == Fork::Electra)
            return max_blobs_per_block_electra;
        return blob_parameters(epoch).second;
    }
    // These are the only unsigned settings that the network reader
    // accepts and the Beacon API exports as numeric configuration.
    struct NumericSetting {
        std::string_view name;
        u64 Spec::*member;
    };
    static constexpr NumericSetting orbit_settings[] = {
        {"core_size_max", &Spec::core_size_max},
        {"core_size_cycle_epochs", &Spec::core_size_cycle_epochs},
        {"core_size_hold_epochs", &Spec::core_size_hold_epochs},
        {"core_entry_churn_limit_quotient", &Spec::core_entry_churn_limit_quotient},
        {"activation_churn_limit_quotient_izar", &Spec::activation_churn_limit_quotient_izar},
        {"max_legacy_builder_deposit_requests_per_payload",
         &Spec::max_legacy_builder_deposit_requests_per_payload},
        {"max_validator_deposit_requests_per_payload", &Spec::max_validator_deposit_requests_per_payload},
        {"max_pending_deposits_per_epoch_izar", &Spec::max_pending_deposits_per_epoch_izar},
    };
    static constexpr NumericSetting numeric_settings[] = {
        {"attester_slashings_disabled_epoch", &Spec::attester_slashings_disabled_epoch},
        {"confirmation_byzantine_threshold", &Spec::confirmation_byzantine_threshold},
        {"ptc_size_izar", &Spec::ptc_size_izar},
        {"attesting_set_epochs", &Spec::attesting_set_epochs},
        {"attesting_set_limit", &Spec::attesting_set_limit},
        {"max_effective_balance_izar", &Spec::max_effective_balance_izar},
        {"max_attestations_izar", &Spec::max_attestations_izar},
        {"max_attestation_signatures_per_block", &Spec::max_attestation_signatures_per_block},
        {"max_attester_slashing_signatures_per_block",
         &Spec::max_attester_slashing_signatures_per_block},
        {"max_orbit_attestation_signatures_per_block",
         &Spec::max_orbit_attestation_signatures_per_block},
        {"max_attester_slashings_izar", &Spec::max_attester_slashings_izar},
        {"unregistered_validator_withdrawability_delay",
         &Spec::unregistered_validator_withdrawability_delay},
        {"core_size", &Spec::core_size},
        {"orbit_size", &Spec::orbit_size},
        {"attestation_subnet_count_izar", &Spec::attestation_subnet_count_izar},
        {"subnets_per_node_izar", &Spec::subnets_per_node_izar},
        {"max_committees_per_slot", &Spec::max_committees_per_slot},
        {"target_committee_size", &Spec::target_committee_size},
        {"max_validators_per_committee", &Spec::max_validators_per_committee},
        {"shuffle_round_count", &Spec::shuffle_round_count},
        {"hysteresis_quotient", &Spec::hysteresis_quotient},
        {"hysteresis_downward_multiplier", &Spec::hysteresis_downward_multiplier},
        {"hysteresis_upward_multiplier", &Spec::hysteresis_upward_multiplier},
        {"min_deposit_amount", &Spec::min_deposit_amount},
        {"max_effective_balance", &Spec::max_effective_balance},
        {"effective_balance_increment", &Spec::effective_balance_increment},
        {"min_attestation_inclusion_delay", &Spec::min_attestation_inclusion_delay},
        {"slots_per_epoch", &Spec::slots_per_epoch},
        {"min_seed_lookahead", &Spec::min_seed_lookahead},
        {"max_seed_lookahead", &Spec::max_seed_lookahead},
        {"epochs_per_eth1_voting_period", &Spec::epochs_per_eth1_voting_period},
        {"slots_per_historical_root", &Spec::slots_per_historical_root},
        {"min_epochs_to_inactivity_penalty", &Spec::min_epochs_to_inactivity_penalty},
        {"epochs_per_historical_vector", &Spec::epochs_per_historical_vector},
        {"epochs_per_slashings_vector", &Spec::epochs_per_slashings_vector},
        {"historical_roots_limit", &Spec::historical_roots_limit},
        {"validator_registry_limit", &Spec::validator_registry_limit},
        {"base_reward_factor", &Spec::base_reward_factor},
        {"whistleblower_reward_quotient", &Spec::whistleblower_reward_quotient},
        {"proposer_reward_quotient", &Spec::proposer_reward_quotient},
        {"inactivity_penalty_quotient", &Spec::inactivity_penalty_quotient},
        {"min_slashing_penalty_quotient", &Spec::min_slashing_penalty_quotient},
        {"proportional_slashing_multiplier", &Spec::proportional_slashing_multiplier},
        {"max_proposer_slashings", &Spec::max_proposer_slashings},
        {"max_attester_slashings", &Spec::max_attester_slashings},
        {"max_attestations", &Spec::max_attestations},
        {"max_deposits", &Spec::max_deposits},
        {"max_voluntary_exits", &Spec::max_voluntary_exits},
        {"inactivity_penalty_quotient_altair", &Spec::inactivity_penalty_quotient_altair},
        {"min_slashing_penalty_quotient_altair", &Spec::min_slashing_penalty_quotient_altair},
        {"proportional_slashing_multiplier_altair", &Spec::proportional_slashing_multiplier_altair},
        {"sync_committee_size", &Spec::sync_committee_size},
        {"epochs_per_sync_committee_period", &Spec::epochs_per_sync_committee_period},
        {"min_sync_committee_participants", &Spec::min_sync_committee_participants},
        {"update_timeout", &Spec::update_timeout},
        {"inactivity_penalty_quotient_bellatrix", &Spec::inactivity_penalty_quotient_bellatrix},
        {"min_slashing_penalty_quotient_bellatrix", &Spec::min_slashing_penalty_quotient_bellatrix},
        {"proportional_slashing_multiplier_bellatrix",
         &Spec::proportional_slashing_multiplier_bellatrix},
        {"max_bytes_per_transaction", &Spec::max_bytes_per_transaction},
        {"max_transactions_per_payload", &Spec::max_transactions_per_payload},
        {"bytes_per_logs_bloom", &Spec::bytes_per_logs_bloom},
        {"max_extra_data_bytes", &Spec::max_extra_data_bytes},
        {"max_bls_to_execution_changes", &Spec::max_bls_to_execution_changes},
        {"max_withdrawals_per_payload", &Spec::max_withdrawals_per_payload},
        {"max_validators_per_withdrawals_sweep", &Spec::max_validators_per_withdrawals_sweep},
        {"max_blob_commitments_per_block", &Spec::max_blob_commitments_per_block},
        {"kzg_commitment_inclusion_proof_depth", &Spec::kzg_commitment_inclusion_proof_depth},
        {"field_elements_per_blob", &Spec::field_elements_per_blob},
        {"min_activation_balance", &Spec::min_activation_balance},
        {"max_effective_balance_electra", &Spec::max_effective_balance_electra},
        {"min_slashing_penalty_quotient_electra", &Spec::min_slashing_penalty_quotient_electra},
        {"whistleblower_reward_quotient_electra", &Spec::whistleblower_reward_quotient_electra},
        {"pending_deposits_limit", &Spec::pending_deposits_limit},
        {"pending_partial_withdrawals_limit", &Spec::pending_partial_withdrawals_limit},
        {"pending_consolidations_limit", &Spec::pending_consolidations_limit},
        {"max_attester_slashings_electra", &Spec::max_attester_slashings_electra},
        {"max_attestations_electra", &Spec::max_attestations_electra},
        {"max_deposit_requests_per_payload", &Spec::max_deposit_requests_per_payload},
        {"max_withdrawal_requests_per_payload", &Spec::max_withdrawal_requests_per_payload},
        {"max_consolidation_requests_per_payload", &Spec::max_consolidation_requests_per_payload},
        {"max_pending_partials_per_withdrawals_sweep",
         &Spec::max_pending_partials_per_withdrawals_sweep},
        {"max_pending_deposits_per_epoch", &Spec::max_pending_deposits_per_epoch},
        {"kzg_commitments_inclusion_proof_depth", &Spec::kzg_commitments_inclusion_proof_depth},
        {"field_elements_per_cell", &Spec::field_elements_per_cell},
        {"field_elements_per_ext_blob", &Spec::field_elements_per_ext_blob},
        {"cells_per_ext_blob", &Spec::cells_per_ext_blob},
        {"number_of_columns", &Spec::number_of_columns},
        {"ptc_size", &Spec::ptc_size},
        {"max_payload_attestations", &Spec::max_payload_attestations},
        {"max_builder_deposit_requests_per_payload", &Spec::max_builder_deposit_requests_per_payload},
        {"max_builder_exit_requests_per_payload", &Spec::max_builder_exit_requests_per_payload},
        {"max_builders_per_withdrawals_sweep", &Spec::max_builders_per_withdrawals_sweep},
        {"max_validator_pq_registration_requests_per_payload",
         &Spec::max_validator_pq_registration_requests_per_payload},
        {"max_builder_pq_registration_requests_per_payload",
         &Spec::max_builder_pq_registration_requests_per_payload},
        {"terminal_block_hash_activation_epoch", &Spec::terminal_block_hash_activation_epoch},
        {"min_genesis_active_validator_count", &Spec::min_genesis_active_validator_count},
        {"min_genesis_time", &Spec::min_genesis_time},
        {"genesis_delay", &Spec::genesis_delay},
        {"slot_duration_ms", &Spec::slot_duration_ms},
        {"seconds_per_eth1_block", &Spec::seconds_per_eth1_block},
        {"min_validator_withdrawability_delay", &Spec::min_validator_withdrawability_delay},
        {"shard_committee_period", &Spec::shard_committee_period},
        {"eth1_follow_distance", &Spec::eth1_follow_distance},
        {"proposer_reorg_cutoff_bps", &Spec::proposer_reorg_cutoff_bps},
        {"attestation_due_bps", &Spec::attestation_due_bps},
        {"aggregate_due_bps", &Spec::aggregate_due_bps},
        {"sync_message_due_bps", &Spec::sync_message_due_bps},
        {"contribution_due_bps", &Spec::contribution_due_bps},
        {"min_builder_withdrawability_delay", &Spec::min_builder_withdrawability_delay},
        {"attestation_due_bps_gloas", &Spec::attestation_due_bps_gloas},
        {"aggregate_due_bps_gloas", &Spec::aggregate_due_bps_gloas},
        {"sync_message_due_bps_gloas", &Spec::sync_message_due_bps_gloas},
        {"contribution_due_bps_gloas", &Spec::contribution_due_bps_gloas},
        {"payload_due_bps", &Spec::payload_due_bps},
        {"payload_attestation_due_bps", &Spec::payload_attestation_due_bps},
        {"inactivity_score_bias", &Spec::inactivity_score_bias},
        {"inactivity_score_recovery_rate", &Spec::inactivity_score_recovery_rate},
        {"ejection_balance", &Spec::ejection_balance},
        {"min_per_epoch_churn_limit", &Spec::min_per_epoch_churn_limit},
        {"churn_limit_quotient", &Spec::churn_limit_quotient},
        {"max_per_epoch_activation_churn_limit", &Spec::max_per_epoch_activation_churn_limit},
        {"min_per_epoch_churn_limit_electra", &Spec::min_per_epoch_churn_limit_electra},
        {"max_per_epoch_activation_exit_churn_limit", &Spec::max_per_epoch_activation_exit_churn_limit},
        {"churn_limit_quotient_gloas", &Spec::churn_limit_quotient_gloas},
        {"consolidation_churn_limit_quotient", &Spec::consolidation_churn_limit_quotient},
        {"max_per_epoch_activation_churn_limit_gloas",
         &Spec::max_per_epoch_activation_churn_limit_gloas},
        {"proposer_score_boost", &Spec::proposer_score_boost},
        {"reorg_head_weight_threshold", &Spec::reorg_head_weight_threshold},
        {"reorg_parent_weight_threshold", &Spec::reorg_parent_weight_threshold},
        {"reorg_max_epochs_since_finalization", &Spec::reorg_max_epochs_since_finalization},
        {"deposit_chain_id", &Spec::deposit_chain_id},
        {"deposit_network_id", &Spec::deposit_network_id},
        {"max_payload_size", &Spec::max_payload_size},
        {"max_request_blocks", &Spec::max_request_blocks},
        {"epochs_per_subnet_subscription", &Spec::epochs_per_subnet_subscription},
        {"attestation_propagation_slot_range", &Spec::attestation_propagation_slot_range},
        {"maximum_gossip_clock_disparity", &Spec::maximum_gossip_clock_disparity},
        {"subnets_per_node", &Spec::subnets_per_node},
        {"attestation_subnet_count", &Spec::attestation_subnet_count},
        {"attestation_subnet_extra_bits", &Spec::attestation_subnet_extra_bits},
        {"max_request_blocks_deneb", &Spec::max_request_blocks_deneb},
        {"min_epochs_for_blob_sidecars_requests", &Spec::min_epochs_for_blob_sidecars_requests},
        {"blob_sidecar_subnet_count", &Spec::blob_sidecar_subnet_count},
        {"max_blobs_per_block", &Spec::max_blobs_per_block},
        {"blob_sidecar_subnet_count_electra", &Spec::blob_sidecar_subnet_count_electra},
        {"max_blobs_per_block_electra", &Spec::max_blobs_per_block_electra},
        {"number_of_custody_groups", &Spec::number_of_custody_groups},
        {"data_column_sidecar_subnet_count", &Spec::data_column_sidecar_subnet_count},
        {"samples_per_slot", &Spec::samples_per_slot},
        {"custody_requirement", &Spec::custody_requirement},
        {"validator_custody_requirement", &Spec::validator_custody_requirement},
        {"balance_per_additional_custody_group", &Spec::balance_per_additional_custody_group},
        {"min_epochs_for_data_column_sidecars_requests",
         &Spec::min_epochs_for_data_column_sidecars_requests},
        {"max_request_payloads", &Spec::max_request_payloads},
        {"min_transaction_gas", &Spec::min_transaction_gas},
    };
    bool set(std::string_view name, u64 value) {
        for (auto [key, member] : numeric_settings)
            if (name == key) {
                this->*member = value;
                return true;
            }
        return false;
    }
};
} // namespace cl
