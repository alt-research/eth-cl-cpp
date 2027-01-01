// SPDX-License-Identifier: GPL-3.0-only
// Adapted from eth-cl-rattle. See NOTICE.
#pragma once
#include "spec.hpp"
namespace cl {
enum class Shape {
    VrfProofLength,
    PqSignatures,
    AttestingSetIndices,
    AttestingSets,
    AggregationBits,
    AttestingIndices,
    CommitteeBits,
    ProposerSlashings,
    AttesterSlashings,
    Attestations,
    Deposits,
    DepositProof,
    VoluntaryExits,
    SyncCommitteeSize,
    BlsToExecutionChanges,
    BlobCommitments,
    VersionedHashes,
    PayloadAttestations,
    PtcSize,
    PtcIndices,
    ExtraData,
    Transaction,
    Transactions,
    Withdrawals,
    BlockAccessList,
    DepositRequests,
    WithdrawalRequests,
    ConsolidationRequests,
    BuilderDepositRequests,
    ValidatorDepositRequests,
    PqBuilderDepositRequests,
    BuilderExitRequests,
    ValidatorPqRequests,
    BuilderPqRequests,
    HistoricalRootCount,
    HistoricalRoots,
    Eth1DataVotes,
    Registry,
    RandaoMixes,
    Slashings,
    PendingAttestations,
    JustificationBits,
    PendingDeposits,
    PendingPartialWithdrawals,
    PendingConsolidations,
    ProposerLookahead,
    Unlimited,
    PayloadAvailability,
    BuilderPayments,
    PtcWindow,
    SyncSubcommittee,
    Blob,
    Cell,
    Column,
    BlobInclusionProof,
    BlobsInclusionProof,
    Columns,
    One,
    CurrentSyncCommitteeBranch,
    NextSyncCommitteeBranch,
    FinalityBranch,
    ExecutionBranch,
    BuilderAuthData,
    BuilderProofs,
    InactivityScores
};
struct Bounds {
    u64 limit;
    bool fixed = false, progressive = false;
    void check(u64 n) const { ensure(fixed ? n == limit : n <= limit, "wrong SSZ sequence length"); }
};
inline Bounds bounds(Shape shape, const Spec &s) {
    using enum Shape;
    const bool g = s.has(Fork::Gloas), e = s.has(Fork::Electra);
    auto vec = [](u64 n) { return Bounds{n, true}; };
    auto list = [g](u64 n) { return Bounds{n, false, g}; };
    auto open = [g, list](u64 n) { return list(g ? UINT64_MAX : n); };
    switch (shape) {
    case VrfProofLength:
        return vec(33);
    case AttestingSetIndices:
        return {s.attesting_set_limit, false, true};
    case AttestingSets:
        return vec(s.attesting_set_epochs);
    case PqSignatures:
    case AggregationBits:
    case AttestingIndices:
        return list(s.max_validators_per_committee * (e ? s.max_committees_per_slot : 1));
    case CommitteeBits:
        return vec(e ? s.max_committees_per_slot : 0);
    case ProposerSlashings:
        return list(s.max_proposer_slashings);
    case AttesterSlashings:
        return list(s.has(Fork::Izar) ? s.max_attester_slashings_izar
                    : e               ? s.max_attester_slashings_electra
                                      : s.max_attester_slashings);
    case Attestations:
        return list(s.has(Fork::Izar) ? s.max_attestations_izar
                    : e               ? s.max_attestations_electra
                                      : s.max_attestations);
    case Deposits:
        return list(g ? 0 : s.max_deposits);
    case DepositProof:
        return vec(33);
    case VoluntaryExits:
        return list(s.max_voluntary_exits);
    case SyncCommitteeSize:
        return vec(s.sync_committee_size);
    case BlsToExecutionChanges:
        return list(s.max_bls_to_execution_changes);
    case BlobCommitments:
    case Column:
        return list(s.max_blob_commitments_per_block);
    case VersionedHashes:
        return {s.max_blob_commitments_per_block};
    case PayloadAttestations:
        return list(s.max_payload_attestations);
    case PtcSize:
        return vec(s.ptc_seats());
    case PtcIndices:
        return {s.ptc_seats()};
    case ExtraData:
        return {s.max_extra_data_bytes};
    case Transaction:
        return open(s.max_bytes_per_transaction);
    case Transactions:
        return list(s.max_transactions_per_payload);
    case Withdrawals:
        return list(s.max_withdrawals_per_payload);
    case Unlimited:
    case BlockAccessList:
        return {UINT64_MAX, false, true};
    case DepositRequests:
        return open(s.max_deposit_requests_per_payload);
    case WithdrawalRequests:
        return list(s.max_withdrawal_requests_per_payload);
    case ConsolidationRequests:
        return list(s.max_consolidation_requests_per_payload);
    case BuilderDepositRequests:
        if (s.has(Fork::Izar) && s.orb_devnet_2)
            return {s.max_legacy_builder_deposit_requests_per_payload, false, true};
        return {s.max_builder_deposit_requests_per_payload, false, true};
    case ValidatorDepositRequests:
        return {s.max_validator_deposit_requests_per_payload, false, true};
    case PqBuilderDepositRequests:
        return {s.max_builder_deposit_requests_per_payload, false, true};
    case BuilderExitRequests:
        return {s.max_builder_exit_requests_per_payload, false, true};
    case ValidatorPqRequests:
        return {s.max_validator_pq_registration_requests_per_payload, false, true};
    case BuilderPqRequests:
        return {s.max_builder_pq_registration_requests_per_payload, false, true};
    case HistoricalRootCount:
        return vec(s.slots_per_historical_root);
    case HistoricalRoots:
        return {s.historical_roots_limit};
    case Eth1DataVotes:
        return {s.epochs_per_eth1_voting_period * s.slots_per_epoch};
    case InactivityScores:
    case Registry:
        return open(s.validator_registry_limit);
    case RandaoMixes:
        return vec(s.epochs_per_historical_vector);
    case Slashings:
        return vec(s.epochs_per_slashings_vector);
    case PendingAttestations:
        return {s.max_attestations * s.slots_per_epoch};
    case JustificationBits:
        return vec(4);
    case PendingDeposits:
        return open(s.pending_deposits_limit);
    case PendingPartialWithdrawals:
        return open(s.pending_partial_withdrawals_limit);
    case PendingConsolidations:
        return open(s.pending_consolidations_limit);
    case ProposerLookahead:
        return vec((s.min_seed_lookahead + 1) * s.slots_per_epoch);
    case PayloadAvailability:
        return vec(s.slots_per_historical_root);
    case BuilderPayments:
        return vec(s.slots_per_epoch * 2);
    case PtcWindow:
        return vec((s.min_seed_lookahead + 2) * s.slots_per_epoch);
    case SyncSubcommittee:
        return vec(s.sync_committee_size / 4);
    case Blob:
        return vec(s.field_elements_per_blob * 32);
    case Cell:
        return vec(s.field_elements_per_cell * 32);
    case BlobInclusionProof:
        return vec(s.kzg_commitment_inclusion_proof_depth);
    case BlobsInclusionProof:
        return vec(s.kzg_commitments_inclusion_proof_depth);
    case Columns:
        return {s.number_of_columns};
    case One:
        return {1};
    case CurrentSyncCommitteeBranch:
    case NextSyncCommitteeBranch:
        return vec(g ? 11 : e ? 6 : 5);
    case FinalityBranch:
        return vec(g ? 9 : e ? 7 : 6);
    case BuilderAuthData:
        return {4096};
    case BuilderProofs:
        if (s.has(Fork::Fulu)) {
            ensure(s.field_elements_per_ext_blob &&
                       s.max_blob_commitments_per_block <= UINT64_MAX / s.field_elements_per_ext_blob,
                   "invalid proof bound");
            return {s.max_blob_commitments_per_block * s.field_elements_per_ext_blob};
        }
        return {s.max_blob_commitments_per_block};
    case ExecutionBranch:
        return vec(g ? 11 : 4);
    }
    throw Invalid("unknown shape");
}
} // namespace cl
