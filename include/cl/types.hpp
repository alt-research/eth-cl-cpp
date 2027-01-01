// SPDX-License-Identifier: GPL-3.0-only
// Adapted from eth-cl-rattle. See NOTICE.
#pragma once
#include "ssz.hpp"
#include <memory>
namespace cl {
using PqPubkey = Bytes<40>;
using PqSignature = Bytes<2264>;
template <> struct Codec<PqSignature> : Plain<PqSignature> {
    static Root root(const Spec &, const PqSignature &);
};
using VrfProof = Seq<Bytes<40>, Shape::VrfProofLength>;
struct IzarValidator {
    u8 version{};
    PqPubkey pq_pubkey{}, vrf_root{};
    Address execution_address{};
    u64 max_effective_balance{};
    bool operator==(const IzarValidator &) const = default;
};
struct IzarFields {
    // A pre-Izar state can have millions of validators. Allocate the
    // replacement fields only for an Izar state, and share immutable copies.
    std::shared_ptr<const IzarValidator> data;
    const IzarValidator &get() const {
        static const IzarValidator empty{};
        return data ? *data : empty;
    }
    bool operator==(const IzarFields &rhs) const { return get() == rhs.get(); }
};

struct ForkRecord {
    Bytes<4> previous_version{};
    Bytes<4> current_version{};
    u64 epoch{};
    bool operator==(const ForkRecord &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.previous_version, "previous_version");
        v(x.current_version, "current_version");
        v(x.epoch, "epoch");
    }
};
struct ForkData {
    Bytes<4> current_version{};
    Root genesis_validators_root{};
    bool operator==(const ForkData &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.current_version, "current_version");
        v(x.genesis_validators_root, "genesis_validators_root");
    }
};
struct SigningData {
    Root object_root{};
    Root domain{};
    bool operator==(const SigningData &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.object_root, "object_root");
        v(x.domain, "domain");
    }
};
struct Checkpoint {
    u64 epoch{};
    Root root{};
    bool operator==(const Checkpoint &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.epoch, "epoch");
        v(x.root, "root");
    }
};
struct Validator {
    Pubkey pubkey{};
    Root withdrawal_credentials{};
    u64 effective_balance{};
    bool slashed{};
    u64 activation_eligibility_epoch{};
    u64 activation_epoch{};
    u64 exit_epoch{};
    u64 withdrawable_epoch{};
    IzarFields izar{};
    const IzarValidator &pq() const { return izar.get(); }
    bool operator==(const Validator &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        if (s.has(Fork::Izar)) {
            IzarValidator fields = x.pq();
            v(fields.version, "version");
            v(fields.pq_pubkey, "pq_pubkey");
            v(fields.vrf_root, "vrf_root");
            v(fields.execution_address, "execution_address");
            v(fields.max_effective_balance, "max_effective_balance");
            if constexpr (!std::is_const_v<Self>)
                x.izar.data = std::make_shared<IzarValidator>(fields);
        } else {
            v(x.pubkey, "pubkey");
            v(x.withdrawal_credentials, "withdrawal_credentials");
        }
        v(x.effective_balance, "effective_balance");
        v(x.slashed, "slashed");
        v(x.activation_eligibility_epoch, "activation_eligibility_epoch");
        v(x.activation_epoch, "activation_epoch");
        v(x.exit_epoch, "exit_epoch");
        v(x.withdrawable_epoch, "withdrawable_epoch");
    }
};
struct AttestationData {
    u64 slot{};
    u64 index{};
    Root beacon_block_root{};
    Checkpoint source{};
    Checkpoint target{};
    bool operator==(const AttestationData &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.slot, "slot");
        v(x.index, "index");
        v(x.beacon_block_root, "beacon_block_root");
        v(x.source, "source");
        v(x.target, "target");
    }
};
struct IndexedAttestation {
    Seq<u64, Shape::AttestingIndices> attesting_indices{};
    AttestationData data{};
    Signature signature{};
    Seq<PqSignature, Shape::PqSignatures> pq_signatures{};
    bool operator==(const IndexedAttestation &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.attesting_indices, "attesting_indices");
        v(x.data, "data");
        if (s.has(Fork::Izar))
            v(x.pq_signatures, "pq_signatures");
        else
            v(x.signature, "signature");
    }
};
struct PendingAttestation {
    Bits<Shape::AggregationBits> aggregation_bits{};
    AttestationData data{};
    u64 inclusion_delay{};
    u64 proposer_index{};
    bool operator==(const PendingAttestation &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.aggregation_bits, "aggregation_bits");
        v(x.data, "data");
        v(x.inclusion_delay, "inclusion_delay");
        v(x.proposer_index, "proposer_index");
    }
};
struct Attestation {
    Bits<Shape::AggregationBits> aggregation_bits{};
    AttestationData data{};
    Signature signature{};
    Bits<Shape::CommitteeBits> committee_bits{};
    Seq<PqSignature, Shape::PqSignatures> pq_signatures{};
    bool operator==(const Attestation &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.aggregation_bits, "aggregation_bits");
        v(x.data, "data");
        if (s.has(Fork::Izar))
            v(x.pq_signatures, "pq_signatures");
        else
            v(x.signature, "signature");
        if (s.has(Fork::Electra)) {
            v(x.committee_bits, "committee_bits");
        }
    }
};
struct Eth1Data {
    Root deposit_root{};
    u64 deposit_count{};
    Root block_hash{};
    bool operator==(const Eth1Data &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.deposit_root, "deposit_root");
        v(x.deposit_count, "deposit_count");
        v(x.block_hash, "block_hash");
    }
};
struct HistoricalBatch {
    Seq<Root, Shape::HistoricalRootCount> block_roots{};
    Seq<Root, Shape::HistoricalRootCount> state_roots{};
    bool operator==(const HistoricalBatch &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.block_roots, "block_roots");
        v(x.state_roots, "state_roots");
    }
};
struct HistoricalSummary {
    Root block_summary_root{};
    Root state_summary_root{};
    bool operator==(const HistoricalSummary &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.block_summary_root, "block_summary_root");
        v(x.state_summary_root, "state_summary_root");
    }
};
struct DepositMessage {
    Pubkey pubkey{};
    Root withdrawal_credentials{};
    u64 amount{};
    bool operator==(const DepositMessage &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.withdrawal_credentials, "withdrawal_credentials");
        v(x.amount, "amount");
    }
};
struct DepositData {
    Pubkey pubkey{};
    Root withdrawal_credentials{};
    u64 amount{};
    Signature signature{};
    bool operator==(const DepositData &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.withdrawal_credentials, "withdrawal_credentials");
        v(x.amount, "amount");
        v(x.signature, "signature");
    }
};
struct Deposit {
    Seq<Root, Shape::DepositProof> proof{};
    DepositData data{};
    bool operator==(const Deposit &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.proof, "proof");
        v(x.data, "data");
    }
};
struct BeaconBlockHeader {
    u64 slot{};
    u64 proposer_index{};
    Root parent_root{};
    Root state_root{};
    Root body_root{};
    bool operator==(const BeaconBlockHeader &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.slot, "slot");
        v(x.proposer_index, "proposer_index");
        v(x.parent_root, "parent_root");
        v(x.state_root, "state_root");
        v(x.body_root, "body_root");
    }
};
struct SignedBeaconBlockHeader {
    BeaconBlockHeader message{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const SignedBeaconBlockHeader &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct ProposerSlashing {
    SignedBeaconBlockHeader signed_header_1{};
    SignedBeaconBlockHeader signed_header_2{};
    bool operator==(const ProposerSlashing &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.signed_header_1, "signed_header_1");
        v(x.signed_header_2, "signed_header_2");
    }
};
struct AttesterSlashing {
    IndexedAttestation attestation_1{};
    IndexedAttestation attestation_2{};
    bool operator==(const AttesterSlashing &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.attestation_1, "attestation_1");
        v(x.attestation_2, "attestation_2");
    }
};
struct VoluntaryExit {
    u64 epoch{};
    u64 validator_index{};
    bool operator==(const VoluntaryExit &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.epoch, "epoch");
        v(x.validator_index, "validator_index");
    }
};
struct SignedVoluntaryExit {
    VoluntaryExit message{};
    Signature signature{};
    bool operator==(const SignedVoluntaryExit &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        v(x.signature, "signature");
    }
};
struct SyncAggregate {
    Bits<Shape::SyncCommitteeSize> sync_committee_bits{};
    Signature sync_committee_signature{};
    bool operator==(const SyncAggregate &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.sync_committee_bits, "sync_committee_bits");
        v(x.sync_committee_signature, "sync_committee_signature");
    }
};
struct SyncCommittee {
    Seq<Pubkey, Shape::SyncCommitteeSize> pubkeys{};
    Pubkey aggregate_pubkey{};
    bool operator==(const SyncCommittee &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.pubkeys, "pubkeys");
        v(x.aggregate_pubkey, "aggregate_pubkey");
    }
};
struct Withdrawal {
    u64 index{};
    u64 validator_index{};
    Address address{};
    u64 amount{};
    bool operator==(const Withdrawal &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.index, "index");
        v(x.validator_index, "validator_index");
        v(x.address, "address");
        v(x.amount, "amount");
    }
};
struct BlsToExecutionChange {
    u64 validator_index{};
    Pubkey from_bls_pubkey{};
    Address to_execution_address{};
    bool operator==(const BlsToExecutionChange &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.validator_index, "validator_index");
        v(x.from_bls_pubkey, "from_bls_pubkey");
        v(x.to_execution_address, "to_execution_address");
    }
};
struct SignedBlsToExecutionChange {
    BlsToExecutionChange message{};
    Signature signature{};
    bool operator==(const SignedBlsToExecutionChange &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        v(x.signature, "signature");
    }
};
using Transaction = Seq<u8, Shape::Transaction>;
struct ExecutionPayload {
    Root parent_hash{};
    Address fee_recipient{};
    Root state_root{};
    Root receipts_root{};
    Bytes<256> logs_bloom{};
    Root prev_randao{};
    u64 block_number{};
    u64 gas_limit{};
    u64 gas_used{};
    u64 timestamp{};
    Seq<u8, Shape::ExtraData> extra_data{};
    Bytes<32> base_fee_per_gas{};
    Root block_hash{};
    Seq<Transaction, Shape::Transactions> transactions{};
    Seq<Withdrawal, Shape::Withdrawals> withdrawals{};
    u64 blob_gas_used{};
    u64 excess_blob_gas{};
    Seq<u8, Shape::BlockAccessList> block_access_list{};
    u64 slot_number{};
    bool operator==(const ExecutionPayload &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.parent_hash, "parent_hash");
        v(x.fee_recipient, "fee_recipient");
        v(x.state_root, "state_root");
        v(x.receipts_root, "receipts_root");
        v(x.logs_bloom, "logs_bloom");
        v(x.prev_randao, "prev_randao");
        v(x.block_number, "block_number");
        v(x.gas_limit, "gas_limit");
        v(x.gas_used, "gas_used");
        v(x.timestamp, "timestamp");
        v(x.extra_data, "extra_data");
        v(x.base_fee_per_gas, "base_fee_per_gas");
        v(x.block_hash, "block_hash");
        v(x.transactions, "transactions");
        if (s.has(Fork::Capella)) {
            v(x.withdrawals, "withdrawals");
        }
        if (s.has(Fork::Deneb)) {
            v(x.blob_gas_used, "blob_gas_used");
        }
        if (s.has(Fork::Deneb)) {
            v(x.excess_blob_gas, "excess_blob_gas");
        }
        if (s.has(Fork::Gloas)) {
            v(x.block_access_list, "block_access_list");
        }
        if (s.has(Fork::Gloas)) {
            v(x.slot_number, "slot_number");
        }
    }
};
struct ExecutionPayloadHeader {
    Root parent_hash{};
    Address fee_recipient{};
    Root state_root{};
    Root receipts_root{};
    Bytes<256> logs_bloom{};
    Root prev_randao{};
    u64 block_number{};
    u64 gas_limit{};
    u64 gas_used{};
    u64 timestamp{};
    Seq<u8, Shape::ExtraData> extra_data{};
    Bytes<32> base_fee_per_gas{};
    Root block_hash{};
    Root transactions_root{};
    Root withdrawals_root{};
    u64 blob_gas_used{};
    u64 excess_blob_gas{};
    bool operator==(const ExecutionPayloadHeader &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.parent_hash, "parent_hash");
        v(x.fee_recipient, "fee_recipient");
        v(x.state_root, "state_root");
        v(x.receipts_root, "receipts_root");
        v(x.logs_bloom, "logs_bloom");
        v(x.prev_randao, "prev_randao");
        v(x.block_number, "block_number");
        v(x.gas_limit, "gas_limit");
        v(x.gas_used, "gas_used");
        v(x.timestamp, "timestamp");
        v(x.extra_data, "extra_data");
        v(x.base_fee_per_gas, "base_fee_per_gas");
        v(x.block_hash, "block_hash");
        v(x.transactions_root, "transactions_root");
        if (s.has(Fork::Capella)) {
            v(x.withdrawals_root, "withdrawals_root");
        }
        if (s.has(Fork::Deneb)) {
            v(x.blob_gas_used, "blob_gas_used");
        }
        if (s.has(Fork::Deneb)) {
            v(x.excess_blob_gas, "excess_blob_gas");
        }
    }
};
struct DepositRequest {
    Pubkey pubkey{};
    Root withdrawal_credentials{};
    u64 amount{};
    Signature signature{};
    u64 index{};
    bool operator==(const DepositRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.withdrawal_credentials, "withdrawal_credentials");
        v(x.amount, "amount");
        v(x.signature, "signature");
        v(x.index, "index");
    }
};
struct WithdrawalRequest {
    Address source_address{};
    Pubkey validator_pubkey{};
    u64 amount{};
    bool operator==(const WithdrawalRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.source_address, "source_address");
        v(x.validator_pubkey, "validator_pubkey");
        v(x.amount, "amount");
    }
};
struct ConsolidationRequest {
    Address source_address{};
    Pubkey source_pubkey{};
    Pubkey target_pubkey{};
    bool operator==(const ConsolidationRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.source_address, "source_address");
        v(x.source_pubkey, "source_pubkey");
        v(x.target_pubkey, "target_pubkey");
    }
};
struct BuilderDepositRequest {
    Pubkey pubkey{};
    Root withdrawal_credentials{};
    u64 amount{};
    Signature signature{};
    bool operator==(const BuilderDepositRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.withdrawal_credentials, "withdrawal_credentials");
        v(x.amount, "amount");
        v(x.signature, "signature");
    }
};
struct BuilderExitRequest {
    Address source_address{};
    Pubkey pubkey{};
    bool operator==(const BuilderExitRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.source_address, "source_address");
        v(x.pubkey, "pubkey");
    }
};
// Hegota devnet 0 used the beta.6 registration schema. Its shorter
// fields are zero-extended internally and serialized at the original size.
template <usize N> struct RegistrationData : Bytes<N> {};
template <usize N> struct Codec<RegistrationData<N>> {
    using T = RegistrationData<N>;
    static void init(const Spec &, T &) {}
    static usize fixed(const Spec &s) { return s.hegota_devnet_0 ? N * 9 / 10 : N; }
    static void read(const Spec &s, View b, T &value) {
        ensure(b.size() == fixed(s), "wrong registration data length");
        value.fill(0);
        std::copy(b.begin(), b.end(), value.begin());
    }
    static void write(const Spec &s, Buffer &b, const T &value) {
        append(b, View(value).first(fixed(s)));
    }
    static Root root(const Spec &s, const T &value) {
        return bytes_root(View(value).first(fixed(s)), fixed(s));
    }
};
struct ValidatorPqRegistrationRequest {
    Address source_address{};
    Pubkey validator_pubkey{};
    RegistrationData<80> pq_data{};
    u16 sweep_threshold{};
    bool operator==(const ValidatorPqRegistrationRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.source_address, "source_address");
        v(x.validator_pubkey, "validator_pubkey");
        v(x.pq_data, "pq_data");
        if (!s.hegota_devnet_0)
            v(x.sweep_threshold, "sweep_threshold");
    }
};
struct BuilderPqRegistrationRequest {
    Address source_address{};
    Pubkey builder_pubkey{};
    RegistrationData<40> pq_data{};
    bool operator==(const BuilderPqRegistrationRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.source_address, "source_address");
        v(x.builder_pubkey, "builder_pubkey");
        v(x.pq_data, "pq_data");
    }
};
// EIP-8394 adds two new request types after the existing seven. Type 3
// keeps its signed BLS layout even after it becomes a legacy deposit.
struct ValidatorDepositRequest {
    PqPubkey pubkey{}, vrf_root{};
    Address execution_address{};
    u64 max_effective_balance{}, amount{};
    bool operator==(const ValidatorDepositRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit(const Spec &, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.vrf_root, "vrf_root");
        v(x.execution_address, "execution_address");
        v(x.max_effective_balance, "max_effective_balance");
        v(x.amount, "amount");
    }
};
struct PqBuilderDepositRequest {
    PqPubkey pubkey{};
    Address execution_address{};
    u64 amount{};
    bool operator==(const PqBuilderDepositRequest &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit(const Spec &, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.execution_address, "execution_address");
        v(x.amount, "amount");
    }
};
struct ExecutionRequests {
    Seq<DepositRequest, Shape::DepositRequests> deposits{};
    Seq<WithdrawalRequest, Shape::WithdrawalRequests> withdrawals{};
    Seq<ConsolidationRequest, Shape::ConsolidationRequests> consolidations{};
    Seq<BuilderDepositRequest, Shape::BuilderDepositRequests> builder_deposits{};
    Seq<BuilderExitRequest, Shape::BuilderExitRequests> builder_exits{};
    Seq<ValidatorPqRegistrationRequest, Shape::ValidatorPqRequests> validator_pq_registrations{};
    Seq<BuilderPqRegistrationRequest, Shape::BuilderPqRequests> builder_pq_registrations{};
    Seq<ValidatorDepositRequest, Shape::ValidatorDepositRequests> validator_deposits{};
    Seq<PqBuilderDepositRequest, Shape::PqBuilderDepositRequests> pq_builder_deposits{};
    bool operator==(const ExecutionRequests &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        const bool orb2 = s.has(Fork::Izar) && s.orb_devnet_2;
        v(x.deposits, "deposits");
        v(x.withdrawals, "withdrawals");
        v(x.consolidations, "consolidations");
        if (s.has(Fork::Gloas)) {
            v(x.builder_deposits, orb2 ? "legacy_builder_deposits" : "builder_deposits");
        }
        if (s.has(Fork::Gloas)) {
            v(x.builder_exits, "builder_exits");
        }
        if (s.has(Fork::Heze)) {
            v(x.validator_pq_registrations, "validator_pq_registrations");
        }
        if (s.has(Fork::Heze)) {
            v(x.builder_pq_registrations, "builder_pq_registrations");
        }
        if (orb2) {
            v(x.validator_deposits, "validator_deposits");
            v(x.pq_builder_deposits, "builder_deposits");
        }
    }
};
struct NewPayloadRequest {
    ExecutionPayload execution_payload{};
    Seq<Root, Shape::VersionedHashes> versioned_hashes{};
    Root parent_beacon_block_root{};
    ExecutionRequests execution_requests{};
    bool operator==(const NewPayloadRequest &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.execution_payload, "execution_payload");
        if (s.has(Fork::Deneb)) {
            v(x.versioned_hashes, "versioned_hashes");
        }
        if (s.has(Fork::Deneb)) {
            v(x.parent_beacon_block_root, "parent_beacon_block_root");
        }
        if (s.has(Fork::Electra)) {
            v(x.execution_requests, "execution_requests");
        }
    }
};
struct ExecutionPayloadBid {
    Root parent_block_hash{};
    Root parent_block_root{};
    Root block_hash{};
    Root prev_randao{};
    Address fee_recipient{};
    u64 gas_limit{};
    u64 builder_index{};
    u64 slot{};
    u64 value{};
    u64 execution_payment{};
    Seq<Pubkey, Shape::BlobCommitments> blob_kzg_commitments{};
    Root execution_requests_root{};
    bool operator==(const ExecutionPayloadBid &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.parent_block_hash, "parent_block_hash");
        v(x.parent_block_root, "parent_block_root");
        v(x.block_hash, "block_hash");
        v(x.prev_randao, "prev_randao");
        v(x.fee_recipient, "fee_recipient");
        v(x.gas_limit, "gas_limit");
        v(x.builder_index, "builder_index");
        v(x.slot, "slot");
        v(x.value, "value");
        v(x.execution_payment, "execution_payment");
        v(x.blob_kzg_commitments, "blob_kzg_commitments");
        v(x.execution_requests_root, "execution_requests_root");
    }
};
struct SignedExecutionPayloadBid {
    ExecutionPayloadBid message{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const SignedExecutionPayloadBid &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct ExecutionPayloadEnvelope {
    ExecutionPayload payload{};
    ExecutionRequests execution_requests{};
    u64 builder_index{};
    Root beacon_block_root{};
    Root parent_beacon_block_root{};
    bool operator==(const ExecutionPayloadEnvelope &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.payload, "payload");
        v(x.execution_requests, "execution_requests");
        v(x.builder_index, "builder_index");
        v(x.beacon_block_root, "beacon_block_root");
        v(x.parent_beacon_block_root, "parent_beacon_block_root");
    }
};
struct SignedExecutionPayloadEnvelope {
    ExecutionPayloadEnvelope message{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const SignedExecutionPayloadEnvelope &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct PayloadAttestationData {
    Root beacon_block_root{};
    u64 slot{};
    bool payload_present{};
    bool blob_data_available{};
    bool operator==(const PayloadAttestationData &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.beacon_block_root, "beacon_block_root");
        v(x.slot, "slot");
        v(x.payload_present, "payload_present");
        v(x.blob_data_available, "blob_data_available");
    }
};
struct PayloadAttestation {
    Bits<Shape::PtcSize> aggregation_bits{};
    PayloadAttestationData data{};
    Signature signature{};
    bool operator==(const PayloadAttestation &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.aggregation_bits, "aggregation_bits");
        v(x.data, "data");
        v(x.signature, "signature");
    }
};
struct IndexedPayloadAttestation {
    Seq<u64, Shape::PtcIndices> attesting_indices{};
    PayloadAttestationData data{};
    Signature signature{};
    bool operator==(const IndexedPayloadAttestation &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.attesting_indices, "attesting_indices");
        v(x.data, "data");
        v(x.signature, "signature");
    }
};
struct BeaconBlockBody {
    Signature randao_reveal{};
    Eth1Data eth1_data{};
    Root graffiti{};
    Seq<ProposerSlashing, Shape::ProposerSlashings> proposer_slashings{};
    Seq<AttesterSlashing, Shape::AttesterSlashings> attester_slashings{};
    Seq<Attestation, Shape::Attestations> attestations{};
    Seq<Deposit, Shape::Deposits> deposits{};
    Seq<SignedVoluntaryExit, Shape::VoluntaryExits> voluntary_exits{};
    SyncAggregate sync_aggregate{};
    ExecutionPayload execution_payload{};
    Seq<SignedBlsToExecutionChange, Shape::BlsToExecutionChanges> bls_to_execution_changes{};
    Seq<Pubkey, Shape::BlobCommitments> blob_kzg_commitments{};
    ExecutionRequests execution_requests{};
    SignedExecutionPayloadBid signed_execution_payload_bid{};
    Seq<PayloadAttestation, Shape::PayloadAttestations> payload_attestations{};
    ExecutionRequests parent_execution_requests{};
    VrfProof vrf_reveal{};
    bool operator==(const BeaconBlockBody &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        if (s.has(Fork::Izar))
            v(x.vrf_reveal, "vrf_reveal");
        else
            v(x.randao_reveal, "randao_reveal");
        if (!s.has(Fork::Heze)) {
            v(x.eth1_data, "eth1_data");
        } else
            v.gap();
        v(x.graffiti, "graffiti");
        v(x.proposer_slashings, "proposer_slashings");
        v(x.attester_slashings, "attester_slashings");
        v(x.attestations, "attestations");
        if (!s.has(Fork::Heze)) {
            v(x.deposits, "deposits");
        } else
            v.gap();
        if (s.has(Fork::Izar))
            v.gap();
        else
            v(x.voluntary_exits, "voluntary_exits");
        if (s.has(Fork::Altair)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.sync_aggregate, "sync_aggregate");
        }
        if (s.has(Fork::Bellatrix)) {
            if (!s.has(Fork::Gloas)) {
                v(x.execution_payload, "execution_payload");
            }
        }
        if (s.has(Fork::Capella)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.bls_to_execution_changes, "bls_to_execution_changes");
        }
        if (s.has(Fork::Deneb)) {
            if (!s.has(Fork::Gloas)) {
                v(x.blob_kzg_commitments, "blob_kzg_commitments");
            }
        }
        if (s.has(Fork::Electra)) {
            if (!s.has(Fork::Gloas)) {
                v(x.execution_requests, "execution_requests");
            }
        }
        if (s.has(Fork::Gloas)) {
            v(x.signed_execution_payload_bid, "signed_execution_payload_bid");
        }
        if (s.has(Fork::Gloas)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.payload_attestations, "payload_attestations");
        }
        if (s.has(Fork::Gloas)) {
            v(x.parent_execution_requests, "parent_execution_requests");
        }
    }
};
struct BeaconBlock {
    u64 slot{};
    u64 proposer_index{};
    Root parent_root{};
    Root state_root{};
    BeaconBlockBody body{};
    bool operator==(const BeaconBlock &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.slot, "slot");
        v(x.proposer_index, "proposer_index");
        v(x.parent_root, "parent_root");
        v(x.state_root, "state_root");
        v(x.body, "body");
    }
};
struct SignedBeaconBlock {
    BeaconBlock message{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const SignedBeaconBlock &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct PendingDeposit {
    Pubkey pubkey{};
    Root withdrawal_credentials{};
    u64 amount{};
    Signature signature{};
    u64 slot{};
    bool operator==(const PendingDeposit &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.withdrawal_credentials, "withdrawal_credentials");
        v(x.amount, "amount");
        v(x.signature, "signature");
        v(x.slot, "slot");
    }
};
struct PendingValidatorDeposit {
    PqPubkey pubkey{}, vrf_root{};
    Address execution_address{};
    u64 max_effective_balance{}, amount{}, slot{};
    bool operator==(const PendingValidatorDeposit &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit(const Spec &, Self &x, Visitor &v) {
        v(x.pubkey, "pubkey");
        v(x.vrf_root, "vrf_root");
        v(x.execution_address, "execution_address");
        v(x.max_effective_balance, "max_effective_balance");
        v(x.amount, "amount");
        v(x.slot, "slot");
    }
};
struct PendingPartialWithdrawal {
    u64 validator_index{};
    u64 amount{};
    u64 withdrawable_epoch{};
    bool operator==(const PendingPartialWithdrawal &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.validator_index, "validator_index");
        v(x.amount, "amount");
        v(x.withdrawable_epoch, "withdrawable_epoch");
    }
};
struct PendingConsolidation {
    u64 source_index{};
    u64 target_index{};
    bool operator==(const PendingConsolidation &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.source_index, "source_index");
        v(x.target_index, "target_index");
    }
};
struct Builder {
    Pubkey pubkey{};
    u8 version{};
    Address execution_address{};
    u64 balance{};
    u64 deposit_epoch{};
    u64 withdrawable_epoch{};
    PqPubkey pq_pubkey{};
    bool operator==(const Builder &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        if (s.has(Fork::Izar))
            v(x.pq_pubkey, "pq_pubkey");
        else
            v(x.pubkey, "pubkey");
        v(x.version, "version");
        v(x.execution_address, "execution_address");
        v(x.balance, "balance");
        v(x.deposit_epoch, "deposit_epoch");
        v(x.withdrawable_epoch, "withdrawable_epoch");
    }
};
struct BuilderPendingWithdrawal {
    Address fee_recipient{};
    u64 amount{};
    u64 builder_index{};
    bool operator==(const BuilderPendingWithdrawal &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.fee_recipient, "fee_recipient");
        v(x.amount, "amount");
        v(x.builder_index, "builder_index");
    }
};
struct BuilderPendingPayment {
    u64 weight{};
    BuilderPendingWithdrawal withdrawal{};
    u64 proposer_index{};
    bool operator==(const BuilderPendingPayment &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.weight, "weight");
        v(x.withdrawal, "withdrawal");
        v(x.proposer_index, "proposer_index");
    }
};
struct ValidatorPqRegistration {
    u64 validator_index{};
    RegistrationData<80> pq_data{};
    u64 target_index{};
    u16 sweep_threshold{};
    u64 slot{};
    bool operator==(const ValidatorPqRegistration &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.validator_index, "validator_index");
        v(x.pq_data, "pq_data");
        if (s.hegota_devnet_0)
            return;
        v(x.target_index, "target_index");
        v(x.sweep_threshold, "sweep_threshold");
        v(x.slot, "slot");
    }
};
struct BuilderPqRegistration {
    Pubkey builder_pubkey{};
    RegistrationData<40> pq_data{};
    u64 slot{};
    bool operator==(const BuilderPqRegistration &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.builder_pubkey, "builder_pubkey");
        v(x.pq_data, "pq_data");
        if (!s.hegota_devnet_0)
            v(x.slot, "slot");
    }
};
using Validators = Tracked<Validator, Shape::Registry>;
using Ptc = Seq<u64, Shape::PtcSize>;
struct AttestingSet {
    u64 epoch{};
    Tracked<u64, Shape::AttestingSetIndices> core{}, orbit{};
    u64 orbit_candidate_count{};
    bool operator==(const AttestingSet &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor> static void visit(const Spec &, Self &x, Visitor &v) {
        v(x.epoch, "epoch");
        v(x.core, "core");
        v(x.orbit, "orbit");
        v(x.orbit_candidate_count, "orbit_candidate_count");
    }
};
struct BeaconState {
    u64 genesis_time{};
    Root genesis_validators_root{};
    u64 slot{};
    ForkRecord fork{};
    BeaconBlockHeader latest_block_header{};
    Tracked<Root, Shape::HistoricalRootCount> block_roots{};
    Tracked<Root, Shape::HistoricalRootCount> state_roots{};
    Tracked<Root, Shape::HistoricalRoots> historical_roots{};
    Eth1Data eth1_data{};
    Tracked<Eth1Data, Shape::Eth1DataVotes> eth1_data_votes{};
    u64 eth1_deposit_index{};
    Validators validators{};
    Tracked<u64, Shape::Registry> balances{};
    Tracked<Root, Shape::RandaoMixes> randao_mixes{};
    Tracked<u64, Shape::Slashings> slashings{};
    Tracked<PendingAttestation, Shape::PendingAttestations> previous_epoch_attestations{};
    Tracked<PendingAttestation, Shape::PendingAttestations> current_epoch_attestations{};
    Tracked<u8, Shape::Registry> previous_epoch_participation{};
    Tracked<u8, Shape::Registry> current_epoch_participation{};
    Bits<Shape::JustificationBits> justification_bits{};
    Checkpoint previous_justified_checkpoint{};
    Checkpoint current_justified_checkpoint{};
    Checkpoint finalized_checkpoint{};
    Tracked<u64, Shape::InactivityScores> inactivity_scores{};
    SyncCommittee current_sync_committee{};
    SyncCommittee next_sync_committee{};
    ExecutionPayloadHeader latest_execution_payload_header{};
    Root latest_block_hash{};
    u64 next_withdrawal_index{};
    u64 next_withdrawal_validator_index{};
    Tracked<HistoricalSummary, Shape::HistoricalRoots> historical_summaries{};
    u64 deposit_requests_start_index{};
    u64 deposit_balance_to_consume{};
    u64 exit_balance_to_consume{};
    u64 earliest_exit_epoch{};
    u64 consolidation_balance_to_consume{};
    u64 earliest_consolidation_epoch{};
    Tracked<PendingDeposit, Shape::PendingDeposits> pending_deposits{};
    Tracked<PendingPartialWithdrawal, Shape::PendingPartialWithdrawals> pending_partial_withdrawals{};
    Tracked<PendingConsolidation, Shape::PendingConsolidations> pending_consolidations{};
    Seq<u64, Shape::ProposerLookahead> proposer_lookahead{};
    Tracked<Builder, Shape::Unlimited> builders{};
    u64 next_withdrawal_builder_index{};
    Bits<Shape::PayloadAvailability> execution_payload_availability{};
    Tracked<BuilderPendingPayment, Shape::BuilderPayments> builder_pending_payments{};
    Tracked<BuilderPendingWithdrawal, Shape::Unlimited> builder_pending_withdrawals{};
    ExecutionPayloadBid latest_execution_payload_bid{};
    Seq<Withdrawal, Shape::Withdrawals> payload_expected_withdrawals{};
    Tracked<Ptc, Shape::PtcWindow> ptc_window{};
    Tracked<ValidatorPqRegistration, Shape::Unlimited> validator_pq_registrations{};
    Tracked<BuilderPqRegistration, Shape::Unlimited> builder_pq_registrations{};
    Seq<AttestingSet, Shape::AttestingSets> attesting_sets{};
    u64 core_entry_balance{};
    Tracked<PendingValidatorDeposit, Shape::Unlimited> pending_validator_deposits{};
    bool operator==(const BeaconState &) const = default;
    static constexpr bool progressive = true;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.genesis_time, "genesis_time");
        v(x.genesis_validators_root, "genesis_validators_root");
        v(x.slot, "slot");
        v(x.fork, "fork");
        v(x.latest_block_header, "latest_block_header");
        v(x.block_roots, "block_roots");
        v(x.state_roots, "state_roots");
        v(x.historical_roots, "historical_roots");
        if (!s.has(Fork::Heze)) {
            v(x.eth1_data, "eth1_data");
        } else
            v.gap();
        if (!s.has(Fork::Heze)) {
            v(x.eth1_data_votes, "eth1_data_votes");
        } else
            v.gap();
        if (!s.has(Fork::Heze)) {
            v(x.eth1_deposit_index, "eth1_deposit_index");
        } else
            v.gap();
        v(x.validators, "validators");
        v(x.balances, "balances");
        v(x.randao_mixes, "randao_mixes");
        v(x.slashings, "slashings");
        if (!s.has(Fork::Altair)) {
            v(x.previous_epoch_attestations, "previous_epoch_attestations");
        }
        if (!s.has(Fork::Altair)) {
            v(x.current_epoch_attestations, "current_epoch_attestations");
        }
        if (s.has(Fork::Altair)) {
            v(x.previous_epoch_participation, "previous_epoch_participation");
        }
        if (s.has(Fork::Altair)) {
            v(x.current_epoch_participation, "current_epoch_participation");
        }
        v(x.justification_bits, "justification_bits");
        v(x.previous_justified_checkpoint, "previous_justified_checkpoint");
        v(x.current_justified_checkpoint, "current_justified_checkpoint");
        v(x.finalized_checkpoint, "finalized_checkpoint");
        if (s.has(Fork::Altair)) {
            v(x.inactivity_scores, "inactivity_scores");
        }
        if (s.has(Fork::Altair)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.current_sync_committee, "current_sync_committee");
        }
        if (s.has(Fork::Altair)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.next_sync_committee, "next_sync_committee");
        }
        if (s.has(Fork::Bellatrix)) {
            if (!s.has(Fork::Gloas)) {
                v(x.latest_execution_payload_header, "latest_execution_payload_header");
            }
        }
        if (s.has(Fork::Gloas)) {
            v(x.latest_block_hash, "latest_block_hash");
        }
        if (s.has(Fork::Capella)) {
            v(x.next_withdrawal_index, "next_withdrawal_index");
        }
        if (s.has(Fork::Capella)) {
            v(x.next_withdrawal_validator_index, "next_withdrawal_validator_index");
        }
        if (s.has(Fork::Capella)) {
            v(x.historical_summaries, "historical_summaries");
        }
        if (s.has(Fork::Electra)) {
            if (!s.has(Fork::Heze)) {
                v(x.deposit_requests_start_index, "deposit_requests_start_index");
            } else
                v.gap();
        }
        if (s.has(Fork::Electra)) {
            v(x.deposit_balance_to_consume, "deposit_balance_to_consume");
        }
        if (s.has(Fork::Electra)) {
            v(x.exit_balance_to_consume, "exit_balance_to_consume");
        }
        if (s.has(Fork::Electra)) {
            v(x.earliest_exit_epoch, "earliest_exit_epoch");
        }
        if (s.has(Fork::Electra)) {
            v(x.consolidation_balance_to_consume, "consolidation_balance_to_consume");
        }
        if (s.has(Fork::Electra)) {
            v(x.earliest_consolidation_epoch, "earliest_consolidation_epoch");
        }
        if (s.has(Fork::Electra)) {
            if (s.has(Fork::Izar) && s.orb_devnet_2)
                v.gap();
            else
                v(x.pending_deposits, "pending_deposits");
        }
        if (s.has(Fork::Electra)) {
            v(x.pending_partial_withdrawals, "pending_partial_withdrawals");
        }
        if (s.has(Fork::Electra)) {
            v(x.pending_consolidations, "pending_consolidations");
        }
        if (s.has(Fork::Fulu)) {
            v(x.proposer_lookahead, "proposer_lookahead");
        }
        if (s.has(Fork::Gloas)) {
            v(x.builders, "builders");
        }
        if (s.has(Fork::Gloas)) {
            v(x.next_withdrawal_builder_index, "next_withdrawal_builder_index");
        }
        if (s.has(Fork::Gloas)) {
            v(x.execution_payload_availability, "execution_payload_availability");
        }
        if (s.has(Fork::Gloas)) {
            v(x.builder_pending_payments, "builder_pending_payments");
        }
        if (s.has(Fork::Gloas)) {
            v(x.builder_pending_withdrawals, "builder_pending_withdrawals");
        }
        if (s.has(Fork::Gloas)) {
            v(x.latest_execution_payload_bid, "latest_execution_payload_bid");
        }
        if (s.has(Fork::Gloas)) {
            v(x.payload_expected_withdrawals, "payload_expected_withdrawals");
        }
        if (s.has(Fork::Gloas)) {
            v(x.ptc_window, "ptc_window");
        }
        if (s.has(Fork::Heze)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.validator_pq_registrations, "validator_pq_registrations");
        }
        if (s.has(Fork::Heze)) {
            if (s.has(Fork::Izar))
                v.gap();
            else
                v(x.builder_pq_registrations, "builder_pq_registrations");
        }
        if (s.has(Fork::Izar)) {
            v(x.attesting_sets, "attesting_sets");
            v(x.core_entry_balance, "core_entry_balance");
            if (s.orb_devnet_2)
                v(x.pending_validator_deposits, "pending_validator_deposits");
        }
    }
};
struct Eth1Block {
    u64 timestamp{};
    Root deposit_root{};
    u64 deposit_count{};
    bool operator==(const Eth1Block &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.timestamp, "timestamp");
        v(x.deposit_root, "deposit_root");
        v(x.deposit_count, "deposit_count");
    }
};
struct PowBlock {
    Root block_hash{};
    Root parent_hash{};
    Bytes<32> total_difficulty{};
    bool operator==(const PowBlock &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.block_hash, "block_hash");
        v(x.parent_hash, "parent_hash");
        v(x.total_difficulty, "total_difficulty");
    }
};
struct AggregateAndProof {
    u64 aggregator_index{};
    Attestation aggregate{};
    Signature selection_proof{};
    bool operator==(const AggregateAndProof &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.aggregator_index, "aggregator_index");
        v(x.aggregate, "aggregate");
        v(x.selection_proof, "selection_proof");
    }
};
struct SignedAggregateAndProof {
    AggregateAndProof message{};
    Signature signature{};
    bool operator==(const SignedAggregateAndProof &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        v(x.signature, "signature");
    }
};
struct SingleAttestation {
    u64 committee_index{};
    u64 attester_index{};
    AttestationData data{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const SingleAttestation &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.committee_index, "committee_index");
        v(x.attester_index, "attester_index");
        v(x.data, "data");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct SyncCommitteeMessage {
    u64 slot{};
    Root beacon_block_root{};
    u64 validator_index{};
    Signature signature{};
    bool operator==(const SyncCommitteeMessage &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.slot, "slot");
        v(x.beacon_block_root, "beacon_block_root");
        v(x.validator_index, "validator_index");
        v(x.signature, "signature");
    }
};
struct SyncCommitteeContribution {
    u64 slot{};
    Root beacon_block_root{};
    u64 subcommittee_index{};
    Bits<Shape::SyncSubcommittee> aggregation_bits{};
    Signature signature{};
    bool operator==(const SyncCommitteeContribution &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.slot, "slot");
        v(x.beacon_block_root, "beacon_block_root");
        v(x.subcommittee_index, "subcommittee_index");
        v(x.aggregation_bits, "aggregation_bits");
        v(x.signature, "signature");
    }
};
struct ContributionAndProof {
    u64 aggregator_index{};
    SyncCommitteeContribution contribution{};
    Signature selection_proof{};
    bool operator==(const ContributionAndProof &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.aggregator_index, "aggregator_index");
        v(x.contribution, "contribution");
        v(x.selection_proof, "selection_proof");
    }
};
struct SignedContributionAndProof {
    ContributionAndProof message{};
    Signature signature{};
    bool operator==(const SignedContributionAndProof &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        v(x.signature, "signature");
    }
};
struct SyncAggregatorSelectionData {
    u64 slot{};
    u64 subcommittee_index{};
    bool operator==(const SyncAggregatorSelectionData &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.slot, "slot");
        v(x.subcommittee_index, "subcommittee_index");
    }
};
struct BlobIdentifier {
    Root block_root{};
    u64 index{};
    bool operator==(const BlobIdentifier &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.block_root, "block_root");
        v(x.index, "index");
    }
};
struct BlobSidecar {
    u64 index{};
    Seq<u8, Shape::Blob> blob{};
    Pubkey kzg_commitment{};
    Pubkey kzg_proof{};
    SignedBeaconBlockHeader signed_block_header{};
    Seq<Root, Shape::BlobInclusionProof> kzg_commitment_inclusion_proof{};
    bool operator==(const BlobSidecar &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.index, "index");
        v(x.blob, "blob");
        v(x.kzg_commitment, "kzg_commitment");
        v(x.kzg_proof, "kzg_proof");
        v(x.signed_block_header, "signed_block_header");
        v(x.kzg_commitment_inclusion_proof, "kzg_commitment_inclusion_proof");
    }
};
using Cell = Seq<u8, Shape::Cell>;
struct DataColumnSidecar {
    u64 index{};
    Seq<Cell, Shape::Column> column{};
    Seq<Pubkey, Shape::BlobCommitments> kzg_commitments{};
    Seq<Pubkey, Shape::Column> kzg_proofs{};
    SignedBeaconBlockHeader signed_block_header{};
    Seq<Root, Shape::BlobsInclusionProof> kzg_commitments_inclusion_proof{};
    u64 slot{};
    Root beacon_block_root{};
    bool operator==(const DataColumnSidecar &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.index, "index");
        v(x.column, "column");
        if (!s.has(Fork::Gloas)) {
            v(x.kzg_commitments, "kzg_commitments");
        }
        v(x.kzg_proofs, "kzg_proofs");
        if (!s.has(Fork::Gloas)) {
            v(x.signed_block_header, "signed_block_header");
        }
        if (!s.has(Fork::Gloas)) {
            v(x.kzg_commitments_inclusion_proof, "kzg_commitments_inclusion_proof");
        }
        if (s.has(Fork::Gloas)) {
            v(x.slot, "slot");
        }
        if (s.has(Fork::Gloas)) {
            v(x.beacon_block_root, "beacon_block_root");
        }
    }
};
struct DataColumnsByRootIdentifier {
    Root block_root{};
    Seq<u64, Shape::Columns> columns{};
    bool operator==(const DataColumnsByRootIdentifier &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.block_root, "block_root");
        v(x.columns, "columns");
    }
};
struct MatrixEntry {
    Cell cell{};
    Pubkey kzg_proof{};
    u64 column_index{};
    u64 row_index{};
    bool operator==(const MatrixEntry &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.cell, "cell");
        v(x.kzg_proof, "kzg_proof");
        v(x.column_index, "column_index");
        v(x.row_index, "row_index");
    }
};
struct PartialDataColumnHeader {
    Seq<Pubkey, Shape::BlobCommitments> kzg_commitments{};
    SignedBeaconBlockHeader signed_block_header{};
    Seq<Root, Shape::BlobsInclusionProof> kzg_commitments_inclusion_proof{};
    bool operator==(const PartialDataColumnHeader &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.kzg_commitments, "kzg_commitments");
        v(x.signed_block_header, "signed_block_header");
        v(x.kzg_commitments_inclusion_proof, "kzg_commitments_inclusion_proof");
    }
};
struct PartialDataColumnSidecar {
    Bits<Shape::Column> cells_present_bitmap{};
    Seq<Cell, Shape::Column> partial_column{};
    Seq<Pubkey, Shape::Column> kzg_proofs{};
    Seq<PartialDataColumnHeader, Shape::One> header{};
    bool operator==(const PartialDataColumnSidecar &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.cells_present_bitmap, "cells_present_bitmap");
        v(x.partial_column, "partial_column");
        v(x.kzg_proofs, "kzg_proofs");
        if (!s.has(Fork::Gloas)) {
            v(x.header, "header");
        }
    }
};
struct PartialDataColumnPartsMetadata {
    Bits<Shape::Column> available{};
    Bits<Shape::Column> requests{};
    bool operator==(const PartialDataColumnPartsMetadata &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.available, "available");
        v(x.requests, "requests");
    }
};
struct PartialDataColumnGroupId {
    Root beacon_block_root{};
    u64 slot{};
    bool operator==(const PartialDataColumnGroupId &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.beacon_block_root, "beacon_block_root");
        if (s.has(Fork::Gloas)) {
            v(x.slot, "slot");
        }
    }
};
struct PayloadAttestationMessage {
    u64 validator_index{};
    PayloadAttestationData data{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const PayloadAttestationMessage &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.validator_index, "validator_index");
        v(x.data, "data");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct ProposerPreferences {
    Root dependent_root{};
    u64 proposal_slot{};
    u64 validator_index{};
    Address fee_recipient{};
    u64 target_gas_limit{};
    bool operator==(const ProposerPreferences &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.dependent_root, "dependent_root");
        v(x.proposal_slot, "proposal_slot");
        v(x.validator_index, "validator_index");
        v(x.fee_recipient, "fee_recipient");
        v(x.target_gas_limit, "target_gas_limit");
    }
};
struct SignedProposerPreferences {
    ProposerPreferences message{};
    Signature signature{};
    PqSignature pq_signature{};
    bool operator==(const SignedProposerPreferences &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.message, "message");
        if (s.has(Fork::Izar))
            v(x.pq_signature, "pq_signature");
        else
            v(x.signature, "signature");
    }
};
struct LightClientHeader {
    BeaconBlockHeader beacon{};
    ExecutionPayloadHeader execution{};
    Root execution_block_hash{};
    Seq<Root, Shape::ExecutionBranch> execution_branch{};
    bool operator==(const LightClientHeader &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.beacon, "beacon");
        if (s.has(Fork::Capella)) {
            if (!s.has(Fork::Gloas)) {
                v(x.execution, "execution");
            }
        }
        if (s.has(Fork::Gloas)) {
            v(x.execution_block_hash, "execution_block_hash");
        }
        if (s.has(Fork::Capella)) {
            v(x.execution_branch, "execution_branch");
        }
    }
};
struct LightClientBootstrap {
    LightClientHeader header{};
    SyncCommittee current_sync_committee{};
    Seq<Root, Shape::CurrentSyncCommitteeBranch> current_sync_committee_branch{};
    bool operator==(const LightClientBootstrap &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.header, "header");
        v(x.current_sync_committee, "current_sync_committee");
        v(x.current_sync_committee_branch, "current_sync_committee_branch");
    }
};
struct LightClientUpdate {
    LightClientHeader attested_header{};
    SyncCommittee next_sync_committee{};
    Seq<Root, Shape::NextSyncCommitteeBranch> next_sync_committee_branch{};
    LightClientHeader finalized_header{};
    Seq<Root, Shape::FinalityBranch> finality_branch{};
    SyncAggregate sync_aggregate{};
    u64 signature_slot{};
    bool operator==(const LightClientUpdate &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.attested_header, "attested_header");
        v(x.next_sync_committee, "next_sync_committee");
        v(x.next_sync_committee_branch, "next_sync_committee_branch");
        v(x.finalized_header, "finalized_header");
        v(x.finality_branch, "finality_branch");
        v(x.sync_aggregate, "sync_aggregate");
        v(x.signature_slot, "signature_slot");
    }
};
struct LightClientFinalityUpdate {
    LightClientHeader attested_header{};
    LightClientHeader finalized_header{};
    Seq<Root, Shape::FinalityBranch> finality_branch{};
    SyncAggregate sync_aggregate{};
    u64 signature_slot{};
    bool operator==(const LightClientFinalityUpdate &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.attested_header, "attested_header");
        v(x.finalized_header, "finalized_header");
        v(x.finality_branch, "finality_branch");
        v(x.sync_aggregate, "sync_aggregate");
        v(x.signature_slot, "signature_slot");
    }
};
struct LightClientOptimisticUpdate {
    LightClientHeader attested_header{};
    SyncAggregate sync_aggregate{};
    u64 signature_slot{};
    bool operator==(const LightClientOptimisticUpdate &) const = default;
    static constexpr bool progressive = false;
    template <class Self, class Visitor>
    static void visit([[maybe_unused]] const Spec &s, Self &x, Visitor &v) {
        v(x.attested_header, "attested_header");
        v(x.sync_aggregate, "sync_aggregate");
        v(x.signature_slot, "signature_slot");
    }
};
} // namespace cl
