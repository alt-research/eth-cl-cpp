if (name == "AggregateAndProof") {
    return check<AggregateAndProof>(s, dir);
}
if (name == "AggregationBits") {
    return check<Bits<Shape::AggregationBits>>(s, dir);
}
if (name == "Attestation") {
    return check<Attestation>(s, dir);
}
if (name == "AttestationData") {
    return check<AttestationData>(s, dir);
}
if (name == "Attestations") {
    return check<Seq<Attestation, Shape::Attestations>>(s, dir);
}
if (name == "AttesterSlashing") {
    return check<AttesterSlashing>(s, dir);
}
if (name == "AttesterSlashings") {
    return check<Seq<AttesterSlashing, Shape::AttesterSlashings>>(s, dir);
}
if (name == "AttestingSet")
    return check<AttestingSet>(s, dir);
if (name == "AttestingSetIndices")
    return check<Seq<u64, Shape::AttestingSetIndices>>(s, dir);
if (name == "AttestingIndices") {
    return check<Seq<u64, Shape::AttestingIndices>>(s, dir);
}
if (name == "BLSToExecutionChange") {
    return check<BlsToExecutionChange>(s, dir);
}
if (name == "BLSToExecutionChanges") {
    return check<Seq<SignedBlsToExecutionChange, Shape::BlsToExecutionChanges>>(s, dir);
}
if (name == "BeaconBlock") {
    return check<BeaconBlock>(s, dir);
}
if (name == "BeaconBlockBody") {
    return check<BeaconBlockBody>(s, dir);
}
if (name == "BeaconBlockHeader") {
    return check<BeaconBlockHeader>(s, dir);
}
if (name == "BeaconState") {
    return check<BeaconState>(s, dir);
}
if (name == "BlobIdentifier") {
    return check<BlobIdentifier>(s, dir);
}
if (name == "BlobKZGCommitments") {
    return check<Seq<Pubkey, Shape::BlobCommitments>>(s, dir);
}
if (name == "BlobSidecar") {
    return check<BlobSidecar>(s, dir);
}
if (name == "Builder") {
    return check<Builder>(s, dir);
}
if (name == "BuilderDepositRequest") {
    return check<BuilderDepositRequest>(s, dir);
}
if (name == "BuilderDepositRequests") {
    return check<Seq<BuilderDepositRequest, Shape::BuilderDepositRequests>>(s, dir);
}
if (name == "BuilderExitRequest") {
    return check<BuilderExitRequest>(s, dir);
}
if (name == "BuilderExitRequests") {
    return check<Seq<BuilderExitRequest, Shape::BuilderExitRequests>>(s, dir);
}
if (name == "BuilderPQRegistration") {
    return check<BuilderPqRegistration>(s, dir);
}
if (name == "BuilderPQRegistrationRequest") {
    return check<BuilderPqRegistrationRequest>(s, dir);
}
if (name == "BuilderPQRegistrationRequests") {
    return check<Seq<BuilderPqRegistrationRequest, Shape::BuilderPqRequests>>(s, dir);
}
if (name == "BuilderPendingPayment") {
    return check<BuilderPendingPayment>(s, dir);
}
if (name == "BuilderPendingWithdrawal") {
    return check<BuilderPendingWithdrawal>(s, dir);
}
if (name == "CellsBitList") {
    return check<Bits<Shape::Column>>(s, dir);
}
if (name == "Checkpoint") {
    return check<Checkpoint>(s, dir);
}
if (name == "ConsolidationRequest") {
    return check<ConsolidationRequest>(s, dir);
}
if (name == "ConsolidationRequests") {
    return check<Seq<ConsolidationRequest, Shape::ConsolidationRequests>>(s, dir);
}
if (name == "ContributionAndProof") {
    return check<ContributionAndProof>(s, dir);
}
if (name == "DataColumn") {
    return check<Seq<Cell, Shape::Column>>(s, dir);
}
if (name == "DataColumnSidecar") {
    return check<DataColumnSidecar>(s, dir);
}
if (name == "DataColumnsByRootIdentifier") {
    return check<DataColumnsByRootIdentifier>(s, dir);
}
if (name == "Deposit") {
    return check<Deposit>(s, dir);
}
if (name == "DepositData") {
    return check<DepositData>(s, dir);
}
if (name == "DepositMessage") {
    return check<DepositMessage>(s, dir);
}
if (name == "DepositRequest") {
    return check<DepositRequest>(s, dir);
}
if (name == "Deposits") {
    return check<Seq<Deposit, Shape::Deposits>>(s, dir);
}
if (name == "Eth1Block") {
    return check<Eth1Block>(s, dir);
}
if (name == "Eth1Data") {
    return check<Eth1Data>(s, dir);
}
if (name == "ExecutionPayload") {
    return check<ExecutionPayload>(s, dir);
}
if (name == "ExecutionPayloadBid") {
    return check<ExecutionPayloadBid>(s, dir);
}
if (name == "ExecutionPayloadEnvelope") {
    return check<ExecutionPayloadEnvelope>(s, dir);
}
if (name == "ExecutionPayloadHeader") {
    return check<ExecutionPayloadHeader>(s, dir);
}
if (name == "ExecutionRequests") {
    return check<ExecutionRequests>(s, dir);
}
if (name == "Fork") {
    return check<ForkRecord>(s, dir);
}
if (name == "ForkData") {
    return check<ForkData>(s, dir);
}
if (name == "HistoricalBatch") {
    return check<HistoricalBatch>(s, dir);
}
if (name == "HistoricalSummary") {
    return check<HistoricalSummary>(s, dir);
}
if (name == "IndexedAttestation") {
    return check<IndexedAttestation>(s, dir);
}
if (name == "IndexedPayloadAttestation") {
    return check<IndexedPayloadAttestation>(s, dir);
}
if (name == "KZGProofs") {
    return check<Seq<Pubkey, Shape::Column>>(s, dir);
}
if (name == "LightClientBootstrap") {
    return check<LightClientBootstrap>(s, dir);
}
if (name == "LightClientFinalityUpdate") {
    return check<LightClientFinalityUpdate>(s, dir);
}
if (name == "LightClientHeader") {
    return check<LightClientHeader>(s, dir);
}
if (name == "LightClientOptimisticUpdate") {
    return check<LightClientOptimisticUpdate>(s, dir);
}
if (name == "LightClientUpdate") {
    return check<LightClientUpdate>(s, dir);
}
if (name == "MatrixEntry") {
    return check<MatrixEntry>(s, dir);
}
if (name == "NewPayloadRequest") {
    return check<NewPayloadRequest>(s, dir);
}
if (name == "PartialDataColumnGroupID") {
    return check<PartialDataColumnGroupId>(s, dir);
}
if (name == "PartialDataColumnHeader") {
    return check<PartialDataColumnHeader>(s, dir);
}
if (name == "PartialDataColumnPartsMetadata") {
    return check<PartialDataColumnPartsMetadata>(s, dir);
}
if (name == "PartialDataColumnSidecar") {
    return check<PartialDataColumnSidecar>(s, dir);
}
if (name == "PayloadAttestation") {
    return check<PayloadAttestation>(s, dir);
}
if (name == "PayloadAttestationData") {
    return check<PayloadAttestationData>(s, dir);
}
if (name == "PayloadAttestationMessage") {
    return check<PayloadAttestationMessage>(s, dir);
}
if (name == "PayloadAttestations") {
    return check<Seq<PayloadAttestation, Shape::PayloadAttestations>>(s, dir);
}
if (name == "PendingAttestation") {
    return check<PendingAttestation>(s, dir);
}
if (name == "PendingConsolidation") {
    return check<PendingConsolidation>(s, dir);
}
if (name == "PendingDeposit") {
    return check<PendingDeposit>(s, dir);
}
if (name == "PendingPartialWithdrawal") {
    return check<PendingPartialWithdrawal>(s, dir);
}
if (name == "PowBlock") {
    return check<PowBlock>(s, dir);
}
if (name == "ProposerPreferences") {
    return check<ProposerPreferences>(s, dir);
}
if (name == "ProposerSlashing") {
    return check<ProposerSlashing>(s, dir);
}
if (name == "ProposerSlashings") {
    return check<Seq<ProposerSlashing, Shape::ProposerSlashings>>(s, dir);
}
if (name == "SignedAggregateAndProof") {
    return check<SignedAggregateAndProof>(s, dir);
}
if (name == "SignedBLSToExecutionChange") {
    return check<SignedBlsToExecutionChange>(s, dir);
}
if (name == "SignedBeaconBlock") {
    return check<SignedBeaconBlock>(s, dir);
}
if (name == "SignedBeaconBlockHeader") {
    return check<SignedBeaconBlockHeader>(s, dir);
}
if (name == "SignedContributionAndProof") {
    return check<SignedContributionAndProof>(s, dir);
}
if (name == "SignedExecutionPayloadBid") {
    return check<SignedExecutionPayloadBid>(s, dir);
}
if (name == "SignedExecutionPayloadEnvelope") {
    return check<SignedExecutionPayloadEnvelope>(s, dir);
}
if (name == "SignedProposerPreferences") {
    return check<SignedProposerPreferences>(s, dir);
}
if (name == "SignedVoluntaryExit") {
    return check<SignedVoluntaryExit>(s, dir);
}
if (name == "SigningData") {
    return check<SigningData>(s, dir);
}
if (name == "SingleAttestation") {
    return check<SingleAttestation>(s, dir);
}
if (name == "SyncAggregate") {
    return check<SyncAggregate>(s, dir);
}
if (name == "SyncAggregatorSelectionData") {
    return check<SyncAggregatorSelectionData>(s, dir);
}
if (name == "SyncCommittee") {
    return check<SyncCommittee>(s, dir);
}
if (name == "SyncCommitteeContribution") {
    return check<SyncCommitteeContribution>(s, dir);
}
if (name == "SyncCommitteeMessage") {
    return check<SyncCommitteeMessage>(s, dir);
}
if (name == "Transactions") {
    return check<Seq<Transaction, Shape::Transactions>>(s, dir);
}
if (name == "Validator") {
    return check<Validator>(s, dir);
}
if (name == "ValidatorPQRegistration") {
    return check<ValidatorPqRegistration>(s, dir);
}
if (name == "ValidatorPQRegistrationRequest") {
    return check<ValidatorPqRegistrationRequest>(s, dir);
}
if (name == "ValidatorPQRegistrationRequests") {
    return check<Seq<ValidatorPqRegistrationRequest, Shape::ValidatorPqRequests>>(s, dir);
}
if (name == "VoluntaryExit") {
    return check<VoluntaryExit>(s, dir);
}
if (name == "VoluntaryExits") {
    return check<Seq<SignedVoluntaryExit, Shape::VoluntaryExits>>(s, dir);
}
if (name == "Withdrawal") {
    return check<Withdrawal>(s, dir);
}
if (name == "WithdrawalRequest") {
    return check<WithdrawalRequest>(s, dir);
}
if (name == "WithdrawalRequests") {
    return check<Seq<WithdrawalRequest, Shape::WithdrawalRequests>>(s, dir);
}
if (name == "Withdrawals") {
    return check<Seq<Withdrawal, Shape::Withdrawals>>(s, dir);
}
