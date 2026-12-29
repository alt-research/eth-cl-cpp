// SPDX-License-Identifier: GPL-3.0-only
// Based on consensus-specs p2p-interface and eth-cl-rattle crates/gossip.
#include "cl/topics.hpp"
#include "cl/light.hpp"
#include "cl/io.hpp"
#include <charconv>

namespace cl::wire {
namespace {
using SV = std::string_view;
constexpr SV prefix = "/eth2/", suffix = "/ssz_snappy";
constexpr std::array<SV, 17> words{"beacon_block",
                                   "beacon_aggregate_and_proof",
                                   "voluntary_exit",
                                   "proposer_slashing",
                                   "attester_slashing",
                                   "bls_to_execution_change",
                                   "sync_committee_contribution_and_proof",
                                   "execution_payload",
                                   "payload_attestation_message",
                                   "execution_payload_bid",
                                   "proposer_preferences",
                                   "light_client_finality_update",
                                   "light_client_optimistic_update",
                                   "blob_sidecar_",
                                   "data_column_sidecar_",
                                   "beacon_attestation_",
                                   "sync_committee_"};
static_assert(usize(Kind::SyncMessage) + 1 == words.size());
bool active(const Spec &s, Kind kind, u64 id) {
    auto izar = s.has(Fork::Izar);
    switch (kind) {
    case Kind::Aggregate:
    case Kind::Exit:
        return !izar;
    case Kind::Change:
        return s.has(Fork::Capella) && !izar;
    case Kind::Contribution:
    case Kind::LightFinality:
    case Kind::LightOptimistic:
        return s.has(Fork::Altair) && !izar;
    case Kind::Payload:
    case Kind::PayloadVote:
    case Kind::Bid:
    case Kind::Preferences:
        return s.has(Fork::Gloas);
    case Kind::Blob:
        return s.has(Fork::Deneb) && !s.has(Fork::Fulu) &&
               id < (s.has(Fork::Electra) ? s.blob_sidecar_subnet_count_electra
                                          : s.blob_sidecar_subnet_count);
    case Kind::Column:
        return s.has(Fork::Fulu) && id < s.data_column_sidecar_subnet_count;
    case Kind::Vote:
        return id < (izar ? s.attestation_subnet_count_izar : s.attestation_subnet_count);
    case Kind::SyncMessage:
        return s.has(Fork::Altair) && !izar && id < SYNC_COMMITTEE_SUBNET_COUNT;
    case Kind::Block:
    case Kind::ProposerSlashing:
    case Kind::AttesterSlashing:
        return true;
    }
    return false;
}
} // namespace
Topic Topic::parse(SV name) {
    ensure(name.size() >= prefix.size() + 9 + 1 + suffix.size() && name.size() <= 96 &&
               name.starts_with(prefix) && name.ends_with(suffix),
           "invalid topic");
    name.remove_prefix(prefix.size());
    name.remove_suffix(suffix.size());
    ensure(name[8] == '/', "wrong digest length");
    Bytes<4> digest;
    auto digits = name.substr(0, 8);
    ensure(digits.find_first_not_of("0123456789abcdef") == SV::npos, "invalid digest");
    auto raw = unhex(digits);
    std::copy_n(raw.begin(), 4, digest.begin());
    auto topic = name.substr(9);
    for (usize i = 0; i < words.size(); ++i) {
        if (i < usize(Kind::Blob)) {
            if (topic == words[i])
                return {digest, Kind(i)};
        } else if (topic.starts_with(words[i])) {
            auto number = topic.substr(words[i].size());
            ensure(!number.empty() && number.size() <= 4 && (number.size() == 1 || number[0] != '0'),
                   "noncanonical subnet");
            u64 id = 0;
            auto end = number.data() + number.size();
            auto [p, error] = std::from_chars(number.data(), end, id);
            ensure(error == std::errc{} && p == end, "invalid subnet");
            return {digest, Kind(i), id};
        }
    }
    throw Invalid("unknown gossip topic");
}
std::string Topic::name() const {
    ensure(usize(kind) < words.size() && (kind >= Kind::Blob ? subnet <= 9999 : subnet == 0),
           "invalid topic");
    auto out = std::string(prefix) + hex(digest).substr(2) + "/";
    out += words[usize(kind)];
    if (kind >= Kind::Blob)
        out += std::to_string(subnet);
    out += suffix;
    return out;
}
void Topic::validate(const Spec &s, u64 epoch, const Root &genesis) const {
    ensure(s.fork_at(epoch) == s.fork && fork_digest(s, epoch, genesis) == digest, "wrong topic digest");
    ensure((kind >= Kind::Blob || !subnet) && active(s, kind, subnet), "unavailable topic or subnet");
}
std::vector<u64> rotations(const Spec &s, u64 first) {
    std::vector<u64> out;
    auto record = [&](u64 e) {
        if (e >= first && e < s.unsupported_epoch && e != FAR_FUTURE)
            out.push_back(e);
    };
    for (auto e : s.epochs)
        record(e);
    for (auto [e, n] : s.blob_schedule)
        if (e >= s.start_of(Fork::Fulu))
            record(e);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}
GossipObject decode_gossip(const Spec &s, Kind kind, View plain) {
    ensure(plain.size() <= s.max_payload_size, "oversize gossip payload");
    switch (kind) {
    case Kind::Block:
        return decode<SignedBeaconBlock>(s, plain);
    case Kind::Aggregate:
        return decode<SignedAggregateAndProof>(s, plain);
    case Kind::Exit:
        return decode<SignedVoluntaryExit>(s, plain);
    case Kind::ProposerSlashing:
        return decode<ProposerSlashing>(s, plain);
    case Kind::AttesterSlashing:
        return decode<AttesterSlashing>(s, plain);
    case Kind::Change:
        return decode<SignedBlsToExecutionChange>(s, plain);
    case Kind::Contribution:
        return decode<SignedContributionAndProof>(s, plain);
    case Kind::Payload:
        return decode<SignedExecutionPayloadEnvelope>(s, plain);
    case Kind::PayloadVote:
        return decode<PayloadAttestationMessage>(s, plain);
    case Kind::Bid:
        return decode<SignedExecutionPayloadBid>(s, plain);
    case Kind::Preferences:
        return decode<SignedProposerPreferences>(s, plain);
    case Kind::LightFinality:
        return decode<LightClientFinalityUpdate>(s, plain);
    case Kind::LightOptimistic:
        return decode<LightClientOptimisticUpdate>(s, plain);
    case Kind::Blob:
        return decode<BlobSidecar>(s, plain);
    case Kind::Column:
        return decode<DataColumnSidecar>(s, plain);
    case Kind::Vote:
        if (s.has(Fork::Electra))
            return decode<SingleAttestation>(s, plain);
        return decode<Attestation>(s, plain);
    case Kind::SyncMessage:
        return decode<SyncCommitteeMessage>(s, plain);
    }
    throw Invalid("unknown gossip type");
}
Packet receive(const Spec &s, const Root &genesis, u64 epoch, SV name, View raw) {
    auto topic = Topic::parse(name);
    topic.validate(s, epoch, genesis);
    ensure(s.max_payload_size <= UINT32_MAX &&
               raw.size() <= 32 + s.max_payload_size + s.max_payload_size / 6,
           "oversize gossip message");
    return {topic, decode_gossip(s, topic.kind, unsnappy(raw, s.max_payload_size))};
}
} // namespace cl::wire
