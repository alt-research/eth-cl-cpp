// SPDX-License-Identifier: GPL-3.0-only
// Based on ethereum/consensus-specs networking and eth-cl-rattle crates/gossip.
#include "cl/gossip.hpp"
#include "cl/execution.hpp"
namespace cl {
wire::Packet Gossip::receive(u64 e, std::string_view name, View raw, const Kzg *setup) {
    auto packet = wire::receive(s, fc.entries.front().state.genesis_validators_root, e, name, raw);
    check(packet.object, packet.topic.subnet, setup);
    return packet;
}
void Gossip::check(const wire::GossipObject &obj, u64 subnet, const Kzg *setup) {
    std::visit(
        [&]<class T>(const T &message) {
            if constexpr (std::is_same_v<T, LightClientFinalityUpdate> ||
                          std::is_same_v<T, LightClientOptimisticUpdate>)
                throw Ignore("light-client message requires a light store");
            else if constexpr (std::is_same_v<T, DataColumnSidecar> || std::is_same_v<T, BlobSidecar>) {
                if (!setup)
                    throw Ignore("KZG setup unavailable");
                check(message, subnet, *setup);
            } else if constexpr (std::is_same_v<T, Attestation> ||
                                 std::is_same_v<T, SingleAttestation> ||
                                 std::is_same_v<T, SyncCommitteeMessage>)
                check(message, subnet);
            else
                check(message);
        },
        obj);
}
namespace {
void require(bool ok, const char *why) {
    if (!ok)
        throw Ignore(why);
}
void fresh(bool ok) {
    require(ok, "duplicate gossip");
}
template <class T, class U> bool contains(const T &xs, const U &x) {
    return std::find(xs.begin(), xs.end(), x) != xs.end();
}
template <class List, class Bits> auto chosen(const List &xs, const Bits &bits) {
    ensure(xs.size() == bits.length, "wrong aggregation bits length");
    std::vector<std::remove_cvref_t<decltype(xs[0])>> out;
    for (usize i = 0; i < xs.size(); ++i)
        if (bits.get(i))
            out.push_back(xs[i]);
    return out;
}
template <class Map, class Key, class Bits>
void uncovered(const Map &m, const Key &key, const Bits &bits) {
    auto it = m.find(key);
    if (it == m.end())
        return;
    for (const auto &known : it->second) {
        if (known.length != bits.length)
            continue;
        bool subset = true;
        for (usize i = 0; i < bits.bytes.size(); ++i)
            if (bits.bytes[i] & ~known.bytes[i]) {
                subset = false;
                break;
            }
        fresh(!subset);
    }
}
bool picked(const Signature &proof, u64 n, u64 target) {
    return read_slot(sha256(proof), 0) % std::max<u64>(n / target, 1) == 0;
}
u64 witnesses(const AttesterSlashing &a) {
    return a.attestation_1.attesting_indices.size() + a.attestation_2.attesting_indices.size();
}
void signature_limits(const Spec &s, const BeaconBlockBody &b) {
    u64 count = 0;
    for (const auto &a : b.attester_slashings) {
        if (!s.orb_devnet_2)
            count += witnesses(a);
        for (auto *v : {&a.attestation_1, &a.attestation_2})
            ensure(v->attesting_indices.size() == v->pq_signatures.size(),
                   "wrong slashing signature count");
    }
    ensure(count <= s.max_attester_slashing_signatures_per_block, "too many slashing signatures");
    for (const auto &a : b.attestations) {
        ensure(a.pq_signatures.size() == a.aggregation_bits.count(),
               "wrong attestation signature count");
        count += a.pq_signatures.size();
    }
    ensure(count <= s.max_attestation_signatures_per_block, "too many signatures");
}
} // namespace
bool Gossip::within(u64 slot, u64 length) const {
    return !future(slot) && time <= saturating_add(start_ms(saturating_add(slot, length)),
                                                   s.maximum_gossip_clock_disparity);
}
usize Gossip::known(const Root &r) const {
    auto it = fc.index.find(r);
    if (it != fc.index.end())
        return it->second;
    ensure(!failed.contains(r), "known invalid block");
    throw Ignore("unknown block");
}
usize Gossip::head() {
    try {
        return fc.find(fc.head().root);
    } catch (const Invalid &e) {
        throw Ignore(e.what());
    }
}
void Gossip::age(u64 slot) const {
    require(!future(slot) && slot > start(fc.finalized_.epoch), "future or finalized");
}
void Gossip::sign(Step &st, u64 id, const Root &root, const Signature &sig, const PqSignature &pq) {
    auto &validator = st.validator(id);
    if (st.s.has(Fork::Izar))
        st.expect_pq(validator.pq().pq_pubkey, root, pq);
    else
        st.expect_signature({&validator.pubkey, 1}, root, sig);
}
usize Gossip::signed_header_parent(const SignedBeaconBlockHeader &x) {
    const auto &b = x.message;
    age(b.slot);
    auto i = known(b.parent_root);
    auto &parent = fc.entries[i];
    ensure(b.slot > parent.slot, "non-increasing slot");
    ensure(fc.descends(i, fc.finalized_), "conflict with finality");
    auto e = epoch(b.slot);
    auto root = message(b, DOMAIN_BEACON_PROPOSER, e);
    auto keys = izar_now() && !izar(e) ? i : head();
    later(keys, izar(e) && !izar_now() ? start(e) : 0, [&](Step &st) {
        require(st.s.has(Fork::Izar) == izar(e), "unavailable proposer keys");
        sign(st, b.proposer_index, root, x.signature, x.pq_signature);
    });
    return i;
}
void Gossip::expect_proposer(usize i, const BeaconBlockHeader &b) {
    std::optional<u64> expected;
    try {
        at(i, [&](Step &st) { expected = st.proposer_at(b.slot); });
    } catch (const Invalid &) {
    }
    if (!expected)
        later(i, b.slot, [&](Step &st) { expected = st.proposer_at(b.slot); });
    ensure(*expected == b.proposer_index, "wrong proposer");
}
void Gossip::header(const SignedBeaconBlockHeader &x) {
    expect_proposer(signed_header_parent(x), x.message);
}
void Gossip::check(const SignedBeaconBlock &x) {
    const auto &b = x.message;
    Pair key{b.slot, b.proposer_index};
    auto fork = rules(b.slot);
    auto spec = s.at(fork);
    auto h = [&] {
        header({{b.slot, b.proposer_index, b.parent_root, b.state_root, hash_tree_root(spec, b.body)},
                x.signature,
                x.pq_signature});
    };
    if (blocks.contains(key)) {
        h();
        throw Ignore("duplicate proposal");
    }
    ensure(s.permits_attester_slashings(b.slot) || b.body.attester_slashings.empty(),
           "disabled attester slashings");
    age(b.slot);
    if (fork >= Fork::Izar)
        signature_limits(s, b.body);
    auto e = epoch(b.slot);
    if (fork < Fork::Gloas) {
        if (fork >= Fork::Bellatrix) {
            if (auto it = failed.find(b.parent_root); it != failed.end()) {
                bool enabled = fork > Fork::Bellatrix;
                if (!enabled)
                    at(fc.find(fc.justified_.root),
                       [&](Step &st) { enabled = st.is_execution_enabled(b.body); });
                require(!enabled || !it->second, "invalid parent payload");
                throw Invalid("invalid parent");
            }
            if (fc.contains(b.parent_root))
                require(!fc.entries[fc.find(b.parent_root)].bad_payload, "invalid parent payload");
        }
        ensure(fork < Fork::Deneb || b.body.blob_kzg_commitments.size() <= s.max_blobs(e),
               "too many blobs");
    } else {
        auto &bid = b.body.signed_execution_payload_bid.message;
        ensure(bid.blob_kzg_commitments.size() <= s.max_blobs(e), "too many commitments");
        if (fc.contains(b.parent_root)) {
            auto &p = fc.entries[fc.find(b.parent_root)];
            ensure(bid.parent_block_root == b.parent_root, "bid parent mismatch");
            bool full = p.execution == bid.parent_block_hash;
            require(!full || p.payload, "missing parent payload");
            ensure(full || bid.parent_block_hash == p.state.latest_block_hash,
                   "unknown parent payload hash");
        }
    }
    h();
    if (fork >= Fork::Bellatrix && fork < Fork::Gloas)
        at(head(), [&](Step &st) {
            if (fork > Fork::Bellatrix || st.is_execution_enabled(b.body))
                ensure(st.time_at(b.slot) == b.body.execution_payload.timestamp,
                       "payload timestamp mismatch");
        });
    blocks.insert(key);
}
void Gossip::check(const SignedVoluntaryExit &x) {
    auto i = x.message.validator_index;
    require(!izar_now() && !future(start(x.message.epoch)), "exit unavailable");
    fresh(!exits.contains(i));
    at(head(), [&](Step &st) {
        require(st.validator(i).exit_epoch == FAR_FUTURE, "already leaving");
        require(!s.has(Fork::Electra) || st.pending_withdrawal(i) == 0, "pending withdrawal");
        st.check_exit_now(x);
    });
    exits.insert(i);
}
void Gossip::check(const SignedBlsToExecutionChange &x) {
    auto i = x.message.validator_index;
    require(!izar_now() && !future(start(s.start_of(Fork::Capella))), "change unavailable");
    fresh(!changes.contains(i));
    at(head(), [&](Step &st) { st.check_credentials_change(x); });
    changes.insert(i);
}
void Gossip::check(const ProposerSlashing &x) {
    auto i = x.signed_header_1.message.proposer_index;
    fresh(!proposer_slashings.contains(i));
    at(head(), [&](Step &st) { st.check_proposer_slashing(x); });
    proposer_slashings.insert(i);
}
void Gossip::check(const AttesterSlashing &x) {
    auto active = !future(start(s.start_of(Fork::Izar)));
    require((active && !s.orb_devnet_2) || future(start(s.attester_slashings_disabled_epoch)),
            "attester slashings disabled");
    ensure(!active || s.orb_devnet_2 || witnesses(x) <= s.max_attester_slashing_signatures_per_block,
           "too many signatures");
    // Gossip checks for an unseen common index before rejecting malformed
    // indices. Sort a temporary view only if needed. The signed lists must
    // reach the indexed-attestation checks in their original order.
    auto sorted = [](std::span<const u64> ids, std::vector<u64> &scratch) {
        if (std::ranges::is_sorted(ids))
            return ids;
        scratch.assign(ids.begin(), ids.end());
        std::ranges::sort(scratch);
        return std::span<const u64>(scratch);
    };
    std::vector<u64> left, right, both;
    const auto a = sorted(x.attestation_1.attesting_indices.items(), left);
    const auto b = sorted(x.attestation_2.attesting_indices.items(), right);
    std::set_intersection(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(both));
    fresh(std::ranges::any_of(both, [&](u64 id) { return !attester_slashings.contains(id); }));
    ensure(is_slashable_data(x.attestation_1.data, x.attestation_2.data), "not conflicting votes");
    at(head(), [&](Step &st) {
        if (active)
            ensure(a.back() < st.state.validators.size() && b.back() < st.state.validators.size(),
                   "attester slashing index out of range");
        st.check_attester_slashing(x);
    });
    attester_slashings.insert(both.begin(), both.end());
}

void Gossip::vote_age(u64 slot) const {
    if (rules(slot) < Fork::Deneb)
        require(within(slot, saturating_add(1, s.attestation_propagation_slot_range)),
                "outside attestation window");
    else
        require(!future(slot) && within(start(epoch(slot)), saturating_mul(2, s.slots_per_epoch)),
                "outside attestation epochs");
}
void Gossip::vote(const AttestationData &d) {
    auto fork = rules(d.slot);
    ensure(fork < Fork::Electra || d.index <= u64(fork >= Fork::Gloas), "invalid payload flag");
    vote_age(d.slot);
    require(izar(d.target.epoch) == izar_now(), "Izar boundary");
    ensure(epoch(d.slot) == d.target.epoch, "target epoch mismatch");
    if (fork >= Fork::Izar)
        require(saturating_add(d.target.epoch, 1) >= epoch(fc.entries[head()].state.slot),
                "old attester set");
    auto i = known(d.beacon_block_root);
    ensure(fc.descends(i, d.target), "target not on branch");
    require(fc.descends(i, fc.finalized_), "before finality");
    if (fork >= Fork::Gloas && d.index) {
        const auto &b = fc.entries[i];
        ensure(b.slot != d.slot, "vote on current payload");
        ensure(!b.bad_payload, "invalid voted payload");
        require(b.payload && !b.optimistic, "unknown voted payload");
    }
}
void Gossip::individual(const AttestationData &d, u64 committee, u64 subnet, const Signature &sig,
                        const PqSignature &pq, const Attestation *legacy, u64 id) {
    vote(d);
    auto e = epoch(d.slot);
    duties(d.slot, committee, [&](Step &st, std::span<const u64> members) {
        auto before = head_committees.members.size() * (d.slot % s.slots_per_epoch);
        auto n = izar(e) ? s.attestation_subnet_count_izar : s.attestation_subnet_count;
        ensure(n && (before + committee) % n == subnet, "wrong attestation subnet");
        if (legacy) {
            auto ids = chosen(members, legacy->aggregation_bits);
            ensure(ids.size() == 1, "expected single attester");
            id = ids.front();
        } else
            ensure(contains(members, id), "not on committee");
        fresh(!voters.contains({e, id}));
        require(st.s.has(Fork::Izar) == izar(e), "unavailable attester keys");
        sign(st, id, message(d, DOMAIN_BEACON_ATTESTER, e), sig, pq);
    });
    voters.emplace(e, id);
}
void Gossip::check(const Attestation &x, u64 subnet) {
    individual(x.data, x.data.index, subnet, x.signature, {}, &x, 0);
}
void Gossip::check(const SingleAttestation &x, u64 subnet) {
    individual(x.data, x.committee_index, subnet, x.signature, x.pq_signature, nullptr,
               x.attester_index);
}
void Gossip::check(const SignedAggregateAndProof &x) {
    auto &p = x.message;
    auto &a = p.aggregate;
    auto &d = a.data;
    auto e = d.target.epoch;
    require(!izar(e) && !izar_now(), "aggregation disabled");
    vote_age(d.slot);
    u64 c = d.index;
    if (rules(d.slot) >= Fork::Electra) {
        ensure(a.committee_bits.count() == 1, "expected single committee");
        c = 0;
        while (!a.committee_bits.get(c))
            ++c;
    }
    Group key{d.slot, hash_tree_root(s, d), c};
    Pair signer{e, p.aggregator_index};
    uncovered(aggregates, key, a.aggregation_bits);
    fresh(!aggregators.contains(signer));
    vote(d);
    duties(d.slot, c, [&](Step &st, std::span<const u64> members) {
        auto ids = chosen(members, a.aggregation_bits);
        ensure(contains(members, p.aggregator_index) && !ids.empty() &&
                   picked(p.selection_proof, members.size(), TARGET_AGGREGATORS_PER_COMMITTEE),
               "invalid aggregator");
        auto k = std::array<Pubkey, 1>{st.validator(p.aggregator_index).pubkey};
        st.expect_signature(k, message(d.slot, DOMAIN_SELECTION_PROOF, e), p.selection_proof);
        st.expect_signature(k, message(p, DOMAIN_AGGREGATE_AND_PROOF, e), x.signature);
        st.expect_signature(st.pubkeys(ids), message(d, DOMAIN_BEACON_ATTESTER, e), a.signature);
    });
    aggregators.insert(signer);
    aggregates[key].push_back(a.aggregation_bits);
}
std::span<const Pubkey> Gossip::subcommittee(Step &st, u64 slot, u64 subnet) {
    ensure(subnet < SYNC_COMMITTEE_SUBNET_COUNT, "invalid sync subnet");
    require(!izar_now() && !izar(epoch(slot)), "sync disabled");
    auto &keys = st.sync_committee_of(slot).pubkeys;
    auto size = keys.size() / SYNC_COMMITTEE_SUBNET_COUNT;
    return std::span<const Pubkey>(keys.items()).subspan(subnet * size, size);
}
void Gossip::check(const SyncCommitteeMessage &x, u64 subnet) {
    Triple key{x.slot, x.validator_index, subnet};
    fresh(!sync_messages.contains(key));
    require(within(x.slot), "wrong sync slot");
    at(head(), [&](Step &st) {
        auto members = subcommittee(st, x.slot, subnet);
        ensure(contains(members, st.validator(x.validator_index).pubkey), "not on sync committee");
        sign(st, x.validator_index, message(x.beacon_block_root, DOMAIN_SYNC_COMMITTEE, epoch(x.slot)),
             x.signature, {});
    });
    sync_messages.insert(key);
}
void Gossip::check(const SignedContributionAndProof &x) {
    auto &p = x.message;
    auto &c = p.contribution;
    auto slot = c.slot, subnet = c.subcommittee_index, e = epoch(slot);
    Group key{slot, c.beacon_block_root, subnet};
    Triple who{slot, p.aggregator_index, subnet};
    uncovered(contributions, key, c.aggregation_bits);
    fresh(!contributors.contains(who));
    require(within(slot), "wrong sync slot");
    ensure(c.aggregation_bits.count() > 0, "no contributors");
    at(head(), [&](Step &st) {
        auto members = subcommittee(st, slot, subnet);
        auto k = std::array<Pubkey, 1>{st.validator(p.aggregator_index).pubkey};
        ensure(contains(members, k[0]) &&
                   picked(p.selection_proof, members.size(), TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE),
               "invalid sync aggregator");
        auto sel = SyncAggregatorSelectionData{slot, subnet};
        st.expect_signature(k, message(sel, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, e),
                            p.selection_proof);
        st.expect_signature(k, message(p, DOMAIN_CONTRIBUTION_AND_PROOF, e), x.signature);
        st.expect_signature(chosen(members, c.aggregation_bits),
                            message(c.beacon_block_root, DOMAIN_SYNC_COMMITTEE, e), c.signature);
    });
    contributors.insert(who);
    contributions[key].push_back(c.aggregation_bits);
}
} // namespace cl

namespace cl {
void Gossip::check(const BlobSidecar &b, u64 subnet, const Kzg &setup) {
    auto &h = b.signed_block_header.message;
    Triple key{h.slot, h.proposer_index, b.index};
    fresh(!blobs.contains(key));
    auto spec = s.at(rules(h.slot));
    auto n = spec.has(Fork::Electra) ? s.blob_sidecar_subnet_count_electra : s.blob_sidecar_subnet_count;
    ensure(b.index < s.max_blobs(epoch(h.slot)) && n && b.index % n == subnet, "blob index or subnet");
    // Deneb and Electra ignore future or unknown-parent packets before
    // checking the branch. A missing proposer shuffle comes after KZG.
    auto parent = signed_header_parent(b.signed_block_header);
    ensure(blob_included(spec, b), "blob commitment inclusion");
    ensure(setup.blob(b), "invalid blob proof");
    expect_proposer(parent, h);
    blobs.insert(key);
}
void Gossip::check(const DataColumnSidecar &c, u64 subnet, const Kzg &setup) {
    auto &h = c.signed_block_header.message;
    auto n = s.data_column_sidecar_subnet_count;
    ensure(n && c.index % n == subnet, "wrong column subnet");
    auto slot = c.beacon_block_root == Root{} ? h.slot : c.slot;
    auto spec = s.at(rules(slot));
    if (spec.has(Fork::Gloas)) {
        Group key{slot, c.beacon_block_root, c.index};
        fresh(!block_columns.contains(key));
        require(!future(slot), "future column");
        auto &b = fc.entries[known(c.beacon_block_root)];
        ensure(b.slot == slot, "wrong column slot");
        auto &keys = b.state.latest_execution_payload_bid.blob_kzg_commitments;
        ensure(setup.column(spec, c, keys.items()), "invalid block column");
        block_columns.insert(key);
    } else {
        Triple key{slot, h.proposer_index, c.index};
        fresh(!columns.contains(key));
        ensure(column_dimensions(spec, c, c.kzg_commitments.size()) && column_included(spec, c),
               "invalid column commitments");
        header(c.signed_block_header);
        ensure(setup.column(spec, c, c.kzg_commitments.items()), "invalid column proof");
        columns.insert(key);
    }
}
void Gossip::check(const PartialDataColumnSidecar &c, const PartialDataColumnGroupId &group, u64 column,
                   const Kzg &setup) {
    auto &root = group.beacon_block_root;
    auto n = c.cells_present_bitmap.count();
    ensure(n || !c.header.empty(), "empty partial column");
    ensure(c.partial_column.size() == n && c.kzg_proofs.size() == n, "partial column dimensions");
    std::span<const Pubkey> keys;
    auto spec = s.at(rules(group.slot));
    if (spec.has(Fork::Gloas)) {
        auto &b = fc.entries[known(root)];
        ensure(b.slot == group.slot, "wrong partial column slot");
        keys = b.state.latest_execution_payload_bid.blob_kzg_commitments.items();
    } else {
        auto prev = partial_headers.find(root);
        if (!c.header.empty()) {
            auto &h = c.header[0];
            ensure(prev == partial_headers.end() || prev->second == h, "conflicting column header");
            auto &m = h.signed_block_header.message;
            ensure(hash_tree_root(s, m) == root, "wrong column block");
            ensure(h.kzg_commitments.size() && h.kzg_commitments.size() <= s.max_blobs(epoch(m.slot)),
                   "wrong commitment count");
            DataColumnSidecar full;
            full.signed_block_header = h.signed_block_header;
            full.kzg_commitments = h.kzg_commitments;
            full.kzg_commitments_inclusion_proof = h.kzg_commitments_inclusion_proof;
            ensure(column_included(s.at(rules(m.slot)), full), "invalid column header proof");
            header(h.signed_block_header);
            prev = partial_headers.insert_or_assign(root, h).first;
        }
        if (!n)
            return;
        require(prev != partial_headers.end(), "missing column header");
        auto slot = prev->second.signed_block_header.message.slot;
        age(slot);
        spec = s.at(rules(slot));
        keys = prev->second.kzg_commitments.items();
    }
    auto subset = chosen(keys, c.cells_present_bitmap);
    DataColumnSidecar part;
    part.index = column;
    part.column = c.partial_column;
    part.kzg_proofs = c.kzg_proofs;
    part.kzg_commitments = std::move(subset);
    if (!spec.has(Fork::Gloas))
        part.signed_block_header = partial_headers.at(root).signed_block_header;
    ensure(setup.column(spec, part, part.kzg_commitments.items()), "invalid partial column proof");
}
namespace {
u64 gas_step(u64 gas) {
    return saturating_sub(gas / 1024, 1);
}
} // namespace
void Gossip::check(const SignedExecutionPayloadEnvelope &x) {
    const auto &e = x.message;
    auto &p = e.payload;
    Group key{p.slot_number, e.beacon_block_root, e.builder_index};
    fresh(!envelopes.contains(key));
    require(p.slot_number >= start(fc.finalized_.epoch), "old envelope");
    auto i = known(e.beacon_block_root);
    auto before = fc.prior_payload(i);
    auto limit =
        fc.entries[before == ForkChoice::none ? i : before].state.latest_execution_payload_bid.gas_limit;
    if (before != ForkChoice::none)
        limit = saturating_add(limit, gas_step(limit));
    ensure(p.transactions.size() <= limit / std::max<u64>(1, s.min_transaction_gas),
           "too many transactions");
    at(i, [&](Step &st) {
        auto req = verify_envelope(st, x, e.beacon_block_root);
        ensure(execution_hash(s, req) == p.block_hash, "incorrect execution block hash");
    });
    envelopes.insert(key);
    gas_limits[p.block_hash] = p.gas_limit;
}
void Gossip::check(const PayloadAttestationMessage &x) {
    const auto &d = x.data;
    auto e = epoch(d.slot);
    ensure(rules(d.slot) >= Fork::Gloas, "pre-Gloas payload attestation");
    Pair key{d.slot, x.validator_index};
    fresh(!payload_voters.contains(key));
    require(izar(e) == izar_now() && within(d.slot), "wrong PTC slot");
    require(fc.entries[known(d.beacon_block_root)].slot == d.slot, "wrong PTC block");
    at(head(), [&](Step &st) {
        const Ptc *members;
        try {
            members = &st.ptc(d.slot);
        } catch (const Invalid &err) {
            throw Ignore(err.what());
        }
        ensure(contains(*members, x.validator_index), "not on PTC");
        sign(st, x.validator_index, message(d, DOMAIN_PTC_ATTESTER, e), x.signature, x.pq_signature);
    });
    payload_voters.insert(key);
}
void Gossip::check(const SignedProposerPreferences &x) {
    auto &p = x.message;
    auto slot = p.proposal_slot, e = epoch(slot);
    auto key = std::pair{slot, p.dependent_root};
    fresh(!preferences.contains(key));
    require(rules(slot) >= Fork::Gloas &&
                time <= saturating_add(start_ms(slot), s.maximum_gossip_clock_disparity),
            "outside preferences window");
    require(!e || e != s.start_of(Fork::Izar), "first Izar epoch");
    auto first = start(saturating_sub(e, s.min_seed_lookahead)), last = saturating_sub(first, 1);
    require(!future(first) && fc.contains(p.dependent_root), "unknown proposer duties");
    auto i = fc.find(p.dependent_root);
    ensure(fc.entries[i].slot <= last, "dependent block too new");
    require(head() == i ||
                std::ranges::any_of(fc.entries,
                                    [&](const auto &b) { return b.parent == i && b.slot > last; }),
            "not the deciding block");
    later(i, first,
          [&](Step &st) { ensure(st.proposer_at(slot) == p.validator_index, "wrong proposer"); });
    at(head(), [&](Step &st) {
        require(st.s.has(Fork::Izar) == izar(e), "unavailable keys");
        sign(st, p.validator_index, message(p, DOMAIN_PROPOSER_PREFERENCES, e), x.signature,
             x.pq_signature);
    });
    preferences.emplace(key, p);
}
void Gossip::check(const SignedExecutionPayloadBid &x) {
    auto &b = x.message;
    BidKey key{b.slot, b.parent_block_hash, b.parent_block_root};
    auto best = bids.find(key);
    require(best == bids.end() || b.value > best->second, "not a better bid");
    require(b.slot && (within(b.slot) || within(b.slot - 1)) &&
                time >= saturating_add(start_ms(b.slot - 1), fc.due(s.payload_attestation_due_bps)),
            "outside bidding window");
    auto e = epoch(b.slot);
    ensure(!b.execution_payment && b.block_hash != b.parent_block_hash &&
               b.blob_kzg_commitments.size() <= s.max_blobs(e),
           "invalid bid");
    require(fc.contains(b.parent_block_root), "unknown bid parent");
    auto i = fc.find(b.parent_block_root);
    auto &parent = fc.entries[i];
    ensure(b.slot > parent.slot, "bid predates parent");
    require(e <= saturating_add(epoch(parent.state.slot), s.min_seed_lookahead), "unknown proposer");
    auto decider = fc.ancestor(i, saturating_sub(start(saturating_sub(e, s.min_seed_lookahead)), 1));
    require(decider != ForkChoice::none, "unknown dependent block");
    auto it = preferences.find({b.slot, fc.entries[decider].root});
    require(it != preferences.end() && b.fee_recipient == it->second.fee_recipient,
            "missing or incompatible preference");
    auto gas = gas_limits.find(b.parent_block_hash);
    require(gas != gas_limits.end(), "unknown parent gas limit");
    auto limit = gas->second, delta = gas_step(limit);
    require(b.gas_limit ==
                std::clamp(it->second.target_gas_limit, limit - delta, saturating_add(limit, delta)),
            "gas limit mismatch");
    auto tip = fc.head();
    auto j = fc.find(tip.root);
    auto &h = fc.entries[j];
    if (h.parent == i && b.parent_block_hash == h.execution_parent) {
        require(h.slot + 1 == b.slot && (!h.timely || fc.equivocation(j)), "cannot replace head");
    } else {
        bool full = tip.status == Branch::Full;
        if (h.slot + 1 == b.slot) {
            usize missing = 0, unavailable = 0;
            for (auto &v : h.votes)
                if (v) {
                    missing += !v->first;
                    unavailable += !v->second;
                }
            full =
                full && h.payload && missing <= h.votes.size() / 2 && unavailable <= h.votes.size() / 2;
        }
        require(i == j && b.parent_block_hash == (full ? h.execution : h.execution_parent),
                "bid not on head");
    }
    at(i,
       [&](Step &st) { ensure(st.randao_mix(st.current_epoch()) == b.prev_randao, "bid randomness"); });
    auto count_key = std::pair{key, b.builder_index};
    auto pos = counts.find(count_key);
    u64 count = pos == counts.end() ? 0 : pos->second;
    later(i, b.slot, [&](Step &st) {
        auto &builder = st.builder(b.builder_index);
        ensure(builder.version == PAYLOAD_BUILDER_VERSION && st.is_active_builder(builder),
               "inactive builder");
        auto pubkey = st.s.has(Fork::Izar) ? as_pubkey(builder.pq_pubkey) : builder.pubkey;
        if (b.parent_block_hash == parent.execution)
            for (auto &req : parent.builder_exits)
                require(req.pubkey != pubkey || req.source_address != builder.execution_address,
                        "builder exiting");
        auto budget = saturating_sub(builder.balance, st.builder_debt(b.builder_index));
        require(count < budget / 1000000000 && st.can_cover(b.builder_index, b.value),
                "insufficient builder balance");
        st.expect_bid_signature(x);
    });
    counts[count_key] = count + 1;
    bids[key] = b.value;
}
} // namespace cl
