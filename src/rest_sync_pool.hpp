// SPDX-License-Identifier: GPL-3.0-only
// Included by rest_main.cpp. A loopback Beacon API publisher owns gossip.
// Only acknowledged messages and signed proofs enter this snapshot.
u64 sync_number(const Json &value) {
    const auto &text = value.get_ref<const string &>();
    const auto n = decimal(text);
    ensure(to_string(n) == text, "invalid sync integer");
    return n;
}

Signature sync_signature(const Json &value) {
    const auto &text = value.get_ref<const string &>();
    Signature signature{};
    ensure(text.starts_with("0x") && text.size() == 2 + 2 * signature.size(),
           "invalid sync signature length");
    const auto bytes = unhex(text);
    std::copy(bytes.begin(), bytes.end(), signature.begin());
    return signature;
}

// Match Gossip::check(SignedContributionAndProof), using the pinned
// checkpoint's registry and next-slot seats in place of a fork-choice store.
void stage_sync_proof(const Snapshot &snap, std::span<const usize> members, const Root &signing,
                      Shared &check, const Json &row, Snapshot::SyncProofs &pending, Json &publish) {
    ensure(row.is_object() && row.size() == 2, "invalid signed contribution fields");
    const auto &message = row.at("message");
    ensure(message.is_object() && message.size() == 3, "invalid contribution proof fields");
    const auto &data = message.at("contribution");
    ensure(data.is_object() && data.size() == 5, "invalid contribution fields");
    const auto &spec = snap.spec;
    SignedContributionAndProof proof;
    auto &p = proof.message;
    auto &c = p.contribution;
    c.slot = sync_number(data.at("slot"));
    c.beacon_block_root = parse_root(data.at("beacon_block_root").get_ref<const string &>());
    ensure(c.slot == snap.slot && c.beacon_block_root == snap.block_root, "wrong sync contribution head");
    c.subcommittee_index = sync_number(data.at("subcommittee_index"));
    ensure(c.subcommittee_index < SYNC_COMMITTEE_SUBNET_COUNT, "invalid sync subcommittee");
    const auto &bits = data.at("aggregation_bits").get_ref<const string &>();
    ensure(bits.starts_with("0x"), "invalid aggregation bits");
    c.aggregation_bits = decode<Bits<Shape::SyncSubcommittee>>(spec, unhex(bits));
    const auto width = c.aggregation_bits.size();
    ensure(width * SYNC_COMMITTEE_SUBNET_COUNT == members.size() && c.aggregation_bits.count(),
           "invalid contribution participants");
    const auto seats = members.subspan(c.subcommittee_index * width, width);
    p.aggregator_index = sync_number(message.at("aggregator_index"));
    ensure(std::ranges::find(seats, p.aggregator_index) != seats.end(), "wrong sync aggregator subnet");
    p.selection_proof = sync_signature(message.at("selection_proof"));
    c.signature = sync_signature(data.at("signature"));
    proof.signature = sync_signature(row.at("signature"));
    const auto key = std::pair{c.subcommittee_index, p.aggregator_index};
    for (const auto *pool : {&snap.published_proofs, &pending})
        if (auto it = pool->find(key); it != pool->end()) {
            ensure(it->second == proof, "conflicting sync contribution");
            return;
        }

    const auto modulo = std::max<u64>(width / TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE, 1);
    ensure(read_slot(sha256(p.selection_proof), 0) % modulo == 0, "sync aggregator not selected");
    const auto &key_bytes = snap.validators[p.aggregator_index].pubkey;
    const auto domain = [&](Bytes<4> purpose) {
        return compute_domain(spec, purpose, spec.version(spec.fork), snap.genesis_validators_root);
    };
    const SyncAggregatorSelectionData selection{c.slot, c.subcommittee_index};
    const auto selection_root = signing_root(spec, selection, domain(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF));
    ensure(check.is_signed(key_bytes, selection_root, p.selection_proof), "invalid sync selection proof");
    const auto outer = signing_root(spec, p, domain(DOMAIN_CONTRIBUTION_AND_PROOF));
    ensure(check.is_signed(key_bytes, outer, proof.signature), "invalid contribution proof signature");
    std::vector<Pubkey> participants;
    for (usize i = 0; i < seats.size(); ++i)
        if (c.aggregation_bits.get(i))
            participants.push_back(snap.validators[seats[i]].pubkey);
    ensure(check.signature_set(participants, signing, c.signature).valid(),
           "invalid aggregate sync signature");

    // A different aggregator may already have covered all of these seats.
    // Verify the envelope first so an invalid row still gets its own error.
    const auto &mask = c.aggregation_bits.bytes;
    for (const auto *pool : {&snap.published_proofs, &pending})
        for (auto it = pool->lower_bound({c.subcommittee_index, 0});
             it != pool->end() && it->first.first == c.subcommittee_index; ++it) {
            const auto &known = it->second.message.contribution.aggregation_bits.bytes;
            if (std::equal(mask.begin(), mask.end(), known.begin(), known.end(),
                           [](u8 a, u8 b) { return (a & b) == a; }))
                return;
        }
    publish.push_back(BlockJson(spec).field(proof));
    pending.emplace(key, std::move(proof));
}

Response submit_sync_messages(const Snapshot &snap, const Request &req, const string &body, u16 port) {
    if (!port)
        return Response::error(501, "No sync publisher configured");
    ensure(req.query.empty() && body.find('\0') == body.npos, "invalid sync message request");
    const auto &spec = snap.spec;
    if (!spec.checks_signatures || snap.head_optimistic || !spec.has(Fork::Altair) ||
        spec.has(Fork::Izar) || snap.wall_time().first != snap.slot)
        return Response::error(503, "Current non-optimistic sync checkpoint required");
    if (snap.header.slot == snap.slot ? snap.header.state_root != snap.state_root
                                     : snap.recent_blocks[(snap.slot - 1) % spec.slots_per_historical_root] !=
                                           snap.block_root)
        return Response::error(503, "Inconsistent sync checkpoint");
    using Event = Json::parse_event_t;
    const bool proofs = req.path == contribution_proofs_route;
    std::array<std::set<string>, 3> fields;
    auto guard = [&](int depth, Event event, Json &key) {
        if (event == Event::array_start)
            ensure(depth == 0, "nested sync message array");
        else if (event == Event::object_start) {
            ensure(depth >= 1 && depth <= (proofs ? 3 : 1), "nested sync message");
            fields[depth - 1].clear();
        } else if (event == Event::key)
            ensure(fields.at(depth - 2).insert(key.get_ref<const string &>()).second,
                   "duplicate sync message field");
        return true;
    };
    const auto rows = Json::parse(body, guard, false);
    ensure(rows.is_array(), "expected sync message array");
    if (rows.size() > 512)
        return Response::error(413, "At most 512 sync messages");
    if (rows.empty())
        return {};

    // The following slot chooses the seats, even on a period boundary.
    const auto members = snap.sync_members(add(snap.slot, 1) / spec.slots_per_epoch);
    const auto domain = compute_domain(spec, DOMAIN_SYNC_COMMITTEE, spec.version(spec.fork),
                                       snap.genesis_validators_root);
    const auto signing = signing_root(spec, snap.block_root, domain);
    Shared check;
    auto failures = Json::array(), publish = Json::array();
    std::unique_lock writer(snap.sync_writer, std::try_to_lock);
    if (!writer)
        return Response::error(503, "Sync publisher busy");
    Snapshot::SyncProofs pending;
    std::map<u64, Signature> signatures;
    if (!proofs)
        signatures = snap.published_sync;
    for (usize i = 0; i < rows.size(); ++i) {
        const auto &row = rows[i];
        try {
            if (proofs) {
                stage_sync_proof(snap, members, signing, check, row, pending, publish);
                continue;
            }
            ensure(row.is_object() && row.size() == 4, "invalid sync message fields");
            ensure(sync_number(row.at("slot")) == snap.slot, "wrong sync slot");
            const auto root = parse_root(row.at("beacon_block_root").get_ref<const string &>());
            ensure(root == snap.block_root, "wrong sync block root");
            const auto id = sync_number(row.at("validator_index"));
            ensure(std::ranges::find(members, id) != members.end(), "not on sync committee");
            const auto signature = sync_signature(row.at("signature"));
            if (auto known = signatures.find(id); known != signatures.end()) {
                ensure(known->second == signature, "conflicting sync signature");
                continue;
            }
            ensure(check.is_signed(snap.validators[id].pubkey, signing, signature),
                   "invalid sync signature");
            signatures.emplace(id, signature);
            publish.push_back(BlockJson(spec).field(SyncCommitteeMessage{snap.slot, root, id, signature}));
        } catch (const Invalid &error) {
            failures.push_back({{"index", i}, {"message", error.what()}});
        } catch (const Json::exception &) {
            failures.push_back({{"index", i}, {"message", "invalid sync message fields"}});
        }
    }
    if (!publish.empty()) {
        Snapshot::SyncContributions result;
        if (!proofs)
            result = snap.render_sync(members, signatures, snap.validators, check, signing);
        if (snap.wall_time().first != snap.slot)
            return Response::error(503, "Sync window expired");
        if (local_post(port, proofs ? contribution_proofs_route : sync_pool_route, publish.dump()) != 200)
            return Response::error(500, "Sync publisher did not acknowledge the batch");
        if (proofs)
            snap.published_proofs.merge(pending);
        else {
            snap.published_sync.swap(signatures);
            std::lock_guard guard(snap.sync_reader);
            snap.sync_contributions.swap(result);
        }
    }
    if (!failures.empty())
        return Response::json({{"code", 400}, {"message", "Invalid sync messages"},
                               {"failures", std::move(failures)}}, 400);
    return {};
}
