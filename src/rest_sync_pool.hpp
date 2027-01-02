// SPDX-License-Identifier: GPL-3.0-only
// Included by rest_main.cpp. A loopback Beacon API publisher owns gossip on
// every assigned subnet. Only acknowledged messages enter this snapshot.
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
    std::set<string> fields;
    auto guard = [&](int depth, Event event, Json &key) {
        if (event == Event::array_start)
            ensure(depth == 0, "nested sync message array");
        else if (event == Event::object_start) {
            ensure(depth == 1, "nested sync message");
            fields.clear();
        } else if (event == Event::key)
            ensure(fields.insert(key.get_ref<const string &>()).second, "duplicate sync message field");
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
    auto number = [](const Json &value) {
        const auto &text = value.get_ref<const string &>();
        const auto n = decimal(text);
        ensure(to_string(n) == text, "invalid sync integer");
        return n;
    };
    Shared check;
    auto failures = Json::array(), publish = Json::array();
    std::unique_lock writer(snap.sync_writer, std::try_to_lock);
    if (!writer)
        return Response::error(503, "Sync publisher busy");
    auto signatures = snap.published_sync;
    for (usize i = 0; i < rows.size(); ++i) {
        const auto &row = rows[i];
        try {
            ensure(row.is_object() && row.size() == 4, "invalid sync message fields");
            ensure(number(row.at("slot")) == snap.slot, "wrong sync slot");
            const auto root = parse_root(row.at("beacon_block_root").get_ref<const string &>());
            ensure(root == snap.block_root, "wrong sync block root");
            const auto id = number(row.at("validator_index"));
            ensure(std::ranges::find(members, id) != members.end(), "not on sync committee");
            const auto &text = row.at("signature").get_ref<const string &>();
            Signature signature{};
            ensure(text.starts_with("0x") && text.size() == 2 + 2 * signature.size(),
                   "invalid sync signature length");
            const auto bytes = unhex(text);
            std::copy(bytes.begin(), bytes.end(), signature.begin());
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
        auto result = snap.render_sync(members, signatures, snap.validators, check, signing);
        if (snap.wall_time().first != snap.slot)
            return Response::error(503, "Sync window expired");
        if (local_post(port, sync_pool_route, publish.dump()) != 200)
            return Response::error(500, "Sync publisher did not acknowledge the batch");
        snap.published_sync.swap(signatures);
        std::lock_guard guard(snap.sync_reader);
        snap.sync_contributions.swap(result);
    }
    if (!failures.empty())
        return Response::json({{"code", 400}, {"message", "Invalid sync messages"},
                               {"failures", std::move(failures)}}, 400);
    return {};
}
