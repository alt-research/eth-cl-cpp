// SPDX-License-Identifier: GPL-3.0-only
// Included by rest_main.cpp. Keep evidence local to its verified snapshot.
Response published_proposer_slashings(const Snapshot &snap, const Request &req) {
    ensure(req.query.empty(), "unexpected proposer slashing query");
    if (!req.accepts("application/json"))
        return Response::error(406, "Request application/json");
    Response result;
    result.body = R"({"data":[)";
    std::lock_guard lock(snap.slashing_reader);
    for (const auto &[id, row] : snap.published_slashings) {
        if (result.body.back() != '[')
            result.body += ',';
        result.body += row;
    }
    result.body += "]}";
    return result;
}

ProposerSlashing parse_proposer_slashing(const Spec &spec, const string &body) {
    ensure(body.find('\0') == body.npos, "invalid proposer slashing body");
    using Event = Json::parse_event_t;
    std::array<std::set<string>, 3> keys;
    auto guard = [&](int depth, Event event, Json &value) {
        if (event == Event::object_start) {
            ensure(depth >= 0 && depth < 3, "nested proposer slashing field");
            keys[depth].clear();
        } else if (event == Event::key)
            ensure(keys.at(depth - 1).insert(value.get_ref<const string &>()).second,
                   "duplicate proposer slashing field");
        else if (event == Event::array_start || (event == Event::value && !value.is_string()))
            throw Invalid("invalid proposer slashing value");
        return true;
    };
    auto number = [](const Json &value) {
        const auto &text = value.get_ref<const string &>();
        const auto n = decimal(text);
        ensure(text == to_string(n), "invalid proposer slashing integer");
        return n;
    };
    auto header = [&](const Json &row) {
        ensure(row.is_object() && row.size() == 2, "invalid signed header fields");
        const auto &message = row.at("message");
        ensure(message.is_object() && message.size() == 5, "invalid block header fields");
        SignedBeaconBlockHeader result;
        auto &h = result.message;
        h.slot = number(message.at("slot"));
        h.proposer_index = number(message.at("proposer_index"));
        h.parent_root = parse_root(message.at("parent_root").get_ref<const string &>());
        h.state_root = parse_root(message.at("state_root").get_ref<const string &>());
        h.body_root = parse_root(message.at("body_root").get_ref<const string &>());
        auto read = [&](const char *name, auto &signature) {
            const auto &text = row.at(name).get_ref<const string &>();
            ensure(text.starts_with("0x") && text.size() == 2 + 2 * signature.size(),
                   "invalid proposer signature length");
            const auto bytes = unhex(text);
            std::copy(bytes.begin(), bytes.end(), signature.begin());
        };
        if (spec.has(Fork::Izar))
            read("pq_signature", result.pq_signature);
        else
            read("signature", result.signature);
        return result;
    };
    try {
        const auto row = Json::parse(body, guard, false);
        ensure(row.is_object() && row.size() == 2, "expected one proposer slashing");
        return {header(row.at("signed_header_1")), header(row.at("signed_header_2"))};
    } catch (const Json::exception &) {
        throw Invalid("invalid proposer slashing JSON");
    }
}

Response submit_proposer_slashing(const Snapshot &snap, const Request &req, const string &body, u16 port) {
    ensure(req.query.empty(), "unexpected proposer slashing query");
    const auto &spec = snap.spec;
    auto current = [&] {
        const auto now = snap.wall_time().first;
        return spec.checks_signatures && snap.slot <= now &&
               snap.slot / spec.slots_per_epoch == now / spec.slots_per_epoch;
    };
    if (!current())
        return Response::error(503, "Current epoch checkpoint required");
    const auto proof = parse_proposer_slashing(spec, body);
    std::unique_lock writer(snap.slashing_writer, std::try_to_lock);
    if (!writer)
        return Response::error(503, "Slashing publisher busy");

    // Match gossip validation with a shared registry. The read-only check
    // needs only the slot, fork record, genesis root and validator rows.
    BeaconState basis;
    basis.slot = snap.slot;
    basis.fork = snap.signing_fork;
    basis.genesis_validators_root = snap.genesis_validators_root;
    basis.validators = snap.validators;
    Shared cache;
    Step step(spec, basis, cache);
    const auto id = step.check_proposer_slashing(proof);
    step.settle();
    if (snap.published_slashings.contains(id))
        return {};
    if (snap.published_slashings.size() >= 1024)
        return Response::error(503, "Proposer slashing pool full");

    // Prepare the map node before the external call. Readers can still
    // inspect prior evidence while the publisher handles this submission.
    std::map<u64, string> pending;
    pending.emplace(id, BlockJson(spec).field(proof).dump());
    if (!current())
        return Response::error(503, "Slashing epoch expired");
    if (local_post(port, slashing_route, pending.begin()->second) != 200)
        return Response::error(500, "Publisher did not acknowledge the proposer slashing");
    std::lock_guard lock(snap.slashing_reader);
    snap.published_slashings.merge(pending);
    return {};
}
