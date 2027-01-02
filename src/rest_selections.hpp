// SPDX-License-Identifier: GPL-3.0-only
// Included by rest_main.cpp. A DVT middleware combines partial signatures.
// This listener only returns proofs verified under the full validator keys.
struct Selection {
    u64 validator, slot, subnet;
    Signature proof{};
};

std::vector<Selection> parse_selections(string_view body, bool sync, bool response) {
    ensure(body.find('\0') == body.npos, "invalid selection body");
    using Event = Json::parse_event_t;
    std::array<std::set<string>, 3> fields;
    auto guard = [&](int depth, Event event, Json &value) {
        ensure(depth >= 0 && depth <= (response ? 3 : 2), "nested selection field");
        if (event == Event::object_start) {
            ensure(depth == (response ? 2 : 1) || (response && !depth), "invalid selection row");
            fields[depth].clear();
        } else if (event == Event::array_start)
            ensure(depth == int(response), "invalid selection array");
        else if (event == Event::key)
            ensure(depth && fields[depth - 1].insert(value.get_ref<const string &>()).second,
                   "duplicate selection field");
        else if (event == Event::value)
            ensure(value.is_string(), "expected selection string");
        return true;
    };
    auto number = [](const Json &value) {
        const auto &s = value.get_ref<const string &>();
        const auto n = decimal(s);
        ensure(to_string(n) == s, "invalid selection integer");
        return n;
    };
    std::vector<Selection> result;
    try {
        const auto object = Json::parse(body, guard, false);
        ensure(!response || (object.is_object() && object.size() == 1), "invalid selection response");
        const auto &rows = response ? object.at("data") : object;
        ensure(rows.is_array() && rows.size() <= 512, "expected at most 512 selections");
        for (const auto &row : rows) {
            ensure(row.is_object() && row.size() == (sync ? 4u : 3u), "invalid selection fields");
            Selection item{number(row.at("validator_index")), number(row.at("slot")),
                           sync ? number(row.at("subcommittee_index")) : 0};
            const auto &proof = row.at("selection_proof").get_ref<const string &>();
            ensure(proof.starts_with("0x") && proof.size() == 2 + 2 * item.proof.size(),
                   "invalid selection proof");
            const auto bytes = unhex(proof);
            std::copy(bytes.begin(), bytes.end(), item.proof.begin());
            result.push_back(item);
        }
    } catch (const Json::exception &) {
        throw Invalid("invalid selection JSON");
    }
    return result;
}

Response committee_selections(const Snapshot &snapshot, const Request &req, const string &body, u16 port) {
    if (!port)
        return Response::error(501, "No selection middleware configured");
    ensure(req.query.empty(), "unexpected selection query");
    if (!req.accepts("application/json"))
        return Response::error(406, "Request application/json");
    const bool sync = req.path == sync_selections_route;
    const auto submitted = parse_selections(body, sync, false);
    const auto &spec = snapshot.spec;
    const auto now = snapshot.wall_time().first;
    const auto current = now / spec.slots_per_epoch;
    if (!spec.checks_signatures || snapshot.head_optimistic || snapshot.slot > now ||
        snapshot.slot / spec.slots_per_epoch != current)
        return Response::error(503, "Current non-optimistic checkpoint required");
    if (submitted.empty())
        return Response::json({{"data", Json::array()}});
    const auto epoch = submitted.front().slot / spec.slots_per_epoch;
    ensure(epoch == current || (!sync && epoch == current + 1), "wrong selection epoch");
    ensure(epoch < spec.unsupported_epoch && epoch < spec.start_of(Fork::Izar),
           "BLS selections unavailable");
    const auto &schedule = snapshot.assignments(epoch);
    std::vector<usize> seats;
    if (sync)
        seats = snapshot.sync_members(add(now, 1) / spec.slots_per_epoch);
    std::set<std::pair<u64, u64>> seen;
    for (const auto &s : submitted) {
        ensure(s.validator < snapshot.validators.size() && s.slot / spec.slots_per_epoch == epoch &&
                   seen.emplace(s.validator, s.subnet).second, "invalid or duplicate selection duty");
        if (sync) {
            ensure(s.slot == now && s.subnet < SYNC_COMMITTEE_SUBNET_COUNT, "wrong sync duty");
            const auto width = seats.size() / SYNC_COMMITTEE_SUBNET_COUNT;
            auto part = std::span<const usize>(seats).subspan(width * s.subnet, width);
            ensure(std::ranges::find(part, s.validator) != part.end(), "not on sync subcommittee");
        } else {
            const auto position = schedule.duty_positions.at(s.validator);
            const auto begin = (s.slot % spec.slots_per_epoch) * schedule.committees_per_slot;
            ensure(position > schedule.committee_starts.at(begin) &&
                       position <= schedule.committee_starts.at(begin + schedule.committees_per_slot),
                   "wrong attestation duty");
        }
    }

    // Partial proofs are opaque to the beacon node. A successful response
    // must bind every combined proof to the original duty, in order.
    string result;
    const auto code = local_post(port, sync ? sync_selections_route : beacon_selections_route, body, &result);
    if (code == 400 || code == 501 || code == 503)
        return Response::error(unsigned(code), "Selection middleware rejected request");
    if (code != 200)
        return Response::error(500, "Selection middleware failed");
    const auto fork = spec.fork_at(epoch);
    const auto network = spec.at(fork);
    const auto purpose = sync ? DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF : DOMAIN_SELECTION_PROOF;
    const auto domain = compute_domain(network, purpose, spec.version(fork), snapshot.genesis_validators_root);
    Shared check;
    auto data = Json::array();
    try {
        const auto combined = parse_selections(result, sync, true);
        ensure(combined.size() == submitted.size(), "wrong selection count");
        for (usize i = 0; i < combined.size(); ++i) {
            const auto &s = combined[i], &original = submitted[i];
            ensure(s.validator == original.validator && s.slot == original.slot && s.subnet == original.subnet,
                   "unexpected selection duty");
            const auto message = sync
                ? signing_root(network, SyncAggregatorSelectionData{s.slot, s.subnet}, domain)
                : signing_root(network, s.slot, domain);
            ensure(check.is_signed(snapshot.validators[s.validator].pubkey, message, s.proof),
                   "invalid combined selection proof");
            Json row{{"validator_index", to_string(s.validator)}, {"slot", to_string(s.slot)},
                     {"selection_proof", hex(s.proof)}};
            if (sync)
                row["subcommittee_index"] = to_string(s.subnet);
            data.push_back(std::move(row));
        }
    } catch (const Invalid &) {
        return Response::error(500, "Invalid selection middleware response");
    }
    const auto after = snapshot.wall_time().first;
    if ((sync && now != after) || current != after / spec.slots_per_epoch)
        return Response::error(503, "Selection window expired");
    return Response::json({{"data", std::move(data)}});
}
