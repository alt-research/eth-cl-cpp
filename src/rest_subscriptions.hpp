// SPDX-License-Identifier: GPL-3.0-only
// Included by rest_main.cpp. The network service owns discovery and topic
// membership. Validate the entire batch before asking it to change subnets.
Response committee_subscriptions(const Snapshot &snapshot, const Request &req, const string &body,
                                 u16 port) {
    if (!port)
        return Response::error(501, "No subnet service configured");
    ensure(req.query.empty() && body.find('\0') == body.npos, "invalid subscription request");
    const bool sync = req.path == sync_subscriptions_route;
    const auto &spec = snapshot.spec;
    const auto now = snapshot.wall_time().first;
    const auto current = now / spec.slots_per_epoch;
    if (snapshot.slot > now || snapshot.slot / spec.slots_per_epoch != current)
        return Response::error(503, "Current checkpoint required");

    using Event = Json::parse_event_t;
    std::set<string> fields;
    auto guard = [&](int depth, Event event, Json &value) {
        if (event == Event::object_start) {
            ensure(depth == 1, "expected subscription row");
            fields.clear();
        } else if (event == Event::array_start)
            ensure(depth == 0 || (sync && depth == 2), "nested subscription array");
        else if (event == Event::key)
            ensure(fields.insert(value.get_ref<const string &>()).second,
                   "duplicate subscription field");
        return true;
    };
    auto number = [](const Json &value) {
        const auto &s = value.get_ref<const string &>();
        const auto n = decimal(s);
        ensure(to_string(n) == s, "invalid subscription integer");
        return n;
    };
    std::set<std::pair<u64, u64>> seen;
    std::map<u64, std::vector<usize>> committees;
    try {
        const auto rows = Json::parse(body, guard, false);
        ensure(rows.is_array() && rows.size() <= 2048, "expected at most 2048 subscriptions");
        if (rows.empty())
            return {};
        for (const auto &row : rows) {
            ensure(row.is_object() && row.size() == (sync ? 3u : 5u), "invalid subscription fields");
            const auto id = number(row.at("validator_index"));
            ensure(id < snapshot.validators.size(), "unknown subscription validator");
            if (sync) {
                // until_epoch is exclusive. At a boundary, its predecessor
                // still belongs to the committee that is about to rotate.
                const auto until = number(row.at("until_epoch"));
                ensure(until > current && until <= spec.unsupported_epoch, "invalid sync expiry");
                const auto period = divide(until - 1, spec.epochs_per_sync_committee_period);
                ensure(seen.emplace(id, period).second, "duplicate sync duty");
                auto [it, inserted] = committees.try_emplace(period);
                if (inserted)
                    it->second = snapshot.sync_members(until - 1);
                const auto &members = it->second;
                const auto &indices = row.at("sync_committee_indices");
                ensure(indices.is_array() && !indices.empty() && indices.size() <= members.size(),
                       "invalid sync seats");
                std::set<u64> seats;
                for (const auto &entry : indices) {
                    const auto seat = number(entry);
                    ensure(seat < members.size() && members[seat] == id && seats.insert(seat).second,
                           "invalid or repeated sync seat");
                }
            } else {
                const auto slot = number(row.at("slot"));
                const auto epoch = slot / spec.slots_per_epoch;
                ensure(slot >= now && seen.emplace(id, epoch).second, "expired or duplicate duty");
                const auto &schedule = snapshot.assignments(epoch);
                const auto per_slot = schedule.committees_per_slot;
                const auto index = number(row.at("committee_index"));
                ensure(index < per_slot && number(row.at("committees_at_slot")) == per_slot &&
                           row.at("is_aggregator").is_boolean(), "invalid committee subscription");
                const auto group = (slot % spec.slots_per_epoch) * per_slot + index;
                const auto position = schedule.duty_positions.at(id);
                ensure(position > schedule.committee_starts.at(group) &&
                           position <= schedule.committee_starts.at(group + 1), "wrong beacon duty");
            }
        }
    } catch (const Json::exception &) {
        throw Invalid("invalid subscription JSON");
    }
    // Keep distinct validator IDs even for identical subnets. The service
    // needs all of them to track attached validators and custody demand.
    const auto path = sync ? sync_subscriptions_route : beacon_subscriptions_route;
    const auto code = local_post(port, path, body);
    if (code == 400 || code == 503)
        return Response::error(unsigned(code), "Subnet service rejected subscriptions");
    if (code != 200)
        return Response::error(500, "Subnet service did not acknowledge subscriptions");
    return {};
}
