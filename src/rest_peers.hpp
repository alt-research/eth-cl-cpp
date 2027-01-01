// SPDX-License-Identifier: GPL-3.0-only
// Immutable local peer observations. ENRs authenticate addresses and peer IDs,
// while connection state and direction come from the operator's capture.
struct PeerSnapshot {
    static constexpr std::array<string_view, 4> states{
        "disconnected", "connecting", "connected", "disconnecting"};
    static bool valid(string_view value, bool state) {
        return state ? std::ranges::find(states, value) != states.end()
                     : value == "inbound" || value == "outbound";
    }
    Json rows;
    Json counts = Json::object();

    explicit PeerSnapshot(const fs::path &path) {
        ensure(fs::is_regular_file(path) && fs::file_size(path) <= 4 * 1024 * 1024,
               "invalid peer snapshot file");
        using Event = Json::parse_event_t;
        std::array<std::set<string>, 4> keys;
        auto check = [&](int depth, Event event, Json &value) {
            ensure(depth <= 3 && (depth < 3 || event != Event::object_start), "nested peer snapshot");
            if (event == Event::object_start)
                keys.at(depth + 1).clear();
            if (event == Event::key)
                ensure(keys.at(depth).insert(value.get<string>()).second, "duplicate peer field");
            return true;
        };
        auto input = Json::parse(text(path), check, false);
        ensure(input.is_object() && input.size() == 2 && input.contains("data") &&
                   input["data"].is_array() && input["data"].size() <= 4096 &&
                   input.contains("meta") && input["meta"].is_object() &&
                   input["meta"].size() == 1 && input["meta"]["count"].is_number_unsigned() &&
                   input["meta"]["count"].get<u64>() == input["data"].size(),
               "invalid peer snapshot");
        rows = std::move(input["data"]);
        std::set<string> ids;
        std::map<string, usize> totals;
        for (const auto &peer : rows) {
            ensure(peer.is_object() && peer.size() == 5, "invalid peer record");
            for (auto key : {"peer_id", "enr", "last_seen_p2p_address", "state", "direction"})
                ensure(peer.contains(key) && peer[key].is_string(), "missing peer field");
            const auto enr = Enr::parse(peer["enr"].get_ref<const string &>());
            const auto id = enr.peer_id();
            const auto addresses = enr.multiaddrs();
            ensure(peer["peer_id"] == id && ids.insert(id).second &&
                       std::ranges::find(addresses, peer["last_seen_p2p_address"].get_ref<const string &>()) !=
                           addresses.end(), "duplicate or inconsistent peer identity");
            const auto &state = peer["state"].get_ref<const string &>();
            ensure(valid(state, true) && valid(peer["direction"].get_ref<const string &>(), false),
                   "invalid peer connection");
            ++totals[state];
        }
        for (auto state : states)
            counts[string(state)] = to_string(totals[string(state)]);
    }

    static Response list(const std::optional<PeerSnapshot> &snapshot, string_view query) {
        std::set<string_view> status, direction;
        ensure(!query.ends_with('&'), "trailing peer filter");
        while (!query.empty()) {
            auto values = split(query, "&");
            const auto key = split(values, "=");
            ensure((key == "state" || key == "direction") && !values.empty(), "invalid peer filter");
            const bool state = key == "state";
            while (!values.empty()) {
                const auto value = query_item(values);
                ensure(valid(value, state) && (state ? status : direction).insert(value).second,
                       "invalid or duplicate peer filter");
            }
        }
        if (!snapshot)
            return Response::error(503, "Peer snapshot unavailable");
        auto selected = Json::array();
        for (const auto &peer : snapshot->rows)
            if ((status.empty() || status.contains(peer["state"].get_ref<const string &>())) &&
                (direction.empty() || direction.contains(peer["direction"].get_ref<const string &>())))
                selected.push_back(peer);
        const auto count = selected.size();
        return Response::json({{"data", std::move(selected)}, {"meta", {{"count", count}}}});
    }
};
