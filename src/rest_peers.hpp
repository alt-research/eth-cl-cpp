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
    std::map<string, usize, std::less<>> by_id;

    static Json read_snapshot(const fs::path &path, usize limit) {
        ensure(fs::is_regular_file(path) && fs::file_size(path) <= limit,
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
        return Json::parse(text(path), check, false);
    }

    explicit PeerSnapshot(const fs::path &path) {
        auto input = read_snapshot(path, 4 * 1024 * 1024);
        ensure(input.is_object() && input.size() == 2 && input.contains("data") &&
                   input["data"].is_array() && input["data"].size() <= 4096 &&
                   input.contains("meta") && input["meta"].is_object() &&
                   input["meta"].size() == 1 && input["meta"]["count"].is_number_unsigned() &&
                   input["meta"]["count"].get<u64>() == input["data"].size(),
               "invalid peer snapshot");
        rows = std::move(input["data"]);
        std::map<string, usize> totals;
        for (const auto &peer : rows) {
            ensure(peer.is_object() && peer.size() == 5, "invalid peer record");
            for (auto key : {"peer_id", "enr", "last_seen_p2p_address", "state", "direction"})
                ensure(peer.contains(key) && peer[key].is_string(), "missing peer field");
            const auto enr = Enr::parse(peer["enr"].get_ref<const string &>());
            const auto id = enr.peer_id();
            const auto addresses = enr.multiaddrs();
            ensure(peer["peer_id"] == id && by_id.emplace(id, by_id.size()).second &&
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

    // The metadata sequence is independent of the ENR sequence. Require the
    // captured value and reconstruct the other fields from the signed record.
    static string identity(const fs::path &path, const Spec &s, u64 epoch, const Root &genesis,
                           const std::optional<PeerSnapshot> &peers) {
        const auto input = read_snapshot(path, 16384);
        ensure(input.is_object() && input.size() == 1 && input.contains("data"),
               "expected an identity snapshot");
        const auto &data = input.at("data");
        ensure(data.is_object() && data.contains("enr") && data.at("enr").is_string() &&
                   data.contains("metadata") && data.at("metadata").is_object(),
               "missing identity ENR or metadata");
        const auto &meta = data.at("metadata");
        ensure(meta.contains("seq_number") && meta.at("seq_number").is_string(),
               "missing metadata sequence number");
        const auto &seq = meta.at("seq_number").get_ref<const string &>();
        ensure(seq == to_string(decimal(seq)), "noncanonical metadata sequence number");
        const auto &encoded = data.at("enr").get_ref<const string &>();
        const auto record = Enr::parse(encoded);
        ensure(enr_match(record, s, epoch, genesis) != EnrMatch::Incompatible,
               "identity ENR does not match checkpoint fork digest");
        ensure(enr_metadata_valid(record, s, epoch), "invalid identity ENR metadata");
        const auto id = record.peer_id();
        ensure(!peers || !peers->by_id.contains(id), "identity appears in its own peer list");
        Json metadata = {{"seq_number", seq}, {"attnets", hex(record.attnets)}};
        if (s.has(Fork::Altair) && !s.has(Fork::Izar)) {
            ensure(record.syncnets.has_value(), "missing identity ENR syncnets");
            metadata["syncnets"] = hex(Bytes<1>{*record.syncnets});
        }
        if (s.has(Fork::Fulu)) {
            ensure(record.custody_group_count.has_value(), "missing identity custody group count");
            metadata["custody_group_count"] = to_string(*record.custody_group_count);
        }
        Json verified = {{"peer_id", id}, {"enr", encoded}, {"p2p_addresses", record.multiaddrs()},
                         {"discovery_addresses", record.discovery_addresses()}, {"metadata", metadata}};
        // Accept a compact capture or a full response. Never echo unknown
        // fields, unverified addresses, or contradictory subnet claims.
        for (const auto &[key, value] : meta.items())
            ensure(metadata.contains(key) && value == metadata.at(key), "identity metadata mismatch");
        for (const auto &[key, value] : data.items()) {
            if (key == "metadata")
                continue;
            ensure(verified.contains(key), "unknown identity field");
            const auto &expected = verified.at(key);
            if (expected.is_array())
                ensure(value.is_array() && value.size() == expected.size() &&
                           std::is_permutation(value.begin(), value.end(), expected.begin()),
                       "identity address mismatch");
            else
                ensure(value == expected, "identity peer ID mismatch");
        }
        return Json{{"data", std::move(verified)}}.dump();
    }

    // Beacon APIs use bare base58btc libp2p multihashes. Distinguish an
    // unknown but well-formed ID from a decoding error. Bound the conversion
    // to a one-byte code, one-byte size, and at most 42 inline key bytes.
    static bool valid_id(string_view id) {
        constexpr string_view digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        if (id.empty() || id.size() > 61)
            return false;
        std::array<u8, 44> bytes{};
        usize size = 0;
        const auto zeros = id.find_first_not_of('1');
        if (zeros == id.npos || zeros > 1)
            return false;
        id.remove_prefix(zeros);
        for (const char ch : id) {
            auto carry = digits.find(ch);
            if (carry == digits.npos)
                return false;
            for (usize i = 0; i < size; ++i) {
                carry += 58u * bytes[i];
                bytes[i] = u8(carry);
                carry >>= 8;
            }
            if (carry) {
                if (size + zeros == bytes.size())
                    return false;
                bytes[size++] = u8(carry);
            }
        }
        // Digits above produce little-endian bytes. A leading '1' adds
        // the zero code of an identity multihash at the high end.
        size += zeros;
        if (size < 3 || bytes[size - 2] != size - 2)
            return false;
        return bytes[size - 1] == 0 || (bytes[size - 1] == 0x12 && size == 34);
    }

    static Response detail(const std::optional<PeerSnapshot> &snapshot, string_view id, string_view query) {
        ensure(query.empty(), "unexpected peer query");
        if (snapshot) {
            // Indexed IDs were derived from signature-checked ENRs at load.
            auto entry = snapshot->by_id.find(id);
            if (entry != snapshot->by_id.end())
                return Response::json({{"data", snapshot->rows.at(entry->second)}});
        }
        ensure(valid_id(id), "invalid peer ID");
        return snapshot ? Response::error(404, "Peer not found")
                        : Response::error(503, "Peer snapshot unavailable");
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
