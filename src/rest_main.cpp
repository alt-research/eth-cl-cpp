// SPDX-License-Identifier: GPL-3.0-only
// Immutable, root-pinned checkpoint view. No remote access to the filesystem.
#include "cl/node.hpp"
#include <json.hpp>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <iostream>
#include <thread>

namespace {
using namespace cl;
using std::string;
using std::string_view;
using std::to_string;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;

u64 decimal(string_view v) {
    ensure(!v.empty(), "empty integer");
    u64 n{};
    auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    ensure(ec == std::errc{} && end == v.data() + v.size(), "invalid integer");
    return n;
}
Root parse_root(string_view s) {
    ensure(s.size() == 66 && s.starts_with("0x"), "expected a 32-byte root");
    return chunk(unhex(s));
}
string_view split(string_view &s, string_view sep) {
    auto pos = s.find(sep);
    auto value = s.substr(0, pos);
    s = pos == s.npos ? string_view{} : s.substr(pos + sep.size());
    return value;
}
string_view trim(string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}
string lower(string_view s) {
    string t(s);
    for (char &c : t)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    return t;
}

constexpr string_view attester_route = "/eth/v1/validator/duties/attester/";
constexpr string_view proposer_route = "/eth/v1/validator/duties/proposer/";
constexpr string_view proposer_v2_route = "/eth/v2/validator/duties/proposer/";

struct Request {
    string_view path, query;
    string accept;
    unsigned quality(string_view mime) const {
        if (accept.empty())
            return 1000;
        int best = 0;
        unsigned weight = 0;
        string_view list = accept;
        while (!list.empty()) {
            auto item = split(list, ",");
            auto type = trim(split(item, ";"));
            int rank = type == mime ? 3 : type == "application/*" ? 2 : type == "*/*" ? 1 : 0;
            if (rank <= best)
                continue;
            best = rank;
            weight = 1000;
            while (!item.empty()) {
                auto p = trim(split(item, ";"));
                if (!p.starts_with("q="))
                    continue;
                p.remove_prefix(2);
                ensure(!p.empty() && (p.front() == '0' || p.front() == '1') && p.size() <= 5 &&
                           (p.size() == 1 ||
                            (p[1] == '.' && p.substr(2).find_first_not_of(
                                                p.front() == '0' ? "0123456789" : "0") == p.npos)),
                       "invalid quality value");
                weight = p.front() == '1' ? 1000 : 0;
                unsigned scale = 100;
                for (usize i = 2; i < p.size(); ++i) {
                    weight += unsigned(p[i] - '0') * scale;
                    scale /= 10;
                }
            }
        }
        return weight;
    }
    bool accepts(string_view mime) const { return quality(mime) > 0; }
};

struct Response {
    unsigned status = 200;
    string body;
    const Buffer *ssz = nullptr;
    string version;
    bool post_only = false;
    static Response json(const Json &value, unsigned code = 200) {
        Response r;
        r.status = code;
        r.body = value.dump();
        return r;
    }
    static Response error(unsigned code, string_view message) {
        return json({{"code", code}, {"message", message}}, code);
    }
};

Json checkpoint(const Checkpoint &c) {
    return {{"epoch", to_string(c.epoch)}, {"root", hex(c.root)}};
}
Json fork_record(const ForkRecord &f) {
    return {{"previous_version", hex(f.previous_version)},
            {"current_version", hex(f.current_version)},
            {"epoch", to_string(f.epoch)}};
}

string_view validator_status(const Validator &v, u64 balance, u64 epoch) {
    if (v.activation_eligibility_epoch == FAR_FUTURE)
        return "pending_initialized";
    if (v.activation_epoch > epoch)
        return "pending_queued";
    if (v.exit_epoch == FAR_FUTURE)
        return "active_ongoing";
    if (v.exit_epoch > epoch)
        return v.slashed ? "active_slashed" : "active_exiting";
    if (v.withdrawable_epoch > epoch)
        return v.slashed ? "exited_slashed" : "exited_unslashed";
    return balance ? "withdrawal_possible" : "withdrawal_done";
}

struct Snapshot {
    Spec spec;
    Validators validators;
    decltype(BeaconState::balances) balances;
    decltype(BeaconState::randao_mixes) mixes;
    Buffer state_bytes, block_bytes, deposit_bytes;
    Root state_root, block_root;
    BeaconBlockHeader header;
    u64 slot, genesis_time;
    Checkpoint finalized, justified;
    bool optimistic;
    Json genesis, fork, finality, header_data;
    // One reverse lookup per validator. Zero denotes no assignment this epoch.
    std::vector<u32> duty_positions, committee_members;
    std::vector<u64> committee_starts;
    u64 committees_per_slot = 0;
    Root attester_anchor, proposer_anchor;
    Json proposers = Json::array();
    Snapshot(Spec s, const fs::path &path, const Root &expected, const fs::path &block_path)
        : spec(s), state_bytes(read_file(path)) {
        auto state = load_state(spec, state_bytes);
        state_root = hash_tree_root(spec, state);
        ensure(state_root == expected, "trusted state root mismatch");
        slot = state.slot;
        header = state.latest_block_header;
        ensure(header.slot <= slot, "head ahead of checkpoint");
        if (header.state_root == Root{}) {
            ensure(header.slot == slot, "missing head state root");
            header.state_root = state_root;
        }
        block_root = hash_tree_root(spec, header);
        genesis_time = state.genesis_time;
        finalized = state.finalized_checkpoint;
        justified = state.current_justified_checkpoint;
        optimistic = spec.has(Fork::Gloas) || state.latest_execution_payload_header.block_hash != Root{};
        genesis = {{"genesis_time", to_string(genesis_time)},
                   {"genesis_validators_root", hex(state.genesis_validators_root)},
                   {"genesis_fork_version", hex(spec.version(Fork::Phase0))}};
        fork = fork_record(state.fork);
        finality = {{"previous_justified", checkpoint(state.previous_justified_checkpoint)},
                    {"current_justified", checkpoint(justified)},
                    {"finalized", checkpoint(finalized)}};

        // A state alone contains the unsigned header. Never invent the signature.
        if (!block_path.empty())
            load_block(state, block_path);
        index_duties(state);
        validators = std::move(state.validators);
        balances = std::move(state.balances);
        if (spec.has(Fork::Electra))
            deposit_bytes = encode(spec, state.pending_deposits);
        mixes = std::move(state.randao_mixes);
    }
    string public_key(const Validator &v) const {
        return spec.has(Fork::Izar) ? hex(v.pq().pq_pubkey) : hex(v.pubkey);
    }
    void index_duties(BeaconState &state) {
        Shared cache;
        Step step(spec, state, cache);
        const auto epoch = step.current_epoch(), start = step.start_of(epoch);
        const auto &cs = step.committees(epoch);
        // The underflow case in the Beacon API uses the block root, while
        // the internal shuffle cache uses the genesis validators root.
        auto before = [&](u64 epoch) {
            auto boundary = step.start_of(epoch);
            if (boundary)
                return step.block_root_at(boundary - 1);
            return slot ? step.block_root_at(0) : block_root;
        };
        attester_anchor = before(saturating_sub(epoch, spec.min_seed_lookahead));
        proposer_anchor = before(epoch);
        committees_per_slot = cs.per_slot;
        ensure(cs.members.size() <= UINT32_MAX, "too many duties");
        duty_positions.resize(state.validators.size());
        committee_members.reserve(cs.members.size());
        u64 seen = 0;
        for (u64 i = 0; i < spec.slots_per_epoch; ++i) {
            auto current = add(start, i);
            auto id = step.proposer_at(current);
            proposers.push_back({{"slot", to_string(current)},
                                 {"validator_index", to_string(id)},
                                 {"pubkey", public_key(step.validator(id))}});
            for (u64 j = 0; j < cs.per_slot; ++j) {
                committee_starts.push_back(seen);
                for (auto member : cs.get(spec, current, j)) {
                    ensure(member <= UINT32_MAX && member < duty_positions.size() &&
                               !duty_positions[member],
                           "invalid committee assignment");
                    committee_members.push_back(u32(member));
                    duty_positions[member] = u32(++seen);
                }
            }
        }
        committee_starts.push_back(seen);
        ensure(seen == cs.members.size(), "missing committee assignment");
    }
    Response duties(const Root &anchor, const Json &rows) const {
        return Response::json(
            {{"dependent_root", hex(anchor)}, {"execution_optimistic", optimistic}, {"data", rows}});
    }
    void check_epoch(const Request &req, string_view route) const {
        ensure(req.query.empty() &&
                   decimal(req.path.substr(route.size())) == slot / spec.slots_per_epoch,
               "only the checkpoint epoch is available");
    }
    Response attesters(const Request &req, string_view body) const {
        check_epoch(req, attester_route);
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        body = trim(body);
        // Only a flat array of quoted decimal strings is valid. Reject
        // nested containers before the general JSON parser sees them.
        ensure(body.find_first_not_of("0123456789[],\" \t\r\n") == body.npos &&
                   std::count(body.begin(), body.end(), '[') == 1 &&
                   std::count(body.begin(), body.end(), ']') == 1,
               "invalid index array");
        auto indices = Json::parse(body, nullptr, false);
        ensure(indices.is_array() && !indices.empty() && indices.size() <= 2048, "invalid index count");
        std::vector<u64> assigned;
        for (const auto &entry : indices) {
            ensure(entry.is_string(), "expected validator index string");
            const auto &value = entry.get_ref<const string &>();
            auto id = decimal(value);
            ensure(id < validators.size() && to_string(id) == value, "invalid validator index");
            if (duty_positions[id])
                assigned.push_back(id);
        }
        std::sort(assigned.begin(), assigned.end(),
                  [&](u64 a, u64 b) { return duty_positions[a] < duty_positions[b]; });
        assigned.erase(std::unique(assigned.begin(), assigned.end()), assigned.end());
        auto rows = Json::array();
        const auto first = slot - slot % spec.slots_per_epoch;
        for (auto id : assigned) {
            const auto offset = duty_positions[id] - 1;
            auto end = std::upper_bound(committee_starts.begin(), committee_starts.end(), offset);
            auto group = usize(end - committee_starts.begin() - 1);
            auto begin = committee_starts[group];
            rows.push_back({{"pubkey", public_key(validators[id])},
                            {"validator_index", to_string(id)},
                            {"committee_index", to_string(group % committees_per_slot)},
                            {"committee_length", to_string(*end - begin)},
                            {"committees_at_slot", to_string(committees_per_slot)},
                            {"validator_committee_index", to_string(offset - begin)},
                            {"slot", to_string(first + group / committees_per_slot)}});
        }
        return duties(attester_anchor, rows);
    }
    void load_block(BeaconState &state, const fs::path &block_path) {
        ensure(header.slot == slot && slot != 0,
               "--block requires the checkpoint at its nonzero block slot");
        block_bytes = read_file(block_path);
        auto block = decode<SignedBeaconBlock>(spec, block_bytes);
        ensure(block.message.state_root == state_root &&
                   hash_tree_root(spec, block.message) == block_root,
               "signed block does not match checkpoint");
        Shared cache;
        Step step(spec, state, cache);
        step.expect_block_signature(block);
        step.settle();
        Json message = {{"slot", to_string(header.slot)},
                        {"proposer_index", to_string(header.proposer_index)},
                        {"parent_root", hex(header.parent_root)},
                        {"state_root", hex(header.state_root)},
                        {"body_root", hex(header.body_root)}};
        Json signed_header = {{"message", message}};
        if (spec.has(Fork::Izar))
            signed_header["pq_signature"] = hex(block.pq_signature);
        else
            signed_header["signature"] = hex(block.signature);
        header_data = {{"root", hex(block_root)}, {"canonical", true}, {"header", signed_header}};
    }

    bool at_checkpoint(const Checkpoint &c, bool state) const {
        if (slot == 0 && c.epoch == 0 && c.root == Root{})
            return true;
        return c.root == block_root &&
               (!state || (slot % spec.slots_per_epoch == 0 && slot / spec.slots_per_epoch == c.epoch));
    }
    bool matches(string_view id, bool state) const {
        const u64 n = state ? slot : header.slot;
        if (id == "head")
            return true;
        if (id == "genesis")
            return n == 0;
        if (id == "finalized")
            return at_checkpoint(finalized, state);
        if (id == "justified" && state)
            return at_checkpoint(justified, true);
        if (id.starts_with("0x"))
            return parse_root(id) == (state ? state_root : block_root);
        return decimal(id) == n;
    }
    Response view(const Json &data, bool state) const {
        return Response::json({{"data", data},
                               {"execution_optimistic", optimistic},
                               {"finalized", at_checkpoint(finalized, state)}});
    }
    Response committees(string_view query) const {
        std::optional<u64> epoch, selected_slot, index;
        ensure(!query.ends_with("&"), "empty committee filter");
        while (!query.empty()) {
            auto part = split(query, "&");
            auto key = split(part, "=");
            if (key == "epoch" && !epoch)
                epoch = decimal(part);
            else if (key == "slot" && !selected_slot)
                selected_slot = decimal(part);
            else if (key == "index" && !index)
                index = decimal(part);
            else
                throw Invalid("unknown or duplicate committee filter");
        }
        const auto current = slot / spec.slots_per_epoch;
        ensure(!epoch || *epoch == current, "only the checkpoint epoch is available");
        ensure(!selected_slot || *selected_slot / spec.slots_per_epoch == current,
               "slot outside checkpoint epoch");
        ensure(!index || *index < committees_per_slot, "committee index out of range");

        // Encode numeric values directly to avoid allocating a JSON object per
        // validator when a client requests the entire epoch.
        Response response;
        auto &body = response.body;
        body = R"({"execution_optimistic":)";
        body += optimistic ? "true" : "false";
        body += R"(,"finalized":)";
        body += at_checkpoint(finalized, true) ? "true" : "false";
        body += R"(,"data":[)";
        const auto first_slot = slot - slot % spec.slots_per_epoch;
        const auto first = selected_slot ? *selected_slot - first_slot : 0;
        const auto end = selected_slot ? first + 1 : spec.slots_per_epoch;
        const auto limit = index ? *index + 1 : committees_per_slot;
        for (auto offset = first; offset < end; ++offset) {
            for (auto i = index.value_or(0); i < limit; ++i) {
                const auto group = offset * committees_per_slot + i;
                if (body.back() != '[')
                    body += ',';
                body += R"({"index":")" + to_string(i) + R"(","slot":")" +
                        to_string(first_slot + offset) + R"(","validators":[)";
                for (auto j = committee_starts[group]; j < committee_starts[group + 1]; ++j) {
                    if (j != committee_starts[group])
                        body += ',';
                    body += '"';
                    body += to_string(committee_members[j]);
                    body += '"';
                }
                body += "]}";
            }
        }
        body += "]}";
        return response;
    }
    Response validator(string_view id) const {
        const bool izar = spec.has(Fork::Izar);
        u64 i = 0;
        if (id.starts_with("0x")) {
            ensure(id.size() == 98 || (izar && id.size() == 82), "invalid public key length");
            auto bytes = unhex(id);
            View key(bytes);
            if (izar && key.size() == 48) {
                ensure(std::ranges::all_of(key.first(8), [](u8 x) { return x == 0; }),
                       "invalid Izar public key padding");
                key = key.subspan(8);
            }
            for (; i < validators.size(); ++i) {
                const auto &v = validators[i];
                if (std::ranges::equal(izar ? View(v.pq().pq_pubkey) : View(v.pubkey), key))
                    break;
            }
        } else
            i = decimal(id);
        if (i >= validators.size())
            return Response::error(404, "Unknown validator");
        auto &v = validators[i];
        Json record = {{"pubkey", public_key(v)},
                       {"effective_balance", to_string(v.effective_balance)},
                       {"slashed", v.slashed},
                       {"activation_eligibility_epoch", to_string(v.activation_eligibility_epoch)},
                       {"activation_epoch", to_string(v.activation_epoch)},
                       {"exit_epoch", to_string(v.exit_epoch)},
                       {"withdrawable_epoch", to_string(v.withdrawable_epoch)}};
        if (izar) {
            auto &pq = v.pq();
            record["version"] = to_string(pq.version);
            record["vrf_root"] = hex(pq.vrf_root);
            record["execution_address"] = hex(pq.execution_address);
            record["max_effective_balance"] = to_string(pq.max_effective_balance);
        } else {
            record["withdrawal_credentials"] = hex(v.withdrawal_credentials);
        }
        return view({{"index", to_string(i)},
                     {"balance", to_string(balances[i])},
                     {"status", validator_status(v, balances[i], slot / spec.slots_per_epoch)},
                     {"validator", record}},
                    true);
    }
    Response pending_deposits(const Request &req) const {
        if (!spec.has(Fork::Electra))
            return Response::error(400, "Pending deposits require Electra");
        ensure(req.query.empty(), "unexpected deposits query");
        const auto json = req.quality("application/json");
        if (req.quality("application/octet-stream") > json) {
            // An empty queue has a valid zero-byte SSZ encoding.
            Response r;
            r.ssz = &deposit_bytes;
            r.version = names[usize(spec.fork)];
            return r;
        }
        if (!json)
            return Response::error(406, "Request application/json or application/octet-stream");
        const auto version = names[usize(spec.fork)];
        auto rows = Json::array();
        const auto width = Codec<PendingDeposit>::fixed(spec);
        View bytes = deposit_bytes;
        ensure(width && width != dynamic && bytes.size() % width == 0, "invalid pending deposit list");
        while (!bytes.empty()) {
            auto item = decode<PendingDeposit>(spec, bytes.first(width));
            bytes = bytes.subspan(width);
            rows.push_back({{"pubkey", hex(item.pubkey)},
                            {"withdrawal_credentials", hex(item.withdrawal_credentials)},
                            {"amount", to_string(item.amount)},
                            {"signature", hex(item.signature)},
                            {"slot", to_string(item.slot)}});
        }
        Json answer = {{"version", version},
                       {"execution_optimistic", optimistic},
                       {"finalized", at_checkpoint(finalized, true)}};
        answer["data"] = std::move(rows);
        auto r = Response::json(answer);
        r.version = version;
        return r;
    }
    Response binary(const Request &req, const Buffer &bytes) const {
        if (!req.accepts("application/octet-stream"))
            return Response::error(406, "Request application/octet-stream");
        if (bytes.empty())
            return Response::error(404, "Signed block unavailable");
        Response r;
        r.ssz = &bytes;
        r.version = names[usize(spec.fork)];
        return r;
    }
    Response get(const Request &req) const {
        auto path = req.path, query = req.query;
        if (path == "/eth/v1/node/health") {
            u64 status = 206; // Offline EL and no live chain tracking.
            if (!query.empty()) {
                ensure(split(query, "=") == "syncing_status", "unknown health query");
                status = decimal(query);
                ensure(status >= 200 && status <= 599, "invalid response status");
            }
            Response r;
            r.status = unsigned(status);
            return r;
        }
        if (path.starts_with("/eth/v2/debug/beacon/states/")) {
            path.remove_prefix(string_view("/eth/v2/debug/beacon/states/").size());
            if (matches(path, true))
                return binary(req, state_bytes);
            return Response::error(404, "State unavailable");
        }
        if (path.starts_with("/eth/v2/beacon/blocks/")) {
            path.remove_prefix(string_view("/eth/v2/beacon/blocks/").size());
            if (matches(path, false))
                return binary(req, block_bytes);
            return Response::error(404, "Block unavailable");
        }
        constexpr string_view states = "/eth/v1/beacon/states/";
        if (path.starts_with(states)) {
            path.remove_prefix(states.size());
            if (!matches(split(path, "/"), true))
                return Response::error(404, "State unavailable");
            if (path == "pending_deposits")
                return pending_deposits(req);
            if (!req.accepts("application/json"))
                return Response::error(406, "Request application/json");
            if (path == "committees")
                return committees(query);
            if (path.starts_with("validators/"))
                return validator(path.substr(11));
            if (path == "randao") {
                const auto epoch = slot / spec.slots_per_epoch;
                auto selected = epoch;
                if (!query.empty()) {
                    ensure(split(query, "=") == "epoch", "bad epoch query");
                    selected = decimal(query);
                }
                ensure(selected <= epoch && epoch - selected < mixes.size(),
                       "epoch outside state history");
                return view({{"randao", hex(mixes[selected % mixes.size()])}}, true);
            }
            if (path == "root")
                return view({{"root", hex(state_root)}}, true);
            if (path == "fork")
                return view(fork, true);
            if (path == "finality_checkpoints")
                return view(finality, true);
            return Response::error(404, "Unavailable in checkpoint");
        }
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        for (auto route : {proposer_route, proposer_v2_route}) {
            if (path.starts_with(route)) {
                check_epoch(req, route);
                return duties(route == proposer_route ? proposer_anchor : attester_anchor, proposers);
            }
        }
        if (path == "/eth/v1/node/version")
            return Response::json({{"data", {{"version", "eth-cl-cpp/0.1.0 (checkpoint)"}}}});
        if (path == "/eth/v1/node/syncing") {
            using namespace std::chrono;
            auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
            u64 wall = now > 0 && u64(now) / 1000 >= genesis_time
                           ? (u64(now) - genesis_time * 1000) / spec.slot_duration_ms
                           : 0;
            u64 distance = wall > header.slot ? wall - header.slot : 0;
            return Response::json({{"data",
                                    {{"head_slot", to_string(header.slot)},
                                     {"sync_distance", to_string(distance)},
                                     {"is_syncing", distance > 0},
                                     {"is_optimistic", optimistic},
                                     {"el_offline", true}}}});
        }
        if (path == "/eth/v1/config/deposit_contract")
            return Response::json({{"data",
                                    {{"chain_id", to_string(spec.deposit_chain_id)},
                                     {"address", hex(spec.deposit_contract_address)}}}});
        if (path == "/eth/v1/config/fork_schedule") {
            auto result = Json::array();
            auto previous = spec.version(Fork::Phase0);
            for (auto f : FORKS) {
                if (spec.start_of(f) == FAR_FUTURE)
                    continue;
                result.push_back(fork_record({previous, spec.version(f), spec.start_of(f)}));
                previous = spec.version(f);
            }
            return Response::json({{"data", result}});
        }
        if (path == "/eth/v1/beacon/genesis")
            return Response::json({{"data", genesis}});
        if (path.starts_with("/eth/v1/beacon/blocks/")) {
            path.remove_prefix(string_view("/eth/v1/beacon/blocks/").size());
            if (matches(split(path, "/"), false) && path == "root")
                return view({{"root", hex(block_root)}}, false);
        }
        if (path.starts_with("/eth/v1/beacon/headers/")) {
            path.remove_prefix(string_view("/eth/v1/beacon/headers/").size());
            if (matches(path, false) && !header_data.is_null())
                return view(header_data, false);
        }
        if (path == "/eth/v1/beacon/headers") {
            bool match = !header_data.is_null(), slot_seen = false, parent_seen = false;
            while (!query.empty()) {
                auto part = split(query, "&");
                auto key = split(part, "=");
                if (key == "slot" && !slot_seen) {
                    slot_seen = true;
                    match &= decimal(part) == header.slot;
                } else if (key == "parent_root" && !parent_seen) {
                    parent_seen = true;
                    match &= parse_root(part) == header.parent_root;
                } else
                    throw Invalid("bad headers query");
            }
            auto data = Json::array();
            if (match)
                data.push_back(header_data);
            return view(data, false);
        }
        return Response::error(404, "Unavailable in checkpoint");
    }
};

struct Socket {
    int fd;
    explicit Socket(int f) : fd(f) {}
    Socket(const Socket &) = delete;
    ~Socket() {
        if (fd >= 0)
            close(fd);
    }
};
bool send_all(int fd, View bytes) {
    auto end = Clock::now() + std::chrono::minutes(2);
    while (!bytes.empty() && Clock::now() < end) {
        auto n = send(fd, bytes.data(), bytes.size(), 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        bytes = bytes.subspan(usize(n));
    }
    return bytes.empty();
}
View bytes_of(string_view data) {
    return {reinterpret_cast<const u8 *>(data.data()), data.size()};
}
string_view reason(unsigned status) {
    switch (status) {
    case 200:
        return "OK";
    case 206:
        return "Partial Content";
    case 400:
        return "Bad Request";
    case 403:
        return "Forbidden";
    case 404:
        return "Not Found";
    case 405:
        return "Method Not Allowed";
    case 406:
        return "Not Acceptable";
    case 408:
        return "Request Timeout";
    case 413:
        return "Content Too Large";
    case 415:
        return "Unsupported Media Type";
    case 431:
        return "Request Header Fields Too Large";
    case 500:
        return "Internal Server Error";
    case 501:
        return "Not Implemented";
    case 503:
        return "Service Unavailable";
    default:
        return "Checkpoint";
    }
}
void reply(int fd, const Response &r, bool head) {
    View body = r.ssz ? View(*r.ssz) : bytes_of(r.body);
    string headers =
        "HTTP/1.1 " + to_string(r.status) + " " + string(reason(r.status)) +
        "\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    if (r.status != 204 && r.status != 304)
        headers += "Content-Length: " + to_string(body.size()) + "\r\n";
    if (r.status == 405)
        headers += r.post_only ? "Allow: POST\r\n" : "Allow: GET, HEAD\r\n";
    if (!r.version.empty())
        headers += "Eth-Consensus-Version: " + r.version + "\r\n";
    if (r.ssz)
        headers += "Content-Type: application/octet-stream\r\n";
    else if (!body.empty())
        headers += "Content-Type: application/json\r\n";
    headers += "\r\n";
    if (send_all(fd, bytes_of(headers)) && !head)
        send_all(fd, body);
}
Response read_request(int fd, const Snapshot &snapshot, bool &head, u16 port) {
    // Read one bounded request. There is no keepalive or pipelining.
    std::array<char, 16384> input{};
    string_view raw;
    auto end = Clock::now() + std::chrono::seconds(5);
    while (raw.find("\r\n\r\n") == raw.npos) {
        if (raw.size() == input.size())
            return Response::error(431, "Headers too large");
        if (Clock::now() >= end)
            return Response::error(408, "Timeout");
        auto n = recv(fd, input.data() + raw.size(), input.size() - raw.size(), 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return Response::error(408, "No complete request");
        raw = string_view(input.data(), raw.size() + usize(n));
    }
    auto end_headers = raw.find("\r\n\r\n") + 4;
    auto initial = raw.substr(end_headers);
    raw = raw.substr(0, end_headers);
    auto first = split(raw, "\r\n");
    auto method = split(first, " ");
    head = method == "HEAD";
    auto target = split(first, " ");
    ensure((first == "HTTP/1.1" || first == "HTTP/1.0") && target.starts_with("/") &&
               target.find_first_of("\r\n\t#") == target.npos,
           "invalid request");
    Request req;
    req.path = split(target, "?");
    req.query = target;
    ensure(req.path.find("//") == req.path.npos, "empty path component");
    const bool attesters = req.path.starts_with(attester_route);
    if (attesters ? method != "POST" : method != "GET" && !head) {
        auto error = Response::error(405, "Method not allowed");
        error.post_only = attesters;
        return error;
    }
    std::optional<u64> length;
    string_view content_type;
    bool host = false;
    while (raw != "\r\n") {
        auto line = split(raw, "\r\n");
        auto field = split(line, ":");
        ensure(!line.empty() && !field.empty() && field.find_first_of(" \r\n\t") == field.npos,
               "bad header");
        auto name = lower(field);
        auto value = trim(line);
        if (name == "host") {
            ensure(!host, "duplicate host");
            host = true;
            auto addr = lower(split(value, ":"));
            if ((addr != "127.0.0.1" && addr != "localhost") ||
                (!value.empty() && decimal(value) != port))
                return Response::error(403, "Loopback only");
        } else if (name == "accept") {
            if (!req.accept.empty())
                req.accept += ",";
            req.accept += lower(value);
        } else if (name == "content-length") {
            ensure(!length, "duplicate content length");
            length = decimal(value);
        } else if (name == "content-type") {
            ensure(content_type.empty() && !value.empty(), "invalid content type");
            content_type = value;
        } else if (name == "transfer-encoding")
            throw Invalid("unexpected body framing");
    }
    ensure(host || first == "HTTP/1.0", "missing host");
    if (!attesters) {
        ensure(!length.value_or(0) && initial.empty(), "unexpected body");
        return snapshot.get(req);
    }
    ensure(length && *length && initial.size() <= *length, "invalid body length");
    if (*length > 65536)
        return Response::error(413, "Index list too large");
    string body(initial);
    body.resize(*length);
    auto received = initial.size();
    while (received < body.size()) {
        if (Clock::now() >= end)
            return Response::error(408, "Timeout");
        auto n = recv(fd, body.data() + received, body.size() - received, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return Response::error(408, "Incomplete body");
        received += usize(n);
    }
    if (lower(trim(split(content_type, ";"))) != "application/json")
        return Response::error(415, "Expected application/json");
    return snapshot.attesters(req, body);
}

void worker(int server, const Snapshot &snapshot, u16 port) {
    for (;;) {
        Socket peer(accept(server, nullptr, nullptr));
        if (peer.fd < 0) {
            if (errno != EINTR)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }
        timeval timeout{5, 0};
        if (setsockopt(peer.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            setsockopt(peer.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
            continue;
        bool head = false;
        try {
            auto response = read_request(peer.fd, snapshot, head, port);
            reply(peer.fd, response, head);
        } catch (const Invalid &) {
            reply(peer.fd, Response::error(400, "Invalid request"), head);
        } catch (const std::exception &) {
            reply(peer.fd, Response::error(500, "Internal server error"), head);
        }
    }
}

void listen_local(const Snapshot &snapshot, u16 port) {
    Socket server(socket(AF_INET, SOCK_STREAM, 0));
    ensure(server.fd >= 0, "socket failed");
    int enable = 1;
    setsockopt(server.fd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ensure(bind(server.fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0,
           "cannot bind loopback port");
    socklen_t length = sizeof(addr);
    ensure(listen(server.fd, 16) == 0 &&
               getsockname(server.fd, reinterpret_cast<sockaddr *>(&addr), &length) == 0,
           "cannot listen");
    port = ntohs(addr.sin_port);
    std::cout << "http://127.0.0.1:" << port << std::endl;
    std::vector<std::thread> workers;
    for (int i = 0; i < 3; ++i)
        workers.emplace_back(worker, server.fd, std::cref(snapshot), port);
    worker(server.fd, snapshot, port);
}
} // namespace

int main(int argc, char *argv[]) {
    using namespace cl;
    try {
        fs::path path, config, block;
        std::optional<Root> expected;
        u64 port = 5052;
        for (int i = 1; i < argc; ++i) {
            string_view arg = argv[i];
            auto value = [&]() {
                ensure(++i < argc, "missing option value");
                return argv[i];
            };
            if (arg == "--help") {
                std::cout << "beacon-rest --state-root 0x... [--block SIGNED_BLOCK] [--config FILE] "
                             "[--port N] STATE\n";
                return 0;
            }
            if (arg == "--config")
                config = value();
            else if (arg == "--block")
                block = value();
            else if (arg == "--port")
                port = decimal(value());
            else if (arg == "--state-root")
                expected = parse_root(value());
            else {
                ensure(!arg.starts_with("-") && path.empty(), "unknown argument");
                path = arg;
            }
        }
        ensure(!path.empty() && expected && port <= 65535, "see beacon-rest --help");
        std::signal(SIGPIPE, SIG_IGN);
        const Snapshot snapshot(config.empty() ? Spec{} : read_network(text(config)), path, *expected,
                                block);
        listen_local(snapshot, u16(port));
    } catch (const std::exception &e) {
        std::cerr << "beacon-rest " << e.what() << '\n';
        return 1;
    }
}
