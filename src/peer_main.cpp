// SPDX-License-Identifier: GPL-3.0-only
#include "cl/discovery.hpp"
#include "http.hpp"
#include "peer_cache.hpp"
#include <json.hpp>
#include <charconv>
#include <future>
#include <iostream>
#include <set>

using namespace cl;
namespace {
using peer_cache::Cache;
using peer_cache::line;
using peer_cache::read_bounded;
using Json = nlohmann::json;
using std::string;
using std::string_view;
constexpr usize max_records = 2 * PeerDirectory::max_capacity;

u64 decimal(string_view v) {
    u64 n = 0;
    auto parsed = std::from_chars(v.data(), v.data() + v.size(), n);
    ensure(parsed.ec == std::errc{} && parsed.ptr == v.data() + v.size(), "invalid unsigned integer");
    return n;
}
std::vector<u16> distances(string_view list) {
    std::vector<u16> out;
    for (;;) {
        auto comma = list.find(',');
        auto d = decimal(list.substr(0, comma));
        ensure(d <= 256 && std::ranges::find(out, d) == out.end(),
               "invalid or duplicate discovery distance");
        out.push_back(u16(d));
        if (comma == list.npos)
            return out;
        list.remove_prefix(comma + 1);
    }
}
string_view trim(string_view v) {
    auto start = v.find_first_not_of(" \t\r");
    if (start == v.npos)
        return {};
    return v.substr(start, v.find_last_not_of(" \t\r") + 1 - start);
}

struct Imports {
    PeerDirectory &dir;
    usize total = 0, duplicates = 0, conflicts = 0, stale = 0, replaced = 0;
    void add(string_view text) {
        ensure(++total <= max_records, "too many input records");
        switch (dir.add(text)) {
        case PeerUpdate::Added:
            break;
        case PeerUpdate::Replaced:
            ++replaced;
            break;
        case PeerUpdate::Duplicate:
            ++duplicates;
            break;
        case PeerUpdate::Conflict:
            ++conflicts;
            break;
        case PeerUpdate::Stale:
            ++stale;
            break;
        case PeerUpdate::Full:
            throw Invalid("peer directory full");
        }
    }
    void file(const fs::path &path) {
        const auto raw = read_bounded(path, 8u << 20);
        string_view rows(raw);
        auto before = total;
        while (!rows.empty()) {
            auto value = trim(line(rows));
            auto comment = value.find('#');
            if (comment != value.npos) {
                ensure(!comment || value[comment - 1] == ' ' || value[comment - 1] == '\t',
                       "invalid inline comment");
                value = trim(value.substr(0, comment));
            }
            if (value.empty())
                continue;
            if (value.starts_with("- ") || value.starts_with("-\t"))
                value = trim(value.substr(2));
            if (value.size() >= 2 && (value.front() == '\'' || value.front() == '"') &&
                value.front() == value.back())
                value = value.substr(1, value.size() - 2);
            add(value);
        }
        ensure(total != before, "no ENRs in peer input");
    }
    void beacon(string url) {
        ensure((url.starts_with("https://") || url.starts_with("http://")) && url.size() <= 2048 &&
                   url.find_first_of("@?#\\") == url.npos &&
                   std::all_of(url.begin(), url.end(), [](unsigned char c) { return c > 32 && c < 127; }),
               "invalid Beacon API base URL");
        const auto host = url.find("://") + 3;
        ensure(host < url.size() && url[host] != '/', "missing Beacon API host");
        while (url.ends_with('/'))
            url.pop_back();
        string text;
        try {
            Http http;
            auto bytes = http.request(url + "/eth/v1/node/identity", false, {}, {}, false, 15000,
                                      nullptr, 256u << 10);
            auto response = Json::parse(bytes.begin(), bytes.end());
            const auto &data = response.at("data");
            text = data.at("enr").get<string>();
            // Only endpoints carried in the authenticated ENR survive. The
            // response's unsigned address lists cannot override this record.
            ensure(data.at("peer_id") == Enr::parse(text).peer_id(), "identity mismatch");
        } catch (const std::exception &) {
            throw Invalid("could not verify Beacon API identity");
        }
        add(text);
    }
};

Json import_lookup(Imports &inputs, const string &seed, const discovery::Result &result) {
    // Keep both signed witnesses if the responder returned different
    // content at the seed's sequence. The directory quarantines that ID.
    if (std::ranges::find(result.records, seed) == result.records.end())
        inputs.add(seed);
    for (const auto &record : result.records)
        inputs.add(record);
    return {{"node_id", hex(result.node_id)}, {"sequence", std::to_string(result.sequence)},
            {"packets", result.packets}, {"records", result.records.size()}};
}

Json discover(Imports &inputs, const std::vector<string> &seeds, const discovery::Query &query) {
    const auto targets = discovery::checked_seeds(seeds, query);
    const auto &entries = inputs.dir.entries();
    for (usize i = 0; i < targets.size(); ++i) {
        const auto &remote = targets[i];
        if (auto it = entries.find(remote.node_id); it != entries.end()) {
            const auto &known = it->second;
            ensure(remote.sequence > known.enr.sequence || (!known.conflicted && known.text == seeds[i]),
                   "stale or conflicting discovery seed");
        }
    }
    if (seeds.size() == 1)
        return import_lookup(inputs, seeds.front(), discovery::lookup(seeds.front(), query));

    // Workers own independent sessions and deadlines. Only the caller
    // merges complete results, in argument order regardless of arrival.
    std::vector<std::future<discovery::Result>> jobs;
    for (const auto &seed : seeds)
        jobs.push_back(std::async(std::launch::async, discovery::lookup, seed, query));
    Json attempts = Json::array();
    usize succeeded = 0;
    for (usize i = 0; i < jobs.size(); ++i) {
        discovery::Result result;
        try {
            result = jobs[i].get();
        } catch (const Invalid &error) {
            attempts.push_back({{"node_id", hex(targets[i].node_id)}, {"error", error.what()}});
            continue;
        }
        // Import errors such as capacity exhaustion abort the entire batch.
        attempts.push_back(import_lookup(inputs, seeds[i], result));
        ++succeeded;
    }
    if (!succeeded)
        throw Invalid("all discovery seeds failed " + attempts.dump());
    return {{"succeeded", succeeded}, {"failed", jobs.size() - succeeded},
            {"attempts", std::move(attempts)}};
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && string_view(argv[1]) == "--help") {
            std::cout << "beacon-peers [--cache DIR] [--beacon URL ...] [FILE ...]\n"
                         "  [--capacity N] [--limit N] [--role bootnode|consensus|custody]\n"
                         "  [--discover ENR ... (up to 8) [--distances 0,255,256] [--timeout-ms N] [--allow-loopback]]\n"
                         "  [--config YAML] [--epoch N --genesis-root ROOT]\n";
            return 0;
        }
        std::vector<string> files, sources, seeds;
        string cache_path, config, role = "bootnode";
        discovery::Query query;
        std::optional<Root> genesis;
        std::optional<u64> epoch;
        usize capacity = 1024, limit = PeerDirectory::max_capacity;
        std::set<string> seen;
        for (int i = 1; i < argc; ++i) {
            string key = argv[i];
            if (!key.starts_with("-")) {
                ensure(files.size() < 32, "too many input files");
                files.push_back(key);
                continue;
            }
            ensure(key == "--beacon" || key == "--discover" || seen.insert(key).second,
                   "duplicate peer option");
            if (key == "--allow-loopback") {
                query.loopback_only = true;
                continue;
            }
            ensure(++i < argc && *argv[i], "missing peer option value");
            string value = argv[i];
            if (key == "--beacon") {
                ensure(sources.size() < 8, "too many Beacon API sources");
                sources.push_back(value);
            } else if (key == "--discover") {
                ensure(seeds.size() < discovery::max_seeds, "too many discovery seeds");
                seeds.push_back(value);
            } else if (key == "--distances")
                query.distances = distances(value);
            else if (key == "--timeout-ms")
                query.timeout_ms = decimal(value);
            else if (key == "--cache")
                cache_path = value;
            else if (key == "--config")
                config = value;
            else if (key == "--role")
                role = value;
            else if (key == "--epoch")
                epoch = decimal(value);
            else if (key == "--genesis-root") {
                auto bytes = unhex(value);
                ensure(bytes.size() == 32, "expected genesis validators root");
                Root root;
                std::copy(bytes.begin(), bytes.end(), root.begin());
                genesis = root;
            } else if (key == "--limit")
                limit = decimal(value);
            else if (key == "--capacity")
                capacity = decimal(value);
            else
                throw Invalid("unknown peer option");
        }
        ensure(limit && limit <= PeerDirectory::max_capacity, "invalid result limit");
        ensure(!seeds.empty() || (!query.loopback_only && !seen.contains("--distances") &&
                                  !seen.contains("--timeout-ms")),
               "discovery options require --discover ENR");
        ensure(seeds.empty() || sources.empty(), "use --discover and --beacon separately");
        ensure(role == "consensus" || role == "custody" || role == "bootnode", "invalid role");
        const auto kind = role == "consensus" ? PeerRole::Consensus
                          : role == "custody" ? PeerRole::Custody
                                              : PeerRole::Bootnode;
        if (kind == PeerRole::Bootnode)
            ensure(!epoch && !genesis && config.empty(), "bootnodes do not require a fork schedule");
        else
            ensure(epoch && *epoch != FAR_FUTURE && genesis, "supply --epoch and --genesis-root");
        auto spec = config.empty() ? Spec{} : read_network(text(config));
        if (epoch)
            spec.fork = spec.fork_at(*epoch);
        PeerDirectory directory(capacity);
        Cache cache;
        if (!cache_path.empty())
            cache.open_directory(cache_path, directory);
        Imports inputs{directory};
        for (const auto &file : files)
            inputs.file(file);
        for (const auto &source : sources)
            inputs.beacon(source);
        Json discovery_result;
        if (!seeds.empty())
            discovery_result = discover(inputs, seeds, query);
        ensure(directory.size(), "no signed records");
        usize quarantined = 0;
        for (const auto &[id, entry] : directory.entries())
            quarantined += entry.conflicted;
        auto peers = Json::array();
        for (auto *entry : directory.select(kind, spec, epoch.value_or(0), genesis.value_or(Root{}), limit)) {
            const auto &e = entry->enr;
            peers.push_back({{"node_id", hex(e.node_id)}, {"peer_id", e.peer_id()},
                             {"enr", entry->text}, {"sequence", std::to_string(e.sequence)},
                             {"multiaddrs", e.multiaddrs()},
                             {"discovery_addresses", e.discovery_addresses()}});
        }
        Json report{{"role", role}, {"identities", directory.size()}, {"quarantined", quarantined},
                    {"duplicates", inputs.duplicates}, {"stale", inputs.stale},
                    {"replaced", inputs.replaced}, {"conflicts", inputs.conflicts},
                    {"peers", std::move(peers)}};
        if (!seeds.empty())
            report["discovery"] = std::move(discovery_result);
        auto output = report.dump();
        if (!cache_path.empty() && inputs.total)
            cache.save(directory);
        std::cout << output << '\n';
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "beacon-peers " << e.what() << '\n';
        return 1;
    }
}
