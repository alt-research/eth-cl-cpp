// SPDX-License-Identifier: GPL-3.0-only
#include "cl/discovery.hpp"
#include "cl/range_sync.hpp"
#include "http.hpp"
#include "attempt_log.hpp"
#include "yaml_document.hpp"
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
    // devnetctl publishes discovery, execution and consensus ENRs together.
    // Neither the unsigned IP nor either of the other ENRs is a CL fallback.
    void bootnodes(string_view raw) {
        Document d(raw);
        auto fields = d.fields(yaml_document_get_root_node(&d.doc));
        ensure(fields.size() == 1 && fields.contains("bootnodes"), "expected bootnodes mapping");
        auto *nodes = fields.at("bootnodes");
        ensure(nodes && nodes->type == YAML_SEQUENCE_NODE, "expected bootnodes list");
        const auto &items = nodes->data.sequence.items;
        std::set<int> seen;
        for (auto *it = items.start; it != items.top; ++it) {
            ensure(seen.insert(*it).second, "repeated bootnode mapping");
            auto row = d.fields(yaml_document_get_node(&d.doc, *it));
            ensure(row.contains("cl_enr"), "missing consensus bootnode ENR");
            add(Document::scalar(row.at("cl_enr")));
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
            if (total == before && value == "bootnodes:") {
                bootnodes(raw);
                break;
            }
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

std::set<Root> skip_ids(const string &path) {
    std::set<Root> ids;
    if (path.empty())
        return ids;
    const auto raw = read_bounded(path, 8u << 20);
    string_view rows(raw);
    while (!rows.empty()) {
        auto value = trim(line(rows));
        if (value.empty())
            continue;
        Root id;
        ensure(value.size() <= 66, "invalid discovery skip ID");
        auto bytes = unhex(value);
        ensure(bytes.size() == id.size(), "invalid discovery skip ID");
        std::copy(bytes.begin(), bytes.end(), id.begin());
        ids.insert(id);
        ensure(ids.size() <= PeerDirectory::max_capacity, "too many discovery skip IDs");
    }
    ensure(!ids.empty(), "empty discovery skip list");
    return ids;
}

Json discover(Imports &inputs, std::vector<string> seeds, const discovery::Query &query,
              usize rounds, const std::set<Root> &skip, const string &log_path, usize cached,
              const auto &preserve) {
    const auto &entries = inputs.dir.entries();
    peer_cache::AttemptLog log;
    log.load(log_path);
    if (cached) {
        std::vector<Enr> selected;
        for (const auto &[id, entry] : entries) {
            if (entry.conflicted || skip.contains(id) || log.ids.contains(id) ||
                !discovery::allowed_seed(entry.enr, query.loopback_only) || preserve(entry.enr) ||
                discovery::contains_endpoint(selected, entry.enr))
                continue;
            selected.push_back(entry.enr);
            seeds.push_back(entry.text);
            if (seeds.size() == cached)
                break;
        }
        ensure(!seeds.empty(), "no eligible cached discovery seeds");
    }
    auto contacts = discovery::checked_seeds(seeds, query);
    for (usize i = 0; i < contacts.size(); ++i) {
        const auto &remote = contacts[i];
        ensure(!skip.contains(remote.node_id), "discovery seed is on skip list");
        if (auto it = entries.find(remote.node_id); it != entries.end()) {
            const auto &known = it->second;
            ensure(remote.sequence > known.enr.sequence || (!known.conflicted && known.text == seeds[i]),
                   "stale or conflicting discovery seed");
        }
    }
    log.reserve(contacts);
    if (!cached && seeds.size() == 1 && rounds == 1)
        return import_lookup(inputs, seeds.front(), discovery::lookup(seeds.front(), query));

    // Keep all attempted identities and sockets, even on timeout. Only
    // exact records from complete replies in this run can enter the queue.
    std::set<string> announced;
    auto batch = seeds;
    Json attempts = Json::array();
    usize succeeded = 0, completed = 0;
    while (!batch.empty()) {
        // Workers own independent sessions and deadlines. Merge complete
        // results on the caller in scheduled order regardless of arrival.
        ++completed;
        std::vector<std::future<discovery::Result>> jobs;
        for (const auto &seed : batch)
            jobs.push_back(std::async(std::launch::async, discovery::lookup, seed, query));
        for (usize i = 0; i < jobs.size(); ++i) {
            Json attempt;
            std::optional<discovery::Result> result;
            try {
                result = jobs[i].get();
            } catch (const Invalid &error) {
                const auto &target = contacts[contacts.size() - batch.size() + i];
                attempt = {{"node_id", hex(target.node_id)}, {"error", error.what()}};
            }
            if (result) {
                // Capacity and other import errors abort the entire search.
                attempt = import_lookup(inputs, batch[i], *result);
                if (completed < rounds)
                    announced.insert(result->records.begin(), result->records.end());
                ++succeeded;
            }
            if (rounds > 1)
                attempt["round"] = completed;
            attempts.push_back(std::move(attempt));
        }
        if (!succeeded)
            throw Invalid("all discovery seeds failed " + attempts.dump());
        if (completed == rounds)
            break;
        batch.clear();
        // Recheck the merged directory between rounds. Never follow an
        // old relay, a conflicted ID or a newer address seen only on disk.
        for (const auto &[id, entry] : entries) {
            if (entry.conflicted || skip.contains(id) || log.ids.contains(id) || !announced.contains(entry.text) ||
                std::ranges::find(contacts, id, &Enr::node_id) != contacts.end() ||
                preserve(entry.enr) || discovery::contains_endpoint(contacts, entry.enr))
                continue;
            batch.push_back(entry.text);
            contacts.push_back(entry.enr);
            if (batch.size() == seeds.size())
                break;
        }
        if (!batch.empty())
            log.reserve(std::span(contacts).last(batch.size()));
    }
    Json report{{"succeeded", succeeded}, {"failed", contacts.size() - succeeded},
                {"attempts", std::move(attempts)}};
    if (rounds > 1)
        report["rounds"] = completed;
    return report;
}
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && string_view(argv[1]) == "--help") {
            std::cout << "beacon-peers [--cache DIR] [--beacon URL ...] [FILE ...]\n"
                         "  [--capacity N] [--limit N] [--role bootnode|consensus|custody]\n"
                         "  [--discover ENR ... (up to 8) [--distances 0,255,256] [--timeout-ms N] [--allow-loopback]]\n"
                         "  [--discovery-rounds 1..3] [--discovery-skip FILE] [--discovery-log FILE]\n"
                         "  [--discover-cache 1..8]  use unused seeds from --cache with --discovery-log\n"
                         "  [--preserve-custody]    leave matching TCP custodians for range sync\n"
                         "  [--custody-columns]     list advertised range-sync indices per custodian\n"
                         "  [--config YAML] [--epoch N --genesis-root ROOT]\n";
            return 0;
        }
        std::vector<string> files, sources, seeds;
        string cache_path, config, skip_path, log_path, role = "bootnode";
        discovery::Query query;
        std::optional<Root> genesis;
        std::optional<u64> epoch;
        usize capacity = 1024, limit = PeerDirectory::max_capacity, rounds = 1, cached = 0;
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
            if (key == "--preserve-custody" || key == "--custody-columns")
                continue;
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
            } else if (key == "--discover-cache") {
                cached = decimal(value);
                ensure(cached && cached <= discovery::max_seeds, "--discover-cache must be 1..8");
            } else if (key == "--discovery-rounds")
                rounds = decimal(value);
            else if (key == "--discovery-skip")
                skip_path = value;
            else if (key == "--discovery-log")
                log_path = value;
            else if (key == "--distances")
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
        ensure(!cached || (!cache_path.empty() && !log_path.empty() && seeds.empty() &&
                           files.empty() && sources.empty()),
               "--discover-cache requires --cache and --discovery-log without input sources");
        ensure(cached || !seeds.empty() || (!query.loopback_only && !seen.contains("--distances") &&
                                  !seen.contains("--timeout-ms") && !seen.contains("--discovery-rounds") &&
                                  skip_path.empty() && log_path.empty()),
               "discovery options require --discover ENR");
        ensure(rounds && rounds <= 3, "--discovery-rounds must be 1..3");
        ensure(rounds == 1 || std::ranges::any_of(query.distances, [](u16 d) { return d != 0; }),
               "multiple discovery rounds require a nonzero --distances entry");
        ensure(seeds.empty() || sources.empty(), "use --discover and --beacon separately");
        if (!log_path.empty()) {
            const auto log = fs::weakly_canonical(fs::absolute(log_path));
            auto distinct = [&](const fs::path &input) {
                ensure(input.empty() || log != fs::weakly_canonical(fs::absolute(input)),
                       "discovery log aliases an input or cache");
            };
            distinct(skip_path);
            distinct(config);
            for (const auto &file : files)
                distinct(file);
            if (!cache_path.empty())
                distinct(fs::path(cache_path) / "peers.enr");
        }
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
        const bool preserve_custody = seen.contains("--preserve-custody");
        const bool report_columns = seen.contains("--custody-columns");
        ensure(!report_columns || kind == PeerRole::Custody, "--custody-columns requires --role custody");
        ensure(!preserve_custody || (cached && kind == PeerRole::Custody && spec.has(Fork::Fulu)),
               "--preserve-custody requires --discover-cache and --role custody at Fulu or later");
        // A shared exclusion log would also retire these identities for
        // TCP. Check each newly merged relay, not just the initial cache.
        auto preserve = [&](const Enr &e) {
            return preserve_custody && ((e.ip && e.tcp) || (e.ip6 && (e.tcp6 || e.tcp))) &&
                   enr_custody_eligible(e, spec, *epoch, *genesis);
        };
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
        if (cached || !seeds.empty())
            discovery_result = discover(inputs, seeds, query, rounds, skip_ids(skip_path), log_path,
                                        cached, preserve);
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
            if (report_columns) {
                const auto mask = custody_mask(spec, e.node_id, e.custody_group_count.value());
                auto indices = Json::array();
                for (usize i = 0; i < mask.size(); ++i)
                    if (mask.test(i))
                        indices.push_back(i);
                peers.back()["custody_columns"] = std::move(indices);
            }
        }
        Json report{{"role", role}, {"identities", directory.size()}, {"quarantined", quarantined},
                    {"duplicates", inputs.duplicates}, {"stale", inputs.stale},
                    {"replaced", inputs.replaced}, {"conflicts", inputs.conflicts},
                    {"peers", std::move(peers)}};
        if (cached || !seeds.empty())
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
