// SPDX-License-Identifier: GPL-3.0-only
#include "cl/hash.hpp"
#include "cl/discovery.hpp"
#include "cl/io.hpp"
#include "cl/peer_directory.hpp"
#include "http.hpp"
#include <json.hpp>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <set>
#include <sys/file.h>
#include <unistd.h>
#include <utility>

using namespace cl;
namespace {
using Json = nlohmann::json;
using std::string;
using std::string_view;
constexpr string_view magic = "# eth-cl-cpp peer directory v1 ";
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
string read_bounded(const fs::path &path, usize limit) {
    ensure(fs::is_regular_file(path), "expected a regular input file");
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    auto n = stream.tellg();
    ensure(n > 0 && n <= std::streamoff(limit), "empty or oversized peer input");
    string data(usize(n), '\0');
    stream.seekg(0);
    ensure(bool(stream.read(data.data(), n)) && stream.peek() == EOF, "cannot read peer input");
    return data;
}
string_view trim(string_view v) {
    auto start = v.find_first_not_of(" \t\r");
    if (start == v.npos)
        return {};
    return v.substr(start, v.find_last_not_of(" \t\r") + 1 - start);
}
string_view line(string_view &data) {
    auto n = data.find('\n');
    auto value = data.substr(0, n);
    data.remove_prefix(n == data.npos ? data.size() : n + 1);
    return value;
}

// Keep both signed witnesses of a sequence conflict. Reloading verifies every
// record again. A checksum over the whole snapshot also detects truncation
// immediately after the first witness, even if the identity count is unchanged.
string checksum(string_view text) {
    return hex(sha256({reinterpret_cast<const u8 *>(text.data()), text.size()}));
}
string encode_directory(const PeerDirectory &dir) {
    string result;
    for (const auto &[id, entry] : dir.entries()) {
        result += entry.text + "\n";
        if (entry.conflicted)
            result += entry.conflict_text + "\n";
    }
    return string(magic) + checksum(result) + "\n" + result;
}
class Cache {
    int lock = -1;
    fs::path path;

  public:
    Cache() = default;
    Cache(const Cache &) = delete;
    ~Cache() {
        if (lock >= 0)
            close(lock);
    }
    void open_directory(const fs::path &base, PeerDirectory &dir) {
        fs::create_directories(base);
        lock = open(base.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ensure(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0, "peer cache unavailable or busy");
        path = base / "peers.enr";
        auto kind = fs::symlink_status(path);
        if (!fs::exists(kind))
            return;
        ensure(fs::is_regular_file(kind), "expected a regular peer cache");
        const auto raw = read_bounded(path, 64u << 20);
        string_view rows(raw);
        auto header = line(rows);
        ensure(header.starts_with(magic), "wrong peer cache format");
        ensure(!rows.empty() && header.substr(magic.size()) == checksum(rows),
               "incomplete peer cache");
        usize count = 0;
        while (!rows.empty()) {
            ensure(++count <= 2 * dir.capacity(), "excess peer cache entries");
            auto event = dir.add(line(rows));
            ensure(event == PeerUpdate::Added || event == PeerUpdate::Conflict,
                   "invalid peer cache sequence");
        }
        ensure(encode_directory(dir) == raw, "noncanonical peer cache");
    }
    void save(const PeerDirectory &dir) {
        auto data = encode_directory(dir);
        auto tmp = path.string() + ".tmp.XXXXXX";
        int fd = mkstemp(tmp.data());
        ensure(fd >= 0, "cannot create peer cache");
        try {
            for (usize at = 0; at < data.size();) {
                auto n = write(fd, data.data() + at, data.size() - at);
                if (n < 0 && errno == EINTR)
                    continue;
                ensure(n > 0, "cannot write peer cache");
                at += n;
            }
            ensure(fsync(fd) == 0 && close(std::exchange(fd, -1)) == 0, "cannot sync peer cache");
            fs::rename(tmp, path);
        } catch (...) {
            if (fd >= 0)
                close(fd);
            unlink(tmp.c_str());
            throw;
        }
        ensure(fsync(lock) == 0, "peer cache renamed but directory sync failed");
    }
};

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
} // namespace

int main(int argc, char **argv) {
    try {
        if (argc == 2 && string_view(argv[1]) == "--help") {
            std::cout << "beacon-peers [--cache DIR] [--beacon URL ...] [FILE ...]\n"
                         "  [--capacity N] [--limit N] [--role bootnode|consensus|custody]\n"
                         "  [--discover ENR [--distances 0,255,256] [--timeout-ms N] [--allow-loopback]]\n"
                         "  [--config YAML] [--epoch N --genesis-root ROOT]\n";
            return 0;
        }
        std::vector<string> files, sources;
        string cache_path, config, seed, role = "bootnode";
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
            ensure(key == "--beacon" || seen.insert(key).second, "duplicate peer option");
            if (key == "--allow-loopback") {
                query.loopback_only = true;
                continue;
            }
            ensure(++i < argc && *argv[i], "missing peer option value");
            string value = argv[i];
            if (key == "--beacon") {
                ensure(sources.size() < 8, "too many Beacon API sources");
                sources.push_back(value);
            } else if (key == "--discover")
                seed = value;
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
        ensure(!seed.empty() || (!query.loopback_only && !seen.contains("--distances") &&
                                 !seen.contains("--timeout-ms")),
               "discovery options require --discover ENR");
        ensure(seed.empty() || sources.empty(), "use --discover and --beacon separately");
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
        std::optional<discovery::Result> discovery_result;
        if (!seed.empty()) {
            // Never dial a superseded or quarantined endpoint from a cache.
            // Only the explicit signed seed is contacted, never a relay.
            auto remote = Enr::parse(seed);
            if (auto it = directory.entries().find(remote.node_id); it != directory.entries().end()) {
                const auto &known = it->second;
                ensure(remote.sequence > known.enr.sequence || (!known.conflicted && known.text == seed),
                       "stale or conflicting discovery seed");
            }
            discovery_result = discovery::lookup(seed, query);
            // Preserve both signed witnesses if a live self record differs
            // from the seed at the same sequence. PeerDirectory quarantines
            // that identity and can still admit other verified records.
            if (std::ranges::find(discovery_result->records, seed) == discovery_result->records.end())
                inputs.add(seed);
            for (const auto &record : discovery_result->records)
                inputs.add(record);
        }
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
        if (discovery_result) {
            const auto &result = *discovery_result;
            report["discovery"] = {{"node_id", hex(result.node_id)},
                                   {"sequence", std::to_string(result.sequence)},
                                   {"packets", result.packets},
                                   {"records", result.records.size()}};
        }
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
