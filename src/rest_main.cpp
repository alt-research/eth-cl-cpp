// SPDX-License-Identifier: GPL-3.0-only
// Immutable, root-pinned checkpoint view. No remote access to the filesystem.
#include "cl/archive_columns.hpp"
#include "cl/builder.hpp"
#include "cl/column_subset.hpp"
#include "cl/config.hpp"
#include "cl/execution.hpp"
#include "cl/enr.hpp"
#include "cl/light_req.hpp"
#include "cl/node.hpp"
#include "cl/ptc_observation.hpp"
#include "cl/recover_columns.hpp"
#include "api_rewards.hpp"
#include "follow_columns.hpp"
#include "rest_fork.hpp"
#include <curl/curl.h>
#include <json.hpp>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <condition_variable>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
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
// Some proxies encode the commas in list-valued query parameters. Recognize
// those delimiters after splitting the key and value. Never reinterpret an
// escaped '&' or '=' as a parameter boundary, or decode an item twice.
string_view query_item(string_view &list) {
    auto pos = list.find_first_of(",%");
    auto value = list.substr(0, pos);
    ensure(!value.empty(), "empty query item");
    if (pos == list.npos) {
        list = {};
        return value;
    }
    list.remove_prefix(pos);
    if (list.front() == ',')
        list.remove_prefix(1);
    else {
        ensure(list.starts_with("%2C") || list.starts_with("%2c"), "invalid query separator");
        list.remove_prefix(3);
    }
    ensure(!list.empty(), "empty query item");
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

constexpr string_view bootstrap_route = "/eth/v1/beacon/light_client/bootstrap/";
constexpr string_view envelope_route = "/eth/v1/beacon/execution_payload_envelopes/";
constexpr string_view validator_envelope_route = "/eth/v1/validator/execution_payload_envelopes/";
constexpr string_view blobs_route = "/eth/v1/beacon/blobs/";
constexpr string_view columns_route = "/eth/v1/debug/beacon/data_column_sidecars/";
constexpr string_view states_route = "/eth/v1/beacon/states/";
constexpr string_view peer_route = "/eth/v1/node/peers/";
constexpr string_view attester_route = "/eth/v1/validator/duties/attester/";
constexpr string_view liveness_route = "/eth/v1/validator/liveness/";
constexpr string_view prepare_route = "/eth/v1/validator/prepare_beacon_proposer";
constexpr string_view register_route = "/eth/v1/validator/register_validator";
constexpr string_view beacon_selections_route = "/eth/v1/validator/beacon_committee_selections";
constexpr string_view sync_selections_route = "/eth/v1/validator/sync_committee_selections";
constexpr string_view beacon_subscriptions_route = "/eth/v1/validator/beacon_committee_subscriptions";
constexpr string_view sync_subscriptions_route = "/eth/v1/validator/sync_committee_subscriptions";
constexpr string_view sync_pool_route = "/eth/v1/beacon/pool/sync_committees";
constexpr string_view contribution_proofs_route = "/eth/v1/validator/contribution_and_proofs";
constexpr string_view slashing_route = "/eth/v1/beacon/pool/proposer_slashings";
constexpr string_view evidence_route = "/eth/v2/beacon/pool/attester_slashings";
constexpr string_view change_route = "/eth/v1/beacon/pool/bls_to_execution_changes";
constexpr string_view exit_route = "/eth/v1/beacon/pool/voluntary_exits";
constexpr string_view block_rewards_route = "/eth/v1/beacon/rewards/blocks/";
constexpr string_view sync_rewards_route = "/eth/v1/beacon/rewards/sync_committee/";
constexpr string_view attestation_rewards_route = "/eth/v1/beacon/rewards/attestations/";
constexpr string_view sync_route = "/eth/v1/validator/duties/sync/";
constexpr string_view ptc_route = "/eth/v1/validator/duties/ptc/";
constexpr string_view proposer_route = "/eth/v1/validator/duties/proposer/";
constexpr string_view proposer_v2_route = "/eth/v2/validator/duties/proposer/";
constexpr string_view events_route = "/eth/v1/events";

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
            const bool wildcard = type.ends_with("/*") &&
                                  type.substr(0, type.size() - 1) == mime.substr(0, mime.find('/') + 1);
            int rank = type == mime ? 3 : wildcard ? 2 : type == "*/*" ? 1 : 0;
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
    string_view cached_json;
    string version;
    string_view allow = "GET, HEAD";
    std::function<void(int)> stream;
    bool octet_stream = false;
    unsigned event_topics = 0;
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

// Render the same fork-specific fields as the SSZ codec, including omitted
// fields at upgrades and bitlist delimiters. The only uint256 in a block is
// base_fee_per_gas, whose little-endian bytes become a decimal string.
struct BlockJson : Gaps {
    const Spec &spec;
    Json object = Json::object();
    explicit BlockJson(const Spec &s) : spec(s) {}
    static string decimal256(const Root &bytes) {
        string digits = "0";
        for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) {
            unsigned carry = *it;
            for (char &digit : digits) {
                carry += 256u * unsigned(digit - '0');
                digit = char('0' + carry % 10);
                carry /= 10;
            }
            while (carry) {
                digits += char('0' + carry % 10);
                carry /= 10;
            }
        }
        std::reverse(digits.begin(), digits.end());
        return digits;
    }
    template <usize N> Json field(const Bytes<N> &x) const { return hex(x); }
    template <usize N> Json field(const RegistrationData<N> &x) const { return hex(encode(spec, x)); }
    template <Shape S> Json field(const Bits<S> &x) const { return hex(encode(spec, x)); }
    template <typename T, Shape S, bool Track> Json field(const Sequence<T, S, Track> &seq) const {
        if constexpr (std::is_same_v<T, u8>)
            return hex(seq.items());
        auto rows = Json::array();
        for (const auto &x : seq)
            rows.push_back(field(x));
        return rows;
    }
    template <typename T> Json field(const T &x) const {
        if constexpr (std::is_same_v<T, bool>)
            return x;
        else if constexpr (std::is_integral_v<T>)
            return to_string(x);
        else {
            BlockJson child(spec);
            T::visit(spec, x, child);
            return std::move(child.object);
        }
    }
    template <typename T> void operator()(const T &value, const char *name) {
        if constexpr (std::is_same_v<T, Root>) {
            if (string_view(name) == "base_fee_per_gas") {
                object[name] = decimal256(value);
                return;
            }
        }
        object[name] = field(value);
    }
};

#include "rest_spec.inc"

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

// Collection responses can be larger than the checkpoint itself. Keep only
// one batch of rows per worker, including for unfiltered requests.
bool send_all(int fd, View bytes);
View bytes_of(string_view data);
struct ChunkWriter {
    int fd;
    string data;
    Clock::time_point deadline = Clock::now() + std::chrono::minutes(2);
    usize written = 0;
    explicit ChunkWriter(int socket, usize capacity = 65536 + 1024) : fd(socket) { data.reserve(capacity); }
    bool flush() {
        if (data.empty())
            return true;
        if (Clock::now() >= deadline)
            return false;
        char size[24];
        auto end = std::to_chars(size, size + sizeof(size) - 2, data.size(), 16).ptr;
        *end++ = '\r';
        *end++ = '\n';
        data += "\r\n";
        if (!send_all(fd, bytes_of(string_view(size, end - size))) || !send_all(fd, bytes_of(data)))
            return false;
        written += data.size() - 2;
        data.clear();
        return true;
    }
    void append(View bytes) { data.append(reinterpret_cast<const char *>(bytes.data()), bytes.size()); }
    bool finish() { return flush() && send_all(fd, bytes_of("0\r\n\r\n")); }
};

enum class ValidatorQuery { Records, Balances, Identities };

// Only unfiltered JSON is identical for every request to the same snapshot.
// Stream the first response so a large registry never needs a full buffer.
// A repeated request can reuse the JSON body if it fits the shared budget.
struct RegistryCache {
    struct Entry {
        usize length = 0;
        std::once_flag ready;
        string body;
    };
    std::array<Entry, 3> entries;
    std::mutex mutex;
    usize remaining = 16 << 20;

    void remember(ValidatorQuery kind, usize written) {
        std::lock_guard lock(mutex);
        auto &entry = entries[usize(kind)];
        if (!entry.length && written <= remaining) {
            remaining -= written;
            entry.length = written;
        }
    }

    template <class Emit> string_view lookup(ValidatorQuery kind, const Emit &emit) {
        auto &entry = entries[usize(kind)];
        {
            std::lock_guard lock(mutex);
            if (!entry.length)
                return {};
        }
        // The length is immutable once set. Only encoding is serialized,
        // and a failed encoding leaves the entry unpublished.
        std::call_once(entry.ready, [&] {
            ChunkWriter out(-1, entry.length);
            ensure(emit(out, true) && out.data.size() == entry.length, "registry length changed");
            entry.body = std::move(out.data);
        });
        return entry.body;
    }
};

// As in Rattle's beacon_api registry writer, emit the fixed JSON fragments
// in one piece. A row is bounded independently of the validator count. Only
// validator_status(), decimal numbers and hex bytes supply variable text.
class RegistryJson {
    string &out;
    char row[1024];
    usize used = 0;

    void put(string_view text) {
        ensure(text.size() <= sizeof(row) - used, "registry text overflow");
        std::memcpy(row + used, text.data(), text.size());
        used += text.size();
    }
    void put(u64 value) {
        if (value == FAR_FUTURE) {
            put("18446744073709551615");
            return;
        }
        const auto result = std::to_chars(row + used, row + sizeof(row), value);
        ensure(result.ec == std::errc{}, "registry integer overflow");
        used = result.ptr - row;
    }
    template <usize N> void put(const Bytes<N> &bytes) {
        static constexpr auto pairs = [] {
            std::array<std::array<char, 2>, 256> table{};
            constexpr char digits[] = "0123456789abcdef";
            for (usize i = 0; i < table.size(); ++i)
                table[i] = {digits[i >> 4], digits[i & 15]};
            return table;
        }();
        ensure(2 * N <= sizeof(row) - used, "registry hex overflow");
        for (usize i = 0; i < N; ++i)
            std::memcpy(row + used + 2 * i, pairs[bytes[i]].data(), 2);
        used += 2 * N;
    }
    void finish() {
        out.append(row, used);
        used = 0;
    }

  public:
    explicit RegistryJson(string &target) : out(target) {}
    void balance(usize index, u64 amount) {
        put(R"({"index":")");
        put(index);
        put(R"(","balance":")");
        put(amount);
        put(R"("})");
        finish();
    }
    void identity(usize index, const Pubkey &key, u64 activation) {
        put(R"({"index":")");
        put(index);
        put(R"(","pubkey":"0x)");
        put(key);
        put(R"(","activation_epoch":")");
        put(activation);
        put(R"("})");
        finish();
    }
    void validator(usize index, u64 amount, string_view status, const Validator &v, bool izar) {
        const auto *pq = izar ? &v.pq() : nullptr;
        put(R"({"balance":")");
        put(amount);
        put(R"(","index":")");
        put(index);
        put(R"(","status":")");
        put(status);
        put(R"(","validator":{"activation_eligibility_epoch":")");
        put(v.activation_eligibility_epoch);
        put(R"(","activation_epoch":")");
        put(v.activation_epoch);
        put(R"(","effective_balance":")");
        put(v.effective_balance);
        if (pq) {
            put(R"(","execution_address":"0x)");
            put(pq->execution_address);
        }
        put(R"(","exit_epoch":")");
        put(v.exit_epoch);
        if (pq) {
            put(R"(","max_effective_balance":")");
            put(pq->max_effective_balance);
            put(R"(","pubkey":"0x)");
            put(pq->pq_pubkey);
        } else {
            put(R"(","pubkey":"0x)");
            put(v.pubkey);
        }
        put(v.slashed ? R"(","slashed":true)" : R"(","slashed":false)");
        if (pq) {
            put(R"(,"version":")");
            put(pq->version);
            put(R"(","vrf_root":"0x)");
            put(pq->vrf_root);
            put("\"");
        }
        put(R"(,"withdrawable_epoch":")");
        put(v.withdrawable_epoch);
        if (!pq) {
            put(R"(","withdrawal_credentials":"0x)");
            put(v.withdrawal_credentials);
        }
        put(R"("}})");
        finish();
    }
};

struct RegistryFilters {
    bool builders = false;
    std::set<string, std::less<>> ids, statuses;
    void add_status(string_view value) {
        if (builders) {
            ensure((value == "active" || value == "exited" || value == "pending") &&
                       statuses.emplace(value).second,
                   "invalid or duplicate builder status");
            return;
        }
        static constexpr string_view allowed[] = {
            "pending_initialized", "pending_queued",   "active_ongoing", "active_exiting",
            "active_slashed",      "exited_unslashed", "exited_slashed", "withdrawal_possible",
            "withdrawal_done",     "active",           "pending",        "exited",
            "withdrawal"};
        ensure(std::ranges::find(allowed, value) != std::end(allowed) && statuses.emplace(value).second,
               "invalid or duplicate validator status");
    }
    void add(string_view value, bool status) {
        if (status)
            add_status(value);
        else
            ensure(!value.empty() && ids.emplace(value).second, "empty or duplicate validator id");
    }
    void query(string_view input, bool ids_only) {
        ensure(!input.ends_with('&'), "empty validator filter");
        while (!input.empty()) {
            auto part = split(input, "&");
            auto key = split(part, "=");
            ensure(key == "id" || (!ids_only && key == "status"), "invalid validator filter");
            ensure(!part.empty(), "empty validator filter");
            while (!part.empty())
                add(query_item(part), key == "status");
        }
    }
    void post(string_view input, bool ids_only) {
        if ((ids_only || builders) && input.empty())
            return;
        // Reject nested values and duplicate fields before constructing a DOM.
        bool seen_ids = false, seen_statuses = false;
        auto check = [&](int depth, Json::parse_event_t event, Json &item) {
            ensure(depth <= 2, "nested validator filter");
            if (event == Json::parse_event_t::key) {
                if (item == "ids" && !seen_ids)
                    seen_ids = true;
                else if (item == "statuses" && !seen_statuses)
                    seen_statuses = true;
                else
                    throw Invalid("unknown or duplicate validator filter");
            }
            return true;
        };
        auto fields = Json::parse(input, check, false);
        auto values = [&](const Json &list, bool status) {
            ensure(list.is_array(), "expected validator filter array");
            for (const auto &item : list) {
                ensure(item.is_string(), "expected validator filter string");
                add(item.get_ref<const string &>(), status);
            }
        };
        if (ids_only) {
            values(fields, false);
        } else {
            ensure(fields.is_object(), "expected validator filters");
            for (auto &[key, list] : fields.items())
                if (builders || !list.is_null())
                    values(list, key == "statuses");
        }
    }
    bool matches(string_view status) const {
        return statuses.empty() || statuses.contains(status) ||
               statuses.contains(status.substr(0, status.find('_')));
    }
};

enum class BlockPart { Full, Blinded, Attestations, Root, Header, Headers };

struct ArchiveInput {
    fs::path state;
    Root trusted, terminal;
    std::span<const fs::path> ranges;
    bool collect_light;
    ArchiveForkOptions forks;
    fs::path columns, setup;
};

struct ArchivedData {
    std::vector<Buffer> blobs;
    // Keep only supplied columns, never publish regenerated columns.
    std::array<Buffer, 128> columns;
};

// Keep the directory and trusted setup open only during signed branch replay.
// 512 blobs imply at most 512 * 128 cells, proofs and sidecar headers.
struct BlobRecovery {
    static constexpr usize width = 4096 * 32;
    usize remaining = (64u << 20) / width;
    ArchiveColumnFiles files;
    Kzg setup;

    BlobRecovery(const fs::path &columns, const fs::path &path) : files(columns), setup(path) {}
    std::optional<ArchivedData> load(const Spec &s, const BeaconState &post, const Root &root,
                                     View raw) {
        // Fulu commitments live in the block body, not the post-state.
        std::optional<SignedBeaconBlock> block;
        const bool fulu = s.fork == Fork::Fulu;
        if (fulu)
            block = decode<SignedBeaconBlock>(s, raw);
        auto columns =
            files.load(s, post, root, std::min<usize>(128, remaining), fulu ? &*block : nullptr);
        if (columns.empty())
            return {};
        // Only the callback for a verified signed block supplies raw bytes.
        // Check all supplied columns, including extras beyond the recovery threshold.
        if (!block)
            block = decode<SignedBeaconBlock>(s, raw);
        auto result = fulu ? recover_fulu_columns(s, *block, root, columns.items(), setup)
                           : recover_columns(s, block->message, root, columns.items(), setup);
        const auto &keys = fulu ? block->message.body.blob_kzg_commitments
                                : post.latest_execution_payload_bid.blob_kzg_commitments;
        remaining -= result.blobs.size();
        return retain(s, root, post.slot, keys.items(), columns.items(), std::move(result.blobs));
    }
    // Only Chain's verified column sink can supply these cells. The follower
    // needs the original blobs and selected wire rows, not a second full matrix.
    static ArchivedData checked_tip(const Spec &s, const Root &root, u64 slot,
                                    std::span<const Pubkey> keys, std::span<DataColumnSidecar> columns,
                                    const Kzg &setup) {
        ColumnSelection indices;
        ensure(columns.size() == indices.size() && keys.size() <= (64u << 20) / width,
               "invalid terminal column dimensions");
        std::ranges::sort(columns, {}, &DataColumnSidecar::index);
        for (usize i = 0; i < columns.size(); ++i) {
            const auto &col = columns[i];
            indices[i] = col.index;
            ensure((s.fork == Fork::Fulu ? hash_tree_root(s, col.signed_block_header.message)
                                         : col.beacon_block_root) == root,
                   "stale terminal column");
        }
        check_column_indices(indices);
        std::vector<Buffer> blobs(keys.size());
        parallel_for(keys.size(), [&](usize lo, usize hi) {
            std::array<View, follow_column_count> cells;
            for (usize row = lo; row < hi; ++row) {
                for (usize i = 0; i < columns.size(); ++i)
                    cells[i] = columns[i].column.at(row).items();
                auto &blob = blobs[row];
                if (indices == default_column_indices) {
                    // Systematic cells already contain the original bytes.
                    blob.reserve(width);
                    for (auto cell : cells)
                        blob.insert(blob.end(), cell.begin(), cell.end());
                    ensure(setup.extend_blob(blob, false).commitment == keys[row],
                           "wrong systematic blob commitment");
                } else {
                    auto recovered = setup.recover_cells(indices, cells);
                    ensure(recovered.row.commitment == keys[row], "wrong recovered blob commitment");
                    for (const auto &col : columns)
                        ensure(recovered.row.cells.at(col.index) == col.column.at(row) &&
                                   recovered.row.proofs.at(col.index) == col.kzg_proofs.at(row),
                               "recovery changed a verified column");
                    blob = std::move(recovered.blob);
                }
            }
        });
        return retain(s, root, slot, keys, columns, std::move(blobs));
    }
    static ArchivedData retain(const Spec &s, const Root &root, u64 slot, std::span<const Pubkey> keys,
                               std::span<const DataColumnSidecar> columns, std::vector<Buffer> blobs) {
        ensure(blobs.size() == keys.size(), "recovered blob count mismatch");
        for (const auto &blob : blobs)
            ensure(blob.size() == width, "wrong recovered blob length");
        ArchivedData retained;
        retained.blobs = std::move(blobs);
        const auto size = s.fork == Fork::Fulu ? fulu_column_sidecar_width(s, root, slot, keys.size())
                                               : column_sidecar_width(s, root, slot, keys);
        for (const auto &column : columns) {
            auto &bytes = retained.columns.at(column.index);
            bytes.reserve(size);
            Codec<DataColumnSidecar>::write(s, bytes, column);
            ensure(bytes.size() == size, "wrong archived column width");
        }
        return retained;
    }
};

// Evidence is local to a replay and only survives a successful publication.
// A VALID payload also verifies the hash it builds on. Keep that parent when
// the next signed beacon block skips the latest bid.
struct EngineReceipt {
    u64 first_slot, slot;
    Root hash, parent;
};

#include "rest_peers.hpp"

struct StaticInputs {
    fs::path preferences, slashings, changes, exits, attester_slashings, payload_attestations, attestations;
    fs::path sync_messages, local_payload_request, peers, identity;
    struct Observation {
        u64 slot;
        Root head;
        fs::path envelope;
        std::optional<u64> envelope_ms;
        u64 elapsed_ms;
        bool available;
    };
    std::optional<Observation> observation;
};

struct Snapshot {
    struct ArchivedState {
        Root root;
        Fork fork;
        u64 slot;
        Buffer bytes;
    };
    std::optional<ArchivedState> finalized_state;
    mutable std::once_flag finalized_once;
    mutable std::unique_ptr<const Snapshot> finalized_view;
    bool historical = false;
    std::optional<ArchiveResponder> archive;
    std::optional<ForkChoiceDebug> debug;
    std::optional<PeerSnapshot> peers;
    string identity_json;
    std::map<u64, ArchivedData> archive_data;
    Buffer head_envelope;
    bool followed = false, head_columns = false;
    std::optional<LightResponder> light;
    std::optional<u64> finalized_slot;
    Spec spec;
    string spec_json;
    Validators validators;
    mutable Shared key_index;
    mutable std::mutex key_mutex;
    mutable RegistryCache registry_cache;
    decltype(BeaconState::balances) balances;
    decltype(BeaconState::builders) builders;
    SyncCommittee current_sync, next_sync;
    std::optional<SyncAggregate> head_aggregate;
    // Indexed by distance from the checkpoint epoch, then validator index.
    std::array<std::vector<u8>, 2> activity;
    u64 sync_reward = 0;
    struct SyncPeriod {
        std::vector<usize> seats;
        std::map<Pubkey, usize> by_key;
    };
    std::map<u64, SyncPeriod> archive_committees;
    std::map<u64, u64> archive_sync_rewards;
    mutable std::once_flag reward_once;
    mutable AttestationRewards rewards;
    Buffer lookahead_bytes, builder_payment_bytes, builder_withdrawal_bytes;
    Buffer attestation_bytes, blinded_bytes, bootstrap_bytes;
    string block_json, attestations_json, blinded_json, bootstrap_json;
    decltype(BeaconState::randao_mixes) mixes;
    decltype(BeaconState::state_roots) recent_states, recent_blocks;
    Buffer state_bytes, block_bytes, deposit_bytes, partial_withdrawal_bytes, consolidation_bytes;
    Root state_root, block_root, genesis_validators_root;
    BeaconBlockHeader header;
    u64 slot, genesis_time;
    Checkpoint finalized, justified;
    std::optional<EngineReceipt> execution;
    bool merged = false, optimistic = false, head_optimistic = false;
    std::optional<Checkpoint> attestation_target;
    Json genesis, fork, finality, header_data;
    struct Assignments {
        // One reverse lookup per validator. Zero denotes no assignment this epoch.
        std::vector<u32> duty_positions, committee_members;
        std::vector<u64> committee_starts;
        u64 committees_per_slot = 0;
    };
    Assignments current_assignments;
    std::optional<Assignments> next_assignments;
    struct PayloadEpoch {
        u64 epoch;
        Root anchor;
        std::vector<Ptc> slots;
    };
    std::vector<PayloadEpoch> payload_epochs;
    std::optional<std::map<u64, SignedProposerPreferences>> preferences;
    string slashing_pool, change_pool, exit_pool, attester_pool;
    ForkRecord signing_fork;
    mutable std::mutex slashing_writer, slashing_reader;
    mutable std::map<u64, string> published_slashings;
    mutable std::mutex evidence_writer, evidence_reader;
    mutable std::map<u64, string> published_evidence;
    mutable std::set<usize> reported_attesters;
    mutable usize evidence_bytes = 0;
    mutable std::mutex change_writer, change_reader;
    mutable std::map<u64, string> published_changes;
    mutable std::mutex exit_writer, exit_reader;
    mutable std::map<u64, string> published_exits;
    struct PayloadResponse {
        Buffer ssz;
        string json;
    };
    std::optional<PayloadResponse> payload_pool, local_envelope;
    std::optional<PayloadAttestationData> ptc_data;
    u64 ptc_elapsed_ms = 0;
    struct VotePool {
        std::vector<std::pair<u64, Attestation>> records;
        std::map<u64, Attestation> aggregates;
    };
    std::optional<VotePool> attestation_pool;
    using SyncContributions = std::array<string, SYNC_COMMITTEE_SUBNET_COUNT>;
    // One writer per snapshot. Readers keep the last published contributions
    // throughout signature checks and the bounded loopback request.
    mutable std::mutex sync_writer, sync_reader;
    mutable std::map<u64, Signature> published_sync;
    // At most one acknowledged contribution per aggregator and subnet.
    using SyncProofs = std::map<std::pair<u64, u64>, SignedContributionAndProof>;
    mutable SyncProofs published_proofs;
    mutable SyncContributions sync_contributions;
    Root attester_anchor, proposer_anchor, proposer_v2_anchor;
    Json proposers;
    std::optional<Json> next_proposers;
    void identify(const BeaconState &state, const Root &expected) {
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
        genesis_validators_root = state.genesis_validators_root;
        finalized = state.finalized_checkpoint;
        justified = state.current_justified_checkpoint;
        genesis = {{"genesis_time", to_string(genesis_time)},
                   {"genesis_validators_root", hex(state.genesis_validators_root)},
                   {"genesis_fork_version", hex(spec.version(Fork::Phase0))}};
        signing_fork = state.fork;
        fork = fork_record(state.fork);
        finality = {{"previous_justified", checkpoint(state.previous_justified_checkpoint)},
                    {"current_justified", checkpoint(justified)},
                    {"finalized", checkpoint(finalized)}};
    }
    // Only a state resource can select this view. Its parent owns the SSZ
    // and supplies the finality evidence, independent of the older state's
    // own checkpoints. Do not inherit head duties, pool or execution receipts.
    Snapshot(const Spec &s, const ArchivedState &post) : historical(true), spec(s) {
        auto state = load_state(spec, post.bytes);
        identify(state, post.root);
        index_duties(state, false);
        retain_state(state);
    }
    Snapshot(const Spec &s, const NetworkIdentity &identity, Buffer bytes, const Root &expected,
             std::optional<Buffer> signed_block, const std::optional<ArchiveInput> &history,
             std::optional<EngineReceipt> receipt = {}, const StaticInputs &inputs = {})
        : spec(s), spec_json(render_spec(s, identity)), state_bytes(std::move(bytes)),
          execution(receipt) {
        auto state = load_state(spec, state_bytes);
        identify(state, expected);

        // A state alone contains the unsigned header. Never invent the signature.
        index_duties(state, !inputs.attestations.empty());
        if (!inputs.peers.empty())
            peers.emplace(inputs.peers);
        if (!inputs.identity.empty())
            identity_json = PeerSnapshot::identity(inputs.identity, spec, slot / spec.slots_per_epoch,
                                                   genesis_validators_root, peers);
        if (!inputs.preferences.empty())
            load_preferences(state, inputs.preferences);
        if (!inputs.slashings.empty())
            slashing_pool = load_pool(state, inputs.slashings, &Step::check_proposer_slashing);
        if (!inputs.changes.empty()) {
            ensure(spec.has(Fork::Capella) && !spec.has(Fork::Izar),
                   "BLS changes require Capella through Heze");
            change_pool = load_pool(state, inputs.changes, &Step::check_credentials_change);
        }
        if (!inputs.exits.empty()) {
            ensure(!spec.has(Fork::Izar), "voluntary exits unavailable from Izar");
            exit_pool = load_pool(state, inputs.exits, &Step::check_voluntary_exit);
        }
        if (!inputs.attester_slashings.empty())
            attester_pool = load_pool(state, inputs.attester_slashings, &Step::check_attester_slashing);
        if (!inputs.payload_attestations.empty())
            load_payload_pool(state, inputs.payload_attestations);
        if (inputs.observation)
            load_observation(state, *inputs.observation);
        if (!inputs.local_payload_request.empty())
            load_local_payload(state, inputs.local_payload_request);
        if (!inputs.attestations.empty())
            load_attestations(state, inputs.attestations);
        if (!inputs.sync_messages.empty())
            load_sync_messages(state, inputs.sync_messages);
        if (history)
            open_archive(*history);
        // Reuse the terminal proof from verified archive replay, when present.
        if (light && can_bootstrap()) {
            if (auto item = light->bootstrap(block_root)) {
                bootstrap_bytes = encode(spec, item->second);
                bootstrap_json = Json{{"version", names[usize(spec.fork)]},
                                      {"data", BlockJson(spec).field(item->second)}}
                                     .dump();
            }
        }
        if (signed_block)
            load_block(state, std::move(*signed_block));
        else if (can_bootstrap() && bootstrap_bytes.empty()) {
            if (!spec.has(Fork::Capella))
                build_bootstrap(state, nullptr);
            else if (!slot) {
                // The genesis block is unsigned. Only use the canonical genesis
                // body if the trusted state commits to every one of its fields.
                auto body = zero<BeaconBlockBody>(spec);
                if (spec.has(Fork::Gloas))
                    body.signed_execution_payload_bid.message = state.latest_execution_payload_bid;
                if (hash_tree_root(spec, body) == header.body_root)
                    build_bootstrap(state, &body);
            } else if (archive) {
                if (auto bytes = archive->block_at(slot)) {
                    auto block = decode<SignedBeaconBlock>(spec, *bytes);
                    build_bootstrap(state, &block.message.body);
                }
            }
        }
        retain_state(state);
    }
    void retain_state(BeaconState &state) {
        validators = std::move(state.validators);
        balances = std::move(state.balances);
        if (spec.has(Fork::Electra)) {
            deposit_bytes = encode(spec, state.pending_deposits);
            partial_withdrawal_bytes = encode(spec, state.pending_partial_withdrawals);
            consolidation_bytes = encode(spec, state.pending_consolidations);
        }
        if (spec.has(Fork::Fulu))
            lookahead_bytes = encode(spec, state.proposer_lookahead);
        if (spec.has(Fork::Altair) && !spec.has(Fork::Izar)) {
            current_sync = std::move(state.current_sync_committee);
            next_sync = std::move(state.next_sync_committee);
        }
        if (spec.has(Fork::Gloas)) {
            builders = std::move(state.builders);
            builder_payment_bytes = encode(spec, state.builder_pending_payments);
            builder_withdrawal_bytes = encode(spec, state.builder_pending_withdrawals);
        }
        mixes = std::move(state.randao_mixes);
        if (!historical) {
            recent_states = std::move(state.state_roots);
            recent_blocks = std::move(state.block_roots);
        }
    }
    bool pending_tip() const { return followed && spec.has(Fork::Gloas) && head_envelope.empty(); }
    void retain_tip(FollowTip &&tip, const Kzg *setup) {
        ensure(!archive && !block_bytes.empty() && tip.slot == slot && slot == header.slot,
               "wrong follow data checkpoint");
        followed = true;
        head_envelope = std::move(tip.envelope);
        if (!setup || pending_tip()) {
            ensure(tip.columns.empty(), "unexpected terminal columns");
            return;
        }
        auto block = decode<SignedBeaconBlock>(spec, block_bytes);
        const auto &body = block.message.body;
        const auto &keys = spec.has(Fork::Gloas)
                               ? body.signed_execution_payload_bid.message.blob_kzg_commitments
                               : body.blob_kzg_commitments;
        ensure(tip.columns.size() == (keys.empty() ? 0 : follow_column_count),
               "incomplete follow column set");
        if (!keys.empty())
            archive_data.emplace(slot, BlobRecovery::checked_tip(spec, block_root, slot, keys.items(),
                                                                 tip.columns, *setup));
        head_columns = true;
    }
    void open_archive(const ArchiveInput &input) {
        const auto &[path, trusted, terminal, ranges, collect_light, forks, columns, setup] = input;
        ensure(terminal == block_root, "archive head differs from checkpoint");
        auto network = spec;
        auto initial = load_state(network, read_file(path));
        ensure(initial.genesis_time == genesis_time &&
                   initial.genesis_validators_root == genesis_validators_root,
               "archive genesis differs from checkpoint");
        const auto anchor = initial.slot, anchor_block = initial.latest_block_header.slot;
        std::optional<BeaconState> debug_anchor;
        if (forks.enabled) {
            ensure(network.fork == spec.fork && network.checks_signatures && network.has(Fork::Deneb) &&
                       slot == header.slot && slot > anchor,
                   "archive fork choice needs one fixed fork from Deneb onward");
            ensure(anchor == anchor_block && initial.latest_block_header.state_root == Root{} &&
                       anchor % network.slots_per_epoch == 0 &&
                       (anchor || !network.has(Fork::Gloas) || network.has(Fork::Izar)),
                   "fork choice requires genesis or a trusted epoch boundary post-state");
            ensure((anchor == 0) == forks.block.empty() &&
                       (forks.envelope.empty() || (anchor && network.has(Fork::Gloas))),
                   "expected anchor block only at nonzero checkpoint and envelope only from Gloas");
            // Bound retained branch states. The serialized post-state size
            // estimates the working set, not the heap cost of decoded states.
            ensure(slot - anchor < 256 && state_bytes.size() <= (128u << 20) &&
                       state_bytes.size() <= (2ull << 30) / (slot - anchor + 1),
                   "archive fork choice exceeds replay limits");
            debug_anchor.emplace(initial);
        }
        std::optional<BlobRecovery> recovery;
        if (!columns.empty()) {
            ensure(fs::is_regular_file(fs::symlink_status(setup)) &&
                       setup.extension() != ".ssz_snappy" && fs::file_size(setup) <= (2u << 20),
                   "invalid KZG trusted setup file");
            recovery.emplace(columns, setup);
        }
        Shared sync_keys;
        auto remember = [&](const Spec &s, const BeaconState &post, const Root &root, View raw) {
            // Only replayed signed blocks are observations. The initial
            // checkpoint can supply a light proof but has no signature.
            if (!raw.empty()) {
                observe_proposal(post.latest_block_header);
                const auto epoch = post.slot / s.slots_per_epoch;
                if (s.has(Fork::Altair) && !s.has(Fork::Izar) && epoch != slot / s.slots_per_epoch &&
                    !archive_sync_rewards.contains(epoch)) {
                    // Before Izar, sync_rewards needs only the epoch and the
                    // active effective balances. Share the registry while
                    // evaluating the first signed post-state in each epoch.
                    BeaconState basis;
                    basis.slot = post.slot;
                    basis.validators = post.validators;
                    archive_sync_rewards.emplace(epoch, Step(s, basis, sync_keys).sync_rewards().first);
                    const auto period = epoch / s.epochs_per_sync_committee_period;
                    auto [it, fresh] = archive_committees.try_emplace(period);
                    if (fresh) {
                        // Keep the original BLS identities even if replay
                        // eventually crosses the Izar registry replacement.
                        const auto &keys = post.current_sync_committee.pubkeys.items();
                        auto &committee = it->second;
                        committee.seats = sync_keys.places(post.validators, keys);
                        for (usize i = 0; i < keys.size(); ++i)
                            committee.by_key.emplace(keys[i], committee.seats[i]);
                    }
                }
                if (recovery)
                    if (auto data = recovery->load(s, post, root, raw))
                        archive_data.emplace(post.slot, std::move(*data));
            }
            if (!collect_light || root != finalized.root || post.slot == slot ||
                post.latest_block_header.slot != post.slot)
                return;
            auto commitment = hash_tree_root(s, post);
            ensure(latest_root(s, post, commitment) == root, "wrong finalized archive header");
            finalized_state.emplace(ArchivedState{commitment, s.fork, post.slot, encode(s, post)});
        };
        if (collect_light) {
            ensure(spec.has(Fork::Altair) && !spec.has(Fork::Izar),
                   "archive light updates require Altair through Heze");
            if (anchor == anchor_block)
                remember(network, initial, latest_root(network, initial, trusted), {});
            auto [branch, responses] =
                LightResponder::open(network, std::move(initial), trusted, terminal, ranges, remember);
            archive.emplace(std::move(branch));
            if (responses.available())
                light.emplace(std::move(responses));
        } else
            archive.emplace(network, std::move(initial), trusted, terminal, ranges, remember);
        ensure(archive->block_slot(terminal) == header.slot, "archive terminal slot mismatch");
        if (debug_anchor)
            debug.emplace(*archive, forks, network, std::move(*debug_anchor), trusted, slot, terminal,
                          state_root);
        // A recovered anchor envelope can belong to a finalized block. Do not
        // treat an anchor advanced through missed slots as the block's slot.
        if (auto resolved = archive->block_slot(finalized.root);
            resolved && (*resolved > anchor || *resolved == anchor_block)) {
            ensure(*resolved <= multiply(finalized.epoch, spec.slots_per_epoch),
                   "archive finality outside checkpoint epoch");
            finalized_slot = *resolved;
        }
    }
    string public_key(const Validator &v) const {
        return spec.has(Fork::Izar) ? hex(v.pq().pq_pubkey) : hex(v.pubkey);
    }
    void index_activity(Step &step) {
        const auto &state = step.state;
        if (spec.has(Fork::Altair)) {
            activity[0] = state.current_epoch_participation.to_vec();
            activity[1] = state.previous_epoch_participation.to_vec();
            return;
        }
        // Phase 0 records pending attestations instead of participation flags.
        // A vote included this epoch may use last epoch's shuffled committee.
        const auto current = step.current_epoch();
        for (usize age = 0; age < activity.size() && age <= current; ++age) {
            auto &observed = activity[age];
            observed.resize(state.validators.size());
            const auto &pending =
                age ? state.previous_epoch_attestations : state.current_epoch_attestations;
            for (const auto &vote : pending) {
                const auto &data = vote.data;
                ensure(data.target.epoch == current - age && step.epoch_of(data.slot) == current - age,
                       "wrong pending attestation epoch");
                const auto committee = step.committee(data.slot, data.index);
                ensure(committee.size() == vote.aggregation_bits.size(), "wrong pending vote length");
                for (usize i = 0; i < committee.size(); ++i)
                    if (vote.aggregation_bits.get(i))
                        observed.at(committee[i]) = 1;
            }
        }
    }
    void observe_proposal(const BeaconBlockHeader &block) {
        const auto current = slot / spec.slots_per_epoch;
        const auto epoch = block.slot / spec.slots_per_epoch;
        if (block.slot && block.slot <= slot && current - epoch < activity.size())
            activity[current - epoch].at(block.proposer_index) = 1;
    }
    void index_duties(BeaconState &state, bool importing_votes) {
        Shared cache;
        Step step(spec, state, cache);
        index_activity(step);
        const auto epoch = step.current_epoch(), start = step.start_of(epoch);
        if (spec.has(Fork::Altair) && !spec.has(Fork::Izar))
            sync_reward = step.sync_rewards().first;
        // A trusted checkpoint and a capabilities exchange are not payload
        // validation. For ePBS a block/header/state resolves to PENDING, which
        // references the execution parent, even if the terminal bid is missing.
        merged = spec.has(Fork::Bellatrix) && step.is_merge_complete();
        optimistic = head_optimistic = merged;
        if (merged && execution) {
            const auto &bid = state.latest_execution_payload_bid;
            const bool split = spec.has(Fork::Gloas);
            const auto &own = split ? bid.block_hash : state.latest_execution_payload_header.block_hash;
            const bool checked = execution->slot == slot && execution->hash == own;
            if (split) {
                ensure(bid.parent_block_hash == state.latest_block_hash,
                       "inconsistent execution parent");
                optimistic = execution->hash != bid.parent_block_hash &&
                             execution->parent != bid.parent_block_hash;
            } else
                optimistic = !checked;
            // The finalized-source follower has no live payload fork choice.
            // Remain conservative for head-derived responses until both possible
            // references have been validated for this exact tip.
            head_optimistic = optimistic || !checked;
        }
        // An optimistic head can still bind signed pool entries to the
        // checkpoint. Both validator endpoints independently gate on execution.
        if ((!head_optimistic || importing_votes) && justified.epoch <= epoch) {
            const bool consistent = header.slot == slot ? header.state_root == state_root
                                                        : step.block_root_at(slot - 1) == block_root;
            const auto target = slot == start ? block_root : step.block_root(epoch);
            if (consistent && target != Root{} && (header.slot > start || target == block_root))
                attestation_target = Checkpoint{epoch, target};
        }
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
        // V2 depends on the block before the previous epoch. For a request
        // for next epoch that is the current V1 anchor, even after missed slots.
        proposer_v2_anchor = spec.has(Fork::Fulu) ? before(step.previous_epoch()) : attester_anchor;
        auto schedule = [&](u64 first) {
            auto rows = Json::array();
            for (u64 i = 0; i < spec.slots_per_epoch; ++i) {
                const auto at = add(first, i);
                const auto id = step.proposer_at(at);
                rows.push_back({{"slot", to_string(at)},
                                {"validator_index", to_string(id)},
                                {"pubkey", public_key(step.validator(id))}});
            }
            return rows;
        };
        const auto next = add(epoch, 1);
        // Gloas and Heze keep the lookahead. Izar rebuilds it with a new
        // validator registry, public keys and attesting sets at activation.
        const bool known_next = next < spec.unsupported_epoch && next != spec.start_of(Fork::Izar);
        if (spec.has(Fork::Fulu)) {
            ensure(state.proposer_lookahead.size() ==
                       multiply(add(spec.min_seed_lookahead, 1), spec.slots_per_epoch),
                   "invalid proposer lookahead length");
            for (auto id : state.proposer_lookahead)
                ensure(id < state.validators.size(), "invalid proposer lookahead index");
            if (known_next && spec.min_seed_lookahead && proposer_anchor != Root{})
                next_proposers = schedule(step.start_of(next));
        }
        proposers = schedule(start);
        index_assignments(step, epoch, current_assignments);
        if (known_next && step.knows_committees(next) &&
            (!spec.has(Fork::Izar) ||
             state.attesting_sets.at(remainder(next, spec.attesting_set_epochs)).epoch == next))
            index_assignments(step, next, next_assignments.emplace());

        if (!spec.has(Fork::Gloas))
            return;
        const auto last = add(epoch, spec.min_seed_lookahead);
        for (auto e = saturating_sub(epoch, 1); e <= last; ++e) {
            // The Izar transition changes the PTC width and truncates the previous seats.
            if (e < spec.start_of(Fork::Gloas) || e >= spec.unsupported_epoch ||
                (e >= spec.start_of(Fork::Izar)) != spec.has(Fork::Izar))
                continue;
            auto decision = e == spec.start_of(Fork::Gloas) ? e : saturating_sub(e, 1);
            // Only current, previous and next duties can be requested. More distant
            // seats can still exist on a network with a longer state window.
            auto anchor = e <= next ? before(decision) : Root{};
            auto &window = payload_epochs.emplace_back(PayloadEpoch{e, anchor, {}});
            const auto first = step.start_of(e);
            for (u64 i = 0; i < spec.slots_per_epoch; ++i)
                window.slots.push_back(step.ptc(add(first, i)));
        }
    }
    void index_assignments(Step &step, u64 epoch, Assignments &out) const {
        auto &[duty_positions, committee_members, committee_starts, committees_per_slot] = out;
        const auto &cs = step.committees(epoch);
        const auto start = step.start_of(epoch);
        committees_per_slot = cs.per_slot;
        ensure(cs.members.size() <= UINT32_MAX, "too many duties");
        duty_positions.resize(step.state.validators.size());
        committee_members.reserve(cs.members.size());
        u64 seen = 0;
        for (u64 i = 0; i < spec.slots_per_epoch; ++i) {
            auto current = add(start, i);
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
    const Assignments &assignments(u64 epoch) const {
        const auto current = slot / spec.slots_per_epoch;
        if (epoch == current)
            return current_assignments;
        ensure(epoch == current + 1 && next_assignments, "unavailable attester epoch");
        return *next_assignments;
    }
    const PayloadEpoch &payload_epoch(u64 epoch) const {
        for (const auto &entry : payload_epochs)
            if (epoch == entry.epoch)
                return entry;
        throw Invalid("slot outside the state's PTC window");
    }
    Response ptc(const Request &req) const {
        auto query = req.query;
        auto selected = slot;
        if (!query.empty()) {
            ensure(split(query, "=") == "slot", "invalid PTC query");
            selected = decimal(query);
        }
        const auto &window = payload_epoch(selected / spec.slots_per_epoch);
        const auto &members = window.slots[selected % spec.slots_per_epoch];
        const auto json = req.quality("application/json");
        if (req.quality("application/octet-stream") > json) {
            Response result;
            result.octet_stream = true;
            const auto first = little(selected);
            result.body.assign(reinterpret_cast<const char *>(first.data()), first.size());
            const auto encoded = encode(spec, members);
            result.body.append(reinterpret_cast<const char *>(encoded.data()), encoded.size());
            return result;
        }
        if (!json)
            return Response::error(406, "Request application/json or application/octet-stream");
        auto data = Json::array();
        for (auto id : members)
            data.push_back(to_string(id));
        return view({{"slot", to_string(selected)}, {"validators", data}}, true);
    }
    Response duties(const Root &anchor, const Json &rows) const {
        return Response::json({{"dependent_root", hex(anchor)},
                               {"execution_optimistic", head_optimistic},
                               {"data", rows}});
    }
    Response proposer_duties(const Request &req, string_view route) const {
        ensure(req.query.empty(), "unexpected proposer duties query");
        const auto epoch = decimal(req.path.substr(route.size()));
        const auto current = slot / spec.slots_per_epoch;
        if (epoch == current)
            return duties(route == proposer_route ? proposer_anchor : proposer_v2_anchor, proposers);
        ensure(route == proposer_v2_route && epoch == current + 1 && next_proposers,
               "unavailable proposer epoch");
        return duties(proposer_anchor, *next_proposers);
    }
    std::vector<u64> duty_indices(string_view body, usize limit) const {
        body = trim(body);
        // Only a flat array of quoted decimal strings is valid. Reject
        // nested containers before the general JSON parser sees them.
        ensure(body.find_first_not_of("0123456789[],\" \t\r\n") == body.npos &&
                   std::count(body.begin(), body.end(), '[') == 1 &&
                   std::count(body.begin(), body.end(), ']') == 1,
               "invalid index array");
        auto indices = Json::parse(body, nullptr, false);
        ensure(indices.is_array() && !indices.empty() && indices.size() <= limit, "invalid index count");
        std::vector<u64> assigned;
        for (const auto &entry : indices) {
            ensure(entry.is_string(), "expected validator index string");
            const auto &value = entry.get_ref<const string &>();
            auto id = decimal(value);
            ensure(id < validators.size() && to_string(id) == value, "invalid validator index");
            assigned.push_back(id);
        }
        return assigned;
    }
    Response liveness(const Request &req, string_view body) const {
        ensure(req.query.empty(), "unexpected validator liveness query");
        const auto epoch = decimal(req.path.substr(liveness_route.size()));
        const auto current = slot / spec.slots_per_epoch;
        ensure(epoch <= current && current - epoch < activity.size(), "unavailable liveness epoch");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        const auto &observed = activity[current - epoch];
        auto rows = Json::array();
        for (auto id : duty_indices(body, 2048))
            rows.push_back({{"index", to_string(id)}, {"is_live", observed.at(id) != 0}});
        return Response::json({{"data", rows}});
    }
    Response ptc_duties(const Request &req, string_view body) const {
        ensure(req.query.empty(), "unexpected PTC duties query");
        const auto epoch = decimal(req.path.substr(ptc_route.size()));
        ensure(epoch <= slot / spec.slots_per_epoch + 1, "PTC duties are available up to next epoch");
        const auto &window = payload_epoch(epoch);
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        auto ids = duty_indices(body, 8192);
        std::set<u64> wanted(ids.begin(), ids.end());
        ensure(wanted.size() == ids.size(), "duplicate PTC validator index");
        auto rows = Json::array();
        const auto first = multiply(epoch, spec.slots_per_epoch);
        for (usize i = 0; i < window.slots.size() && !wanted.empty(); ++i) {
            for (auto id : window.slots[i]) {
                // The state reports every seat. Duties are unique by validator.
                if (wanted.erase(id))
                    rows.push_back({{"pubkey", public_key(validators[id])},
                                    {"validator_index", to_string(id)},
                                    {"slot", to_string(first + i)}});
            }
        }
        return duties(window.anchor, rows);
    }
    Response attesters(const Request &req, string_view body) const {
        ensure(req.query.empty(), "unexpected attester duties query");
        const auto epoch = decimal(req.path.substr(attester_route.size()));
        const auto &schedule = assignments(epoch);
        const auto &duty_positions = schedule.duty_positions;
        const auto &committee_starts = schedule.committee_starts;
        const auto committees_per_slot = schedule.committees_per_slot;
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        auto assigned = duty_indices(body, 2048);
        std::erase_if(assigned, [&](u64 id) { return !duty_positions[id]; });
        std::sort(assigned.begin(), assigned.end(),
                  [&](u64 a, u64 b) { return duty_positions[a] < duty_positions[b]; });
        assigned.erase(std::unique(assigned.begin(), assigned.end()), assigned.end());
        auto rows = Json::array();
        const auto first = multiply(epoch, spec.slots_per_epoch);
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
        return duties(epoch == slot / spec.slots_per_epoch ? attester_anchor : proposer_anchor, rows);
    }
    template <class T, class Visit> void read_pool(const fs::path &file, Visit visit) const {
        constexpr usize max_bytes = 1 << 20;
        constexpr usize max_items = 1024;
        const auto width = Codec<T>::fixed(spec);
        ensure(spec.checks_signatures && width, "unsupported pool operation");
        ensure(fs::is_regular_file(fs::symlink_status(file)) && file.extension() != ".ssz_snappy" &&
                   fs::file_size(file) <= max_bytes,
               "expected a bounded uncompressed operation pool");
        const auto raw = read_file(file);
        ensure(raw.size() <= max_bytes, "invalid operation pool length");
        // The pool capacity is independent of the per-block inclusion limit.
        // Attestations and attester slashings have an SSZ offset table.
        const View data(raw);
        usize start = 0, count = 0;
        if (width == dynamic && !data.empty()) {
            start = offset_at(data, 0);
            ensure(start && start % 4 == 0 && start <= data.size(), "invalid operation pool offsets");
            count = start / 4;
        } else if (width != dynamic) {
            ensure(data.size() % width == 0, "invalid operation pool length");
            count = data.size() / width;
        }
        ensure(count <= max_items, "invalid operation pool length");
        for (usize i = 0; i < count; ++i) {
            usize end = data.size();
            if (width != dynamic)
                end = start + width;
            else if (i + 1 < count)
                end = offset_at(data, 4 * (i + 1));
            ensure(start < end && end <= data.size(), "invalid operation pool offsets");
            visit(decode<T>(spec, data.subspan(start, end - start)));
            start = end;
        }
    }
    // Apply the same read-only operation checks as gossip. Keep each pool
    // independent so checking one operation never mutates another's input.
    template <class T, class Result>
    string load_pool(BeaconState &state, const fs::path &file, Result (Step::*check)(const T &)) {
        Shared cache;
        Step step(spec, state, cache);
        std::set<usize> seen;
        auto rows = Json::array();
        read_pool<T>(file, [&](const T &item) {
            if constexpr (std::is_same_v<T, AttesterSlashing>) {
                ensure(spec.permits_attester_slashings(slot), "attester slashings disabled");
                const auto witnesses = item.attestation_1.attesting_indices.size() +
                                       item.attestation_2.attesting_indices.size();
                ensure(!spec.has(Fork::Izar) || spec.orb_devnet_2 ||
                           witnesses <= spec.max_attester_slashing_signatures_per_block,
                       "too many attester slashing signatures");
                const auto previous = seen.size();
                const auto slashable = (step.*check)(item);
                seen.insert(slashable.begin(), slashable.end());
                ensure(seen.size() > previous, "redundant attester slashing");
            } else
                ensure(seen.insert((step.*check)(item)).second, "duplicate validator in operation pool");
            rows.push_back(BlockJson(spec).field(item));
        });
        step.settle();
        Json response = {{"data", std::move(rows)}};
        if constexpr (std::is_same_v<T, AttesterSlashing>)
            response["version"] = names[usize(spec.fork)];
        return response.dump();
    }
    Response operation_pool(const Request &req, const string &pool, bool versioned = false) const {
        ensure(req.query.empty(), "unexpected operation pool query");
        if (pool.empty())
            return Response::error(404, "Operation pool unavailable");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        Response result;
        result.cached_json = pool;
        if (versioned)
            result.version = names[usize(spec.fork)];
        return result;
    }
    void load_attestations(BeaconState &state, const fs::path &file) {
        ensure(!spec.has(Fork::Izar), "attestation pools require Phase 0 through Heze");
        Shared cache;
        Step step(spec, state, cache);
        auto &pool = attestation_pool.emplace();
        read_pool<Attestation>(file, [&](Attestation vote) {
            const auto &data = vote.data;
            ensure(attestation_target && data.slot == slot && data.beacon_block_root == block_root &&
                       data.source == justified && data.target == *attestation_target,
                   "attestation does not match checkpoint");
            auto committee = data.index;
            if (spec.has(Fork::Electra)) {
                // This checkpoint has no verified Full payload fork choice.
                ensure(!data.index && vote.committee_bits.count() == 1,
                       "expected one committee and zero attestation index");
                while (committee < vote.committee_bits.size() && !vote.committee_bits.get(committee))
                    ++committee;
            }
            step.check_indexed_attestation(step.index_attestation(vote));
            pool.records.emplace_back(committee, std::move(vote));
        });
        // Verify every input independently before combining signatures. Two
        // invalid contributions must never pass by cancelling in the sum.
        step.settle();
        std::set<u64> combined;
        for (const auto &[committee, vote] : pool.records) {
            auto [it, inserted] = pool.aggregates.try_emplace(committee, vote);
            if (inserted)
                continue;
            auto &aggregate = it->second;
            auto &bits = aggregate.aggregation_bits;
            ensure(aggregate.data == vote.data && bits.size() == vote.aggregation_bits.size(),
                   "incompatible committee votes");
            for (usize i = 0; i < bits.bytes.size(); ++i) {
                const auto mask = vote.aggregation_bits.bytes[i];
                ensure(!(bits.bytes[i] & mask), "overlapping attestation participants");
                bits.bytes[i] |= mask;
            }
            blst_p2 sum{};
            for (const auto &signature : {aggregate.signature, vote.signature}) {
                blst_p2_affine point;
                ensure(blst_p2_uncompress(&point, signature.data()) == BLST_SUCCESS,
                       "invalid aggregate signature");
                blst_p2_add_or_double_affine(&sum, &sum, &point);
            }
            blst_p2_compress(aggregate.signature.data(), &sum);
            combined.insert(committee);
        }
        for (auto id : combined)
            step.check_indexed_attestation(step.index_attestation(pool.aggregates.at(id)));
        step.settle();
    }
    Response pool_attestations(const Request &req, bool aggregate) const {
        auto query = req.query;
        std::optional<u64> selected, committee;
        std::optional<Root> data_root;
        ensure(!query.ends_with('&'), "empty attestation filter");
        while (!query.empty()) {
            auto part = split(query, "&");
            auto key = split(part, "=");
            if (key == "slot" && !selected)
                selected = decimal(part);
            else if (key == "committee_index" && !committee)
                committee = decimal(part);
            else if (aggregate && key == "attestation_data_root" && !data_root)
                data_root = parse_root(part);
            else
                throw Invalid("unknown or duplicate attestation filter");
        }
        ensure(!aggregate || (selected && committee && data_root), "missing aggregate parameters");
        if (!attestation_pool)
            return Response::error(404, "Attestation pool unavailable");
        Response result;
        result.version = names[usize(spec.fork)];
        if (!aggregate) {
            if (!req.accepts("application/json"))
                return Response::error(406, "Request application/json");
            auto rows = Json::array();
            if (!selected || *selected == slot)
                for (const auto &[index, vote] : attestation_pool->records)
                    if (!committee || index == *committee)
                        rows.push_back(BlockJson(spec).field(vote));
            result.body = Json{{"version", result.version}, {"data", std::move(rows)}}.dump();
            return result;
        }
        const auto it = attestation_pool->aggregates.find(*committee);
        if (*selected != slot || it == attestation_pool->aggregates.end() ||
            hash_tree_root(spec, it->second.data) != *data_root)
            return Response::error(404, "No matching attestation");
        if (head_optimistic)
            return Response::error(503, "Execution-optimistic checkpoint");
        const auto json = req.quality("application/json");
        if (req.quality("application/octet-stream") > json) {
            const auto bytes = encode(spec, it->second);
            result.octet_stream = true;
            result.body.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        } else if (!json)
            return Response::error(406, "Request application/json or application/octet-stream");
        else
            result.body =
                Json{{"version", result.version}, {"data", BlockJson(spec).field(it->second)}}.dump();
        return result;
    }
    void load_sync_messages(BeaconState &state, const fs::path &file) {
        ensure(spec.has(Fork::Altair) && !spec.has(Fork::Izar),
               "sync messages require Altair through Heze");
        Shared cache;
        Step step(spec, state, cache);
        ensure(header.slot == slot ? header.state_root == state_root
                                   : step.block_root_at(slot - 1) == block_root,
               "inconsistent sync message head");
        // The slot selects the signing domain. The slot after it selects the
        // committee, including when the end of a period has no block.
        const auto signing = step.message(block_root, DOMAIN_SYNC_COMMITTEE, step.current_epoch());
        const auto &keys = step.sync_committee_of(slot).pubkeys;
        ensure(keys.size() && keys.size() % SYNC_COMMITTEE_SUBNET_COUNT == 0,
               "invalid sync committee width");
        const auto members = cache.places(state.validators, keys.items());
        std::map<u64, Signature> signatures;
        read_pool<SyncCommitteeMessage>(file, [&](const SyncCommitteeMessage &item) {
            ensure(item.slot == slot && item.beacon_block_root == block_root,
                   "sync message does not match checkpoint");
            ensure(std::ranges::find(members, item.validator_index) != members.end(),
                   "not on sync committee");
            ensure(signatures.emplace(item.validator_index, item.signature).second,
                   "duplicate sync message");
            const auto &key = step.validator(item.validator_index).pubkey;
            step.expect_signature(std::span<const Pubkey>(&key, 1), signing, item.signature);
        });
        // A swapped pair of signatures can preserve the sum. Verify each
        // participant separately before counting any of its committee seats.
        step.settle();
        sync_contributions = render_sync(members, signatures, state.validators, cache, signing);
    }
    SyncContributions render_sync(std::span<const usize> members,
                                  const std::map<u64, Signature> &signatures,
                                  const Validators &registry, Shared &cache, const Root &signing) const {
        ensure(!members.empty() && members.size() % SYNC_COMMITTEE_SUBNET_COUNT == 0,
               "invalid sync committee width");
        SyncContributions result;
        const auto width = members.size() / SYNC_COMMITTEE_SUBNET_COUNT;
        for (usize subnet = 0; subnet < SYNC_COMMITTEE_SUBNET_COUNT; ++subnet) {
            auto vote = zero<SyncCommitteeContribution>(spec);
            vote.slot = slot;
            vote.beacon_block_root = block_root;
            vote.subcommittee_index = subnet;
            blst_p2 sum{};
            std::vector<Pubkey> participants;
            for (usize bit = 0; bit < width; ++bit) {
                const auto seat = subnet * width + bit;
                const auto it = signatures.find(members[seat]);
                if (it == signatures.end())
                    continue;
                // Repeated committee positions each contribute to the sum.
                vote.aggregation_bits.set(bit, true);
                participants.push_back(registry[members[seat]].pubkey);
                blst_p2_affine point;
                ensure(blst_p2_uncompress(&point, it->second.data()) == BLST_SUCCESS,
                       "invalid sync signature");
                blst_p2_add_or_double_affine(&sum, &sum, &point);
            }
            if (participants.empty())
                continue;
            blst_p2_compress(vote.signature.data(), &sum);
            ensure(cache.signature_set(participants, signing, vote.signature).valid(),
                   "invalid aggregate sync signature");
            result[subnet] = Json{{"data", BlockJson(spec).field(vote)}}.dump();
        }
        return result;
    }
    Response sync_contribution(const Request &req) const {
        auto query = req.query;
        std::optional<u64> selected, subnet;
        std::optional<Root> head;
        ensure(!query.ends_with('&'), "empty sync contribution parameter");
        while (!query.empty()) {
            auto part = split(query, "&");
            auto key = split(part, "=");
            if (key == "slot" && !selected)
                selected = decimal(part);
            else if (key == "subcommittee_index" && !subnet)
                subnet = decimal(part);
            else if (key == "beacon_block_root" && !head)
                head = parse_root(part);
            else
                throw Invalid("unknown or duplicate sync contribution parameter");
        }
        ensure(selected && subnet && head, "missing sync contribution parameters");
        ensure(*subnet < SYNC_COMMITTEE_SUBNET_COUNT, "invalid sync subcommittee index");
        std::lock_guard guard(sync_reader);
        if (*selected != slot || *head != block_root || sync_contributions[*subnet].empty())
            return Response::error(404, "No matching sync committee contribution");
        if (head_optimistic)
            return Response::error(503, "Execution-optimistic checkpoint");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        Response result;
        result.body = sync_contributions[*subnet];
        return result;
    }
    std::pair<u64, u64> wall_time() const {
        using namespace std::chrono;
        const auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        if (now <= 0 || u64(now) / 1000 < genesis_time)
            return {0, 0};
        const auto age = u64(now) - genesis_time * 1000;
        return {age / spec.slot_duration_ms, age % spec.slot_duration_ms};
    }
    void load_observation(BeaconState &state, const StaticInputs::Observation &obs) {
        ensure(spec.checks_signatures && (spec.fork == Fork::Gloas || spec.fork == Fork::Heze),
               "PTC observations require Gloas or Heze");
        const auto &bid = state.latest_execution_payload_bid;
        ensure(slot && header.slot == slot && state.latest_block_header.state_root == Root{} &&
                   bid.slot == slot && obs.slot == slot && obs.head == block_root,
               "PTC observation does not match checkpoint head");
        const bool present =
            ptc_payload_present(spec, obs.elapsed_ms, obs.envelope_ms, obs.available);
        ensure(obs.available || !bid.blob_kzg_commitments.empty(),
               "a block without blobs cannot lack blob data");
        if (obs.envelope_ms) {
            // A late or corrupt file must never become evidence for absence.
            // Verify the signed envelope and its execution hash even when late.
            Shared cache;
            Step step(spec, state, cache);
            auto envelope = decode<SignedExecutionPayloadEnvelope>(spec, read_file(obs.envelope));
            const auto payload = verify_envelope(step, envelope, block_root);
            ensure(execution_hash(spec, payload) == bid.block_hash, "execution block hash mismatch");
        }
        const auto [wall, elapsed] = wall_time();
        ensure(wall > slot || (wall == slot && elapsed >= obs.elapsed_ms),
               "future PTC observation");
        ptc_data = PayloadAttestationData{block_root, slot, present, obs.available};
        ptc_elapsed_ms = obs.elapsed_ms;
    }
    Response payload_attestation_data(const Request &req) const {
        auto query = req.query;
        ensure(split(query, "=") == "slot" && decimal(query) == slot,
               "expected the checkpoint slot");
        ensure(spec.fork == Fork::Gloas || spec.fork == Fork::Heze,
               "payload attestation data requires Gloas or Heze");
        const auto json = req.quality("application/json");
        const bool binary = req.quality("application/octet-stream") > json;
        if (!json && !binary)
            return Response::error(406, "Request application/json or application/octet-stream");
        // Gloas optimistic-sync.md permits PTC votes on optimistic heads.
        // They attest to timeliness and availability, never execution validity.
        const auto [wall, elapsed] = wall_time();
        if (wall != slot)
            return Response::error(503, "Checkpoint outside the current slot");
        Response result;
        if (!slot || header.slot < slot) {
            result.status = 204;
            return result;
        }
        if (!ptc_data || elapsed < ptc_elapsed_ms)
            return Response::error(503, "No local PTC observation for this head");
        result.version = names[usize(spec.fork)];
        if (binary) {
            const auto bytes = encode(spec, *ptc_data);
            result.octet_stream = true;
            result.body.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        } else
            result.body =
                Json{{"version", result.version}, {"data", BlockJson(spec).field(*ptc_data)}}.dump();
        return result;
    }
    void load_payload_pool(BeaconState &state, const fs::path &file) {
        ensure(spec.checks_signatures && (spec.fork == Fork::Gloas || spec.fork == Fork::Heze),
               "payload attestations require Gloas or Heze");
        // Gloas validator.md groups votes by data. For a single parent there
        // are at most four combinations of payload presence and availability.
        const auto width = Codec<PayloadAttestation>::fixed(spec);
        const auto limit = multiply(width, 4);
        ensure(fs::is_regular_file(fs::symlink_status(file)) && file.extension() != ".ssz_snappy" &&
                   fs::file_size(file) <= limit,
               "expected a bounded uncompressed payload attestation pool");
        auto raw = read_file(file);
        ensure(raw.size() <= limit && raw.size() % width == 0, "wrong payload attestation length");
        Shared cache;
        Step step(spec, state, cache);
        std::set<std::pair<bool, bool>> groups;
        std::set<u64> seen;
        auto rows = Json::array();
        for (View bytes(raw); !bytes.empty(); bytes = bytes.subspan(width)) {
            auto item = decode<PayloadAttestation>(spec, bytes.first(width));
            const auto &data = item.data;
            ensure(slot && header.slot == slot && header.state_root == state_root &&
                       data.slot == slot && data.beacon_block_root == block_root,
                   "payload vote does not match checkpoint head");
            ensure(groups.emplace(data.payload_present, data.blob_data_available).second,
                   "duplicate payload vote data");
            auto indices = step.payload_attesters(item);
            // Repeated PTC seats contribute multiple signatures to one
            // aggregate, but a validator cannot vote for conflicting data.
            step.expect_payload_attesters(indices, data, item.signature);
            indices.erase(std::unique(indices.begin(), indices.end()), indices.end());
            for (auto index : indices)
                ensure(seen.insert(index).second, "conflicting payload votes");
            rows.push_back(BlockJson(spec).field(item));
        }
        step.settle();
        Json result = {{"version", names[usize(spec.fork)]}, {"data", std::move(rows)}};
        payload_pool.emplace(PayloadResponse{std::move(raw), result.dump()});
    }
    Response payload_attestations(const Request &req) const {
        auto query = req.query;
        bool match = true;
        if (!query.empty()) {
            ensure(split(query, "=") == "slot", "unknown payload attestation filter");
            match = decimal(query) == slot;
        }
        if (!payload_pool)
            return Response::error(404, "Payload attestation pool unavailable");
        const auto json = req.quality("application/json");
        Response result;
        result.version = names[usize(spec.fork)];
        if (req.quality("application/octet-stream") > json) {
            result.octet_stream = true;
            if (match)
                result.ssz = &payload_pool->ssz;
        } else if (!json)
            return Response::error(406, "Request application/json or application/octet-stream");
        else if (match)
            result.cached_json = payload_pool->json;
        else
            result.body = Json{{"version", result.version}, {"data", Json::array()}}.dump();
        return result;
    }
    void load_preferences(BeaconState &state, const fs::path &file) {
        ensure(spec.checks_signatures && (spec.fork == Fork::Gloas || spec.fork == Fork::Heze),
               "proposer preferences require Gloas or Heze");
        // Both API forks have fixed-length BLS records. A single checkpoint
        // has at most one canonical dependent root per proposal slot.
        const auto width = Codec<SignedProposerPreferences>::fixed(spec);
        const auto limit = multiply(width, state.proposer_lookahead.size());
        ensure(fs::is_regular_file(fs::symlink_status(file)) && fs::file_size(file) <= limit &&
                   file.extension() != ".ssz_snappy",
               "expected a bounded uncompressed proposer preferences list");
        const auto raw = read_file(file);
        ensure(raw.size() <= limit && raw.size() % width == 0, "wrong proposer preferences length");
        Shared cache;
        Step step(spec, state, cache);
        auto &records = preferences.emplace();
        for (View bytes(raw); !bytes.empty(); bytes = bytes.subspan(width)) {
            auto entry = decode<SignedProposerPreferences>(spec, bytes.first(width));
            const auto &p = entry.message;
            const auto epoch = step.epoch_of(p.proposal_slot);
            ensure(p.proposal_slot >= slot && spec.fork_at(epoch) == spec.fork,
                   "stale or cross-fork preference");
            ensure(step.proposer_at(p.proposal_slot) == p.validator_index, "wrong preference proposer");
            const auto first = step.start_of(saturating_sub(epoch, spec.min_seed_lookahead));
            const auto anchor = slot ? step.block_root_at(saturating_sub(first, 1)) : block_root;
            ensure(anchor != Root{} && anchor == p.dependent_root, "wrong preference dependent root");
            const auto &key = step.validator(p.validator_index).pubkey;
            const auto root = step.message(p, DOMAIN_PROPOSER_PREFERENCES, epoch);
            step.expect_signature({&key, 1}, root, entry.signature);
            ensure(records.emplace(p.proposal_slot, std::move(entry)).second,
                   "duplicate preference slot");
        }
        step.settle();
    }
    Response proposer_preferences(const Request &req) const {
        auto query = req.query;
        std::optional<u64> selected;
        std::optional<Root> anchor;
        ensure(!query.ends_with('&'), "empty preference filter");
        while (!query.empty()) {
            auto part = split(query, "&");
            auto key = split(part, "=");
            if (key == "slot" && !selected)
                selected = decimal(part);
            else if (key == "dependent_root" && !anchor)
                anchor = parse_root(part);
            else
                throw Invalid("unknown or duplicate preference filter");
        }
        if (!preferences)
            return Response::error(404, "Proposer preferences unavailable");
        const auto json = req.quality("application/json");
        const bool binary = req.quality("application/octet-stream") > json;
        if (!binary && !json)
            return Response::error(406, "Request application/json or application/octet-stream");
        Response result;
        result.version = names[usize(spec.fork)];
        result.octet_stream = binary;
        auto rows = Json::array();
        for (const auto &[at, entry] : *preferences) {
            if ((selected && at != *selected) || (anchor && entry.message.dependent_root != *anchor))
                continue;
            if (binary) {
                const auto bytes = encode(spec, entry);
                result.body.append(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            } else
                rows.push_back(BlockJson(spec).field(entry));
        }
        if (!binary)
            result.body = Json{{"version", result.version}, {"data", std::move(rows)}}.dump();
        return result;
    }
    Response attestation_data(const Request &req) const {
        auto query = req.query;
        std::optional<u64> selected, committee;
        ensure(!query.ends_with('&'), "empty attestation filter");
        while (!query.empty()) {
            auto part = split(query, "&");
            auto key = split(part, "=");
            if (key == "slot" && !selected)
                selected = decimal(part);
            else if (key == "committee_index" && !committee)
                committee = decimal(part);
            else
                throw Invalid("unknown or duplicate attestation filter");
        }
        ensure(selected && *selected == slot, "only the checkpoint slot is available");
        const auto per_slot = current_assignments.committees_per_slot;
        const auto requested = committee.value_or(0);
        ensure(requested < per_slot, "committee outside assigned range");
        const auto first = (slot % spec.slots_per_epoch) * per_slot;
        const auto &starts = current_assignments.committee_starts;
        const bool shared = spec.has(Fork::Electra);
        ensure(shared ? starts[first] != starts[first + per_slot]
                      : starts[first + requested] != starts[first + requested + 1],
               "empty attestation committee");
        // The Beacon API forbids serving either encoding for an optimistic head.
        // In particular the server cannot infer a Gloas payload vote from a bid.
        if (head_optimistic)
            return Response::error(503, "Execution-optimistic checkpoint");
        if (!attestation_target)
            return Response::error(503, "Checkpoint lacks a consistent head or target");
        const AttestationData data{slot, shared ? 0 : requested, block_root, justified,
                                   *attestation_target};
        const auto json = req.quality("application/json");
        if (req.quality("application/octet-stream") > json) {
            const auto bytes = encode(spec, data);
            Response result;
            result.octet_stream = true;
            result.body.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            return result;
        }
        if (!json)
            return Response::error(406, "Request application/json or application/octet-stream");
        return Response::json({{"data",
                                {{"slot", to_string(data.slot)},
                                 {"index", to_string(data.index)},
                                 {"beacon_block_root", hex(data.beacon_block_root)},
                                 {"source", checkpoint(data.source)},
                                 {"target", checkpoint(data.target)}}}});
    }
    static string block_response(const Spec &network, bool execution_optimistic, bool is_final,
                                 Json data) {
        Json answer = {{"version", names[usize(network.fork)]},
                       {"execution_optimistic", execution_optimistic},
                       {"finalized", is_final}};
        answer["data"] = std::move(data);
        return answer.dump();
    }
    static Json signed_header(const Spec &network, const BeaconBlockHeader &message,
                              const SignedBeaconBlock &block, const Root &root) {
        SignedBeaconBlockHeader signed_value{message, block.signature, block.pq_signature};
        return {{"root", hex(root)},
                {"canonical", true},
                {"header", BlockJson(network).field(signed_value)}};
    }
    static builder::SignedBlindedBeaconBlock blind(const Spec &network, SignedBeaconBlock &&block,
                                                   const Root &root) {
        // Only swap the execution payload. The proposer signed the original root.
        builder::SignedBlindedBeaconBlock blinded;
        auto &b = block.message;
        blinded.signature = block.signature;
        blinded.message = {.slot = b.slot,
                           .proposer_index = b.proposer_index,
                           .parent_root = b.parent_root,
                           .state_root = b.state_root,
                           .body = {.consensus = std::move(b.body)}};
        auto &body = blinded.message.body;
        body.execution_payload_header = execution_header(network, body.consensus.execution_payload);
        ensure(hash_tree_root(network, blinded.message) == root, "blinded block root mismatch");
        return blinded;
    }
    bool can_bootstrap() const {
        return spec.has(Fork::Altair) && !spec.has(Fork::Izar) && slot == header.slot &&
               header.state_root == state_root;
    }
    void build_bootstrap(const BeaconState &state, const BeaconBlockBody *body) {
        LightClientBootstrap value;
        value.header.beacon = header;
        value.current_sync_committee = state.current_sync_committee;
        value.current_sync_committee_branch = state_proof(spec, state, 22).branch;
        if (spec.has(Fork::Capella)) {
            ensure(body, "missing execution proof source");
            auto proof = execution_proof(spec, *body);
            if (spec.has(Fork::Gloas))
                value.header.execution_block_hash = proof.leaf;
            else
                value.header.execution = execution_header(spec, body->execution_payload);
            value.header.execution_branch = std::move(proof.branch);
        }
        // Verify the exact wire object with the independent light-client indices.
        bootstrap_bytes = encode(spec, value);
        LightStore checked(spec, genesis_validators_root, block_root,
                           decode<LightClientBootstrap>(spec, bootstrap_bytes));
        bootstrap_json =
            Json{{"version", names[usize(spec.fork)]}, {"data", BlockJson(spec).field(value)}}.dump();
    }
    void load_block(BeaconState &state, Buffer signed_block) {
        ensure(header.slot == slot && slot != 0,
               "--block requires the checkpoint at its nonzero block slot");
        block_bytes = std::move(signed_block);
        auto block = decode<SignedBeaconBlock>(spec, block_bytes);
        ensure(block.message.state_root == state_root &&
                   hash_tree_root(spec, block.message) == block_root,
               "signed block does not match checkpoint");
        Shared cache;
        Step step(spec, state, cache);
        step.expect_block_signature(block);
        if (spec.has(Fork::Altair) && !spec.has(Fork::Izar)) {
            // A standalone block has not passed archive replay. Verify the sync vote
            // against the previous slot, including across epoch and fork boundaries.
            const auto &aggregate = block.message.body.sync_aggregate;
            const auto &keys = state.current_sync_committee.pubkeys;
            std::vector<Pubkey> participants;
            for (usize i = 0; i < keys.size(); ++i)
                if (aggregate.sync_committee_bits.get(i))
                    participants.push_back(keys[i]);
            const auto previous = slot - 1;
            const auto root = step.block_root_at(previous);
            ensure(root == header.parent_root, "wrong parent for sync committee vote");
            const auto domain = step.domain(DOMAIN_SYNC_COMMITTEE, step.epoch_of(previous));
            step.expect_signature_of_any(participants, signing_root(spec, root, domain),
                                         aggregate.sync_committee_signature);
            head_aggregate = aggregate;
        }
        step.settle();
        observe_proposal(header);
        if (can_bootstrap() && bootstrap_bytes.empty())
            build_bootstrap(state, &block.message.body);
        header_data = signed_header(spec, header, block, block_root);
        const auto &votes = block.message.body.attestations;
        attestation_bytes = encode(spec, votes);
        BlockJson json(spec);
        const auto is_final = at_checkpoint(finalized, false);
        attestations_json = block_response(spec, optimistic, is_final, json.field(votes));
        block_json = block_response(spec, optimistic, is_final, json.field(block));
        if (spec.has(Fork::Bellatrix) && !spec.has(Fork::Gloas)) {
            auto blinded = blind(spec, std::move(block), block_root);
            blinded_bytes = encode(spec, blinded);
            blinded_json = block_response(spec, optimistic, is_final, json.field(blinded));
        }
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
    bool retained_state(string_view id) const {
        if (!finalized_state || id == "head")
            return false;
        const auto &post = *finalized_state;
        if (id == "genesis")
            return post.slot == 0;
        if (id == "finalized" || id == "justified") {
            // A block before a missed boundary slot is not the state at
            // that boundary, even if the checkpoint names the same block.
            const auto &c = id == "finalized" ? finalized : justified;
            return c.root == finalized.root && post.slot == multiply(c.epoch, spec.slots_per_epoch);
        }
        return id.starts_with("0x") ? parse_root(id) == post.root : decimal(id) == post.slot;
    }
    bool state_finalized() const { return historical || at_checkpoint(finalized, true); }
    // process_slot records both roots before advancing the state. An empty
    // slot has its own state but repeats the previous block. The terminal slot
    // has not entered either ring yet, so it must be handled by the head view.
    std::optional<Response> recent_root(const Request &req, string_view id, bool state) const {
        const auto span = spec.slots_per_historical_root;
        const auto first = saturating_sub(slot, span);
        const auto &roots = (state ? recent_states : recent_blocks).items();
        const auto &blocks = recent_blocks.items();
        auto block = [&](u64 at) -> const Root & { return blocks[at % span]; };
        auto boundary = [&](const Checkpoint &cp) -> std::optional<u64> {
            if (cp.epoch > slot / spec.slots_per_epoch)
                return {};
            const auto at = cp.epoch * spec.slots_per_epoch;
            if (at < first || at >= slot || cp.root == Root{} || block(at) != cp.root)
                return {};
            return at;
        };
        const auto final = boundary(finalized);
        u64 at = 0;
        if (id == "finalized" || id == "justified") {
            const auto selected = id == "finalized" ? final : boundary(justified);
            if (!selected)
                return {};
            at = *selected;
            if (!state)
                while (at > first && block(at - 1) == block(at))
                    --at;
        } else if (id.starts_with("0x")) {
            const auto target = parse_root(id);
            if (target == Root{})
                return {};
            // Search only populated entries in chronological order so a
            // repeated block root resolves to its earliest recorded slot.
            for (at = first; at < slot && roots[at % span] != target; ++at) {}
        } else if (id != "genesis")
            at = decimal(id);
        if (at < first || at >= slot || block(at) == Root{} || roots[at % span] == Root{})
            return {};
        // The first entry after wraparound has no predecessor to distinguish
        // a block produced there from one carried forward through a miss.
        if (!state && at && (at == first || block(at - 1) == Root{} || block(at - 1) == block(at)))
            return {};
        const auto fork = spec.fork_at(at / spec.slots_per_epoch);
        bool unchecked = fork >= Fork::Capella;
        if (execution && at >= execution->first_slot && !optimistic)
            unchecked = false;
        else if (fork == Fork::Bellatrix && merged)
            return {}; // Roots cannot establish the exact Merge slot.
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        return Response::json({{"data", {{"root", hex(roots[at % span])}}},
                               {"execution_optimistic", unchecked},
                               {"finalized", at == 0 || (final && at <= *final)}});
    }
    Response view(const Json &data, bool state) const {
        return Response::json({{"data", data},
                               {"execution_optimistic", optimistic},
                               {"finalized", state ? state_finalized() : at_checkpoint(finalized, false)}});
    }
    string start_list(bool versioned = false) const {
        string prefix = R"({"execution_optimistic":)";
        prefix += optimistic ? "true" : "false";
        prefix += R"(,"finalized":)";
        prefix += state_finalized() ? "true" : "false";
        if (versioned)
            prefix += R"(,"version":")" + string(names[usize(spec.fork)]) + '"';
        prefix += R"(,"data":[)";
        return prefix;
    }
    std::vector<usize> sync_members(u64 selected) const {
        ensure(spec.has(Fork::Altair) && !spec.has(Fork::Izar) &&
                   selected >= spec.start_of(Fork::Altair) && selected < spec.start_of(Fork::Izar),
               "sync committees exist from Altair through Heze");
        const auto period = divide(slot / spec.slots_per_epoch, spec.epochs_per_sync_committee_period);
        const auto requested = divide(selected, spec.epochs_per_sync_committee_period);
        ensure(requested == period || requested == period + 1, "unknown sync committee period");
        const auto &committee = requested == period ? current_sync : next_sync;
        std::lock_guard lock(key_mutex);
        return key_index.places(validators, committee.pubkeys.items());
    }
    Response sync_duties(const Request &req, string_view body) const {
        ensure(req.query.empty(), "unexpected sync duties query");
        const auto epoch = decimal(req.path.substr(sync_route.size()));
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        const auto ids = duty_indices(body, 8192);
        const auto members = sync_members(epoch);
        std::map<usize, std::vector<string>> positions;
        for (usize seat = 0; seat < members.size(); ++seat)
            positions[members[seat]].push_back(to_string(seat));
        auto rows = Json::array();
        for (auto id : ids) {
            auto entry = positions.find(id);
            if (entry == positions.end())
                continue;
            rows.push_back({{"pubkey", public_key(validators[id])},
                            {"validator_index", to_string(id)},
                            {"validator_sync_committee_indices", entry->second}});
            positions.erase(entry);
        }
        return Response::json({{"execution_optimistic", head_optimistic}, {"data", rows}});
    }
    static bool block_optimistic(const Spec &network, const BeaconBlock &block) {
        // A manifest's Engine marker is not execution validation by this server.
        return network.has(Fork::Capella) ||
               (network.has(Fork::Bellatrix) &&
                block.body.execution_payload != zero<ExecutionPayload>(network));
    }
    Response block_rewards(const Request &req) const {
        ensure(req.query.empty(), "unexpected block rewards query");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        const auto selected = block_slot(req.path.substr(block_rewards_route.size()));
        const ArchiveResponder::RewardRecord *record = nullptr;
        try {
            if (archive && selected)
                record = archive->block_rewards_at(*selected);
        } catch (const std::exception &) {
            return Response::error(503, "Verified archive block unavailable");
        }
        if (!record)
            return Response::error(404, "Block or required state not found");
        if (!record->amounts)
            return Response::error(400, "Block rewards require Altair or later");
        const auto &r = *record->amounts;
        const bool is_final = *selected == header.slot ? at_checkpoint(finalized, false)
                                                       : finalized_slot && *selected <= *finalized_slot;
        return Response::json({{"execution_optimistic", record->execution_optimistic},
                               {"finalized", is_final},
                               {"data",
                                {{"proposer_index", to_string(r.proposer_index)},
                                 {"total", to_string(r.total())},
                                 {"attestations", to_string(r.attestations)},
                                 {"sync_aggregate", to_string(r.sync_aggregate)},
                                 {"proposer_slashings", to_string(r.proposer_slashings)},
                                 {"attester_slashings", to_string(r.attester_slashings)}}}});
    }
    Response attestation_rewards(const Request &req, string_view body) const {
        ensure(req.query.empty(), "unexpected attestation rewards query");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        const auto selected = decimal(req.path.substr(attestation_rewards_route.size()));
        const auto current = slot / spec.slots_per_epoch;
        if (!current || selected != current - 1 ||
            slot % spec.slots_per_epoch != spec.slots_per_epoch - 1)
            return Response::error(404, "End of next epoch unavailable");
        RegistryFilters filters;
        filters.post(body, true);
        if (filters.ids.size() > 2048)
            return Response::error(413, "At most 2048 validator IDs");
        std::set<usize> wanted;
        for (const auto &id : filters.ids)
            if (auto index = validator_index(id))
                wanted.insert(*index);
        // Lazy evaluation keeps other routes independent of reward calculation.
        // Concurrent readers share the same immutable deltas.
        std::call_once(reward_once, [this] { rewards = epoch_rewards(spec, state_bytes); });
        Response result;
        result.stream = [this, all = filters.ids.empty(), wanted = std::move(wanted)](int fd) {
            ChunkWriter out(fd);
            auto &s = out.data;
            s = R"({"execution_optimistic":)";
            s += optimistic ? "true" : "false";
            s += R"(,"finalized":)";
            s += at_checkpoint(finalized, true) ? "true" : "false";
            s += R"(,"data":{"ideal_rewards":[)";
            bool first = true;
            for (const auto &r : rewards.ideal) {
                if (!first)
                    s += ',';
                first = false;
                s += R"({"effective_balance":")" + to_string(r.effective_balance);
                s += R"(","source":")" + to_string(r.source);
                s += R"(","target":")" + to_string(r.target);
                s += R"(","head":")" + to_string(r.head);
                if (r.inclusion)
                    s += R"(","inclusion_delay":")" + to_string(*r.inclusion);
                s += R"(","inactivity":"0"})";
                if (s.size() >= 65536 && !out.flush())
                    return;
            }
            s += R"(],"total_rewards":[)";
            first = true;
            auto row = [&](usize i) {
                auto delta = [i](const Deltas &part) {
                    const auto r = part.rewards[i], p = part.penalties[i];
                    return r >= p ? to_string(r - p) : "-" + to_string(p - r);
                };
                const auto &parts = rewards.parts;
                if (!first)
                    s += ',';
                first = false;
                s += R"({"validator_index":")" + to_string(i);
                s += R"(","source":")" + delta(parts[0]);
                s += R"(","target":")" + delta(parts[1]);
                s += R"(","head":")" + delta(parts[2]);
                if (parts.size() == 5)
                    s += R"(","inclusion_delay":")" + to_string(parts[3].rewards[i]);
                s += R"(","inactivity":")" + delta(parts.back()) + R"("})";
                return s.size() < 65536 || out.flush();
            };
            if (all) {
                for (usize i = 0; i < rewards.is_eligible.size(); ++i)
                    if (rewards.is_eligible[i] && !row(i))
                        return;
            } else {
                for (const auto i : wanted)
                    if (!row(i))
                        return;
            }
            s += "]}}";
            out.finish();
        };
        return result;
    }
    Response sync_committee_rewards(const Request &req, string_view body) const {
        ensure(req.query.empty(), "unexpected sync rewards query");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        const auto selected = block_slot(req.path.substr(sync_rewards_route.size()));
        if (!selected || *selected > header.slot)
            return Response::error(404, "Block unavailable");
        const auto epoch = *selected / spec.slots_per_epoch;
        const auto network = spec.at(spec.fork_at(epoch));
        ensure(network.has(Fork::Altair) && !network.has(Fork::Izar), "No sync committee on this fork");
        const SyncPeriod *past = nullptr;
        u64 seat_reward = sync_reward;
        if (epoch != slot / spec.slots_per_epoch) {
            const auto it = archive_sync_rewards.find(epoch);
            if (it == archive_sync_rewards.end())
                return Response::error(404, "Reward state unavailable");
            seat_reward = it->second;
            past = &archive_committees.at(epoch / network.epochs_per_sync_committee_period);
        }
        RegistryFilters filters;
        filters.post(body, true);
        if (filters.ids.size() > 2048)
            return Response::error(413, "At most 2048 validator IDs");
        std::set<usize> wanted;
        for (const auto &id : filters.ids) {
            if (!past) {
                if (auto index = validator_index(id))
                    wanted.insert(*index);
            } else if (id.starts_with("0x")) {
                const auto it = past->by_key.find(parse_key(id, false));
                if (it != past->by_key.end())
                    wanted.insert(it->second);
            } else if (const auto index = decimal(id); index < UINT32_MAX)
                wanted.insert(usize(index));
        }

        SyncAggregate aggregate;
        bool execution_optimistic = optimistic;
        if (*selected == header.slot && head_aggregate)
            aggregate = *head_aggregate;
        else {
            std::optional<Buffer> raw;
            try {
                if (archive)
                    raw = archive->block_at(*selected);
            } catch (const std::exception &) {
                return Response::error(503, "Verified archive block unavailable");
            }
            if (!raw)
                return Response::error(404, "Signed block unavailable");
            auto block = decode<SignedBeaconBlock>(network, *raw);
            execution_optimistic = block_optimistic(network, block.message);
            aggregate = std::move(block.message.body.sync_aggregate);
        }

        // A validator may have several seats, each with an independent vote.
        // Count only the committee reward. Proposing this block pays separately.
        const auto live = past ? std::vector<usize>{} : sync_members(epoch);
        const auto &members = past ? past->seats : live;
        std::map<usize, std::int64_t> net;
        for (usize i = 0; i < members.size(); ++i)
            if (filters.ids.empty() || wanted.contains(members[i]))
                net[members[i]] += aggregate.sync_committee_bits.get(i) ? 1 : -1;
        auto rows = Json::array();
        for (const auto &[index, count] : net) {
            const auto amount = multiply(seat_reward, u64(count < 0 ? -count : count));
            ensure(amount <= INT64_MAX, "sync committee reward overflow");
            const auto reward = count < 0 ? -std::int64_t(amount) : std::int64_t(amount);
            rows.push_back({{"validator_index", to_string(index)}, {"reward", to_string(reward)}});
        }
        const bool is_final = *selected == header.slot ? at_checkpoint(finalized, false)
                                                       : finalized_slot && *selected <= *finalized_slot;
        return Response::json({{"execution_optimistic", execution_optimistic},
                               {"finalized", is_final},
                               {"data", std::move(rows)}});
    }
    Response sync_committees(string_view query) const {
        auto selected = slot / spec.slots_per_epoch;
        if (!query.empty()) {
            ensure(split(query, "=") == "epoch", "invalid sync committee filter");
            selected = decimal(query);
        }
        const auto members = sync_members(selected);
        // Membership can repeat. Every position must stay in its original subnet.
        ensure(!members.empty() && members.size() % 4 == 0, "invalid sync committee size");
        auto indices = Json::array(), aggregates = Json::array();
        const auto width = members.size() / 4;
        for (usize i = 0; i < members.size(); ++i) {
            if (i % width == 0)
                aggregates.push_back(Json::array());
            auto id = to_string(members[i]);
            indices.push_back(id);
            aggregates.back().push_back(id);
        }
        return view({{"validators", indices}, {"validator_aggregates", aggregates}}, true);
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
        const auto selected_epoch = epoch.value_or(slot / spec.slots_per_epoch);
        const auto &schedule = assignments(selected_epoch);
        const auto &committee_members = schedule.committee_members;
        const auto &committee_starts = schedule.committee_starts;
        const auto committees_per_slot = schedule.committees_per_slot;
        ensure(!selected_slot || *selected_slot / spec.slots_per_epoch == selected_epoch,
               "slot outside requested epoch");
        ensure(!index || *index < committees_per_slot, "committee index out of range");

        // Encode numeric values directly to avoid allocating a JSON object per
        // validator when a client requests the entire epoch.
        Response response;
        auto &body = response.body;
        body = start_list();
        const auto first_slot = multiply(selected_epoch, spec.slots_per_epoch);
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
    Pubkey parse_key(string_view id, bool allow_pq = true) const {
        const bool izar = allow_pq && spec.has(Fork::Izar);
        ensure(id.size() == 98 || (izar && id.size() == 82), "invalid public key length");
        auto bytes = unhex(id);
        Pubkey key{};
        std::copy(bytes.begin(), bytes.end(), key.end() - bytes.size());
        ensure(!izar || is_pq_key(key), "invalid Izar public key padding");
        return key;
    }
    std::optional<usize> validator_index(string_view id) const {
        if (!id.starts_with("0x")) {
            auto index = decimal(id);
            if (index < validators.size())
                return usize(index);
            return {};
        }
        auto key = parse_key(id);
        // Shared::place builds its compact index lazily on first key lookup.
        std::lock_guard lock(key_mutex);
        return key_index.place(validators, key, spec.has(Fork::Izar));
    }
    Response validator(string_view id) const {
        auto i = validator_index(id);
        if (!i)
            return Response::error(404, "Unknown validator");
        auto status = validator_status(validators[*i], balances[*i], slot / spec.slots_per_epoch);
        Response result;
        auto &out = result.body;
        out.reserve(768);
        out += R"({"data":)";
        RegistryJson{out}.validator(*i, balances[*i], status, validators[*i], spec.has(Fork::Izar));
        out += R"(,"execution_optimistic":)";
        out += optimistic ? "true" : "false";
        out += R"(,"finalized":)";
        out += state_finalized() ? "true}" : "false}";
        return result;
    }
    Response collection(const Request &req, std::optional<string_view> body, ValidatorQuery kind) const {
        const auto json = req.quality("application/json");
        const bool ids_only = kind != ValidatorQuery::Records;
        const bool binary = ids_only && req.quality("application/octet-stream") > json;
        if (!binary && !json)
            return Response::error(406, "Unsupported response format");
        RegistryFilters filters;
        if (body) {
            ensure(req.query.empty(), "unexpected POST query");
            filters.post(*body, ids_only);
        } else {
            filters.query(req.query, ids_only);
        }
        if (filters.ids.size() > (body ? 2048 : 64))
            return Response::error(body ? 413 : 414,
                                   body ? "At most 2048 IDs per POST" : "At most 64 IDs per GET");
        std::vector<usize> indices;
        for (const auto &id : filters.ids)
            if (auto i = validator_index(id))
                indices.push_back(*i);
        std::sort(indices.begin(), indices.end());
        indices.erase(std::unique(indices.begin(), indices.end()), indices.end());

        Response result;
        result.octet_stream = binary;
        const bool all = filters.ids.empty();
        filters.ids.clear();
        const bool reusable = all && !binary && filters.statuses.empty();
        auto emit = [this, filters = std::move(filters), indices = std::move(indices), kind, all,
                     binary](ChunkWriter &out, bool buffer) {
            if (!binary)
                out.data += start_list();
            RegistryJson row{out.data};
            const auto count = all ? validators.size() : indices.size();
            const auto epoch = slot / spec.slots_per_epoch;
            const auto izar = spec.has(Fork::Izar);
            bool first = true;
            for (usize n = 0; n < count; ++n) {
                const auto i = all ? n : indices[n];
                if (kind == ValidatorQuery::Identities) {
                    // The identity schema fixes pubkey at 48 bytes in both encodings.
                    const auto &v = validators[i];
                    const auto key = izar ? as_pubkey(v.pq().pq_pubkey) : v.pubkey;
                    if (binary) {
                        out.append(little(u64(i)));
                        out.append(key);
                        out.append(little(v.activation_epoch));
                    } else {
                        if (!first)
                            out.data += ',';
                        row.identity(i, key, v.activation_epoch);
                    }
                } else if (binary) {
                    out.append(little(u64(i)));
                    out.append(little(u64(balances[i])));
                } else {
                    string_view status;
                    if (kind == ValidatorQuery::Records) {
                        status = validator_status(validators[i], balances[i], epoch);
                        if (!filters.matches(status))
                            continue;
                    }
                    if (!first)
                        out.data += ',';
                    if (kind == ValidatorQuery::Balances) {
                        row.balance(i, balances[i]);
                    } else {
                        row.validator(i, balances[i], status, validators[i], izar);
                    }
                }
                first = false;
                if (!buffer && out.data.size() >= 65536 && !out.flush())
                    return false;
            }
            if (!binary)
                out.data += "]}";
            return true;
        };
        if (reusable) {
            result.cached_json = registry_cache.lookup(kind, emit);
            if (!result.cached_json.empty())
                return result;
        }
        result.stream = [this, emit = std::move(emit), kind, reusable](int fd) {
            ChunkWriter out(fd);
            if (emit(out, false) && out.finish() && reusable)
                registry_cache.remember(kind, out.written);
        };
        return result;
    }
    Response builder_list(const Request &req, string_view body) const {
        if (!spec.has(Fork::Gloas))
            return Response::error(400, "Builders require Gloas");
        if (!req.accepts("application/json"))
            return Response::error(406, "Request application/json");
        ensure(req.query.empty(), "unexpected builder query");
        RegistryFilters filters;
        filters.builders = true;
        filters.post(body, false);
        if (filters.ids.size() > 2048)
            return Response::error(413, "At most 2048 IDs per POST");
        const bool all = filters.ids.empty();
        std::set<u64> indices;
        std::set<Pubkey> keys;
        for (const auto &id : filters.ids) {
            if (id.starts_with("0x"))
                keys.insert(parse_key(id));
            else
                indices.insert(decimal(id));
        }
        Response result;
        result.stream = [this, all, indices = std::move(indices), keys = std::move(keys),
                         statuses = std::move(filters.statuses)](int fd) {
            ChunkWriter out(fd);
            out.data = start_list();
            bool first = true;
            const bool izar = spec.has(Fork::Izar);
            for (usize i = 0; i < builders.size(); ++i) {
                const auto &b = builders[i];
                if (!all && !indices.contains(i) &&
                    (keys.empty() || !keys.contains(izar ? as_pubkey(b.pq_pubkey) : b.pubkey)))
                    continue;
                const string_view status = b.withdrawable_epoch != FAR_FUTURE  ? "exited"
                                           : b.deposit_epoch < finalized.epoch ? "active"
                                                                               : "pending";
                if (!statuses.empty() && !statuses.contains(status))
                    continue;
                if (!first)
                    out.data += ',';
                first = false;
                Json row = {{"index", to_string(i)},
                            {"status", status},
                            {"builder",
                             {{"pubkey", izar ? hex(b.pq_pubkey) : hex(b.pubkey)},
                              {"version", to_string(b.version)},
                              {"execution_address", hex(b.execution_address)},
                              {"balance", to_string(b.balance)},
                              {"deposit_epoch", to_string(b.deposit_epoch)},
                              {"withdrawable_epoch", to_string(b.withdrawable_epoch)}}}};
                out.data += row.dump();
                if (out.data.size() >= 65536 && !out.flush())
                    return;
            }
            out.data += "]}";
            out.finish();
        };
        return result;
    }
    static Json list_item(const PendingDeposit &item) {
        return {{"pubkey", hex(item.pubkey)},
                {"withdrawal_credentials", hex(item.withdrawal_credentials)},
                {"amount", to_string(item.amount)},
                {"signature", hex(item.signature)},
                {"slot", to_string(item.slot)}};
    }
    static Json list_item(const PendingPartialWithdrawal &item) {
        return {{"validator_index", to_string(item.validator_index)},
                {"amount", to_string(item.amount)},
                {"withdrawable_epoch", to_string(item.withdrawable_epoch)}};
    }
    static Json list_item(const PendingConsolidation &item) {
        return {{"source_index", to_string(item.source_index)},
                {"target_index", to_string(item.target_index)}};
    }
    static Json list_item(const BuilderPendingWithdrawal &item) {
        return {{"fee_recipient", hex(item.fee_recipient)},
                {"amount", to_string(item.amount)},
                {"builder_index", to_string(item.builder_index)}};
    }
    static Json list_item(const BuilderPendingPayment &item) {
        return {{"weight", to_string(item.weight)},
                {"withdrawal", list_item(item.withdrawal)},
                {"proposer_index", to_string(item.proposer_index)}};
    }
    static Json list_item(u64 index) { return to_string(index); }
    template <typename T>
    Response versioned_list(const Request &req, const Buffer &queue, Fork first) const {
        if (!spec.has(first))
            return Response::error(400, "State field unavailable before " + string(names[usize(first)]));
        ensure(req.query.empty(), "unexpected state list query");
        Response result;
        result.version = names[usize(spec.fork)];
        const auto json = req.quality("application/json");
        if (req.quality("application/octet-stream") > json) {
            // An empty queue has a valid zero-byte SSZ encoding.
            result.ssz = &queue;
            return result;
        }
        if (!json)
            return Response::error(406, "Request application/json or application/octet-stream");
        const auto width = Codec<T>::fixed(spec);
        ensure(width && width != dynamic && queue.size() % width == 0, "invalid state list");
        result.stream = [this, bytes = View(queue), width](int fd) {
            ChunkWriter out(fd);
            out.data = start_list(true);
            for (usize offset = 0; offset < bytes.size(); offset += width) {
                if (offset)
                    out.data += ',';
                out.data += list_item(decode<T>(spec, bytes.subspan(offset, width))).dump();
                if (out.data.size() >= 65536 && !out.flush())
                    return;
            }
            out.data += "]}";
            out.finish();
        };
        return result;
    }
    Response block_view(const Request &req, const Buffer &ssz, const string &json,
                        bool default_ssz = false) const {
        ensure(req.query.empty(), "unexpected block query");
        if (json.empty())
            return Response::error(404, "Block data unavailable");
        Response result;
        result.version = names[usize(spec.fork)];
        const auto weight = req.quality("application/json");
        if ((default_ssz && req.accept.empty()) || req.quality("application/octet-stream") > weight)
            result.ssz = &ssz;
        else if (weight)
            result.cached_json = json;
        else
            return Response::error(406, "Request application/json or application/octet-stream");
        return result;
    }
    std::optional<u64> block_slot(string_view id) const {
        if (matches(id, false))
            return header.slot;
        if (!archive || id == "genesis")
            return {};
        if (id == "finalized")
            return finalized_slot;
        if (id.starts_with("0x"))
            return archive->block_slot(parse_root(id));
        return decimal(id);
    }
    template <typename T> Response light_object(const Request &req, const Forked<T> &item) const {
        ensure(req.query.empty(), "unexpected light client query");
        const auto network = spec.at(item.first);
        Response result;
        result.version = names[usize(item.first)];
        const auto weight = req.quality("application/json");
        if (req.quality("application/octet-stream") > weight) {
            auto bytes = encode(network, item.second);
            result.octet_stream = true;
            result.body.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
        } else if (weight)
            result.body =
                Json{{"version", result.version}, {"data", BlockJson(network).field(item.second)}}
                    .dump();
        else
            return Response::error(406, "Request application/json or application/octet-stream");
        return result;
    }
    Response light_updates(const Request &req) const {
        auto query = req.query;
        std::optional<u64> start, count;
        ensure(!query.ends_with('&'), "empty light update parameter");
        while (!query.empty()) {
            auto part = split(query, "&");
            auto key = split(part, "=");
            if (key == "start_period" && !start)
                start = decimal(part);
            else if (key == "count" && !count)
                count = decimal(part);
            else
                throw Invalid("unknown or duplicate light update parameter");
        }
        ensure(start && count, "start_period and count are required");
        if (!light)
            return Response::error(404, "No light client archive");
        const auto weight = req.quality("application/json");
        const bool binary = req.quality("application/octet-stream") > weight;
        if (!weight && !binary)
            return Response::error(406, "Request application/json or application/octet-stream");
        Response response;
        response.octet_stream = binary;
        if (!binary)
            response.body = "[";
        for (auto item : light->updates(*start, *count)) {
            const auto &[fork, update] = *item;
            const auto network = spec.at(fork);
            if (binary) {
                const auto bytes = encode(network, update);
                const auto epoch = update.attested_header.beacon.slot / network.slots_per_epoch;
                const auto digest = fork_digest(network, epoch, genesis_validators_root);
                const auto length = little(u64(digest.size() + bytes.size()));
                for (auto part : {View(length), View(digest), View(bytes)})
                    response.body.append(reinterpret_cast<const char *>(part.data()), part.size());
            } else {
                if (response.body.size() > 1)
                    response.body += ',';
                response.body +=
                    Json{{"version", names[usize(fork)]}, {"data", BlockJson(network).field(update)}}
                        .dump();
            }
        }
        if (!binary)
            response.body += ']';
        return response;
    }
    static Response column_list(const Spec &network, std::vector<View> data, bool binary, bool final,
                                bool execution_optimistic) {
        Response result;
        result.version = names[usize(network.fork)];
        result.octet_stream = binary;
        // Stream one immutable sidecar at a time. A full response can be
        // much larger than a block, especially as JSON.
        result.stream = [network, data = std::move(data), binary, final, execution_optimistic](int fd) {
            ChunkWriter out(fd);
            if (binary) {
                // A filtered SSZ list needs a new offset table.
                Buffer offsets(data.size() * 4);
                usize next = offsets.size();
                for (usize i = 0; i < data.size(); ++i) {
                    offset_to(offsets, i * 4, next);
                    next += data[i].size();
                }
                if (!offsets.empty())
                    out.append(offsets);
            } else {
                out.data = R"({"version":")";
                out.data += names[usize(network.fork)];
                out.data += R"(","execution_optimistic":)";
                out.data += execution_optimistic ? "true" : "false";
                out.data += R"(,"finalized":)";
                out.data += final ? "true" : "false";
                out.data += R"(,"data":[)";
            }
            for (usize i = 0; i < data.size(); ++i) {
                if (binary)
                    out.append(data[i]);
                else {
                    if (i)
                        out.data += ',';
                    auto column = decode<DataColumnSidecar>(network, data[i]);
                    out.data += BlockJson(network).field(column).dump();
                }
                if (out.data.size() >= 65536 && !out.flush())
                    return;
            }
            if (!binary)
                out.data += "]}";
            out.finish();
        };
        return result;
    }
    Response availability(const Request &req, string_view route) const {
        const auto selected = block_slot(req.path.substr(route.size()));
        const bool columns = route == columns_route;
        std::set<Root> wanted;
        std::array<bool, 128> indices{};
        indices.fill(req.query.empty());
        auto query = req.query;
        ensure(!query.ends_with('&'), "empty availability filter");
        while (!query.empty()) {
            auto list = split(query, "&");
            ensure(split(list, "=") == (columns ? "indices" : "versioned_hashes") && !list.empty(),
                   "invalid availability filter");
            while (!list.empty()) {
                auto value = query_item(list);
                if (columns) {
                    const auto i = decimal(value);
                    ensure(i < indices.size() && !indices[i], "invalid or duplicate column index");
                    indices[i] = true;
                } else
                    ensure(wanted.insert(parse_root(value)).second, "duplicate versioned hash");
            }
        }
        const auto json = req.quality("application/json");
        const bool binary = req.quality("application/octet-stream") > json;
        if (!binary && !json)
            return Response::error(406, "Request application/json or application/octet-stream");
        std::optional<Buffer> raw;
        try {
            if (archive && selected)
                raw = archive->block_at(*selected);
        } catch (const std::exception &) {
            return Response::error(503, "Verified archive block unavailable");
        }
        const bool live = head_columns && selected == header.slot;
        if (!live && !raw)
            return Response::error(404, "Block unavailable");
        const bool final =
            live ? at_checkpoint(finalized, false) : finalized_slot && *selected <= *finalized_slot;
        const auto network = spec.at(spec.fork_at(*selected / spec.slots_per_epoch));
        const auto stored = archive_data.find(*selected);
        std::vector<View> data;
        if (columns) {
            if (!network.has(Fork::Fulu))
                return Response::error(400, "Data columns require Fulu or later");
            if (stored != archive_data.end()) {
                const auto &held = stored->second.columns;
                for (usize i = 0; i < held.size(); ++i)
                    if (indices[i] && !held[i].empty())
                        data.emplace_back(held[i]);
            }
            return column_list(network, std::move(data), binary, final, !live || head_optimistic);
        }
        if (!network.has(Fork::Deneb))
            return Response::error(400, "Blobs require Deneb or later");
        const auto block = decode<SignedBeaconBlock>(network, live ? block_bytes : *raw);
        const auto &body = block.message.body;
        const auto &keys = network.has(Fork::Gloas)
                               ? body.signed_execution_payload_bid.message.blob_kzg_commitments
                               : body.blob_kzg_commitments;
        const bool all = wanted.empty();
        for (usize i = 0; i < keys.size(); ++i) {
            // A filter selects the first matching commitment in block order.
            // With no filter, repeated commitments retain all their positions.
            if (!all && !wanted.erase(versioned_hash(keys[i])))
                continue;
            if (stored == archive_data.end())
                return Response::error(404, "Verified blobs unavailable");
            data.emplace_back(stored->second.blobs.at(i));
        }
        Response result;
        if (binary) {
            result.octet_stream = true;
            result.body.reserve(data.size() * BlobRecovery::width);
            for (auto blob : data)
                result.body.append(reinterpret_cast<const char *>(blob.data()), blob.size());
        } else {
            // Avoid a second full copy of the potentially multi-MiB hex list.
            auto &out = result.body;
            out.reserve(80 + data.size() * (2 * BlobRecovery::width + 5));
            out = R"({"execution_optimistic":)";
            out +=
                (live ? head_optimistic : block_optimistic(network, block.message)) ? "true" : "false";
            out += R"(,"finalized":)";
            out += final ? "true" : "false";
            out += R"(,"data":[)";
            for (usize i = 0; i < data.size(); ++i) {
                if (i)
                    out += ',';
                out += '"';
                out += hex(data[i]);
                out += '"';
            }
            out += "]}";
        }
        return result;
    }
    void load_local_payload(BeaconState &state, const fs::path &file) {
        ensure(spec.checks_signatures && (spec.fork == Fork::Gloas || spec.fork == Fork::Heze),
               "local payload requests require Gloas or Heze");
        const auto &bid = state.latest_execution_payload_bid;
        ensure(slot && header.slot == slot && state.latest_block_header.state_root == Root{} &&
                   bid.slot == slot && bid.builder_index == SELF_BUILD && !bid.value &&
                   !bid.execution_payment && bid.block_hash != bid.parent_block_hash,
               "expected a post-block self-build bid");
        ensure(fs::is_regular_file(fs::symlink_status(file)) && file.extension() != ".ssz_snappy" &&
                   fs::file_size(file) <= spec.max_payload_size,
               "expected a bounded uncompressed local payload request");
        const auto raw = read_file(file);
        ensure(raw.size() <= spec.max_payload_size, "local payload request too large");
        auto request = decode<NewPayloadRequest>(spec, raw);
        auto &p = request.execution_payload;
        Shared cache;
        Step step(spec, state, cache);
        ensure(request.parent_beacon_block_root == header.parent_root &&
                   bid.parent_block_root == header.parent_root &&
                   step.block_root_at(slot - 1) == header.parent_root &&
                   p.parent_hash == state.latest_block_hash && bid.parent_block_hash == p.parent_hash &&
                   p.slot_number == slot && p.timestamp == step.time_at(slot),
               "wrong local payload parent or slot");
        ensure(p.block_hash == bid.block_hash && p.prev_randao == bid.prev_randao &&
                   p.gas_limit == bid.gas_limit && p.gas_used <= p.gas_limit &&
                   (bid.fee_recipient == Address{} || bid.fee_recipient == p.fee_recipient) &&
                   p.withdrawals == state.payload_expected_withdrawals && !p.block_access_list.empty() &&
                   has_whole_transactions(p) &&
                   hash_tree_root(spec, request.execution_requests) == bid.execution_requests_root,
               "local payload disagrees with bid or expected withdrawals");
        const auto &keys = bid.blob_kzg_commitments;
        ensure(keys.size() <= spec.max_blobs(step.current_epoch()) &&
                   keys.size() == request.versioned_hashes.size() && p.blob_gas_used == keys.size() * 131072,
               "wrong local payload blob count");
        for (usize i = 0; i < keys.size(); ++i)
            ensure(request.versioned_hashes[i] == versioned_hash(keys[i]),
                   "wrong local payload commitment");
        ensure(execution_hash(spec, request) == bid.block_hash, "wrong local execution block hash");
        // Only the explicit output of build-payload can seed this cache.
        // Never reconstruct a signing candidate from a signed network envelope.
        if (wall_time().first != slot)
            return;
        ExecutionPayloadEnvelope envelope{std::move(p), std::move(request.execution_requests),
                                          SELF_BUILD, block_root, header.parent_root};
        Json result{{"version", names[usize(spec.fork)]}, {"data", BlockJson(spec).field(envelope)}};
        local_envelope.emplace(PayloadResponse{encode(spec, envelope), result.dump()});
    }
    Response validator_envelope(const Request &req, string_view path) const {
        ensure(req.query.empty(), "unexpected local envelope query");
        const auto selected = decimal(split(path, "/"));
        const auto root = parse_root(path);
        if (!local_envelope || selected != slot || root != block_root || wall_time().first != slot)
            return Response::error(404, "No cached local payload for this slot and block root");
        Response result;
        result.version = names[usize(spec.fork)];
        const auto json = req.quality("application/json");
        if (req.quality("application/octet-stream") > json)
            result.ssz = &local_envelope->ssz;
        else if (json)
            result.cached_json = local_envelope->json;
        else
            return Response::error(406, "Request application/json or application/octet-stream");
        return result;
    }
    Response execution_envelope(const Request &req, std::optional<u64> selected) const {
        ensure(req.query.empty(), "unexpected envelope query");
        std::optional<Buffer> raw;
        try {
            if (archive && selected)
                raw = archive->envelope_at(*selected);
        } catch (const std::exception &) {
            return Response::error(503, "Verified archive envelope unavailable");
        }
        const bool live = !head_envelope.empty() && selected == header.slot;
        if (!live && !raw)
            return Response::error(404, "Execution payload envelope unavailable");
        const auto network = spec.at(spec.fork_at(*selected / spec.slots_per_epoch));
        Response result;
        result.version = names[usize(network.fork)];
        const auto weight = req.quality("application/json");
        if (req.quality("application/octet-stream") > weight) {
            if (live)
                result.ssz = &head_envelope;
            else {
                result.octet_stream = true;
                result.body.assign(reinterpret_cast<const char *>(raw->data()), raw->size());
            }
        } else if (weight) {
            auto value = decode<SignedExecutionPayloadEnvelope>(network, live ? head_envelope : *raw);
            // The Orb envelope API retains the name "signature" for the Izar signature.
            Json data = {
                {"message", BlockJson(network).field(value.message)},
                {"signature", network.has(Fork::Izar) ? hex(value.pq_signature) : hex(value.signature)}};
            const bool final =
                live ? at_checkpoint(finalized, false) : finalized_slot && *selected <= *finalized_slot;
            result.body = block_response(network, !live || head_optimistic, final, std::move(data));
        } else
            return Response::error(406, "Request application/json or application/octet-stream");
        return result;
    }
    Response block_resource(const Request &req, std::optional<u64> selected, BlockPart part,
                            std::optional<Root> parent = {}) const {
        const auto unavailable = [&]() {
            if (part == BlockPart::Headers)
                return view(Json::array(), false);
            return Response::error(404, "Block unavailable");
        };
        if (part != BlockPart::Headers)
            ensure(req.query.empty(), "unexpected block query");
        if (!selected)
            return unavailable();
        if (*selected == header.slot) {
            if (parent && *parent != header.parent_root)
                return unavailable();
            if (part == BlockPart::Root)
                return view({{"root", hex(block_root)}}, false);
            if (!block_bytes.empty()) {
                switch (part) {
                case BlockPart::Full:
                    return block_view(req, block_bytes, block_json, true);
                case BlockPart::Blinded:
                    if (spec.has(Fork::Gloas))
                        return unavailable();
                    if (!spec.has(Fork::Bellatrix))
                        return block_view(req, block_bytes, block_json);
                    return block_view(req, blinded_bytes, blinded_json);
                case BlockPart::Attestations:
                    return block_view(req, attestation_bytes, attestations_json);
                case BlockPart::Header:
                    return view(header_data, false);
                case BlockPart::Headers:
                    return view(Json::array({header_data}), false);
                case BlockPart::Root:
                    break;
                }
            }
        }
        if (!archive)
            return unavailable();
        std::optional<Buffer> raw;
        try {
            raw = archive->block_at(*selected);
        } catch (const std::exception &) {
            // A previously verified archive file was removed, replaced or modified.
            return Response::error(503, "Verified archive block unavailable");
        }
        if (!raw)
            return unavailable();
        const auto network = spec.at(spec.fork_at(*selected / spec.slots_per_epoch));
        if (part == BlockPart::Blinded && network.has(Fork::Gloas))
            return unavailable();
        Response result;
        result.version = names[usize(network.fork)];
        auto as_binary = [&](View data) {
            result.octet_stream = true;
            if (!data.empty())
                result.body.assign(reinterpret_cast<const char *>(data.data()), data.size());
        };
        const auto weight = req.quality("application/json");
        const bool binary = (part == BlockPart::Full && req.accept.empty()) ||
                            req.quality("application/octet-stream") > weight;
        if (binary && part == BlockPart::Full) {
            as_binary(*raw);
            return result;
        }
        auto block = decode<SignedBeaconBlock>(network, *raw);
        const auto &message = block.message;
        if (parent && *parent != message.parent_root)
            return unavailable();
        const bool execution_optimistic = block_optimistic(network, message);
        const bool is_final = finalized_slot && *selected <= *finalized_slot;
        if (part == BlockPart::Root || part == BlockPart::Header || part == BlockPart::Headers) {
            const BeaconBlockHeader h{message.slot, message.proposer_index, message.parent_root,
                                      message.state_root, hash_tree_root(network, message.body)};
            const auto root = hash_tree_root(network, h);
            Json data = part == BlockPart::Root ? Json{{"root", hex(root)}}
                                                : signed_header(network, h, block, root);
            if (part == BlockPart::Headers)
                data = Json::array({std::move(data)});
            return Response::json({{"data", std::move(data)},
                                   {"execution_optimistic", execution_optimistic},
                                   {"finalized", is_final}});
        }
        if (!binary && !weight)
            return Response::error(406, "Request application/json or application/octet-stream");
        auto render = [&](const auto &value) {
            if (binary)
                as_binary(encode(network, value));
            else
                result.body = block_response(network, execution_optimistic, is_final,
                                             BlockJson(network).field(value));
        };
        if (part == BlockPart::Attestations)
            render(message.body.attestations);
        else if (part == BlockPart::Blinded && network.has(Fork::Bellatrix)) {
            const auto root = hash_tree_root(network, message);
            render(blind(network, std::move(block), root));
        } else
            render(block);
        return result;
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
    Response get(const Request &req, std::optional<string_view> body = {},
                 bool el_offline = true) const {
        auto path = req.path, query = req.query;
        if (path == "/eth/v1/beacon/pool/proposer_slashings")
            return operation_pool(req, slashing_pool);
        if (path == "/eth/v1/beacon/pool/bls_to_execution_changes")
            return operation_pool(req, change_pool);
        if (path == "/eth/v1/beacon/pool/voluntary_exits")
            return operation_pool(req, exit_pool);
        if (path == "/eth/v2/beacon/pool/attester_slashings")
            return operation_pool(req, attester_pool, true);
        if (path == "/eth/v1/beacon/pool/payload_attestations")
            return payload_attestations(req);
        if (path == "/eth/v2/beacon/pool/attestations")
            return pool_attestations(req, false);
        if (path == "/eth/v2/validator/aggregate_attestation")
            return pool_attestations(req, true);
        if (path == "/eth/v1/validator/sync_committee_contribution")
            return sync_contribution(req);
        if (path == "/eth/v1/beacon/proposer_preferences")
            return proposer_preferences(req);
        if (path == "/eth/v1/validator/attestation_data")
            return attestation_data(req);
        if (path == "/eth/v1/validator/payload_attestation_data")
            return payload_attestation_data(req);
        if (path == "/eth/v1/node/health") {
            u64 status = 206; // A checkpoint follower is not a live fork-choice node.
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
            if (retained_state(path)) {
                const auto &post = *finalized_state;
                auto response = binary(req, post.bytes);
                if (response.ssz)
                    response.version = names[usize(post.fork)];
                return response;
            }
            return Response::error(404, "State unavailable");
        }
        if (path.starts_with(bootstrap_route)) {
            ensure(req.query.empty(), "unexpected bootstrap query");
            const auto root = parse_root(path.substr(bootstrap_route.size()));
            if (root == block_root && !bootstrap_bytes.empty())
                return block_view(req, bootstrap_bytes, bootstrap_json);
            if (light)
                if (auto item = light->bootstrap(root))
                    return light_object(req, *item);
            return Response::error(404, "Light client bootstrap unavailable");
        }
        if (path == "/eth/v1/beacon/light_client/updates")
            return light_updates(req);
        if (path == "/eth/v1/beacon/light_client/optimistic_update") {
            ensure(req.query.empty(), "unexpected light client query");
            if (light && light->optimistic())
                return light_object(req, *light->optimistic());
            return Response::error(404, "Light client optimistic update unavailable");
        }
        if (path == "/eth/v1/beacon/light_client/finality_update") {
            ensure(req.query.empty(), "unexpected light client query");
            if (light && light->finality())
                return light_object(req, *light->finality());
            return Response::error(404, "Light client finality proof unavailable");
        }
        if (path.starts_with(block_rewards_route))
            return block_rewards(req);
        if (path.starts_with(sync_rewards_route))
            return sync_committee_rewards(req, body.value_or(""));
        if (path.starts_with(attestation_rewards_route))
            return attestation_rewards(req, body.value_or(""));
        if (path.starts_with(envelope_route))
            return execution_envelope(req, block_slot(path.substr(envelope_route.size())));
        if (path.starts_with(validator_envelope_route))
            return validator_envelope(req, path.substr(validator_envelope_route.size()));
        for (auto route : {blobs_route, columns_route})
            if (path.starts_with(route))
                return availability(req, route);
        if (path.starts_with("/eth/v2/beacon/blocks/")) {
            path.remove_prefix(string_view("/eth/v2/beacon/blocks/").size());
            constexpr string_view suffix = "/attestations";
            const bool votes = path.ends_with(suffix);
            if (votes)
                path.remove_suffix(suffix.size());
            return block_resource(req, block_slot(path),
                                  votes ? BlockPart::Attestations : BlockPart::Full);
        }
        if (path.starts_with("/eth/v1/beacon/blinded_blocks/")) {
            path.remove_prefix(string_view("/eth/v1/beacon/blinded_blocks/").size());
            return block_resource(req, block_slot(path), BlockPart::Blinded);
        }
        if (path.starts_with(states_route)) {
            path.remove_prefix(states_route.size());
            const auto id = split(path, "/");
            if (!historical && !matches(id, true)) {
                if (path == "root")
                    if (auto result = recent_root(req, id, true))
                        return std::move(*result);
                if (!retained_state(id))
                    return Response::error(404, "State unavailable");
                // Resolve the ID once against the terminal checkpoint. Keep the
                // derived indexes alive through the last streamed response byte.
                std::call_once(finalized_once, [this] {
                    finalized_view = std::make_unique<const Snapshot>(spec, *finalized_state);
                });
                return finalized_view->get(req, body, el_offline);
            }
            if (path == "ptc")
                return ptc(req);
            if (path == "builders")
                return builder_list(req, body.value_or(string_view{}));
            if (path == "validators")
                return collection(req, body, ValidatorQuery::Records);
            if (path == "validator_balances")
                return collection(req, body, ValidatorQuery::Balances);
            if (path == "validator_identities")
                return collection(req, body, ValidatorQuery::Identities);
            if (path == "pending_deposits")
                return versioned_list<PendingDeposit>(req, deposit_bytes, Fork::Electra);
            if (path == "pending_partial_withdrawals")
                return versioned_list<PendingPartialWithdrawal>(req, partial_withdrawal_bytes,
                                                                Fork::Electra);
            if (path == "pending_consolidations")
                return versioned_list<PendingConsolidation>(req, consolidation_bytes, Fork::Electra);
            if (path == "builder_pending_payments")
                return versioned_list<BuilderPendingPayment>(req, builder_payment_bytes, Fork::Gloas);
            if (path == "builder_pending_withdrawals")
                return versioned_list<BuilderPendingWithdrawal>(req, builder_withdrawal_bytes,
                                                                Fork::Gloas);
            if (path == "proposer_lookahead")
                return versioned_list<u64>(req, lookahead_bytes, Fork::Fulu);
            if (!req.accepts("application/json"))
                return Response::error(406, "Request application/json");
            if (path == "sync_committees")
                return sync_committees(query);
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
        for (auto route : {proposer_route, proposer_v2_route})
            if (path.starts_with(route))
                return proposer_duties(req, route);
        if (path == "/eth/v2/debug/beacon/heads" || path == "/eth/v2/debug/fork_choice" ||
            path == "/eth/v1/debug/fork_choice") {
            ensure(query.empty(), "unexpected fork-choice query");
            if (!debug)
                return Response::error(503, "Archive fork choice unavailable");
            Response result;
            if (path == "/eth/v2/debug/beacon/heads")
                result.cached_json = debug->heads;
            else if (path == "/eth/v2/debug/fork_choice")
                result.cached_json = debug->tree;
            else if (debug->legacy.empty())
                return Response::error(400, "Use fork choice v2 from Gloas");
            else
                result.cached_json = debug->legacy;
            return result;
        }
        if (path == "/eth/v1/node/identity") {
            ensure(query.empty(), "unexpected identity query");
            if (identity_json.empty())
                return Response::error(503, "Identity snapshot unavailable");
            Response result;
            result.cached_json = identity_json;
            return result;
        }
        if (path == "/eth/v1/node/peers")
            return PeerSnapshot::list(peers, query);
        if (path.starts_with(peer_route))
            return PeerSnapshot::detail(peers, path.substr(peer_route.size()), query);
        if (path == "/eth/v1/node/peer_count") {
            ensure(query.empty(), "unexpected peer count query");
            if (!peers)
                return Response::error(503, "Peer snapshot unavailable");
            return Response::json({{"data", peers->counts}});
        }
        if (path == "/eth/v1/node/version")
            return Response::json({{"data", {{"version", "eth-cl-cpp/0.1.0 (checkpoint)"}}}});
        if (path == "/eth/v1/node/syncing") {
            // A state advanced through missed slots has already processed them.
            const auto wall = wall_time().first;
            const auto distance = wall > slot ? wall - slot : 0;
            return Response::json({{"data",
                                    {{"head_slot", to_string(header.slot)},
                                     {"sync_distance", to_string(distance)},
                                     {"is_syncing", distance > 0},
                                     {"is_optimistic", head_optimistic},
                                     {"el_offline", el_offline}}}});
        }
        if (path == "/eth/v1/config/spec") {
            ensure(req.query.empty(), "unexpected spec query");
            Response result;
            result.cached_json = spec_json;
            return result;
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
            auto id = split(path, "/");
            if (path == "root") {
                auto result = block_resource(req, block_slot(id), BlockPart::Root);
                // Never replace an archive authentication error with a ring hit.
                if (result.status == 404)
                    if (auto recent = recent_root(req, id, false))
                        return std::move(*recent);
                return result;
            }
        }
        if (path.starts_with("/eth/v1/beacon/headers/")) {
            path.remove_prefix(string_view("/eth/v1/beacon/headers/").size());
            return block_resource(req, block_slot(path), BlockPart::Header);
        }
        if (path == "/eth/v1/beacon/headers") {
            std::optional<u64> selected;
            std::optional<Root> parent;
            ensure(!query.ends_with('&'), "empty headers filter");
            while (!query.empty()) {
                auto part = split(query, "&");
                auto key = split(part, "=");
                if (key == "slot" && !selected)
                    selected = decimal(part);
                else if (key == "parent_root" && !parent)
                    parent = parse_root(part);
                else
                    throw Invalid("bad headers query");
            }
            if (!selected)
                selected = parent && archive ? archive->block_slot(*parent, true)
                                             : std::optional<u64>(header.slot);
            return block_resource(req, selected, BlockPart::Headers, parent);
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
#include "rest_events.hpp"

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
    case 204:
        return "No Content";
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
    case 414:
        return "URI Too Long";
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
    View body =
        r.ssz ? View(*r.ssz) : bytes_of(r.cached_json.empty() ? string_view(r.body) : r.cached_json);
    string headers =
        "HTTP/1.1 " + to_string(r.status) + " " + string(reason(r.status)) +
        "\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    if (r.stream)
        headers += "Transfer-Encoding: chunked\r\n";
    else if (r.status != 204 && r.status != 304)
        headers += "Content-Length: " + to_string(body.size()) + "\r\n";
    if (r.status == 405)
        headers += "Allow: " + string(r.allow) + "\r\n";
    if (!r.version.empty())
        headers += "Eth-Consensus-Version: " + r.version + "\r\n";
    if (r.ssz || r.octet_stream)
        headers += "Content-Type: application/octet-stream\r\n";
    else if (r.stream || !body.empty())
        headers += "Content-Type: application/json\r\n";
    headers += "\r\n";
    if (!send_all(fd, bytes_of(headers)) || head)
        return;
    if (r.stream) {
        try {
            r.stream(fd);
        } catch (const std::exception &) {
            // Headers have been sent. Close without the final chunk so clients
            // detect an incomplete response instead of consuming partial data.
        }
    } else
        send_all(fd, body);
}
// Fee recipients belong to this listener, independently of the immutable
// checkpoint being served. A follow refresh must not lose a preparation.
class ProposerPreparations {
    struct Entry {
        Address recipient{};
        u64 submitted = 0;
    };
    const usize limit;
    std::mutex mutex;
    std::map<u64, Entry> entries;
    u64 epoch = 0;

    // Sample the wall clock under the same lock as publication or lookup.
    // A historical checkpoint can lag the epoch in which a request arrived.
    bool refresh(const Snapshot &snapshot) {
        const auto current = snapshot.wall_time().first / snapshot.spec.slots_per_epoch;
        if (current != epoch) {
            std::erase_if(entries, [current](const auto &item) {
                const auto submitted = item.second.submitted;
                return current < submitted || current - submitted >= 3;
            });
            epoch = current;
        }
        return limit && !snapshot.spec.has(Fork::Gloas) &&
               current < snapshot.spec.start_of(Fork::Gloas) && current < snapshot.spec.unsupported_epoch;
    }

  public:
    explicit ProposerPreparations(usize capacity) : limit(capacity) {}

    // A producer may prepare the next slot across an epoch or fork boundary.
    // Never expose a recipient beyond its last eligible proposal epoch.
    std::optional<Address> lookup(const Snapshot &snapshot, u64 index, u64 proposal_slot) {
        std::lock_guard guard(mutex);
        const auto proposal = proposal_slot / snapshot.spec.slots_per_epoch;
        if (!refresh(snapshot) || proposal < epoch || proposal >= snapshot.spec.start_of(Fork::Gloas) ||
            proposal >= snapshot.spec.unsupported_epoch)
            return {};
        const auto it = entries.find(index);
        if (it == entries.end() || proposal - it->second.submitted >= 3)
            return {};
        return it->second.recipient;
    }

    Response submit(const Snapshot &snapshot, const Request &req, string_view body) {
        if (!limit || snapshot.spec.has(Fork::Gloas))
            return Response::error(404, "Proposer preparation unavailable");
        ensure(req.query.empty() && body.find('\0') == body.npos, "invalid preparation request");
        // Reject duplicate JSON members before the parser overwrites them.
        bool index = false, recipient = false;
        using Event = Json::parse_event_t;
        auto check = [&](int depth, Event event, Json &item) {
            if (event == Event::array_start)
                ensure(depth == 0, "nested preparation array");
            else if (event == Event::object_start) {
                ensure(depth == 1, "expected a preparation object");
                index = recipient = false;
            } else if (event == Event::key) {
                if (item == "validator_index" && !index)
                    index = true;
                else if (item == "fee_recipient" && !recipient)
                    recipient = true;
                else
                    throw Invalid("unknown or duplicate preparation field");
            } else if (event == Event::value)
                ensure(depth == 2 && item.is_string(), "expected a preparation string");
            else if (event == Event::object_end)
                ensure(index && recipient, "missing preparation field");
            return true;
        };
        const auto list = Json::parse(body, check, false);
        ensure(list.is_array(), "expected a preparation array");
        if (list.size() > 2048)
            return Response::error(413, "At most 2048 proposer preparations");
        std::map<u64, Entry> updates;
        for (const auto &row : list) {
            const auto &id = row.at("validator_index").get_ref<const string &>();
            const auto &fee = row.at("fee_recipient").get_ref<const string &>();
            const auto validator = decimal(id);
            ensure(id == to_string(validator) && fee.size() == 42 && fee.starts_with("0x"),
                   "invalid proposer index or fee recipient");
            const auto bytes = unhex(fee);
            // Unknown and inactive indices are explicitly allowed. The last
            // entry for a repeated validator wins, including within a batch.
            std::copy(bytes.begin(), bytes.end(), updates[validator].recipient.begin());
        }
        std::lock_guard guard(mutex);
        if (!refresh(snapshot))
            return Response::error(404, "Proposer preparation unavailable");
        auto count = entries.size();
        for (auto &[id, entry] : updates) {
            if (!entries.contains(id) && ++count > limit)
                return Response::error(400, "Proposer preparation capacity exceeded");
            entry.submitted = epoch;
        }
        // Allocate and validate the whole batch before changing any live
        // entry. merge transfers new nodes and leaves replacements behind.
        entries.merge(updates);
        for (const auto &[id, entry] : updates)
            entries.at(id) = entry;
        return {};
    }
};

// Only fixed API paths on operator-selected loopback ports. Never forward
// request headers, proxy settings or redirects to a validator service.
long local_post(u16 port, string_view path, const string &body, string *output = nullptr,
                string_view version = {}) {
    const auto url = "http://127.0.0.1:" + to_string(port) + string(path);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
        curl_slist_append(nullptr, "Content-Type: application/json"), curl_slist_free_all);
    if (!handle || !headers)
        return 0;
    if (!version.empty() &&
        !curl_slist_append(headers.get(), ("Eth-Consensus-Version: " + string(version)).c_str()))
        return 0;
    auto set = [&](CURLoption option, auto value) {
        if (curl_easy_setopt(handle.get(), option, value) != CURLE_OK)
            throw std::runtime_error("cannot configure local connection");
    };
    struct Reply {
        string *data;
        usize remaining;
    } reply{output, output ? 262144u : 65536u};
    auto receive = +[](char *bytes, size_t size, size_t count, void *context) -> size_t {
        auto &r = *static_cast<Reply *>(context);
        if (size != 1 || count > r.remaining)
            return 0;
        r.remaining -= count;
        if (r.data)
            try {
                r.data->append(bytes, count);
            } catch (...) {
                return 0;
            }
        return count;
    };
    set(CURLOPT_URL, url.c_str());
    set(CURLOPT_PROXY, "");
    set(CURLOPT_FOLLOWLOCATION, 0L);
    set(CURLOPT_NOSIGNAL, 1L);
    set(CURLOPT_CONNECTTIMEOUT_MS, 1000L);
    set(CURLOPT_TIMEOUT_MS, 4000L);
    set(CURLOPT_WRITEFUNCTION, receive);
    set(CURLOPT_WRITEDATA, &reply);
    set(CURLOPT_HTTPHEADER, headers.get());
    set(CURLOPT_POSTFIELDS, body.c_str());
    set(CURLOPT_POSTFIELDSIZE, long(body.size()));
    long code = 0;
    if (curl_easy_perform(handle.get()) != CURLE_OK ||
        curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &code) != CURLE_OK)
        return 0;
    return code;
}

Response send_registrations(u16 port, const string &body) {
    const auto code = local_post(port, "/eth/v1/builder/validators", body);
    if (code == 400)
        return Response::error(400, "Builder rejected validator registration");
    if (code != 200)
        return Response::error(500, "Builder did not acknowledge validator registration");
    return {};
}

using Registration = builder::SignedValidatorRegistration;
std::vector<Registration> registration_json(string_view body) {
    ensure(body.find('\0') == body.npos, "invalid registration body");
    // Reject duplicate keys before DOM construction can collapse them.
    using Event = Json::parse_event_t;
    std::array<std::set<string>, 2> keys;
    auto check = [&](int depth, Event event, Json &item) {
        if (event == Event::array_start)
            ensure(depth == 0, "nested registration array");
        else if (event == Event::object_start) {
            ensure(depth == 1 || depth == 2, "invalid registration object");
            keys[depth - 1].clear();
        } else if (event == Event::key)
            ensure((depth == 2 || depth == 3) &&
                       keys[depth - 2].insert(item.get_ref<const string &>()).second,
                   "duplicate registration field");
        else if (event == Event::value)
            ensure(item.is_string(), "expected registration string");
        return true;
    };
    auto fixed = [](const Json &item, auto &dest) {
        const auto &s = item.get_ref<const string &>();
        ensure(s.size() == 2 + 2 * dest.size() && s.starts_with("0x"), "invalid registration hex");
        const auto bytes = unhex(s);
        std::copy(bytes.begin(), bytes.end(), dest.begin());
    };
    auto number = [](const Json &item) {
        const auto &s = item.get_ref<const string &>();
        const auto n = decimal(s);
        ensure(s == to_string(n), "noncanonical registration integer");
        return n;
    };
    std::vector<Registration> entries;
    try {
        const auto list = Json::parse(body, check, false);
        ensure(list.is_array() && list.size() <= 512, "expected at most 512 registrations");
        entries.reserve(list.size());
        for (const auto &item : list) {
            const auto &message = item.at("message");
            ensure(item.size() == 2 && message.size() == 4, "wrong registration fields");
            auto &entry = entries.emplace_back();
            fixed(item.at("signature"), entry.signature);
            fixed(message.at("pubkey"), entry.message.pubkey);
            fixed(message.at("fee_recipient"), entry.message.fee_recipient);
            entry.message.gas_limit = number(message.at("gas_limit"));
            entry.message.timestamp = number(message.at("timestamp"));
        }
    } catch (const Json::exception &) {
        throw Invalid("invalid registration JSON");
    }
    return entries;
}

Response register_validators(const Snapshot &snapshot, const Request &req, string_view body,
                             string_view type, u16 port) {
    ensure(req.query.empty(), "unexpected registration query");
    const auto &spec = snapshot.spec;
    const auto epoch = std::max(snapshot.slot, snapshot.wall_time().first) / spec.slots_per_epoch;
    if (epoch >= spec.start_of(Fork::Gloas) || epoch >= spec.unsupported_epoch)
        return Response::error(404, "Validator registration unavailable after Fulu");
    if (!port)
        return Response::error(500, "No local builder configured");
    std::vector<Registration> entries;
    if (type == "application/json")
        entries = registration_json(body);
    else if (type == "application/octet-stream") {
        const auto width = Codec<Registration>::fixed(spec);
        ensure(width && body.size() % width == 0 && body.size() / width <= 512,
               "invalid registration SSZ length");
        entries.reserve(body.size() / width);
        for (auto raw = bytes_of(body); !raw.empty(); raw = raw.subspan(width))
            entries.push_back(decode<Registration>(spec, raw.first(width)));
    } else
        return Response::error(415, "Expected application/json or application/octet-stream");

    // Builder registrations use the genesis fork version and a zero root.
    // Validate every eligible signature before sending anything to the relay.
    const auto domain = compute_domain(spec, Bytes<4>{0, 0, 0, 1}, spec.version(Fork::Phase0), {});
    using namespace std::chrono;
    const auto now = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    ensure(now >= 0 && spec.checks_signatures, "cannot verify registration");
    auto rows = Json::array();
    Shared check;
    for (const auto &entry : entries) {
        const auto &message = entry.message;
        std::optional<usize> index;
        {
            std::lock_guard guard(snapshot.key_mutex);
            index = snapshot.key_index.place(snapshot.validators, message.pubkey);
        }
        if (!index || snapshot.validators[*index].exit_epoch <= epoch)
            continue;
        ensure(message.timestamp <= u64(now) + 10 &&
                   check.is_signed(message.pubkey, signing_root(spec, message, domain), entry.signature),
               "invalid builder registration");
        rows.push_back(BlockJson(spec).field(entry));
    }
    if (rows.empty())
        return {};
    return send_registrations(port, rows.dump());
}

#include "rest_selections.hpp"
#include "rest_subscriptions.hpp"
#include "rest_sync_pool.hpp"
#include "rest_proposer_slashings.hpp"

Response published_operations(const Request &req, std::mutex &reader, const std::map<u64, string> &pool,
                              string_view version = {}) {
    ensure(req.query.empty(), "unexpected operation pool query");
    if (!req.accepts("application/json"))
        return Response::error(406, "Request application/json");
    Response result;
    result.version = version;
    result.body = version.empty() ? R"({"data":[)" : R"({"version":")" + result.version + R"(","data":[)";
    std::lock_guard lock(reader);
    for (const auto &[id, row] : pool) {
        if (result.body.back() != '[')
            result.body += ',';
        result.body += row;
    }
    result.body += "]}";
    return result;
}

bool current_checkpoint(const Snapshot &snap) {
    using namespace std::chrono;
    const auto seconds_now = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    const auto slot = snap.wall_time().first;
    const auto &spec = snap.spec;
    return spec.checks_signatures && seconds_now >= 0 && u64(seconds_now) >= snap.genesis_time &&
           snap.slot <= slot && snap.slot / spec.slots_per_epoch == slot / spec.slots_per_epoch;
}

bool current_bls_checkpoint(const Snapshot &snap) {
    return !snap.spec.has(Fork::Izar) && current_checkpoint(snap);
}

// A single signed exit or a batch of signed credential changes. Each
// object has exactly one message layer below the signature envelope.
Json pool_json(const string &body, bool batch) {
    ensure(body.find('\0') == body.npos, "invalid operation body");
    using Event = Json::parse_event_t;
    std::array<std::set<string>, 2> fields;
    auto guard = [&](int depth, Event event, Json &key) {
        const int level = depth - int(batch);
        if (event == Event::array_start)
            ensure(batch && depth == 0, "unexpected operation array");
        else if (event == Event::object_start) {
            ensure(level == 0 || level == 1, "nested operation object");
            fields[level].clear();
        } else if (event == Event::key)
            ensure(fields.at(level - 1).insert(key.get_ref<const string &>()).second,
                   "duplicate operation field");
        return true;
    };
    return Json::parse(body, guard, false);
}

u64 pool_number(const Json &field) {
    const auto &text = field.get_ref<const string &>();
    const auto n = decimal(text);
    ensure(text == to_string(n), "invalid operation integer");
    return n;
}

void pool_hex(const Json &field, auto &out) {
    const auto &text = field.get_ref<const string &>();
    ensure(text.starts_with("0x") && text.size() == 2 + 2 * out.size(), "invalid operation length");
    const auto bytes = unhex(text);
    std::copy(bytes.begin(), bytes.end(), out.begin());
}

#include "rest_attester_slashings.hpp"

Response submit_voluntary_exit(const Snapshot &snap, const Request &req, const string &body, u16 port) {
    ensure(req.query.empty(), "unexpected voluntary exit query");
    if (!current_bls_checkpoint(snap))
        return Response::error(503, "Current pre-Izar checkpoint required");
    SignedVoluntaryExit proof;
    try {
        const auto row = pool_json(body, false);
        ensure(row.is_object() && row.size() == 2, "invalid signed voluntary exit fields");
        const auto &message = row.at("message");
        ensure(message.is_object() && message.size() == 2, "invalid voluntary exit fields");
        proof.message.epoch = pool_number(message.at("epoch"));
        proof.message.validator_index = pool_number(message.at("validator_index"));
        pool_hex(row.at("signature"), proof.signature);
    } catch (const Json::exception &) {
        throw Invalid("invalid voluntary exit JSON");
    }
    std::unique_lock writer(snap.exit_writer, std::try_to_lock);
    if (!writer)
        return Response::error(503, "Voluntary exit publisher busy");
    BeaconState basis;
    basis.slot = snap.slot;
    basis.fork = snap.signing_fork;
    basis.genesis_validators_root = snap.genesis_validators_root;
    basis.validators = snap.validators;
    // Electra blocks exits while any partial withdrawal amount is pending.
    if (!snap.partial_withdrawal_bytes.empty())
        basis.pending_partial_withdrawals =
            decode<decltype(basis.pending_partial_withdrawals)>(snap.spec, snap.partial_withdrawal_bytes);
    Shared cache;
    Step step(snap.spec, basis, cache);
    const auto id = step.check_voluntary_exit(proof);
    step.settle();
    if (snap.published_exits.contains(id))
        return {};
    if (snap.published_exits.size() >= 1024)
        return Response::error(503, "Voluntary exit pool full");
    std::map<u64, string> pending;
    pending.emplace(id, BlockJson(snap.spec).field(proof).dump());
    if (!current_bls_checkpoint(snap))
        return Response::error(503, "Voluntary exit epoch expired");
    if (local_post(port, exit_route, pending.begin()->second) != 200)
        return Response::error(500, "Publisher did not acknowledge the voluntary exit");
    std::lock_guard lock(snap.exit_reader);
    snap.published_exits.merge(pending);
    return {};
}

SignedBlsToExecutionChange parse_bls_change(const Json &row) {
    ensure(row.is_object() && row.size() == 2, "invalid signed BLS change fields");
    const auto &message = row.at("message");
    ensure(message.is_object() && message.size() == 3, "invalid BLS change fields");
    SignedBlsToExecutionChange result;
    auto &change = result.message;
    change.validator_index = pool_number(message.at("validator_index"));
    pool_hex(message.at("from_bls_pubkey"), change.from_bls_pubkey);
    pool_hex(message.at("to_execution_address"), change.to_execution_address);
    pool_hex(row.at("signature"), result.signature);
    return result;
}

Response submit_bls_changes(const Snapshot &snap, const Request &req, const string &body, u16 port) {
    ensure(req.query.empty(), "unexpected BLS change query");
    const auto &spec = snap.spec;
    if (!spec.has(Fork::Capella) || !current_bls_checkpoint(snap))
        return Response::error(503, "Current Capella through Heze checkpoint required");
    const auto rows = pool_json(body, true);
    ensure(rows.is_array(), "expected BLS change array");
    if (rows.size() > 512)
        return Response::error(413, "At most 512 BLS changes");
    if (rows.empty())
        return {};
    std::unique_lock writer(snap.change_writer, std::try_to_lock);
    if (!writer)
        return Response::error(503, "BLS change publisher busy");

    // Verify the withdrawal key and genesis-domain signature independently
    // for each row. An invalid signature must not reserve the validator.
    BeaconState basis;
    basis.slot = snap.slot;
    basis.fork = snap.signing_fork;
    basis.genesis_validators_root = snap.genesis_validators_root;
    basis.validators = snap.validators;
    Shared cache;
    std::map<u64, string> pending;
    auto failures = Json::array();
    string publish = "[";
    for (usize i = 0; i < rows.size(); ++i) {
        try {
            const auto change = parse_bls_change(rows[i]);
            const auto id = change.message.validator_index;
            auto canonical = BlockJson(spec).field(change).dump();
            const auto &pool = pending.contains(id) ? pending : snap.published_changes;
            if (auto known = pool.find(id); known != pool.end()) {
                ensure(known->second == canonical, "conflicting BLS change");
                continue;
            }
            Step step(spec, basis, cache);
            step.check_credentials_change(change);
            step.settle();
            if (snap.published_changes.size() + pending.size() >= 1024)
                return Response::error(503, "BLS change pool full");
            if (!pending.empty())
                publish += ',';
            publish += canonical;
            pending.emplace(id, std::move(canonical));
        } catch (const Invalid &error) {
            failures.push_back({{"index", i}, {"message", error.what()}});
        } catch (const Json::exception &) {
            failures.push_back({{"index", i}, {"message", "invalid BLS change fields"}});
        }
    }
    if (!pending.empty()) {
        publish += ']';
        if (!current_bls_checkpoint(snap))
            return Response::error(503, "BLS change epoch expired");
        if (local_post(port, change_route, publish) != 200)
            return Response::error(500, "Publisher did not acknowledge the BLS changes");
        std::lock_guard lock(snap.change_reader);
        snap.published_changes.merge(pending);
    }
    if (!failures.empty())
        return Response::json({{"code", 400}, {"message", "Invalid BLS changes"},
                               {"failures", std::move(failures)}}, 400);
    return {};
}

Response read_request(int fd, const Snapshot &snapshot, bool &head, u16 port, bool el_offline,
                      ProposerPreparations &preparations, u16 builder_port, u16 selection_port,
                      u16 subscription_port, u16 sync_publisher_port, u16 slashing_port, u16 change_port,
                      u16 exit_port, u16 evidence_port) {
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
    if (req.path == events_route && method != "GET") {
        auto error = Response::error(405, "Method not allowed");
        error.allow = "GET";
        return error;
    }
    const bool attesters = req.path.starts_with(attester_route);
    const bool liveness = req.path.starts_with(liveness_route);
    const bool prepare = req.path == prepare_route;
    const bool registrations = req.path == register_route;
    const bool selections = req.path == beacon_selections_route || req.path == sync_selections_route;
    const bool subscriptions = req.path == beacon_subscriptions_route || req.path == sync_subscriptions_route;
    const bool sync_pool = req.path == sync_pool_route || req.path == contribution_proofs_route;
    const bool slashings = slashing_port && req.path == slashing_route;
    const bool changes = change_port && req.path == change_route;
    const bool exits = exit_port && req.path == exit_route;
    const bool evidence = evidence_port && req.path == evidence_route;
    const bool pool_update = slashings || changes || exits || evidence;
    const bool ptc = req.path.starts_with(ptc_route);
    const bool sync = req.path.starts_with(sync_route);
    const bool rewards =
        req.path.starts_with(sync_rewards_route) || req.path.starts_with(attestation_rewards_route);
    string_view route;
    if (req.path.starts_with(states_route)) {
        route = req.path.substr(states_route.size());
        split(route, "/");
    }
    const bool ids_only = route == "validator_balances" || route == "validator_identities";
    const bool collection = route == "validators" || ids_only || route == "builders" || pool_update;
    const bool post_only = attesters || liveness || ptc || sync || rewards || prepare || registrations ||
                           selections || subscriptions || sync_pool || route == "validator_identities" ||
                           route == "builders";
    const bool post = method == "POST";
    if (post_only ? !post : method != "GET" && !head && !(collection && post)) {
        auto error = Response::error(405, "Method not allowed");
        error.allow = post_only ? "POST" : collection ? "GET, HEAD, POST" : "GET, HEAD";
        return error;
    }
    std::optional<u64> length;
    string_view content_type, consensus_version;
    bool host = false, origin = false;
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
        } else if (name == "origin") {
            origin = true;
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
        } else if (name == "eth-consensus-version" && post && evidence) {
            ensure(consensus_version.empty() && !value.empty(), "invalid consensus version");
            consensus_version = value;
        } else if (name == "transfer-encoding")
            throw Invalid("unexpected body framing");
    }
    ensure(host || first == "HTTP/1.0", "missing host");
    const bool update = prepare || registrations || selections || subscriptions || sync_pool ||
                        (pool_update && post);
    if (update && (!host || origin))
        return Response::error(403, "Validator updates require a local non-browser client");
    if (!post) {
        ensure(!length.value_or(0) && initial.empty(), "unexpected body");
        if (req.path == events_route)
            return event_request(req);
        if (slashings)
            return published_proposer_slashings(snapshot, req);
        if (evidence)
            return published_operations(req, snapshot.evidence_reader, snapshot.published_evidence,
                                        names[usize(snapshot.spec.fork)]);
        if (changes)
            return published_operations(req, snapshot.change_reader, snapshot.published_changes);
        if (exits)
            return published_operations(req, snapshot.exit_reader, snapshot.published_exits);
        return snapshot.get(req, {}, el_offline);
    }
    if ((ids_only || rewards || route == "builders") && !length.value_or(0)) {
        ensure(initial.empty(), "unexpected body");
        return snapshot.get(req, string_view{});
    }
    ensure(length && (*length || registrations) && initial.size() <= *length, "invalid body length");
    const auto max_body = collection || ptc || sync || rewards || update ? 262144u : 65536u;
    if (*length > (slashings || exits ? 16384u : evidence ? 4u << 20 : max_body))
        return Response::error(413, "Request body too large");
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
    const auto type = lower(trim(split(content_type, ";")));
    if (registrations)
        return register_validators(snapshot, req, body, type, builder_port);
    if (type != "application/json")
        return Response::error(415, "Expected application/json");
    if (selections)
        return committee_selections(snapshot, req, body, selection_port);
    if (subscriptions)
        return committee_subscriptions(snapshot, req, body, subscription_port);
    if (sync_pool)
        return submit_sync_messages(snapshot, req, body, sync_publisher_port);
    if (slashings)
        return submit_proposer_slashing(snapshot, req, body, slashing_port);
    if (evidence)
        return submit_attester_slashing(snapshot, req, body, evidence_port, consensus_version);
    if (changes)
        return submit_bls_changes(snapshot, req, body, change_port);
    if (exits)
        return submit_voluntary_exit(snapshot, req, body, exit_port);
    if (prepare)
        return preparations.submit(snapshot, req, body);
    if (ptc)
        return snapshot.ptc_duties(req, body);
    if (sync)
        return snapshot.sync_duties(req, body);
    if (liveness)
        return snapshot.liveness(req, body);
    return attesters ? snapshot.attesters(req, body) : snapshot.get(req, body);
}

// Requests pin an immutable view, including any borrowed SSZ slices, through
// the last socket write. Neither replay nor a slow reader holds the lock.
class Views {
    mutable std::mutex mutex;
    std::shared_ptr<const Snapshot> current;
    Clock::time_point last_engine_contact{};

  public:
    std::optional<EventStreams> events;
    ProposerPreparations preparations;
    const u16 builder_port, selection_port, subscription_port, sync_publisher_port;
    const u16 slashing_port, change_port, exit_port, evidence_port;
    Views(std::shared_ptr<const Snapshot> start, bool follow, usize capacity, u16 relay, u16 middleware,
          u16 subnets, u16 publisher, u16 slashings, u16 changes, u16 exits, u16 evidence)
        : current(std::move(start)), preparations(capacity), builder_port(relay),
          selection_port(middleware), subscription_port(subnets), sync_publisher_port(publisher),
          slashing_port(slashings), change_port(changes), exit_port(exits), evidence_port(evidence) {
        if (follow)
            events.emplace();
    }
    std::shared_ptr<const Snapshot> get() const {
        std::lock_guard guard(mutex);
        return current;
    }
    // Connectivity is sampled with the request, independently of immutable
    // execution verdicts. A stalled source may go a long time without an RPC.
    void engine_contact(bool ok) {
        std::lock_guard guard(mutex);
        last_engine_contact = ok ? Clock::now() : Clock::time_point{};
    }
    std::pair<std::shared_ptr<const Snapshot>, bool> request_view() const {
        std::lock_guard guard(mutex);
        return {current, last_engine_contact == Clock::time_point{} ||
                             Clock::now() - last_engine_contact >= std::chrono::seconds(60)};
    }
    void advance(std::shared_ptr<const Snapshot> next, const BeaconState &state) {
        // The single follower prepares small event records off the read path.
        auto previous = get();
        if (next->slot == previous->slot) {
            // A late payload changes only the local head_v2 payload status.
            ensure(previous->pending_tip() && !next->head_envelope.empty() &&
                       next->block_root == previous->block_root &&
                       next->state_root == previous->state_root &&
                       next->block_bytes == previous->block_bytes,
                   "late envelope changed checkpoint");
        } else
            ensure(next->slot > previous->slot, "snapshot did not advance");
        auto records = std::make_shared<const EventRecords>(*previous, *next, state);
        std::lock_guard guard(mutex);
        ensure(current == previous, "stale snapshot");
        current.swap(next);
        events->publish(std::move(records));
    }
};

void configure_engine(const Options &opts) {
    ensure(opts.engine.empty() == opts.secret.empty(), "supply both Engine endpoint and JWT file");
    ensure(!opts.bogota_time || !opts.engine.empty(), "--bogota-time requires an Engine endpoint");
    if (opts.engine.empty())
        return;
    ensure(opts.watch, "Engine validation requires --follow-source");
    constexpr string_view prefix = "http://127.0.0.1:";
    constexpr auto error = "expected loopback Engine http://127.0.0.1:PORT";
    string_view url = opts.engine;
    ensure(url.starts_with(prefix), error);
    const auto port = url.substr(prefix.size());
    ensure(!port.empty() && port.size() <= 5 && port.front() != '0' &&
               port.find_first_not_of("0123456789") == port.npos && decimal(port) <= 65535,
           error);
    // Do this once before starting threads. Preserve existing proxy exclusions
    // for the independent Beacon source, and keep authenticated calls local.
    auto prior = std::getenv("no_proxy");
    if (!prior || !*prior)
        prior = std::getenv("NO_PROXY");
    string bypass = prior ? prior : "";
    if (bypass != "*")
        bypass = bypass.empty() ? "127.0.0.1" : "127.0.0.1," + bypass;
    ensure(setenv("no_proxy", bypass.c_str(), 1) == 0 && setenv("NO_PROXY", bypass.c_str(), 1) == 0,
           "cannot disable proxy for loopback Engine");
}

Execution connect_engine(Views &views, const Options &opts) {
    std::error_code error;
    ensure(fs::is_regular_file(opts.secret, error) && opts.secret.extension() != ".ssz_snappy" &&
               fs::file_size(opts.secret, error) <= 4096 && !error,
           "invalid Engine JWT file");
    try {
        auto execute = engine_client(opts);
        views.engine_contact(true);
        return execute;
    } catch (const std::exception &) {
        views.engine_contact(false);
        throw Invalid("Engine authentication or capability exchange failed");
    }
}

void refresh(Views &views, const NetworkIdentity &identity, const Options &opts,
             std::shared_ptr<Kzg> setup, Execution execute) {
    for (;;) {
        try {
            // Any rejected transition invalidates its Chain. Rebuild only
            // from bytes of the last fully published view, never a remote state.
            auto anchor = views.get();
            auto spec = anchor->spec;
            auto state = load_state(spec, anchor->state_bytes);
            Chain chain(spec, state, opts);
            ensure(chain.root == anchor->state_root && chain.head == anchor->block_root,
                   "snapshot anchor mismatch");
            auto receipt = anchor->execution;
            const bool pending_tip = anchor->pending_tip();
            anchor.reset();
            if (!opts.engine.empty()) {
                if (!execute)
                    execute = connect_engine(views, opts);
                chain.execute = [&](const Spec &network, const NewPayloadRequest &req) {
                    try {
                        execute(network, req);
                    } catch (const Invalid &) {
                        // An Engine rejection is distinct from a lost connection.
                        execute = {};
                        throw Invalid("Engine did not validate payload");
                    } catch (const std::exception &) {
                        execute = {};
                        views.engine_contact(false);
                        throw Invalid("Engine unavailable or malformed response");
                    }
                    views.engine_contact(true);
                    const auto &payload = req.execution_payload;
                    receipt = EngineReceipt{receipt ? receipt->first_slot : state.slot, state.slot,
                                            payload.block_hash, payload.parent_hash};
                };
            }
            if (setup)
                chain.check_columns = require_columns(chain.fetch_columns, setup, opts.column_indices);
            follow(
                chain, opts,
                [&](FollowTip tip) {
                    const auto &s = chain.step.s;
                    if (tip.block.empty()) {
                        auto prior = views.get();
                        ensure(prior->pending_tip() && prior->block_root == chain.head &&
                                   prior->state_root == chain.root && !tip.envelope.empty(),
                               "unexpected late envelope");
                        tip.block = prior->block_bytes;
                    }
                    auto next = std::make_shared<Snapshot>(s, identity, encode(s, state), chain.root,
                                                           std::move(tip.block), std::nullopt, receipt);
                    ensure(next->block_root == chain.head, "snapshot head mismatch");
                    next->retain_tip(std::move(tip), setup.get());
                    views.advance(std::move(next), state);
                },
                pending_tip);
        } catch (const std::exception &e) {
            std::cerr << "checkpoint retained at " << views.get()->slot << ": " << e.what() << "\n";
        }
        std::this_thread::sleep_for(std::chrono::seconds(opts.poll_seconds));
    }
}

void worker(int server, Views &views, u16 port) {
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
            auto [snapshot, el_offline] = views.request_view();
            auto response = read_request(peer.fd, *snapshot, head, port, el_offline,
                                         views.preparations, views.builder_port, views.selection_port,
                                         views.subscription_port, views.sync_publisher_port,
                                         views.slashing_port, views.change_port, views.exit_port,
                                         views.evidence_port);
            if (response.event_topics) {
                snapshot.reset();
                if (views.events && views.events->subscribe(peer, response.event_topics))
                    continue;
                response = Response::error(503, "No event stream available");
            }
            reply(peer.fd, response, head);
        } catch (const Invalid &) {
            reply(peer.fd, Response::error(400, "Invalid request"), head);
        } catch (const std::exception &) {
            reply(peer.fd, Response::error(500, "Internal server error"), head);
        }
    }
}

void listen_local(Views &views, u16 port, const NetworkIdentity &identity, const Options &opts,
                  std::shared_ptr<Kzg> setup) {
    Execution execute;
    if (!opts.engine.empty())
        execute = connect_engine(views, opts);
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
    ensure(port != views.builder_port, "builder and REST ports must differ");
    ensure(port != views.selection_port, "middleware and REST ports must differ");
    ensure(port != views.subscription_port, "subscription and REST ports must differ");
    ensure(port != views.sync_publisher_port, "sync publisher and REST ports must differ");
    ensure(port != views.slashing_port, "slashing publisher and REST ports must differ");
    ensure(port != views.evidence_port, "attester slashing publisher and REST ports must differ");
    ensure(port != views.change_port, "BLS change publisher and REST ports must differ");
    ensure(port != views.exit_port, "exit publisher and REST ports must differ");
    std::cout << "http://127.0.0.1:" << port << std::endl;
    std::vector<std::thread> workers;
    if (opts.watch) {
        workers.emplace_back(&EventStreams::run, &*views.events);
        workers.emplace_back(refresh, std::ref(views), std::cref(identity), std::cref(opts),
                             std::move(setup), std::move(execute));
    }
    for (int i = 0; i < 3; ++i)
        workers.emplace_back(worker, server.fd, std::ref(views), port);
    worker(server.fd, views, port);
}
} // namespace

int main(int argc, char *argv[]) {
    using namespace cl;
    try {
        fs::path path, config, block, archive_state, columns, setup;
        StaticInputs inputs;
        std::optional<Root> expected, archive_root, terminal;
        std::vector<fs::path> ranges;
        bool collect_light = false;
        ArchiveForkOptions forks;
        Options opts;
        std::optional<u64> poll;
        bool selected_columns = false;
        bool verify_finality = false;
        u64 preparation_capacity = 0;
        u64 builder_port = 0;
        u64 selection_port = 0;
        u64 subscription_port = 0;
        u64 sync_publisher_port = 0;
        u64 slashing_port = 0;
        u64 evidence_port = 0;
        u64 change_port = 0;
        u64 exit_port = 0;
        string proof_source;
        u64 port = 5052;
        for (int i = 1; i < argc; ++i) {
            string_view arg = argv[i];
            auto value = [&]() {
                ensure(++i < argc, "missing option value");
                return argv[i];
            };
            if (arg == "--help") {
                std::cout << "beacon-rest --state-root 0x... [--block SIGNED_BLOCK] [--config FILE] "
                             "[--port N] [--identity-snapshot FILE] [--peer-snapshot FILE] "
                             "[--proposer-preferences FILE] "
                             "[--prepare-proposers LIMIT] "
                             "[--builder-registration-port PORT] "
                             "[--selection-middleware-port PORT] "
                             "[--subscription-port PORT] "
                             "[--sync-publisher-port PORT] "
                             "[--slashing-publisher-port PORT] "
                             "[--attester-slashing-publisher-port PORT] "
                             "[--bls-change-publisher-port PORT] "
                             "[--exit-publisher-port PORT] "
                             "[--pool-proposer-slashings FILE] [--pool-bls-changes FILE] "
                             "[--pool-voluntary-exits FILE] [--pool-attester-slashings FILE] "
                             "[--pool-payload-attestations FILE] [--pool-attestations FILE] "
                             "[--pool-sync-messages FILE] "
                             "[--local-payload-request FILE] "
                             "[--ptc-observation SLOT HEAD SIGNED_ENVELOPE|none ARRIVAL_MS|none "
                             "OBSERVED_MS available|unavailable] "
                             "[--archive-state FILE --archive-state-root HASH "
                             "--archive-head-root HASH --archive-range DIR ... [--archive-light] "
                             "[--archive-fork-choice [--archive-anchor-block BLOCK.ssz "
                             "[--archive-anchor-envelope ENVELOPE.ssz]]] "
                             "[--archive-columns DIR --require-columns KZG_SETUP]] STATE\n"
                             "Or replace the archive flags with --follow-source URL "
                             "[--verify-finality [--finality-source URL]] "
                             "[--fallback-source URL]... "
                             "[--poll-seconds N] [--require-columns KZG_SETUP [--column-indices LIST]] "
                             "[--execution-endpoint http://127.0.0.1:PORT --execution-jwt-secret FILE "
                             "[--bogota-time SEC]] "
                             "[--prefetch-ancestry N] [--prefetch-envelopes N] [--prefetch-columns N]\n";
                return 0;
            }
            if (arg == "--follow-source" && !opts.watch) {
                opts.source = value();
                ensure(opts.source.starts_with("http://") || opts.source.starts_with("https://"),
                       "expected HTTP(S) follow source");
                opts.watch = opts.by_root = opts.quiet = true;
            } else if (arg == "--verify-finality" && !verify_finality) {
                verify_finality = true;
            } else if (arg == "--finality-source" && proof_source.empty()) {
                proof_source = value();
                ensure(!proof_source.empty(), "empty finality source");
            } else if (arg == "--fallback-source") {
                ensure(opts.fallback_sources.size() < Options::max_fallback_sources,
                       "expected up to three --fallback-source URLs");
                opts.fallback_sources.emplace_back(value());
            } else if (arg == "--execution-endpoint" && opts.engine.empty()) {
                opts.engine = value();
                ensure(!opts.engine.empty(), "empty Engine endpoint");
            } else if (arg == "--execution-jwt-secret" && opts.secret.empty()) {
                opts.secret = value();
                ensure(!opts.secret.empty(), "empty Engine JWT file");
            } else if (arg == "--bogota-time" && !opts.bogota_time) {
                opts.bogota_time = decimal(value());
            } else if (arg == "--poll-seconds" && !poll)
                poll = decimal(value());
            else if (arg == "--prefetch-ancestry" && !opts.ancestry_prefetch)
                opts.ancestry_prefetch = decimal(value());
            else if (arg == "--prefetch-envelopes" && !opts.envelope_prefetch)
                opts.envelope_prefetch = decimal(value());
            else if (arg == "--prefetch-columns" && !opts.column_prefetch)
                opts.column_prefetch = decimal(value());
            else if (arg == "--column-indices" && !selected_columns) {
                opts.column_indices = parse_column_indices(value());
                selected_columns = true;
            } else if (arg == "--archive-state" && archive_state.empty())
                archive_state = value();
            else if (arg == "--archive-state-root" && !archive_root)
                archive_root = parse_root(value());
            else if (arg == "--archive-head-root" && !terminal)
                terminal = parse_root(value());
            else if (arg == "--archive-light" && !collect_light)
                collect_light = true;
            else if (arg == "--archive-fork-choice" && !forks.enabled)
                forks.enabled = true;
            else if (arg == "--archive-anchor-block" && forks.block.empty()) {
                forks.block = value();
                ensure(!forks.block.empty(), "empty archive anchor block path");
            } else if (arg == "--archive-anchor-envelope" && forks.envelope.empty()) {
                forks.envelope = value();
                ensure(!forks.envelope.empty(), "empty archive anchor envelope path");
            } else if (arg == "--archive-range")
                ranges.emplace_back(value());
            else if (arg == "--archive-columns" && columns.empty()) {
                columns = value();
                ensure(!columns.empty(), "empty archive column directory");
            } else if (arg == "--require-columns" && setup.empty()) {
                setup = value();
                ensure(!setup.empty(), "empty KZG setup path");
            } else if (arg == "--selection-middleware-port" && !selection_port) {
                selection_port = decimal(value());
                ensure(selection_port && selection_port <= 65535, "expected a middleware port of 1..65535");
            } else if (arg == "--subscription-port" && !subscription_port) {
                subscription_port = decimal(value());
                ensure(subscription_port && subscription_port <= 65535, "expected a subscription port of 1..65535");
            } else if (arg == "--sync-publisher-port" && !sync_publisher_port) {
                sync_publisher_port = decimal(value());
                ensure(sync_publisher_port && sync_publisher_port <= 65535,
                       "expected a sync publisher port of 1..65535");
            } else if (arg == "--attester-slashing-publisher-port" && !evidence_port) {
                evidence_port = decimal(value());
                ensure(evidence_port && evidence_port <= 65535,
                       "expected an attester slashing publisher port of 1..65535");
            } else if (arg == "--slashing-publisher-port" && !slashing_port) {
                slashing_port = decimal(value());
                ensure(slashing_port && slashing_port <= 65535,
                       "expected a slashing publisher port of 1..65535");
            } else if (arg == "--bls-change-publisher-port" && !change_port) {
                change_port = decimal(value());
                ensure(change_port && change_port <= 65535,
                       "expected a BLS change publisher port of 1..65535");
            } else if (arg == "--exit-publisher-port" && !exit_port) {
                exit_port = decimal(value());
                ensure(exit_port && exit_port <= 65535, "expected an exit publisher port of 1..65535");
            } else if (arg == "--builder-registration-port" && !builder_port) {
                builder_port = decimal(value());
                ensure(builder_port && builder_port <= 65535, "expected a builder port of 1..65535");
            } else if (arg == "--prepare-proposers" && !preparation_capacity) {
                preparation_capacity = decimal(value());
                ensure(preparation_capacity && preparation_capacity <= 65536,
                       "expected a proposer preparation limit of 1..65536");
            } else if (arg == "--identity-snapshot" && inputs.identity.empty()) {
                inputs.identity = value();
                ensure(!inputs.identity.empty(), "empty identity snapshot path");
            } else if (arg == "--peer-snapshot" && inputs.peers.empty()) {
                inputs.peers = value();
                ensure(!inputs.peers.empty(), "empty peer snapshot path");
            } else if (arg == "--proposer-preferences" && inputs.preferences.empty()) {
                inputs.preferences = value();
                ensure(!inputs.preferences.empty(), "empty proposer preferences path");
            } else if (arg == "--pool-proposer-slashings" && inputs.slashings.empty()) {
                inputs.slashings = value();
                ensure(!inputs.slashings.empty(), "empty proposer slashings path");
            } else if (arg == "--pool-bls-changes" && inputs.changes.empty()) {
                inputs.changes = value();
                ensure(!inputs.changes.empty(), "empty BLS changes path");
            } else if (arg == "--pool-voluntary-exits" && inputs.exits.empty()) {
                inputs.exits = value();
                ensure(!inputs.exits.empty(), "empty voluntary exits path");
            } else if (arg == "--pool-attester-slashings" && inputs.attester_slashings.empty()) {
                inputs.attester_slashings = value();
                ensure(!inputs.attester_slashings.empty(), "empty attester slashings path");
            } else if (arg == "--pool-payload-attestations" && inputs.payload_attestations.empty()) {
                inputs.payload_attestations = value();
                ensure(!inputs.payload_attestations.empty(), "empty payload attestations path");
            } else if (arg == "--pool-attestations" && inputs.attestations.empty()) {
                inputs.attestations = value();
                ensure(!inputs.attestations.empty(), "empty attestations path");
            } else if (arg == "--pool-sync-messages" && inputs.sync_messages.empty()) {
                inputs.sync_messages = value();
                ensure(!inputs.sync_messages.empty(), "empty sync messages path");
            } else if (arg == "--local-payload-request" && inputs.local_payload_request.empty()) {
                inputs.local_payload_request = value();
                ensure(!inputs.local_payload_request.empty(), "empty local payload request path");
            } else if (arg == "--ptc-observation" && !inputs.observation) {
                auto &obs = inputs.observation.emplace();
                obs.slot = decimal(value());
                obs.head = parse_root(value());
                obs.envelope = value();
                const string_view arrival = value();
                ensure(!obs.envelope.empty() && (obs.envelope == "none") == (arrival == "none"),
                       "expected signed envelope and arrival time or none none");
                if (arrival != "none")
                    obs.envelope_ms = decimal(arrival);
                obs.elapsed_ms = decimal(value());
                const string_view availability = value();
                ensure(availability == "available" || availability == "unavailable",
                       "expected blob availability");
                obs.available = availability == "available";
            } else if (arg == "--config" && config.empty())
                config = value();
            else if (arg == "--block" && block.empty())
                block = value();
            else if (arg == "--port")
                port = decimal(value());
            else if (arg == "--state-root" && !expected)
                expected = parse_root(value());
            else {
                ensure(!arg.starts_with("-") && path.empty(), "unknown argument");
                path = arg;
            }
        }
        ensure(!path.empty() && expected && port <= 65535, "see beacon-rest --help");
        std::signal(SIGPIPE, SIG_IGN);
        ensure(forks.enabled || (forks.block.empty() && forks.envelope.empty()),
               "archive anchor flags require --archive-fork-choice");
        const bool history = collect_light || forks.enabled || !archive_state.empty() || archive_root ||
                             terminal || !ranges.empty() || !columns.empty();
        ensure(!history || !opts.watch, "archive flags conflict with --follow-source");
        ensure(proof_source.empty() || verify_finality, "--finality-source requires --verify-finality");
        if (verify_finality) {
            ensure(opts.watch, "--verify-finality requires --follow-source");
            opts.read_finality = finality_reader(opts.source, proof_source);
        }
        ensure(!opts.watch || inputs.identity.empty(), "identity snapshot requires static mode");
        ensure(!opts.watch || inputs.peers.empty(), "peer snapshot requires static mode");
        ensure(!opts.watch || inputs.preferences.empty(),
               "--proposer-preferences conflicts with --follow-source");
        ensure(!opts.watch || !inputs.observation,
               "--ptc-observation conflicts with --follow-source");
        ensure(!opts.watch || inputs.local_payload_request.empty(),
               "--local-payload-request conflicts with --follow-source");
        ensure(!opts.watch || (inputs.slashings.empty() && inputs.changes.empty() &&
                               inputs.exits.empty() && inputs.attester_slashings.empty() &&
                               inputs.payload_attestations.empty() && inputs.attestations.empty() &&
                               inputs.sync_messages.empty()),
               "operation pools conflict with --follow-source");
        if (!opts.fallback_sources.empty())
            checked_follow_sources(opts);
        configure_engine(opts);
        ensure(!selected_columns || (opts.watch && !setup.empty()),
               "--column-indices requires --follow-source and --require-columns");
        ensure(opts.watch || columns.empty() == setup.empty(),
               "--archive-columns and --require-columns must be used together");
        ensure(opts.watch || (!poll && !opts.ancestry_prefetch && !opts.envelope_prefetch &&
                              !opts.column_prefetch),
               "poll and prefetch flags require --follow-source");
        opts.poll_seconds = poll.value_or(12);
        ensure(opts.poll_seconds && opts.poll_seconds <= 3600, "--poll-seconds must be 1..3600");
        auto window = [](std::optional<u64> n, u64 bound) { return !n || (*n && *n <= bound); };
        ensure(window(opts.ancestry_prefetch, Options::max_prefetch) &&
                   window(opts.envelope_prefetch, Options::max_envelope_prefetch) &&
                   window(opts.column_prefetch, Options::max_column_prefetch) &&
                   (!opts.column_prefetch || !setup.empty()),
               "invalid follow prefetch settings");
        ensure(!history || (!archive_state.empty() && archive_root && terminal && !ranges.empty()),
               "archive requires initial state, state root, head root and at least one range");
        std::optional<ArchiveInput> source;
        if (history)
            source.emplace(ArchiveInput{archive_state, *archive_root, *terminal, ranges, collect_light,
                                        forks, columns, setup});
        NetworkIdentity identity;
        const auto spec = config.empty() ? Spec{} : read_network(text(config), identity);
        std::optional<Buffer> signed_block;
        if (!block.empty())
            signed_block = read_file(block);
        ensure(!sync_publisher_port || inputs.sync_messages.empty(),
               "sync publisher conflicts with static sync messages");
        ensure(!slashing_port || inputs.slashings.empty(),
               "slashing publisher conflicts with static proposer slashings");
        ensure(!evidence_port || inputs.attester_slashings.empty(),
               "attester slashing publisher conflicts with static attester slashings");
        ensure(!change_port || inputs.changes.empty(),
               "BLS change publisher conflicts with static BLS changes");
        ensure(!exit_port || inputs.exits.empty(), "exit publisher conflicts with static voluntary exits");
        if (builder_port || selection_port || subscription_port || sync_publisher_port ||
            slashing_port || change_port || exit_port || evidence_port)
            ensure(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK, "cannot initialize local HTTP");
        Views views(std::make_shared<const Snapshot>(spec, identity, read_file(path), *expected,
                                                     std::move(signed_block), source, std::nullopt,
                                                     inputs),
                    opts.watch, preparation_capacity, u16(builder_port), u16(selection_port),
                    u16(subscription_port), u16(sync_publisher_port), u16(slashing_port), u16(change_port),
                    u16(exit_port), u16(evidence_port));
        std::shared_ptr<Kzg> kzg;
        if (opts.watch && !setup.empty()) {
            const auto &s = views.get()->spec;
            ensure(s.has(Fork::Fulu) && s.number_of_columns == 128,
                   "--require-columns needs a Fulu or later checkpoint with 128 columns");
            kzg = std::make_shared<Kzg>(setup);
        }
        listen_local(views, u16(port), identity, opts, std::move(kzg));
    } catch (const std::exception &e) {
        std::cerr << "beacon-rest " << e.what() << '\n';
        return 1;
    }
}
