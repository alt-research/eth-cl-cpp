// SPDX-License-Identifier: GPL-3.0-only
// consensus-specs p2p-interface and eth-cl-rattle crates/reqresp.
#include "cl/reqresp.hpp"
#include "cl/light.hpp"
#include "cl/sidecars.hpp"

namespace cl::rpc {
namespace {
using enum Protocol;
constexpr std::string_view ids[]{
    "/eth2/beacon_chain/req/status/1/ssz_snappy",
    "/eth2/beacon_chain/req/status/2/ssz_snappy",
    "/eth2/beacon_chain/req/goodbye/1/ssz_snappy",
    "/eth2/beacon_chain/req/ping/1/ssz_snappy",
    "/eth2/beacon_chain/req/metadata/1/ssz_snappy",
    "/eth2/beacon_chain/req/metadata/2/ssz_snappy",
    "/eth2/beacon_chain/req/metadata/3/ssz_snappy",
    "/eth2/beacon_chain/req/metadata/4/ssz_snappy",
    "/eth2/beacon_chain/req/beacon_blocks_by_range/1/ssz_snappy",
    "/eth2/beacon_chain/req/beacon_blocks_by_root/1/ssz_snappy",
    "/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy",
    "/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy",
    "/eth2/beacon_chain/req/beacon_blocks_by_head/1/ssz_snappy",
    "/eth2/beacon_chain/req/blob_sidecars_by_range/1/ssz_snappy",
    "/eth2/beacon_chain/req/blob_sidecars_by_root/1/ssz_snappy",
    "/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy",
    "/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy",
    "/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy",
    "/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy",
    "/eth2/beacon_chain/req/light_client_bootstrap/1/ssz_snappy",
    "/eth2/beacon_chain/req/light_client_updates_by_range/1/ssz_snappy",
    "/eth2/beacon_chain/req/light_client_finality_update/1/ssz_snappy",
    "/eth2/beacon_chain/req/light_client_optimistic_update/1/ssz_snappy",
};
static_assert(std::size(ids) == usize(LightOptimistic) + 1);
template <class T, class V> const T &as(const V &data) {
    auto value = std::get_if<T>(&data);
    ensure(value, "incorrect method body");
    return *value;
}
bool metadata(Protocol p) {
    return p >= MetadataV1 && p <= MetadataV4;
}
unsigned version(Protocol p) {
    return unsigned(p) - unsigned(MetadataV1) + 1;
}
bool empty(Protocol p) {
    return metadata(p) || p == LightFinality || p == LightOptimistic;
}
bool unary(Protocol p) {
    return p <= MetadataV4 || p == LightBootstrap || p == LightFinality || p == LightOptimistic;
}
bool blocks(Protocol p) {
    return p >= BlocksByRangeV1 && p <= BlocksByHead;
}
bool blobs(Protocol p) {
    return p == BlobsByRange || p == BlobsByRoot;
}
bool columns(Protocol p) {
    return p == ColumnsByRange || p == ColumnsByRoot;
}
bool envelopes(Protocol p) {
    return p == PayloadsByRange || p == PayloadsByRoot;
}
bool legacy(Protocol p) {
    return p == BlocksByRangeV1 || p == BlocksByRootV1;
}
u64 block_limit(const Spec &s) {
    return s.has(Fork::Deneb) ? s.max_request_blocks_deneb : s.max_request_blocks;
}
u64 blob_limit(const Spec &s) {
    return s.has(Fork::Electra) ? s.max_blobs_per_block_electra : s.max_blobs_per_block;
}
void check_range(Range x, u64 max) {
    ensure(x.count && x.count <= max && x.start <= UINT64_MAX - (x.count - 1), "invalid request range");
}
void validate_columns(const Spec &s, std::span<const u64> indices) {
    ensure(indices.size() <= s.number_of_columns, "too many columns");
    for (auto index : indices)
        ensure(index < s.number_of_columns, "column out of bounds");
}
void check_status(Protocol p, const wire::Status &status) {
    ensure(status.earliest_available_slot.has_value() == (p == StatusV2), "wrong status version");
}
PayloadBounds exact(u64 n) {
    return {n, n};
}
PayloadBounds request_length(const Spec &s, Protocol p) {
    switch (p) {
    case StatusV1:
        return exact(84);
    case StatusV2:
        return exact(92);
    case Goodbye:
    case Ping:
        return exact(8);
    case BlocksByRangeV1:
    case BlocksByRange:
        return exact(24);
    case BlocksByRootV1:
    case BlocksByRoot:
        return {0, multiply(block_limit(s), 32)};
    case BlocksByHead:
        return exact(40);
    case LightBootstrap:
        return exact(32);
    case BlobsByRoot:
        return {0, multiply(multiply(s.max_request_blocks_deneb, blob_limit(s)), 40)};
    case PayloadsByRoot:
        return {0, multiply(s.max_request_payloads, 32)};
    case ColumnsByRoot:
        return {0, multiply(s.max_request_blocks_deneb, add(40, multiply(8, s.number_of_columns)))};
    case ColumnsByRange:
        return {20, add(20, multiply(8, s.number_of_columns))};
    case LightUpdates:
    case BlobsByRange:
    case PayloadsByRange:
        return exact(16);
    default:
        ensure(empty(p), "unknown request");
        return exact(0);
    }
}
void put(Buffer &b, u64 n) {
    auto bytes = little(n);
    append(b, bytes);
}
u64 number(View in) {
    ensure(in.size() >= 8, "missing uint64");
    u64 n;
    std::memcpy(&n, in.data(), 8);
    return n;
}
template <class T> std::vector<T> fixed_list(const Spec &s, View data) {
    const usize len = Codec<T>::fixed(s);
    ensure(len && len != dynamic && data.size() % len == 0, "wrong list length");
    std::vector<T> out;
    out.reserve(data.size() / len);
    while (!data.empty()) {
        out.push_back(decode<T>(s, data.first(len)));
        data = data.subspan(len);
    }
    return out;
}
Columns column_list(const Spec &s, View data) {
    Columns out;
    if (data.empty())
        return out;
    usize start = offset_at(data, 0);
    ensure(start && start % 4 == 0 && start <= data.size() && start / 4 <= s.max_request_blocks_deneb,
           "bad column offsets");
    usize count = start / 4;
    out.reserve(count);
    for (usize i = 0; i < count; ++i) {
        usize end = i + 1 == count ? data.size() : offset_at(data, (i + 1) * 4);
        ensure(end >= start && end <= data.size(), "bad column offset");
        out.push_back(decode<DataColumnsByRootIdentifier>(s, data.subspan(start, end - start)));
        start = end;
    }
    return out;
}
} // namespace
std::string_view id(Protocol p) {
    ensure(usize(p) < std::size(ids), "unknown method");
    return ids[usize(p)];
}
Protocol protocol(std::string_view name) {
    auto i = std::ranges::find(ids, name);
    ensure(i != std::end(ids), "unknown protocol ID");
    return Protocol(i - std::begin(ids));
}
bool has_context(Protocol p) {
    return p >= Protocol::BlocksByRange && !legacy(p);
}
void check_peer(const Spec &s, const Root &genesis, u64 epoch, const wire::Status &status,
                std::optional<Root> known) {
    ensure(fork_digest(s, epoch, genesis) == status.fork_digest, "wrong peer fork digest");
    // Finalization requires two epoch transitions. The archive and requester
    // share an explicit negotiation clock, with no wall-clock skew allowance.
    ensure(status.finalized_epoch <= saturating_sub(epoch, 2), "future finalized checkpoint");
    ensure(!status.finalized_epoch || status.finalized_root != Root{}, "empty finalized root");
    if (known)
        ensure(*known == status.finalized_root, "conflicting finalized checkpoint");
}
u64 Request::limit(const Spec &s) const {
    auto p = method;
    if (empty(p)) {
        as<std::monostate>(params);
        return 1;
    }
    switch (p) {
    case StatusV1:
    case StatusV2:
        check_status(p, as<wire::Status>(params));
        return 1;
    case Ping:
    case Goodbye:
        as<u64>(params);
        return 1;
    case LightBootstrap:
        as<Root>(params);
        return 1;
    case BlocksByRangeV1:
    case BlocksByRange: {
        auto &r = as<wire::BlocksByRange>(params);
        check_range({r.start_slot, r.count}, block_limit(s));
        ensure(r.step == 1, "unsupported step");
        return r.count;
    }
    case BlocksByHead: {
        auto n = as<Head>(params).count;
        ensure(n && n <= s.max_request_blocks_deneb, "invalid head count");
        return n;
    }
    case BlocksByRootV1:
    case BlocksByRoot:
    case PayloadsByRoot: {
        auto n = as<Roots>(params).size();
        ensure(n <= (p == PayloadsByRoot ? s.max_request_payloads : block_limit(s)), "too many roots");
        return n;
    }
    case BlobsByRoot: {
        const auto &list = as<Blobs>(params);
        ensure(list.size() <= multiply(s.max_request_blocks_deneb, blob_limit(s)), "too many blob ids");
        for (auto &x : list)
            ensure(x.index < blob_limit(s), "blob index out of bounds");
        return list.size();
    }
    case ColumnsByRoot: {
        const auto &list = as<Columns>(params);
        ensure(list.size() <= s.max_request_blocks_deneb, "too many block identifiers");
        u64 count = 0;
        for (auto &x : list) {
            validate_columns(s, x.columns.items());
            count = add(count, x.columns.size());
        }
        return count;
    }
    case ColumnsByRange: {
        const auto &r = as<ColumnRange>(params);
        check_range(r.slots, s.max_request_blocks_deneb);
        validate_columns(s, r.columns);
        return multiply(r.slots.count, r.columns.size());
    }
    case LightUpdates:
    case PayloadsByRange:
    case BlobsByRange: {
        auto r = as<Range>(params);
        check_range(r, p == LightUpdates      ? UINT64_MAX
                       : p == PayloadsByRange ? s.max_request_payloads
                                              : s.max_request_blocks_deneb);
        if (p == LightUpdates)
            return std::min<u64>(r.count, 128);
        return p == BlobsByRange ? multiply(r.count, blob_limit(s)) : r.count;
    }
    default:
        throw Invalid("unknown method");
    }
}
Request Request::read(const Spec &s, Protocol p, View input) try {
    if (empty(p)) {
        ensure(input.empty(), "unexpected request data");
        return {p};
    }
    auto l = request_length(s, p);
    auto bytes = wire::request(input, l.min, std::min(l.max, s.max_payload_size));
    View b = bytes;
    Request q{p};
    switch (p) {
    case Ping:
    case Goodbye:
        q.params = number(b);
        break;
    case StatusV1:
    case StatusV2:
        q.params = wire::Status::read(b, p == StatusV2);
        break;
    case BlocksByRange:
    case BlocksByRangeV1:
        q.params = wire::BlocksByRange::read(b, block_limit(s));
        break;
    case BlocksByRoot:
    case BlocksByRootV1:
    case PayloadsByRoot:
        q.params = fixed_list<Root>(s, b);
        break;
    case BlocksByHead:
        q.params = Head{decode<Root>(s, b.first(32)), number(b.subspan(32))};
        break;
    case BlobsByRange:
    case PayloadsByRange:
    case LightUpdates:
        q.params = Range{number(b), number(b.subspan(8))};
        break;
    case BlobsByRoot:
        q.params = fixed_list<BlobIdentifier>(s, b);
        break;
    case ColumnsByRange:
        ensure(offset_at(b, 16) == 20, "wrong columns offset");
        q.params = ColumnRange{{number(b), number(b.subspan(8))}, fixed_list<u64>(s, b.subspan(20))};
        break;
    case ColumnsByRoot:
        q.params = column_list(s, b);
        break;
    case LightBootstrap:
        q.params = decode<Root>(s, b);
        break;
    default:
        throw Invalid("unknown request");
    }
    q.limit(s);
    return q;
} catch (const Invalid &error) {
    throw InvalidRequest(error.what());
}
Buffer Request::write(const Spec &s) const {
    limit(s);
    if (empty(method))
        return {};
    Buffer data;
    switch (method) {
    case Ping:
    case Goodbye:
        put(data, as<u64>(params));
        break;
    case StatusV1:
    case StatusV2:
        data = as<wire::Status>(params).encode();
        break;
    case BlocksByRange:
    case BlocksByRangeV1:
        data = as<wire::BlocksByRange>(params).encode();
        break;
    case BlocksByRoot:
    case BlocksByRootV1:
    case PayloadsByRoot:
        for (auto &x : as<Roots>(params))
            append(data, x);
        break;
    case BlocksByHead: {
        auto &x = as<Head>(params);
        append(data, x.root);
        put(data, x.count);
        break;
    }
    case BlobsByRange:
    case PayloadsByRange:
    case LightUpdates: {
        auto r = as<Range>(params);
        put(data, r.start);
        put(data, r.count);
        break;
    }
    case BlobsByRoot:
        for (auto &x : as<Blobs>(params)) {
            append(data, x.block_root);
            put(data, x.index);
        }
        break;
    case ColumnsByRange: {
        auto &r = as<ColumnRange>(params);
        put(data, r.slots.start);
        put(data, r.slots.count);
        data.resize(20);
        offset_to(data, 16, 20);
        for (auto c : r.columns)
            put(data, c);
        break;
    }
    case ColumnsByRoot: {
        auto &ids = as<Columns>(params);
        data.resize(ids.size() * 4);
        for (usize i = 0; i < ids.size(); ++i) {
            offset_to(data, i * 4, data.size());
            append(data, encode(s, ids[i]));
        }
        break;
    }
    case LightBootstrap:
        append(data, as<Root>(params));
        break;
    default:
        throw Invalid("unknown request");
    }
    return wire::message(data, s.max_payload_size);
}
namespace {
template <class T> u64 shortest(const Spec &s) {
    auto n = Codec<T>::fixed(s);
    return n == dynamic ? encode(s, zero<T>(s)).size() : n;
}
Fork response_fork(Protocol p, const Spec &s, const Root &genesis, const Bytes<4> &digest) {
    if (has_context(p))
        return digest_fork(s, digest, genesis);
    return legacy(p) ? Fork::Phase0 : s.fork;
}
PayloadBounds response_length(const Spec &s, Protocol p) {
    if (p == StatusV1 || p == StatusV2 || p == Ping || p == Goodbye)
        return request_length(s, p);
    if (metadata(p))
        return exact(std::array<u64, 4>{16, 17, 25, 24}[version(p) - 1]);
    if (blocks(p)) {
        ensure(!legacy(p) || s.fork == Fork::Phase0, "wrong legacy block context");
        auto lo = shortest<SignedBeaconBlock>(s);
        if (s.has(Fork::Bellatrix))
            return {lo, s.max_payload_size};
        // The two variable lists have one offset for each element.
        auto hi = lo;
        auto full = [&](u64 n, u64 bytes) { hi = add(hi, multiply(n, bytes)); };
        full(s.max_proposer_slashings, shortest<ProposerSlashing>(s));
        full(s.max_attester_slashings,
             add(shortest<AttesterSlashing>(s) + 4, multiply(s.max_validators_per_committee, 16)));
        full(s.max_attestations, shortest<Attestation>(s) + 4 + s.max_validators_per_committee / 8);
        full(s.max_deposits, shortest<Deposit>(s));
        full(s.max_voluntary_exits, shortest<SignedVoluntaryExit>(s));
        return {lo, hi};
    }
    if (blobs(p)) {
        ensure(s.has(Fork::Deneb) && !s.has(Fork::Fulu), "wrong blob context");
        return exact(shortest<BlobSidecar>(s));
    }
    if (columns(p)) {
        ensure(s.has(Fork::Fulu), "wrong column context");
        auto n = shortest<DataColumnSidecar>(s);
        auto max = s.max_blobs_per_block_electra;
        for (auto row : s.blob_schedule)
            max = std::max(max, row.second);
        return {n, add(n, multiply(max, shortest<Cell>(s) + (s.has(Fork::Gloas) ? 48 : 96)))};
    }
    if (envelopes(p)) {
        ensure(s.has(Fork::Gloas), "wrong payload context");
        return {shortest<SignedExecutionPayloadEnvelope>(s), s.max_payload_size};
    }
    ensure(s.has(Fork::Altair) && !s.has(Fork::Izar), "wrong light context");
    u64 n;
    switch (p) {
    case LightBootstrap:
        n = shortest<LightClientBootstrap>(s);
        break;
    case LightUpdates:
        n = shortest<LightClientUpdate>(s);
        break;
    case LightFinality:
        n = shortest<LightClientFinalityUpdate>(s);
        break;
    case LightOptimistic:
        n = shortest<LightClientOptimisticUpdate>(s);
        break;
    default:
        throw Invalid("unknown method");
    }
    auto extra = s.has(Fork::Capella) && !s.has(Fork::Gloas) ? s.max_extra_data_bytes : 0;
    return {n, add(n, multiply(extra, p == LightUpdates || p == LightFinality ? 2 : 1))};
}
u64 context_slot(Protocol p, const Chunk &c) {
    if (blocks(p))
        return as<SignedBeaconBlock>(c).message.slot;
    if (blobs(p))
        return as<BlobSidecar>(c).signed_block_header.message.slot;
    if (columns(p)) {
        auto &col = as<DataColumnSidecar>(c);
        return col.slot ? col.slot : col.signed_block_header.message.slot;
    }
    if (envelopes(p))
        return as<SignedExecutionPayloadEnvelope>(c).message.payload.slot_number;
    switch (p) {
    case LightBootstrap:
        return as<LightClientBootstrap>(c).header.beacon.slot;
    case LightUpdates:
        return as<LightClientUpdate>(c).attested_header.beacon.slot;
    case LightFinality:
        return as<LightClientFinalityUpdate>(c).attested_header.beacon.slot;
    case LightOptimistic:
        return as<LightClientOptimisticUpdate>(c).attested_header.beacon.slot;
    default:
        return 0;
    }
}
Chunk parse(const Spec &s, Protocol p, View raw) {
    if (blocks(p))
        return decode<SignedBeaconBlock>(s, raw);
    if (blobs(p))
        return decode<BlobSidecar>(s, raw);
    if (columns(p))
        return decode<DataColumnSidecar>(s, raw);
    if (envelopes(p))
        return decode<SignedExecutionPayloadEnvelope>(s, raw);
    if (metadata(p))
        return wire::Metadata::read(raw, version(p));
    switch (p) {
    case StatusV1:
    case StatusV2:
        return wire::Status::read(raw, p == StatusV2);
    case Ping:
    case Goodbye:
        return number(raw);
    case LightBootstrap:
        return decode<LightClientBootstrap>(s, raw);
    case LightUpdates:
        return decode<LightClientUpdate>(s, raw);
    case LightFinality:
        return decode<LightClientFinalityUpdate>(s, raw);
    case LightOptimistic:
        return decode<LightClientOptimisticUpdate>(s, raw);
    default:
        throw Invalid("unknown protocol");
    }
}
Buffer serialize(const Spec &s, Protocol p, const Chunk &c) {
    if (metadata(p))
        return as<wire::Metadata>(c).encode(version(p));
    if (p == StatusV1 || p == StatusV2) {
        auto &status = as<wire::Status>(c);
        check_status(p, status);
        return status.encode();
    }
    if (p == Ping || p == Goodbye)
        return encode(s, as<u64>(c));
    return std::visit(
        [&](auto &x) -> Buffer {
            using T = std::decay_t<decltype(x)>;
            if constexpr (std::is_same_v<T, Error> || std::is_same_v<T, wire::Metadata> ||
                          std::is_same_v<T, wire::Status>)
                throw Invalid("wrong response body");
            else
                return encode(s, x);
        },
        c);
}
bool contains(Range r, u64 value) {
    return value >= r.start && value - r.start < r.count;
}
} // namespace

PayloadBounds response_bounds(Protocol p, const Spec &network, const Root &genesis,
                              const Bytes<4> &digest) try {
    auto s = network.at(response_fork(p, network, genesis, digest));
    auto bounds = response_length(s, p);
    bounds.max = std::min(bounds.max, s.max_payload_size);
    return bounds;
} catch (const Invalid &e) {
    throw InvalidResponseHeader(e.what());
}

Response::Response(const Spec &s, const Root &g, Request q)
    : network(s), genesis(g), query(std::move(q)), maximum(query.limit(s)) {
    ensure(network.slots_per_epoch && network.epochs_per_sync_committee_period,
           "invalid request preset");
    if (auto roots = std::get_if<Roots>(&query.params))
        for (auto &x : *roots)
            outstanding.emplace(x, 0);
    if (auto ids = std::get_if<Blobs>(&query.params))
        for (auto &x : *ids)
            outstanding.emplace(x.block_root, x.index);
    if (auto ids = std::get_if<Columns>(&query.params))
        for (auto &x : *ids)
            for (auto i : x.columns)
                outstanding.emplace(x.block_root, i);
}
void Response::accept(const Spec &s, const Chunk &c) {
    auto p = query.method;
    ensure(!terminated && (count < maximum || (maximum == 0 && count == 0)),
           "unexpected extra response");
    if (auto error = std::get_if<Error>(&c)) {
        ensure(error->code != 0, "invalid error code");
        ensure(error->code != 3 || p > MetadataV4, "unexpected ResourceUnavailable");
        terminated = true;
        return;
    }
    ensure(count < maximum, "too many responses");
    auto &args = query.params;
    auto slot = context_slot(p, c);
    Root root{}, parent{};
    u64 index = 0;
    // Consecutive slots leave no room for an intervening blob-free block.
    // For larger gaps the corresponding block chain is needed to check ancestry.
    auto adjacent_parent = [&](const SignedBeaconBlockHeader &header) {
        if (count && slot > last_slot && slot - last_slot == 1)
            ensure(header.message.parent_root == last_root, "disconnected sidecar range");
    };
    if (blocks(p)) {
        auto &b = as<SignedBeaconBlock>(c).message;
        root = hash_tree_root(s, b);
        parent = b.parent_root;
        if (p == BlocksByRange || p == BlocksByRangeV1) {
            auto r = as<wire::BlocksByRange>(args);
            ensure(contains({r.start_slot, r.count}, slot), "block outside range");
            ensure(!count || (slot > last_slot && parent == last_root), "broken block range ancestry");
        } else if (p == BlocksByHead) {
            ensure(count ? (slot < last_slot && root == last_parent) : root == as<Head>(args).root,
                   "wrong ancestor");
        }
    } else if (envelopes(p)) {
        root = as<SignedExecutionPayloadEnvelope>(c).message.beacon_block_root;
        if (p == PayloadsByRange)
            ensure(contains(as<Range>(args), slot) && (!count || slot > last_slot),
                   "unexpected envelope slot");
    } else if (blobs(p)) {
        auto &b = as<BlobSidecar>(c);
        index = b.index;
        ensure(index < s.max_blobs(slot / s.slots_per_epoch) && blob_included(s, b),
               "invalid blob inclusion");
        root = hash_tree_root(s, b.signed_block_header.message);
        if (p == BlobsByRange) {
            ensure(contains(as<Range>(args), slot), "blob outside range");
            ensure(!count || slot >= last_slot, "unordered blob slots");
            adjacent_parent(b.signed_block_header);
            ensure(count && last_slot == slot ? root == last_root && index == last_index + 1
                                              : index == 0,
                   "nonconsecutive blobs");
        }
    } else if (columns(p)) {
        auto &b = as<DataColumnSidecar>(c);
        index = b.index;
        ensure((s.has(Fork::Gloas) ? b.slot : b.signed_block_header.message.slot) == slot,
               "ambiguous column slot");
        ensure(column_dimensions(s, b, b.column.size()) &&
                   b.column.size() <= s.max_blobs(slot / s.slots_per_epoch),
               "invalid column dimensions");
        if (s.has(Fork::Gloas))
            root = b.beacon_block_root;
        else {
            ensure(column_included(s, b), "invalid column inclusion");
            root = hash_tree_root(s, b.signed_block_header.message);
        }
        if (p == ColumnsByRange) {
            auto &r = as<ColumnRange>(args);
            ensure(contains(r.slots, slot) && std::ranges::find(r.columns, index) != r.columns.end(),
                   "unrequested column");
            ensure(!count || slot > last_slot ||
                       (slot == last_slot && root == last_root && index > last_index),
                   "unordered columns");
            if (!s.has(Fork::Gloas))
                adjacent_parent(b.signed_block_header);
        }
    } else if (p == LightBootstrap) {
        ensure(hash_tree_root(s, as<LightClientBootstrap>(c).header.beacon) == as<Root>(args),
               "wrong bootstrap root");
    } else if (p == LightUpdates) {
        auto period = [&](u64 n) { return n / s.slots_per_epoch / s.epochs_per_sync_committee_period; };
        auto sig = as<LightClientUpdate>(c).signature_slot;
        ensure(sig > slot && period(sig) == period(slot), "inconsistent update signature slot");
        ensure(contains(as<Range>(args), period(slot)) &&
                   (!count || period(slot) == period(last_slot) + 1),
               "unexpected sync committee period");
    } else if (p == LightFinality) {
        auto &u = as<LightClientFinalityUpdate>(c);
        ensure(slot < u.signature_slot && u.finalized_header.beacon.slot <= slot,
               "unordered finality update");
    } else if (p == LightOptimistic) {
        ensure(slot < as<LightClientOptimisticUpdate>(c).signature_slot, "unordered optimistic update");
    } else if (p == MetadataV3 || p == MetadataV4) {
        auto groups = as<wire::Metadata>(c).custody_group_count;
        ensure(groups <= s.number_of_custody_groups, "too many custody groups");
    }
    if (p == BlocksByRoot || p == BlocksByRootV1 || p == PayloadsByRoot || p == BlobsByRoot ||
        p == ColumnsByRoot)
        ensure(outstanding.erase({root, index}) == 1, "unrequested or repeated response");
    last_slot = slot;
    last_index = index;
    last_root = root;
    last_parent = parent;
    ++count;
}
Chunk Response::read(View &input, ReadOptions options) {
    View data = input;
    ensure(!data.empty() && !terminated, "missing or unexpected response");
    auto code = data[0];
    data = data.subspan(1);
    auto p = query.method;
    auto s = network;
    Chunk c;
    Buffer raw;
    if (code) {
        c = Error{code, wire::payload(data, 0, std::min<u64>(256, s.max_payload_size))};
        ensure(data.empty(), "data after terminal error");
    } else {
        ensure(count < maximum, "too many responses");
        Bytes<4> digest{};
        if (has_context(p)) {
            ensure(data.size() >= 4, "missing response context");
            std::copy_n(data.begin(), 4, digest.begin());
            data = data.subspan(4);
        }
        s.fork = response_fork(p, network, genesis, digest);
        auto l = response_length(s, p);
        auto limit = std::min(l.max, s.max_payload_size);
        if (options.remaining)
            limit = std::min<u64>(limit, *options.remaining);
        raw = wire::payload(data, l.min, limit);
        c = parse(s, p, raw);
        if (has_context(p) || legacy(p)) {
            auto epoch = context_slot(p, c) / s.slots_per_epoch;
            ensure(s.fork_at(epoch) == s.fork &&
                       (!has_context(p) || fork_digest(s, epoch, genesis) == digest),
                   "wrong response epoch");
        }
    }
    accept(s, c);
    input = data;
    if (!code) {
        if (options.remaining)
            *options.remaining -= raw.size();
        if (options.ssz)
            *options.ssz = std::move(raw);
    }
    return c;
}
Buffer Response::write(const Chunk &c) {
    auto p = query.method;
    auto s = network;
    Buffer out;
    if (auto error = std::get_if<Error>(&c)) {
        out.push_back(error->code);
        wire::append_message(out, error->message, std::min<u64>(256, s.max_payload_size));
    } else {
        out.push_back(0);
        if (has_context(p) || legacy(p)) {
            auto epoch = context_slot(p, c) / s.slots_per_epoch;
            s.fork = s.fork_at(epoch);
            if (has_context(p))
                append(out, fork_digest(s, epoch, genesis));
        }
        auto l = response_length(s, p);
        auto b = serialize(s, p, c);
        ensure(b.size() >= l.min && b.size() <= l.max, "invalid response size");
        wire::append_message(out, b, s.max_payload_size);
    }
    accept(s, c);
    return out;
}
void Response::finish() const {
    ensure(terminated || !unary(query.method) || count == 1, "missing response");
}
} // namespace cl::rpc
