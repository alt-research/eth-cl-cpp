// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_req.hpp"
#include "cl/kzg.hpp"
#include "cl/range_sync.hpp"
#include <cstdlib>
#include <iostream>
#include <set>
#include <unistd.h>

using namespace cl;
using enum rpc::Protocol;
namespace {
void check_custody_selection() {
    // Public Orb peer at 14785. Both the 0..63 and 64..127 requests
    // returned partial sets. The union matched its 80 advertised groups.
    Spec s;
    const auto id = chunk(unhex("0xfa45c826e4960f4da799057866f05b9da93b47ace908971db99becb4aca41642"));
    const ColumnSelection observed{
        0,  2,  9,  10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 24, 26,
        29, 30, 31, 32, 34, 35, 36, 37, 38, 39, 44, 47, 48, 49, 50, 52,
        53, 55, 57, 58, 61, 62, 63, 64, 68, 69, 70, 71, 72, 73, 74, 77,
        78, 81, 82, 83, 85, 86, 87, 88, 91, 92, 93, 94, 95, 96, 100, 101};
    ensure(custody_selection(s, id, 80) == observed, "wrong Orb custody indices");
    auto mask = custody_mask(s, id, 80);
    ensure(mask.count() == 80 && custody_selection(mask) == observed, "wrong full Orb custody mask");
    ensure(!custody_selection(s, id, 63), "accepted an incomplete custody selection");
    ensure(custody_selection(s, id, 128) == default_column_indices, "wrong full custody indices");
    s.number_of_custody_groups = 32;
    auto expanded = custody_selection(s, id, 16);
    ensure(expanded && !custody_selection(s, id, 15), "wrong multi-column threshold");
    for (usize i = 16; i < expanded->size(); ++i)
        ensure((*expanded)[i] == (*expanded)[i - 16] + 32, "missing custody group member");
}

void check_skipped_standby(const fs::path &vectors, const fs::path &setup) {
    const auto dir = vectors / "minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok";
    auto spec = read_network(text(dir / "config.yaml"));
    auto state = load_state_file(spec, dir / "anchor_state.ssz_snappy");
    const auto genesis = state.genesis_validators_root;
    const auto root = chunk(unhex("0x3b0408f6e87fe0b77962776a90450adaab24e4ed51f4f42d7348dc7833d76b1c"));
    RangeTarget target{2, chunk(unhex("0xd46c49e774ca12f7040794ae18ed838635a828425792683f031314faad0be562")),
                       chunk(unhex("0xc7694b45b0275e98060bce45522b254a8cac0fc345d3b25afbcfc51e2ce01ef2"))};
    std::map<u64, SignedBeaconBlock> blocks;
    std::map<std::pair<u64, u64>, DataColumnSidecar> columns;
    for (const auto &file : fs::directory_iterator(dir)) {
        auto name = file.path().filename().string();
        if (name.starts_with("block_")) {
            auto b = decode<SignedBeaconBlock>(spec, read_file(file.path()));
            blocks.emplace(b.message.slot, std::move(b));
        } else if (name.starts_with("column_")) {
            auto c = decode<DataColumnSidecar>(spec, read_file(file.path()));
            columns.emplace(std::pair{c.signed_block_header.message.slot, c.index}, std::move(c));
        }
    }
    // The middle peer adds nothing until the primary drops its stream.
    // Only the last peer can serve the second half of the pinned selection.
    Kzg kzg(setup);
    RangeSyncOptions config;
    config.require_columns = &kzg;
    config.retry_ranges = config.defer_reserves = true;
    config.column_range_slots = 2;
    CustodyMask left(0xffffffffULL);
    config.peer_custody = {left, left, left << 32};
    using Trace = std::vector<std::pair<usize, rpc::Protocol>>;
    Trace seen;
    std::set<usize> incomplete{0};
    bool partial_reset = false;
    enum class Drop { None, Initial, Partial, Later, Both };
    auto drop = Drop::None;
    auto peer = [&](usize id) -> RangeExchange {
        return [&, id](rpc::Protocol method, View raw, const std::function<void(View)> &send) {
            seen.emplace_back(id, method);
            auto req = rpc::Request::read(spec, method, raw);
            rpc::Response out(spec, genesis, req);
            if (method == StatusV2) {
                auto reply = std::get<wire::Status>(req.params);
                reply.head_root = target.block;
                reply.head_slot = target.slot;
                send(out.write(reply));
            } else if (method == BlocksByRange) {
                auto range = std::get<wire::BlocksByRange>(req.params);
                if (drop == Drop::Both || (!id && ((drop == Drop::Initial && range.start_slot == 1) ||
                                                   (drop == Drop::Later && range.start_slot == 2))))
                    throw RangeDisconnected("block stream reset");
                for (const auto &[slot, b] : blocks)
                    if (slot >= range.start_slot && slot - range.start_slot < range.count)
                        send(out.write(b));
                if (!id && drop == Drop::Partial)
                    throw RangeDisconnected("block stream reset after data");
            } else if (method == ColumnsByRoot) {
                const auto &query = std::get<rpc::Columns>(req.params).at(0);
                const auto slot = query.block_root == target.block ? 2 : 1;
                for (auto index : query.columns) {
                    if (!id && drop == Drop::None && (!partial_reset || index))
                        throw RangeDisconnected("column stream reset");
                    send(out.write(columns.at({slot, index})));
                }
            } else {
                ensure(method == ColumnsByRange, "unexpected handoff request");
                const auto &batch = std::get<rpc::ColumnRange>(req.params);
                for (u64 slot = 1; slot <= (incomplete.contains(id) ? 1u : 2u); ++slot)
                    for (auto index : batch.columns) {
                        ensure(config.peer_custody[id].test(index), "column outside peer custody");
                        send(out.write(columns.at({slot, index})));
                    }
            }
            out.finish();
        };
    };
    config.sync_peers = {peer(1), peer(2)};
    auto result = sync_range(spec, std::move(state), root, target, peer(0), config);
    ensure(seen == Trace{{0, StatusV2}, {2, StatusV2}, {0, BlocksByRange}, {0, ColumnsByRange},
                         {1, StatusV2}, {2, ColumnsByRange}, {1, ColumnsByRange}} &&
               result.column_fallbacks == 1 && result.verified_columns == 128 &&
               !result.contributions[0].columns && result.contributions[1].columns == 64 &&
               result.contributions[2].columns == 64, "wrong skipped standby handoff");
    std::cout << "Skipped custodian replaced a failed primary without redialing the surviving peer\n";

    // A whole standby displaces both partials, but only the second
    // partial failed. After the standby also fails the first session
    // must serve its original columns again, with a new second half.
    seen.clear();
    incomplete = {1, 2};
    const auto right = left << 32;
    config.peer_custody = {left, right, left | right, right};
    config.sync_peers.push_back(peer(3));
    auto resumed = sync_range(spec, load_state_file(spec, dir / "anchor_state.ssz_snappy"),
                              root, target, peer(0), config);
    ensure(seen == Trace{{0, StatusV2}, {1, StatusV2}, {0, BlocksByRange},
                         {0, ColumnsByRange}, {1, ColumnsByRange}, {2, StatusV2},
                         {2, ColumnsByRange}, {3, StatusV2}, {0, ColumnsByRange}, {3, ColumnsByRange}} &&
               resumed.column_fallbacks == 2 && resumed.rejected_column_responses == 2 &&
               resumed.verified_columns == 128 && resumed.custody_providers == std::vector<usize>{0, 3} &&
               resumed.contributions[0].columns == 64 && !resumed.contributions[1].columns &&
               !resumed.contributions[2].columns && resumed.contributions[3].columns == 64,
           "lost healthy partial after full standby failure");
    std::cout << "Healthy partial resumed after a second failure without reusing any discarded columns\n";

    // Reproduce a native by-root reset. Skip an incomplete reserve and
    // require the new connection to serve slot 2 without a second Status.
    seen.clear();
    config.retry_ranges = config.defer_reserves = false;
    config.column_range_slots = 0;
    config.slots_per_request = 1;
    config.retry_columns = true;
    config.peer_custody = {left | right, left, left | right};
    config.sync_peers.pop_back();
    auto by_root = [&] {
        return sync_range(spec, load_state_file(spec, dir / "anchor_state.ssz_snappy"),
                          root, target, peer(0), config);
    };
    auto switched = by_root();
    const Trace prefix{{0, StatusV2}, {0, BlocksByRange}, {0, ColumnsByRoot}};
    ensure(seen == Trace{{0, StatusV2}, {0, BlocksByRange}, {0, ColumnsByRoot},
                         {2, StatusV2}, {2, ColumnsByRoot}, {2, BlocksByRange}, {2, ColumnsByRoot}} &&
               switched.selected_peer == 2 && switched.column_fallbacks == 1 &&
               switched.rejected_column_responses == 1 && switched.verified_columns == 128,
           "wrong by-root reset handoff");
    for (bool partial : {true, false}) {
        seen.clear();
        partial_reset = partial;
        config.retry_columns = partial;
        try {
            by_root();
            throw Invalid("accepted failed by-root stream");
        } catch (const RangeDisconnected &) {
            ensure(seen == prefix, "retried a partial or non-retryable by-root stream");
        }
    }
    std::cout << "By-root reset switched full providers only before the first chunk\n";
    seen.clear();
    config.retry_columns = true;
    drop = Drop::Initial;
    auto early = by_root();
    ensure(seen == Trace{{0, StatusV2}, {0, BlocksByRange}, {2, StatusV2}, {2, BlocksByRange},
                         {2, ColumnsByRoot}, {2, BlocksByRange}, {2, ColumnsByRoot}} &&
               early.selected_peer == 2 && early.range_requests == 3 && early.range_fallbacks == 1 &&
               early.rejected_range_responses == 1 && !early.column_fallbacks &&
               early.verified_columns == 128 && early.blocks == 2,
           "wrong first block handoff for a pinned by-root replay");
    for (auto fault : {Drop::Initial, Drop::Partial, Drop::Later, Drop::Both}) {
        seen.clear();
        drop = fault;
        config.retry_columns = fault != Drop::Initial;
        try {
            by_root();
            throw Invalid("unexpected block stream recovery");
        } catch (const RangeDisconnected &) {
            Trace expected{{0, StatusV2}, {0, BlocksByRange}};
            if (fault == Drop::Later)
                expected.insert(expected.end(), {{0, ColumnsByRoot}, {0, BlocksByRange}});
            if (fault == Drop::Both)
                expected.insert(expected.end(), {{2, StatusV2}, {2, BlocksByRange}});
            ensure(seen == expected, "unexpected block retry after a partial, later or repeated failure");
        }
    }
    std::cout << "Pinned replay replaced a disconnected custodian before the first block only\n";
}

struct Temporary {
    fs::path path;
    Temporary() {
        auto name = (fs::temp_directory_path() / "range-sync.XXXXXX").string();
        ensure(mkdtemp(name.data()), "cannot create range sync test directory");
        path = name;
    }
    ~Temporary() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};
struct Peer {
    const ArchiveResponder &source;
    Spec network;
    Root genesis;
    std::string fault{};
    usize block_calls = 0, range_calls = 0, root_calls = 0;
    bool serving = false;
    usize status_calls = 0, head_calls = 0;
    std::vector<Root> missing{};
    std::vector<rpc::Head> heads{};
    std::vector<rpc::Roots> payloads{};
    std::vector<wire::BlocksByRange> windows{};
    void operator()(rpc::Protocol method, View wire, const std::function<void(View)> &send) {
        ensure(!serving, "nested exchange");
        serving = true;
        struct Reset {
            bool &busy;
            ~Reset() { busy = false; }
        } reset{serving};
        auto q = rpc::Request::read(network, method, wire);
        if (method == StatusV2) {
            ++status_calls;
            if (fault == "no status")
                return;
            rpc::Response in(network, genesis, q), out(network, genesis, q);
            source.respond(method, wire, [&](View chunk) {
                auto s = std::get<wire::Status>(in.read(chunk));
                if (fault == "digest")
                    s.fork_digest[0] ^= 1;
                if (fault == "future")
                    s.finalized_epoch = UINT64_MAX;
                if (fault == "orphan")
                    s.head_root[0] ^= 1;
                if (fault == "behind")
                    s.head_slot = std::get<wire::Status>(q.params).head_slot;
                if (fault == "ahead")
                    ++s.head_slot;
                if (fault == "history")
                    s.earliest_available_slot = s.head_slot + 1;
                if (fault == "short history")
                    s.earliest_available_slot = s.head_slot;
                if (fault == "retained")
                    s.earliest_available_slot = 133;
                if (fault == "pruned parent")
                    s.earliest_available_slot = 134;
                if (fault == "checkpoint root")
                    s.finalized_root[0] ^= 1;
                if (fault == "beyond target" || fault == "premature") {
                    s.finalized_epoch = s.head_slot / network.slots_per_epoch - 1;
                    s.finalized_root = Root{42};
                    if (fault == "beyond target")
                        s.head_slot += network.slots_per_epoch;
                }
                if (fault == "late finality") {
                    s.finalized_epoch = s.head_slot / network.slots_per_epoch;
                    s.finalized_root[0] ^= 1;
                }
                if (fault == "finality") {
                    auto self = std::get<wire::Status>(q.params);
                    s.finalized_epoch = self.finalized_epoch;
                    s.finalized_root = self.finalized_root;
                    s.finalized_root[0] ^= 1;
                }
                send(out.write(s));
            });
            return;
        }
        if (fault == "retained" && method == BlocksByRange) {
            const auto &r = std::get<wire::BlocksByRange>(q.params);
            ensure(r.start_slot + r.count > 133, "block range below retained history");
        }
        if (fault == "retained" && method == PayloadsByRange) {
            const auto &r = std::get<rpc::Range>(q.params);
            ensure(r.start + r.count > 133, "envelope range below retained history");
        }
        if (method == BlocksByRange) {
            ++block_calls;
            windows.push_back(std::get<wire::BlocksByRange>(q.params));
        } else if (method == BlocksByHead) {
            ++head_calls;
            heads.push_back(std::get<rpc::Head>(q.params));
        } else if (method == PayloadsByRange)
            ++range_calls;
        else {
            ensure(method == PayloadsByRoot, "unexpected sync method");
            ++root_calls;
            payloads.push_back(std::get<rpc::Roots>(q.params));
        }
        if (fault == "empty" || (fault == "head empty" && method == BlocksByHead) ||
            (fault == "range empty" && method == BlocksByRange) ||
            (fault == "terminal" && method == PayloadsByRoot) ||
            (fault == "fallback" && method == PayloadsByRange) ||
            (fault == "missing" && method != BlocksByRange))
            return;
        if (method == PayloadsByRoot && fault == "last first") {
            const auto &roots = std::get<rpc::Roots>(q.params);
            if (!missing.empty())
                ensure(roots == missing, "re-requested a resolved payload");
            missing.assign(roots.begin(), roots.end() - 1);
            auto last = rpc::Request{method, rpc::Roots{roots.back()}}.write(network);
            source.respond(method, last, send);
            return;
        }
        rpc::Response out(network, genesis, q);
        if (fault == "error") {
            send(out.write(rpc::Error{3, {}}));
            return;
        }
        rpc::Response in(network, genesis, q);
        usize i = 0;
        source.respond(method, wire, [&](View chunk) {
            if ((fault == "prefix" || (method == BlocksByHead && fault == "head prefix")) && i++)
                return;
            if (fault == "bad suffix" && method == BlocksByHead && i++)
                return send(chunk.first(chunk.size() - 1));
            if (method == BlocksByRange && (fault == "range short" || fault == "range orphan") && i++)
                return;
            if (method == BlocksByRange && fault == "range truncated" && i++)
                return send(chunk.first(chunk.size() - 1));
            if (fault == "truncated")
                return send(chunk.first(chunk.size() - 1));
            if (fault == "trailing" || fault == "context") {
                Buffer raw(chunk.begin(), chunk.end());
                if (fault == "context")
                    raw[1] ^= 1;
                else
                    raw.push_back(0);
                return send(raw);
            }
            if ((method == BlocksByRange || method == BlocksByHead) &&
                (fault == "signature" || fault == "parent" || fault == "range orphan")) {
                auto reply = in.read(chunk);
                auto &b = std::get<SignedBeaconBlock>(reply);
                if (fault != "signature")
                    b.message.parent_root[0] ^= 1;
                else if (network.has(Fork::Izar))
                    b.pq_signature[0] ^= 1;
                else
                    b.signature[0] ^= 1;
                return send(out.write(reply));
            }
            if ((method == PayloadsByRange && (fault == "payload" || fault == "association")) ||
                (method == PayloadsByRoot && (fault == "bad terminal" || fault == "changed bid"))) {
                auto reply = in.read(chunk);
                auto &e = std::get<SignedExecutionPayloadEnvelope>(reply);
                if (fault == "association")
                    e.message.beacon_block_root[0] ^= 1;
                else if (fault == "changed bid")
                    e.message.payload.gas_limit ^= 1;
                else if (network.has(Fork::Izar))
                    e.pq_signature[0] ^= 1;
                else
                    e.signature[0] ^= 1;
                return send(out.write(reply));
            }
            send(chunk);
            if (fault == "duplicate")
                send(chunk);
        });
        if ((method == PayloadsByRoot && fault == "broken stream") ||
            (method == BlocksByRange && fault == "range reset") ||
            ((method == PayloadsByRange || method == PayloadsByRoot) && fault == "payload reset") ||
            (method == BlocksByHead && fault == "head reset"))
            throw Invalid("reset before EOF");
    }
};
void exercise(const fs::path &data, bool orb) {
    Temporary tmp;
    auto spec = read_network(text(data / (orb ? "cl/config.yaml" : "config.yaml")));
    auto initial = read_file(data / (orb ? "cl/genesis.ssz" : "states/start.ssz"));
    auto state = load_state(spec, initial);
    auto genesis = state.genesis_validators_root;
    const u64 split = orb ? 130 : 15, end = orb ? 192 : 39;
    Options opts;
    opts.quiet = true;
    opts.envelopes = data / "envelopes";
    opts.archive_dir = tmp.path / "source";
    Chain source(spec, state, opts);
    auto anchor = source.root;
    Buffer middle;
    Root resume_root{};
    RangeTarget split_target{}, near{};
    Checkpoint near_finality{};
    for (u64 slot = 1; slot <= end; ++slot) {
        auto name = std::to_string(slot);
        if (!orb)
            name = std::string(8 - name.size(), '0') + name;
        auto file = data / "blocks" / (name + ".ssz");
        if (orb && !fs::exists(file))
            continue;
        source.apply(read_file(file), slot);
        if (slot == split) {
            middle = encode(source.step.s, state);
            resume_root = source.root;
            split_target = {slot, source.head, source.root};
        }
        if (slot == split + 5) {
            near = {slot, source.head, source.root};
            near_finality = state.finalized_checkpoint;
        }
    }
    source.finish();
    source.persist();
    RangeTarget target{end, source.head, source.root};
    ensure(hex(anchor) == (orb ? "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8"
                               : "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"),
           "wrong capture anchor");
    ensure(hex(target.block) ==
                   (orb ? "0x654a056134943ff08e0db93963264821bba8a360a024a047e9c9683e29856fc8"
                        : "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e") &&
               hex(target.state) ==
                   (orb ? "0x560a723151d0abe59e2b644c7d69a1807dbb1e49a186062fed63773e4b24615e"
                        : "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"),
           "wrong capture target");
    auto ranges = std::array<fs::path, 1>{fs::directory_iterator(opts.archive_dir / "ranges")->path()};
    auto start_state = load_state(spec, initial);
    ArchiveResponder responder(spec, std::move(start_state), anchor, target.block, ranges);
    Peer peer{responder, source.step.s, genesis};
    RangeSyncOptions config;
    config.output = tmp.path / "checkpoint.ssz";
    config.archive_dir = tmp.path / "destination";
    Root previous{}, last{}, canonical{};
    config.execute = [&](const Spec &, const NewPayloadRequest &p) {
        previous = last;
        last = p.execution_payload.block_hash;
    };
    config.notify = [&](const Spec &, const ForkchoiceUpdate &choice) { canonical = choice.head; };
    auto sync = [&](const Buffer &bytes, Root trusted, RangeTarget goal) {
        Spec network = spec;
        auto start = load_state(network, bytes);
        return sync_range(network, std::move(start), trusted, goal, std::ref(peer), config);
    };
    config.check_status = true;
    auto result = sync(initial, anchor, target);
    ensure(result.blocks == (orb ? 177 : 39) && result.envelopes == (orb ? 176 : 24) &&
               result.state.slot == end && peer.status_calls == 1 && result.status_requests == 1 &&
               !result.selected_peer && !result.column_requests && !result.verified_columns &&
               !result.column_fallbacks && !result.rejected_column_responses &&
               result.range_requests == peer.block_calls && !result.range_fallbacks &&
               !result.rejected_range_responses &&
               result.envelope_requests == peer.range_calls + peer.root_calls &&
               !result.envelope_fallbacks && !result.rejected_envelope_responses &&
               result.requests ==
                   peer.block_calls + peer.range_calls + peer.root_calls + peer.status_calls &&
               result.peak_buffered_bytes <= config.max_buffered_bytes && peer.range_calls &&
               peer.root_calls == 1 && canonical == previous && canonical != last,
           "invalid sync result or terminal fork choice");
    auto destination = config.archive_dir / "ranges" / ranges.front().filename();
    for (auto group : {"blocks", "envelopes"})
        for (const auto &file : fs::directory_iterator(ranges.front() / group))
            ensure(read_file(file) == read_file(destination / group / file.path().filename()),
                   "synchronized archive differs from source");
    auto checkpoint = read_file(config.output);
    ensure(orb ? hex(sha256(checkpoint)) ==
                     "0xd61035ebcd2e680825d88af9786d353a1d3286b5b44e468917d510749590739e"
               : checkpoint == read_file(data / "states/before.ssz"),
           "wrong checkpoint bytes");
    std::cout << (orb ? "Orb" : "Gloas") << " synced " << result.blocks << " blocks, "
              << result.envelopes << " envelopes via " << result.requests << " exchanges, peak "
              << result.peak_buffered_bytes << " staged bytes\n";
    config.by_head = true;
    config.archive_dir = tmp.path / "backward";
    config.output = tmp.path / "backward.ssz";
    auto first_calls = peer.block_calls;
    auto payload_ranges = peer.range_calls;
    auto back = sync(initial, anchor, target);
    ensure(back.blocks == result.blocks && back.envelopes == result.envelopes &&
               back.peak_buffered_bytes <= config.max_buffered_bytes &&
               read_file(config.output) == checkpoint &&
               peer.head_calls == ceil_div(result.blocks, config.slots_per_request) &&
               peer.block_calls == first_calls && peer.range_calls == payload_ranges &&
               canonical == previous && canonical != last,
           "by-head sync disagrees with range replay");
    auto back_range = config.archive_dir / "ranges" / ranges.front().filename();
    for (auto group : {"blocks", "envelopes"})
        for (const auto &file : fs::directory_iterator(ranges.front() / group))
            ensure(read_file(file) == read_file(back_range / group / file.path().filename()),
                   "by-head archive differs from source");
    std::cout << "By head " << peer.head_calls << " batches " << back.requests
              << " streams, identical checkpoint\n";
    config.by_head = false;

    config.archive_dir = tmp.path / "rejected";
    config.execute = {};
    config.notify = {};
    auto reject = [&](std::string fault, std::string_view expected, auto goal, Root trusted) {
        peer.fault = fault;
        try {
            sync(middle, trusted, goal);
        } catch (const Invalid &e) {
            if (std::string_view(e.what()).find(expected) == std::string_view::npos)
                throw Invalid(fault + " unexpected error " + e.what());
            ensure(read_file(config.output) == checkpoint, "failed sync replaced checkpoint");
            if (fs::exists(config.archive_dir))
                for (auto &entry : fs::directory_iterator(config.archive_dir))
                    ensure(entry.path().filename() == "ranges" && fs::is_empty(entry.path()),
                           "failed sync published a range");
            return;
        }
        throw Invalid("accepted bad sync " + fault);
    };
    // Invalid fallback configuration must fail before contacting either peer.
    const auto status_before = peer.status_calls;
    config.sync_peers.emplace_back();
    reject("", "missing sync exchange", target, resume_root);
    config.sync_peers.resize(RangeSyncOptions::max_sync_peers + 1, std::ref(peer));
    reject("", "too many sync peers", target, resume_root);
    config.sync_peers.clear();
    ensure(peer.status_calls == status_before, "contacted peer with invalid sync settings");
    config.column_indices = default_column_indices;
    reject("", "column indices require a KZG setup", target, resume_root);
    config.column_indices.reset();
    config.peer_column_indices = {default_column_indices, default_column_indices};
    reject("", "missing peer column selection", target, resume_root);
    config.peer_column_indices.pop_back();
    reject("", "peer column selections require KZG", target, resume_root);
    config.peer_column_indices.clear();
    config.peer_custody.resize(2);
    reject("", "missing peer custody assignment", target, resume_root);
    config.peer_custody.pop_back();
    reject("", "peer custody requires KZG", target, resume_root);
    config.peer_custody.clear();
    config.column_peers.emplace_back();
    reject("", "missing column exchange", target, resume_root);
    config.column_peers[0] = std::ref(peer);
    reject("", "column peers require a KZG setup", target, resume_root);
    config.column_peers.resize(RangeSyncOptions::max_column_peers + 1, std::ref(peer));
    reject("", "too many range column peers", target, resume_root);
    config.column_peers.clear();
    ensure(peer.status_calls == status_before, "contacted peer with invalid column settings");
    config.head_peers.emplace_back(std::ref(peer));
    reject("", "head peers require by-head", target, resume_root);
    config.by_head = true;
    config.head_peers[0] = {};
    reject("", "missing head exchange", target, resume_root);
    config.head_peers.resize(RangeSyncOptions::max_head_peers + 1, std::ref(peer));
    reject("", "too many range head peers", target, resume_root);
    config.head_peers.clear();
    config.by_head = false;
    ensure(peer.status_calls == status_before, "contacted peer with invalid head settings");
    config.envelope_peers.emplace_back();
    reject("", "missing envelope exchange", target, resume_root);
    config.envelope_peers.resize(RangeSyncOptions::max_envelope_peers + 1, std::ref(peer));
    reject("", "too many range envelope peers", target, resume_root);
    config.envelope_peers.clear();
    ensure(peer.status_calls == status_before, "contacted peer with invalid envelope settings");
    config.range_peers.emplace_back();
    reject("", "missing range exchange", target, resume_root);
    config.range_peers.front() = std::ref(peer);
    config.by_head = true;
    reject("", "range peers require forward sync", target, resume_root);
    config.by_head = false;
    config.range_peers.resize(RangeSyncOptions::max_range_peers + 1, std::ref(peer));
    reject("", "too many range peers", target, resume_root);
    config.range_peers.clear();
    ensure(peer.status_calls == status_before, "contacted peer with invalid range settings");
    auto before = peer.block_calls;
    reject("no status", "missing response", target, resume_root);
    reject("digest", "fork digest", target, resume_root);
    reject("future", "future finalized", target, resume_root);
    reject("orphan", "selected target", target, resume_root);
    reject("history", "selected target", target, resume_root);
    reject("finality", "conflicting finalized", target, resume_root);
    ensure(peer.block_calls == before, "started sync after incompatible status");
    if (!orb)
        reject("late finality", "future finalized", target, resume_root);
    // Without an independently supplied clock the peer must still advertise
    // the exact target. An explicit clock enables Status for subranges.
    reject("", "selected target", near, resume_root);
    config.check_status = false;
    // Explicit alternatives require Status even without a clock or check_status.
    Peer alternate{responder, source.step.s, genesis, "finality"};
    config.sync_peers = {std::ref(alternate)};
    reject("digest", "conflicting finalized", target, resume_root);
    ensure(alternate.status_calls == 1 && !alternate.block_calls && peer.block_calls == before,
           "unselected peer served a block");
    config.sync_peers.clear();
    config.current_slot = near.slot - 1;
    const auto prior = peer.status_calls;
    reject("", "current slot precedes target", near, resume_root);
    ensure(peer.status_calls == prior, "contacted peer with invalid clock");
    config.slot_clock = [&] { return end; };
    reject("", "conflicting negotiation clocks", near, resume_root);
    config.current_slot.reset();
    usize samples = 0;
    config.slot_clock = [&] { return samples++ ? end - 1 : end; };
    reject("", "clock moved backwards", near, resume_root);
    // The peer's head at end is one slot in the future when the download
    // starts. Only a second clock sample may allow it through Status.
    samples = 0;
    config.slot_clock = [&] { return samples++ ? end : end - 1; };
    reject("short history", "history pruned", near, resume_root);
    ensure(samples == 2, "did not resample the range clock at Status");
    config.slot_clock = {};
    config.current_slot = end;
    before = peer.block_calls;
    reject("digest", "fork digest", near, resume_root);
    reject("behind", "selected target", near, resume_root);
    reject("ahead", "selected target", near, resume_root);
    reject("short history", "selected target", near, resume_root);
    reject("premature", "future finalized", near, resume_root);
    reject("finality", "conflicting finalized", near, resume_root);
    ensure(peer.block_calls == before, "downloaded from incompatible advanced peer");
    {
        // A complete Status followed by a reset cannot contribute a history
        // floor or deferred checkpoint to the next candidate. On the Gloas
        // capture the first peer reports slot 16, the second a later epoch.
        Peer unused{responder, source.step.s, genesis};
        alternate.fault = "beyond target";
        config.current_slot = end + spec.slots_per_epoch;
        config.sync_peers = {std::ref(alternate), std::ref(unused)};
        auto reset = [&](rpc::Protocol method, View raw, const auto &send) {
            peer(method, raw, send);
            throw Invalid("lost Status stream");
        };
        auto network = spec;
        auto start = load_state(network, middle);
        auto settings = config;
        settings.archive_dir.clear();
        settings.output.clear();
        peer.fault.clear();
        auto resolved = sync_range(network, std::move(start), resume_root, near, reset, settings);
        ensure(resolved.status_requests == 2 && resolved.selected_peer == 1 &&
                   resolved.requests ==
                       2 + alternate.block_calls + alternate.range_calls + alternate.root_calls &&
                   resolved.state.finalized_checkpoint == near_finality && !unused.status_calls &&
                   alternate.status_calls == 2 && alternate.block_calls && peer.block_calls == before,
               "failed Status changed selected sync or retained an unverified checkpoint");
        config.current_slot = end;
        alternate.fault.clear();
        const auto handshakes = alternate.status_calls;
        config.execute = [](const Spec &, const NewPayloadRequest &) {
            throw Invalid("execution rejected after selection");
        };
        reject("", "execution rejected after selection", near, resume_root);
        config.execute = {};
        if (!orb)
            reject("checkpoint root", "advertised finality", near, resume_root);
        ensure(alternate.status_calls == handshakes && !unused.status_calls,
               "renegotiated after execution or replay error");
        config.sync_peers.clear();
    }
    // Orb's advertised checkpoint at 128 is in the anchor's history.
    // On the Gloas capture the checkpoint at 16 must be replayed first.
    std::vector<ForkchoiceUpdate> updates;
    config.execute = [](const Spec &, const NewPayloadRequest &) {};
    config.notify = [&](const Spec &, const ForkchoiceUpdate &choice) { updates.push_back(choice); };
    reject("checkpoint root", orb ? "conflicting finalized" : "advertised finality", near, resume_root);
    ensure(updates.empty(), "conflicting checkpoint reached Engine fork choice");
    config.execute = {};
    config.notify = {};
    config.by_head = true;
    reject("empty", "ancestor unavailable", near, resume_root);
    reject("error", "peer returned error 3", near, resume_root);
    reject("truncated", "truncated", near, resume_root);
    reject("trailing", "trailing", near, resume_root);
    reject("duplicate", "wrong ancestor", near, resume_root);
    reject("head reset", "reset before EOF", near, resume_root);
    reject("terminal", "unavailable", near, resume_root);
    auto bad_state = near;
    bad_state.state[0] ^= 1;
    reject("", "target mismatch", bad_state, resume_root);
    config.max_buffered_bytes = 1;
    reject("", "buffer limit", near, resume_root);
    config.max_buffered_bytes = 64u << 20;
    if (orb) {
        config.max_gap = 2;
        reject("", "gap exceeds", near, resume_root);
        config.max_gap = 8192;
    } else {
        reject("signature", "signature", near, resume_root);
        reject("broken stream", "reset before EOF", near, resume_root);
    }
    Peer second{responder, source.step.s, genesis}, third{responder, source.step.s, genesis};
    std::vector<Root> submitted;
    config.execute = [&](const Spec &, const NewPayloadRequest &request) {
        submitted.push_back(request.execution_payload.block_hash);
    };
    config.notify = [&](const Spec &, const ForkchoiceUpdate &choice) { updates.push_back(choice); };
    config.head_peers = {std::ref(second), std::ref(third)};
    reject("digest", "fork digest", near, resume_root);
    reject("terminal", "envelope unavailable", near, resume_root);
    ensure(second.head_calls == 0 && third.head_calls == 0, "retried primary Status or envelope");
    second.fault = "bad suffix";
    third.fault = "head reset";
    // Even a provider that swallows a callback error cannot turn its
    // preceding valid block into a clean partial response.
    config.head_peers[0] = [&](rpc::Protocol method, View raw, const auto &send) {
        try {
            second(method, raw, send);
        } catch (const Invalid &) {
        }
    };
    before = peer.head_calls;
    reject("empty", "ancestor unavailable", near, resume_root);
    ensure(peer.head_calls == before + 1 && second.head_calls == 1 && third.head_calls == 1 &&
               second.heads.back().root == near.block && third.heads.back().root == near.block,
           "retried an exhausted peer or committed a failed prefix");
    second.fault.clear();
    third.fault.clear();
    config.head_peers[0] = std::ref(second);
    const auto tip = responder.block_at(near.slot).value();
    const auto parent = decode<SignedBeaconBlock>(source.step.s, tip).message.parent_root;
    config.max_buffered_bytes = tip.size();
    reject("", "ancestor unavailable", near, resume_root);
    config.max_buffered_bytes = 64u << 20;
    ensure(second.head_calls == 2 && third.head_calls == 2 && third.heads.back().root == near.block,
           "candidate exceeded byte budget or leaked a partial result");
    reject("empty", "target mismatch", bad_state, resume_root);
    if (!orb) {
        second.fault = "signature";
        reject("head empty", "signature", near, resume_root);
    }
    ensure(third.head_calls == 2, "retried a target or signed transition failure");
    ensure(submitted.empty() && updates.empty(), "invalid ancestry reached execution");
    config.output.clear();
    config.archive_dir.clear();
    // The primary supplies only the target. Discard a broken second stream
    // and request exactly the missing suffix, including across missed slots.
    peer.fault = "head prefix";
    second.fault = "head reset";
    const auto handshakes = peer.status_calls;
    auto part = sync(middle, resume_root, near);
    ensure(peer.status_calls == handshakes + 1 && peer.heads.back().root == near.block &&
               peer.heads.back().count == 5 && second.heads.back().root == parent &&
               second.heads.back().count == 4 && third.heads.back().root == parent &&
               third.heads.back().count == 4 && part.head_requests == 3 && part.head_fallbacks == 2 &&
               part.rejected_head_responses == 1 && part.blocks == (orb ? 3 : 5) &&
               part.envelopes == part.blocks && part.peak_buffered_bytes <= config.max_buffered_bytes,
           "wrong fallback ancestry or byte accounting");
    ensure(!second.status_calls && !third.status_calls && !second.root_calls && !third.root_calls &&
               !second.block_calls && !third.block_calls && !second.range_calls && !third.range_calls &&
               submitted.size() == part.envelopes &&
               std::set<Root>(submitted.begin(), submitted.end()).size() == submitted.size() &&
               updates.size() == 1 && updates.front().head == submitted[submitted.size() - 2],
           "fallback changed execution or primary peer routing");
    config.head_peers.clear();
    // Replay the same branch via independently routed envelope providers.
    // On Orb, the first root is the pending checkpoint and slot 133 is Empty.
    const auto roots = peer.payloads.back();
    ensure(roots.size() == part.envelopes && roots.back() == near.block &&
               (!orb || roots.front() == split_target.block),
           "wrong selected payloads");
    const auto expected = submitted;
    submitted.clear();
    updates.clear();
    config.envelope_peers = {std::ref(second), std::ref(third)};
    peer.fault = "payload reset";
    second.fault = "prefix";
    config.by_head = false;
    auto filled = sync(middle, resume_root, near);
    ensure(filled.envelopes == roots.size() && filled.envelope_requests == 4 &&
               filled.envelope_fallbacks == 2 && filled.rejected_envelope_responses == 2 &&
               peer.payloads.back() == roots && second.payloads.back() == roots &&
               third.payloads.back() == rpc::Roots(roots.begin() + 1, roots.end()) &&
               submitted == expected && updates.size() == 1,
           "interrupted envelope streams affected fallback or execution");
    config.by_head = true;
    config.max_buffered_bytes = filled.peak_buffered_bytes;
    const auto max_payloads = spec.max_request_payloads;
    spec.max_request_payloads = 2;
    peer.fault = "terminal";
    second.fault.clear();
    submitted.clear();
    updates.clear();
    auto groups = sync(middle, resume_root, near);
    spec.max_request_payloads = max_payloads;
    const auto batches = ceil_div(roots.size(), 2);
    ensure(groups.envelope_requests == batches * 2 && groups.envelope_fallbacks == batches &&
               !groups.rejected_envelope_responses &&
               groups.peak_buffered_bytes == config.max_buffered_bytes && submitted == expected &&
               updates.size() == 1 && third.root_calls == 1 && second.payloads.size() == batches + 1 &&
               !second.status_calls && !third.status_calls && !second.range_calls && !third.range_calls,
           "wrong per-batch envelope limit, byte accounting or provider order");
    for (usize i = 0; i < batches; ++i) {
        auto end = std::min(roots.size(), 2 * (i + 1));
        const auto batch = rpc::Roots(roots.begin() + 2 * i, roots.begin() + end);
        ensure(second.payloads[i + 1] == batch, "wrong envelope batch");
    }
    submitted.clear();
    updates.clear();
    config.output = tmp.path / "checkpoint.ssz";
    config.archive_dir = tmp.path / "rejected";
    --config.max_buffered_bytes;
    reject("terminal", "envelope unavailable", near, resume_root);
    config.max_buffered_bytes = 64u << 20;
    second.fault = "error";
    third.fault = "broken stream";
    reject("terminal", "envelope unavailable", near, resume_root);
    ensure(third.root_calls == 3 && submitted.empty() && updates.empty(),
           "retried exhausted envelope providers or submitted unchecked data");
    const auto attempts = second.root_calls;
    third.fault.clear();
    second.fault = "bad terminal";
    reject("terminal", "signature", near, resume_root);
    second.fault = "changed bid";
    reject("terminal", "disagrees with bid", near, resume_root);
    ensure(submitted.empty() && updates.empty(), "unchecked fallback envelope reached execution");
    second.fault.clear();
    config.execute = [](const Spec &, const NewPayloadRequest &) { throw Invalid("bad payload"); };
    reject("terminal", "bad payload", near, resume_root);
    config.execute = {};
    config.notify = {};
    // Reject an archive symlink at the first staged write, after
    // the complete batch was fetched. No provider gets a second attempt.
    const auto empty = tmp.path / "empty";
    fs::create_directory(empty);
    config.archive_dir = tmp.path / "archive-link";
    fs::create_directory_symlink(empty, config.archive_dir);
    reject("terminal", "expected real archive directory", near, resume_root);
    ensure(second.root_calls == attempts + 4 && third.root_calls == 3 && updates.empty(),
           "retried an invalid envelope, Engine failure or archive failure");
    config.envelope_peers.clear();
    // A clean prefix advances the search to its last slot. A reset or
    // truncated suffix must leave the entire next interval uncommitted.
    config.by_head = false;
    config.range_peers = {std::ref(second), std::ref(third)};
    config.archive_dir = tmp.path / "rejected";
    reject("digest", "fork digest", near, resume_root);
    ensure(!second.block_calls && !third.block_calls, "retried a failed primary Status");
    second.fault = "range truncated";
    third.fault = "range reset";
    reject("range reset", "range block unavailable", near, resume_root);
    second.fault = third.fault = "range empty";
    reject("range empty", "range block unavailable", near, resume_root);
    second.fault = "range orphan";
    reject("range empty", "disconnected range response", near, resume_root);
    second.fault = "signature";
    reject("range empty", "signature", near, resume_root);
    second.fault.clear();
    reject("range empty", "target mismatch", bad_state, resume_root);
    config.execute = [](const Spec &, const NewPayloadRequest &) { throw Invalid("bad payload"); };
    reject("range empty", "bad payload", near, resume_root);
    config.execute = {};
    config.archive_dir = tmp.path / "archive-link";
    reject("range empty", "expected real archive directory", near, resume_root);
    ensure(second.block_calls == 7 && third.block_calls == 2,
           "retried a block, target, storage or Engine validation failure");
    third.fault.clear();
    config.archive_dir = tmp.path / "rejected";
    config.max_buffered_bytes = responder.block_at(orb ? 133 : 16)->size();
    reject("", "range block unavailable", near, resume_root);
    config.max_buffered_bytes = 64u << 20;
    if (orb) {
        config.slots_per_request = 1;
        config.max_gap = 2;
        const auto prior = third.block_calls;
        reject("", "gap exceeds limit", near, resume_root);
        ensure(third.block_calls == prior + 2, "missed slots bypassed the gap limit");
        config.max_gap = 8192;
        config.slots_per_request = 16;
    }
    config.output.clear();
    config.archive_dir.clear();
    peer.fault = "range short";
    second.fault = "range truncated";
    auto forward = sync(middle, resume_root, near);
    const auto next_slot = orb ? 134u : 17u;
    ensure(forward.range_requests == 3 && forward.range_fallbacks == 2 &&
               forward.rejected_range_responses == 1 && forward.blocks == part.blocks &&
               forward.envelopes == part.envelopes && second.windows.back().start_slot == next_slot &&
               third.windows.back().start_slot == next_slot &&
               third.windows.back().count == near.slot - next_slot + 1 &&
               second.windows.back().count == third.windows.back().count &&
               forward.state.finalized_checkpoint == near_finality,
           "range providers lost the missing suffix");
    second.fault.clear();
    if (orb) {
        // Only the extra provider can serve slot 133. Once the primary's
        // advertised history begins, restore primary-first routing.
        peer.fault = "pruned parent";
        auto early = sync(middle, resume_root, near);
        ensure(early.range_requests == 2 && early.range_fallbacks == 1 &&
                   second.windows.back().start_slot == 131 && second.windows.back().count == 3 &&
                   peer.windows.back().start_slot == 134 && peer.windows.back().count == 2,
               "primary history hid an available block");
    }
    peer.fault = "terminal";
    config.envelope_peers = {std::ref(second)};
    auto mixed = sync(middle, resume_root, near);
    ensure(mixed.range_requests == 1 && !mixed.range_fallbacks && mixed.envelope_fallbacks == 1 &&
               !second.status_calls && !third.status_calls,
           "range routing changed primary status or envelope fallback");
    config.range_peers.clear();
    config.envelope_peers.clear();
    config.by_head = true;
    if (!orb) {
        // Status uses Gloas at slot 39, while the entire prefix through 15,
        // including the independent target root check, still uses Fulu.
        peer.fault.clear();
        for (bool reverse : {false, true}) {
            config.by_head = reverse;
            auto part = sync(initial, anchor, split_target);
            ensure(part.blocks == split && !part.envelopes &&
                       encode(spec.at(Fork::Fulu), part.state) == middle,
                   "wrong pre-Gloas prefix");
        }
    }
    config.execute = [&](const Spec &, const NewPayloadRequest &request) {
        previous = last;
        last = request.execution_payload.block_hash;
    };
    config.notify = [&](const Spec &, const ForkchoiceUpdate &choice) { updates.push_back(choice); };
    SignerPoints signers;
    config.signers = &signers;
    for (auto fault : {"", "prefix", "last first", "beyond target"}) {
        peer.fault = fault;
        config.current_slot = end + (peer.fault == "beyond target" ? spec.slots_per_epoch : 0);
        const auto handshakes = peer.status_calls;
        const auto count = updates.size();
        auto part = sync(middle, resume_root, near);
        // Izar uses PQ attesters and must leave the BLS point cache empty.
        ensure(orb ? signers.size() == 0 : signers.size() > 0, "unexpected retained signer points");
        ensure(peer.status_calls == handshakes + 1 && part.state.finalized_checkpoint == near_finality &&
                   part.blocks == (orb ? 3 : 5) && part.envelopes == (orb ? 3 : 5) &&
                   peer.missing.empty(),
               "by-head resumed sync disagrees");
        ensure(updates.size() == count + 1 && updates.back().head == previous &&
                   updates.back().head != last && updates.back().safe == updates.front().safe &&
                   updates.back().finalized == updates.front().finalized,
               "advertised checkpoint changed execution labels");
    }
    config.signers = nullptr;
    config.execute = {};
    config.notify = {};
    config.current_slot = end;
    config.by_head = false;
    config.output = tmp.path / "checkpoint.ssz";
    config.archive_dir = tmp.path / "rejected";
    if (orb) {
        config.max_gap = 2;
        reject("", "gap exceeds", near, resume_root);
        reject("retained", "gap exceeds", near, resume_root);
        config.max_gap = 8192;
        config.slots_per_request = 1;
        reject("pruned parent", "disconnected", near, resume_root);
        peer.fault = "retained";
        config.archive_dir.clear();
        auto resumed = sync(middle, resume_root, near);
        ensure(resumed.blocks == 3 && resumed.envelopes == 3 && resumed.state.slot == 135 &&
                   resumed.state.finalized_checkpoint == near_finality &&
                   hex(sha256(read_file(config.output))) ==
                       "0x63067c503877ad92c05531c8f46e5c461905b2a11a69f61cee5f5f2e851c07e0",
               "missed slots or skipped bid handled incorrectly");
        return;
    }
    auto wrong = near;
    wrong.block[0] ^= 1;
    reject("", "target mismatch", wrong, resume_root);
    wrong = near;
    wrong.state[0] ^= 1;
    reject("", "target mismatch", wrong, resume_root);
    reject("", "trusted state", near, {});
    reject("error", "peer returned error 3", near, resume_root);
    reject("empty", "target mismatch", near, resume_root);
    reject("parent", "disconnected", near, resume_root);
    reject("truncated", "truncated", near, resume_root);
    reject("trailing", "trailing", near, resume_root);
    reject("context", "digest", near, resume_root);
    reject("duplicate", "ancestry", near, resume_root);
    reject("signature", "signature", near, resume_root);
    reject("association", "unexpected envelope", near, resume_root);
    reject("payload", "signature", near, resume_root);
    reject("terminal", "unavailable", near, resume_root);
    reject("missing", "unavailable", near, resume_root);
    config.max_buffered_bytes = 1;
    reject("", "buffer limit", near, resume_root);
    config.max_buffered_bytes = 64u << 20;
    config.slots_per_request = 0;
    reject("", "sync bounds", near, resume_root);
    config.slots_per_request = 2;
    reject("broken stream", "reset before EOF", near, resume_root);
    reject("bad terminal", "signature", near, resume_root);
    config.execute = [](const Spec &, const NewPayloadRequest &) { throw Invalid("bad payload"); };
    reject("", "bad payload", near, resume_root);
    config.execute = [](const Spec &, const NewPayloadRequest &) {};
    config.notify = [](const Spec &, const ForkchoiceUpdate &) { throw Invalid("bad fork choice"); };
    reject("", "bad fork choice", near, resume_root);
    config.execute = {};
    config.notify = {};
    config.archive_dir.clear();
    for (auto fault : {"prefix", "fallback"}) {
        peer.fault = fault;
        auto resumed = sync(middle, resume_root, near);
        ensure(resumed.state.slot == near.slot && resumed.envelopes == 5 &&
                   resumed.state.finalized_checkpoint == near_finality,
               "short response recovery failed");
    }
    std::cout << "Rejected bad targets, streams, transitions and Engine results without publication\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        set_threads(3);
        if (argc == 4 && std::string_view(argv[1]) == "--fulu-handoff") {
            check_skipped_standby(argv[2], argv[3]);
            return 0;
        }
        ensure(argc == 2 || argc == 3, "range-sync-test DEVNET [ORB_CACHE] | --fulu-handoff VECTORS SETUP");
        check_custody_selection();
        exercise(argv[1], false);
        if (argc == 3)
            exercise(argv[2], true);
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
