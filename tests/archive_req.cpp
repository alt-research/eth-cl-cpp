// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_req.hpp"
#include "cl/backfill_sync.hpp"
#include "cl/node.hpp"
#include "cl/light.hpp"
#include <fstream>
#include <iostream>
#include <unistd.h>
#include <cstdlib>

using namespace cl;
using enum rpc::Protocol;
namespace {
struct Temporary {
    fs::path path;
    Temporary() {
        auto name = (fs::temp_directory_path() / "archive-req.XXXXXX").string();
        ensure(mkdtemp(name.data()), "cannot create test directory");
        path = name;
    }
    ~Temporary() {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};
void overwrite(const fs::path &file, View bytes) {
    std::ofstream out(file, std::ios::binary);
    ensure(bool(out.write(reinterpret_cast<const char *>(bytes.data()), bytes.size())), "write fixture");
}
void rejects(auto test) {
    try {
        test();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted invalid archive or message");
}
using Slots = std::vector<u64>;
void check_backfill(const Spec &spec, const BeaconState &state, const ArchiveResponder &reader,
                    const std::map<u64, Root> &ids, bool orb) {
    const auto registry = hash_tree_root(spec, state);
    const auto &head = ids.at(state.slot);
    const auto &genesis = state.genesis_validators_root;
    ensure(hex(registry) == (orb ? "0x0e228d696fbbc538f40e902714ed64af0ebbc6e9f708e468dd5a785db8cd23f8"
                                 : "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"),
           "wrong backfill registry");
    // Record real responder frames. A test can change the order or cut a
    // stream short without changing the expected request on that stream.
    struct Stream {
        rpc::Request query;
        std::vector<Buffer> frames{};
        bool reset = false;
    };
    auto capture = [&](rpc::Request q) {
        Stream reply{q};
        reader.respond(q.method, q.write(spec),
                       [&](View bytes) { reply.frames.emplace_back(bytes.begin(), bytes.end()); });
        ensure(reply.frames.size() == q.limit(spec), "missing backfill fixture frames");
        return reply;
    };
    auto blocks = [&](u64 slot, u64 count) {
        return capture({BlocksByHead, rpc::Head{ids.at(slot), count}});
    };
    auto payloads = [&](const Slots &slots) {
        rpc::Roots roots;
        for (auto slot : slots)
            roots.push_back(ids.at(slot));
        return capture({PayloadsByRoot, roots});
    };
    // A zero oldest slot denotes a required rejection. Protocol mistakes by
    // the requester must fail the test even when a rejection is expected.
    auto check = [&](u64 child, u64 parents, std::initializer_list<const Stream *> plan, u64 oldest = 0,
                     u64 skipped = 0) {
        auto next = plan.begin();
        RangeExchange peer = [&](rpc::Protocol method, View bytes, const auto &send) {
            if (next == plan.end())
                throw std::runtime_error("unexpected extra backfill request");
            const auto &reply = **next++;
            if (method != reply.query.method || !std::ranges::equal(bytes, reply.query.write(spec)))
                throw std::runtime_error("wrong backfill ancestry or selected payload roots");
            for (const auto &frame : reply.frames)
                send(frame);
            if (reply.reset)
                throw Invalid("backfill stream reset before EOF");
        };
        auto run = [&] { return sync_backfill(spec, state, registry, ids.at(child), parents, peer); };
        if (!oldest)
            rejects(run);
        else {
            auto result = run();
            ensure(result.verified == parents - skipped && result.unavailable == 0 &&
                       result.skipped == skipped && result.requests == plan.size() &&
                       result.oldest_slot == oldest && result.oldest_root == ids.at(oldest),
                   "wrong historical backfill result");
        }
        ensure(next == plan.end(), "backfill stopped before expected stream");
    };
    if (!orb) {
        auto ancestry = blocks(39, 24);
        Slots selected;
        for (u64 slot = 38; slot >= 16; --slot)
            selected.push_back(slot);
        auto envelopes = payloads(selected);
        check(39, 23, {&ancestry, &envelopes}, 16);
        return;
    }

    const auto ancestry = blocks(135, 4), selected = payloads({134, 130});
    check(135, 3, {&ancestry, &selected}, 130, 1);
    auto only_skip = blocks(134, 2);
    check(134, 1, {&only_skip}, 133, 1);
    auto reordered = selected;
    std::ranges::reverse(reordered.frames);
    check(135, 3, {&ancestry, &reordered}, 130, 1);

    // Resume from the first unseen ancestor, then serve 130 before 134.
    // Neither a resolved root nor the skipped bid at 133 may be requested.
    auto prefix = ancestry, tail = blocks(133, 2);
    prefix.frames.resize(2);
    auto subset = reordered, remaining = payloads({134});
    subset.frames.resize(1);
    check(135, 3, {&prefix, &tail, &subset, &remaining}, 130, 1);
    tail.frames.clear();
    check(135, 3, {&prefix, &tail});
    remaining.frames.clear();
    check(135, 3, {&ancestry, &subset, &remaining});

    for (bool payload : {false, true}) {
        auto fail = [&](auto change) {
            auto reply = payload ? selected : ancestry;
            change(reply);
            if (payload)
                check(135, 3, {&ancestry, &reply});
            else
                check(135, 3, {&reply});
        };
        fail([](Stream &s) { s.frames.clear(); });
        fail([](Stream &s) { s.frames.back().pop_back(); });
        fail([](Stream &s) { s.frames.back().push_back(0); });
        fail([](Stream &s) { s.frames.back()[1] ^= 1; });
        fail([](Stream &s) { s.frames[1] = s.frames.front(); });
        fail([](Stream &s) { s.reset = true; });
        fail([&](Stream &s) {
            rpc::Response out(spec, genesis, s.query);
            s.frames = {out.write(rpc::Error{3, {}})};
        });
    }
    auto wrong = ancestry;
    std::swap(wrong.frames[0], wrong.frames[1]);
    check(135, 3, {&wrong});
    wrong = selected;
    wrong.frames.back() = payloads({135}).frames.front();
    check(135, 3, {&ancestry, &wrong});
    // A validly framed response with a matching root still needs its signature.
    auto bad = decode<SignedExecutionPayloadEnvelope>(spec, reader.envelope_at(130).value());
    bad.pq_signature.back() ^= 1;
    wrong.frames.back() = rpc::Response(spec, genesis, selected.query).write(bad);
    check(135, 3, {&ancestry, &wrong});

    check(135, 0, {});
    check(135, 128, {});
    check(135, UINT64_MAX, {});
    // 127 parents are allowed. There are too few blocks in this fixture,
    // so terminate the valid 128-block request with an empty response.
    Stream maximum{{BlocksByHead, rpc::Head{head, 128}}};
    check(135, 127, {&maximum});
    RangeExchange never = [](rpc::Protocol, View, const auto &) {
        throw std::runtime_error("invalid backfill inputs reached the peer");
    };
    rejects([&] { (void)sync_backfill(spec, state, head, head, 3, never); });
    rejects([&] { (void)sync_backfill(spec, state, registry, {}, 3, never); });
    auto unchecked = spec;
    unchecked.checks_signatures = false;
    rejects([&] { (void)sync_backfill(unchecked, state, registry, head, 3, never); });
    // Both SSZ roots match their objects, but the authenticated registry
    // no longer records this retained child. Even a skip-only walk must fail.
    auto changed = state;
    changed.block_roots.set(134, ids.at(133));
    const auto changed_root = hash_tree_root(spec, changed);
    ensure(changed_root != registry, "failed to alter retained history");
    RangeExchange peer = [&](rpc::Protocol method, View bytes, const auto &send) {
        reader.respond(method, bytes, send);
    };
    rejects([&] { (void)sync_backfill(spec, changed, changed_root, ids.at(134), 1, peer); });
}

void exercise(const fs::path &data, bool orb) {
    Temporary tmp;
    auto spec = read_network(text(data / (orb ? "cl/config.yaml" : "config.yaml")));
    auto initial = read_file(data / (orb ? "cl/genesis.ssz" : "states/start.ssz"));
    auto state = load_state(spec, initial);
    auto genesis = state.genesis_validators_root;
    auto block = [&](u64 slot) {
        auto num = std::to_string(slot);
        if (!orb)
            num = std::string(8 - num.size(), '0') + num;
        return data / "blocks" / (num + ".ssz");
    };
    auto envelope = [&](u64 slot) { return data / "envelopes" / (std::to_string(slot) + ".ssz"); };
    std::map<u64, Root> ids;
    Root anchor, head, middle;
    Buffer checkpoint;
    Options opts;
    opts.quiet = true;
    opts.archive_dir = tmp.path;
    opts.source = "offline";
    const u64 split = orb ? 134 : 17, end = orb ? 135 : 39;
    for (u64 target : {split, end}) {
        Chain chain(spec, state, opts);
        if (!state.slot)
            anchor = chain.root;
        chain.fetch = [&](u64 slot, const Root &) {
            if (orb && slot == target && slot == 134)
                return Buffer{};
            return read_file(envelope(slot));
        };
        for (u64 slot = state.slot + 1; slot <= target; ++slot) {
            if (orb && !fs::exists(block(slot)))
                continue;
            chain.apply(read_file(block(slot)), slot);
            ids[slot] = chain.head;
        }
        chain.finish();
        chain.persist();
        spec = chain.step.s;
        head = chain.head;
        if (target == split) {
            checkpoint = encode(spec, state);
            middle = chain.root;
        }
    }
    std::vector<fs::path> ranges;
    for (auto &entry : fs::directory_iterator(tmp.path / "ranges"))
        ranges.push_back(entry.path());
    std::ranges::sort(ranges);
    ensure(ranges.size() == 2, "expected two ranges");
    auto open = [&](std::optional<u64> clock = {}) {
        Spec fork = spec;
        auto start = load_state(fork, initial);
        return ArchiveResponder(fork, std::move(start), anchor, head, ranges, {}, clock);
    };
    // Exercise missed slots and recovered envelopes with a later clock.
    auto reader = orb ? open(192) : open();
    check_backfill(spec, state, reader, ids, orb);
    // A later anchor does not cover earlier slots, even if its child and
    // the recovered anchor envelope can both be served.
    Spec late = spec;
    auto saved_state = load_state(late, checkpoint);
    ArchiveResponder partial(late, std::move(saved_state), middle, head, std::span(ranges).last(1));
    rpc::Request missing{BlocksByRange, wire::BlocksByRange{split - 1, 2, 1}};
    rpc::Response client(spec, genesis, missing);
    bool unavailable = false;
    partial.respond(missing.method, missing.write(spec), [&](View bytes) {
        auto error = std::get<rpc::Error>(client.read(bytes));
        unavailable = error.code == 3 && bytes.empty();
    });
    client.finish();
    ensure(unavailable, "missing history was reported as a skipped slot");
    auto query = [&](rpc::Request q, const Slots &expected, const ArchiveResponder *branch = nullptr) {
        rpc::Response remote(spec, genesis, q);
        Slots received;
        auto wire = q.write(spec);
        (branch ? *branch : reader).respond(q.method, wire, [&](View chunk) {
            auto result = remote.read(chunk);
            ensure(chunk.empty(), "trailing bytes in response");
            auto check = [&](u64 slot, const auto &value, const fs::path &file) {
                auto fork = spec.at(spec.fork_at(slot / spec.slots_per_epoch));
                ensure(encode(fork, value) == read_file(file), "response differs from captured SSZ");
                received.push_back(slot);
            };
            if (auto b = std::get_if<SignedBeaconBlock>(&result)) {
                auto slot = b->message.slot;
                check(slot, *b, block(slot));
            } else {
                auto &e = std::get<SignedExecutionPayloadEnvelope>(result);
                auto slot = e.message.payload.slot_number;
                check(slot, e, envelope(slot));
            }
        });
        remote.finish();
        ensure(received == expected, "wrong response slots");
    };

    query({BlocksByHead, rpc::Head{head, 1}}, {end});
    query({BlocksByHead, rpc::Head{{}, 3}}, {});
    query({BlocksByHead, rpc::Head{ids.at(2), spec.max_request_blocks_deneb}}, {2, 1});
    query({BlocksByHead, rpc::Head{ids.at(split), 3}}, {}, &partial);
    query({BlocksByHead, rpc::Head{ids.at(split + 1), 3}}, {split + 1}, &partial);
    if (orb) {
        query({BlocksByHead, rpc::Head{head, 5}}, {135, 134, 133, 130, 129});
        query({BlocksByRange, wire::BlocksByRange{130, 6, 1}}, {130, 133, 134, 135});
        query({PayloadsByRange, rpc::Range{130, 6}}, {130, 134});
        query({PayloadsByRoot, rpc::Roots{head, ids.at(133), ids.at(134)}}, {135, 134});
        query({BlocksByRange, wire::BlocksByRange{131, 2, 1}}, {});
        std::cout
            << "Orb responder passed head ancestry, missed slots, skipped bid and recovered anchor\n";
        return;
    }
    auto never = [](View) { throw std::runtime_error("emitted invalid data"); };
    {
        // Replay a Fulu-only branch, then serve it under the Gloas clock.
        auto fork = spec;
        auto prefix = load_state(fork, initial);
        Options options;
        options.quiet = true;
        options.archive_dir = tmp.path / "fulu";
        Chain chain(fork, prefix, options);
        for (u64 slot = 1; slot <= 15; ++slot)
            chain.apply(read_file(block(slot)), slot);
        chain.finish();
        chain.persist();
        ensure(chain.step.s.fork == Fork::Fulu && chain.head == ids.at(15), "wrong Fulu archive");
        std::array<fs::path, 1> paths{fs::directory_iterator(options.archive_dir / "ranges")->path()};
        auto serve = [&](u64 clock) {
            auto start = load_state(fork, initial);
            return ArchiveResponder(fork, std::move(start), anchor, chain.head, paths, {}, clock);
        };
        rejects([&] { serve(14); });
        auto branch = serve(end);
        ensure(branch.network_spec().fork == Fork::Gloas, "wrong archive negotiation fork");
        query({BlocksByRange, wire::BlocksByRange{14, 4, 1}}, {14, 15}, &branch);
        const Bytes<4> gloas{0x63, 0x7c, 0x25, 0xd2}, fulu{0xb1, 0x1e, 0x37, 0xf7};
        const auto &cp = state.finalized_checkpoint;
        wire::Status remote{gloas, cp.root, cp.epoch, head, end, 1};
        rpc::Request q{StatusV2, remote};
        rpc::Response response(spec, genesis, q);
        branch.respond(StatusV2, q.write(spec), [&](View chunk) {
            auto info = std::get<wire::Status>(response.read(chunk));
            ensure(chunk.empty() && info.fork_digest == gloas && info.head_slot == 15 &&
                       info.head_root == chain.head && info.earliest_available_slot == 1 &&
                       info.finalized_epoch == prefix.finalized_checkpoint.epoch &&
                       info.finalized_root == prefix.finalized_checkpoint.root,
                   "negotiation clock changed the archived commitments");
        });
        response.finish();
        auto reject = [&] {
            auto bytes = rpc::Request{StatusV2, remote}.write(spec);
            rejects([&] { branch.respond(StatusV2, bytes, never); });
        };
        remote.fork_digest = fulu;
        reject();
        remote.fork_digest = gloas;
        remote.head_slot = end + 1;
        reject();
    }
    query({BlocksByHead, rpc::Head{ids.at(18), 5}}, {18, 17, 16, 15, 14});
    // Force the Gloas retention boundary to epoch 2 for this short archive.
    // The selected tip is in epoch 4 and the request starts in epoch 2.
    auto short_window = spec;
    short_window.min_validator_withdrawability_delay = 1;
    short_window.churn_limit_quotient_gloas = 3;
    short_window.consolidation_churn_limit_quotient = 6;
    auto start = load_state(short_window, initial);
    ArchiveResponder recent(short_window, std::move(start), anchor, head, ranges);
    query({BlocksByHead, rpc::Head{ids.at(18), 5}}, {18, 17, 16}, &recent);
    query({BlocksByHead, rpc::Head{ids.at(15), 1}}, {}, &recent);
    // At slot 40 the same verified tip is one epoch older. Only the
    // descending walk's history window moves, not the archive contents.
    auto original = load_state(short_window, initial);
    ArchiveResponder later(short_window, std::move(original), anchor, head, ranges, {}, end + 1);
    query({BlocksByHead, rpc::Head{ids.at(25), 5}}, {25, 24}, &later);
    query({BlocksByHead, rpc::Head{ids.at(23), 1}}, {}, &later);
    query({BlocksByRoot, rpc::Roots{ids.at(23)}}, {23}, &later);
    query({BlocksByRange, wire::BlocksByRange{14, 6, 1}}, {14, 15, 16, 17, 18, 19});
    query({BlocksByRoot, rpc::Roots{head, {}, ids.at(3), head}}, {39, 3});
    query({PayloadsByRange, rpc::Range{14, 6}}, {16, 17, 18, 19});
    query({PayloadsByRange, rpc::Range{38, 2}}, {38});
    query({PayloadsByRoot, rpc::Roots{head, ids.at(2), {}, ids.at(17), head}}, {39, 17});
    query({BlocksByRange, wire::BlocksByRange{UINT64_MAX, 1, 1}}, {});
    query({BlocksByRoot, rpc::Roots{}}, {});
    for (auto method : {StatusV1, StatusV2}) {
        const auto epoch = end / spec.slots_per_epoch;
        wire::Status status{fork_digest(spec, epoch, genesis), {}, 0, ids.at(1), 1, {}};
        if (method == StatusV2)
            status.earliest_available_slot = 1;
        rpc::Request q{method, status};
        rpc::Response response(spec, genesis, q);
        reader.respond(method, q.write(spec), [&](View chunk) {
            auto info = std::get<wire::Status>(response.read(chunk));
            ensure(chunk.empty() && info.head_root == head && info.head_slot == end &&
                       info.fork_digest == status.fork_digest &&
                       info.finalized_epoch == state.finalized_checkpoint.epoch &&
                       info.finalized_root == state.finalized_checkpoint.root &&
                       info.earliest_available_slot == status.earliest_available_slot,
                   "incorrect peer status");
        });
        response.finish();
        auto reject_peer = [&] {
            auto bytes = rpc::Request{method, status}.write(spec);
            rejects([&] { reader.respond(method, bytes, never); });
        };
        status.fork_digest[0] ^= 1;
        reject_peer();
        status.fork_digest[0] ^= 1;
        status.finalized_root[0] ^= 1;
        reject_peer();
        status.finalized_root[0] ^= 1;
        status.head_slot = end + 1;
        reject_peer();
    }
    rejects([&] { reader.respond(BlocksByRoot, Buffer{1, 2}, never); });
    for (auto count : {u64(0), spec.max_request_blocks_deneb + 1}) {
        Buffer raw;
        append(raw, head);
        append(raw, little(count));
        rejects([&] { reader.respond(BlocksByHead, wire::message(raw, 64), never); });
    }
    auto trailing = rpc::Request{BlocksByHead, rpc::Head{head, 1}}.write(spec);
    trailing.push_back(0);
    rejects([&] { reader.respond(BlocksByHead, trailing, never); });
    rejects([&] { reader.respond(Ping, {}, never); });
    auto range = wire::BlocksByRange{UINT64_MAX, 1, 1}.encode();
    range[8] = 2;
    rejects([&] { reader.respond(BlocksByRange, wire::message(range, 64), never); });
    std::swap(ranges[0], ranges[1]);
    rejects([&] { open(); });
    std::swap(ranges[0], ranges[1]);
    anchor[0] ^= 1;
    rejects([&] { open(); });
    anchor[0] ^= 1;
    head[0] ^= 1;
    rejects([&] { open(); });
    head[0] ^= 1;

    auto corrupt = [](const fs::path &path) {
        auto bytes = read_file(path);
        bytes[4] ^= 1;
        overwrite(path, bytes);
    };
    auto env = ranges[0] / "envelopes/16.ssz";
    corrupt(env);
    rpc::Request bad_payload{PayloadsByRoot, rpc::Roots{ids.at(16)}};
    rejects([&] { reader.respond(bad_payload.method, bad_payload.write(spec), never); });
    rejects([&] { open(); });
    corrupt(env);
    auto file = ranges[0] / "blocks/00000000000000000001.ssz";
    corrupt(file);
    rpc::Request bad_block{BlocksByRoot, rpc::Roots{ids.at(1)}};
    rejects([&] { reader.respond(bad_block.method, bad_block.write(spec), never); });
    rpc::Request bad_head{BlocksByHead, rpc::Head{ids.at(1), 1}};
    rejects([&] { reader.respond(bad_head.method, bad_head.write(spec), never); });
    rejects([&] { open(); });
    corrupt(file);
    auto manifest = ranges[0] / "manifest.tsv";
    auto saved = read_file(manifest);
    overwrite(manifest, Buffer(513, 'X'));
    rejects([&] { open(); });
    overwrite(manifest, saved);
    fs::remove(file);
    fs::create_symlink(fs::absolute(block(1)), file);
    rejects([&] { open(); });
    std::cout
        << "Gloas responder passed range, root, head, retention, fork boundary and rejection checks\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        ensure(argc == 2 || argc == 3, "archive-req-test DEVNET [ORB_CACHE]");
        set_threads(3);
        exercise(argv[1], false);
        if (argc == 3)
            exercise(argv[2], true);
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
