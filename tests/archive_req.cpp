// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_req.hpp"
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
    auto open = [&] {
        Spec fork = spec;
        auto start = load_state(fork, initial);
        return ArchiveResponder(fork, std::move(start), anchor, head, ranges);
    };
    auto reader = open();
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
    query({BlocksByRange, wire::BlocksByRange{14, 6, 1}}, {14, 15, 16, 17, 18, 19});
    query({BlocksByRoot, rpc::Roots{head, {}, ids.at(3), head}}, {39, 3});
    query({PayloadsByRange, rpc::Range{14, 6}}, {16, 17, 18, 19});
    query({PayloadsByRange, rpc::Range{38, 2}}, {38});
    query({PayloadsByRoot, rpc::Roots{head, ids.at(2), {}, ids.at(17), head}}, {39, 17});
    query({BlocksByRange, wire::BlocksByRange{UINT64_MAX, 1, 1}}, {});
    query({BlocksByRoot, rpc::Roots{}}, {});
    auto never = [](View) { throw std::runtime_error("emitted invalid data"); };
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
