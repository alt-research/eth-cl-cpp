// SPDX-License-Identifier: GPL-3.0-only
// In-memory Req/Resp decode and SSZ recovery on the signed Orb prefix.
// Excludes transport, execution, signature verification and state transitions.
#include "cl/io.hpp"
#include "cl/reqresp.hpp"
#include <charconv>
#include <chrono>
#include <iomanip>
#include <iostream>

using namespace cl;
namespace {
using enum rpc::Protocol;
struct Item {
    u64 slot;
    Buffer original, packet;
};
struct Batch {
    rpc::Request request;
    std::vector<Item> items;
};
struct Fixture {
    Spec spec;
    Root genesis;
    std::vector<Batch> batches;
    usize ssz_bytes = 0, response_bytes = 0;
    std::string digest;
};

Fixture prepare(const fs::path &cache) {
    Fixture f;
    const auto config = read_file(cache / "cl/config.yaml");
    const auto state = read_file(cache / "cl/genesis.ssz");
    ensure(hex(sha256(config)) == "0xa96e822be5a771d7141a6998a7c622cfdfeb6574c208f5d94a343c99f2c10641" &&
               hex(sha256(state)) ==
                   "0x40bec00c22f7df5c2276b15beace254bc6b29c0b2367ddeeb410a8760d555d39",
           "unexpected Orb config or genesis");
    f.spec = read_network(std::string(config.begin(), config.end()));
    f.spec.fork = f.spec.fork_at(0);
    ensure(f.spec.fork == Fork::Izar, "expected Izar at genesis");
    f.genesis = chunk(View(state).subspan(8, 32)); // genesis_validators_root

    std::array<Root, 193> roots{};
    Root parent{};
    Buffer digests;
    constexpr u64 window = 16;
    for (bool payload : {false, true}) {
        usize count = 0;
        for (u64 first = 1; first <= 192; first += window) {
            Batch batch{{BlocksByRange, wire::BlocksByRange{first, window, 1}}, {}};
            rpc::Roots requested;
            for (u64 slot = first; slot < first + window; ++slot) {
                const auto file =
                    cache / (payload ? "envelopes" : "blocks") / (std::to_string(slot) + ".ssz");
                if (payload) {
                    if (roots[slot] == Root{} || slot == 133) // missed slots and the skipped bid
                        continue;
                    requested.push_back(roots[slot]);
                } else if (!fs::exists(file))
                    continue;
                batch.items.push_back({slot, read_file(file), {}});
            }
            if (payload)
                batch.request = {PayloadsByRoot, std::move(requested)};
            const auto request = batch.request.write(f.spec);
            rpc::Response writer(f.spec, f.genesis,
                                 rpc::Request::read(f.spec, batch.request.method, request));
            for (auto &item : batch.items) {
                if (payload) {
                    auto envelope = decode<SignedExecutionPayloadEnvelope>(f.spec, item.original);
                    ensure(envelope.message.payload.slot_number == item.slot &&
                               envelope.message.beacon_block_root == roots[item.slot],
                           "unexpected Orb envelope");
                    item.packet = writer.write(std::move(envelope));
                } else {
                    auto block = decode<SignedBeaconBlock>(f.spec, item.original);
                    ensure(block.message.slot == item.slot &&
                               (!count || block.message.parent_root == parent),
                           "unexpected Orb block ancestry");
                    parent = roots[item.slot] = hash_tree_root(f.spec, block.message);
                    item.packet = writer.write(std::move(block));
                }
                // Match wire_bench.cpp's ordered message fingerprint by
                // omitting the success byte and four-byte response context.
                ensure(item.packet.size() > 5 && !item.packet[0], "bad response prefix");
                append(digests, sha256(View(item.packet).subspan(5)));
                f.ssz_bytes += item.original.size();
                f.response_bytes += item.packet.size();
                ++count;
            }
            writer.finish();
            f.batches.push_back(std::move(batch));
        }
        ensure(count == (payload ? 176u : 177u), "incomplete Orb capture");
    }
    ensure(hex(roots.back()) == "0x654a056134943ff08e0db93963264821bba8a360a024a047e9c9683e29856fc8",
           "wrong Orb terminal block root");
    f.digest = hex(sha256(digests));
    ensure(f.digest == "0x435fbae8463c422eb4945fe17030b932aa83d9a8518f925e6399f7f887b202ce",
           "wrong Orb wire fingerprint");
    return f;
}

struct Timing {
    double blocks = 0, envelopes = 0;
    double total() const { return blocks + envelopes; }
};

Timing measure(const Fixture &f, bool retain, bool warmup) {
    using Clock = std::chrono::steady_clock;
    Timing time;
    for (const auto &batch : f.batches) {
        rpc::Response reader(f.spec, f.genesis, batch.request);
        const bool payload = batch.request.method == PayloadsByRoot;
        std::vector<Buffer> output(batch.items.size());
        const auto start = Clock::now();
        for (usize i = 0; i < batch.items.size(); ++i) {
            const auto &item = batch.items[i];
            View packet = item.packet;
            auto &bytes = output[i];
            auto result = retain ? reader.read(packet, {.ssz = &bytes}) : reader.read(packet);
            ensure(packet.empty(), "response frame not consumed");
            auto consume = [&](const auto &value, u64 slot) {
                ensure(slot == item.slot, "wrong decoded response slot");
                if (!retain)
                    bytes = encode(f.spec, value);
                else if (warmup)
                    ensure(encode(f.spec, value) == item.original, "retained response object changed");
            };
            if (payload) {
                const auto &envelope = std::get<SignedExecutionPayloadEnvelope>(result);
                consume(envelope, envelope.message.payload.slot_number);
            } else {
                const auto &block = std::get<SignedBeaconBlock>(result);
                consume(block, block.message.slot);
            }
        }
        reader.finish();
        const auto elapsed = std::chrono::duration<double>(Clock::now() - start).count();
        (payload ? time.envelopes : time.blocks) += elapsed;
        // Compare every emitted byte in both modes, outside the timer. Keep
        // only one batch of recovered buffers live, as in a range requester.
        for (usize i = 0; i < output.size(); ++i)
            ensure(output[i] == batch.items[i].original, "recovered SSZ differs from fixture");
    }
    return time;
}

double median(std::vector<double> samples) {
    std::ranges::sort(samples);
    return (samples[(samples.size() - 1) / 2] + samples[samples.size() / 2]) / 2;
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 2 || argc == 3, "usage: reqresp-bench CACHE [RUNS]");
        unsigned runs = 7;
        if (argc == 3) {
            const std::string_view arg = argv[2];
            auto end = arg.data() + arg.size();
            auto parsed = std::from_chars(arg.data(), end, runs);
            ensure(parsed.ec == std::errc{} && parsed.ptr == end && runs > 0 && runs <= 1000,
                   "expected 1..1000 pairs");
        }
        const auto fixture = prepare(argv[1]);
        std::cout << std::setprecision(10)
                  << R"({"type":"fixture","blocks":177,"envelopes":176,"warmup_pairs":1,"runs":)" << runs
                  << R"(,"ssz_bytes":)" << fixture.ssz_bytes << R"(,"response_bytes":)"
                  << fixture.response_bytes << R"(,"digest":")" << fixture.digest << R"("})"
                  << std::endl;
        std::vector<double> before, after;
        for (unsigned pair = 0; pair <= runs; ++pair) {
            const bool retained_first = pair % 2 == 0;
            Timing reencode, retained;
            for (bool retain : {retained_first, !retained_first})
                (retain ? retained : reencode) = measure(fixture, retain, !pair);
            if (!pair)
                continue;
            before.push_back(reencode.total());
            after.push_back(retained.total());
            std::cout << R"({"type":"pair","pair":)" << pair << R"(,"first":")"
                      << (retained_first ? "retained" : "reencode") << R"(","reencode_seconds":)"
                      << reencode.total() << R"(,"retained_seconds":)" << retained.total()
                      << R"(,"reencode_blocks":)" << reencode.blocks << R"(,"retained_blocks":)"
                      << retained.blocks << R"(,"reencode_envelopes":)" << reencode.envelopes
                      << R"(,"retained_envelopes":)" << retained.envelopes << R"(,"speedup":)"
                      << reencode.total() / retained.total() << R"(,"digest":")" << fixture.digest
                      << R"("})" << std::endl;
        }
        const double old_time = median(before), new_time = median(after);
        std::cout << R"({"type":"median","reencode_seconds":)" << old_time << R"(,"retained_seconds":)"
                  << new_time << R"(,"speedup":)" << old_time / new_time << "}\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
