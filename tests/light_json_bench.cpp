// SPDX-License-Identifier: GPL-3.0-only
// In-memory JSON decode of the pinned Ethrex Sepolia capture. The timer
// excludes fixture reads, SSZ checks, networking and signature validation.
#include "cl/io.hpp"
#include "cl/light_json.hpp"
#include <charconv>
#include <chrono>
#include <iostream>

using namespace cl;
namespace {
std::string load(const fs::path &file, std::string_view digest) {
    const auto raw = read_file(file);
    ensure(hex(sha256(raw)) == digest, "unexpected Ethrex JSON fixture");
    return {raw.begin(), raw.end()};
}
using Updates = std::vector<std::pair<Fork, LightClientUpdate>>;

// Recreate the wire objects, removing only the default fields added by
// partial-update expansion. The independent reference is SHA-256 over the
// five concatenated bodies from tests/ethrex_http.py binary_reply(wrapper).
std::string check(const Spec &s, const std::pair<Fork, LightClientBootstrap> &boot,
                  const Updates &range, const Updates &finality, const Updates &optimistic) {
    ensure(boot.first == s.fork && range.size() == 2 && finality.size() == 1 && optimistic.size() == 1,
           "unexpected response shape");
    auto bytes = encode(s, boot.second);
    for (const auto &[fork, update] : range) {
        ensure(fork == s.fork, "unexpected range fork");
        append(bytes, encode(s, update));
    }
    const auto missing = zero<LightClientUpdate>(s);
    for (const auto *partial : {&finality.front(), &optimistic.front()}) {
        const auto &[fork, update] = *partial;
        ensure(fork == s.fork && update.next_sync_committee == missing.next_sync_committee &&
                   update.next_sync_committee_branch == missing.next_sync_committee_branch,
               "unexpected partial update fields");
    }
    const auto &f = finality.front().second;
    append(bytes, encode(s, LightClientFinalityUpdate{f.attested_header, f.finalized_header,
                                                     f.finality_branch, f.sync_aggregate,
                                                     f.signature_slot}));
    const auto &o = optimistic.front().second;
    ensure(o.finalized_header == missing.finalized_header && o.finality_branch == missing.finality_branch,
           "unexpected optimistic fields");
    append(bytes, encode(s, LightClientOptimisticUpdate{o.attested_header, o.sync_aggregate,
                                                       o.signature_slot}));
    return hex(sha256(bytes));
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 2 || argc == 3, "usage: light-json-bench REFS [RUNS]");
        constexpr std::string_view expected =
            "0x90485d1eceb2acef58545b6826db2a2dcb667f2021e7739286fe126cb5c2032a";
        unsigned runs = 100;
        if (argc == 3) {
            const std::string_view arg = argv[2];
            auto end = arg.data() + arg.size();
            auto parsed = std::from_chars(arg.data(), end, runs);
            ensure(parsed.ec == std::errc{} && parsed.ptr == end && runs > 0 && runs <= 10000,
                   "expected 1..10000 runs");
        }
        const auto root = fs::path(argv[1]) / "ethrex/tooling/partial/testdata/sepolia";
        const auto bootstrap = load(root / "bootstrap.json",
                                    "0x9529bba1610aaa79d39ea5d1fb8c25caa57b2ed134d0130ec0fe205b194d1d21");
        const auto updates = load(root / "updates.json",
                                  "0x0bc041fdb68ce7c058882941308c43b46622bb2152e04a923406bd03c8476362");
        const auto finality = load(root / "finality_update.json",
                                   "0xf076963985f1ba45377511f35db3c1392fcf3d235ce99ddf248539d3950f4f79");
        const auto optimistic = load(root / "optimistic.json",
                                     "0xee08cbfa3358d21c1a98c796d106bae970d42acb7ec0970baee6c1060ab1f941");
        const auto size = bootstrap.size() + updates.size() + finality.size() + optimistic.size();
        const Spec s(false, Fork::Gloas);
        using Clock = std::chrono::steady_clock;
        using namespace std::chrono;
        using enum LightJsonResponse;
        nanoseconds boot_time{}, range_time{}, final_time{}, opt_time{};
        std::string digest;
        for (unsigned i = 0; i <= runs; ++i) {
            const auto start = Clock::now();
            auto boot = read_light_bootstrap_json(s, bootstrap);
            const auto second = Clock::now();
            auto range = read_light_updates_json(s, updates, Range);
            const auto third = Clock::now();
            auto f = read_light_updates_json(s, finality, Finality);
            const auto fourth = Clock::now();
            auto o = read_light_updates_json(s, optimistic, Optimistic);
            const auto end = Clock::now();
            digest = check(s, boot, range, f, o);
            ensure(digest == expected, "decoded SSZ differs from independent reference");
            if (!i)
                continue;
            boot_time += duration_cast<nanoseconds>(second - start);
            range_time += duration_cast<nanoseconds>(third - second);
            final_time += duration_cast<nanoseconds>(fourth - third);
            opt_time += duration_cast<nanoseconds>(end - fourth);
        }
        const auto total = boot_time + range_time + final_time + opt_time;
        std::cout << R"({"runs":)" << runs << R"(,"warmups":1,"bytes_per_run":)" << size
                  << R"(,"bootstrap_ns":)" << boot_time.count() << R"(,"range_ns":)" << range_time.count()
                  << R"(,"finality_ns":)" << final_time.count() << R"(,"optimistic_ns":)" << opt_time.count()
                  << R"(,"elapsed_ns":)" << total.count() << R"(,"digest":")" << digest << R"("})" << '\n';
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
