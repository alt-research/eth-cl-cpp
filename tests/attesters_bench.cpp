// SPDX-License-Identifier: GPL-3.0-only
// Repeated attester lookups on one already verified Fulu epoch.
#include "cl/node.hpp"
#include <chrono>
#include <iostream>
using namespace cl;
int main(int argc, char **argv) {
    try {
        ensure(argc >= 4, "attesters-bench CONFIG STATE BLOCK ...");
        auto s = read_network(text(argv[1]));
        auto state = load_state_file(s, argv[2]);
        ensure(s.fork == Fork::Fulu && state.slot % s.slots_per_epoch == 0, "need Fulu boundary");
        Shared shared;
        Step step(s, state, shared);
        std::vector<Attestation> votes;
        std::vector<std::vector<u64>> expected;
        u64 members = 0, largest = 0;
        auto slot = state.slot;
        for (int i = 3; i < argc; ++i) {
            auto block = decode<SignedBeaconBlock>(s, read_file(argv[i]));
            ensure(block.message.slot > slot &&
                       block.message.slot < state.slot + s.slots_per_epoch, "wrong block slot");
            slot = block.message.slot;
            for (const auto &vote : block.message.body.attestations) {
                votes.push_back(vote);
                auto ids = step.attesters(vote);
                members += ids.size();
                largest = std::max<u64>(largest, ids.size());
                ensure(!ids.empty() && std::ranges::is_sorted(ids), "unordered attesters");
                expected.push_back(std::move(ids));
            }
        }
        ensure(members > 0, "empty epoch");
        Buffer bytes;
        for (const auto &ids : expected) {
            auto p = reinterpret_cast<const u8 *>(ids.data());
            bytes.insert(bytes.end(), p, p + ids.size() * sizeof(u64));
        }
        double seconds = 0;
        for (int j = 0; j < 12; ++j) {
            std::vector<std::vector<u64>> out;
            out.reserve(votes.size());
            auto start = std::chrono::steady_clock::now();
            for (auto &vote : votes)
                out.push_back(step.attesters(vote));
            seconds += std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            ensure(out == expected, "attesters changed");
        }
        std::cout << "{\"slot\":" << state.slot << ",\"end\":" << slot << ",\"votes\":" << votes.size()
                  << ",\"members\":" << members << ",\"largest\":" << largest
                  << ",\"sha256\":\"" << hex(sha256(bytes)) << "\",\"seconds\":" << seconds / 12 << "}\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
