// SPDX-License-Identifier: GPL-3.0-only
// Compare wire::message + wire::request on the captured signed Orb prefix.
// Exclude disk I/O, the aggregate SHA-256 fingerprint and SSZ interpretation.
#include "cl/wire.hpp"
#include "cl/ssz.hpp"
#include <chrono>
#include <iostream>

using namespace cl;
int main(int argc, char **argv) {
    try {
        ensure(argc == 2, "expected path to the Orb prefix");
        std::vector<Buffer> raw;
        usize total = 0, framed = 0;
        Buffer digests;
        constexpr usize limit = 10u << 20;
        for (auto folder : {"blocks", "envelopes"}) {
            usize count = 0;
            for (int slot = 1; slot <= 192; ++slot) {
                const auto file = fs::path(argv[1]) / folder / (std::to_string(slot) + ".ssz");
                if (!fs::exists(file))
                    continue;
                const auto &bytes = raw.emplace_back(read_file(file));
                auto msg = wire::message(bytes, limit);
                ensure(wire::request(msg, bytes.size(), bytes.size()) == bytes, "incorrect roundtrip");
                total += bytes.size();
                framed += msg.size();
                append(digests, sha256(msg));
                ++count;
            }
            ensure(count == (std::string_view(folder) == "blocks" ? 177 : 176), "incomplete capture");
        }
        const auto start = std::chrono::steady_clock::now();
        for (const auto &bytes : raw) {
            auto msg = wire::message(bytes, limit);
            ensure(wire::request(msg, bytes.size(), bytes.size()) == bytes, "incorrect timed roundtrip");
        }
        auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        std::cout << "raw " << total << " framed " << framed << " digest " << hex(sha256(digests))
                  << " seconds " << seconds << " MiB_per_s " << total / (seconds * (1 << 20)) << "\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
