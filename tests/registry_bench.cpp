// SPDX-License-Identifier: GPL-3.0-only
// Compare the registry writer with explicit per-validator SSZ encoding.
#include "cl/node.hpp"
#include <chrono>
#include <iomanip>
#include <iostream>

using namespace cl;
namespace {
void benchmark(const fs::path &config, const fs::path &checkpoint) {
    auto spec = read_network(text(config));
    const auto state = load_state(spec, read_file(checkpoint));
    const auto &registry = state.validators;
    ensure(!spec.has(Fork::Izar) && registry.size() >= 128, "expected a pre-Izar registry");
    const auto width = Codec<Validator>::fixed(spec);
    ensure(width == 121, "unexpected validator width");
    const auto size = registry.size() * width;
    // A checkpoint write reserves space once. Reuse the same buffer for
    // both paths and compare all output bytes outside the timer.
    Buffer expected, out;
    out.reserve(size);
    auto write = [&](bool bulk) {
        out.clear();
        auto begin = std::chrono::steady_clock::now();
        if (bulk)
            Codec<Validators>::write(spec, out, registry);
        else
            for (const auto &v : registry)
                Codec<Validator>::write(spec, out, v);
        auto end = std::chrono::steady_clock::now();
        ensure(out.size() == size && (expected.empty() || expected == out), "wrong validator bytes");
        return std::chrono::duration<double>(end - begin).count();
    };
    write(false);
    expected = out;
    write(true);
    std::cout << std::setprecision(10) << "{\"slot\":" << state.slot
              << ",\"validators\":" << registry.size() << ",\"bytes\":" << size << ",\"sha256\":\""
              << hex(sha256(expected)) << "\"}\n";
    for (unsigned i = 0; i < 10; ++i) {
        bool bulk = i % 2;
        double first = write(bulk);
        double second = write(!bulk);
        std::cout << "{\"pair\":" << i + 1 << ",\"scalar_seconds\":" << (bulk ? second : first)
                  << ",\"list_seconds\":" << (bulk ? first : second) << "}\n";
    }
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 3, "registry-bench CONFIG STATE");
        benchmark(argv[1], argv[2]);
    } catch (const std::exception &e) {
        std::cerr << "registry-bench: " << e.what() << '\n';
        return 1;
    }
}
