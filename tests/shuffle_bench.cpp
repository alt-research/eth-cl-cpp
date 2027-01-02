// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/support.hpp"
#include <charconv>
#include <chrono>
#include <ctime>
#include <iostream>
#include <numeric>

using namespace cl;

int main(int argc, char **argv) try {
    ensure(argc == 2, "usage: shuffle-bench THREADS");
    const std::string_view arg(argv[1]);
    unsigned threads{};
    auto [last, error] = std::from_chars(arg.data(), arg.data() + arg.size(), threads);
    ensure(error == std::errc{} && last == arg.data() + arg.size(), "invalid worker count");
    set_threads(threads);
    constexpr usize count = 644039;
    std::vector<u64> items(count);
    // Discard a full round of work to start the pool and fault in the pages.
    for (usize pass = 0; pass <= 4; ++pass) {
        std::iota(items.begin(), items.end(), 0);
        const auto seed = number_chunk(pass);
        const auto cpu = std::clock();
        const auto start = std::chrono::steady_clock::now();
        const Shuffle shuffle(seed, count, 90);
        shuffle.apply(items);
        const std::chrono::duration<double> wall = std::chrono::steady_clock::now() - start;
        const auto spent = std::clock() - cpu;
        for (usize i = 0; i < items.size(); i += 503)
            ensure(items[i] == shuffle.at(i), "wrong indexed permutation");
        if (pass)
            std::cout << pass << " " << wall.count() << " " << double(spent) / CLOCKS_PER_SEC
                      << " " << hex(sha256(View(reinterpret_cast<const u8 *>(items.data()),
                                                 items.size() * sizeof(u64)))) << "\n";
    }
} catch (const std::exception &e) {
    std::cerr << e.what() << "\n";
    return 1;
}
