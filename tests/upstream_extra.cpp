// SPDX-License-Identifier: GPL-3.0-only
// Batch interface to the production committee shuffler. Every nonempty row
// exercises both the in-place list permutation and individual index lookups.
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include <iostream>
#include <sstream>

using namespace cl;
int main() try {
    std::string line;
    usize rows = 0;
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string seed;
        u64 rounds, n;
        ensure((in >> seed >> rounds >> n) && seed.size() == 64 && rounds <= 90 && n <= 1025,
               "invalid shuffle parameters");
        auto key = chunk(unhex(seed));
        std::vector<u64> items(n);
        for (auto &v : items)
            ensure(bool(in >> v), "truncated input list");
        ensure((in >> std::ws).eof(), "extra input");
        if (n) {
            const auto original = items;
            Shuffle order(key, n, rounds);
            order.apply(items);
            std::vector<bool> seen(n);
            for (usize i = 0; i < n; ++i) {
                auto j = order.at(i);
                ensure(j < n && !seen[j], "shuffle is not a permutation");
                seen[j] = true;
                ensure(items[i] == original[j], "indexed and full shuffles differ");
            }
        } else {
            // Shuffle requires a positive count. Exercise the actual empty
            // active-set branch, which bypasses the permutation.
            Spec spec(false, Fork::Phase0);
            spec.shuffle_round_count = rounds;
            BeaconState state;
            Shared cache;
            Step step(spec, state, cache);
            items = step.shuffle_committees(0, key).members;
        }
        std::cout << items.size();
        for (auto v : items)
            std::cout << ' ' << v;
        std::cout << '\n';
        ++rows;
    }
    ensure(rows && std::cin.eof() && std::cout.good(), "incomplete shuffle run");
    return 0;
} catch (const std::exception &e) {
    std::cerr << "upstream-extra: " << e.what() << '\n';
    return 1;
}
