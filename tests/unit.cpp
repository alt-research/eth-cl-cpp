// SPDX-License-Identifier: GPL-3.0-only
#include "cl/node.hpp"
#include <iostream>
#include <numeric>

using namespace cl;
template <class F> void rejects(F f) {
    try {
        f();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("bad input was accepted");
}

void check_pages() {
    for (auto fork : {Fork::Phase0, Fork::Gloas, Fork::Heze}) {
        Spec s(false, fork);
        Validators registry;
        auto compare = [&] {
            Seq<Validator, Shape::Registry> plain(registry.to_vec());
            ensure(hash_tree_root(s, registry) == hash_tree_root(s, plain), "validator cache mismatch");
        };
        for (usize i = 0; i < 10257; ++i) {
            Validator v{};
            v.pubkey[12] = u8(i);
            v.slashed = i % 2;
            v.effective_balance = i * 1000;
            registry.push_back(v);
            if (i == 0 || i == 20 || i == 21 || i == 63 || i == 84 || i == 85 || i == 256 || i == 8191)
                compare();
        }
        compare();
        for (usize i : {0, 20, 21, 64, 85, 1019, 10256})
            registry.edit(i).exit_epoch = 91;
        compare();
        for (usize n = 0; n < 104; ++n)
            registry.pop();
        compare();
        auto clone = registry;
        clone.edit(55).pubkey[20] = 3;
        ensure(hash_tree_root(s, clone) != hash_tree_root(s, registry), "stale clone");
        compare();
        Tracked<u64, Shape::Registry> balances;
        for (usize i = 0; i < 10007; ++i)
            balances.push_back(10 * i + 3);
        for (usize i : {0, 5, 81, 82, 83, 338, 10006}) {
            balances.set(i, 900);
            Seq<u64, Shape::Registry> plain(balances.to_vec());
            ensure(hash_tree_root(s, balances) == hash_tree_root(s, plain), "packed cache mismatch");
        }
    }
}
void check_workers() {
    for (unsigned threads : {1, 4, 7}) {
        set_threads(threads);
        for (usize n : {1, 7, 32, 65537, 131085, 131086}) {
            std::vector<u64> items(n);
            std::iota(items.begin(), items.end(), 0);
            Shuffle shuffle(number_chunk(n), n, 10);
            shuffle.apply(items);
            for (usize i = 0; i < n; i += 1 + n / 512)
                ensure(items[i] == shuffle.at(i), "shuffle differs from indexed permutation");
            std::sort(items.begin(), items.end());
            for (usize i = 0; i < n; ++i)
                ensure(items[i] == i, "shuffle lost a validator");
        }
        rejects([] {
            parallel_for(100, [](usize lo, usize hi) { ensure(lo > 99 || hi <= 99, "worker failure"); });
        });
        std::array<u8, 13> visited{};
        parallel_for(visited.size(), [&](usize lo, usize hi) {
            for (auto i = lo; i < hi; ++i)
                ++visited[i];
        });
        for (auto i : visited)
            ensure(i == 1, "pool did not recover");
    }
}
void check_wire() {
    Spec s(true, Fork::Deneb);
    ensure(hex(sha256({})) == "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "SHA-256");
    rejects([&] { decode<bool>(s, Buffer{2}); });
    rejects([&] { decode<Bits<Shape::AggregationBits>>(s, Buffer{0}); });
    rejects([&] { decode<Bits<Shape::JustificationBits>>(s, Buffer{16}); });
    using Transactions = Seq<Seq<u8, Shape::Transaction>, Shape::Transactions>;
    rejects([&] { decode<Transactions>(s, Buffer{8, 0, 0, 0, 7, 0, 0, 0}); });
    rejects([&] { decode<Transactions>(s, Buffer{0, 0, 0, 0}); });
    rejects([&] { decode<Transactions>(s, Buffer{8, 0, 0, 0, 10, 0, 0, 0}); });
    ensure(unsnappy(Buffer{6, 0, 'a', 18, 1, 0}) == Buffer(6, 'a'), "overlapping Snappy copy");
    rejects([] { unsnappy(Buffer{5, 18, 0, 0}); });
    rejects([] { unsnappy(Buffer{6, 0, 'a', 18, 2, 0}); });
    rejects([] { unsnappy(Buffer{2, 0, 'a'}); });
    rejects([] { set_threads(0); });
    rejects([] { add(UINT64_MAX, 1); });
    ensure(!Shared{}.is_signed(Pubkey{}, Root{}, Signature{}), "empty BLS key accepted");
    s.unsupported_epoch = 100;
    rejects([&] { s.fork_at(101); });
    auto st = zero<BeaconState>(s);
    st.fork.current_version = s.version(s.fork);
    Options opts;
    Chain chain(s, st, opts);
    rejects([&] { chain.apply(Buffer{}); });
    rejects([&] { chain.persist(); });
    s.checks_signatures = false;
    rejects([&] { Chain unsafe(s, st, opts); });
}
int main() {
    try {
        check_wire();
        check_workers();
        check_pages();
        std::cout << "SSZ, hashing, workers, shuffle and rejection checks passed\n";
    } catch (const std::exception &ex) {
        std::cerr << ex.what() << "\n";
        return 1;
    }
}
