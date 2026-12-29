// SPDX-License-Identifier: GPL-3.0-only
#include "cl/validator.hpp"
#include "fixtures.hpp"
using namespace cl;
using namespace cl::fixtures;
namespace {
void import_controls() {
    Root genesis{}, first{1}, other{2};
    Pubkey key{1};
    SlashingHistory history(genesis);
    ensure(history.record_block(key, 5, first) && history.record_vote(key, 2, 5, first),
           "empty history");
    ensure(history.record_block(key, 5, first) && !history.record_block(key, 5, other) &&
               !history.record_vote(key, 1, 6, other) && !history.record_vote(key, 3, 5, other),
           "conflicting signature");
    auto before = history.export_json();
    auto partial = J::parse(before);
    partial["data"][0]["signed_blocks"][0]["slot"] = "15";
    partial["data"].push_back(J::object());
    auto malformed = {SlashingHistory(first).export_json(), partial.dump(),
                      before.substr(0, before.size() - 1), string(R"({"data":[],)") + before.substr(1)};
    for (auto &input : malformed) {
        try {
            history.import_json(input);
        } catch (const Invalid &) {
            ensure(history.export_json() == before, "failed import changed history");
            continue;
        }
        throw Invalid("accepted invalid history");
    }
}
void slashing(const J &j) {
    auto genesis = fixed(j.at("genesis_validators_root"));
    SlashingHistory history(genesis);
    for (auto &step : j.at("steps")) {
        auto before = history.export_json();
        bool ok = true;
        try {
            history.import_json(step.at("interchange").dump());
        } catch (const Invalid &) {
            ok = false;
        }
        ensure(ok == step.at("should_succeed").get<bool>(), "wrong interchange verdict");
        if (!ok)
            ensure(history.export_json() == before, "failed import mutated history");
        for (auto kind : {"blocks", "attestations"})
            for (auto &r : step.at(kind)) {
                auto key = fixed<48>(r.at("pubkey"));
                auto root = r.contains("signing_root") ? fixed(r.at("signing_root")) : Root{};
                bool accepted = r.contains("slot")
                                    ? history.record_block(key, num(r.at("slot")), root)
                                    : history.record_vote(key, num(r.at("source_epoch")),
                                                          num(r.at("target_epoch")), root);
                ensure(accepted ? r.at("should_succeed_complete").get<bool>()
                                : !r.at("should_succeed").get<bool>(),
                       "unsafe or missing signature");
            }
        SlashingHistory copy(genesis);
        copy.import_json(history.export_json());
        ensure(copy.export_json() == history.export_json(), "interchange roundtrip mismatch");
    }
}
void deposit(DepositFrontier &tree, const J &row) {
    auto &d = row.at("deposit_data");
    DepositData deposit{fixed<48>(d.at("pubkey")), fixed(d.at("withdrawal_credentials")),
                        num(d.at("amount")), fixed<96>(d.at("signature"))};
    auto leaf = hash_tree_root(Spec{}, deposit);
    ensure(leaf == fixed(row.at("deposit_data_root")), "deposit leaf mismatch");
    tree.append(leaf);
    auto &eth = row.at("eth1_data"), &e = row.at("snapshot");
    ensure(tree.count() == num(eth.at("deposit_count")) && tree.root() == fixed(eth.at("deposit_root")),
           "deposit root mismatch");
    DepositSnapshot expected{{},
                             fixed(e.at("deposit_root")),
                             num(e.at("deposit_count")),
                             fixed(e.at("execution_block_hash")),
                             num(e.at("execution_block_height"))};
    for (auto &node : e.at("finalized"))
        expected.finalized.push_back(fixed(node));
    auto snap = tree.snapshot(fixed(eth.at("block_hash")), num(row.at("block_height")));
    ensure(expected == snap, "snapshot mismatch");
    tree = DepositFrontier(expected);
    snap.deposit_root[0] ^= 1;
    try {
        DepositFrontier bad(snap);
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted corrupt deposit root");
}
} // namespace
void crypto_case(const string &, const fs::path &, bool);
void schema_case(const string &, const fs::path &);
int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    fs::path base = argv[1];
    import_controls();
    usize total = 0, fail = 0, start = 0;
    bool incomplete = false;
    auto finish = [&](const string &name, usize expected) {
        std::cout << name << " " << total - start << " of " << expected << "\n";
        incomplete |= total - start != expected;
        start = total;
    };
    auto run = [&](string label, auto fn) {
        try {
            fn();
            ++total;
        } catch (const std::exception &e) {
            std::cerr << label << ": " << e.what() << "\n";
            ++fail;
        }
    };
    for (auto &f : fs::recursive_directory_iterator(base / "slashing")) {
        if (f.path().extension() != ".json")
            continue;
        auto j = J::parse(text(f.path()));
        if (j.contains("steps"))
            run(f.path().string(), [&] { slashing(j); });
    }
    finish("Slashing interchange", 38);
    auto rows = yaml(base / "deposits/test_cases.yaml");
    DepositFrontier tree;
    for (auto &row : rows)
        run("deposit " + std::to_string(tree.count() + 1), [&] { deposit(tree, row); });
    finish("Deposit snapshots", 512);
    for (auto [path, expected] :
         {std::pair{"bls", 98}, {"crypto/tests/bls", 20}, {"crypto/tests/kzg", 344}}) {
        for (auto &folder : fs::directory_iterator(base / path)) {
            if (!folder.is_directory())
                continue;
            for (auto &f : fs::recursive_directory_iterator(folder))
                if (f.path().extension() == ".yaml")
                    run(f.path().string(), [&] {
                        crypto_case(folder.path().filename().string(), f.path(),
                                    fs::path(path).filename() == "kzg");
                    });
        }
        finish(path, expected);
    }
    for (auto &folder : fs::directory_iterator(base / "ssz/fixtures")) {
        if (!folder.is_directory())
            continue;
        for (auto &f : fs::recursive_directory_iterator(folder))
            if (f.path().extension() == ".json")
                run(f.path().string(),
                    [&] { schema_case(folder.path().filename().string(), f.path()); });
    }
    finish("SSZ", 575);
    std::cout << total << " passed, " << fail << " failed\n";
    return incomplete || fail || total != 1587;
}
