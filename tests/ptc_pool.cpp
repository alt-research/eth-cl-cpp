// SPDX-License-Identifier: GPL-3.0-only
// Read-only Izar PTC checks. All signatures come from pinned consensus fixtures.
#include "cl/gossip.hpp"
#include "cl/ptc_pool.hpp"
#include "fixtures.hpp"
#include <set>

using namespace cl;
using namespace cl::fixtures;
namespace {
struct Counts {
    usize cases = 0, accepted = 0, rejected = 0, ignored = 0, repeated = 0;
    bool multiple = false;
    std::set<std::pair<bool, bool>> pairs;
};
template <class T> T load(const Spec &s, const fs::path &dir, const string &name) {
    ensure(!name.empty() && fs::path(name).filename() == name, "invalid fixture path");
    return decode<T>(s, read_file(dir / (name + ".ssz_snappy")));
}
template <class F> bool invalid(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return true;
    }
    return false;
}

IzarPtcPool pool_at(const Spec &s, const ForkChoice &fc, const Root &root) {
    auto state = fc.state(root);
    Shared cache;
    Step step(s, state, cache);
    return IzarPtcPool(step, root);
}
void inspect(const Spec &s, const IzarPtcPool &pool, const ForkChoice &fc, const Root &root,
             Counts &counts) {
    const auto &state = fc.state(root);
    const auto &committee = state.ptc_window.at(s.slots_per_epoch + state.slot % s.slots_per_epoch);
    const auto &actual = pool.seat_votes();
    ensure(actual == fc.votes(root), "seat mapping differs from fork choice");
    ensure(!pool.overrules_empty_child(false), "unverified payload overruled proposer");
    std::set<u64> all;
    usize seats = 0;
    for (bool p : {false, true}) {
        for (bool a : {false, true}) {
            const auto group = pool.status(p, a);
            if (group.seats.empty()) {
                ensure(group.validators.empty(), "phantom PTC validator");
                continue;
            }
            counts.pairs.emplace(p, a);
            counts.multiple |= group.seats.size() > group.validators.size();
            std::set<u64> expected;
            for (auto i : group.seats)
                expected.insert(committee.at(i));
            ensure(std::ranges::equal(group.validators, expected), "wrong PTC signer list");
            ensure(std::ranges::is_sorted(group.validators) && std::ranges::is_sorted(group.seats),
                   "noncanonical PTC status ordering");
            for (auto id : group.validators)
                ensure(all.insert(id).second, "duplicate signer in PTC statuses");
            for (auto i : group.seats)
                ensure(actual.at(i) == std::pair{p, a}, "seat has wrong PTC status");
            seats += group.seats.size();
        }
    }
    ensure(seats == usize(std::ranges::count_if(actual, [](auto &v) { return v.has_value(); })),
           "missing PTC vote");
}

// A test vector supplies the execution verdict. No engine is contacted.
Verdict valid(const Spec &, const NewPayloadRequest &) {
    return {Verdict::Valid};
}

void gossip_case(const Spec &s, const fs::path &dir, Counts &counts) {
    const auto meta = yaml(dir / "meta.yaml");
    const auto &blocks = meta.at("blocks");
    auto anchor = load<SignedBeaconBlock>(s, dir, blocks.at(0).at("block"));
    ForkChoice fc(s, load<BeaconState>(s, dir, "state"), anchor.message);
    Gossip gate(fc);
    for (const auto &row : blocks) {
        auto block = load<SignedBeaconBlock>(s, dir, row.at("block"));
        auto root = hash_tree_root(s, block.message);
        if (row.value("failed", "") == "true") {
            gate.failed_block(root, false);
        } else if (!fc.contains(root)) {
            fc.tick(add(fc.genesis_ms(), multiply(block.message.slot, s.slot_duration_ms)));
            fc.block(block, true, valid);
        }
    }
    for (const auto &row : meta.at("messages")) {
        auto msg = load<PayloadAttestationMessage>(s, dir, row.at("message"));
        gate.time_ms(num(row.at("current_time_ms")));
        string outcome = "valid";
        try {
            gate.check(msg);
        } catch (const Ignore &) {
            outcome = "ignore";
            ++counts.ignored;
        } catch (const Invalid &) {
            outcome = "reject";
            ++counts.rejected;
        }
        ensure(outcome == row.at("expected").get<string>(), "unexpected PTC gossip result");
        if (outcome != "valid")
            continue;
        const auto root = msg.data.beacon_block_root;
        auto pool = pool_at(s, fc, root);
        ensure(pool.record(msg, fc.slot()), "gossip vote omitted");
        fc.payload_vote(msg);
        inspect(s, pool, fc, root, counts);
        ++counts.accepted;
        auto original = pool.seat_votes();
        ensure(pool.record(msg, fc.slot()) && pool.seat_votes() == original,
               "replayed signature changed seat weight");
        auto bad = msg;
        bad.validator_index = UINT64_MAX;
        ensure(invalid([&] { pool.record(bad, fc.slot()); }), "out-of-range validator");
        bad = msg;
        bad.signature[0] = 1;
        ensure(invalid([&] { pool.record(bad, fc.slot()); }), "legacy signature accepted");
        bad = msg;
        bad.pq_signature[6] ^= 1;
        ensure(invalid([&] { pool.record(bad, fc.slot()); }), "invalid replacement signature");
        bad = msg;
        bad.data.payload_present ^= true;
        ensure(invalid([&] { pool.record(bad, fc.slot()); }), "wrong signed payload status");
        bad = msg;
        bad.data.blob_data_available ^= true;
        ensure(invalid([&] { pool.record(bad, fc.slot()); }), "wrong signed blob status");
        ensure(original == pool.seat_votes(), "bad signature changed seat votes");
    }
}
void fork_case(const Spec &s, const fs::path &dir, Counts &counts) {
    auto anchor = load<BeaconBlock>(s, dir, "anchor_block");
    ForkChoice fc(s, load<BeaconState>(s, dir, "anchor_state"), anchor);
    std::optional<IzarPtcPool> pool;
    Root root{};
    auto steps = yaml(dir / "steps.yaml");
    for (auto &row : steps) {
        if (row.contains("tick")) {
            fc.tick(multiply(1000, num(row.at("tick"))));
        } else if (row.contains("block")) {
            auto block = load<SignedBeaconBlock>(s, dir, row.at("block"));
            check_izar_ptc_body(s, block.message.body);
            fc.block(block, true, valid);
            if (!pool) {
                root = hash_tree_root(s, block.message);
                pool = pool_at(s, fc, root);
            }
        } else if (row.contains("execution_payload")) {
            fc.envelope(load<SignedExecutionPayloadEnvelope>(s, dir, row.at("execution_payload")), true,
                        valid);
        } else if (row.contains("payload_attestation_message")) {
            ensure(pool.has_value(), "missing validated PTC block");
            auto msg = load<PayloadAttestationMessage>(s, dir, row.at("payload_attestation_message"));
            auto before = pool->seat_votes();
            bool accepted = false;
            bool rejected = invalid([&] { accepted = pool->record(msg, fc.slot()); });
            ensure(rejected == (row.value("valid", "true") == "false") &&
                       rejected == invalid([&] { fc.payload_vote(msg); }),
                   "wrong PTC message verdict");
            if (rejected || !accepted) {
                ensure(before == pool->seat_votes(), "rejected vote changed state");
                counts.rejected += rejected;
                counts.ignored += !rejected;
            } else {
                ++counts.accepted;
                for (usize i = 0; i < before.size(); ++i)
                    counts.repeated += before[i] && before[i] != pool->seat_votes()[i];
            }
            inspect(s, *pool, fc, root, counts);
        } else if (row.contains("checks")) {
            const auto &checks = row.at("checks");
            if (checks.contains("head")) {
                auto tip = fc.head();
                const auto &expected = checks.at("head");
                ensure(tip.root == fixed(expected.at("root")) &&
                           usize(tip.status) == num(expected.at("payload_status")),
                       "wrong fork-choice head");
            }
            for (auto name : {"payload_timeliness_vote", "payload_data_availability_vote"}) {
                if (!checks.contains(name))
                    continue;
                const auto &expect = checks.at(name);
                const auto &seats = pool.value().seat_votes();
                ensure(fixed(expect.at("block_root")) == root &&
                           expect.at("votes").size() == seats.size(),
                       "wrong PTC vote vector");
                for (usize i = 0; i < seats.size(); ++i) {
                    string result = "null";
                    if (seats[i]) {
                        bool status = string(name) == "payload_timeliness_vote" ? seats[i]->first
                                                                                : seats[i]->second;
                        result = status ? "true" : "false";
                    }
                    ensure(expect.at("votes").at(i).get<string>() == result, "wrong PTC seat");
                }
            }
        } else {
            throw Invalid("unknown PTC fixture step");
        }
    }
    auto name = dir.filename().string();
    if (name.starts_with("payload_boost_") && !name.starts_with("payload_boost_not_applied_")) {
        bool wide = name == "payload_boost_overruled_by_wide_majority" ||
                    name == "payload_boost_absent_members_do_not_count_against";
        ensure(pool.value().overrules_empty_child(true) == wide, "wrong PTC boost margin");
    }
}

void vectors(const fs::path &base) {
    for (bool minimal : {true, false}) {
        Counts counts;
        auto preset = minimal ? "minimal" : "mainnet";
        for (auto suite : {"gossip_payload_attestation_message", "on_payload_attestation_message",
                           "payload_boost", "payload_timeliness", "payload_data_availability"}) {
            bool gossip = string(suite).starts_with("gossip_");
            auto path = base / preset / "izar" / (gossip ? "networking" : "fork_choice") / suite /
                        "pyspec_tests";
            for (const auto &entry : fs::directory_iterator(path)) {
                if (!entry.is_directory())
                    continue;
                try {
                    Spec s(minimal, Fork::Izar);
                    configure(s, entry.path() / "config.yaml");
                    if (gossip)
                        gossip_case(s, entry.path(), counts);
                    else
                        fork_case(s, entry.path(), counts);
                    ++counts.cases;
                } catch (const std::exception &e) {
                    throw Invalid(entry.path().string() + " " + e.what());
                }
            }
        }
        std::cout << preset << " cases " << counts.cases << " accepted " << counts.accepted
                  << " rejected " << counts.rejected << " ignored " << counts.ignored
                  << " replaced_seats " << counts.repeated << " repeated_assignment " << counts.multiple
                  << " status_pairs " << counts.pairs.size() << "\n";
    }
}
void orb(int argc, char **argv) {
    ensure(argc >= 6, "ptc-pool-test --orb CONFIG STATE STATE_ROOT SIGNED_BLOCK ...");
    std::string_view raw(argv[4]);
    ensure(raw.size() == 66 && raw.starts_with("0x"), "expected 32-byte 0x state root");
    auto anchor = chunk(unhex(raw));
    auto spec = read_network(text(argv[2]));
    auto state = load_state(spec, read_file(argv[3]));
    ensure(spec.fork == Fork::Izar && spec.deposit_chain_id == 708091751 &&
               state.genesis_validators_root ==
                   chunk(unhex("18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3")),
           "expected Orb devnet 1 Izar state");
    Options opts;
    opts.quiet = true;
    Chain chain(spec, state, opts);
    ensure(chain.root == anchor, "trusted parent state root mismatch");
    usize seats = 0;
    for (int i = 5; i < argc; ++i) {
        auto bytes = read_file(argv[i]);
        chain.apply(bytes);
        auto &step = chain.step;
        IzarPtcPool pool(step, chain.head);
        seats += pool.seat_votes().size();
        ensure(std::ranges::none_of(pool.seat_votes(), [](const auto &v) { return v.has_value(); }),
               "unexpected PTC votes from block");
        auto block = decode<SignedBeaconBlock>(step.s, bytes);
        auto &body = block.message.body;
        check_izar_ptc_body(step.s, body);
        // An in-memory legacy field is outside the signed Izar SSZ. The
        // builder must reject it even though serialization omits it.
        body.payload_attestations.push_back({});
        ensure(encode(step.s, block) == bytes && invalid([&] { check_izar_ptc_body(step.s, body); }),
               "Izar block carried a payload attestation");
        if (i == 5) {
            ensure(invalid([&] { IzarPtcPool bad(step, anchor); }), "wrong head accepted");
            step.s.checks_signatures = false;
            ensure(invalid([&] { IzarPtcPool bad(step, chain.head); }), "unchecked state accepted");
            step.s.checks_signatures = true;
            PayloadAttestationMessage blank{.validator_index = step.ptc(state.slot)[0],
                                            .data = {chain.head, state.slot, true, true}};
            ensure(invalid([&] { pool.record(blank, state.slot); }), "empty signature accepted");
            ensure(invalid([&] { pool.record(blank, state.slot + 1); }), "wrong slot accepted");
            blank.data.slot++;
            ensure(!pool.record(blank, state.slot), "wrong block slot accepted");
            blank.data.beacon_block_root = anchor;
            ensure(invalid([&] { pool.record(blank, state.slot); }), "unknown block accepted");
        }
    }
    chain.finish();
    std::cout << "orb blocks " << chain.blocks << " committee_seats " << seats
              << " embedded_ptc_votes 0 head " << hex(chain.head) << " state " << hex(chain.root)
              << "\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        if (argc >= 2 && std::string_view(argv[1]) == "--orb")
            orb(argc, argv);
        else {
            ensure(argc == 2, "expected test vector root");
            vectors(argv[1]);
        }
    } catch (const std::exception &e) {
        std::cerr << "ptc-pool-test: " << e.what() << "\n";
        return 1;
    }
}
