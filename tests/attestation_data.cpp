// SPDX-License-Identifier: GPL-3.0-only
// Pinned Orb devnet 1 history. Replay real signed blocks and envelopes with
// data availability assumed and scripted or loopback Engine verdicts. No signing.
#include "cl/execution.hpp"
#include "cl/fork_choice.hpp"
#include <algorithm>
#include <iostream>
#include <optional>

using namespace cl;
namespace {
Root digest(std::string_view value) {
    return chunk(unhex(value));
}

void check_optimism(const ForkChoice &store, const Root &root, bool own, bool parent = false) {
    ensure(store.optimistic(root) == (own || parent) && store.optimistic(root, Branch::Full) == own &&
               store.optimistic(root, Branch::Pending) == parent &&
               store.optimistic(root, Branch::Empty) == parent,
           "wrong optimistic execution dependency");
}

void reject_data(ForkChoice &store, std::string_view reason) {
    try {
        (void)store.attestation_data();
    } catch (const Invalid &e) {
        ensure(e.what() == reason, "unexpected attestation rejection");
        return;
    }
    throw Invalid("prepared a vote on unusable head");
}

void reject_update(ForkChoice &store, std::string_view reason) {
    try {
        (void)store.execution_update();
    } catch (const Invalid &e) {
        ensure(e.what() == reason, "unexpected execution update rejection");
        return;
    }
    throw Invalid("prepared an unusable execution update");
}

ForkchoiceUpdate check_update(ForkChoice &store, const Root &hash, u64 time, Root final = {}) {
    const auto tip = store.head();
    const auto update = store.execution_update();
    ensure(update.head == hash && update.timestamp == time && update.safe == final &&
               update.finalized == final && store.head() == tip,
           "wrong execution head, payload time or finality");
    return update;
}

void reject_optimistic(ForkChoice &store, const Root &root, Branch status) {
    const auto tip = store.head();
    ensure(tip.root == root && tip.status == status && store.optimistic(root),
           "missing optimistic test branch");
    reject_data(store, "optimistic attestation branch");
    reject_update(store, "optimistic execution dependency");
    ensure(store.head() == tip && store.optimistic(root), "rejection changed optimistic branch");
}

void run(const fs::path &cache, const Options &options) {
    const auto config = read_file(cache / "cl/config.yaml");
    ensure(sha256(config) == digest("a96e822be5a771d7141a6998a7c622cfdfeb6574c208f5d94a343c99f2c10641"),
           "wrong Orb config");
    auto s = read_network(std::string(config.begin(), config.end()));
    auto state = load_state(s, read_file(cache / "cl/genesis.ssz"));
    ensure(s.fork == Fork::Izar && s.checks_signatures && s.slots_per_epoch == 32 &&
               s.deposit_chain_id == 708091751 && state.slot == 0 &&
               state.genesis_validators_root ==
                   digest("18a05bd2075f7881c4a5562f741cb19c62ce919bad61efc48e7976fed24402e3"),
           "wrong Orb genesis registry");
    auto anchor = zero<BeaconBlock>(s);
    anchor.state_root = digest("a038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8");
    anchor.body.signed_execution_payload_bid.message = state.latest_execution_payload_bid;
    const auto genesis = digest("136fc0ba92152f69223e2f17eb2061176ac8a6ddd6978f8cf21fb6a098f3e381");
    ensure(hash_tree_root(s, anchor) == genesis && latest_root(s, state, anchor.state_root) == genesis,
           "wrong Orb genesis block");
    // ForkChoice checks the complete state against the pinned anchor.
    auto execution = state.latest_block_hash;
    ensure(execution == digest("71bcf39917c62c8e80f6c63101812fa44dec06ce0482c1c48d8b63ab1d104eb6"),
           "wrong Orb execution genesis");
    u64 execution_time = 0;
    ForkChoice store(s, std::move(state), anchor);
    // This EL launched 60 seconds before the CL. The SSZ omits its timestamp.
    reject_update(store, "unknown execution payload timestamp");
    NotifyForkchoice notify;
    Execution execute;
    if (!options.engine.empty())
        execute = engine_client(options, false, &notify);
    auto tick = [&](u64 slot) {
        store.tick(add(store.genesis_ms(), multiply(slot, s.slot_duration_ms)));
        ensure(store.slot() == slot, "wrong fork-choice clock");
    };
    Root head = genesis, post = anchor.state_root, target = genesis;
    auto check = [&](u64 slot, u64 index, Branch branch) {
        const auto tip = store.head();
        ensure(store.slot() == slot && tip.root == head && tip.status == branch,
               "wrong selected branch");
        // Neither of the first two epochs has a justified source yet. The
        // store checkpoint at genesis is distinct from the state's zero source.
        const AttestationData expected{slot, index, head, {}, {slot / 32, target}};
        const auto data = store.attestation_data();
        ensure(data == expected && store.attestation_data() == data, "wrong attestation data");
        ensure(store.head() == tip && hash_tree_root(s, store.state(head)) == post,
               "attestation preparation mutated the stored head");
        return data;
    };

    std::vector<AttestationData> published;
    usize matches = 0, envelopes = 0;
    for (u64 slot = 1; slot <= 34; ++slot) {
        if (slot == 22 || slot == 25)
            continue;
        tick(slot);
        std::optional<AttestationData> before_block;
        if (slot == 2) {
            if (!execute) {
                reject_optimistic(store, head, Branch::Full);
                store.verdict(head, {Verdict::Valid});
            }
            check_optimism(store, head, false);
            check(slot, 1, Branch::Full);
        } else if (slot == 32 || slot == 33) {
            // Block 33 contains votes both before and after block 32 arrived.
            // On the earlier branch, the epoch start is the last prior block.
            if (slot == 32)
                target = head;
            before_block = check(slot, 1, Branch::Full);
        }

        const auto name = std::to_string(slot) + ".ssz";
        auto block = decode<SignedBeaconBlock>(s, read_file(cache / "blocks" / name));
        const auto &b = block.message;
        ensure(b.slot == slot && b.parent_root == head, "wrong Orb block or skipped slot");
        store.block(block, true, {});
        head = hash_tree_root(s, b);
        post = b.state_root;
        if (!execute && slot == 32) {
            ForkChoice stale(s, store.state(head), b);
            stale.tick(add(stale.genesis_ms(),
                           multiply(slot + s.slots_per_historical_root + 1, s.slot_duration_ms)));
            reject_data(stale, "attestation head outside history");
        }
        if (!execute && slot == 34) {
            // A mid-epoch anchor alone cannot establish ancestry at the
            // epoch start. head() falls back to it without a viable branch.
            ForkChoice orphan(s, store.state(head), b);
            ensure(orphan.head().root == head && orphan.leaves().empty(), "expected fallback");
            reject_data(orphan, "no viable attestation head");
            reject_update(orphan, "no viable execution head");
        }
        if (slot == 32)
            target = head;
        for (const auto &data : published) {
            ensure(std::ranges::any_of(
                       b.body.attestations,
                       [&](const Attestation &a) { return a.data == data && !a.pq_signatures.empty(); }),
                   "prepared data absent from signed Orb block");
            ++matches;
        }
        published.clear();
        if (before_block)
            published.push_back(*before_block);
        if (slot == 4 && !execute) {
            // A syncing parent blocks both a same-slot vote and an EMPTY
            // child vote a slot later, even with no child envelope.
            check_optimism(store, b.parent_root, true);
            check_optimism(store, head, false, true);
            reject_optimistic(store, head, Branch::Empty);
            tick(5);
            reject_optimistic(store, head, Branch::Empty);
            store.verdict(b.parent_root, {Verdict::Valid});
            check_optimism(store, b.parent_root, false);
            check_optimism(store, head, false);
            check(5, 0, Branch::Empty);
        } else if (slot == 21) {
            tick(22);
            check(22, 0, Branch::Empty);
        } else if (slot == 1 || slot == 32) {
            check(slot, 0, Branch::Empty);
        }

        // Before the envelope, EMPTY inherits the prior execution payload,
        // including after missed slots 22 and 25.
        if (slot == 1)
            reject_update(store, "unknown execution payload timestamp");
        else
            check_update(store, execution, execution_time);
        const auto envelope =
            decode<SignedExecutionPayloadEnvelope>(s, read_file(cache / "envelopes" / name));
        ensure(envelope.message.beacon_block_root == head, "wrong Orb envelope");
        const bool syncing = !execute && (slot == 1 || slot == 3 || slot == 34);
        store.envelope(envelope, true, [&](const Spec &, const NewPayloadRequest &request) {
            const auto &p = request.execution_payload;
            ensure(p.slot_number == slot && p.block_number == envelopes + 1 &&
                       p.parent_hash == execution &&
                       p.block_hash == b.body.signed_execution_payload_bid.message.block_hash &&
                       p.block_hash == execution_hash(s, request),
                   "wrong execution verdict request");
            if (execute)
                execute(s, request);
            ++envelopes;
            return Verdict{syncing ? Verdict::Syncing : Verdict::Valid};
        });
        check_optimism(store, head, syncing);
        const auto &p = envelope.message.payload;
        if (syncing)
            reject_update(store, "optimistic execution dependency");
        else {
            const auto update = check_update(store, p.block_hash, p.timestamp);
            if (execute) {
                const auto tip = store.head();
                ensure(tip.root == head && tip.status == Branch::Full, "unexpected Engine head");
                notify(s, update);
                std::cout << "validated " << slot << " " << hex(update.head) << '\n';
            }
        }
        if (!execute && slot == 32) {
            // A new trusted epoch-boundary anchor commits to its execution
            // parent. Only the signed envelope supplies a known head time.
            ForkChoice restart(s, store.state(head), b);
            reject_update(restart, "unknown execution payload timestamp");
            restart.envelope(envelope, true, [](const Spec &, const NewPayloadRequest &) {
                return Verdict{Verdict::Valid};
            });
            check_update(restart, p.block_hash, p.timestamp, execution);
        }
        if (execute || slot != 34) {
            execution = p.block_hash;
            execution_time = p.timestamp;
        }
        // A pending same-slot vote never selects the head's own payload.
        if (slot == 1 || slot == 3 || slot == 31 || slot == 32 || slot == 33)
            published.push_back(check(slot, 0, Branch::Full));
        if (slot == 21 || slot == 24) {
            tick(slot + 1);
            published.push_back(check(slot + 1, 1, Branch::Full));
        }
    }
    ensure(head == digest("58673e84342f87b5602a26a6346ee3b4ecfd7bb7544b0b066ce1fcd0dd156e66") &&
               envelopes == 32 && matches == 9 && published.empty(),
           "incomplete Orb attestation replay");
    const auto pending = check(34, 0, Branch::Full);
    if (!execute) {
        // Invalidate only the tip's envelope. Its block remains eligible and
        // the same-slot pending vote survives. No slot 35 fixture is needed.
        store.verdict(head, {Verdict::Rejected});
        check_optimism(store, head, false);
        ensure(check(34, 0, Branch::Empty) == pending, "own rejected payload changed pending vote");
    }
    tick(35);
    check(35, execute ? 1 : 0, execute ? Branch::Full : Branch::Empty);
    check_update(store, execution, execution_time);
    std::cout << "Orb blocks 32 envelopes " << envelopes << " signed_vote_matches " << matches
              << (execute ? " Engine VALID" : " optimistic_rejections 3") << " tip " << hex(head)
              << '\n';
}
} // namespace
int main(int argc, char **argv) {
    try {
        ensure(argc == 2 || argc == 6, "attestation-data-test CACHE [local Engine options]");
        Options options;
        if (argc == 6) {
            constexpr std::string_view prefix = "http://127.0.0.1:";
            const std::string_view url = argv[3];
            ensure(std::string_view(argv[2]) == "--execution-endpoint" &&
                       std::string_view(argv[4]) == "--execution-jwt-secret" &&
                       url.starts_with(prefix) && url.size() > prefix.size() &&
                       url.find_first_not_of("0123456789", prefix.size()) == url.npos,
                   "expected loopback Engine");
            options.engine = url;
            options.secret = argv[5];
            options.update_forkchoice = true;
        }
        run(argv[1], options);
    } catch (const std::exception &e) {
        std::cerr << "attestation-data-test: " << e.what() << '\n';
        return 1;
    }
}
