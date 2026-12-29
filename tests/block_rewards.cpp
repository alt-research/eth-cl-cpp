// SPDX-License-Identifier: GPL-3.0-only
// Proposer income on signed consensus-specs minimal sanity/blocks vectors.
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include <iostream>

using namespace cl;
namespace {
template <class F> void rejects(F run, std::string_view reason = {}) {
    try {
        run();
    } catch (const Invalid &e) {
        ensure(reason.empty() || reason == e.what(), "unexpected rejection");
        return;
    }
    throw Invalid("accepted invalid input");
}

void check(const fs::path &root, Fork fork, std::string_view name, BlockRewards expected) {
    const auto dir = root / "minimal" / names[usize(fork)] / "sanity/blocks/pyspec_tests" / name;
    Spec spec(true, fork);
    configure(spec, dir / "config.yaml");
    ensure(spec.checks_signatures && spec.fork == fork, "wrong fixture configuration");
    auto get = [&](const std::string &key) { return read_file(dir / (key + ".ssz_snappy")); };
    auto state = decode<BeaconState>(spec, get("pre"));
    check_state(spec, state);
    auto first = decode<SignedBeaconBlock>(spec, get("blocks_0"));
    Shared shared;
    Step step(spec, state, shared);
    ensure(!step.block_rewards, "unexpected initial income");

    if (name == "proposer_self_slashing" && (fork == Fork::Altair || fork == Fork::Izar)) {
        // This block pays the proposer before the outer signature is settled.
        auto changed = state;
        auto bad = first;
        bad.signature = {};
        bad.pq_signature = {};
        Step invalid(spec, changed, shared);
        rejects([&] { invalid.apply(bad); },
                fork == Fork::Izar ? "invalid XMSS signature" : "invalid BLS signature");
        ensure(!invalid.block_rewards, "income published on signature failure");
        if (fork == Fork::Altair) {
            changed = state;
            Step wrong(spec, changed, shared);
            wrong.process_slots(first.message.slot);
            changed.balances.edit(0) ^= 1;
            rejects([&] { wrong.apply(first); }, "a block has the wrong state root");
            ensure(!wrong.block_rewards, "income published on root failure");
        }
    }
    auto apply = [&](const SignedBeaconBlock &block, const BlockRewards &want) {
        step.apply(block);
        const auto &r = step.block_rewards;
        if (fork == Fork::Phase0)
            return ensure(!r, "unexpected Phase 0 income");
        ensure(r && r->proposer_index == block.message.proposer_index &&
                   r->attestations == want.attestations && r->sync_aggregate == want.sync_aggregate &&
                   r->proposer_slashings == want.proposer_slashings &&
                   r->attester_slashings == want.attester_slashings &&
                   r->total() == want.attestations + want.sync_aggregate + want.proposer_slashings +
                                     want.attester_slashings,
               "wrong proposer income");
    };
    apply(first, expected);
    if (name == "duplicate_attestation_same_block")
        apply(decode<SignedBeaconBlock>(spec, get("blocks_1")), {});
    ensure(encode(step.s, state) == get("post"), "wrong signed post-state");
    rejects([&] { step.apply(first); });
    ensure(!step.block_rewards, "stale income after failed apply");
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 2, "usage: block-rewards-test VECTORS/tests");
        rejects([] { BlockRewards{.attestations = UINT64_MAX, .sync_aggregate = 1}.total(); });
        rejects([] { BlockRewards{.sync_aggregate = 1, .attester_slashings = UINT64_MAX}.total(); });
        check(argv[1], Fork::Phase0, "proposer_self_slashing", {});
        for (auto fork : {Fork::Altair, Fork::Fulu, Fork::Gloas, Fork::Izar}) {
            // One 32 ETH validator pays the whole whistleblower reward. The
            // overlap case slashes the shared index just once, as a proposer.
            const u64 unit = 32'000'000'000ULL / (fork >= Fork::Electra ? 4096 : 512);
            check(argv[1], fork, "proposer_self_slashing", {.proposer_slashings = unit});
            check(argv[1], fork, "multiple_different_proposer_slashings_same_block",
                  {.proposer_slashings = 3 * unit});
            check(argv[1], fork, "attester_slashing", {.attester_slashings = 4 * unit});
            check(argv[1], fork, "proposer_and_attester_slashings_partial_overlap",
                  {.proposer_slashings = unit, .attester_slashings = unit});
            if (fork == Fork::Altair || fork == Fork::Izar)
                check(argv[1], fork, "multiple_attester_slashings_partial_overlap",
                      {.attester_slashings = 8 * unit});
            // 64 active validators, 32 increments each. Only the first copy
            // earns new flags for four members. Gloas and Izar miss the head.
            const u64 weight = fork == Fork::Izar ? 41 : fork == Fork::Gloas ? 40 : 54;
            check(argv[1], fork, "duplicate_attestation_same_block",
                  {.attestations = 4 * 32 * 44721 * weight / 448});
            if (fork != Fork::Izar) {
                // The proposer also sits on this committee. Its own 11,180
                // Gwei member reward is separate from the 1,597 per signer.
                check(argv[1], fork, "sync_committee_committee_genesis__full",
                      {.sync_aggregate = 32 * 1597});
                check(argv[1], fork, "sync_committee_committee_genesis__half",
                      {.sync_aggregate = 16 * 1597});
            }
        }
        std::cout << "Signed block proposer rewards and failed publication checks passed\n";
    } catch (const std::exception &e) {
        std::cerr << "block-rewards-test: " << e.what() << '\n';
        return 1;
    }
}
