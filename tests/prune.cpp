// SPDX-License-Identifier: GPL-3.0-only
// Differential replay of the signed Orb devnet 1 capture. Assume DA and
// script VALID only after checking the execution hash and parent chain.
#include "cl/execution.hpp"
#include "cl/fork_choice.hpp"
#include <algorithm>
#include <iostream>
#include <type_traits>

using namespace cl;
namespace {
constexpr u64 end_slot = 192;
constexpr u64 missed[] = {22, 25, 50, 51, 53, 57, 87, 94, 98, 126, 131, 132, 153, 159, 176};

Root digest(std::string_view text) {
    return chunk(unhex(text));
}

struct Selection {
    Tip tip;
    Root boost, proposer;
    Checkpoint justified, finalized;
    AttestationData data;
    std::vector<Tip> leaves;
    bool operator==(const Selection &) const = default;
};
Selection observe(ForkChoice &store) {
    return {store.head(),      store.boost_root(),       store.proposer_head(), store.justified(),
            store.finalized(), store.attestation_data(), store.leaves()};
}
struct Sample {
    Selection selection;
    Root confirmed, safe;
};
struct Block {
    Root root, post, execution_parent;
};
using History = std::array<Block, end_slot + 1>;

// This capture has one branch and a signed block at every epoch boundary.
// Count removals from the input slots, independently of the store's index.
usize compact(const Spec &s, ForkChoice &store, const History &history, const Selection &before) {
    const auto boundary = store.finalized().epoch * s.slots_per_epoch;
    ensure(boundary <= store.slot() && history[boundary].root == store.finalized().root,
           "unexpected finalized ancestor");
    using Votes = std::decay_t<decltype(store.votes(before.tip.root))>;
    std::vector<Votes> votes;
    for (auto slot = boundary; slot <= store.slot(); ++slot)
        if (history[slot].root != Root{})
            votes.push_back(store.votes(history[slot].root));
    const auto old = store.size();
    const auto removed = store.prune();
    ensure(removed && old == removed + votes.size() && store.size() == votes.size(),
           "incorrect pruning count");
    ensure(store.prune() == 0 && store.size() == votes.size(), "prune is not idempotent");
    ensure(observe(store) == before, "pruning changed the selected branch or weights");
    usize kept = 0;
    for (u64 slot = 0; slot <= store.slot(); ++slot) {
        const auto &b = history[slot];
        if (b.root == Root{})
            continue;
        ensure(store.contains(b.root) == (slot >= boundary), "wrong retained ancestry");
        if (slot < boundary)
            continue;
        const auto &st = store.state(b.root);
        ensure(st.slot == slot && hash_tree_root(s, st) == b.post && !store.optimistic(b.root) &&
                   store.votes(b.root) == votes.at(kept++),
               "changed retained state, execution status or PTC votes");
    }
    ensure(kept == store.size(), "unexpected retained entries");
    return removed;
}

// Complete and destroy the reference store before creating the compacted
// store. Only small observations, never branch states, cross between passes.
void replay(const fs::path &cache, bool prune, std::vector<Sample> *reference = nullptr) {
    const auto config = read_file(cache / "cl/config.yaml");
    ensure(sha256(config) == digest("a96e822be5a771d7141a6998a7c622cfdfeb6574c208f5d94a343c99f2c10641"),
           "wrong Orb config");
    auto s = read_network(std::string(config.begin(), config.end()));
    auto state = load_state(s, read_file(cache / "cl/genesis.ssz"));
    ensure(s.fork == Fork::Izar && s.checks_signatures && s.slots_per_epoch == 32 && !state.slot,
           "expected signed Orb genesis");
    auto anchor = zero<BeaconBlock>(s);
    anchor.state_root = digest("a038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8");
    anchor.body.signed_execution_payload_bid.message = state.latest_execution_payload_bid;
    History history{};
    history[0] = {hash_tree_root(s, anchor), anchor.state_root,
                  state.latest_execution_payload_bid.parent_block_hash};
    ensure(history[0].root == digest("136fc0ba92152f69223e2f17eb2061176ac8a6ddd6978f8cf21fb6a098f3e381"),
           "wrong genesis block");
    auto execution = state.latest_block_hash;
    ForkChoice store(s, std::move(state), anchor);
    ensure(store.size() == 1 && (!prune || !store.prune()), "pruned genesis anchor");
    u64 latest = 0;
    usize blocks = 0, envelopes = 0, peak = 1, removed = 0, cuts = 0;
    auto finalized = store.finalized();
    for (u64 slot = 1; slot <= end_slot; ++slot) {
        store.tick(add(store.genesis_ms(), multiply(slot, s.slot_duration_ms)));
        if (!std::ranges::binary_search(missed, slot)) {
            const auto name = std::to_string(slot) + ".ssz";
            auto block = decode<SignedBeaconBlock>(s, read_file(cache / "blocks" / name));
            const auto &b = block.message;
            const auto &bid = b.body.signed_execution_payload_bid.message;
            ensure(b.slot == slot && b.parent_root == history[latest].root &&
                       bid.parent_block_hash == execution,
                   "broken Orb ancestry");
            store.block(block, true, {});
            const auto root = hash_tree_root(s, b);
            history[slot] = {root, b.state_root, bid.parent_block_hash};
            latest = slot;
            ++blocks;
            if (slot != 133) {
                auto env =
                    decode<SignedExecutionPayloadEnvelope>(s, read_file(cache / "envelopes" / name));
                ensure(env.message.beacon_block_root == root, "wrong signed envelope");
                store.envelope(env, true, [&](const Spec &, const NewPayloadRequest &req) {
                    const auto &p = req.execution_payload;
                    ensure(p.slot_number == slot && p.block_number == envelopes + 1 &&
                               p.parent_hash == execution && p.block_hash == bid.block_hash &&
                               p.block_hash == execution_hash(s, req),
                           "wrong execution chain");
                    execution = p.block_hash;
                    ++envelopes;
                    return Verdict{Verdict::Valid};
                });
            } else {
                ensure(bid.block_hash != execution && b.parent_root == history[130].root,
                       "expected skipped slot-133 bid after two missed slots");
            }
        }
        peak = std::max(peak, store.size());
        const auto &head = history[latest];
        const auto &post = store.state(head.root);
        const auto selected = observe(store);
        const auto epoch = slot / s.slots_per_epoch;
        const AttestationData expected{slot,
                                       u64(latest != slot),
                                       head.root,
                                       post.current_justified_checkpoint,
                                       {epoch, history[epoch * s.slots_per_epoch].root}};
        ensure(selected.tip.root == head.root && !store.optimistic(head.root) &&
                   selected.tip.status == (latest == 133 ? Branch::Empty : Branch::Full) &&
                   selected.data == expected && hash_tree_root(s, post) == head.post,
               "wrong Orb head, state or attestation");
        if (prune && store.finalized() != finalized) {
            removed += compact(s, store, history, selected);
            finalized = store.finalized();
            ++cuts;
        }
        ensure(store.size() + removed == blocks + 1, "lost or duplicated entry");
        const auto &c = store.confirm_slot();
        ensure(c.current_head == head.root && store.contains(c.confirmed) &&
                   history[store.state(c.confirmed).slot].execution_parent == c.safe,
               "confirmation not bound to retained ancestry");
        if (reference && !prune) {
            reference->push_back({selected, c.confirmed, c.safe});
        } else if (reference) {
            const auto &prior = reference->at(slot - 1);
            ensure(selected == prior.selection, "pruned fork choice differs from reference");
            if (store.contains(prior.confirmed))
                ensure(c.confirmed == prior.confirmed && c.safe == prior.safe,
                       "pruned confirmation differs from reference");
            else
                ensure(c.confirmed == finalized.root, "lost confirmation did not reset to finality");
        }
    }
    const auto &tip = history[end_slot];
    const auto &last = store.state(tip.root);
    ensure(blocks == 177 && envelopes == 176 && store.finalized() == Checkpoint{4, history[128].root} &&
               last.finalized_checkpoint == store.finalized() &&
               tip.root == digest("654a056134943ff08e0db93963264821bba8a360a024a047e9c9683e29856fc8") &&
               tip.post == digest("560a723151d0abe59e2b644c7d69a1807dbb1e49a186062fed63773e4b24615e") &&
               sha256(encode(s, last)) ==
                   digest("d61035ebcd2e680825d88af9786d353a1d3286b5b44e468917d510749590739e"),
           "wrong terminal Orb commitments");
    ensure(prune ? (removed == 118 && store.size() == 60 && peak < 178 && !store.prune())
                 : (store.size() == 178 && peak == 178),
           "wrong final store size");
    std::cout << (prune ? "pruned" : "reference") << " blocks " << blocks << " envelopes " << envelopes
              << " cuts " << cuts << " peak " << peak << " removed " << removed << " retained "
              << store.size() << " finalized_epoch " << store.finalized().epoch << '\n';
}
} // namespace

int main(int argc, char **argv) {
    try {
        constexpr auto usage = "prune-test CACHE [--reference|--pruned]";
        ensure(argc == 2 || argc == 3, usage);
        set_threads(3);
        if (argc == 3) {
            // Separate processes let the OS report each store's peak RSS.
            const std::string_view mode(argv[2]);
            ensure(mode == "--reference" || mode == "--pruned", usage);
            replay(argv[1], mode == "--pruned");
            return 0;
        }
        std::vector<Sample> reference;
        replay(argv[1], false, &reference);
        replay(argv[1], true, &reference);
    } catch (const std::exception &e) {
        std::cerr << "prune-test: " << e.what() << '\n';
        return 1;
    }
}
