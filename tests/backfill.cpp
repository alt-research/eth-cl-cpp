// SPDX-License-Identifier: GPL-3.0-only
// Gloas and Izar p2p-interface.md, historical execution payload envelopes.
#include "cl/backfill.hpp"
#include "cl/node.hpp"
#include <iostream>

using namespace cl;
namespace {
using Envelope = SignedExecutionPayloadEnvelope;
using enum BackfillSignature;

void rejects(const char *name, auto operation) {
    try {
        operation();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid(std::string("accepted invalid backfill: ") + name);
}

void mutations(const Spec &s, const BeaconState &state, const BeaconBlock &block,
               const BeaconBlock &child, const Root &trusted, const Envelope &envelope) {
    auto verify = [&](const BeaconState &later, const BeaconBlock &parent, const BeaconBlock &next,
                      const Root &root, const Envelope &e) {
        return verify_backfilled_envelope(s, later, parent, next, root, e);
    };
    auto wrong = trusted;
    wrong[0] ^= 1;
    rejects("trusted child", [&] { verify(state, block, child, wrong, envelope); });
    auto unchecked = s;
    unchecked.checks_signatures = false;
    rejects("unchecked network", [&] {
        (void)verify_backfilled_envelope(unchecked, state, block, child, trusted, envelope);
    });
    auto altered = envelope;
    if (s.has(Fork::Izar))
        altered.pq_signature.back() ^= 1;
    else
        altered.signature.back() ^= 1;
    rejects("self-build signature", [&] { verify(state, block, child, trusted, altered); });
    auto later = state;
    later.genesis_validators_root[0] ^= 1;
    rejects("signature domain", [&] { verify(later, block, child, trusted, envelope); });
    later = state;
    later.slot = block.slot - 1;
    rejects("earlier registry", [&] { verify(later, block, child, trusted, envelope); });
    later = state;
    if (!s.has(Fork::Izar)) {
        // Synthetic registry metadata after key migration. An old BLS
        // signature is unavailable, but the execution hash is still required.
        auto migrated = s.at(Fork::Izar);
        migrated.epochs[usize(Fork::Heze)] = 3;
        migrated.epochs[usize(Fork::Izar)] = 4;
        later.fork = {migrated.version(Fork::Heze), migrated.version(Fork::Izar), 4};
        auto old = [&] {
            return verify_backfilled_envelope(migrated, later, block, child, trusted, altered);
        };
        ensure(old() == Unavailable, "pre-Izar signature with later registry");
        altered.message.payload.receipts_root[0] ^= 1;
        rejects("pre-Izar execution hash", old);
        later = state;
    }

    // Recompute each synthetic child root so these cases reach the ancestry
    // and inclusion checks, independently of the trusted-root comparison.
    auto bad_child = [&](const char *name, auto change) {
        auto next = child;
        auto &bid = next.body.signed_execution_payload_bid.message;
        change(next, bid);
        rejects(name, [&] { verify(state, block, next, hash_tree_root(s, next), envelope); });
    };
    bad_child("same slot", [&](auto &next, auto &bid) { next.slot = bid.slot = block.slot; });
    bad_child("reversed slots", [&](auto &next, auto &bid) { next.slot = bid.slot = block.slot - 1; });
    bad_child("wrong bid slot", [](auto &, auto &bid) { ++bid.slot; });
    bad_child("wrong bid parent", [](auto &, auto &bid) { bid.parent_block_root[0] ^= 1; });
    bad_child("disconnected child", [](auto &next, auto &bid) {
        next.parent_root[0] ^= 1;
        bid.parent_block_root = next.parent_root;
    });
    bad_child("skipped bid", [&](auto &, auto &bid) {
        bid.parent_block_hash = block.body.signed_execution_payload_bid.message.parent_block_hash;
    });

    // Model a builder index no longer held by its original owner. Rebind the
    // beacon links only. The EL header still commits to the same parent root.
    auto parent = block, next = child;
    auto historical = envelope;
    auto index = later.builders.size();
    parent.body.signed_execution_payload_bid.message.builder_index = index;
    historical.message.builder_index = index;
    historical.message.beacon_block_root = hash_tree_root(s, parent);
    next.parent_root = historical.message.beacon_block_root;
    next.body.signed_execution_payload_bid.message.parent_block_root = next.parent_root;
    const auto anchor = hash_tree_root(s, next);
    auto check = [&](const Envelope &e) { return verify(later, parent, next, anchor, e); };
    ensure(check(historical) == Unavailable, "missing builder should be unverifiable");

    // Without a usable signature, rejection must come from matching the
    // bid, block and payload hash. A changed receipt root affects only the EL hash.
    auto bad = [&](const char *name, auto change) {
        auto e = historical;
        change(e.message);
        rejects(name, [&] { check(e); });
    };
    bad("builder", [](auto &e) { ++e.builder_index; });
    bad("beacon root", [](auto &e) { e.beacon_block_root[0] ^= 1; });
    bad("parent beacon root", [](auto &e) { e.parent_beacon_block_root[0] ^= 1; });
    bad("slot", [](auto &e) { ++e.payload.slot_number; });
    bad("gas limit", [](auto &e) { ++e.payload.gas_limit; });
    bad("randomness", [](auto &e) { e.payload.prev_randao[0] ^= 1; });
    bad("payload hash", [](auto &e) { e.payload.block_hash[0] ^= 1; });
    bad("parent hash", [](auto &e) { e.payload.parent_hash[0] ^= 1; });
    bad("requests", [](auto &e) { e.execution_requests.deposits.push_back({}); });
    bad("uncommitted receipts", [](auto &e) { e.payload.receipts_root[0] ^= 1; });
    bad("empty transaction", [](auto &e) { e.payload.transactions.push_back({}); });
    if (!s.has(Fork::Heze))
        bad("out-of-fork requests",
            [](auto &e) { e.execution_requests.builder_pq_registrations.push_back({}); });
    auto mixed = historical;
    if (s.has(Fork::Izar))
        mixed.signature[0] = 1;
    else
        mixed.pq_signature[0] = 1;
    rejects("out-of-fork signature", [&] { check(mixed); });

    const auto epoch = block.slot / s.slots_per_epoch;
    ensure(epoch > 0, "expected a non-genesis epoch");
    Builder builder{};
    const auto &proposer = later.validators[block.proposer_index];
    if (s.has(Fork::Izar))
        builder.pq_pubkey = proposer.pq().pq_pubkey;
    else
        builder.pubkey = proposer.pubkey;
    builder.deposit_epoch = epoch + 1;
    builder.withdrawable_epoch = FAR_FUTURE;
    later.builders.push_back(builder);
    ensure(check(historical) == Unavailable, "reused builder index");
    later.builders.edit(index).deposit_epoch = epoch;
    ensure(check(historical) == Unavailable, "same-epoch builder");
    later.builders.edit(index).deposit_epoch = epoch - 1;
    // The original signed self-build message predates our synthetic rebinding.
    rejects("original builder with bad signature", [&] { check(historical); });
}

void exercise(const fs::path &dir, bool orb) {
    auto network = read_network(text(dir / (orb ? "cl/config.yaml" : "config.yaml")));
    auto state = load_state(network, read_file(dir / (orb ? "cl/genesis.ssz" : "states/start.ssz")));
    auto file = [&](u64 slot) {
        auto n = std::to_string(slot);
        if (!orb)
            n = std::string(8 - n.size(), '0') + n;
        return dir / "blocks" / (n + ".ssz");
    };
    Options options;
    options.quiet = true;
    options.envelopes = dir / "envelopes";
    Chain chain(network, state, options);
    ensure(hex(chain.root) ==
               (orb ? "0xa038524f38d56a06b648f04de301ab7cecb7ec4f6b678cb6400021dda502e9d8"
                    : "0x1ceb10e6edb3d765b73433d0c88ab43b96096fbbe6b37d10e9622a6c546a6778"),
           "unexpected capture anchor");
    std::vector<std::pair<u64, Root>> history;
    const u64 end = orb ? 135 : 39;
    for (u64 slot = 1; slot <= end; ++slot) {
        if (orb && !fs::exists(file(slot)))
            continue;
        chain.apply(read_file(file(slot)), slot);
        if (chain.step.s.has(Fork::Gloas))
            history.emplace_back(slot, chain.head);
    }
    chain.finish();
    const auto &s = chain.step.s;
    ensure(state.slot == end && history.size() == (orb ? 123 : 24) &&
               hex(chain.head) ==
                   (orb ? "0xb892d42fd81e3d815c565f267b9e7fbaa661fb6d8f633c48124c36f9ea9e6a51"
                        : "0xa5f4d79c70ab5efaa909187fbfd2dfa466264ea133103e870eba72320757099e") &&
               hex(chain.root) ==
                   (orb ? "0x0e228d696fbbc538f40e902714ed64af0ebbc6e9f708e468dd5a785db8cd23f8"
                        : "0xbc4306906789f6a09a9aec5e16214bcf85af54896e6c4c9249a16af95c4c99ed"),
           "unexpected replay result");
    auto block = [&](u64 slot) { return decode<SignedBeaconBlock>(s, read_file(file(slot))).message; };
    auto envelope = [&](u64 slot) {
        return decode<Envelope>(s, read_file(options.envelopes / (std::to_string(slot) + ".ssz")));
    };
    // Work backwards using the later state, excluding the tip with no authenticated child.
    auto next = block(end);
    usize checked = 0, skipped = 0;
    for (usize i = history.size() - 1; i; --i) {
        auto slot = history[i - 1].first;
        const auto &trusted = history[i].second;
        auto parent = block(slot);
        if (orb && slot == 133) {
            ensure(next.slot == 134 &&
                       next.body.signed_execution_payload_bid.message.parent_block_hash !=
                           parent.body.signed_execution_payload_bid.message.block_hash,
                   "expected Orb skipped bid");
            // Its child extends the execution payload from slot 130 instead.
            const auto previous = envelope(130);
            ensure(next.body.signed_execution_payload_bid.message.parent_block_hash ==
                       previous.message.payload.block_hash,
                   "wrong execution ancestor");
            rejects("substituted earlier envelope", [&] {
                (void)verify_backfilled_envelope(s, state, parent, next, trusted, previous);
            });
            ++skipped;
        } else {
            auto e = envelope(slot);
            ensure(verify_backfilled_envelope(s, state, parent, next, trusted, e) == Verified,
                   "historical signature was not verified");
            ++checked;
            if (slot == (orb ? 130 : 16)) {
                ensure(next.slot == (orb ? 133 : 17), "wrong child at fixture boundary");
                mutations(s, state, parent, next, trusted, e);
            }
        }
        next = std::move(parent);
    }
    ensure(checked == (orb ? 121 : 23) && skipped == (orb ? 1 : 0) &&
               checked + 1 == chain.verified_envelopes && hash_tree_root(s, state) == chain.root,
           "incomplete backfill or changed checkpoint");
    std::cout << (orb ? "Orb" : "Gloas") << " verified " << checked << " historical envelopes, "
              << skipped << " skipped bids\n";
}
} // namespace

int main(int argc, char **argv) {
    try {
        ensure(argc == 3, "backfill-test DEVNET ORB_CACHE");
        set_threads(3);
        exercise(argv[1], false);
        exercise(argv[2], true);
    } catch (const std::exception &e) {
        std::cerr << "backfill-test " << e.what() << "\n";
        return 1;
    }
}
