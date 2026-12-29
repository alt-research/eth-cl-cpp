// SPDX-License-Identifier: GPL-3.0-only
#include "cl/backfill.hpp"
#include "cl/node.hpp"
#include <iostream>

using namespace cl;
namespace {
constexpr auto usage =
    R"(backfill CONFIG STATE STATE_ROOT CHILD_BLOCK CHILD_ROOT BLOCK ENVELOPE [BLOCK ENVELOPE ...]
  Read signed blocks in descending parent order. Use - for a skipped bid only.
  Supply a trusted registry state root and a canonical child block root.
)";
Root root(std::string_view text) {
    ensure(text.starts_with("0x") && text.size() == 66, "expected a 32-byte 0x root");
    return chunk(unhex(text));
}
BeaconBlock read_block(const Spec &network, const fs::path &file) {
    auto raw = read_file(file);
    const auto slot = read_slot(raw, offset_at(raw, 0));
    const auto spec = network.at(network.fork_at(slot / network.slots_per_epoch));
    ensure(spec.has(Fork::Gloas), "expected a Gloas or later block");
    return decode<SignedBeaconBlock>(spec, raw).message;
}
void check(int argc, char **argv) {
    ensure(argc >= 8 && argc % 2 == 0, usage);
    auto network = read_network(text(argv[1]));
    ensure(network.checks_signatures && network.slots_per_epoch && network.slots_per_historical_root,
           "invalid backfill network");
    const auto registry = root(argv[3]);
    auto trusted = root(argv[5]);
    const auto state = load_state(network, read_file(argv[2]));
    ensure(hash_tree_root(network, state) == registry, "registry state root mismatch");
    auto child = read_block(network, argv[4]);
    ensure(child.slot <= state.slot, "child is newer than registry");
    const auto history = network.slots_per_historical_root;
    if (child.slot == state.slot)
        ensure(latest_root(network, state, registry) == trusted, "wrong registry head");
    else if (state.slot - child.slot <= history)
        ensure(state.block_roots.at(child.slot % history) == trusted, "wrong historical child");
    usize verified = 0, unavailable = 0, skipped = 0;
    for (int i = 6; i < argc; i += 2) {
        auto parent = read_block(network, argv[i]);
        const auto spec = network.at(network.fork_at(parent.slot / network.slots_per_epoch));
        if (std::string_view(argv[i + 1]) == "-") {
            const auto child_spec = network.at(network.fork_at(child.slot / network.slots_per_epoch));
            ensure(parent.slot < child.slot && hash_tree_root(child_spec, child) == trusted &&
                       hash_tree_root(spec, parent) == child.parent_root,
                   "invalid skipped block link");
            const auto &bid = parent.body.signed_execution_payload_bid.message;
            const auto &next = child.body.signed_execution_payload_bid.message;
            ensure(next.slot == child.slot && next.parent_block_root == child.parent_root &&
                       bid.slot == parent.slot && bid.parent_block_root == parent.parent_root &&
                       next.parent_block_hash != bid.block_hash &&
                       next.parent_block_hash == bid.parent_block_hash,
                   "not a skipped bid");
            ++skipped;
        } else {
            const auto envelope = decode<SignedExecutionPayloadEnvelope>(spec, read_file(argv[i + 1]));
            auto status = verify_backfilled_envelope(network, state, parent, child, trusted, envelope);
            if (status == BackfillSignature::Verified)
                ++verified;
            else
                ++unavailable;
        }
        trusted = child.parent_root;
        child = std::move(parent);
    }
    // Report only a complete walk. A broken suffix invalidates this request.
    std::cout << "verified " << verified << " unavailable " << unavailable << " skipped " << skipped
              << " oldest_slot " << child.slot << " oldest_root " << hex(trusted) << '\n';
}
} // namespace
int main(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return 0;
    }
    try {
        check(argc, argv);
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "backfill: " << e.what() << '\n';
        return 1;
    }
}
