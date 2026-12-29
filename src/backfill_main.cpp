// SPDX-License-Identifier: GPL-3.0-only
#include "cl/backfill_sync.hpp"
#include "local_stream.hpp"
#include <charconv>
#include <iostream>

using namespace cl;
namespace {
constexpr auto usage =
    R"(backfill CONFIG STATE STATE_ROOT CHILD_BLOCK CHILD_ROOT BLOCK ENVELOPE [BLOCK ENVELOPE ...]
backfill --stream-socket PATH [--timeout-ms N] CONFIG STATE STATE_ROOT CHILD_ROOT COUNT
  Fetch COUNT parent links (1..127) over negotiated streams.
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
u64 decimal(std::string_view value) {
    u64 n = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, n);
    ensure(parsed.ptr == end && parsed.ec == std::errc{} && n > 0, "expected a positive integer");
    return n;
}
BackfillResult files(const Spec &network, const BeaconState &state, const Root &registry, Root trusted,
                     int argc, char **argv) {
    auto child = read_block(network, argv[4]);
    check_backfill_anchor(network, state, registry, child.slot, trusted);
    BackfillResult result;
    for (int i = 6; i < argc; i += 2) {
        auto parent = read_block(network, argv[i]);
        const auto spec = network.at(network.fork_at(parent.slot / network.slots_per_epoch));
        if (std::string_view(argv[i + 1]) == "-") {
            check_skipped_bid(network, parent, child, trusted);
            ++result.skipped;
        } else {
            const auto envelope = decode<SignedExecutionPayloadEnvelope>(spec, read_file(argv[i + 1]));
            auto status = verify_backfilled_envelope(network, state, parent, child, trusted, envelope);
            if (status == BackfillSignature::Verified)
                ++result.verified;
            else
                ++result.unavailable;
        }
        trusted = child.parent_root;
        child = std::move(parent);
    }
    result.oldest_slot = child.slot;
    result.oldest_root = trusted;
    return result;
}
void check(int argc, char **argv) {
    ensure(argc >= 8 && argc % 2 == 0, usage);
    const bool remote = std::string_view(argv[1]) == "--stream-socket";
    fs::path path;
    u64 timeout_ms = 30000;
    int first = 1;
    if (remote) {
        path = argv[2];
        ensure(valid_socket_path(path) && !path.native().starts_with("--"),
               "invalid stream socket path");
        first = 3;
        if (std::string_view(argv[first]) == "--timeout-ms") {
            timeout_ms = decimal(argv[first + 1]);
            ensure(timeout_ms <= 300000, "invalid stream timeout");
            first += 2;
        }
        ensure(argc == first + 5 && !std::string_view(argv[first]).starts_with("--"), usage);
    }
    auto network = read_network(text(argv[first]));
    ensure(network.checks_signatures && network.slots_per_epoch && network.slots_per_historical_root,
           "invalid backfill network");
    const auto registry = root(argv[first + 2]);
    const auto trusted = root(argv[remote ? first + 3 : 5]);
    const auto state = load_state(network, read_file(argv[first + 1]));
    BackfillResult result;
    if (remote) {
        const auto count = decimal(argv[first + 4]);
        RangeExchange exchange = [&](rpc::Protocol method, View request, const auto &receive) {
            stream_exchange(path, timeout_ms, network, method, request, receive);
        };
        result = sync_backfill(network, state, registry, trusted, count, exchange);
    } else
        result = files(network, state, registry, trusted, argc, argv);
    // A broken suffix invalidates the whole walk. Report only after all
    // streams have completed and every requested link has been checked.
    std::cout << "verified " << result.verified << " unavailable " << result.unavailable << " skipped "
              << result.skipped << " oldest_slot " << result.oldest_slot << " oldest_root "
              << hex(result.oldest_root);
    if (remote)
        std::cout << " requests " << result.requests;
    std::cout << '\n';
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
