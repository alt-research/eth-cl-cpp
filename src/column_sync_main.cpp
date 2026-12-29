// SPDX-License-Identifier: GPL-3.0-only
#include "cl/column_sync.hpp"
#include "cl/column_responder.hpp"
#include "cl/publish.hpp"
#include <iostream>
#include <set>

using namespace cl;
namespace {
using Columns = Seq<DataColumnSidecar, Shape::Columns>;
constexpr auto usage =
    R"(column-sync CONFIG STATE STATE_ROOT BLOCK ENVELOPE KZG_SETUP SUBSET [SUBSET ...]
  [--expect-blobs FILE] [--expect-columns FILE] [--out-blobs FILE]

Supply a trusted pre-state, the next signed beacon block and its signed envelope.
Each SUBSET is a Beacon API SSZ list of column sidecars, served by its own
in-memory responder. Supply at least 64 distinct columns for a nonempty bid.
Output blob bytes are in commitment order. This offline replay neither executes
transactions nor contacts peers. Output paths must be new.
)";

void run(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return;
    }
    ensure(argc >= 8, usage);
    std::vector<fs::path> paths;
    fs::path blobs, columns, out;
    for (int i = 7; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (!arg.starts_with("--")) {
            paths.emplace_back(arg);
            continue;
        }
        ensure(++i < argc && *argv[i] && !std::string_view(argv[i]).starts_with("--"), usage);
        if (arg == "--expect-blobs" && blobs.empty())
            blobs = argv[i];
        else if (arg == "--expect-columns" && columns.empty())
            columns = argv[i];
        else if (arg == "--out-blobs" && out.empty())
            out = argv[i];
        else
            throw Invalid(usage);
    }
    ensure(!paths.empty() && paths.size() <= 128, "invalid subset count");
    set_threads(4);
    auto spec = read_network(text(argv[1]));
    auto state = load_state(spec, read_file(argv[2]));
    Options options;
    options.quiet = true;
    Chain chain(spec, state, options);
    ensure(hex(chain.root) == argv[3], "trusted state root mismatch");
    auto data = read_file(argv[4]);
    chain.fetch = [&](u64, const Root &) { return read_file(argv[5]); };
    chain.apply(data);
    const auto &s = chain.step.s;
    ensure(s.has(Fork::Gloas), "requires Gloas or later");
    chain.finish();
    ensure(chain.verified_envelopes == 1, "signed envelope required");
    const auto &block = decode<SignedBeaconBlock>(s, data).message;
    Kzg setup(argv[6]);
    std::vector<ColumnPeer> peers;
    usize total = 0;
    for (const auto &path : paths) {
        auto raw = read_file(path);
        ensure(raw.size() <= (64u << 20) - total, "column inputs exceed 64 MiB");
        total += raw.size();
        auto subset = decode<Columns>(s, raw);
        auto store = std::make_shared<ColumnResponder>(s, state.genesis_validators_root);
        store->add(block, chain.head, subset.items(), setup);
        auto &peer = peers.emplace_back();
        for (auto &c : subset)
            peer.indices.push_back(c.index);
        peer.exchange = [store](rpc::Protocol method, View request, const auto &send) {
            store->respond(method, request, send);
        };
    }
    auto result = sync_columns(s, state.genesis_validators_root, block, chain.head, peers, setup);
    ensure(result.rejected == 0, "column stream failed");
    Buffer decoded;
    for (const auto &blob : result.recovered.blobs)
        append(decoded, blob);
    if (!blobs.empty())
        ensure(decoded == read_file(blobs), "recovered blobs differ");
    if (!columns.empty()) {
        // The API can return columns in any order. Require a permutation
        // of every index and reproduce the original SSZ list byte for byte.
        const auto expected = read_file(columns);
        const auto order = decode<Columns>(s, expected);
        const auto &matrix = result.recovered.columns;
        ensure(order.size() == matrix.size(), "incomplete reference set");
        std::set<u64> seen;
        Columns rebuilt;
        for (const auto &c : order) {
            ensure(c.index < matrix.size() && seen.insert(c.index).second,
                   "duplicate or missing reference column");
            rebuilt.push_back(matrix[c.index]);
        }
        ensure(encode(s, rebuilt) == expected, "reconstructed sidecars differ");
    }
    if (!out.empty())
        publish(out, decoded);
    std::cout << "slot " << block.slot << " root " << hex(chain.head) << " state " << hex(chain.root)
              << " requests " << result.requests << " distinct " << result.recovered.distinct
              << " rebuilt " << result.recovered.columns.size() << " blobs "
              << result.recovered.blobs.size() << " blob_sha256 " << hex(sha256(decoded)) << "\n";
}
} // namespace
int main(int argc, char **argv) {
    try {
        run(argc, argv);
    } catch (const std::exception &e) {
        std::cerr << "column-sync: " << e.what() << "\n";
        return 1;
    }
}
