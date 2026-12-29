// SPDX-License-Identifier: GPL-3.0-only
#include "cl/column_sync.hpp"
#include "cl/build_columns.hpp"

namespace cl {
namespace {
std::vector<DataColumnSidecar> fetch_checked(const Spec &s, const Root &genesis,
                                             const BeaconBlock &block, const Root &root,
                                             DataColumnsByRootIdentifier id,
                                             const RangeExchange &exchange, const Kzg &kzg,
                                             usize &received_bytes) {
    using enum rpc::Protocol;
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    // A Gloas sidecar contains a fixed index and slot, two SSZ offsets, a
    // block root, and exactly one 2048-byte cell and 48-byte proof per blob.
    auto bytes = 56 + keys.size() * (2048 + 48);
    ensure(bytes <= s.max_payload_size, "column exceeds network limit");
    const auto frame_limit = bytes + bytes / 6 + 64;
    rpc::Request request{ColumnsByRoot, rpc::Columns{std::move(id)}};
    auto wire = request.write(s);
    rpc::Response response(s, genesis, request);
    std::vector<DataColumnSidecar> pending;
    exchange(ColumnsByRoot, wire, [&](View packet) {
        ensure(packet.size() <= frame_limit, "oversize column chunk");
        received_bytes += packet.size();
        auto chunk = response.read(packet);
        auto column = std::get_if<DataColumnSidecar>(&chunk);
        ensure(packet.empty() && column && column->slot == block.slot &&
                   column->beacon_block_root == root && kzg.column(s, *column, keys),
               "invalid column response");
        pending.push_back(std::move(*column));
    });
    response.finish();
    return pending;
}
} // namespace
std::vector<DataColumnSidecar> fetch_columns(const Spec &s, const Root &genesis,
                                             const BeaconBlock &block, const Root &root,
                                             const ColumnPeer &peer, const Kzg &kzg,
                                             usize &received_bytes) {
    const auto n = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.size();
    check_column_block(s, block, root, n);
    ensure(n && peer.exchange && !peer.indices.empty() && peer.indices.size() <= s.number_of_columns &&
               s.max_payload_size && s.max_payload_size <= (64u << 20),
           "invalid column fetch bounds");
    DataColumnsByRootIdentifier id;
    id.block_root = root;
    std::vector<bool> requested(s.number_of_columns);
    for (auto index : peer.indices) {
        ensure(index < s.number_of_columns && !requested[index], "invalid column peer index");
        id.columns.push_back(index);
        requested[index] = true;
    }
    return fetch_checked(s, genesis, block, root, std::move(id), peer.exchange, kzg, received_bytes);
}

ColumnSyncResult sync_columns(const Spec &s, const Root &genesis, const BeaconBlock &block,
                              const Root &root, std::span<const ColumnPeer> peers, const Kzg &kzg) {
    const auto &keys = block.body.signed_execution_payload_bid.message.blob_kzg_commitments.items();
    check_column_block(s, block, root, keys.size());
    ColumnSyncResult result;
    if (keys.empty())
        return result;
    ensure(peers.size() <= 128 && !peers.empty() && s.max_payload_size &&
               s.max_payload_size <= (64u << 20),
           "invalid column sync bounds");
    const auto needed = s.number_of_columns / 2;
    std::vector<bool> have(s.number_of_columns);
    std::vector<DataColumnSidecar> accepted;
    accepted.reserve(needed);
    for (const auto &peer : peers) {
        if (accepted.size() == needed)
            break;
        ensure(peer.exchange && peer.indices.size() <= s.number_of_columns, "invalid column peer");
        DataColumnsByRootIdentifier id;
        id.block_root = root;
        auto requested = have;
        for (auto index : peer.indices) {
            ensure(index < s.number_of_columns, "invalid column peer index");
            if (!requested[index] && id.columns.size() < needed - accepted.size()) {
                id.columns.push_back(index);
                requested[index] = true;
            }
        }
        if (id.columns.empty())
            continue;
        std::vector<DataColumnSidecar> pending;
        ++result.requests;
        try {
            pending = fetch_checked(s, genesis, block, root, std::move(id), peer.exchange, kzg,
                                    result.received_bytes);
        } catch (const Invalid &) {
            // A corrupt or interrupted response never supplies a prefix.
            // The next peer can replace any column offered on this stream.
            ++result.rejected;
            continue;
        }
        for (auto &column : pending) {
            have.at(column.index) = true;
            accepted.push_back(std::move(column));
        }
    }
    ensure(accepted.size() == needed, "not enough authenticated columns");
    result.recovered = recover_columns(s, block, root, accepted, kzg);
    return result;
}
} // namespace cl
