// SPDX-License-Identifier: GPL-3.0-only
#include "cl/column_sync.hpp"
#include "cl/column_responder.hpp"
#include <iostream>
#include <numeric>

using namespace cl;
void exercise_column_sync(const Spec &s, const Root &genesis, const BeaconBlock &block, const Root &root,
                          std::span<const DataColumnSidecar> full, const Kzg &kzg) {
    auto subset = [&](usize from, usize count) {
        std::vector<u64> ids(count);
        std::iota(ids.begin(), ids.end(), from);
        return ids;
    };
    ColumnResponder a(s, genesis), b(s, genesis);
    // No peer holds enough to recover, and nobody holds the reference column.
    a.add(block, root, full.subspan(1, 31), kzg);
    b.add(block, root, full.subspan(32, 33), kzg);
    auto peer = [](const ColumnResponder &server) {
        return [&server](rpc::Protocol method, View raw, const std::function<void(View)> &send) {
            server.respond(method, raw, send);
        };
    };
    ColumnPeer one{subset(1, 40), peer(a)};
    ColumnPeer two{subset(10, 55), peer(b)};
    auto reject = [&](std::span<const ColumnPeer> peers, std::string_view cause) {
        try {
            sync_columns(s, genesis, block, root, peers, kzg);
        } catch (const Invalid &e) {
            ensure(std::string_view(e.what()).find(cause) != std::string_view::npos,
                   "wrong column sync error");
            return;
        }
        throw Invalid("accepted incomplete column sync");
    };
    if (s.fork == Fork::Izar &&
        block.body.signed_execution_payload_bid.message.blob_kzg_commitments.size() == 1) {
        std::array insufficient{one, one};
        reject(insufficient, "not enough");
        ColumnPeer invalid{{128}, peer(b)};
        reject(std::span(&invalid, 1), "peer index");
    }
    // A reset and a bad proof invalidate that peer's entire response. The
    // replacement request must still include column 1 after a valid prefix.
    auto interrupted = [&](rpc::Protocol method, View bytes, const auto &send) {
        a.respond(method, bytes, [&](View chunk) {
            send(chunk);
            throw Invalid("interrupted column stream");
        });
    };
    auto corrupt = [&](rpc::Protocol method, View bytes, const auto &send) {
        auto q = rpc::Request::read(s, method, bytes);
        rpc::Response reply(s, genesis, q);
        send(reply.write(full[1]));
        auto bad = full[2];
        bad.kzg_proofs.edit(0)[0] ^= 1;
        send(reply.write(bad));
    };
    auto duplicate = [&](rpc::Protocol method, View bytes, const auto &send) {
        a.respond(method, bytes, [&](View chunk) {
            send(chunk);
            send(chunk);
        });
    };
    auto truncated = [&](rpc::Protocol method, View bytes, const auto &send) {
        a.respond(method, bytes, [&](View chunk) { send(chunk.first(chunk.size() - 1)); });
    };
    auto no_data = [](rpc::Protocol, View, const auto &) {};
    auto unneeded = [](rpc::Protocol, View, const auto &) {
        throw std::runtime_error("redundant peer request");
    };
    usize bytes = 3;
    auto partial = fetch_columns(s, genesis, block, root, {{1, 31, 32}, peer(a)}, kzg, bytes);
    ensure(bytes > 3 && partial.size() == 2 && partial[0] == full[1] && partial[1] == full[31],
           "fetched columns differ");
    auto before = bytes;
    for (const auto &bad : std::array<ColumnPeer, 4>{
             ColumnPeer{{}, unneeded}, {{1, 1}, unneeded}, {{128}, unneeded}, {{0}, {}}}) {
        try {
            fetch_columns(s, genesis, block, root, bad, kzg, bytes);
        } catch (const Invalid &) {
            ensure(bytes == before, "invalid request reached peer");
            continue;
        }
        throw Invalid("accepted invalid column request");
    }
    bool rejected = false;
    try {
        fetch_columns(s, genesis, block, root, {{1, 2}, corrupt}, kzg, bytes);
    } catch (const Invalid &) {
        rejected = true;
    }
    ensure(rejected && bytes > before, "corrupt peer response accepted or not counted");
    std::array<ColumnPeer, 9> choices{ColumnPeer{{1, 2}, interrupted},
                                      {{1, 2}, corrupt},
                                      {{1, 2}, duplicate},
                                      {{1, 2}, truncated},
                                      {{1, 2}, no_data},
                                      one,
                                      one,
                                      two,
                                      {{65}, unneeded}};
    auto synced = sync_columns(s, genesis, block, root, choices, kzg);
    ensure(synced.requests == 8 && synced.rejected == 4 && synced.received_bytes > 0 &&
               synced.recovered.distinct == 64 && std::ranges::equal(synced.recovered.columns, full),
           "partial peer recovery failed");
    std::cout << "Peer streams " << synced.requests << " rejected " << synced.rejected << " bytes "
              << synced.received_bytes << " exact reconstructed columns 128\n";
}
