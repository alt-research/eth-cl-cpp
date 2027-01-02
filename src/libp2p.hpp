// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"
#include "cl/range_sync.hpp"
#include "libp2p_io.hpp"
#include <memory>
#include <set>

namespace cl::p2p {
// Only requesters that opt into directory selection may dial cached
// identities without an explicit --peer-id list.
struct Targets {
    fs::path cache;
    std::vector<std::string> records, ids;
    bool loopback = false;
    bool allow_cache_selection = false;

    bool automatic() const { return allow_cache_selection && !cache.empty() && ids.empty(); }
    bool enabled() const { return !records.empty() || !ids.empty() || automatic(); }
    void validate() const;
    enum class Selection { Consensus, Custody, ProofThenCustody };
    // Automatic selection skips reserved node IDs before filling either
    // pool. Explicit lists are all-or-nothing and checked on reservation.
    std::vector<Enr> resolve(const Spec &, u64 epoch, const Root &genesis,
                             Selection = Selection::Consensus, usize proof_peers = 1,
                             const std::set<Root> &excluded = {},
                             usize limit = 1 + RangeSyncOptions::max_sync_peers,
                             usize custody_rounds = 1) const;
};

// A lazy, single-connection requester. sync_range validates the trusted
// checkpoint before its initial Status and chooses among known identities.
RangeExchange requester(const Enr &peer, bool loopback, u64 timeout_ms,
                        const Spec &network, const Root &genesis, u64 now,
                        std::function<u64()> slot_clock = {}, InboundFactory mesh = {},
                        u64 dial_timeout_ms = 0);
// For light bootstraps and backfill, check compatibility before the first
// data request. Range sync has its own target and ancestry checks. A live
// clock is sampled at receipt, with the original fork and digest pinned.
void handshake(const RangeExchange &, const Spec &, const Root &genesis, u64 now,
               wire::Status local, const std::function<u64()> &slot_clock = {});

// GossipSub uses separate unidirectional streams on the same authenticated
// connection. The callbacks run synchronously, never from a second thread.
struct MeshStream {
    std::function<void(View, bool)> receive;
    std::function<Buffer()> next_write;
    std::function<bool()> complete;
};
// One Status exchange, one pair of streams and one shared receive budget.
// The caller drains the ready publication before asking for the next one.
class MeshConnection {
    struct Impl;
    std::unique_ptr<Impl> impl_;

  public:
    MeshConnection(const Enr &, bool loopback, u64 timeout_ms, const Spec &, const Root &genesis,
                   u64 slot, wire::Status, MeshStream, std::function<u64()> slot_clock);
    ~MeshConnection();
    void poll();
};
} // namespace cl::p2p
