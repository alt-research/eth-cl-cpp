// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "enr.hpp"
#include <map>

namespace cl {
enum class PeerUpdate { Added, Replaced, Duplicate, Stale, Conflict, Full };
enum class PeerRole { Bootnode, Consensus, Custody };

struct PeerRecord {
    Enr enr;
    std::string text;
    bool conflicted = false;
    std::string conflict_text;
};

// An operator-supplied set of signed ENRs. Never evict a sequence watermark
// to admit another identity. Only add() can change the directory.
class PeerDirectory {
    friend struct PeerDirectoryFixture;
    usize bound;
    std::map<Root, PeerRecord> peers;

  public:
    static constexpr usize max_capacity = 65536;
    explicit PeerDirectory(usize capacity = 1024);
    usize capacity() const { return bound; }
    usize size() const { return peers.size(); }
    const std::map<Root, PeerRecord> &entries() const { return peers; }
    PeerUpdate add(std::string_view text);
    // Results borrow the directory. Reselect after updates or a clock change.
    std::vector<const PeerRecord *> select(PeerRole, const Spec &, u64 epoch, const Root &genesis,
                                           usize limit = max_capacity) const;
};
} // namespace cl
