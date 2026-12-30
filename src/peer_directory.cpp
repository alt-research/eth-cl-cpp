// SPDX-License-Identifier: GPL-3.0-only
#include "cl/peer_directory.hpp"
#include <utility>

namespace cl {
PeerDirectory::PeerDirectory(usize capacity) : bound(capacity) {
    ensure(capacity && capacity <= max_capacity, "invalid peer directory capacity");
}

PeerUpdate PeerDirectory::add(std::string_view text) {
    // Always authenticate before considering sequence, conflict or capacity.
    auto enr = Enr::parse(text);
    auto found = peers.find(enr.node_id);
    if (found == peers.end()) {
        if (peers.size() >= bound)
            return PeerUpdate::Full;
        peers.emplace(enr.node_id, PeerRecord{enr, std::string(text), false, {}});
        return PeerUpdate::Added;
    }
    auto &entry = found->second;
    if (enr.sequence < entry.enr.sequence)
        return PeerUpdate::Stale;
    if (enr.sequence > entry.enr.sequence) {
        // Stage the entire replacement before dropping either signed text.
        // In particular never carry a missing transport over from an old ENR.
        entry = PeerRecord{enr, std::string(text), false, {}};
        return PeerUpdate::Replaced;
    }
    if (text == entry.text || text == entry.conflict_text)
        return PeerUpdate::Duplicate;
    // Keep one signed witness to reproduce quarantine on reload. The first
    // two distinct records suffice, irrespective of any subsequent variants.
    if (!entry.conflicted) {
        entry.conflict_text = std::string(text);
        entry.conflicted = true;
    }
    return PeerUpdate::Conflict;
}

std::vector<const PeerRecord *> PeerDirectory::select(PeerRole role, const Spec &s, u64 epoch,
                                                       const Root &genesis, usize limit) const {
    ensure(role == PeerRole::Bootnode || role == PeerRole::Consensus || role == PeerRole::Custody,
           "unknown peer role");
    ensure(limit <= max_capacity, "invalid peer selection limit");
    std::vector<const PeerRecord *> preferred, current;
    if (!limit)
        return preferred;
    // Map iteration provides a stable node-ID tie break within each rank.
    for (const auto &[id, entry] : peers) {
        if (entry.conflicted)
            continue;
        const auto &e = entry.enr;
        if (role == PeerRole::Bootnode) {
            if ((e.ip && e.udp) || (e.ip6 && (e.udp6 || e.udp)))
                preferred.push_back(&entry);
        } else {
            if (!(e.ip && (e.tcp || e.quic)) && !(e.ip6 && (e.tcp6 || e.quic6 || e.tcp || e.quic)))
                continue;
            if (role == PeerRole::Custody &&
                (epoch < s.start_of(Fork::Fulu) || !enr_metadata_valid(e, s, epoch)))
                continue;
            switch (enr_match(e, s, epoch, genesis)) {
            case EnrMatch::Incompatible:
                continue;
            case EnrMatch::Current:
                if (current.size() < limit)
                    current.push_back(&entry);
                continue;
            case EnrMatch::CurrentAndNext:
                preferred.push_back(&entry);
                break;
            }
        }
        if (preferred.size() == limit)
            break;
    }
    auto count = std::min(limit - preferred.size(), current.size());
    preferred.insert(preferred.end(), current.begin(), current.begin() + count);
    return preferred;
}
} // namespace cl
