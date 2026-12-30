// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "spec.hpp"
#include <string>

namespace cl {
struct EnrForkId {
    Bytes<4> digest{}, next_version{};
    u64 next_epoch = FAR_FUTURE;
};
struct Enr {
    u64 sequence{};
    Bytes<33> public_key{};
    Root node_id{}; // Discovery byte order, not the little-endian SSZ uint256.
    std::optional<Bytes<4>> ip;
    std::optional<Bytes<16>> ip6;
    u16 tcp{}, tcp6{}, udp{}, udp6{}, quic{}, quic6{};
    std::optional<EnrForkId> eth2;
    Bytes<8> attnets{};
    // Izar removes the field, including an explicitly encoded zero.
    std::optional<u8> syncnets;
    std::optional<u64> custody_group_count;
    std::optional<Bytes<4>> next_fork_digest;

    // Verify the complete v4 identity and signature before returning any fields.
    static Enr read(View canonical_rlp);
    static Enr parse(std::string_view text);
    std::string peer_id() const;
    std::vector<std::string> multiaddrs() const;
    std::vector<std::string> discovery_addresses() const;
};

// A future schedule disagreement is advisory until the boundary. Discovery
// records without eth2 (e.g. UDP bootnodes) are not consensus candidates.
enum class EnrMatch { Incompatible, Current, CurrentAndNext };
EnrMatch enr_match(const Enr &, const Spec &, u64 epoch, const Root &genesis);
// Metadata checks are independent of fork preference and address policy.
// Scheduled Fulu requires custody metadata even before columns go live.
bool enr_metadata_valid(const Enr &, const Spec &, u64 epoch);
bool enr_custody_eligible(const Enr &, const Spec &, u64 epoch, const Root &genesis);
// Explicitly selected consensus peers only. An obsolete zero syncnets field
// on Izar can coexist with a usable index hint. Never use for discovery.
bool enr_explicit_custody_hint(const Enr &, const Spec &, u64 epoch, const Root &genesis);
} // namespace cl
