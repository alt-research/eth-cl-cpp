// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "enr.hpp"

namespace cl::discovery {
struct Query {
    // A single deadline covers the challenge, PONG and all NODES replies.
    u64 timeout_ms = 2000;
    std::vector<u16> distances{0};
    bool loopback_only = false;
};

struct Result {
    Root node_id{};
    u64 sequence{};
    usize packets{};
    std::vector<std::string> records;
};

// Validate the whole operator-specified batch before sending any datagram.
// The returned records are for checking sequence numbers against a snapshot.
inline constexpr usize max_seeds = 8;
bool allowed_seed(const Enr &, bool loopback);
std::vector<Enr> checked_seeds(std::span<const std::string> seeds, const Query &query);
// Compare the actual UDP destinations chosen for validated records.
bool contains_endpoint(std::span<const Enr> contacts, const Enr &candidate);

// Exchange with exactly one signed UDP endpoint. Only a complete
// authenticated result may be imported. This call never follows relays.
Result lookup(std::string_view seed, const Query &query);
} // namespace cl::discovery
