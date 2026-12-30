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

// Exchange with exactly one explicitly configured, signed UDP endpoint.
// Only a complete authenticated result may be imported. No recursive dials.
Result lookup(std::string_view seed, const Query &query);
} // namespace cl::discovery
