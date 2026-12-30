// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"

namespace cl::discovery {
inline constexpr usize max_neighbors = 16;
// Discovery v5.1 message-pt includes the type byte. The packet layer must
// authenticate incoming plaintext and bind the session to the remote ID.
Buffer ping(View request_id, u64 sequence);
Buffer findnode(View request_id, std::span<const u16> distances);
u64 read_pong(View plaintext, View expected_id);
struct Nodes {
    struct Record {
        Enr enr;
        std::string text;
    };
    u8 total;
    std::vector<Record> records;
};
// Returns one complete packet. The caller checks totals, duplicates and
// the overall result limit across all packets for the same request.
Nodes read_nodes(View plaintext, View expected_id, const Root &remote, std::span<const u16> distances);
// Logarithmic XOR distance, in discovery node ID byte order (big endian).
u16 distance(const Root &, const Root &);
} // namespace cl::discovery
