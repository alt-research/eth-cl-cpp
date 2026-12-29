// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"
#include <optional>
namespace cl::wire {
// From Altair onward the topic is included in the message ID.
Bytes<20> gossip_id(const Spec &, std::string_view topic, View raw);

// Complete req/resp frames, without libp2p stream negotiation. Handle a
// sequence of response chunks by consuming one payload from the span at a time.
u32 checksum(View);
Buffer frame(View);
Buffer unframe(View &input, usize length);
Buffer payload(View &input, usize minimum, usize maximum);
// The source must not alias the destination, which can grow.
void append_message(Buffer &, View, usize limit);
Buffer message(View, usize limit);
Buffer request(View, usize minimum, usize maximum);
struct Status {
    Bytes<4> fork_digest{};
    Root finalized_root{};
    u64 finalized_epoch{};
    Root head_root{};
    u64 head_slot{};
    std::optional<u64> earliest_available_slot;
    static Status read(View, bool v2);
    Buffer encode() const;
};
struct Metadata {
    u64 seq_number{};
    Bytes<8> attnets{};
    u8 syncnets{};
    u64 custody_group_count{};
    static Metadata read(View, unsigned version);
    Buffer encode(unsigned version) const;
};
struct BlocksByRange {
    u64 start_slot, count, step;
    static BlocksByRange read(View, u64 limit);
    Buffer encode() const;
};
} // namespace cl::wire
