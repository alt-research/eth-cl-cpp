// SPDX-License-Identifier: GPL-3.0-only
#include "discovery_messages.hpp"
#include <bit>
#include <bitset>

namespace cl::discovery {
namespace {
// Largest ordinary packet less the masking IV, static header, sender ID
// and authentication tag. A handshake has a smaller packet-layer budget.
constexpr usize max_plaintext = 1280 - 16 - 23 - 32 - 16;
using Distances = std::bitset<257>;

Distances requested(std::span<const u16> distances) {
    Distances mask;
    ensure(!distances.empty() && distances.size() <= mask.size(), "invalid FINDNODE distance count");
    for (auto d : distances) {
        ensure(d < mask.size() && !mask[d], "invalid or duplicate FINDNODE distance");
        mask.set(d);
    }
    return mask;
}

void put_number(Buffer &out, u64 n) {
    if (n && n < 128) {
        out.push_back(u8(n));
        return;
    }
    auto length = (std::bit_width(n) + 7) / 8;
    out.push_back(u8(0x80 + length));
    while (length)
        out.push_back(u8(n >> (8 * --length)));
}

void put_list(Buffer &out, View payload) {
    auto size = payload.size();
    ensure(size <= max_plaintext, "oversized discovery list");
    if (size < 56)
        out.push_back(u8(0xc0 + size));
    else {
        out.push_back(size < 256 ? 0xf8 : 0xf9);
        if (size >= 256)
            out.push_back(u8(size >> 8));
        out.push_back(u8(size));
    }
    out.insert(out.end(), payload.begin(), payload.end());
}

Buffer fields(View id) {
    ensure(id.size() <= 8, "oversized discovery request ID");
    Buffer out;
    out.reserve(18);
    // Request IDs are byte strings. The empty ID and a single zero differ.
    if (id.size() != 1 || id.front() >= 128)
        out.push_back(u8(0x80 + id.size()));
    if (!id.empty())
        out.insert(out.end(), id.begin(), id.end());
    return out;
}

Buffer message(u8 type, View body) {
    Buffer out;
    out.reserve(body.size() + 4);
    out.push_back(type);
    put_list(out, body);
    ensure(out.size() <= max_plaintext, "oversized discovery message");
    return out;
}

View take(View &input, usize length) {
    ensure(length <= input.size(), "truncated discovery RLP");
    auto raw = input.first(length);
    input = input.subspan(length);
    return raw;
}

u64 number(View raw) {
    ensure(raw.size() <= 8 && (raw.empty() || raw.front()), "invalid discovery integer");
    u64 value = 0;
    for (auto b : raw)
        value = (value << 8) | b;
    return value;
}

View item(View &input, bool list = false) {
    ensure(!input.empty(), "missing discovery field");
    auto tag = input.front();
    ensure((tag >= 0xc0) == list, "wrong discovery RLP type");
    if (tag < 128)
        return take(input, 1);
    input = input.subspan(1);
    usize length = tag - (list ? 0xc0 : 0x80);
    if (length > 55) {
        // No canonical length inside the packet can require a third byte.
        ensure(length <= 57, "oversized discovery RLP length");
        length = number(take(input, length - 55));
        ensure(length >= 56, "noncanonical discovery RLP length");
    }
    auto value = take(input, length);
    ensure(list || length != 1 || value.front() >= 128, "noncanonical discovery RLP byte");
    return value;
}

View response(View plain, u8 type, View expected) {
    ensure(expected.size() <= 8, "oversized discovery request ID");
    ensure(!plain.empty() && plain.size() <= max_plaintext && plain.front() == type,
           "invalid discovery response type or size");
    plain = plain.subspan(1);
    auto body = item(plain, true);
    ensure(plain.empty(), "trailing discovery response bytes");
    ensure(std::ranges::equal(item(body), expected), "wrong discovery request ID");
    return body;
}

std::string enr_text(View raw) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out = "enr:";
    out.reserve(4 + (raw.size() * 8 + 5) / 6);
    u32 bits = 0, count = 0;
    for (auto byte : raw) {
        bits = (bits << 8) | byte;
        count += 8;
        while (count >= 6) {
            count -= 6;
            out.push_back(alphabet[(bits >> count) & 63]);
        }
    }
    if (count)
        out.push_back(alphabet[(bits << (6 - count)) & 63]);
    return out;
}
} // namespace

Buffer ping(View request_id, u64 sequence) {
    auto body = fields(request_id);
    put_number(body, sequence);
    return message(1, body);
}

Buffer findnode(View request_id, std::span<const u16> distances) {
    auto body = fields(request_id);
    requested(distances);
    Buffer list;
    list.reserve(3 * distances.size());
    for (auto d : distances)
        put_number(list, d);
    put_list(body, list);
    return message(3, body);
}

u64 read_pong(View plaintext, View expected_id) {
    auto body = response(plaintext, 2, expected_id);
    auto sequence = number(item(body));
    auto ip = item(body);
    ensure(ip.size() == 4 || ip.size() == 16, "invalid PONG IP length");
    ensure(number(item(body)) <= UINT16_MAX, "invalid PONG port");
    ensure(body.empty(), "trailing PONG fields");
    return sequence;
}

u16 distance(const Root &a, const Root &b) {
    for (usize i = 0; i < a.size(); ++i) {
        auto difference = unsigned(a[i] ^ b[i]);
        if (difference)
            return u16((a.size() - 1 - i) * 8 + std::bit_width(difference));
    }
    return 0;
}

Nodes read_nodes(View plaintext, View expected_id, const Root &remote, std::span<const u16> distances) {
    auto mask = requested(distances);
    auto body = response(plaintext, 4, expected_id);
    auto total = number(item(body));
    // The wire count is a number of datagrams, not ENRs. A responder
    // may send one signed record per packet, including its own at distance 0.
    ensure(total >= 1 && total <= max_neighbors + usize(mask[0]), "invalid NODES response total");
    auto list = item(body, true);
    ensure(body.empty(), "trailing NODES fields");
    ensure(!list.empty() || total == 1, "empty multipart NODES response");
    // Parse the outer list before verifying records. An ENR is a nested
    // RLP list, including its own prefix, never a string containing RLP.
    std::array<View, max_neighbors> records{};
    usize count = 0;
    while (!list.empty()) {
        ensure(count < records.size(), "too many ENRs in NODES");
        auto before = list;
        item(list, true);
        records[count++] = before.first(before.size() - list.size());
    }
    Nodes result{u8(total), {}};
    result.records.reserve(count);
    std::array<Root, max_neighbors> seen{};
    for (usize i = 0; i < count; ++i) {
        auto enr = Enr::read(records[i]);
        ensure(mask[distance(remote, enr.node_id)], "unrequested NODES distance");
        auto end = seen.begin() + i;
        ensure(std::find(seen.begin(), end, enr.node_id) == end, "duplicate NODES identity");
        seen[i] = enr.node_id;
        result.records.push_back({enr, enr_text(records[i])});
    }
    return result;
}
} // namespace cl::discovery
