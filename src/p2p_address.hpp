// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"

namespace cl::p2p {
// A signed claim is not permission to route to a local or special-use
// destination. Loopback runs use a disjoint policy for both seed and replies.
inline bool allowed(const Bytes<4> &ip, bool loopback) {
    const auto [a, b, c, d] = ip;
    if (loopback)
        return ip == Bytes<4>{127, 0, 0, 1};
    return a && a != 10 && a != 127 && a < 224 &&
           !(a == 100 && b >= 64 && b <= 127) && !(a == 169 && b == 254) &&
           !(a == 172 && b >= 16 && b <= 31) &&
           !(a == 192 && (b == 168 || (!b && (c == 0 || c == 2)) || (b == 88 && c == 99))) &&
           !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
           !(a == 203 && !b && c == 113);
}
inline bool allowed(const Bytes<16> &ip, bool loopback) {
    if (loopback)
        return ip.back() == 1 && std::all_of(ip.begin(), ip.end() - 1, [](u8 b) { return !b; });
    // Only global unicast. Exclude 2001::/23, documentation and 6to4.
    return (ip[0] & 0xe0) == 0x20 &&
           !(ip[0] == 0x20 && ip[1] == 1 && (ip[2] < 2 || (ip[2] == 0x0d && ip[3] == 0xb8))) &&
           !(ip[0] == 0x20 && ip[1] == 2) &&
           !(ip[0] == 0x3f && (ip[1] & 0xf0) == 0xf0);
}
} // namespace cl::p2p
