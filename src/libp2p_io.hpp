// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"
#include <functional>

namespace cl::p2p {
// write and read_exact either transfer the entire buffer or throw.
// The caller owns the underlying stream and enforces a shared deadline.
struct IO {
    std::function<void(View)> write;
    std::function<void(std::span<u8>)> read_exact;
};

// Each inbound stream has its own incremental decoder. A peer FIN can
// accompany the last bytes or arrive separately. Reset discards any reply.
struct InboundReply {
    Buffer data;
    bool finish = false, reset = false;
};
using InboundStream = std::function<InboundReply(View, bool)>;
using InboundFactory = std::function<InboundStream()>;
} // namespace cl::p2p
