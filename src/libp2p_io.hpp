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
    std::string disconnect{};

    // A valid disconnect request ends the entire session. Preserve its
    // reason even if the other end has already closed the transport.
    void respond(auto send) const {
        if (disconnect.empty())
            return send();
        try {
            send();
        } catch (const Invalid &error) {
            throw Invalid(disconnect + " during reply: " + error.what());
        }
        throw Invalid(disconnect);
    }
};
using InboundStream = std::function<InboundReply(View, bool)>;
using InboundFactory = std::function<InboundStream()>;
} // namespace cl::p2p
