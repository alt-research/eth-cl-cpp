// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"
#include <functional>

namespace cl::p2p {
// The peer explicitly terminated our stream or the authenticated session.
struct MuxDisconnect : Invalid {
    using Invalid::Invalid;
};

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
    // Only a negotiated receive protocol can opt into the larger budget.
    bool streaming = false;

    // A valid disconnect request ends the entire session. Preserve its
    // reason even if the other end has already closed the transport.
    void respond(auto send) const {
        if (disconnect.empty())
            return send();
        try {
            send();
        } catch (const Invalid &error) {
            throw MuxDisconnect(disconnect + " during reply: " + error.what());
        }
        throw MuxDisconnect(disconnect);
    }
};
using InboundStream = std::function<InboundReply(View, bool)>;
using InboundFactory = std::function<InboundStream()>;

// Allow the handler to negotiate from the prefix of a large DATA frame.
// Until negotiation succeeds, even an opted-in session may deliver at most
// the normal control budget. An ordinary session preserves frame boundaries.
struct InboundQuota {
    static constexpr usize control_limit = 64 << 10, stream_limit = 16 << 20;
    usize received{};
    bool streaming{};

    usize fragment(usize available, bool allow_streaming) const {
        auto left = (streaming ? stream_limit : control_limit) - received;
        if (!allow_streaming)
            return available <= left ? available : 0;
        return std::min({available, left, usize(8192)});
    }
    void accept(usize bytes, const InboundReply &reply, bool allow_streaming, bool &claimed) {
        if (reply.streaming && !streaming) {
            ensure(allow_streaming && !claimed, "unexpected inbound streaming protocol");
            claimed = streaming = true;
        }
        received += bytes;
    }
};
} // namespace cl::p2p
