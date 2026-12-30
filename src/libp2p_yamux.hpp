// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "libp2p_io.hpp"

namespace cl::p2p {
// Outbound /yamux/1.0.0 over an already negotiated byte stream. One caller,
// one outbound request at a time. While waiting for its response or credit,
// optionally serve small peer requests. The IO owner enforces the deadline.
// Discard after any wire error, outbound stream reset or transport failure.
class Yamux {
    IO io_;
    InboundFactory incoming_;
    bool allow_streaming_;
    mutable bool claimed_{};
    u32 stream_{}, receive_limit_{};
    mutable bool failed_{}, acknowledged_{}, sent_fin_{}, received_fin_{};
    mutable u32 send_credit_{}, receive_credit_{}, consumed_{};
    mutable Buffer pending_;
    mutable usize offset_{};

    // Retain IDs and unspent receive credit after a local FIN or reset.
    // Late frames must never create a new decoder or reach an outbound RPC.
    struct Inbound {
        u32 id, remaining, credit;
        InboundStream handle;
        usize sent{};
        InboundQuota quota{};
    };
    mutable std::vector<Inbound> inbound_;

    void send(u8 type, u16 flags, u32 id, u32 value, View payload = {}) const;
    void incoming_frame(u8 type, u16 flags, u32 id, u32 value) const;
    enum class Wait { Reply, Credit, Inbound };
    void pump(Wait) const;

  public:
    explicit Yamux(const IO &, InboundFactory incoming = {}, bool allow_streaming = false);
    Yamux(const Yamux &) = delete;
    Yamux &operator=(const Yamux &) = delete;
    // Call only after both FINs and after consuming the previous reply.
    enum class Reply { Control, Bulk };
    void open(Reply = Reply::Control);
    void write(View) const;
    void close_write() const;
    usize read(std::span<u8>) const;
    void read_exact(std::span<u8>) const;
    // After outbound subscription negotiation, serve exactly one frame.
    // The caller bounds the number of frames and enforces the deadline.
    void pump_inbound() const;
};
} // namespace cl::p2p
