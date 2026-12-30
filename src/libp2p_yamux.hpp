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
    u32 stream_{};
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
    };
    mutable std::vector<Inbound> inbound_;

    void send(u8 type, u16 flags, u32 id, u32 value, View payload = {}) const;
    void incoming_frame(u8 type, u16 flags, u32 id, u32 value) const;
    void pump(bool need_credit) const;

  public:
    explicit Yamux(const IO &, InboundFactory incoming = {});
    Yamux(const Yamux &) = delete;
    Yamux &operator=(const Yamux &) = delete;
    // Call only after both FINs and after consuming the previous reply.
    void open();
    void write(View) const;
    void close_write() const;
    usize read(std::span<u8>) const;
    void read_exact(std::span<u8>) const;
};
} // namespace cl::p2p
