// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "libp2p_io.hpp"

namespace cl::p2p {
// Outbound /yamux/1.0.0 over an already negotiated byte stream. One caller,
// one request stream at a time. The IO owner enforces the session deadline.
// Discard this session after any wire error, reset or transport failure.
class Yamux {
    IO io_;
    u32 stream_{};
    mutable bool failed_{}, acknowledged_{}, sent_fin_{}, received_fin_{};
    mutable u32 send_credit_{}, receive_credit_{}, consumed_{};
    mutable Buffer pending_;
    mutable usize offset_{};

    // The peer may already have sent bytes when we decline an inbound stream.
    struct Refused {
        u32 id, remaining;
    };
    mutable std::vector<Refused> refused_;

    void send(u8 type, u16 flags, u32 id, u32 value, View payload = {}) const;
    void refuse(u8 type, u16 flags, u32 id, u32 value) const;
    void pump(bool need_credit) const;

  public:
    explicit Yamux(const IO &);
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
