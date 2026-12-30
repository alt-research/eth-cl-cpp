// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "libp2p_io.hpp"

namespace cl::p2p {
// One active outbound /mplex/6.7.0 request. Optional peer requests are
// serviced synchronously while reading. The IO owner enforces the deadline.
// A wire or transport failure ends the session.
class Mplex {
    IO io_;
    InboundFactory incoming_;
    u64 stream_{};
    bool opened_{};
    mutable bool failed_{}, sent_close_{}, received_close_{};
    mutable usize remaining_{};
    // Keep each peer ID after close or reset to distinguish in-flight
    // messages from invalid reopens. IDs may overlap the local ID space.
    struct PeerStream {
        u64 id;
        InboundStream handler;
        usize received{}, sent{};
    };
    mutable std::vector<PeerStream> peers_;
    mutable usize peer_frames_{}, peer_bytes_{}, reply_bytes_{};

    void send(u64 id, u8 tag, View payload = {}) const;
    u64 number() const;
    void deliver(PeerStream &, View, bool eof) const;
    void inbound(u64 id, u8 tag, usize length) const;
    void next_frame() const;

  public:
    explicit Mplex(const IO &, InboundFactory incoming = {});
    Mplex(const Mplex &) = delete;
    Mplex &operator=(const Mplex &) = delete;
    // Reuse the session only after consuming the peer's close and
    // half-closing the local writer.
    void open();
    void write(View) const;
    void close_write() const;
    usize read(std::span<u8>) const;
    void read_exact(std::span<u8>) const;
};
} // namespace cl::p2p
