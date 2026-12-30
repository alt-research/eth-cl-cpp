// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "libp2p_io.hpp"

namespace cl::p2p {
// Outbound /mplex/6.7.0 with one caller and one active request. The IO
// owner enforces the deadline. A wire or transport failure ends the session.
class Mplex {
    IO io_;
    u64 stream_{};
    bool opened_{};
    mutable bool failed_{}, sent_close_{}, received_close_{};
    mutable usize remaining_{};
    mutable std::vector<u64> refused_;
    mutable usize discarded_{};

    void send(u64 id, u8 tag, View payload = {}) const;
    u64 number() const;
    void next_frame() const;

  public:
    explicit Mplex(const IO &);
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
