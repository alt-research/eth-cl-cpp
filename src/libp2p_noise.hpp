// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "libp2p_io.hpp"
#include <memory>

namespace cl::p2p {
// Outbound /noise after multistream negotiation. The caller supplies the
// secp256k1 key from a verified ENR and negotiates the muxer after the XX
// handshake. No peer or session key is persisted.
class Noise {
    struct State;
    std::unique_ptr<State> state;

  public:
    Noise(const IO &io, const Bytes<33> &expected_key);
    ~Noise();
    Noise(const Noise &) = delete;
    Noise &operator=(const Noise &) = delete;
    // The marshalled public identity sent in this connection's handshake.
    View local_identity() const;
    void write(View) const;
    void read_exact(std::span<u8>) const;
};
} // namespace cl::p2p
