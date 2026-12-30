// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"
#include <memory>

namespace cl::discovery {
// One outbound discv5.1 exchange. The caller binds incoming datagrams to
// the peer endpoint, serializes access and discards the session on timeout.
class Session {
    struct State;
    std::unique_ptr<State> state;

  public:
    explicit Session(const Enr &remote);
    ~Session();
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;
    Root id() const;
    Buffer initiate();
    Buffer handshake(View whoareyou_packet, View plaintext);
    Buffer seal(View plaintext);
    Buffer open(View packet);
};
} // namespace cl::discovery
