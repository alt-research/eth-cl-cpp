// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/reqresp.hpp"
#include "libp2p_io.hpp"

namespace cl::p2p {
// The control plane reports the same checked view as our first outbound
// Status. No incoming request can replace that handshake or select a branch.
// A mesh factory opts into advertising GossipSub and receives one stream
// per negotiated protocol. Its callbacks borrow the payload for each call.
InboundFactory control_streams(const Spec &network, const Root &genesis, u64 now,
                               rpc::Protocol method, View initial_status_request,
                               View public_identity, const std::function<u64()> &slot_clock = {},
                               InboundFactory mesh = {});
void check_status_head(const Spec &, const Root &genesis, u64 now, const wire::Status &local,
                       const wire::Status &remote);
} // namespace cl::p2p
