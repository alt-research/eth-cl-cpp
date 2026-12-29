// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"

namespace cl {
// Beacon REST application/octet-stream bodies. For a single object, version
// comes from Eth-Consensus-Version. Short updates expand with SSZ defaults.
LightClientBootstrap read_light_bootstrap_ssz(const Spec &network, Fork version, View raw);
LightClientUpdate read_light_finality_ssz(const Spec &network, Fork version, View raw);
LightClientUpdate read_light_optimistic_ssz(const Spec &network, Fork version, View raw);

// A usable range must contain 1..128 updates. Validate framing and the
// attested-slot context here. The caller checks the requested periods and
// ordering, and LightStore authenticates proofs, signatures and the anchor.
std::vector<std::pair<Fork, LightClientUpdate>> read_light_range_ssz(const Spec &network,
                                                                     const Root &genesis, View raw);
} // namespace cl
