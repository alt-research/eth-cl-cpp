// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"

namespace cl {
// Finality and optimistic responses omit fields the verifier expects to
// have SSZ defaults. Use the schema at the attested slot for these fields.
template <class T> LightClientUpdate expand_light_update(const Spec &s, T short_update) {
    static_assert(std::is_same_v<T, LightClientFinalityUpdate> ||
                  std::is_same_v<T, LightClientOptimisticUpdate>);
    auto update = zero<LightClientUpdate>(s);
    update.attested_header = std::move(short_update.attested_header);
    update.sync_aggregate = std::move(short_update.sync_aggregate);
    update.signature_slot = short_update.signature_slot;
    if constexpr (std::is_same_v<T, LightClientFinalityUpdate>) {
        update.finalized_header = std::move(short_update.finalized_header);
        update.finality_branch = std::move(short_update.finality_branch);
    }
    return update;
}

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
