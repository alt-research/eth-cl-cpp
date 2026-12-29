// SPDX-License-Identifier: GPL-3.0-only
#include "cl/light_binary.hpp"
#include "cl/light.hpp"

namespace cl {
namespace {
Spec schema(const Spec &network, Fork version) {
    ensure(version >= Fork::Altair && version <= Fork::Heze, "unsupported light client version");
    return network.at(version);
}
u64 checked_epoch(const Spec &s, const LightClientHeader &header) {
    ensure(s.slots_per_epoch, "invalid slots per epoch");
    const auto epoch = header.beacon.slot / s.slots_per_epoch;
    ensure(s.fork_at(epoch) == s.fork, "light client version disagrees with header slot");
    return epoch;
}
template <class T> LightClientUpdate partial(const Spec &s, View raw) {
    auto short_update = decode<T>(s, raw);
    checked_epoch(s, short_update.attested_header);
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
} // namespace

LightClientBootstrap read_light_bootstrap_ssz(const Spec &network, Fork version, View raw) {
    const auto s = schema(network, version);
    auto result = decode<LightClientBootstrap>(s, raw);
    checked_epoch(s, result.header);
    return result;
}
LightClientUpdate read_light_finality_ssz(const Spec &network, Fork version, View raw) {
    return partial<LightClientFinalityUpdate>(schema(network, version), raw);
}
LightClientUpdate read_light_optimistic_ssz(const Spec &network, Fork version, View raw) {
    return partial<LightClientOptimisticUpdate>(schema(network, version), raw);
}
std::vector<std::pair<Fork, LightClientUpdate>> read_light_range_ssz(const Spec &network,
                                                                     const Root &genesis, View raw) {
    ensure(!raw.empty(), "empty light client update range");
    std::vector<std::pair<Fork, LightClientUpdate>> result;
    while (!raw.empty()) {
        ensure(result.size() < 128, "too many light client updates");
        // Beacon REST prefixes each digest + SSZ payload with its combined
        // little-endian byte length. Check before narrowing or slicing.
        ensure(raw.size() >= 8, "truncated light client chunk length");
        const auto length = decode<u64>(network, raw.first(8));
        raw = raw.subspan(8);
        ensure(length > 4 && length <= raw.size(), "invalid light client chunk length");
        const auto chunk = raw.first(usize(length));
        raw = raw.subspan(chunk.size());
        const auto context = decode<Bytes<4>>(network, chunk.first(4));
        const auto fork = digest_fork(network, context, genesis);
        const auto s = schema(network, fork);
        auto update = decode<LightClientUpdate>(s, chunk.subspan(4));
        const auto epoch = checked_epoch(s, update.attested_header);
        // Multiple BPO contexts can map to the same SSZ schema. Check the
        // precise digest for the attested slot, which may precede a rotation.
        ensure(fork_digest(network, epoch, genesis) == context, "wrong light client fork digest");
        result.emplace_back(fork, std::move(update));
    }
    return result;
}
} // namespace cl
