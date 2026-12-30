// SPDX-License-Identifier: GPL-3.0-only
#include "cl/beacon_http.hpp"
#include "cl/light.hpp"
#include "cl/light_binary.hpp"
#include "cl/node.hpp"
#include "light_http.hpp"
#include <chrono>

namespace cl {
FinalityReader finality_reader(const std::string &source, const std::string &proof_source) {
    auto base = checked_beacon_base(source, "invalid HTTP(S) source for signed finality");
    if (!proof_source.empty()) {
        auto other = checked_beacon_base(proof_source, "invalid HTTP(S) finality source");
        ensure(!base.starts_with("https://") || other.starts_with("https://"),
               "--finality-source cannot downgrade HTTPS");
        base = std::move(other);
    }
    auto url = base + "/eth/v1/beacon/light_client/finality_update";
    return [url, http = std::make_shared<Http>()](const Spec &s, const BeaconState &anchor,
                                                  const Root &root) -> ProvenFinality {
        ensure(s.has(Fork::Altair) && !s.has(Fork::Izar) && anchor.latest_block_header.slot == anchor.slot &&
                   anchor.latest_block_header.state_root == Root{},
               "expected an Altair through Heze post-block anchor");
        // A single SSZ finality update has two light headers and a proof.
        // Never accept a JSON error, an unversioned reply or a range here.
        Http::Headers headers;
        auto raw = http->request(url, true, {}, {}, false, 45000, &headers, 64u << 10);
        light_http::check_type(headers, true);
        ensure(headers.consensus_version.has_value(), "missing Eth-Consensus-Version");
        auto schema = parse_fork(*headers.consensus_version);
        auto update = read_light_finality_ssz(s, schema, raw);

        // Use the local clock and the genesis time in the authenticated state.
        // The server cannot supply a clock or force an optimistic update.
        using namespace std::chrono;
        auto ms = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        ensure(ms >= 0 && u64(ms) / 1000 >= anchor.genesis_time && s.slot_duration_ms,
               "invalid finality clock");
        auto now = (u64(ms) - anchor.genesis_time * 1000) / s.slot_duration_ms;
        auto head = verified_finality(s, anchor, root, schema, update, now);
        return {head.beacon, update.signature_slot, update.sync_aggregate.sync_committee_bits.count()};
    };
}
} // namespace cl
