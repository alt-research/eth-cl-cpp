// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "support.hpp"

namespace cl {
// Slot components are rounded to the nearest millisecond (phase0 fork choice).
// The envelope must arrive strictly before its deadline. A negative vote
// requires an observation at the later payload attestation deadline.
inline bool ptc_payload_present(const Spec &s, u64 elapsed_ms, std::optional<u64> envelope_ms,
                                bool blob_data_available) {
    auto due = [&](u64 bps) { return add(multiply(s.slot_duration_ms, bps), 5000) / 10000; };
    const auto payload_due = due(s.payload_due_bps);
    const auto vote_due = due(s.payload_attestation_due_bps);
    ensure(payload_due && payload_due <= vote_due && vote_due < s.slot_duration_ms &&
               elapsed_ms <= vote_due && (!envelope_ms || *envelope_ms <= elapsed_ms),
           "invalid PTC observation time");
    const bool present = envelope_ms && *envelope_ms < payload_due;
    ensure(elapsed_ms == vote_due || (present && blob_data_available),
           "premature negative PTC vote");
    return present;
}
} // namespace cl
