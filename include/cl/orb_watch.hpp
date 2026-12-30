// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "spec.hpp"
#include <ostream>

namespace cl::orb {
struct Unavailable : std::runtime_error {
    using std::runtime_error::runtime_error;
};
struct Duty {
    u64 slot, index, committee, count, position, length;
    bool operator==(const Duty &) const = default;
};
struct Schedule {
    u64 epoch;
    std::optional<Duty> duty;
};

// At slot 30 a newly started watcher can still have a duty at slot 31.
// Check this epoch first, then refresh the next one near the boundary.
inline u64 duty_epoch(u64 head_slot, bool run, std::optional<u64> last) {
    auto epoch = head_slot / 32;
    auto offset = head_slot % 32;
    return epoch + (run && (offset == 31 || (offset == 30 && last && *last >= epoch)));
}

inline void check_index(std::optional<u64> expected, u64 index, u64 count) {
    ensure(!expected || (index < count && index == *expected), "unexpected Orb validator index");
}

// Retry only the read-only startup and schedule operations. The callback
// responsible for a duty, including any reservation, runs outside this loop.
template <class Start, class Poll, class Attempt, class Now, class Wait>
void watch(bool run, u64 genesis_ms, Start start, Poll poll, Attempt attempt, Now now, Wait wait,
           std::ostream &log) {
    auto read = [&](auto &request, auto... args) {
        u64 delay = 2000;
        for (;;) {
            try {
                return request(args...);
            } catch (const Unavailable &e) {
                if (!run)
                    throw;
                log << "beacon temporarily unavailable: " << e.what() << std::endl;
            }
            wait(now() + delay);
            delay = std::min<u64>(delay * 2, 64000);
        }
    };
    read(start);
    std::optional<u64> last;
    for (;;) {
        auto [epoch, duty] = read(poll, last);
        if (!run)
            return;
        ensure(epoch < (UINT64_MAX - genesis_ms) / (32 * 12000), "invalid Orb epoch");
        if (!last || epoch > *last) {
            // Even a missed duty consumes this epoch for scheduling. A stale
            // head or a wall clock correction must never repeat the attempt.
            last = epoch;
        } else {
            duty.reset();
        }
        if (duty) {
            ensure(duty->slot / 32 == epoch, "unexpected Orb duty epoch");
            if (now() >= genesis_ms + duty->slot * 12000) {
                log << "missed slot " << duty->slot << ": assignment arrived late" << std::endl;
            } else {
                try {
                    attempt(*duty);
                } catch (const Unavailable &e) {
                    log << "missed slot " << duty->slot << ": " << e.what() << std::endl;
                }
            }
        }
        auto wake = genesis_ms + (epoch + 1) * 32 * 12000 - 21000;
        wait(std::max<u64>(wake, now() + 1000));
    }
}
} // namespace cl::orb
