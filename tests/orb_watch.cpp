// SPDX-License-Identifier: GPL-3.0-only
// Synthetic clock and public read outcomes only. No beacon, keys or signing backend.
#include "cl/orb_watch.hpp"
#include <iostream>
#include <sstream>
#include <string>

namespace {
using namespace cl;
using Slots = std::vector<u64>;
constexpr u64 launch = 1000000;
constexpr u64 start(u64 slot) {
    return launch + slot * 12000;
}
struct Done {};
struct Stale : orb::Unavailable {
    using Unavailable::Unavailable;
};
enum class Result { Ok, Outage, Missing, Old, Journal, BadHead };
struct Round {
    u64 head, epoch;
    std::optional<u64> slot;
    Result result = Result::Ok;
};

struct Fixture {
    u64 now = launch;
    unsigned outages = 0, startups = 0;
    Slots polls, attempted, completed, waits;
    std::ostringstream log;

    void replay(const std::vector<Round> &rows, bool run = true) {
        auto startup = [&] {
            if (++startups <= outages)
                throw orb::Unavailable("startup timeout");
        };
        usize next = 0;
        auto poll = [&](std::optional<u64> last) {
            if (next == rows.size())
                throw Done{};
            auto row = rows[next++];
            if (row.result == Result::Outage)
                throw orb::Unavailable("node not ready");
            if (row.result == Result::BadHead)
                throw Invalid("wrong state root");
            auto epoch = orb::duty_epoch(row.head, run, last);
            ensure(epoch == row.epoch, "wrong scheduled epoch");
            polls.push_back(epoch);
            orb::Schedule schedule{epoch, {}};
            if (row.slot)
                schedule.duty = orb::Duty{*row.slot, 42, 1, 2, 5, 8};
            return schedule;
        };
        auto attempt = [&](const orb::Duty &duty) {
            ensure(duty == orb::Duty{duty.slot, 42, 1, 2, 5, 8}, "duty changed");
            attempted.push_back(duty.slot);
            auto result = rows.at(next - 1).result;
            if (result == Result::Missing)
                throw orb::Unavailable("missing same-slot block");
            if (result == Result::Old)
                throw Stale("stale attestation");
            if (result == Result::Journal)
                throw std::runtime_error("journal sync failed");
            completed.push_back(duty.slot);
            now = start(duty.slot) + 2000;
        };
        auto wait = [&](u64 until) {
            ensure(until > now && waits.size() < 100, "watch stalled");
            waits.push_back(until - now);
            now = until;
        };
        try {
            orb::watch(run, launch, startup, poll, attempt, [&] { return now; }, wait, log);
            ensure(!run && next == 1, "unexpected watch exit");
        } catch (const Done &) {
            ensure(run, "one-shot check continued");
        }
    }
};

template <class Exception, class F> void reject(const char *why, F f) {
    try {
        f();
    } catch (const Exception &e) {
        ensure(std::string_view(e.what()) == why, "wrong failure");
        return;
    }
    throw Invalid("missing failure");
}

void recovery() {
    Fixture f;
    f.outages = 8;
    Round busy{0, 0, {}, Result::Outage};
    std::vector<Round> rows(8, busy);
    rows.insert(rows.end(), {{42, 1, 44}, busy, {62, 2, 64}});
    f.replay(rows);
    ensure(f.startups == 9 && f.completed == Slots{44, 64}, "outage recovery failed");
    // Each read backs off independently, including the first refresh after success.
    Slots backoff{2000, 4000, 8000, 16000, 32000, 64000, 64000, 64000};
    Slots expected = backoff;
    expected.insert(expected.end(), backoff.begin(), backoff.end());
    expected.insert(expected.end(), {start(64) - 21000 - (start(44) + 2000), 2000,
                                     start(96) - 21000 - (start(64) + 2000)});
    ensure(f.waits == expected, "backoff cap or reset changed");
}

void missed() {
    Fixture f;
    // The first attempt fails before its slot starts. A lagging head still
    // assigns that future slot. A second attempt in this epoch is forbidden.
    f.replay({{0, 0, 31, Result::Missing},
              {29, 0, 31},
              {30, 1, 32, Result::Old},
              {62, 2, 64},
              {94, 3, {}},
              {126, 4, 128}});
    ensure(f.attempted == Slots{31, 32, 64, 128} && f.completed == Slots{64, 128},
           "repeated or lost duty after a missed slot");
    ensure(f.log.str() == "missed slot 31: missing same-slot block\nmissed slot 32: stale attestation\n",
           "missed duty not reported");
    ensure(f.waits[1] == 1000, "lagging head caused busy polling");
}

void boundary() {
    Fixture fresh;
    fresh.now = start(30);
    fresh.replay({{30, 0, 31}, {31, 1, 32}});
    ensure(fresh.completed == Slots{31, 32} && fresh.waits.front() == 1000, "lost adjacent duties");
    Fixture late;
    late.now = start(30);
    late.replay({{30, 0, 30}, {30, 1, 32}});
    ensure(late.attempted == Slots{32} && late.completed == Slots{32} &&
               late.log.str() == "missed slot 30: assignment arrived late\n",
           "late duty was attempted or hid the next epoch");
    Fixture last;
    last.now = start(31);
    last.replay({{31, 1, 32}});
    ensure(last.completed == Slots{32}, "lost first-slot duty");
}

void one_shot() {
    Fixture f;
    f.replay({{31, 0, 31}}, false);
    ensure(f.startups == 1 && f.attempted.empty() && f.waits.empty(), "check performed live work");
    Fixture off;
    off.outages = 1;
    reject<orb::Unavailable>("startup timeout", [&] { off.replay({}, false); });
    reject<orb::Unavailable>("node not ready", [&] { f.replay({{0, 0, {}, Result::Outage}}, false); });
    ensure(off.waits.empty() && f.waits.empty(), "one-shot failure retried");
}

void fatal() {
    Fixture f;
    reject<Invalid>("wrong state root", [&] { f.replay({{0, 0, {}, Result::BadHead}}); });
    reject<Invalid>("unexpected Orb duty epoch", [&] { f.replay({{0, 0, 32}}); });
    reject<std::runtime_error>("journal sync failed",
                               [&] { f.replay({{0, 0, 10, Result::Journal}, {30, 1, 32}}); });
    ensure(f.waits.empty() && f.attempted == Slots{10} && f.completed.empty(), "retried fatal error");
    orb::check_index({}, 0, 0);
    orb::check_index(45221, 45221, 45222);
    reject<Invalid>("unexpected Orb validator index", [] { orb::check_index(45221, 12, 45222); });
    reject<Invalid>("unexpected Orb validator index", [] { orb::check_index(45221, 45221, 45221); });
}
} // namespace

int main() {
    try {
        recovery();
        missed();
        boundary();
        one_shot();
        fatal();
        std::cout << "Orb watch recovery, missed duties, epoch boundaries and fatal errors passed\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "orb-watch-test: " << e.what() << '\n';
        return 1;
    }
}
