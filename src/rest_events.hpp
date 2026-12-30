// SPDX-License-Identifier: GPL-3.0-only
// Private to rest_main.cpp, after the immutable checkpoint and socket types.
#pragma once

enum EventTopic : unsigned { HeadEvent = 1, FinalizedEvent = 2, HeadV2Event = 4 };

Response event_request(const Request &req) {
    if (!req.accepts("text/event-stream"))
        return Response::error(406, "Expected text/event-stream");
    auto query = req.query;
    ensure(!query.empty() && !query.ends_with('&'), "missing topics");
    Response response;
    while (!query.empty()) {
        auto list = split(query, "&");
        ensure(split(list, "=") == "topics" && !list.empty() && !list.ends_with(','),
               "invalid event topics");
        while (!list.empty()) {
            auto name = split(list, ",");
            unsigned topic = name == "head"                   ? HeadEvent
                             : name == "head_v2"              ? HeadV2Event
                             : name == "finalized_checkpoint" ? FinalizedEvent
                                                              : 0u;
            ensure(topic && !(response.event_topics & topic), "unsupported or repeated topic");
            response.event_topics |= topic;
        }
    }
    return response;
}

struct EventRecords {
    string head, head_v2, finalized;

    EventRecords(const Snapshot &previous, const Snapshot &next, const BeaconState &state) {
        const auto slots = next.spec.slots_per_epoch;
        const bool changed = next.block_root != previous.block_root;
        const auto epoch = next.header.slot / slots;
        const bool epoch_transition = previous.header.slot / slots < epoch;
        if (changed && next.attester_anchor != Root{} && next.proposer_anchor != Root{}) {
            Json data = {{"slot", to_string(next.header.slot)},
                         {"block", hex(next.block_root)},
                         {"state", hex(next.state_root)},
                         {"epoch_transition", epoch_transition},
                         {"previous_duty_dependent_root", hex(next.attester_anchor)},
                         {"current_duty_dependent_root", hex(next.proposer_anchor)},
                         {"execution_optimistic", next.head_optimistic}};
            head = "event: head\ndata: " + data.dump() + "\n\n";
        }

        const auto span = next.spec.slots_per_historical_root;
        const auto earliest = saturating_sub(next.slot, span);
        auto block = [&](u64 at) { return state.block_roots.at(at % span); };
        // The local view has the empty branch until the terminal envelope
        // passes every configured check. A subsequent child may still skip it.
        const bool completed = previous.pending_tip() && !next.head_envelope.empty();
        if (next.followed && (changed || completed)) {
            auto dependent = [&](u64 e) {
                const auto at = e ? e * slots - 1 : 0;
                return at < earliest || at >= next.slot ? Root{} : block(at);
            };
            const auto current = dependent(saturating_sub(epoch, 1));
            const auto next_epoch = dependent(epoch);
            if (current != Root{} && next_epoch != Root{}) {
                Json data = {{"slot", to_string(next.header.slot)},
                             {"block", hex(next.block_root)},
                             {"state", hex(next.state_root)},
                             {"payload_status", next.pending_tip() ? "empty" : "full"},
                             {"epoch_transition", epoch_transition},
                             {"current_epoch_dependent_root", hex(current)},
                             {"next_epoch_dependent_root", hex(next_epoch)},
                             {"execution_optimistic", next.head_optimistic}};
                Json wrapper = {{"version", names[usize(next.spec.fork)]}, {"data", std::move(data)}};
                head_v2 = "event: head_v2\ndata: " + wrapper.dump() + "\n\n";
            }
        }

        // This is the checkpoint of the replayed consensus state. The
        // upstream server labelling its tip as finalized isn't sufficient.
        const auto &cp = next.finalized;
        if (cp.epoch <= previous.finalized.epoch || cp.epoch > next.slot / slots || cp.root == Root{})
            return;
        auto slot = cp.epoch * slots;
        if (slot >= next.slot || slot < earliest || block(slot) != cp.root)
            return;
        // For skipped epoch boundaries, the finalized *block* post-state
        // precedes the boundary state. Never infer its slot past the ring.
        while (slot > earliest && block(slot - 1) == cp.root)
            --slot;
        if (slot && slot == earliest)
            return;
        const auto &root = state.state_roots.at(slot % span);
        if (root == Root{})
            return;
        auto fork = next.spec.fork_at(slot / slots);
        bool optimistic = fork >= Fork::Capella;
        // Only attest to execution in the portion of this signed history
        // covered by the local Engine, never an older trusted checkpoint.
        if (next.execution && slot >= next.execution->first_slot && !next.optimistic)
            optimistic = false;
        else if (fork == Fork::Bellatrix && next.merged) {
            // The historical ring alone cannot place the Merge within Bellatrix.
            if (previous.merged && previous.slot <= slot)
                optimistic = true;
            else if (previous.merged || previous.slot < slot)
                return;
        }
        Json data = {{"block", hex(cp.root)},
                     {"state", hex(root)},
                     {"epoch", to_string(cp.epoch)},
                     {"execution_optimistic", optimistic}};
        finalized = "event: finalized_checkpoint\ndata: " + data.dump() + "\n\n";
    }
};

// One dispatcher owns all event sockets. The publisher only appends immutable
// strings to a bounded ring. No subscription retains state bytes or an HTTP
// worker, and a lagging subscriber cannot delay publication or other readers.
class EventStreams {
    using Record = std::shared_ptr<const EventRecords>;
    static constexpr usize capacity = 8;
    static constexpr auto heartbeat = std::chrono::seconds(10);
    static constexpr auto lifetime = std::chrono::minutes(5);
    static constexpr string_view opened =
        "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\n"
        "Content-Type: text/event-stream\r\nX-Content-Type-Options: nosniff\r\n\r\n"
        ": subscribed\n\n";
    struct Reader {
        Socket socket{-1};
        unsigned topics{};
        u64 cursor{};
        Clock::time_point expires, ping;
    };
    std::array<Reader, capacity> readers;
    std::array<Record, capacity> history;
    u64 sequence = 0;
    std::mutex mutex;
    std::condition_variable ready;
    bool changed = false;

    // Each individual frame fits comfortably in a local socket buffer.
    // Never wait for a slow consumer. A short write ends this stream.
    static bool send_frame(int fd, string_view frame) {
        return frame.empty() ||
               send(fd, frame.data(), frame.size(), MSG_DONTWAIT) == ssize_t(frame.size());
    }
    static bool flush(Reader &r, const std::array<Record, capacity> &batch, usize count) {
        auto fd = r.socket.fd;
        char byte;
        auto n = recv(fd, &byte, 1, MSG_DONTWAIT | MSG_PEEK);
        if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            return false; // Closed socket, unexpected pipelined data, or I/O error.
        auto now = Clock::now();
        if (r.ping == Clock::time_point{}) {
            if (!send_frame(fd, opened))
                return false;
            r.ping = now + heartbeat;
        }
        for (usize i = 0; i < count; ++i) {
            const auto &record = *batch[i];
            if ((r.topics & HeadEvent) && !send_frame(fd, record.head))
                return false;
            if ((r.topics & HeadV2Event) && !send_frame(fd, record.head_v2))
                return false;
            if ((r.topics & FinalizedEvent) && !send_frame(fd, record.finalized))
                return false;
        }
        if (now < r.ping)
            return true;
        r.ping = now + heartbeat;
        return send_frame(fd, ": keepalive\n\n");
    }

  public:
    bool subscribe(Socket &peer, unsigned topics) {
        std::lock_guard guard(mutex);
        for (auto &r : readers) {
            if (r.socket.fd >= 0)
                continue;
            r.topics = topics;
            r.cursor = sequence;
            r.expires = Clock::now() + lifetime;
            r.ping = {};
            r.socket.fd = peer.fd;
            peer.fd = -1;
            changed = true;
            ready.notify_one();
            return true;
        }
        return false;
    }
    void publish(Record record) {
        std::lock_guard guard(mutex);
        history[sequence++ % capacity] = std::move(record);
        changed = true;
        ready.notify_one();
    }
    void run() {
        std::unique_lock guard(mutex);
        bool active = false;
        for (;;) {
            if (active)
                ready.wait_for(guard, std::chrono::milliseconds(250), [&] { return changed; });
            else
                ready.wait(guard, [&] { return changed; });
            changed = false;
            active = false;
            for (auto &r : readers) {
                if (r.socket.fd < 0)
                    continue;
                bool live = Clock::now() < r.expires && sequence - r.cursor <= capacity;
                if (live) {
                    std::array<Record, capacity> batch;
                    usize count = 0;
                    while (r.cursor != sequence)
                        batch[count++] = history[r.cursor++ % capacity];
                    // Only this dispatcher can release an occupied slot.
                    guard.unlock();
                    live = flush(r, batch, count);
                    guard.lock();
                }
                if (live)
                    active = true;
                else {
                    close(r.socket.fd);
                    r.socket.fd = -1;
                }
            }
        }
    }
};
