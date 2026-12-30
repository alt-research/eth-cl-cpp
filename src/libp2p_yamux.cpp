// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p_yamux.hpp"

namespace cl::p2p {
namespace {
// go-yamux/v5 v5.1.0 spec.md, const.go and stream.go. WindowUpdate lengths
// are deltas, except on RST where go-yamux carries an error code.
constexpr u8 data = 0, window = 1, ping = 2, go_away = 3;
constexpr u16 syn = 1, ack = 2, fin = 4, rst = 8;
constexpr u32 initial_window = 256 * 1024, max_window = 16 * 1024 * 1024;
constexpr u32 bulk_window = 4 * 1024 * 1024;
constexpr usize header_size = 12, chunk = 16 * 1024;
// Each stream starts with 256 KiB of credit, including refused streams.
// Only one negotiated stream can receive more. Replies never need a refill.
constexpr usize inbound_ids = 64, active_limit = 8, message_limit = InboundQuota::control_limit;
static_assert(message_limit <= initial_window);

u32 word(const u8 *bytes) {
    return (u32(bytes[0]) << 24) | (u32(bytes[1]) << 16) | (u32(bytes[2]) << 8) | bytes[3];
}
void put(u8 *bytes, u32 n) {
    bytes[0] = u8(n >> 24);
    bytes[1] = u8(n >> 16);
    bytes[2] = u8(n >> 8);
    bytes[3] = u8(n);
}
} // namespace

Yamux::Yamux(const IO &io, InboundFactory incoming, bool allow_streaming)
    : io_(io), incoming_(std::move(incoming)), allow_streaming_(allow_streaming) {
    ensure(io_.write && io_.read_exact, "missing yamux transport");
}

void Yamux::send(u8 type, u16 flags, u32 id, u32 value, View payload) const {
    ensure(payload.size() <= chunk, "oversized yamux write");
    Bytes<header_size + chunk> frame;
    frame[0] = 0;
    frame[1] = type;
    frame[2] = u8(flags >> 8);
    frame[3] = u8(flags);
    put(frame.data() + 4, id);
    put(frame.data() + 8, value);
    std::copy(payload.begin(), payload.end(), frame.begin() + header_size);
    try {
        io_.write(View(frame).first(header_size + payload.size()));
    } catch (...) {
        failed_ = true;
        throw;
    }
}

void Yamux::open(Reply reply) {
    ensure(!failed_, "failed yamux session");
    ensure(!stream_ || (sent_fin_ && received_fin_ && pending_.empty()), "unfinished yamux stream");
    ensure(stream_ != UINT32_MAX, "exhausted yamux stream IDs");
    stream_ = stream_ ? stream_ + 2 : 1;
    acknowledged_ = sent_fin_ = received_fin_ = false;
    send_credit_ = initial_window;
    receive_limit_ = reply == Reply::Bulk ? bulk_window : initial_window;
    receive_credit_ = receive_limit_;
    consumed_ = 0;
    // SYN carries a delta over the implicit 256 KiB. Only the one active
    // outbound stream receives this credit. The peer sets our send limit.
    send(window, syn, stream_, receive_limit_ - initial_window);
}

void Yamux::write(View input) const {
    ensure(stream_ && !failed_ && !sent_fin_, "closed yamux writer");
    while (!input.empty()) {
        if (!send_credit_)
            pump(Wait::Credit);
        auto n = std::min({input.size(), usize(send_credit_), chunk});
        send(data, 0, stream_, u32(n), input.first(n));
        send_credit_ -= u32(n);
        input = input.subspan(n);
    }
}

void Yamux::close_write() const {
    ensure(stream_ && !failed_ && !sent_fin_, "closed yamux writer");
    send(window, fin, stream_, 0);
    sent_fin_ = true;
}

void Yamux::incoming_frame(u8 type, u16 flags, u32 id, u32 value) const {
    ensure(!(flags & ack), "unexpected inbound yamux ACK");
    auto it = std::ranges::find(inbound_, id, &Inbound::id);
    if (flags & syn) {
        ensure(it == inbound_.end(), "duplicate inbound yamux stream");
        ensure(inbound_.size() < inbound_ids, "too many inbound yamux streams");
        InboundStream handler;
        auto active = [](const Inbound &s) { return bool(s.handle); };
        if (incoming_ && usize(std::ranges::count_if(inbound_, active)) < active_limit)
            handler = incoming_();
        inbound_.push_back({id, initial_window, initial_window, std::move(handler)});
        it = inbound_.end() - 1;
        send(window, it->handle ? ack : rst, id, 0);
    }
    ensure(it != inbound_.end(), "unknown inbound yamux stream");
    auto reset = [&] {
        it->handle = {};
        send(window, rst, id, 0);
    };
    // A reset aborts the decoder without reporting a clean EOF. A DATA
    // reset still has a payload to drain; WindowUpdate's value is an error.
    if (flags == rst) {
        ensure(!it->handle || !it->quota.streaming, "inbound yamux stream reset");
        it->handle = {};
    }
    Buffer input;
    if (type == data) {
        ensure(value <= it->remaining, "inbound yamux window exceeded");
        it->remaining -= value;
        if (it->handle && !allow_streaming_ && initial_window - it->remaining > message_limit)
            reset();
        if (it->handle && value) {
            input.resize(value);
            io_.read_exact(input);
        } else {
            Bytes<4096> discard;
            while (value) {
                auto n = std::min(usize(value), discard.size());
                io_.read_exact(std::span(discard).first(n));
                value -= u32(n);
            }
        }
    } else if (it->handle) {
        ensure(value <= max_window - it->credit, "inbound yamux send window exceeded");
        it->credit += value;
    }
    if (flags & (fin | rst))
        it->remaining = 0;
    const bool eof = flags & fin;
    if (!it->handle || (input.empty() && !eof))
        return;
    View pending = input;
    do {
        auto size = it->quota.fragment(pending.size(), allow_streaming_);
        if (!size && !pending.empty())
            return reset();
        const bool last = eof && size == pending.size();
        auto reply = it->handle(pending.first(size), last);
        if (reply.reset || (last && !reply.finish) || reply.data.size() > message_limit - it->sent)
            return reset();
        it->quota.accept(size, reply, allow_streaming_, claimed_);
        pending = pending.subspan(size);
        // All replies together fit the initial send window, so this cannot
        // recursively pump frames or block an outbound RPC waiting for credit.
        ensure(reply.data.size() <= it->credit, "insufficient inbound yamux send credit");
        it->credit -= u32(reply.data.size());
        it->sent += reply.data.size();
        reply.respond([&] {
            View bytes = reply.data;
            while (!bytes.empty()) {
                auto n = std::min(chunk, bytes.size());
                send(data, 0, id, u32(n), bytes.first(n));
                bytes = bytes.subspan(n);
            }
            if (reply.finish) {
                it->handle = {};
                send(window, fin, id, 0);
            }
        });
    } while (it->handle && !pending.empty());
    if (it->handle && it->quota.streaming && it->remaining <= initial_window / 2) {
        // Credit only delivered bytes, never more than the entire session
        // allowance even if the peer uses every last byte of its window.
        auto target = std::min<usize>(initial_window, InboundQuota::stream_limit - it->quota.received);
        if (target > it->remaining) {
            send(window, 0, id, u32(target) - it->remaining);
            it->remaining = u32(target);
        }
    }
}

void Yamux::pump_inbound() const {
    pump(Wait::Inbound);
}

void Yamux::pump(Wait mode) const try {
    const bool inbound_only = mode == Wait::Inbound;
    if (inbound_only)
        ensure(stream_ && !failed_ && !sent_fin_ && pending_.empty(),
               "inactive or undrained yamux subscription");
    // Bound the number of control frames processed without making progress
    // on the caller's operation. The IO deadline also covers partial headers.
    for (usize i = 0; i < (inbound_only ? 1u : 256u); ++i) {
        Bytes<header_size> h;
        io_.read_exact(h);
        ensure(h[0] == 0 && h[1] <= go_away, "invalid yamux frame");
        u8 type = h[1];
        u16 flags = u16((u16(h[2]) << 8) | h[3]);
        u32 id = word(h.data() + 4), value = word(h.data() + 8);
        if (type == ping) {
            ensure(!id && (flags == syn || flags == ack), "invalid yamux ping");
            if (flags == syn)
                send(ping, ack, 0, value);
            continue;
        }
        if (type == go_away) {
            ensure(!id && !flags, "invalid yamux GOAWAY");
            throw MuxDisconnect("yamux GOAWAY (code " + std::to_string(value) + ")");
        }
        ensure(id && flags <= rst, "invalid yamux stream header");
        if (!(id & 1)) {
            incoming_frame(type, flags, id, value);
            continue;
        }
        if (id != stream_) {
            // A credit update may cross our final FIN on the previous stream.
            ensure(id < stream_ && type == window && (!flags || flags == rst), "wrong yamux stream");
            continue;
        }
        ensure(!(flags & syn), "wrong yamux SYN parity");
        if (flags == rst) {
            ensure(type == window || !value, "invalid yamux reset payload");
            throw MuxDisconnect("yamux stream reset (value " + std::to_string(value) + ")");
        }
        // GossipSub uses a separate stream in each direction. After
        // negotiation the peer may finish its unused write half, either
        // on a WindowUpdate or on an empty DATA frame. We still send GRAFT.
        ensure(!inbound_only || type == window || (!value && (flags & fin)),
               "unexpected data on yamux subscription");
        if (flags & ack) {
            ensure(!acknowledged_, "duplicate yamux ACK");
            acknowledged_ = true;
        }
        ensure(acknowledged_, "missing yamux ACK");
        ensure(!received_fin_ || (type == window && !flags), "yamux data after FIN");
        if (type == window) {
            ensure(value <= max_window - send_credit_, "yamux send window exceeded");
            send_credit_ += value;
        } else if (value) {
            ensure(value <= receive_credit_, "yamux receive window exceeded");
            receive_credit_ -= value;
            // While blocked on send credit we can receive a reply. Bound the
            // queue by unconsumed receive credit, independent of request size.
            if (pending_.size() + value > receive_limit_) {
                pending_.erase(pending_.begin(), pending_.begin() + offset_);
                offset_ = 0;
            }
            auto start = pending_.size();
            pending_.resize(start + value);
            io_.read_exact(std::span(pending_).subspan(start));
        }
        if (flags & fin)
            received_fin_ = true;
        if (mode == Wait::Credit ? send_credit_ != 0 : received_fin_ || !pending_.empty())
            return;
    }
    if (!inbound_only)
        throw Invalid("excess yamux control frames");
} catch (...) {
    failed_ = true;
    throw;
}

usize Yamux::read(std::span<u8> output) const {
    ensure(stream_ && !failed_, "closed yamux reader");
    if (output.empty())
        return 0;
    if (pending_.empty() && !received_fin_)
        pump(Wait::Reply);
    if (pending_.empty())
        return 0;
    auto n = std::min(output.size(), pending_.size() - offset_);
    std::copy_n(pending_.data() + offset_, n, output.data());
    offset_ += n;
    if (offset_ == pending_.size()) {
        offset_ = 0;
        pending_.clear();
    }
    // Return credit for bytes actually delivered, never just for enqueuing.
    consumed_ += u32(n);
    if (!received_fin_ && consumed_ >= receive_limit_ / 2) {
        send(window, 0, stream_, consumed_);
        receive_credit_ += consumed_;
        consumed_ = 0;
    }
    return n;
}

void Yamux::read_exact(std::span<u8> output) const {
    while (!output.empty()) {
        auto n = read(output);
        if (!n) {
            failed_ = true;
            throw Invalid("truncated yamux stream");
        }
        output = output.subspan(n);
    }
}
} // namespace cl::p2p
