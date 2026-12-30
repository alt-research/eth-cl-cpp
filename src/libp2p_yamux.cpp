// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p_yamux.hpp"

namespace cl::p2p {
namespace {
// go-yamux/v5 v5.1.0 spec.md, const.go and stream.go. WindowUpdate lengths
// are deltas, except on RST where go-yamux carries an error code.
constexpr u8 data = 0, window = 1, ping = 2, go_away = 3;
constexpr u16 syn = 1, ack = 2, fin = 4, rst = 8;
constexpr u32 initial_window = 256 * 1024, max_window = 16 * 1024 * 1024;
constexpr usize header_size = 12, chunk = 16 * 1024;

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

Yamux::Yamux(const IO &io) : io_(io) {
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

void Yamux::open() {
    ensure(!failed_, "failed yamux session");
    ensure(!stream_ || (sent_fin_ && received_fin_ && pending_.empty()), "unfinished yamux stream");
    ensure(stream_ != UINT32_MAX, "exhausted yamux stream IDs");
    stream_ = stream_ ? stream_ + 2 : 1;
    acknowledged_ = sent_fin_ = received_fin_ = false;
    send_credit_ = receive_credit_ = initial_window;
    consumed_ = 0;
    // Request bytes may follow immediately, without waiting a round trip for ACK.
    send(window, syn, stream_, 0);
}

void Yamux::write(View input) const {
    ensure(stream_ && !failed_ && !sent_fin_, "closed yamux writer");
    while (!input.empty()) {
        if (!send_credit_)
            pump(true);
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

void Yamux::refuse(u8 type, u16 flags, u32 id, u32 value) const {
    ensure(!(flags & ack), "unexpected inbound yamux ACK");
    auto it = std::find_if(refused_.begin(), refused_.end(), [id](auto item) { return item.id == id; });
    if (flags & syn) {
        ensure(it == refused_.end(), "duplicate inbound yamux stream");
        ensure(refused_.size() < 64, "too many inbound yamux streams");
        refused_.push_back({id, initial_window});
        it = refused_.end() - 1;
        send(window, rst, id, 0);
    }
    ensure(it != refused_.end(), "unknown inbound yamux stream");
    // Drain only bytes permitted before our RST, including an unsolicited
    // Identify multistream handshake. Never return these bytes to the caller.
    if (type == data) {
        ensure(value <= it->remaining, "inbound yamux window exceeded");
        it->remaining -= value;
        Bytes<4096> discard;
        while (value) {
            auto n = std::min(usize(value), discard.size());
            io_.read_exact(std::span(discard).first(n));
            value -= u32(n);
        }
    }
    if (flags & (fin | rst))
        it->remaining = 0;
}

void Yamux::pump(bool need_credit) const try {
    // Bound the number of control frames processed without making progress
    // on the caller's operation. The IO deadline also covers partial headers.
    for (usize i = 0; i < 256; ++i) {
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
            throw Invalid("yamux GOAWAY");
        }
        ensure(id && flags <= rst, "invalid yamux stream header");
        if (!(id & 1)) {
            refuse(type, flags, id, value);
            continue;
        }
        if (id != stream_) {
            // A credit update may cross our final FIN on the previous stream.
            ensure(id < stream_ && type == window && (!flags || flags == rst), "wrong yamux stream");
            continue;
        }
        ensure(!(flags & syn), "wrong yamux SYN parity");
        if (flags == rst)
            throw Invalid("yamux stream reset (value " + std::to_string(value) + ")");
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
            if (pending_.size() + value > initial_window) {
                pending_.erase(pending_.begin(), pending_.begin() + offset_);
                offset_ = 0;
            }
            auto start = pending_.size();
            pending_.resize(start + value);
            io_.read_exact(std::span(pending_).subspan(start));
        }
        if (flags & fin)
            received_fin_ = true;
        if (need_credit ? send_credit_ != 0 : received_fin_ || !pending_.empty())
            return;
    }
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
        pump(false);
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
    if (!received_fin_ && consumed_ >= initial_window / 2) {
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
