// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p_mplex.hpp"
#include <utility>

namespace cl::p2p {
namespace {
// go-mplex v0.7.0 multiplex.go and stream.go. The even tags come from
// the stream initiator, odd tags from the receiver. Both can own ID zero.
constexpr u8 new_stream = 0, receiver_data = 1, initiator_data = 2, receiver_close = 3,
             initiator_close = 4, receiver_reset = 5, initiator_reset = 6;
constexpr usize message_limit = 1 << 20, chunk = 4096 - 20;
constexpr usize peer_limit = InboundQuota::control_limit, session_limit = 2 * message_limit;
constexpr u64 last_id = (u64(1) << 60) - 1;
} // namespace

Mplex::Mplex(const IO &io, InboundFactory incoming, bool allow_streaming)
    : io_(io), incoming_(std::move(incoming)), allow_streaming_(allow_streaming) {
    ensure(io_.write && io_.read_exact, "missing mplex transport");
}

void Mplex::send(u64 id, u8 tag, View payload) const {
    ensure(id <= last_id && payload.size() <= chunk, "oversized mplex write");
    Bytes<chunk + 20> frame;
    usize pos = 0;
    auto append = [&](u64 n) {
        while (n >= 128) {
            frame[pos++] = u8(n | 128);
            n >>= 7;
        }
        frame[pos++] = u8(n);
    };
    append((id << 3) | tag);
    append(payload.size());
    std::copy(payload.begin(), payload.end(), frame.begin() + pos);
    try {
        io_.write(View(frame).first(pos + payload.size()));
    } catch (...) {
        failed_ = true;
        throw;
    }
}

void Mplex::open() {
    ensure(!failed_, "failed mplex session");
    if (opened_) {
        ensure(sent_close_ && received_close_, "unfinished mplex stream");
        ensure(stream_ < last_id, "exhausted mplex stream IDs");
        ++stream_;
    }
    opened_ = true;
    sent_close_ = received_close_ = false;
    // Match go-mplex NewNamedStream's default decimal stream name.
    const auto name = std::to_string(stream_);
    send(stream_, new_stream, {reinterpret_cast<const u8 *>(name.data()), name.size()});
}

void Mplex::write(View input) const {
    ensure(opened_ && !failed_ && !sent_close_, "closed mplex writer");
    while (!input.empty()) {
        const auto n = std::min(input.size(), chunk);
        send(stream_, initiator_data, input.first(n));
        input = input.subspan(n);
    }
}

void Mplex::close_write() const {
    ensure(opened_ && !failed_ && !sent_close_, "closed mplex writer");
    send(stream_, initiator_close);
    sent_close_ = true;
}

// Multiformats unsigned varints must be minimal and fit in 63 bits.
u64 Mplex::number() const {
    u64 value = 0;
    for (unsigned shift = 0; shift < 63; shift += 7) {
        Bytes<1> byte;
        io_.read_exact(byte);
        value |= u64(byte[0] & 127) << shift;
        if (byte[0] < 128) {
            ensure(!shift || byte[0], "nonminimal mplex varint");
            return value;
        }
    }
    throw Invalid("mplex varint overflow");
}

void Mplex::deliver(PeerStream &peer, View input, bool eof) const {
    auto reply = peer.handler(input, eof);
    if (reply.reset || (eof && !reply.finish) || reply.data.size() > peer_limit - peer.sent ||
        reply.data.size() > session_limit - reply_bytes_) {
        peer.handler = {};
        send(peer.id, receiver_reset);
        return;
    }
    peer.quota.accept(input.size(), reply, allow_streaming_, claimed_);
    peer.sent += reply.data.size();
    reply_bytes_ += reply.data.size();
    reply.respond([&] {
        View output(reply.data);
        while (!output.empty()) {
            auto n = std::min(output.size(), chunk);
            send(peer.id, receiver_data, output.first(n));
            output = output.subspan(n);
        }
        if (reply.finish) {
            peer.handler = {};
            send(peer.id, receiver_close);
        }
    });
}

void Mplex::inbound(u64 id, u8 tag, usize length) const {
    auto it = std::ranges::find(peers_, id, &PeerStream::id);
    if (tag == new_stream) {
        ensure(it == peers_.end(), "duplicate inbound mplex stream");
        ensure(peers_.size() < 64, "too many inbound mplex streams");
        peers_.push_back({id, {}});
        it = peers_.end() - 1;
    } else
        ensure(it != peers_.end(), "unknown inbound mplex stream");

    auto &peer = *it;
    // Mplex has no flow control. Only DATA for the negotiated stream gets
    // its own budget. Charge names, discarded bytes and in-flight fragments
    // of retired streams to the original session-wide control limits.
    if (peer.handler && peer.quota.streaming && tag == initiator_data) {
        ensure(++stream_frames_ <= 8192, "mplex streaming frame limit exceeded");
        ensure(length <= InboundQuota::stream_limit - peer.quota.received,
               "mplex streaming byte limit exceeded");
    } else {
        ensure(++peer_frames_ <= 4096, "mplex inbound frame limit exceeded");
        ensure(length <= session_limit - peer_bytes_, "mplex discard limit exceeded");
        peer_bytes_ += length;
    }
    if (tag == initiator_reset) {
        ensure(!peer.handler || !peer.quota.streaming, "inbound mplex stream reset");
        peer.handler = {};
        return;
    }
    if (tag == initiator_close) {
        if (peer.handler)
            deliver(peer, {}, true);
        return;
    }
    if (tag == initiator_data && peer.handler) {
        Buffer bytes;
        while (length && peer.handler) {
            auto n = peer.quota.fragment(length, allow_streaming_);
            if (!n) {
                peer.handler = {};
                send(id, receiver_reset);
                break;
            }
            bytes.resize(n);
            io_.read_exact(bytes);
            length -= n;
            deliver(peer, bytes, false);
        }
    }

    // Never deliver a stream name or payload belonging to a retired ID.
    Bytes<4096> discard;
    for (usize left = length; left;) {
        const auto n = std::min(left, discard.size());
        io_.read_exact(std::span(discard).first(n));
        left -= n;
    }
    if (tag == new_stream) {
        if (incoming_ && length <= peer_limit &&
            std::ranges::count_if(peers_, [](const auto &p) { return bool(p.handler); }) < 8)
            peer.handler = incoming_();
        if (!peer.handler)
            send(id, receiver_reset);
    }
}

void Mplex::next_frame(bool inbound_only) const {
    // Also bound control traffic without progress on our own request.
    for (usize i = 0; i < (inbound_only ? 1u : 256u); ++i) {
        const auto header = number();
        const auto id = header >> 3;
        const auto tag = u8(header & 7);
        ensure(tag <= initiator_reset, "invalid mplex tag");
        auto length = number();
        ensure(length <= message_limit, "oversized mplex message");
        ensure(tag <= initiator_data || !length, "invalid mplex control length");
        if (tag & 1) {
            // A delayed close or reset may refer to a completed request.
            if (id < stream_ && tag != receiver_data)
                continue;
            ensure(id == stream_, "wrong mplex stream");
            if (tag == receiver_reset)
                throw MuxDisconnect("mplex stream reset");
            // GossipSub publications arrive on the peer's separate stream.
            // Closing its unused write half leaves our writer available.
            ensure(!inbound_only || (tag == receiver_close && !received_close_),
                   "unexpected data or duplicate close on mplex subscription");
            if (tag == receiver_close) {
                received_close_ = true;
                return;
            }
            if (!length)
                continue;
            remaining_ = usize(length);
            return;
        }

        inbound(id, tag, usize(length));
    }
    if (!inbound_only)
        throw Invalid("excess mplex control frames");
}

void Mplex::pump_inbound() const try {
    ensure(opened_ && !failed_ && !sent_close_ && !remaining_,
           "inactive or undrained mplex subscription");
    next_frame(true);
} catch (...) {
    failed_ = true;
    throw;
}

usize Mplex::read(std::span<u8> output) const {
    ensure(opened_ && !failed_, "closed mplex reader");
    if (output.empty() || received_close_)
        return 0;
    try {
        if (!remaining_)
            next_frame(false);
        if (received_close_)
            return 0;
        // Read only the requested part. A single message can span several
        // Noise records, and a record can contain multiple mplex messages.
        const auto n = std::min(remaining_, output.size());
        io_.read_exact(output.first(n));
        remaining_ -= n;
        return n;
    } catch (...) {
        failed_ = true;
        throw;
    }
}

void Mplex::read_exact(std::span<u8> output) const {
    while (!output.empty()) {
        auto n = read(output);
        if (!n) {
            failed_ = true;
            throw Invalid("truncated mplex stream");
        }
        output = output.subspan(n);
    }
}
} // namespace cl::p2p
