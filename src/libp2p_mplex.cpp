// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p_mplex.hpp"

namespace cl::p2p {
namespace {
// go-mplex v0.7.0 multiplex.go and stream.go. The even tags come from
// the stream initiator, odd tags from the receiver. Both can own ID zero.
constexpr u8 new_stream = 0, receiver_data = 1, initiator_data = 2, receiver_close = 3,
             initiator_close = 4, receiver_reset = 5, initiator_reset = 6;
constexpr usize message_limit = 1 << 20, chunk = 4096 - 20;
constexpr u64 last_id = (u64(1) << 60) - 1;
} // namespace

Mplex::Mplex(const IO &io) : io_(io) {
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

void Mplex::next_frame() const {
    // Mplex has no flow control. Bound both control traffic between reads
    // and total bytes discarded for unsolicited streams in this session.
    for (usize i = 0; i < 256; ++i) {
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
            ensure(tag != receiver_reset, "mplex stream reset");
            if (tag == receiver_close) {
                received_close_ = true;
                return;
            }
            if (!length)
                continue;
            remaining_ = usize(length);
            return;
        }

        // Refuse Identify and other peer-initiated streams. Account for the
        // name and any data sent before the peer can observe our reset.
        const bool known = std::ranges::find(refused_, id) != refused_.end();
        if (tag == new_stream) {
            ensure(!known, "duplicate inbound mplex stream");
            ensure(refused_.size() < 64, "too many inbound mplex streams");
            refused_.push_back(id);
        } else
            ensure(known, "unknown inbound mplex stream");
        ensure(length <= 2 * message_limit - discarded_, "mplex discard limit exceeded");
        discarded_ += usize(length);
        Bytes<4096> discard;
        while (length) {
            const auto n = std::min(usize(length), discard.size());
            io_.read_exact(std::span(discard).first(n));
            length -= n;
        }
        if (tag == new_stream)
            send(id, receiver_reset);
    }
    throw Invalid("excess mplex control frames");
}

usize Mplex::read(std::span<u8> output) const {
    ensure(opened_ && !failed_, "closed mplex reader");
    if (output.empty() || received_close_)
        return 0;
    try {
        if (!remaining_)
            next_frame();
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
