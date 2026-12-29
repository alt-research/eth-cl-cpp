// SPDX-License-Identifier: GPL-3.0-only
// SSZ-snappy strategy from consensus-specs/phase0/p2p-interface.md.
// Framing and validation follow the Snappy framing format and eth-cl-rattle.
#include "cl/wire.hpp"
#include "cl/ssz.hpp"
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32) && !defined(CL_PORTABLE_CRC)
#include <arm_acle.h>
#define CL_CRC_ARM
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(CL_PORTABLE_CRC)
#include <nmmintrin.h>
#define CL_CRC_SSE
#endif
namespace cl::wire {
namespace {
constexpr Bytes<10> id{255, 6, 0, 0, 's', 'N', 'a', 'P', 'p', 'Y'};
constexpr usize frame_limit = 65536;
View consume(View &input, usize length) {
    ensure(input.size() >= length, "truncated stream");
    auto part = input.first(length);
    input = input.subspan(length);
    return part;
}
template <class T> T take(View &in) {
    T out;
    auto raw = consume(in, sizeof(T));
    std::memcpy(&out, raw.data(), sizeof(T));
    return out;
}
void put(Buffer &out, u64 n) {
    append(out, {reinterpret_cast<const u8 *>(&n), 8});
}
u64 varint(View &in) {
    u64 value = 0;
    for (unsigned i = 0; i < 10; ++i) {
        auto b = take<u8>(in);
        ensure(i < 9 || b <= 1, "length overflow");
        value |= u64(b & 127) << (i * 7);
        if (!(b & 128))
            return value;
    }
    throw Invalid("overlong varint");
}
} // namespace
Bytes<20> gossip_id(const Spec &s, std::string_view topic, View raw) {
    ensure(s.max_payload_size <= UINT32_MAX &&
               raw.size() <= 32 + s.max_payload_size + s.max_payload_size / 6,
           "oversized gossip message");
    Buffer seed, plain;
    bool valid = false;
    try {
        plain = unsnappy(raw, s.max_payload_size);
        valid = true;
    } catch (const Invalid &) {
        // Invalid streams use a separate domain and the original bytes.
    }
    append(seed, valid ? s.message_domain_valid_snappy : s.message_domain_invalid_snappy);
    if (s.has(Fork::Altair)) {
        put(seed, topic.size());
        append(seed, {reinterpret_cast<const u8 *>(topic.data()), topic.size()});
    }
    append(seed, valid ? View(plain) : raw);
    Bytes<20> id;
    std::copy_n(sha256(seed).begin(), id.size(), id.begin());
    return id;
}
namespace {
#if defined(CL_CRC_ARM) || defined(CL_CRC_SSE)
#ifdef CL_CRC_SSE
__attribute__((target("sse4.2")))
#endif
u32 fast_crc(View x) {
    u32 crc = UINT32_MAX;
    while (x.size() >= 8) {
        u64 word;
        std::memcpy(&word, x.data(), 8);
#ifdef CL_CRC_ARM
        crc = __crc32cd(crc, word);
#else
        crc = u32(_mm_crc32_u64(crc, word));
#endif
        x = x.subspan(8);
    }
    for (auto b : x)
#ifdef CL_CRC_ARM
        crc = __crc32cb(crc, b);
#else
        crc = _mm_crc32_u8(crc, b);
#endif
    return crc;
}
#endif
u32 crc32c(View x) {
#ifdef CL_CRC_ARM
    return fast_crc(x);
#else
#ifdef CL_CRC_SSE
    if (__builtin_cpu_supports("sse4.2"))
        return fast_crc(x);
#endif
    static constexpr auto table = [] {
        std::array<u32, 256> values{};
        for (u32 i = 0; i < 256; ++i) {
            auto c = i;
            for (usize j = 0; j < 8; ++j)
                c = (c >> 1) ^ ((c & 1) ? 0x82f63b78U : 0U);
            values[i] = c;
        }
        return values;
    }();
    u32 crc = UINT32_MAX;
    for (auto b : x)
        crc = table[(b ^ crc) & 255] ^ (crc >> 8);
    return crc;
#endif
}
usize framed_size(usize n) {
    return n ? id.size() + n + 8 * ((n + frame_limit - 1) / frame_limit) : 0;
}
void append_frame(Buffer &out, View data) {
    if (data.empty())
        return;
    append(out, id);
    while (!data.empty()) {
        auto part = consume(data, std::min(data.size(), frame_limit));
        put(out, 1 | ((part.size() + 4) << 8) | (u64(checksum(part)) << 32));
        append(out, part);
    }
}
} // namespace
u32 checksum(View x) {
    return std::rotr(~crc32c(x), 15) + 0xa282ead8U;
}
Buffer frame(View data) {
    Buffer out;
    out.reserve(framed_size(data.size()));
    append_frame(out, data);
    return out;
}
Buffer unframe(View &input, usize length) {
    ensure(length <= UINT32_MAX, "SSZ length overflow");
    if (!length)
        return {};
    auto in = input.first(std::min(input.size(), 32 + length + length / 6));
    usize original = in.size();
    ensure(std::ranges::equal(consume(in, id.size()), id), "invalid Snappy header");
    Buffer out;
    // Never preallocate a length based solely on an untrusted prefix.
    out.reserve(std::min(length, std::max(frame_limit, in.size())));
    while (out.size() < length) {
        auto header = take<u32>(in);
        auto kind = header & 255;
        auto body = consume(in, header >> 8);
        if (kind == 255) {
            ensure(std::ranges::equal(body, View(id).subspan(4)), "bad repeated header");
            continue;
        }
        if (kind >= 128)
            continue;
        ensure(kind <= 1, "unknown required Snappy chunk");
        auto expected = take<u32>(body);
        usize max_size = std::min(frame_limit, length - out.size());
        Buffer decoded;
        if (!kind) {
            decoded = unsnappy(body, max_size);
            body = decoded;
        }
        ensure(body.size() <= max_size && checksum(body) == expected, "bad Snappy chunk");
        append(out, body);
    }
    input = input.subspan(original - in.size());
    return out;
}
Buffer payload(View &input, usize minimum, usize maximum) {
    auto in = input;
    auto n = varint(in);
    ensure(n >= minimum && n <= maximum, "invalid payload length");
    auto data = unframe(in, n);
    input = in;
    return data;
}
Buffer request(View data, usize minimum, usize maximum) {
    auto result = payload(data, minimum, maximum);
    ensure(data.empty(), "trailing request bytes");
    return result;
}
void append_message(Buffer &out, View data, usize limit) {
    ensure(data.size() <= limit && data.size() <= UINT32_MAX, "payload too large");
    out.reserve(out.size() + 5 + framed_size(data.size()));
    usize n = data.size();
    while (n >= 128) {
        out.push_back(u8(n) | 128);
        n >>= 7;
    }
    out.push_back(n);
    append_frame(out, data);
}
Buffer message(View data, usize limit) {
    Buffer out;
    append_message(out, data, limit);
    return out;
}
Status Status::read(View data, bool v2) {
    ensure(data.size() == (v2 ? 92 : 84), "wrong status length");
    Status s;
    s.fork_digest = take<Bytes<4>>(data);
    s.finalized_root = take<Root>(data);
    s.finalized_epoch = take<u64>(data);
    s.head_root = take<Root>(data);
    s.head_slot = take<u64>(data);
    if (v2)
        s.earliest_available_slot = take<u64>(data);
    return s;
}
Buffer Status::encode() const {
    Buffer b;
    append(b, fork_digest);
    append(b, finalized_root);
    put(b, finalized_epoch);
    append(b, head_root);
    put(b, head_slot);
    if (earliest_available_slot)
        put(b, *earliest_available_slot);
    return b;
}
Metadata Metadata::read(View data, unsigned version) {
    ensure(version >= 1 && version <= 4, "bad metadata version");
    Metadata m;
    m.seq_number = take<u64>(data);
    m.attnets = take<Bytes<8>>(data);
    if (version == 2 || version == 3) {
        m.syncnets = take<u8>(data);
        ensure(m.syncnets < 16, "noncanonical syncnets");
    }
    if (version >= 3)
        m.custody_group_count = take<u64>(data);
    ensure(version != 4 || m.attnets == Bytes<8>{1}, "invalid Izar attnets");
    ensure(data.empty(), "trailing metadata bytes");
    return m;
}
Buffer Metadata::encode(unsigned version) const {
    ensure(version >= 1 && version <= 4 && (version == 1 || syncnets < 16), "invalid metadata");
    Buffer out;
    ensure(version != 4 || (attnets == Bytes<8>{1} && syncnets == 0), "invalid Izar metadata");
    out.reserve(25);
    put(out, seq_number);
    append(out, attnets);
    if (version == 2 || version == 3)
        out.push_back(syncnets);
    if (version >= 3)
        put(out, custody_group_count);
    return out;
}
BlocksByRange BlocksByRange::read(View data, u64 limit) {
    ensure(data.size() == 24, "wrong range length");
    BlocksByRange r{take<u64>(data), take<u64>(data), take<u64>(data)};
    ensure(r.step == 1 && r.count && r.count <= limit && r.start_slot <= UINT64_MAX - (r.count - 1),
           "invalid block range");
    return r;
}
Buffer BlocksByRange::encode() const {
    ensure(step == 1 && count > 0 && start_slot <= UINT64_MAX - (count - 1), "invalid block range");
    Buffer out;
    put(out, start_slot);
    put(out, count);
    put(out, step);
    return out;
}
} // namespace cl::wire
