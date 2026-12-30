// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "reqresp.hpp"

// multistream-select v1, for already established, bidirectional byte streams.
// read_exact must leave coalesced request or response bytes in the stream.
namespace cl::rpc::multistream {
// All offers were explicitly refused before any request was sent. Invalid
// greetings, malformed tokens and transport failures are separate errors.
struct Unsupported : Invalid {
    using Invalid::Invalid;
};
inline constexpr std::string_view version = "/multistream/1.0.0";
inline constexpr usize token_limit = 1024, offer_limit = 32;
inline void append_token(Buffer &out, std::string_view token) {
    ensure(!token.empty() && token.size() < token_limit && token.find('\n') == token.npos,
           "invalid multistream token");
    auto length = token.size() + 1;
    out.reserve(out.size() + length + 2);
    if (length >= 128) {
        out.push_back(u8((length & 127) | 128));
        length >>= 7;
    }
    out.push_back(u8(length));
    out.insert(out.end(), token.begin(), token.end());
    out.push_back('\n');
}

template <class Stream> std::string read_token(const Stream &stream) {
    Bytes<1> byte;
    stream.read_exact(byte);
    usize n = byte[0] & 127;
    if (byte[0] & 128) {
        stream.read_exact(byte);
        ensure(byte[0] && byte[0] <= 8, "invalid multistream varint");
        n |= usize(byte[0]) << 7;
    }
    ensure(n > 1 && n <= token_limit, "invalid multistream token size");
    Bytes<token_limit> data;
    stream.read_exact(std::span(data).first(n));
    std::string_view text(reinterpret_cast<const char *>(data.data()), n);
    ensure(text.find('\n') == n - 1, "invalid multistream delimiter");
    return std::string(text.substr(0, n - 1));
}

template <class Stream> Protocol select(const Stream &stream, std::span<const Protocol> methods) {
    ensure(!methods.empty() && methods.size() <= offer_limit, "invalid multistream offers");
    Buffer out;
    append_token(out, version);
    bool first = true;
    for (auto method : methods) {
        auto name = id(method);
        append_token(out, name);
        stream.write(out);
        out.clear();
        if (first) {
            ensure(read_token(stream) == version, "wrong multistream version");
            first = false;
        }
        auto result = read_token(stream);
        if (result == name)
            return method;
        ensure(result == "na", "unexpected multistream response");
    }
    throw Unsupported("no mutual multistream protocol");
}

template <class Stream> Protocol negotiate(const Stream &stream, std::span<const Protocol> methods) {
    Buffer out;
    append_token(out, version);
    stream.write(out);
    ensure(read_token(stream) == version, "wrong multistream version");
    for (usize i = 0; i < offer_limit; ++i) {
        auto offer = read_token(stream);
        out.clear();
        for (auto method : methods) {
            if (id(method) == offer) {
                append_token(out, offer);
                stream.write(out);
                return method;
            }
        }
        append_token(out, "na");
        stream.write(out);
    }
    throw Invalid("too many multistream offers");
}
} // namespace cl::rpc::multistream
