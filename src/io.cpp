// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/ssz.hpp"
#include <fstream>
#include <sstream>
#include <cctype>
#include <charconv>

namespace cl {
std::string hex(View v) {
    constexpr char digits[] = "0123456789abcdef";
    std::string s = "0x";
    for (auto c : v) {
        s += digits[c >> 4];
        s += digits[c & 15];
    }
    return s;
}
Buffer unhex(std::string_view v) {
    if (v.starts_with("0x"))
        v.remove_prefix(2);
    ensure(v.size() % 2 == 0, "odd hex length");
    Buffer b;
    for (usize i = 0; i < v.size(); i += 2) {
        u8 x = 0;
        auto first = v.data() + i;
        auto r = std::from_chars(first, first + 2, x, 16);
        ensure(r.ec == std::errc{} && r.ptr == first + 2, "invalid hex");
        b.push_back(x);
    }
    return b;
}
// Raw Snappy blocks used for the consensus fixtures. A copy may overlap its source.
Buffer unsnappy(View input, usize limit) {
    usize p = 0;
    auto take = [&](unsigned count = 1) {
        ensure(count <= 4 && count <= input.size() - p, "short Snappy input");
        u32 x = 0;
        std::memcpy(&x, input.data() + p, count);
        p += count;
        return x;
    };
    u64 n = 0;
    for (unsigned shift = 0;; shift += 7) {
        ensure(shift <= 28, "Snappy length overflow");
        auto b = take();
        n |= u64(b & 127) << shift;
        if (b < 128)
            break;
    }
    ensure(n <= UINT32_MAX && n <= limit && n <= input.size() * 64, "invalid Snappy length");
    Buffer dst(n);
    usize out = 0;
    while (p < input.size()) {
        auto tag = take(), kind = tag & 3;
        u64 len = tag >> 2;
        if (kind == 0) {
            if (len >= 60)
                len = take(unsigned(len - 59));
            ++len;
            ensure(len <= n - out && len <= input.size() - p, "bad Snappy literal");
            std::memcpy(dst.data() + out, input.data() + p, len);
            out += len;
            p += len;
        } else {
            usize off = kind == 1 ? ((tag & 224) << 3) + take() : take(kind == 2 ? 2 : 4);
            len = kind == 1 ? 4 + (len & 7) : 1 + len;
            ensure(off && off <= out && len <= n - out, "bad Snappy back reference");
            if (off >= len) {
                std::memcpy(dst.data() + out, dst.data() + out - off, len);
                out += len;
            } else
                while (len--) {
                    dst[out] = dst[out - off];
                    ++out;
                }
        }
    }
    ensure(out == n, "incomplete Snappy stream");
    return dst;
}
Buffer read_file(const fs::path &path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in)
        throw std::runtime_error("cannot open " + path.string());
    auto size = in.tellg();
    ensure(size >= 0 && size <= UINT32_MAX, "invalid file size");
    Buffer b(static_cast<usize>(size));
    in.seekg(0);
    if (!in.read(reinterpret_cast<char *>(b.data()), size))
        throw std::runtime_error("read failed");
#ifdef CL_FIXTURE_AUDIT
    extern void record_fixture(const fs::path &);
    record_fixture(path);
#endif
    if (path.extension() == ".ssz_snappy")
        return unsnappy(b);
    return b;
}
std::string text(const fs::path &p) {
    auto b = read_file(p);
    return {b.begin(), b.end()};
}
} // namespace cl
