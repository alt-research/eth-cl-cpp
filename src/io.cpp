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
    if (path.extension() == ".ssz_snappy")
        return unsnappy(b);
    return b;
}
std::string text(const fs::path &p) {
    auto b = read_file(p);
    return {b.begin(), b.end()};
}
} // namespace cl

namespace cl {
static std::string trim(std::string line) {
    auto pos = line.find_first_not_of(" \t\r\n'\"");
    if (pos == std::string::npos)
        return {};
    return line.substr(pos, line.find_last_not_of(" \t\r\n'\"") - pos + 1);
}
bool minimal_preset(const fs::path &path) {
    std::istringstream stream(text(path));
    std::string line;
    while (std::getline(stream, line)) {
        line = line.substr(0, line.find('#'));
        auto i = line.find(':');
        if (i != std::string::npos && trim(line.substr(0, i)) == "PRESET_BASE")
            return trim(line.substr(i + 1)) == "minimal";
    }
    return false;
}
// Ethereum's flat network config and its BLOB_SCHEDULE entries. Preset
// constants come from the executable, independent of unknown YAML extensions.
void configure(Spec &s, const fs::path &path) {
    std::istringstream stream(text(path));
    std::string line;
    bool blobs = false;
    std::optional<u64> since;
    auto number = [](std::string v) {
        v.erase(std::remove(v.begin(), v.end(), '_'), v.end());
        u64 value;
        auto r = std::from_chars(v.data(), v.data() + v.size(), value);
        ensure(r.ec == std::errc{} && r.ptr == v.data() + v.size(), "invalid numeric config");
        return value;
    };
    while (std::getline(stream, line)) {
        line = line.substr(0, line.find('#'));
        auto split = line.find(':');
        if (split == std::string::npos)
            continue;
        auto key = trim(line.substr(0, split)), v = trim(line.substr(split + 1));
        for (char &c : key)
            c = char(std::tolower(static_cast<unsigned char>(c)));
        if (key == "blob_schedule") {
            blobs = true;
            s.blob_schedule.clear();
            continue;
        }
        if (blobs && key == "- epoch") {
            since = number(v);
            continue;
        }
        if (blobs && key == "max_blobs_per_block" && since) {
            s.blob_schedule.emplace_back(*since, number(v));
            since.reset();
            continue;
        }
        blobs = false;
        if (key.starts_with("- ") || line[0] == ' ')
            continue;
        if (key == "preset_base") {
            ensure(v == (s.slots_per_epoch == 8 ? "minimal" : "mainnet"), "preset mismatch");
            continue;
        }
        if (key == "terminal_block_hash") {
            auto bytes = unhex(v);
            ensure(bytes.size() == 32, "bad terminal hash");
            s.terminal_block_hash = chunk(bytes);
            continue;
        }
        if (key == "terminal_total_difficulty") {
            s.terminal_total_difficulty = {};
            v.erase(std::remove(v.begin(), v.end(), '_'), v.end());
            ensure(!v.empty(), "missing terminal difficulty");
            for (auto digit : v) {
                ensure(digit >= '0' && digit <= '9', "nondecimal terminal difficulty");
                unsigned carry = digit - '0';
                for (auto &byte : s.terminal_total_difficulty) {
                    carry += byte * 10;
                    byte = u8(carry);
                    carry >>= 8;
                }
                ensure(!carry, "terminal difficulty exceeds 256 bits");
            }
            continue;
        }
        if (key.ends_with("_fork_version") || key.ends_with("_fork_epoch")) {
            auto name = key.substr(0, key.find("_fork_"));
            if (name == "genesis")
                name = "phase0";
            auto it = std::find(names.begin(), names.end(), name);
            if (it == names.end()) {
                if (key.ends_with("epoch"))
                    s.unsupported_epoch = std::min(s.unsupported_epoch, number(v));
                continue;
            }
            auto i = it - names.begin();
            if (key.ends_with("version")) {
                auto bytes = unhex(v);
                ensure(bytes.size() == 4, "invalid fork version");
                std::copy(bytes.begin(), bytes.end(), s.versions[i].begin());
            } else
                s.epochs[i] = number(v);
        } else if (key == "attester_slashings_disabled_epoch")
            s.attester_slashings_disabled_epoch = number(v);
        else if (!v.empty() && std::isdigit(static_cast<unsigned char>(v[0])) && !v.starts_with("0x")) {
            s.set(key, number(v));
        }
    }
    ensure(s.slots_per_epoch && s.slots_per_historical_root && s.epochs_per_historical_vector &&
               s.epochs_per_slashings_vector && s.sync_committee_size &&
               s.epochs_per_sync_committee_period && s.effective_balance_increment &&
               s.hysteresis_quotient && s.slots_per_epoch <= 1024 && s.shuffle_round_count <= 256,
           "invalid preset");
    if (s.start_of(Fork::Izar) != FAR_FUTURE)
        ensure(s.attesting_set_epochs == 3 && s.min_seed_lookahead == 1 && s.ptc_size_izar &&
                   s.core_size <= s.attesting_set_limit && s.orbit_size <= s.attesting_set_limit,
               "invalid Izar preset");
}
} // namespace cl
