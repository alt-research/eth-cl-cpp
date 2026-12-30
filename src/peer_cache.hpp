// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/hash.hpp"
#include "cl/io.hpp"
#include "cl/peer_directory.hpp"
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <sys/file.h>
#include <unistd.h>
#include <utility>

namespace cl::peer_cache {
using std::string;
using std::string_view;
inline constexpr string_view magic = "# eth-cl-cpp peer directory v1 ";

inline string read_bounded(const fs::path &path, usize limit) {
    ensure(fs::is_regular_file(path), "expected a regular input file");
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    auto n = stream.tellg();
    ensure(n > 0 && n <= std::streamoff(limit), "empty or oversized peer input");
    string data(usize(n), '\0');
    stream.seekg(0);
    ensure(bool(stream.read(data.data(), n)) && stream.peek() == EOF, "cannot read peer input");
    return data;
}
inline string_view line(string_view &data) {
    auto n = data.find('\n');
    auto value = data.substr(0, n);
    data.remove_prefix(n == data.npos ? data.size() : n + 1);
    return value;
}

// Keep both signed witnesses of a sequence conflict. Reloading verifies every
// record again. A checksum over the whole snapshot also detects truncation
// immediately after the first witness, even if the identity count is unchanged.
inline string checksum(string_view text) {
    return hex(sha256({reinterpret_cast<const u8 *>(text.data()), text.size()}));
}
inline string encode_directory(const PeerDirectory &dir) {
    string result;
    for (const auto &[id, entry] : dir.entries()) {
        result += entry.text + "\n";
        if (entry.conflicted)
            result += entry.conflict_text + "\n";
    }
    return string(magic) + checksum(result) + "\n" + result;
}
class Cache {
    int lock = -1;
    fs::path path;
    bool writable = false;

  public:
    Cache() = default;
    Cache(const Cache &) = delete;
    ~Cache() {
        if (lock >= 0)
            close(lock);
    }
    void open_directory(const fs::path &base, PeerDirectory &dir, bool read_only = false) {
        ensure(lock < 0 && !dir.size(), "peer cache already opened");
        if (!read_only)
            fs::create_directories(base);
        lock = open(base.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ensure(lock >= 0 && flock(lock, (read_only ? LOCK_SH : LOCK_EX) | LOCK_NB) == 0,
               "peer cache unavailable or busy");
        writable = !read_only;
        path = base / "peers.enr";
        auto kind = fs::symlink_status(path);
        if (writable && !fs::exists(kind))
            return;
        ensure(fs::is_regular_file(kind), "expected a regular peer cache");
        const auto raw = read_bounded(path, 64u << 20);
        string_view rows(raw);
        auto header = line(rows);
        ensure(header.starts_with(magic), "wrong peer cache format");
        ensure(!rows.empty() && header.substr(magic.size()) == checksum(rows),
               "incomplete peer cache");
        usize count = 0;
        while (!rows.empty()) {
            ensure(++count <= 2 * dir.capacity(), "excess peer cache entries");
            auto event = dir.add(line(rows));
            ensure(event == PeerUpdate::Added || event == PeerUpdate::Conflict,
                   "invalid peer cache sequence");
        }
        ensure(encode_directory(dir) == raw, "noncanonical peer cache");
    }
    void save(const PeerDirectory &dir) {
        ensure(writable, "peer cache is read-only");
        auto data = encode_directory(dir);
        auto tmp = path.string() + ".tmp.XXXXXX";
        int fd = mkstemp(tmp.data());
        ensure(fd >= 0, "cannot create peer cache");
        try {
            for (usize at = 0; at < data.size();) {
                auto n = write(fd, data.data() + at, data.size() - at);
                if (n < 0 && errno == EINTR)
                    continue;
                ensure(n > 0, "cannot write peer cache");
                at += n;
            }
            ensure(fsync(fd) == 0 && close(std::exchange(fd, -1)) == 0, "cannot sync peer cache");
            fs::rename(tmp, path);
        } catch (...) {
            if (fd >= 0)
                close(fd);
            unlink(tmp.c_str());
            throw;
        }
        ensure(fsync(lock) == 0, "peer cache renamed but directory sync failed");
    }
};
} // namespace cl::peer_cache
