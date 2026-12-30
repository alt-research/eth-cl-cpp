// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "peer_cache.hpp"
#include <set>
#include <sys/stat.h>

namespace cl::peer_cache {
// Reserve an entire batch before its first network request. A failed exchange or
// cache rollback must never make a previously scheduled ID eligible again.
struct AttemptLog {
    static constexpr usize width = 67; // 0x, 64 lowercase hex digits, LF
    int dir = -1, fd = -1;
    string name;
    std::set<Root> ids;

    AttemptLog() = default;
    AttemptLog(const AttemptLog &) = delete;
    ~AttemptLog() {
        if (fd >= 0)
            close(fd);
        if (dir >= 0)
            close(dir);
    }
    usize size() const {
        struct stat file{}, entry{};
        ensure(fstat(fd, &file) == 0 && S_ISREG(file.st_mode) && file.st_nlink == 1 &&
                   fstatat(dir, name.c_str(), &entry, AT_SYMLINK_NOFOLLOW) == 0 &&
                   file.st_dev == entry.st_dev && file.st_ino == entry.st_ino &&
                   file.st_size >= 0 && u64(file.st_size) <= width * PeerDirectory::max_capacity,
               "invalid or replaced peer attempt log");
        return usize(file.st_size);
    }
    void load(const fs::path &path) {
        if (path.empty())
            return;
        name = path.filename().string();
        auto parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
        dir = open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        ensure(dir >= 0, "cannot open peer attempt log directory");
        fd = openat(dir, name.c_str(), O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
        ensure(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0, "peer attempt log unavailable or busy");
        string raw(size(), '\0');
        ensure(raw.size() % width == 0, "truncated peer attempt log");
        for (usize at = 0; at < raw.size();) {
            auto n = read(fd, raw.data() + at, raw.size() - at);
            if (n < 0 && errno == EINTR)
                continue;
            ensure(n > 0, "cannot read peer attempt log");
            at += usize(n);
        }
        for (string_view rows(raw); !rows.empty(); rows.remove_prefix(width)) {
            auto row = rows.substr(0, width);
            auto bytes = unhex(row.substr(0, width - 1));
            Root id;
            ensure(bytes.size() == id.size() && row == hex(bytes) + "\n", "invalid peer attempt log ID");
            std::copy(bytes.begin(), bytes.end(), id.begin());
            ensure(ids.insert(id).second, "duplicate peer attempt log ID");
        }
    }
    void reserve(std::span<const Enr> batch) {
        if (fd < 0)
            return;
        ensure(size() == width * ids.size(), "peer attempt log changed");
        ensure(batch.size() <= PeerDirectory::max_capacity - ids.size(), "peer attempt log full");
        string records;
        for (const auto &target : batch) {
            ensure(ids.insert(target.node_id).second, "discovery ID already logged");
            records += hex(target.node_id) + "\n";
        }
        for (usize at = 0; at < records.size();) {
            auto n = write(fd, records.data() + at, records.size() - at);
            if (n < 0 && errno == EINTR)
                continue;
            ensure(n > 0, "cannot append peer attempt log");
            at += usize(n);
        }
        ensure(fsync(fd) == 0 && fsync(dir) == 0 && size() == width * ids.size(),
               "cannot sync peer attempt log");
    }
};
} // namespace cl::peer_cache
