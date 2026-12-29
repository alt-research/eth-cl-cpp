// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "io.hpp"
#include <cerrno>
#include <cstdlib>
#include <unistd.h>
#include <utility>

namespace cl {
// Publish a complete SSZ object, never truncating or replacing an existing path.
inline void publish(const fs::path &target, View bytes) {
    auto tmp = target.string() + ".tmp.XXXXXX";
    int fd = mkstemp(tmp.data());
    ensure(fd >= 0, "cannot open temporary output");
    try {
        while (!bytes.empty()) {
            auto n = write(fd, bytes.data(), bytes.size());
            if (n < 0 && errno == EINTR)
                continue;
            ensure(n > 0, "output write failed");
            bytes = bytes.subspan(n);
        }
        ensure(fsync(fd) == 0, "output sync failed");
        ensure(close(std::exchange(fd, -1)) == 0, "output close failed");
        ensure(link(tmp.c_str(), target.c_str()) == 0, "cannot create new output file");
    } catch (...) {
        if (fd >= 0)
            close(fd);
        unlink(tmp.c_str());
        throw;
    }
    unlink(tmp.c_str());
}
} // namespace cl
