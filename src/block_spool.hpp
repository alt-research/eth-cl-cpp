// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/node.hpp"
#include <cstdio>

namespace cl {
// Reverse a bounded ancestry walk without holding the whole branch in RAM.
// The scratch file is private, has no persistent path and closes on failure.
class BlockSpool {
    struct Close {
        void operator()(std::FILE *file) const { std::fclose(file); }
    };
    struct Record {
        Root root;
        u64 slot;
        long offset;
        usize size;
    };
    std::unique_ptr<std::FILE, Close> file;
    std::vector<Record> records;
    long offset = 0;

  public:
    bool empty() const { return records.empty(); }
    usize size() const { return records.size(); }
    void push(const Root &root, u64 slot, View bytes) {
        ensure(records.size() < 65536 && bytes.size() <= usize((4L << 30) - offset),
               "block ancestry exceeds spool limit");
        if (!file)
            file.reset(std::tmpfile());
        ensure(bool(file), "cannot open temporary block file");
        ensure(std::fwrite(bytes.data(), 1, bytes.size(), file.get()) == bytes.size(),
               "temporary block write failed");
        records.push_back({root, slot, offset, bytes.size()});
        offset += long(bytes.size());
    }
    std::pair<Root, u64> pop(Buffer &raw) {
        ensure(!records.empty(), "empty block ancestry");
        const auto item = records.back();
        raw.resize(item.size);
        ensure(!std::fseek(file.get(), item.offset, SEEK_SET) &&
                   std::fread(raw.data(), 1, raw.size(), file.get()) == raw.size(),
               "temporary block read failed");
        records.pop_back();
        return {item.root, item.slot};
    }
};
} // namespace cl
