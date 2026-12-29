// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_columns.hpp"
#include "cl/archive_req.hpp"
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cl {
namespace {
using Columns = Seq<DataColumnSidecar, Shape::Columns>;
constexpr usize max_bytes = 64u << 20;
constexpr usize max_blocks = 65536;
constexpr usize max_columns = 65536;

struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};

Columns load(int directory, const Spec &s, const BeaconState &state) {
    const auto name = std::to_string(state.slot) + ".ssz";
    File file{::openat(directory, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)};
    if (file.fd < 0 && errno == ENOENT)
        return {};
    struct stat info{};
    ensure(file.fd >= 0 && ::fstat(file.fd, &info) == 0 && S_ISREG(info.st_mode),
           "expected regular archive column file");
    ensure(s.has(Fork::Gloas) && state.slot && state.latest_block_header.slot == state.slot,
           "archive columns require a Gloas or later block");
    // Four bytes per list offset, 56 per sidecar header and one cell/proof
    // pair per commitment. Check the size before allocating the file buffer.
    auto count = state.latest_execution_payload_bid.blob_kzg_commitments.size();
    constexpr usize pair_bytes = 2048 + 48;
    ensure(count && count <= max_bytes / pair_bytes && count <= s.max_blob_commitments_per_block,
           "wrong archive column commitment count");
    auto width = 60 + pair_bytes * count;
    ensure(info.st_size > 0 && u64(info.st_size) <= max_bytes && u64(info.st_size) % width == 0 &&
               u64(info.st_size) / width <= 128,
           "bad archive column file size");
    Buffer raw(static_cast<usize>(info.st_size));
    usize done = 0;
    while (done < raw.size()) {
        auto n = ::read(file.fd, raw.data() + done, raw.size() - done);
        if (n < 0 && errno == EINTR)
            continue;
        ensure(n > 0, "cannot read archive column file");
        done += usize(n);
    }
    u8 extra;
    ensure(::read(file.fd, &extra, 1) == 0, "archive column file changed during read");
    auto list = decode<Columns>(s, raw);
    ensure(list.size() == raw.size() / width, "wrong archive column count");
    std::array<bool, 128> seen{};
    for (const auto &column : list) {
        ensure(column.index < seen.size() && !seen[column.index],
               "invalid or repeated archived column index");
        seen[column.index] = true;
    }
    return list;
}
} // namespace

ArchiveColumns::ArchiveColumns(const Spec &s, const Root &genesis, fs::path path, const Kzg &setup)
    : store(s, genesis, max_columns, max_bytes, max_blocks), kzg(setup),
      directory(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) {
    ensure(directory >= 0, "invalid archive column directory");
}
ArchiveColumns::~ArchiveColumns() {
    ::close(directory);
}

void ArchiveColumns::add(const Spec &s, const BeaconState &state, const Root &head) {
    auto columns = load(directory, s, state);
    if (!s.has(Fork::Gloas) || !state.slot || state.latest_block_header.slot != state.slot)
        return;
    // Include every verified block, even without a file, so a later sparse
    // batch must still extend the same branch across missed slots.
    store.add(state, head, columns.items(), kzg);
}

void ArchiveColumns::respond(const ArchiveResponder &branch, rpc::Protocol method, View request,
                             const std::function<void(View)> &send) const {
    store.respond(method, request, send, [&](u64 slot) { return branch.columns_in_range(slot); });
}
} // namespace cl
