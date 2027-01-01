// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_columns.hpp"
#include "cl/archive_req.hpp"
#include "cl/column_subset.hpp"
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace cl {
namespace {
using Columns = Seq<DataColumnSidecar, Shape::Columns>;
constexpr usize max_file_bytes = 64u << 20;
constexpr usize max_blocks = 65536;
constexpr usize max_columns = 65536;

struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};

} // namespace

ArchiveColumnFiles::ArchiveColumnFiles(fs::path path) {
    if (path.has_relative_path() && path.filename().empty())
        path = path.parent_path();
    directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    ensure(directory >= 0, "invalid archive column directory");
}
ArchiveColumnFiles::~ArchiveColumnFiles() {
    ::close(directory);
}

Columns ArchiveColumnFiles::load(const Spec &s, const BeaconState &state, const Root &head,
                                 usize max_blobs, const SignedBeaconBlock *fulu_block) const {
    const auto name = std::to_string(state.slot) + ".ssz";
    File file{::openat(directory, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)};
    if (file.fd < 0 && errno == ENOENT)
        return {};
    struct stat info{};
    ensure(file.fd >= 0 && ::fstat(file.fd, &info) == 0 && S_ISREG(info.st_mode),
           "expected regular archive column file");
    ensure((fulu_block ? s.fork == Fork::Fulu && fulu_block->message.slot == state.slot
                       : s.has(Fork::Gloas)) &&
               state.slot && state.latest_block_header.slot == state.slot,
           "archive columns require a verified column block");
    // Check KZG dimensions and the block-specific sidecar width before
    // allocating. Each list entry also contributes a four-byte offset.
    const auto &keys = fulu_block ? fulu_block->message.body.blob_kzg_commitments
                                  : state.latest_execution_payload_bid.blob_kzg_commitments;
    ensure(keys.size() <= max_blobs, "archive blob capacity exceeded");
    const auto width = 4 + (fulu_block ? fulu_column_sidecar_width(s, head, state.slot, keys.size())
                                       : column_sidecar_width(s, head, state.slot, keys.items()));
    ensure(info.st_size > 0 && u64(info.st_size) <= max_file_bytes && u64(info.st_size) % width == 0 &&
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
    const auto count = raw.size() / width;
    for (usize i = 0; i < count; ++i)
        ensure(offset_at(raw, 4 * i) == 4 * count + i * (width - 4), "bad archive column offset");
    auto list = decode<Columns>(s, raw);
    ensure(list.size() == count, "wrong archive column count");
    std::array<bool, 128> seen{};
    for (const auto &column : list) {
        ensure(column.index < seen.size() && !seen[column.index],
               "invalid or repeated archived column index");
        seen[column.index] = true;
    }
    return list;
}

ArchiveColumns::ArchiveColumns(const Spec &s, const Root &genesis, fs::path path, const Kzg &setup,
                               usize byte_limit)
    : store(s, genesis, max_columns, byte_limit, max_blocks), kzg(setup), files(std::move(path)) {
    ensure(byte_limit <= max_bytes, "archive column byte limit exceeded");
}

void ArchiveColumns::add(const Spec &s, const BeaconState &state, const Root &head, View raw) {
    if (s.fork == Fork::Fulu && !raw.empty()) {
        auto block = decode<SignedBeaconBlock>(s, raw);
        ensure(block.message.slot == state.slot && state.latest_block_header.slot == state.slot,
               "wrong Fulu column post-state");
        auto columns = files.load(s, state, head, s.max_blob_commitments_per_block, &block);
        store.add_fulu(block, head, columns.items(), kzg);
        return;
    }
    auto columns = files.load(s, state, head);
    if (!s.has(Fork::Gloas) || !state.slot || state.latest_block_header.slot != state.slot)
        return;
    // Include every verified block, even without a file, so a later sparse
    // batch must still extend the same branch across missed slots.
    store.add(state, head, columns.items(), kzg);
}

void ArchiveColumns::respond(const ArchiveResponder &branch, rpc::Protocol method, View request,
                             const std::function<void(View)> &send) const {
    const auto &network = branch.network_spec();
    store.respond(method, request, send, [&](u64 slot) {
        // Fulu columns belong directly to replayed blocks, including the tip.
        // Only Gloas and later require checking which payload the child selected.
        return network.fork_at(slot / network.slots_per_epoch) == Fork::Fulu ||
               branch.columns_in_range(slot);
    });
}
} // namespace cl
