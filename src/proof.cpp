// SPDX-License-Identifier: GPL-3.0-only
// Adapted from eth-cl-rattle's SSZ proof and light client code. See NOTICE.
#include "cl/light.hpp"

namespace cl {
bool Proof::verifies(const Root &root) const {
    if (!index || branch.size() != usize(std::bit_width(index) - 1))
        return false;
    auto node = leaf;
    u64 cursor = index;
    for (const auto &sibling : branch) {
        node = cursor & 1 ? pair_hash(sibling, node) : pair_hash(node, sibling);
        cursor >>= 1;
    }
    return node == root;
}
namespace {
Proof binary(std::span<const Root> values, usize position, unsigned depth) {
    ensure(depth < 63 && position < values.size() && position < (u64(1) << depth),
           "invalid proof index");
    auto leaf = [&](usize i) { return values[i]; };
    Proof result{values[position], (u64(1) << depth) + position, {}};
    for (unsigned d = 0; d < depth; ++d) {
        auto sibling = ((position >> d) ^ 1) << d;
        result.branch.push_back(subtree(sibling, values.size(), d, leaf));
    }
    return result;
}
Proof join(Proof child, const Proof &parent) {
    ensure(child.verifies(parent.leaf), "invalid inner branch");
    auto depth = child.branch.size();
    ensure(depth + parent.branch.size() < 64, "proof too deep");
    child.index = (parent.index << depth) | (child.index ^ (u64(1) << depth));
    extend(child.branch, parent.branch);
    return child;
}
template <class T> Proof field(const Spec &s, const T &value, usize index) {
    Leaves f(s);
    T::visit(s, value, f);
    auto leaves = std::span<const Root>(f.roots.data(), f.n);
    ensure(index < f.n, "unknown field");
    if (!T::progressive || s.fork < Fork::Gloas)
        return binary(leaves, index, std::bit_width(f.n - 1));
    // Progressive containers commit to a spine of widths 1,4,16,...,
    // followed by the active-field bitmap at the root.
    usize start = 0, width = 1;
    unsigned depth = 0;
    std::vector<Root> previous;
    while (index >= start + width) {
        previous.push_back(merkleize(leaves.subspan(start, width), width));
        start += width;
        width *= 4;
        depth += 2;
    }
    auto p = binary(leaves.subspan(start, std::min(width, f.n - start)), index - start, depth);
    Root suffix{};
    MerkleBranch later;
    for (usize i = start + width, w = 4 * width; i < f.n; i += w, w *= 4) {
        later.push_back(merkleize(leaves.subspan(i, std::min(w, f.n - i)), w));
    }
    for (auto it = later.rbegin(); it != later.rend(); ++it)
        suffix = pair_hash(*it, suffix);
    p.branch.push_back(suffix);
    p.branch.insert(p.branch.end(), previous.rbegin(), previous.rend());
    p.branch.push_back(f.active);
    auto path = (u64(2) << previous.size()) | ((u64(1) << previous.size()) - 1);
    p.index = (path << (1 + depth)) + (index - start);
    return p;
}
} // namespace
Proof state_proof(const Spec &s, const BeaconState &st, usize index) {
    ensure(index == 20 || index == 22 || index == 23, "unsupported state proof");
    auto outer = field(s, st, index);
    if (index == 20)
        return join(field(s, st.finalized_checkpoint, 1), outer);
    return outer;
}
Proof block_hash_proof(const Spec &s, const ExecutionPayloadHeader &h) {
    return field(s, h, 12);
}
Proof execution_proof(const Spec &s, const BeaconBlockBody &body) {
    ensure(s.has(Fork::Capella), "no execution header proof before Capella");
    if (!s.has(Fork::Gloas))
        return field(s, body, 9);
    const auto &signed_bid = body.signed_execution_payload_bid;
    auto hash = field(s, signed_bid.message, 0);
    return join(join(std::move(hash), field(s, signed_bid, 0)), field(s, body, 10));
}
Proof commitments_proof(const Spec &s, const BeaconBlockBody &body, std::optional<usize> commitment) {
    ensure(s.has(Fork::Deneb) && !s.has(Fork::Gloas), "no commitment list in this body");
    auto list = field(s, body, 11);
    if (!commitment)
        return list;
    MerkleBranch leaves;
    for (const auto &key : body.blob_kzg_commitments)
        leaves.push_back(hash_tree_root(s, key));
    auto depth = std::bit_width(s.max_blob_commitments_per_block - 1);
    auto p = binary(leaves, *commitment, depth);
    p.branch.push_back(number_chunk(leaves.size()));
    p.index += u64(1) << depth;
    return join(std::move(p), list);
}
Bytes<4> fork_digest(const Spec &s, u64 epoch, const Root &genesis) {
    auto fork = s.fork_at(epoch);
    auto root = pair_hash(chunk(s.version(fork)), genesis);
    Bytes<4> digest;
    std::copy_n(root.begin(), 4, digest.begin());
    if (fork >= Fork::Fulu) {
        auto [since, count] = s.blob_parameters(epoch);
        Hasher hash;
        hash.update(little(since));
        hash.update(little(count));
        auto mask = hash.finish();
        for (usize i = 0; i < 4; ++i)
            digest[i] ^= mask[i];
    }
    return digest;
}
Fork digest_fork(const Spec &s, const Bytes<4> &digest, const Root &genesis) {
    auto match = [&](u64 epoch) {
        return epoch != FAR_FUTURE && epoch < s.unsupported_epoch &&
               fork_digest(s, epoch, genesis) == digest;
    };
    for (auto epoch : s.epochs)
        if (match(epoch))
            return s.fork_at(epoch);
    for (auto [epoch, count] : s.blob_schedule)
        if (match(epoch))
            return s.fork_at(epoch);
    throw Invalid("unrecognized fork digest");
}
} // namespace cl
