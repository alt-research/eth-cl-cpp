// SPDX-License-Identifier: GPL-3.0-only
// Execution header rules adapted from eth-cl-rattle/crates/payload_hash.
// See NOTICE. Keccak-256 is provided by ethash.
#include "cl/execution.hpp"
#include <ethash/keccak.h>

namespace cl {
namespace {
Root keccak(View input) {
    static const u8 empty = 0;
    auto bytes = ethash_keccak256(input.empty() ? &empty : input.data(), input.size());
    Root out;
    std::memcpy(out.data(), &bytes, 32);
    return out;
}
void length(Buffer &out, usize n, u8 offset) {
    if (n < 56) {
        out.push_back(offset + n);
        return;
    }
    auto count = (std::bit_width(n) + 7) / 8;
    out.push_back(offset + 55 + count);
    while (count)
        out.push_back(u8(n >> (8 * --count)));
}
struct Rlp {
    Buffer data;
    void bytes(View b) {
        if (b.size() != 1 || b.front() >= 128)
            length(data, b.size(), 0x80);
        append(data, b);
    }
    void number(u64 n) {
        auto b = little(n);
        std::reverse(b.begin(), b.end());
        bytes(View(b).last((std::bit_width(n) + 7) / 8));
    }
    void child(View node) {
        if (node.size() < 32)
            append(data, node);
        else
            bytes(keccak(node));
    }
    Buffer list() const {
        Buffer out;
        out.reserve(data.size() + 9);
        length(out, data.size(), 0xc0);
        append(out, data);
        return out;
    }
};
// Keys are RLP list indices. Their byte encodings form a prefix-free set.
// A key is at most one length byte followed by eight big-endian bytes.
struct Item {
    Bytes<18> digits;
    usize size;
    View value;
    Item(usize index, View v) : size(0), value(v) {
        Rlp key;
        key.number(index);
        for (auto b : key.data) {
            digits[size++] = b >> 4;
            digits[size++] = b & 15;
        }
    }
    Buffer compact(usize first, usize end, bool leaf) const {
        u8 flag = leaf ? 32 : 0;
        if ((end - first) % 2)
            flag |= 16 | digits[first++];
        Buffer out{flag};
        for (; first < end; first += 2)
            out.push_back(u8(digits[first] << 4 | digits[first + 1]));
        return out;
    }
};
Buffer node(std::span<const Item> items, usize depth) {
    Rlp fields;
    const auto &first = items.front();
    if (items.size() == 1) {
        fields.bytes(first.compact(depth, first.size, true));
        fields.bytes(first.value);
        return fields.list();
    }
    const auto &last = items.back();
    usize end = depth;
    while (end < first.size && end < last.size && first.digits[end] == last.digits[end])
        ++end;
    if (end > depth) {
        fields.bytes(first.compact(depth, end, false));
        fields.child(node(items, end));
    } else {
        usize i = 0;
        for (usize nibble = 0; nibble < 16; ++nibble) {
            usize lo = i;
            while (i < items.size() && items[i].digits[depth] == nibble)
                ++i;
            if (lo < i)
                fields.child(node(items.subspan(lo, i - lo), depth + 1));
            else
                fields.bytes({});
        }
        fields.bytes({});
    }
    return fields.list();
}
Root withdrawals_root(const ExecutionPayload &p) {
    std::vector<Buffer> serialized;
    std::vector<View> values;
    for (const auto &w : p.withdrawals) {
        Rlp fields;
        fields.number(w.index);
        fields.number(w.validator_index);
        fields.bytes(w.address);
        fields.number(w.amount);
        serialized.push_back(fields.list());
    }
    for (auto &entry : serialized)
        values.push_back(entry);
    return ordered_root(values);
}
} // namespace
Root ordered_root(std::span<const View> values) {
    if (values.empty())
        return keccak(Bytes<1>{0x80});
    // RLP zero (0x80) sorts just after 127 and before the multibyte indices.
    std::vector<Item> items;
    items.reserve(values.size());
    for (usize i = 1; i < std::min<usize>(values.size(), 128); ++i)
        items.emplace_back(i, values[i]);
    items.emplace_back(0, values[0]);
    for (usize i = 128; i < values.size(); ++i)
        items.emplace_back(i, values[i]);
    return keccak(node(items, 0));
}
std::vector<Buffer> encoded_requests(const Spec &s, const ExecutionRequests &r) {
    std::vector<Buffer> output;
    auto put = [&](u8 type, const auto &requests) {
        if (requests.empty())
            return;
        auto &b = output.emplace_back();
        b.push_back(type);
        using List = std::remove_cvref_t<decltype(requests)>;
        Codec<List>::write(s, b, requests);
    };
    put(0, r.deposits);
    put(1, r.withdrawals);
    put(2, r.consolidations);
    put(3, r.builder_deposits);
    put(4, r.builder_exits);
    put(5, r.validator_pq_registrations);
    put(6, r.builder_pq_registrations);
    if (s.has(Fork::Izar) && s.orb_devnet_2) {
        put(7, r.validator_deposits);
        put(8, r.pq_builder_deposits);
    } else
        ensure(r.validator_deposits.empty() && r.pq_builder_deposits.empty(),
               "unexpected Orb 2 execution requests");
    return output;
}
Root execution_hash(const Spec &s, const NewPayloadRequest &req) {
    const auto &p = req.execution_payload;
    static const auto no_uncles = keccak(Bytes<1>{0xc0});
    std::vector<View> tx;
    tx.reserve(p.transactions.size());
    for (const auto &item : p.transactions)
        tx.push_back(item.items());
    Rlp fields;
    fields.bytes(p.parent_hash);
    fields.bytes(no_uncles);
    fields.bytes(p.fee_recipient);
    fields.bytes(p.state_root);
    fields.bytes(ordered_root(tx));
    fields.bytes(p.receipts_root);
    fields.bytes(p.logs_bloom);
    fields.number(0);
    fields.number(p.block_number);
    fields.number(p.gas_limit);
    fields.number(p.gas_used);
    fields.number(p.timestamp);
    fields.bytes(p.extra_data.items());
    fields.bytes(p.prev_randao);
    fields.bytes(Bytes<8>{});
    auto fee = p.base_fee_per_gas;
    std::reverse(fee.begin(), fee.end());
    auto start = std::find_if(fee.begin(), fee.end(), [](u8 b) { return b != 0; });
    fields.bytes(View(start, fee.end()));
    if (s.has(Fork::Capella))
        fields.bytes(withdrawals_root(p));
    if (s.has(Fork::Deneb)) {
        fields.number(p.blob_gas_used);
        fields.number(p.excess_blob_gas);
        fields.bytes(req.parent_beacon_block_root);
    }
    if (s.has(Fork::Electra)) {
        Buffer hashes;
        for (const auto &b : encoded_requests(s, req.execution_requests))
            append(hashes, sha256(b));
        fields.bytes(sha256(hashes));
    }
    if (s.has(Fork::Gloas)) {
        fields.bytes(keccak(p.block_access_list.items()));
        fields.number(p.slot_number);
    }
    return keccak(fields.list());
}
} // namespace cl
