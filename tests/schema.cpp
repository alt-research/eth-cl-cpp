// SPDX-License-Identifier: GPL-3.0-only
// Dynamic fixture types for ssz-specs v0.2.0. See NOTICE. The client uses
// static type visitors. This adapter shares its offsets, chunks and hashing.
#include "fixtures.hpp"
#include "cl/hash.hpp"
#include "cl/ssz.hpp"
#include <map>
#include <set>
using namespace cl;
using namespace cl::fixtures;
namespace {
struct Refused {
    string reason;
};
void require(bool ok, const char *reason) {
    if (!ok)
        throw Refused{reason};
}
u64 quantity(const J &j) {
    return j.is_string() ? num(j) : j.get<u64>();
}
struct Type {
    string kind;
    bool progress = false, list = false, vector = false, bits = false, bytes = false, container = false,
         choice = false;
    usize basic = 0, width = 0;
    u64 limit = UINT64_MAX;
    std::vector<Type> children;
    std::vector<string> names;
    std::vector<usize> positions;
    explicit Type(const J &);
    bool compatible(const Type &) const;
    u64 per_chunk() const {
        if (bits)
            return 256;
        if (bytes)
            return 32;
        if ((list || vector) && children[0].basic)
            return 32 / children[0].basic;
        return 1;
    }
    u64 chunks() const {
        if (container)
            return names.size();
        if (list || vector)
            return ceil_div(limit, per_chunk());
        return 1;
    }
    const Type &option(u64 id, const char *why) const {
        for (usize i = 0; i < positions.size(); ++i)
            if (positions[i] == id)
                return children[i];
        throw Refused{why};
    }
    const Type &child(usize i) const { return children[container ? i : 0]; }
};
Type::Type(const J &d) : kind(d.at("kind").get<string>()) {
    progress = kind.starts_with("Progressive");
    bits = kind == "BitVector" || kind == "BitList" || kind == "ProgressiveBitList";
    bytes = kind == "ByteVector" || kind == "ByteList";
    list = kind.ends_with("List");
    vector = kind.ends_with("Vector");
    choice = kind == "CompatibleUnion";
    container = kind.ends_with("Container");
    require((!d.contains("length") || vector) && (!d.contains("limit") || list), "NOT_ENTITLED");
    if (vector || list) {
        auto key = vector ? "length" : "limit";
        require(progress || d.contains(key), "UNDECLARED");
        if (d.contains(key)) {
            require(d.at(key) >= 0, "CAPACITY_NEGATIVE");
            limit = quantity(d.at(key));
        }
        require(!vector || limit > 0, "VECTOR_EMPTY");
        if (!bits && !bytes) {
            children.emplace_back(d.at("elementType"));
            bytes = children[0].kind == "Byte";
        }
        if (vector) {
            if (bits)
                width = ceil_div(limit, 8);
            else if (bytes)
                width = limit;
            else if (children[0].width) {
                require(limit <= SIZE_MAX / children[0].width, "SCOPE");
                width = limit * children[0].width;
            }
        }
    } else if (container) {
        auto &fields = d.at("fields");
        if (progress) {
            require(d.contains("activeFields"), "UNDECLARED");
            auto &layout = d.at("activeFields");
            require(!layout.empty(), "LAYOUT_WIDTH");
            require(layout.size() <= 256, "LAYOUT_TOO_WIDE");
            for (usize i = 0; i < layout.size(); ++i) {
                require(layout[i] == 0 || layout[i] == 1, "LAYOUT_NOT_BITS");
                if (layout[i] == 1)
                    positions.push_back(i);
            }
            require(layout.back() == 1, "LAYOUT_TRAILING_GAP");
            require(positions.size() == fields.size(), "LAYOUT_FIELD_COUNT");
        } else {
            require(!fields.empty(), "CONTAINER_EMPTY");
            for (usize i = 0; i < fields.size(); ++i)
                positions.push_back(i);
        }
        bool fixed = true;
        for (auto &field : fields) {
            names.push_back(field.at("name").get<string>());
            auto &c = children.emplace_back(field.at("type"));
            fixed &= c.width != 0;
            width += c.width;
        }
        if (!fixed)
            width = 0;
    } else if (choice) {
        for (auto &opt : d.at("options")) {
            auto id = quantity(opt.at("selector"));
            require(id >= 1 && id <= 127, "UNION_SELECTOR_RANGE");
            require(std::find(positions.begin(), positions.end(), id) == positions.end(),
                    "UNION_DUPLICATE");
            positions.push_back(id);
            Type c(opt.at("type"));
            for (auto &before : children)
                require(c.compatible(before), "UNION_INCOMPATIBLE");
            children.push_back(std::move(c));
        }
        require(!children.empty(), "UNION_EMPTY");
    } else {
        auto n = kind == "Boolean" ? 8 : quantity(d.at("bits"));
        require(n >= 8 && n <= 256 && std::has_single_bit(n), "UINT_WIDTH");
        basic = width = n / 8;
    }
}
bool Type::compatible(const Type &b) const {
    if (basic)
        return basic == b.basic && (kind == "Boolean") == (b.kind == "Boolean");
    auto byte_sequence = [](const Type &t) {
        return t.bytes || ((t.list || t.vector) && !t.bits && t.child(0).kind == "Uint8");
    };
    if (byte_sequence(*this) || byte_sequence(b))
        return byte_sequence(*this) == byte_sequence(b) && vector == b.vector &&
               progress == b.progress && (progress || limit == b.limit);
    if (kind != b.kind)
        return false;
    if (!progress && limit != b.limit)
        return false;
    if (bits)
        return true;
    if (list || vector)
        return child(0).compatible(b.child(0));
    if (container && !progress && names != b.names)
        return false;
    for (usize i = 0; i < children.size(); ++i)
        for (usize k = 0; k < b.children.size(); ++k) {
            bool same = positions[i] == b.positions[k];
            if (container && (same != (names[i] == b.names[k])))
                return false;
            if (same && !children[i].compatible(b.children[k]))
                return false;
        }
    return true;
}
string decimal(View b) {
    string s = "0";
    for (usize i = b.size(); i-- > 0;) {
        unsigned carry = b[i];
        for (auto &c : s) {
            carry += unsigned(c - '0') * 256;
            c = char('0' + carry % 10);
            carry /= 10;
        }
        while (carry) {
            s.push_back(char('0' + carry % 10));
            carry /= 10;
        }
    }
    std::reverse(s.begin(), s.end());
    return s;
}
Buffer integer(const J &j, usize width) {
    require(j.is_string(), "ELEMENT_KIND");
    auto &s = j.get_ref<const string &>();
    require(!s.empty(), "UINT_RANGE");
    Buffer result(width);
    for (auto digit : s) {
        require(digit >= '0' && digit <= '9', "UINT_RANGE");
        unsigned n = digit - '0';
        for (auto &b : result) {
            n += unsigned(b) * 10;
            b = u8(n);
            n >>= 8;
        }
        require(n == 0, "UINT_RANGE");
    }
    return result;
}
usize bit_count(View b) {
    require(!b.empty(), "EMPTY_ENCODING");
    if (b.back() == 0) {
        require(std::ranges::any_of(b, [](u8 v) { return v != 0; }), "NO_DELIMITER");
        throw Refused{"TRAILING_ZEROS"};
    }
    return (b.size() - 1) * 8 + std::bit_width(b.back()) - 1;
}
void check_bytes(const Type &t, View b) {
    if (t.width)
        require(b.size() == t.width, "SCOPE");
    if (t.bits && t.vector && t.limit % 8)
        require(!(b.back() >> (t.limit % 8)), "PADDING_BITS");
    if (t.list)
        require((t.bits ? bit_count(b) : b.size()) <= t.limit, "LIMIT");
}
J read(const Type &t, View b) {
    if (t.basic || t.bits || t.bytes) {
        check_bytes(t, b);
        if (t.kind == "Boolean") {
            require(b[0] < 2, "NOT_A_BIT");
            return bool(b[0]);
        }
        if (t.kind.starts_with("Uint"))
            return decimal(b);
        return hex(b);
    }
    if (t.choice) {
        require(!b.empty(), "NO_SELECTOR");
        auto &c = t.option(b[0], "UNKNOWN_SELECTOR");
        return J{{"selector", std::to_string(b[0])}, {"data", read(c, b.subspan(1))}};
    }
    usize n = t.container ? t.children.size() : t.limit;
    if (t.list) {
        if (b.empty())
            return J::array();
        if (auto w = t.child(0).width) {
            require(b.size() % w == 0, "SCOPE_UNDIVIDED");
            n = b.size() / w;
        } else {
            require(b.size() >= 4, "SCOPE_TOO_SMALL");
            auto off = offset_at(b, 0);
            require(off >= 4, "OFFSET_BELOW_TABLE");
            require(off % 4 == 0, "OFFSET_UNALIGNED");
            require(off <= b.size(), "OFFSET_PAST_SCOPE");
            n = off / 4;
        }
        require(n <= t.limit, "LIMIT");
    }
    if (t.width)
        require(b.size() == t.width, "SCOPE");
    require(n <= b.size(), "SCOPE_TOO_SMALL");
    usize head = 0;
    for (usize i = 0; i < n; ++i)
        head += t.child(i).width ? t.child(i).width : 4;
    require(head <= b.size(), "SCOPE_TOO_SMALL");
    J out = t.container ? J::object() : J::array();
    auto store = [&](usize i, J v) {
        if (t.container)
            out[t.names[i]] = std::move(v);
        else
            out[i] = std::move(v);
    };
    std::vector<std::pair<usize, usize>> offsets;
    usize pos = 0;
    for (usize i = 0; i < n; ++i) {
        auto &c = t.child(i);
        if (c.width) {
            store(i, read(c, b.subspan(pos, c.width)));
            pos += c.width;
        } else {
            auto offset = offset_at(b, pos);
            offsets.emplace_back(i, offset);
            pos += 4;
        }
    }
    if (!offsets.empty())
        require(offsets.front().second == head, "FIRST_OFFSET");
    offsets.emplace_back(n, b.size());
    for (usize k = 1; k < offsets.size(); ++k) {
        require(offsets[k].second <= b.size(), "OFFSET_PAST_SCOPE");
        require(offsets[k].second >= offsets[k - 1].second, "OFFSET_UNORDERED");
    }
    for (usize k = 1; k < offsets.size(); ++k) {
        auto [i, begin] = offsets[k - 1];
        store(i, read(t.child(i), b.subspan(begin, offsets[k].second - begin)));
    }
    return out;
}
Buffer write(const Type &t, const J &v) {
    if (t.kind == "Boolean") {
        require(v.is_boolean(), "ELEMENT_KIND");
        return Buffer{u8(v.get<bool>())};
    }
    if (t.kind.starts_with("Uint"))
        return integer(v, t.width);
    if (t.bits || t.bytes || t.kind == "Byte") {
        require(v.is_string(), "ELEMENT_KIND");
        auto &str = v.get_ref<const string &>();
        require(str.starts_with("0x"), "HEX_PREFIX");
        Buffer b;
        try {
            b = unhex(str);
        } catch (const Invalid &) {
            throw Refused{"HEX_DIGITS"};
        }
        try {
            check_bytes(t, b);
        } catch (const Refused &e) {
            if (e.reason == "LIMIT")
                throw Refused{"OVER_LIMIT"};
            if (e.reason == "SCOPE")
                throw Refused{"HEX_LENGTH"};
            if (e.reason == "PADDING_BITS")
                throw Refused{"BITFIELD_PADDING"};
            if (e.reason == "TRAILING_ZEROS")
                throw Refused{"BITFIELD_TRAILING_ZEROS"};
            throw Refused{"BITFIELD_DELIMITER"};
        }
        return b;
    }
    if (t.choice) {
        require(v.is_object() && !v.empty(), "NO_DEFAULT");
        require(v.contains("selector") && v.contains("data"), "MISSING_FIELD");
        auto selector = integer(v.at("selector"), 1);
        append(selector, write(t.option(selector[0], "UNDECLARED_SELECTOR"), v.at("data")));
        return selector;
    }
    if (t.container) {
        require(v.is_object(), "STRUCT_NOT_AN_OBJECT");
        for (auto &name : t.names)
            require(v.contains(name), "MISSING_FIELD");
        require(v.size() == t.names.size(), "UNDECLARED_FIELD");
    } else {
        require(v.is_array(), "ELEMENT_KIND");
        require(t.vector ? v.size() == t.limit : v.size() <= t.limit, "OVER_LIMIT");
    }
    Buffer head, tail;
    usize size = 0;
    for (usize i = 0; i < v.size(); ++i)
        size += t.child(i).width ? t.child(i).width : 4;
    for (usize i = 0; i < v.size(); ++i) {
        auto &c = t.child(i);
        auto bytes = write(c, t.container ? v.at(t.names[i]) : v.at(i));
        if (c.width)
            append(head, bytes);
        else {
            append(head, little(u32(size + tail.size())));
            append(tail, bytes);
        }
    }
    append(head, tail);
    return head;
}
u64 below(u64 i, usize n, u64 offset) {
    require(n < 64 && i <= (UINT64_MAX >> n), "TOO_DEEP");
    return (i << n) | offset;
}
u64 locate(const Type &type, const J &path) {
    auto *t = &type;
    u64 index = 1;
    for (usize i = 0; i < path.size(); ++i) {
        auto step = path.at(i);
        require(t && !t->basic, "NO_PARTS");
        if (step.is_object()) {
            if (step.contains("mixin")) {
                auto &word = step.at("mixin");
                require((t->list && (word == "elementCount" || word == "__len__")) ||
                            (t->container && t->progress &&
                             (word == "fieldLayout" || word == "__active_fields__")) ||
                            (t->choice && (word == "typeSelector" || word == "__selector__")),
                        "NO_MIXIN");
                require(i + 1 == path.size(), "NO_PARTS_MIXIN");
                return below(index, 1, 1);
            }
            step = J(step.at(step.contains("field") ? "field" : "position"));
        }
        auto progressive = t->progress;
        if (t->list || t->choice || (t->container && progressive))
            index = below(index, 1, 0);
        auto count = t->chunks();
        u64 at = 0;
        if (t->container) {
            auto pos = std::find_if(t->names.begin(), t->names.end(), [&](auto &s) {
                return step.is_string() && step.get_ref<const string &>() == s;
            });
            require(pos != t->names.end(), "NO_SUCH_FIELD");
            usize k = pos - t->names.begin();
            at = t->positions[k];
            t = &t->children[k];
        } else {
            require(step.is_number_integer(), "NOT_A_POSITION");
            require(step >= 0, "NO_SUCH_POSITION");
            auto id = quantity(step);
            if (t->choice) {
                t = &t->option(id, "NO_SUCH_OPTION");
                continue;
            }
            require(progressive || id < t->limit, "NO_SUCH_POSITION");
            at = id / t->per_chunk();
            t = t->bits || t->bytes ? nullptr : &t->child(0);
        }
        if (!progressive)
            index = below(index, count ? std::bit_width(count - 1) : 0, at);
        else {
            usize depth = 0;
            while (depth < 64 && at >= (u64(1) << depth)) {
                index = below(index, 1, 1);
                at -= u64(1) << depth;
                depth += 2;
            }
            index = below(below(index, 1, 0), depth, at);
        }
    }
    return index;
}
// Record only populated nodes and the roots of their padding subtrees.
// Padding supplies zero leaves, but never the fields of an absent element.
struct Tree {
    std::map<u64, Root> nodes;
    std::set<u64> missing_spines;
    std::map<u64, unsigned> padding;
    Root get(u64 index) const {
        auto it = nodes.find(index);
        if (it != nodes.end())
            return it->second;
        unsigned distance = 0;
        for (; index; index >>= 1, ++distance) {
            require(!missing_spines.contains(index), "PATH_PAST_SPINE");
            auto pad = padding.find(index);
            if (pad != padding.end() && distance <= pad->second)
                return zero_hash(pad->second - distance);
        }
        throw Refused{"PATH_INTO_GAP"};
    }
    template <class Leaf>
    Root binary(u64 pos, usize first, usize size, unsigned depth, const Leaf &leaf) {
        if (first >= size) {
            padding[pos] = depth;
            return nodes[pos] = zero_hash(depth);
        }
        if (depth == 0)
            return nodes[pos] = leaf(pos, first);
        auto left = binary(below(pos, 1, 0), first, size, depth - 1, leaf);
        auto right = binary(below(pos, 1, 1), first + (usize(1) << (depth - 1)), size, depth - 1, leaf);
        return nodes[pos] = pair_hash(left, right);
    }
    template <class Leaf>
    Root spine(u64 pos, usize first, usize size, unsigned depth, const Leaf &leaf) {
        if (first >= size) {
            missing_spines.insert(pos);
            return nodes[pos] = {};
        }
        auto left = binary(below(pos, 1, 0), first, size, depth, leaf);
        auto right = spine(below(pos, 1, 1), first + (usize(1) << depth), size, depth + 2, leaf);
        return nodes[pos] = pair_hash(left, right);
    }
    Root build(const Type &t, const J &v, u64 i = 1) {
        if (t.basic)
            return nodes[i] = chunk(write(t, v));
        if (t.choice) {
            auto id = quantity(v.at("selector"));
            auto left = build(t.option(id, "UNKNOWN_SELECTOR"), v.at("data"), below(i, 1, 0));
            return nodes[i] = pair_hash(left, nodes[below(i, 1, 1)] = number_chunk(id));
        }
        bool mix = t.list || (t.container && t.progress);
        auto pos = mix ? below(i, 1, 0) : i;
        Buffer bytes;
        bool packed = t.bits || t.bytes || (!t.container && t.child(0).basic);
        auto count = v.size();
        if (packed) {
            bytes = write(t, v);
            if (t.bytes)
                count = bytes.size();
            if (t.bits && t.list) {
                count = bit_count(bytes);
                set_bit(bytes, count, false);
                bytes.resize(ceil_div(count, 8));
            }
        }
        auto size = packed        ? ceil_div(bytes.size(), 32)
                    : t.container ? t.positions.back() + 1
                                  : v.size();
        auto leaf = [&](u64 index, usize n) -> Root {
            if (packed)
                return chunk(View(bytes).subspan(n * 32, std::min<usize>(32, bytes.size() - n * 32)));
            if (t.container) {
                auto p = std::find(t.positions.begin(), t.positions.end(), n);
                if (p == t.positions.end())
                    return {};
                auto k = p - t.positions.begin();
                return build(t.children[k], v.at(t.names[k]), index);
            }
            return build(t.child(0), v.at(n), index);
        };
        auto depth = t.chunks() ? std::bit_width(t.chunks() - 1) : 0;
        auto root = t.progress ? spine(pos, 0, size, 0, leaf) : binary(pos, 0, size, depth, leaf);
        if (!mix)
            return root;
        Root word{};
        if (t.list)
            word = number_chunk(count);
        else
            for (auto bit : t.positions)
                set_bit(word, bit, true);
        return nodes[i] = pair_hash(root, nodes[below(i, 1, 1)] = word);
    }
};
Root proof_node(const J &j) {
    auto bytes = unhex(j.get<string>());
    require(bytes.size() == 32, "COUNT");
    return chunk(bytes);
}
void branch(const Type &type, const J &j, const Tree &tree) {
    auto index = quantity(j.at("index"));
    ensure(index == locate(type, j.at("path")), "incorrect path");
    require(index != 1, "ROOT_HAS_NO_BRANCH");
    auto node = tree.get(index);
    auto hash = proof_node(j.at("leaf"));
    auto &path = j.at("branch");
    std::vector<Root> siblings;
    for (auto &x : path)
        siblings.push_back(proof_node(x));
    require(siblings.size() + 1 == usize(std::bit_width(index)), "BRANCH_LENGTH");
    bool same = node == hash;
    for (usize k = 0; k < siblings.size(); ++k) {
        auto sibling = siblings[k];
        same &= tree.get(index ^ 1) == sibling;
        if (j.contains("branchIndices") && j.at("branchIndices").size() > k)
            ensure(quantity(j.at("branchIndices")[k]) == (index ^ 1), "wrong proof index");
        hash = index & 1 ? pair_hash(sibling, hash) : pair_hash(hash, sibling);
        index >>= 1;
    }
    require(hash == tree.get(1), "");
    ensure(same, "generated proof mismatch");
}
void multiproof(const Type &type, const J &j, const Tree &tree) {
    auto &indices = j.at("indices");
    require(!indices.empty(), "EMPTY_REQUEST");
    std::set<u64> leaves, path;
    std::set<u64, std::greater<>> helpers;
    for (usize i = 0; i < indices.size(); ++i) {
        auto k = quantity(indices[i]);
        ensure(k && k == locate(type, j.at("paths").at(i)), "multiproof path mismatch");
        require(leaves.insert(k).second, "REPEATED_INDEX");
    }
    for (auto k : leaves) {
        path.insert(k);
        while (k > 1) {
            helpers.insert(k ^ 1);
            k >>= 1;
            require(!leaves.contains(k), "NESTED_INDEX");
            path.insert(k);
        }
    }
    for (auto k : path)
        helpers.erase(k);
    require(j.at("leaves").size() == indices.size(), "LEAF_COUNT");
    require(j.at("proof").size() == helpers.size(), "PROOF_LENGTH");
    std::map<u64, Root> nodes;
    for (usize i = 0; i < indices.size(); ++i)
        nodes[quantity(indices[i])] = proof_node(j.at("leaves")[i]);
    usize n = 0;
    for (auto k : helpers) {
        ensure(quantity(j.at("helperIndices").at(n)) == k, "wrong helper index");
        nodes[k] = proof_node(j.at("proof").at(n++));
    }
    bool same = true;
    for (auto &[k, v] : nodes)
        same &= tree.get(k) == v;
    while (nodes.size() > 1) {
        auto k = nodes.rbegin()->first;
        ensure(k > 1 && nodes.contains(k ^ 1), "incomplete multiproof");
        nodes[k / 2] = pair_hash(nodes.at(k & ~u64(1)), nodes.at(k | 1));
        nodes.erase(k);
        nodes.erase(k ^ 1);
    }
    require(nodes.at(1) == tree.get(1), "");
    ensure(same, "generated multiproof mismatch");
}
void check(const string &group, const J &j) {
    Type type(j.at("typeDescriptor"));
    if (group == "ssz_type_rejection")
        return;
    if (group == "ssz_json") {
        auto b = write(type, j.at("document"));
        ensure(read(type, b) == j.at("document"), "JSON roundtrip mismatch");
        ensure(b == unhex(j.at("serialized").get<string>()), "JSON encoding mismatch");
        return;
    }
    if (group == "ssz_gindex") {
        ensure(j.contains("chunkCount") == !type.progress, "wrong tree type");
        if (!type.progress) {
            auto n = type.chunks();
            ensure(quantity(j.at("chunkCount")) == n && quantity(j.at("treeWidth")) == std::bit_ceil(n),
                   "chunk count mismatch");
        }
        auto index = locate(type, j.at("path"));
        ensure(quantity(j.at("gindex")) == index &&
                   quantity(j.at("depth")) + 1 == usize(std::bit_width(index)),
               "gindex mismatch");
        return;
    }
    auto b = unhex(j.at("serialized").get<string>());
    auto data = read(type, b);
    if (group == "ssz" && !j.at("valid").get<bool>())
        return;
    ensure(data == j.at("value") && write(type, data) == b, "binary roundtrip mismatch");
    Tree tree;
    ensure(tree.build(type, data) == fixed(j.at("root")), "root mismatch");
    if (group == "proof")
        branch(type, j, tree);
    else if (group == "multiproof")
        multiproof(type, j, tree);
    else
        ensure(group == "ssz", "unsupported SSZ format");
}
} // namespace
void schema_case(const string &group, const fs::path &file) {
    auto j = J::parse(text(file));
    auto expected = j.at("valid").get<bool>();
    try {
        check(group, j);
    } catch (const Refused &error) {
        if (expected || j.value("rejectionReason", "") != error.reason)
            throw std::runtime_error("refused with " + error.reason + ", expected " +
                                     j.value("rejectionReason", expected ? "valid" : ""));
        return;
    }
    ensure(expected, "invalid SSZ case accepted");
}
