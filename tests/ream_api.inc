// SPDX-License-Identifier: GPL-3.0-only
// Ream's testing/beacon-api/tests/serialization.rs uses synthetic objects.
// Test the complete encodings, without treating them as valid transitions.
// tests/ream_vectors.py computes the expected SSZ digests and roots independently.
struct ReamReader : Gaps {
    using J = cl::fixtures::J;
    const Spec &s;
    const J &fields;
    usize seen = 0;

    template <class T> void operator()(T &out, const char *name) {
        ++seen;
        const auto &value = fields.at(name);
        if constexpr (std::is_same_v<T, Root>) {
            // Both examples have a decimal base fee small enough for uint64.
            if (std::string_view(name) == "base_fee_per_gas") {
                out = number_chunk(cl::fixtures::num(value));
                return;
            }
        }
        read(out, value);
    }
    template <class T, Shape S, bool Track> void read(Sequence<T, S, Track> &out, const J &value) const {
        if constexpr (std::is_same_v<T, u8> && S != Shape::Registry) {
            // Transactions and extra_data are hex. Participation flags are arrays.
            Codec<Sequence<T, S, Track>>::read(s, unhex(value.get<string>()), out);
        } else {
            ensure(value.is_array(), "expected Ream array");
            bounds(S, s).check(value.size());
            std::vector<T> entries(value.size());
            for (usize i = 0; i < entries.size(); ++i)
                read(entries[i], value.at(i));
            out.replace(std::move(entries));
        }
    }
    template <class T> void read(T &out, const J &value) const {
        if constexpr (std::is_same_v<T, bool>)
            out = value.get<bool>();
        else if constexpr (std::is_integral_v<T>) {
            const auto n = cl::fixtures::num(value);
            ensure(n <= std::numeric_limits<T>::max(), "Ream integer overflow");
            out = T(n);
        } else if constexpr (requires(ReamReader &v) { T::visit(s, out, v); }) {
            ReamReader child{{}, s, value};
            T::visit(s, out, child);
            ensure(value.is_object() && child.seen == value.size(), "unexpected Ream field");
        } else
            Codec<T>::read(s, unhex(value.get<string>()), out);
    }
};

template <class T>
T ream_api(const Spec &s, const fs::path &path, const char *json_digest, const char *ssz_digest,
           const char *root) {
    const auto raw = read_file(path);
    ensure(hex(sha256(raw)) == json_digest, "changed Ream JSON fixture");
    const auto wrapper = cl::fixtures::J::parse(raw);
    ensure(wrapper.size() == 4 && wrapper.at("version") == names[usize(s.fork)] &&
               wrapper.at("execution_optimistic") == false && wrapper.at("finalized") == false,
           "wrong Ream Beacon API metadata");
    T item{};
    ReamReader{{}, s, wrapper}.read(item, wrapper.at("data"));
    auto bytes = encode(s, item);
    ensure(hex(sha256(bytes)) == ssz_digest, "Ream SSZ digest mismatch");
    auto decoded = decode<T>(s, bytes);
    ensure(decoded == item && encode(s, decoded) == bytes && hex(hash_tree_root(s, decoded)) == root,
           "Ream SSZ roundtrip or root mismatch");
    bytes.pop_back();
    reject([&] { (void)decode<T>(s, bytes); });
    return decoded;
}

void ream_block(const fs::path &path) {
    const Spec s(false, Fork::Electra);
    const auto block = ream_api<SignedBeaconBlock>(
        s, path, "0x5d314b88793a09089288ffe3c3c92d453f394c7e5cf072f386ac8261772cf8a8",
        "0x2099539ca5a20c78f2d27e9fdde3153b9148da8c4059ad60655c9d5d37914d3d",
        "0x3f1f4a21b1c31c81c8a9e6a89409d572ee7774dd30cf6b39080ab4e10b1227ae");
    const auto &body = block.message.body;
    const auto root = chunk(unhex("3d481f6bef35e363d7efc9356fd0e3b61d75ebeace4a94f39b7db2245fa7b51b"));
    ensure(block.message.slot == 1 && hash_tree_root(s, body) == root, "wrong Ream Electra body");
    auto proof = execution_proof(s, body);
    ensure(proof.index == 25 && proof.verifies(root) &&
               proof.leaf == hash_tree_root(s, execution_header(s, body.execution_payload)),
           "wrong Ream payload proof");
    proof.leaf[0] ^= 1;
    ensure(!proof.verifies(root), "accepted changed Ream payload");
    auto blob = commitments_proof(s, body, 0);
    ensure(blob.leaf == hash_tree_root(s, body.blob_kzg_commitments.at(0)) && blob.verifies(root),
           "wrong Ream commitment proof");
    reject([&] { (void)commitments_proof(s, body, 1); });
}

void ream_state(const fs::path &path) {
    const Spec s(false, Fork::Fulu);
    const auto state = ream_api<BeaconState>(
        s, path, "0xedbae632c3b8219a9341283c36eff6ce7049634c6e8971b2c6bf826ad6312cfb",
        "0x5e7e5bcbc007319789b5744e788f60bc3287b513ed0c9f5edcdd49db4bbd5f3e",
        "0x610e4d5a7b05a1101255c129b47fce59e968436e648f682ee73bbadd63915d50");
    const auto &header = state.latest_block_header;
    ensure(header.slot == 1 && hex(header.parent_root) ==
                                   "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2",
           "wrong Ream state header");
    const auto root = hash_tree_root(s, state);
    for (usize index : {20, 22, 23}) {
        auto proof = state_proof(s, state, index);
        ensure(proof.index == (index == 20 ? 169 : 64 + index) && proof.verifies(root),
               "wrong Ream state proof");
        proof.branch.front()[0] ^= 1;
        ensure(!proof.verifies(root), "accepted changed Ream state proof");
    }
}
