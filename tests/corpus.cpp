// SPDX-License-Identifier: GPL-3.0-only
// Upstream SSZ fuzz seeds and EthLib examples, following eth-cl-rattle
// tests/others_chain. See tools/references.tsv for client revisions.
#include "cl/light.hpp"
#include "cl/node.hpp"
#include <iostream>
#include <map>
#include <sstream>
#include <set>
using namespace cl;
using std::string;
namespace {
template <class T> void roundtrip(const Spec &s, View b) {
    auto t = decode<T>(s, b);
    if (!std::ranges::equal(b, encode(s, t)))
        throw std::runtime_error("noncanonical SSZ roundtrip");
}
template <class T> void agrees(const Spec &s, View b, bool valid) {
    bool accepted = true;
    try {
        roundtrip<T>(s, b);
    } catch (const Invalid &) {
        accepted = false;
    }
    ensure(accepted == valid, "unexpected decoding result");
}
void lambda(View raw) {
    ensure(!raw.empty(), "empty seed");
    auto k = raw[0] % 38;
    auto data = raw.subspan(1);
    Spec s(true);
    for (auto f : FORKS)
        s.epochs[usize(f)] = f <= Fork::Gloas ? usize(f) : FAR_FUTURE;
    if (k == 37) {
        usize n = 0;
        while (!data.empty()) {
            auto len = read_slot(data, 0);
            ensure(len >= 4 && len <= data.size() - 8, "bad update framing");
            Bytes<4> digest;
            std::copy_n(data.begin() + 8, 4, digest.begin());
            s.fork = digest_fork(s, digest, {});
            roundtrip<LightClientUpdate>(s, data.subspan(12, len - 4));
            data = data.subspan(8 + len);
            ++n;
        }
        ensure(n && n <= 128, "invalid update range");
        return;
    }
    if (k == 13)
        return roundtrip<SignedVoluntaryExit>(s.at(Fork::Capella), data);
    ensure(!data.empty(), "missing fork");
    s.fork = FORKS[data[0] % 8];
    data = data.subspan(1);
    switch (k) {
    case 0:
        return roundtrip<SignedBeaconBlock>(s, data);
    case 1:
        return roundtrip<BeaconState>(s, data);
    case 32:
        return roundtrip<LightClientHeader>(s, data);
    case 33:
        return roundtrip<LightClientBootstrap>(s, data);
    case 34:
        return roundtrip<LightClientUpdate>(s, data);
    case 35:
        return roundtrip<LightClientFinalityUpdate>(s, data);
    case 36:
        return roundtrip<LightClientOptimisticUpdate>(s, data);
    default:
        throw std::runtime_error("unhandled Ethlambda seed type");
    }
}
LightClientUpdate from_facts(const Spec &s, string facts) {
    std::replace(facts.begin(), facts.end(), '/', ' ');
    std::istringstream in(facts);
    auto u = zero<LightClientUpdate>(s);
    u64 votes;
    bool next, final;
    ensure(bool(in >> votes >> std::boolalpha >> next >> final >> u.attested_header.beacon.slot >>
                u.finalized_header.beacon.slot >> u.signature_slot),
           "invalid ranking input");
    for (usize i = 0; i < votes; ++i)
        u.sync_aggregate.sync_committee_bits.set(i, true);
    if (next)
        u.next_sync_committee_branch.edit(0).fill(1);
    if (final)
        u.finality_branch.edit(0).fill(1);
    return u;
}
void ethlib(const fs::path &file) {
    std::istringstream lines(text(file));
    string line;
    usize count = 0;
    while (std::getline(lines, line)) {
        std::istringstream row(line);
        string name, token;
        row >> name;
        std::map<string, string> fields;
        while (row >> token) {
            auto split = token.find('=');
            if (split != token.npos)
                fields[token.substr(0, split)] = token.substr(split + 1);
        }
        auto num = [&](const string &key) { return std::stoull(fields.at(key)); };
        if (name == "update_ranking") {
            Spec s(fields.at("preset") == "minimal", Fork::Altair);
            auto a = from_facts(s, fields.at("new")), b = from_facts(s, fields.at("old"));
            ensure(better_update(s, a, b) == (fields.at("better") == "true"), "EthLib update ordering");
        } else if (name == "state_gindices") {
            Spec s(false, parse_fork(fields.at("fork")));
            auto st = zero<BeaconState>(s);
            ensure(state_proof(s, st, 20).index == num("finalized_root") &&
                       state_proof(s, st, 22).index == num("current_sync_committee") &&
                       state_proof(s, st, 23).index == num("next_sync_committee"),
                   "EthLib state paths");
        } else if (name == "gindex_constant") {
            auto which = fields.at("name");
            Spec s(false, which.ends_with("_GLOAS")   ? Fork::Gloas
                          : which.ends_with("_DENEB") ? Fork::Deneb
                                                      : Fork::Capella);
            auto b = zero<BeaconBlockBody>(s);
            auto path = execution_proof(s, b);
            auto index = path.index;
            if (!s.has(Fork::Gloas) && which != "EXECUTION_PAYLOAD_GINDEX") {
                auto inner = block_hash_proof(s, execution_header(s, b.execution_payload));
                ensure(inner.verifies(path.leaf), "bad block hash proof");
                index = (index << inner.branch.size()) | (inner.index ^ (1ULL << inner.branch.size()));
            }
            ensure(path.verifies(hash_tree_root(s, b)) && index == num("value"),
                   "EthLib execution path");
        } else
            continue;
        ++count;
    }
    ensure(count == 57, "missing EthLib light fixtures");
}
bool bitlist(View x, usize n) {
    return !x.empty() && x.back() && (x.size() - 1) * 8 + std::bit_width(x.back()) - 1 <= n;
}
bool nested(View x) {
    if (x.empty())
        return true;
    if (x.size() < 4)
        return false;
    usize first = offset_at(x, 0);
    if (!first || first % 4 || first > 64 || first > x.size())
        return false;
    for (usize pos = 0; pos < first; pos += 4) {
        usize start = offset_at(x, pos), end = pos + 4 < first ? offset_at(x, pos + 4) : x.size();
        if (end < start || end - start > 256)
            return false;
    }
    return true;
}
struct OpaqueContainer {
    u64 x{};
    u32 y{};
    u64 z{};
    Root blob{};
    static constexpr bool progressive = false;
    template <class Self, class Visitor> static void visit(const Spec &, Self &c, Visitor &v) {
        v(c.x, "x");
        v(c.y, "y");
        v(c.z, "z");
        v(c.blob, "blob");
    }
};
template <class T> void opaque_list(Spec &s, View x) {
    s.max_validators_per_committee = 1 << 20;
    using List = Seq<T, Shape::AttestingIndices>;
    auto aligned = x.first(x.size() / sizeof(T) * sizeof(T));
    if (aligned.size() != x.size())
        agrees<List>(s, x, false);
    auto list = decode<List>(s, aligned);
    auto root = bytes_root(aligned, s.max_validators_per_committee * sizeof(T));
    ensure(std::ranges::equal(encode(s, list), aligned) &&
               hash_tree_root(s, list) == pair_hash(root, number_chunk(list.size())),
           "opaque list roundtrip");
}
void lodestar(const string &name, u8 k, View x) {
    Spec s;
    if (name == "ssz_basic") {
        switch (k % 7) {
        case 0:
            return agrees<bool>(s, x, x.size() == 1 && x[0] < 2);
        case 1:
            return agrees<u8>(s, x, x.size() == 1);
        case 2:
            return agrees<u16>(s, x, x.size() == 2);
        case 3:
            return agrees<Bytes<4>>(s, x, x.size() == 4);
        case 4:
            return agrees<u64>(s, x, x.size() == 8);
        case 5:
            return agrees<Bytes<16>>(s, x, x.size() == 16);
        default:
            return agrees<Root>(s, x, x.size() == 32);
        }
    } else if (name == "ssz_bitlist") {
        auto n = std::array{8u, 64u, 2048u}[k % 3];
        s.max_validators_per_committee = n;
        return agrees<Bits<Shape::AggregationBits>>(s, x, bitlist(x, n));
    } else if (name == "ssz_bitvector") {
        auto n = std::array{4u, 32u, 64u, 512u}[k % 4];
        s.sync_committee_size = n;
        return agrees<Bits<Shape::SyncCommitteeSize>>(
            s, x, x.size() == ceil_div(n, 8) && (n != 4 || x[0] < 16));
    } else if (name == "ssz_bytelist") {
        s.max_extra_data_bytes = std::array{32u, 256u, 1024u}[k % 3];
        return agrees<Seq<u8, Shape::ExtraData>>(s, x, x.size() <= s.max_extra_data_bytes);
    } else if (name == "ssz_opaque_roundtrip") {
        switch (k % 4) {
        case 0:
            return opaque_list<u64>(s, x);
        case 1:
            return opaque_list<u32>(s, x);
        case 2:
            if (x.size() != 52)
                return agrees<OpaqueContainer>(s, x, false);
            {
                auto c = decode<OpaqueContainer>(s, x);
                auto left = pair_hash(chunk(x.first(8)), chunk(x.subspan(8, 4)));
                auto right = pair_hash(chunk(x.subspan(12, 8)), chunk(x.last(32)));
                ensure(hash_tree_root(s, c) == pair_hash(left, right) &&
                           std::ranges::equal(encode(s, c), x),
                       "opaque container mismatch");
                return;
            }
        default:
            s.sync_committee_size = 519;
            using Vec = Seq<u64, Shape::SyncCommitteeSize>;
            if (x.size() < 4152)
                return agrees<Vec>(s, x, false);
            auto vec = decode<Vec>(s, x.first(4152));
            ensure(std::ranges::equal(encode(s, vec), x.first(4152)) &&
                       hash_tree_root(s, vec) == bytes_root(x.first(4152), 4152),
                   "opaque vector mismatch");
            return;
        }
    } else if (name == "ssz_lists") {
        if (k % 4 == 0) {
            s.max_validators_per_committee = 128;
            return agrees<Seq<u64, Shape::AttestingIndices>>(s, x,
                                                             x.size() % 8 == 0 && x.size() / 8 <= 128);
        }
        if (k % 4 == 1) {
            s.max_validators_per_committee = 256;
            return agrees<Seq<u32, Shape::AttestingIndices>>(s, x,
                                                             x.size() % 4 == 0 && x.size() / 4 <= 256);
        }
        if (k % 4 == 2) {
            s.max_extra_data_bytes = 64;
            bool valid = x.size() <= 64 && std::ranges::all_of(x, [](auto b) { return b < 2; });
            bool accepted = true;
            try {
                auto seq = decode<Seq<u8, Shape::ExtraData>>(s, x);
                for (auto b : seq)
                    decode<bool>(s, {&b, 1});
                ensure(std::ranges::equal(encode(s, seq), x), "bool list roundtrip");
            } catch (const Invalid &) {
                accepted = false;
            }
            ensure(accepted == valid, "bool list verdict");
            return;
        }
        s.max_bytes_per_transaction = 256;
        s.max_transactions_per_payload = 16;
        return agrees<Seq<Transaction, Shape::Transactions>>(s, x, nested(x));
    } else if (name == "ssz_containers") {
        switch (k % 8) {
        case 0:
            return agrees<ForkRecord>(s, x, x.size() == 16);
        case 1:
            return agrees<Checkpoint>(s, x, x.size() == 40);
        case 2:
            return agrees<AttestationData>(s, x, x.size() == 128);
        case 3:
            return agrees<Eth1Data>(s, x, x.size() == 72);
        case 4:
            return agrees<BeaconBlockHeader>(s, x, x.size() == 112);
        case 5:
            return agrees<Validator>(s, x, x.size() == 121 && x[88] < 2);
        case 6:
            return agrees<Attestation>(
                s, x, x.size() >= 228 && offset_at(x, 0) == 228 && bitlist(x.subspan(228), 2048));
        default:
            return agrees<IndexedAttestation>(s, x,
                                              x.size() >= 228 && offset_at(x, 0) == 228 &&
                                                  (x.size() - 228) % 8 == 0 &&
                                                  (x.size() - 228) / 8 <= 2048);
        }
    }
    throw std::runtime_error("unknown corpus");
}
} // namespace
void corpus_ethlambda(const fs::path &base) {
    const std::set<string> valid = {"phase0-block",
                                    "electra-block",
                                    "voluntary-exit",
                                    "phase0-state",
                                    "fulu-state",
                                    "light-client-header-fulu",
                                    "light-client-bootstrap-altair",
                                    "light-client-update-electra",
                                    "light-client-update-gloas",
                                    "light-client-finality-update-deneb",
                                    "light-client-optimistic-update-bellatrix",
                                    "light-client-updates-two-forks"};
    usize count = 0, ok = 0;
    for (auto &f : fs::directory_iterator(base / "fuzz/corpus/ssz_roundtrip")) {
        auto raw = read_file(f.path());
        bool accepted = true;
        try {
            lambda(raw);
        } catch (const Invalid &) {
            accepted = false;
        }
        if (accepted != valid.contains(f.path().filename().string()))
            throw std::runtime_error(f.path().filename().string() + " decoding mismatch");
        ok += accepted;
        ++count;
    }
    ensure(count == 23 && ok == valid.size(), "missing Ethlambda SSZ seeds");
    ethlib(base / "soundness/ethlib_vectors.txt");
}
void corpus_lodestar(const fs::path &base) {
    usize checked = 0;
    for (string name : {"ssz_basic", "ssz_bitlist", "ssz_bitvector", "ssz_bytelist", "ssz_containers",
                        "ssz_lists", "ssz_opaque_roundtrip"})
        for (auto suffix : {"-initial", "-cmin"}) {
            auto dir = base / (name + suffix);
            if (!fs::exists(dir))
                continue;
            for (auto &file : fs::directory_iterator(dir)) {
                auto input = read_file(file.path());
                if (input.size() < 2)
                    continue;
                try {
                    lodestar(name, input[0], View(input).subspan(1));
                } catch (const std::exception &e) {
                    throw std::runtime_error(file.path().string() + " " + e.what());
                }
                ++checked;
            }
        }
    std::cout << "Lodestar SSZ corpus " << checked << "\n";
    ensure(checked == 178, "missing Lodestar corpus");
    usize blocks = 0;
    for (auto &f : fs::directory_iterator(base / "ssz_signed_block-cmin")) {
        auto name = f.path().filename().string();
        auto pos = name.find('-') + 1;
        auto fork = parse_fork(name.substr(pos, name.find('-', pos) - pos));
        Spec s(false, fork);
        auto data = read_file(f.path());
        ensure(data.size() > 101, "missing signed block");
        auto bytes = View(data).subspan(1);
        agrees<SignedBeaconBlock>(s, bytes, fork != Fork::Heze);
        agrees<SignedBeaconBlock>(s, bytes.first(100), false);
        ++blocks;
    }
    ensure(blocks == 9, "missing signed blocks");
}

// These are unlabelled fuzzer inputs. Check canonical serialization of
// every point accepted by blst, including chunks after the selector byte.
void corpus_lodestar_bls(const fs::path &base) {
    usize count = 0, keys = 0, signatures = 0;
    auto one = [&](View raw) {
        if (raw.size() == 48) {
            blst_p1_affine key;
            if (blst_p1_uncompress(&key, raw.data()) != BLST_SUCCESS || !blst_p1_affine_in_g1(&key))
                return;
            Pubkey out;
            blst_p1_affine_compress(out.data(), &key);
            ensure(std::ranges::equal(out, raw), "noncanonical key");
            ++keys;
        } else if (raw.size() == 96) {
            blst_p2_affine sig;
            if (blst_p2_uncompress(&sig, raw.data()) != BLST_SUCCESS || !blst_p2_affine_in_g2(&sig))
                return;
            Bytes<96> out;
            blst_p2_affine_compress(out.data(), &sig);
            ensure(std::ranges::equal(out, raw), "noncanonical signature");
            ++signatures;
        }
    };
    for (string name : {"bls_public_key", "bls_signature", "bls_aggregate_pk", "bls_aggregate_sig"}) {
        usize size = (name.ends_with("pk") || name.ends_with("key")) ? 48 : 96;
        for (auto &f : fs::directory_iterator(base / (name + "-cmin"))) {
            auto input = read_file(f.path());
            one(input);
            for (usize skip : {0, 1})
                for (usize pos = skip; pos < input.size(); pos += size)
                    one(View(input).subspan(pos, std::min(size, input.size() - pos)));
            ++count;
        }
    }
    ensure(count == 72 && keys && signatures, "missing Lodestar BLS corpus");
}
