// SPDX-License-Identifier: GPL-3.0-only
// Functional interoperability checks for the pinned blst and c-kzg libraries.
#include "cl/transition.hpp"
#include "fixtures.hpp"
#include <ckzg.h>
using namespace cl;
using namespace cl::fixtures;
namespace {
constexpr std::string_view pop = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
constexpr std::string_view hash_tag = "QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
const u8 *raw(std::string_view s) {
    return reinterpret_cast<const u8 *>(s.data());
}
J answer(bool b) {
    return b ? "true" : "false";
}
blst_p2_affine signature(const J &j) {
    auto bytes = fixed<96>(j);
    blst_p2_affine p;
    ensure(blst_p2_uncompress(&p, bytes.data()) == BLST_SUCCESS && blst_p2_affine_in_g2(&p),
           "invalid G2 point");
    return p;
}
blst_p1_affine point(const J &j) {
    auto bytes = fixed<48>(j);
    blst_p1_affine p;
    ensure(blst_p1_uncompress(&p, bytes.data()) == BLST_SUCCESS && blst_p1_affine_in_g1(&p),
           "invalid G1 point");
    return p;
}
bool verify(const string &name, const J &j) {
    try {
        Shared shared;
        std::vector<Pubkey> keys;
        if (j.contains("pubkeys"))
            for (auto &p : j.at("pubkeys"))
                keys.push_back(fixed<48>(p));
        else
            keys.push_back(fixed<48>(j.at("pubkey")));
        if (name == "batch_verify") {
            auto &sigs = j.at("signatures"), &msgs = j.at("messages");
            ensure(keys.size() == sigs.size() && keys.size() == msgs.size(), "invalid batch lengths");
            for (usize i = 0; i < keys.size(); ++i)
                if (!shared.signature_set({&keys[i], 1}, fixed(msgs[i]), fixed<96>(sigs[i])).valid())
                    return false;
            return !keys.empty();
        }
        if (name == "aggregate_verify") {
            auto &msgs = j.at("messages");
            ensure(!keys.empty() && keys.size() == msgs.size(), "invalid aggregate lengths");
            std::vector<u64> storage(ceil_div(blst_pairing_sizeof(), sizeof(u64)));
            auto *ctx = reinterpret_cast<blst_pairing *>(storage.data());
            blst_pairing_init(ctx, true, raw(pop), pop.size());
            auto sig = signature(j.at("signature"));
            for (usize i = 0; i < keys.size(); ++i) {
                auto pk = point(j.at("pubkeys")[i]);
                auto msg = fixed(msgs[i]);
                if (blst_p1_affine_is_inf(&pk) ||
                    blst_pairing_aggregate_pk_in_g1(ctx, &pk, i ? nullptr : &sig, msg.data(), msg.size(),
                                                    nullptr, 0) != BLST_SUCCESS)
                    return false;
            }
            blst_pairing_commit(ctx);
            return blst_pairing_finalverify(ctx, nullptr);
        }
        auto sig = fixed<96>(j.at("signature"));
        if (keys.empty())
            return name == "eth_fast_aggregate_verify" && sig == INFINITY_SIGNATURE;
        return shared.signature_set(keys, fixed(j.at("message")), sig).valid();
    } catch (const Invalid &) {
        return false;
    }
}
J bls(const string &name, const J &j) {
    if (name == "deserialization_G1" || name == "deserialization_G2") {
        try {
            if (name == "deserialization_G1")
                point(j.at("pubkey"));
            else
                signature(j.at("signature"));
            return answer(true);
        } catch (const Invalid &) {
            return answer(false);
        }
    }
    if (name == "hash_to_G2") {
        auto msg = j.at("msg").get<string>();
        blst_p2 p;
        blst_hash_to_g2(&p, raw(msg), msg.size(), raw(hash_tag), hash_tag.size(), nullptr, 0);
        blst_p2_affine a;
        blst_p2_to_affine(&a, &p);
        auto coordinate = [](const blst_fp2 &value) {
            Pubkey lo, hi;
            blst_bendian_from_fp(lo.data(), &value.fp[0]);
            blst_bendian_from_fp(hi.data(), &value.fp[1]);
            return hex(lo) + "," + hex(hi);
        };
        return J{{"x", coordinate(a.x)}, {"y", coordinate(a.y)}};
    }
    if (name == "sign") {
        auto key = fixed(j.at("privkey")), msg = fixed(j.at("message"));
        blst_scalar sk;
        blst_scalar_from_bendian(&sk, key.data());
        ensure(blst_sk_check(&sk), "invalid scalar");
        blst_p2 hash, sig;
        blst_hash_to_g2(&hash, msg.data(), msg.size(), raw(pop), pop.size(), nullptr, 0);
        blst_sign_pk_in_g1(&sig, &hash, &sk);
        Signature bytes;
        blst_p2_compress(bytes.data(), &sig);
        return hex(bytes);
    }
    if (name == "aggregate") {
        ensure(!j.empty(), "no signatures");
        blst_p2 sum{};
        for (auto &x : j) {
            auto p = signature(x);
            blst_p2_add_or_double_affine(&sum, &sum, &p);
        }
        Signature bytes;
        blst_p2_compress(bytes.data(), &sum);
        return hex(bytes);
    }
    if (name == "eth_aggregate_pubkeys") {
        std::vector<Pubkey> keys;
        for (auto &x : j)
            keys.push_back(fixed<48>(x));
        return hex(Shared{}.aggregate_key(keys));
    }
    if (name == "verify" || name == "fast_aggregate_verify" || name == "eth_fast_aggregate_verify" ||
        name == "aggregate_verify" || name == "batch_verify")
        return answer(verify(name, j));
    throw std::runtime_error("unrecognized BLS function");
}

void check(C_KZG_RET result) {
    if (result == C_KZG_BADARGS)
        throw Invalid("bad KZG inputs");
    if (result != C_KZG_OK)
        throw std::runtime_error("KZG internal error");
}
struct Setup {
    KZGSettings settings{};
    Setup() {
        const char *file = ".deps/c-kzg/src/trusted_setup.txt";
        ensure(hex(sha256(read_file(file))) ==
                   "0xd39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7",
               "wrong setup");
        auto close = [](FILE *f) { std::fclose(f); };
        std::unique_ptr<FILE, decltype(close)> f(std::fopen(file, "rb"), close);
        ensure(bool(f), "cannot open setup");
        check(load_trusted_setup_file(&settings, f.get(), 0));
    }
    ~Setup() { free_trusted_setup(&settings); }
};
template <class T> T value(const J &j) {
    return std::bit_cast<T>(fixed<sizeof(T)>(j));
}
template <class T> std::vector<T> values(const J &j) {
    ensure(j.is_array(), "expected list");
    std::vector<T> out;
    out.reserve(j.size());
    for (auto &x : j) {
        if constexpr (std::is_same_v<T, u64>)
            out.push_back(num(x));
        else
            out.push_back(value<T>(x));
    }
    return out;
}
template <class T> J encoded(const std::vector<T> &data) {
    J array = J::array();
    for (auto &x : data)
        array.push_back(hex(x.bytes));
    return array;
}
J kzg(const KZGSettings *s, const string &name, const J &j) {
    bool ok = false;
    if (name == "verify_blob_kzg_proof_batch") {
        auto blobs = values<Blob>(j.at("blobs"));
        auto keys = values<Bytes48>(j.at("commitments")), proofs = values<Bytes48>(j.at("proofs"));
        ensure(keys.size() == blobs.size() && keys.size() == proofs.size(), "bad batch lengths");
        check(
            verify_blob_kzg_proof_batch(&ok, blobs.data(), keys.data(), proofs.data(), keys.size(), s));
        return answer(ok);
    }
    if (name == "verify_cell_kzg_proof_batch" ||
        name == "compute_verify_cell_kzg_proof_batch_challenge") {
        auto keys = values<Bytes48>(j.at("commitments")), proofs = values<Bytes48>(j.at("proofs"));
        auto ids = values<u64>(j.at("cell_indices"));
        ensure(ids.size() == proofs.size(), "bad proof count");
        if (name == "verify_cell_kzg_proof_batch") {
            auto cells = values<::Cell>(j.at("cells"));
            ensure(keys.size() == ids.size() && keys.size() == cells.size(), "bad batch lengths");
            check(verify_cell_kzg_proof_batch(&ok, keys.data(), ids.data(), cells.data(), proofs.data(),
                                              ids.size(), s));
            return answer(ok);
        }
        auto indices = values<u64>(j.at("commitment_indices"));
        std::vector<::Cell> cells;
        for (auto &row : j.at("cosets_evals")) {
            auto elements = values<Bytes32>(row);
            ensure(elements.size() == FIELD_ELEMENTS_PER_CELL, "bad coset size");
            std::memcpy(cells.emplace_back().bytes, elements.data(), BYTES_PER_CELL);
        }
        ensure(cells.size() == ids.size() && indices.size() == ids.size(), "bad batch lengths");
        fr_t fr;
        check(compute_verify_cell_kzg_proof_batch_challenge(&fr, keys.data(), keys.size(),
                                                            indices.data(), ids.data(), cells.data(),
                                                            proofs.data(), ids.size()));
        Bytes32 out;
        bytes_from_bls_field(&out, &fr);
        return hex(out.bytes);
    }
    if (name == "compute_cells" || name == "compute_cells_and_kzg_proofs" ||
        name == "recover_cells_and_kzg_proofs") {
        std::vector<::Cell> cells(CELLS_PER_EXT_BLOB);
        std::vector<Bytes48> proofs(CELLS_PER_EXT_BLOB);
        if (name == "recover_cells_and_kzg_proofs") {
            auto ids = values<u64>(j.at("cell_indices"));
            auto parts = values<::Cell>(j.at("cells"));
            ensure(parts.size() == ids.size(), "wrong cell count");
            check(recover_cells_and_kzg_proofs(cells.data(), proofs.data(), ids.data(), parts.data(),
                                               ids.size(), s));
        } else {
            auto blob = value<Blob>(j.at("blob"));
            check(compute_cells_and_kzg_proofs(
                cells.data(), name == "compute_cells" ? nullptr : proofs.data(), &blob, s));
            if (name == "compute_cells")
                return encoded(cells);
        }
        return J::array({encoded(cells), encoded(proofs)});
    }
    if (name == "verify_kzg_proof") {
        auto key = value<Bytes48>(j.at("commitment")), proof = value<Bytes48>(j.at("proof"));
        auto z = value<Bytes32>(j.at("z")), y = value<Bytes32>(j.at("y"));
        check(verify_kzg_proof(&ok, &key, &z, &y, &proof, s));
        return answer(ok);
    }
    auto blob = value<Blob>(j.at("blob"));
    Bytes48 out;
    if (name == "blob_to_kzg_commitment") {
        check(blob_to_kzg_commitment(&out, &blob, s));
        return hex(out.bytes);
    }
    if (name == "compute_kzg_proof") {
        auto z = value<Bytes32>(j.at("z"));
        Bytes32 y;
        check(compute_kzg_proof(&out, &y, &blob, &z, s));
        return J::array({hex(out.bytes), hex(y.bytes)});
    }
    auto key = value<Bytes48>(j.at("commitment"));
    if (name == "compute_blob_kzg_proof") {
        check(compute_blob_kzg_proof(&out, &blob, &key, s));
        return hex(out.bytes);
    }
    if (name == "compute_challenge") {
        g1_t point;
        check(bytes_to_kzg_commitment(&point, &key));
        fr_t fr;
        compute_challenge(&fr, &blob, &point);
        Bytes32 result;
        bytes_from_bls_field(&result, &fr);
        return hex(result.bytes);
    }
    if (name == "verify_blob_kzg_proof") {
        auto proof = value<Bytes48>(j.at("proof"));
        check(verify_blob_kzg_proof(&ok, &blob, &key, &proof, s));
        return answer(ok);
    }
    throw std::runtime_error("unrecognized KZG function");
}
} // namespace
void crypto_case(const string &name, const fs::path &file, bool use_kzg) {
    auto data = yaml(file);
    auto &input = data.at("input");
    J actual;
    if (use_kzg) {
        static const Setup setup;
        try {
            actual = kzg(&setup.settings, name, input);
        } catch (const Invalid &) {
            actual = "null";
        }
    } else {
        try {
            actual = bls(name, input);
        } catch (const Invalid &) {
            actual = "null";
        }
    }
    if (actual != data.at("output"))
        throw std::runtime_error("library output " + actual.dump().substr(0, 48) + " expected " +
                                 data.at("output").dump().substr(0, 48));
}
