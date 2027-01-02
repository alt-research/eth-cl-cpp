// SPDX-License-Identifier: GPL-3.0-only
// Izar verification following eth-cl-rattle crates/{xmss,transition}. See NOTICE.
#include "cl/transition.hpp"
#include <ethash/keccak.h>
#include <openssl/evp.h>
#ifdef CL_LIGHT_LAZY_CRYPTO
#include "light_crypto.hpp"
#endif

namespace cl {
namespace {
Bytes<40> shake(View data) {
    Bytes<40> out;
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    ensure(ctx && EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr) == 1 &&
               EVP_DigestUpdate(ctx.get(), data.data(), data.size()) == 1 &&
               EVP_DigestFinalXOF(ctx.get(), out.data(), out.size()) == 1,
           "SHAKE256 failed");
    return out;
}
void be32(u8 *dest, u32 value) {
    for (int i = 3; i >= 0; --i) {
        dest[i] = u8(value);
        value >>= 8;
    }
}
// leanXMSS uses 20-byte nodes. Each input starts with the public parameter
// and a 22-byte address with the layer and tree set to zero.
void address(u8 *out, const PqPubkey &key, u8 kind, u32 a, u32 b, u32 c) {
    std::copy_n(key.begin(), 20, out);
    std::fill_n(out + 20, 9, 0);
    out[29] = kind;
    be32(out + 30, a);
    be32(out + 34, b);
    be32(out + 38, c);
}
void digest20(View input, u8 *dest) {
    auto h = ethash_keccak256(input.data(), input.size());
    std::copy_n(h.bytes, 20, dest);
}
} // namespace

bool is_pq_key(const Pubkey &key) {
    return std::all_of(key.begin(), key.begin() + 8, [](u8 b) { return b == 0; });
}
Pubkey as_pubkey(const PqPubkey &key) {
    Pubkey padded{};
    std::copy(key.begin(), key.end(), padded.begin() + 8);
    return padded;
}
static PqPubkey padded_digest(View input) {
    PqPubkey result{};
    auto digest = ethash_keccak256(input.data(), input.size());
    std::copy_n(digest.bytes, 32, result.begin());
    return result;
}
PqPubkey legacy_key(const Pubkey &key, u8 purpose) {
    Bytes<49> input;
    std::copy_n(key.begin(), 48, input.begin());
    input[48] = purpose;
    return padded_digest(input);
}
PqPubkey deposit_key(const Pubkey &key, const Root &credentials) {
    if (is_pq_key(key)) {
        PqPubkey result;
        std::copy_n(key.begin() + 8, 40, result.begin());
        return result;
    }
    Bytes<81> input;
    std::copy_n(key.begin(), 48, input.begin());
    std::copy_n(credentials.begin(), 32, input.begin() + 48);
    input[80] = 2;
    return padded_digest(input);
}

bool PqCheck::valid() const {
    static_assert(sizeof(PqSignature) == 4 + 20 + 80 * 20 + 32 * 20);
    const u8 *sig = signature.data();
    const u32 leaf = (u32(sig[0]) << 24) | (u32(sig[1]) << 16) | (u32(sig[2]) << 8) | sig[3];
    Bytes<124> input{};
    constexpr char frame[] = "\0\x12leanXMSS:160-v1\0\0\0";
    static_assert(sizeof(frame) - 1 == 20);
    std::copy_n(sig + 4, 20, input.begin());
    std::copy(key.begin(), key.end(), input.begin() + 20);
    std::copy_n(frame, 20, input.begin() + 60);
    // The signing root is padded to a 40-byte message in Izar.
    std::copy(message.begin(), message.end(), input.begin() + 80);
    std::copy_n(sig, 4, input.begin() + 120);
    auto h = ethash_keccak256(input.data(), input.size());
    Bytes<80> digits;
    unsigned sum = 0;
    for (usize i = 0; i < digits.size(); ++i) {
        digits[i] = (h.bytes[i / 4] >> (6 - 2 * (i % 4))) & 3;
        sum += digits[i];
    }
    if (sum != 160)
        return false;
    Bytes<42 + 80 * 20> ends;
    address(ends.data(), key, 1, leaf, 0, 0);
    for (u32 i = 0; i < digits.size(); ++i) {
        Bytes<62> step;
        address(step.data(), key, 0, leaf, i, 0);
        std::copy_n(sig + 24 + i * 20, 20, step.data() + 42);
        for (u8 from = digits[i]; from < 3; ++from) {
            step[41] = from;
            digest20(step, step.data() + 42);
        }
        std::copy_n(step.data() + 42, 20, ends.data() + 42 + i * 20);
    }
    Bytes<20> node;
    digest20(ends, node.data());
    u32 index = leaf;
    for (u32 i = 0; i < 32; ++i, index >>= 1) {
        Bytes<82> branch;
        address(branch.data(), key, 2, 0, i + 1, index >> 1);
        std::copy_n(node.data(), 20, branch.data() + 42 + 20 * (index & 1));
        std::copy_n(sig + 24 + 80 * 20 + i * 20, 20, branch.data() + 42 + 20 * ((index & 1) ^ 1));
        digest20(branch, node.data());
    }
    return std::equal(node.begin(), node.end(), key.begin() + 20);
}

Root verified_mix(const PqPubkey &root, u64 slot, const VrfProof &proof, const Root &mix) {
    ensure(proof.size() == 33, "wrong VRF proof length");
    Bytes<56> input;
    std::copy_n("VRF_LEAF", 8, input.begin());
    std::copy_n(proof[0].begin(), 40, input.begin() + 8);
    std::memcpy(input.data() + 48, &slot, 8);
    auto node = shake(input);
    for (usize i = 1; i < proof.size(); ++i, slot >>= 1) {
        Bytes<80> branch;
        std::copy_n(node.begin(), 40, branch.begin() + 40 * (slot & 1));
        std::copy_n(proof[i].begin(), 40, branch.begin() + 40 * ((slot & 1) ^ 1));
        node = shake(branch);
    }
    ensure(node == root, "invalid RANDAO proof");
    Bytes<76> bytes;
    std::copy_n(mix.begin(), 32, bytes.begin());
    std::copy_n(proof[0].begin(), 40, bytes.begin() + 32);
    std::copy_n(DOMAIN_RANDAO.begin(), 4, bytes.begin() + 72);
    return sha256(bytes);
}
void Step::expect_pq(const PqPubkey &key, const Root &message, const PqSignature &sig) {
    if (s.checks_signatures)
        pq_checks.push_back({key, message, sig});
}
void Step::expect_pq_attesters(std::span<const u64> indices, const AttestationData &data,
                               std::span<const PqSignature> sigs) {
    ensure(indices.size() == sigs.size(), "expected one Izar signature per attester");
    auto msg = message(data, DOMAIN_BEACON_ATTESTER, data.target.epoch);
    for (usize i = 0; i < indices.size(); ++i)
        expect_pq(validator(indices[i]).pq().pq_pubkey, msg, sigs[i]);
}
} // namespace cl
