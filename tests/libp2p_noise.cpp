// SPDX-License-Identifier: GPL-3.0-only
#include "../src/libp2p_noise.hpp"
#include <iostream>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <type_traits>

using namespace cl;
using namespace cl::p2p;
static_assert(!std::is_copy_constructible_v<Noise> && !std::is_copy_assignable_v<Noise>);
namespace {
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Digest = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using Cipher = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
void rejects(auto action, std::string_view why) {
    try {
        action();
    } catch (const Invalid &e) {
        ensure(std::string_view(e.what()).find(why) != std::string_view::npos, "wrong Noise error");
        return;
    }
    throw Invalid("accepted invalid Noise exchange");
}
void add(Buffer &out, View bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}
Root pub(const Key &key) {
    Root out;
    usize n = out.size();
    ensure(key && EVP_PKEY_get_raw_public_key(key.get(), out.data(), &n) && n == 32, "test key");
    return out;
}
Buffer binding(View key) {
    constexpr std::string_view label = "noise-libp2p-static-key:";
    Buffer out(label.begin(), label.end());
    add(out, key);
    return out;
}
Bytes<12> nonce(u64 n) {
    Bytes<12> result{};
    for (auto &b : std::span(result).subspan(4)) {
        b = u8(n);
        n >>= 8;
    }
    return result;
}
Buffer encrypt(const Root &key, u64 number, View ad, View input) {
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    Buffer out(input.size() + 16);
    int n, tail;
    ensure(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, key.data(),
                                    nonce(number).data()) &&
               (ad.empty() || EVP_EncryptUpdate(ctx.get(), nullptr, &n, ad.data(), ad.size())) &&
               EVP_EncryptUpdate(ctx.get(), out.data(), &n, input.data(), input.size()) &&
               EVP_EncryptFinal_ex(ctx.get(), out.data() + n, &tail) && n + tail == int(input.size()) &&
               EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, 16, out.data() + input.size()),
           "test encryption");
    return out;
}
Buffer decrypt(const Root &key, u64 number, View ad, View input) {
    ensure(input.size() >= 16, "short test record");
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    Buffer out(input.size());
    Bytes<16> tag;
    std::copy_n(input.end() - 16, 16, tag.begin());
    int n, tail;
    ensure(ctx && EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, key.data(),
                                    nonce(number).data()) &&
               (ad.empty() || EVP_DecryptUpdate(ctx.get(), nullptr, &n, ad.data(), ad.size())) &&
               EVP_DecryptUpdate(ctx.get(), out.data(), &n, input.data(), input.size() - 16) &&
               EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag.data()) &&
               EVP_DecryptFinal_ex(ctx.get(), out.data() + n, &tail) == 1,
           "test decryption");
    out.resize(n + tail);
    return out;
}

// In-memory XX responder. Its two handshake stages use explicit message
// offsets, nonces and independent OpenSSL HKDF and identity verification.
enum class Fault { None, Tag, Signature, Duplicate, Varint, IdentityType };
struct Peer {
    Key id{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1"), EVP_PKEY_free};
    Key e{EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free};
    Key s{EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free};
    Bytes<33> expected{}, client_id{};
    Root hash{}, chain{}, key{};
    Buffer wire, plain;
    std::vector<usize> lengths;
    usize offset = 0, writes = 0;
    u64 sent = 0, received = 0;
    Fault fault = Fault::None;
    Peer() {
        Bytes<65> raw;
        usize n = 0;
        ensure(id && EVP_PKEY_get_octet_string_param(id.get(), OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                                    raw.data(), raw.size(), &n) &&
                   n == 65 && raw.front() == 4,
               "test identity");
        expected[0] = 2 + (raw.back() & 1);
        std::copy_n(raw.begin() + 1, 32, expected.begin() + 1);
        std::copy_n("Noise_XX_25519_ChaChaPoly_SHA256", 32, chain.begin());
        hash = chain;
        mix({});
    }
    ~Peer() {
        OPENSSL_cleanse(chain.data(), chain.size());
        OPENSSL_cleanse(key.data(), key.size());
    }
    void mix(View data) {
        Buffer v(hash.begin(), hash.end());
        if (!data.empty())
            add(v, data);
        ensure(EVP_Digest(v.data(), v.size(), hash.data(), nullptr, EVP_sha256(), nullptr),
               "test transcript");
    }
    void derive(const Key &local, View remote) {
        Root secret{};
        if (!remote.empty()) {
            Key peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, remote.data(), remote.size()),
                     EVP_PKEY_free);
            std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
                EVP_PKEY_CTX_new(local.get(), nullptr), EVP_PKEY_CTX_free);
            usize n = 32;
            ensure(peer && ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
                       EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) == 1 &&
                       EVP_PKEY_derive(ctx.get(), secret.data(), &n) == 1 && n == 32,
                   "test DH");
        }
        char sha[] = "SHA256";
        OSSL_PARAM params[]{
            OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, sha, 0),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret.data(), remote.empty() ? 0 : 32),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, chain.data(), 32),
            OSSL_PARAM_construct_end()};
        std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr),
                                                              EVP_KDF_free);
        ensure(bool(kdf), "test HKDF unavailable");
        std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(kdf.get()),
                                                                      EVP_KDF_CTX_free);
        Bytes<64> out;
        ensure(ctx && EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) == 1, "test HKDF");
        std::copy_n(out.begin(), 32, chain.begin());
        std::copy_n(out.begin() + 32, 32, key.begin());
        OPENSSL_cleanse(secret.data(), secret.size());
        OPENSSL_cleanse(out.data(), out.size());
    }
    void queue(View message) {
        ensure(message.size() <= 65535, "oversize test packet");
        wire.push_back(u8(message.size() >> 8));
        wire.push_back(u8(message.size()));
        add(wire, message);
    }
    Buffer identity() {
        auto message = binding(pub(s));
        Digest ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        Bytes<72> signature;
        usize n = signature.size();
        ensure(ctx && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, id.get()) &&
                   EVP_DigestSign(ctx.get(), signature.data(), &n, message.data(), message.size()),
               "test signature");
        if (fault == Fault::Signature)
            signature[0] ^= 1;
        Buffer out{10, 37, 8, 2, 18, 33};
        if (fault == Fault::IdentityType)
            out[3] = 1;
        add(out, expected);
        out.push_back(18);
        out.push_back(u8(n));
        add(out, View(signature).first(n));
        // Advertise a muxer. The client must defer negotiation.
        add(out, Buffer{34, 14, 18, 12, '/', 'y', 'a', 'm', 'u', 'x', '/', '1', '.', '0', '.', '0'});
        if (fault == Fault::Duplicate)
            add(out, Buffer{10, 0});
        if (fault == Fault::Varint)
            add(out, Buffer(10, 255));
        return out;
    }
    void first(View body) {
        ensure(body.size() == 32, "expected initiator ephemeral only");
        mix(body);
        mix({});
        auto ephemeral = pub(e);
        mix(ephemeral);
        Buffer reply(ephemeral.begin(), ephemeral.end());
        derive(e, body);
        auto encrypted = encrypt(key, 0, hash, pub(s));
        mix(encrypted);
        add(reply, encrypted);
        derive(s, body);
        encrypted = encrypt(key, 0, hash, identity());
        mix(encrypted);
        add(reply, encrypted);
        if (fault == Fault::Tag)
            reply.back() ^= 1;
        queue(reply);
    }
    void verify_identity(View payload, View local) {
        ensure(payload.size() >= 49 && payload.size() <= 112 &&
                   std::ranges::equal(payload.first(6), Buffer{10, 37, 8, 2, 18, 33}) &&
                   (payload[6] == 2 || payload[6] == 3) && payload[39] == 18 &&
                   payload[40] == payload.size() - 41,
               "unexpected local identity or early muxer");
        std::copy_n(payload.begin() + 6, client_id.size(), client_id.begin());
        char curve[] = "secp256k1";
        OSSL_PARAM params[]{
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, curve, 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, client_id.data(), client_id.size()),
            OSSL_PARAM_construct_end()};
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> loader(
            EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
        EVP_PKEY *raw = nullptr;
        ensure(loader && EVP_PKEY_fromdata_init(loader.get()) == 1 &&
                   EVP_PKEY_fromdata(loader.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) == 1,
               "invalid client secp256k1 public key");
        Key client(raw, EVP_PKEY_free);
        auto signature = payload.subspan(41);
        const u8 *p = signature.data();
        std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(
            d2i_ECDSA_SIG(nullptr, &p, signature.size()), ECDSA_SIG_free);
        BIGNUM *order = nullptr;
        ensure(sig && p == signature.data() + signature.size() &&
                   EVP_PKEY_get_bn_param(client.get(), OSSL_PKEY_PARAM_EC_ORDER, &order) == 1,
               "invalid client identity DER");
        std::unique_ptr<BIGNUM, decltype(&BN_free)> half(order, BN_free);
        ensure(BN_rshift1(half.get(), half.get()) &&
                   BN_cmp(ECDSA_SIG_get0_s(sig.get()), half.get()) <= 0,
               "high-S client signature");
        auto message = binding(local);
        Digest ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        ensure(ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, client.get()) &&
                   EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), message.data(),
                                    message.size()) == 1,
               "bad client identity signature");
    }
    void third(View body) {
        ensure(body.size() >= 113 && body.size() <= 176, "wrong final handshake length");
        auto local = decrypt(key, 1, hash, body.first(48));
        mix(body.first(48));
        derive(e, local);
        verify_identity(decrypt(key, 0, hash, body.subspan(48)), local);
        derive(e, {}); // Split: chain now reads from the client, key writes to it.
    }
    void reply(View data) { queue(encrypt(key, sent++, {}, data)); }
    IO stream() {
        return {[&](View packet) {
                    ensure(packet.size() >= 2 && packet.size() == 2u + (packet[0] << 8) + packet[1],
                           "wrong Noise prefix");
                    auto body = packet.subspan(2);
                    if (++writes == 1)
                        first(body);
                    else if (writes == 2)
                        third(body);
                    else {
                        lengths.push_back(body.size());
                        add(plain, decrypt(chain, received++, {}, body));
                    }
                },
                [&](std::span<u8> out) {
                    ensure(out.size() <= wire.size() - offset, "test EOF");
                    std::copy_n(wire.begin() + offset, out.size(), out.begin());
                    offset += out.size();
                }};
    }
};

void exercise() {
    Peer peer;
    Noise session(peer.stream(), peer.expected);
    Peer other;
    Noise second(other.stream(), other.expected);
    ensure(peer.client_id != other.client_id, "reused client identity");
    for (const auto &[connection, remote] : {std::pair{&session, &peer}, std::pair{&second, &other}}) {
        auto identity = connection->local_identity();
        ensure(identity.size() == 37 &&
                   std::ranges::equal(identity.first(4), Bytes<4>{8, 2, 18, 33}) &&
                   std::ranges::equal(identity.subspan(4), remote->client_id),
               "Identify public key differs from Noise handshake");
    }
    Buffer input(2 * 65519 + 13);
    for (usize i = 0; i < input.size(); ++i)
        input[i] = u8(i);
    session.write({});
    session.write(input);
    ensure(peer.lengths == std::vector<usize>{65535, 65535, 29} && peer.plain == input,
           "wrong transport segmentation");
    peer.reply(View(input).first(65519));
    peer.reply(View(input).subspan(65519, 100));
    peer.reply(View(input).subspan(65619));
    Buffer result(input.size());
    session.read_exact(std::span(result).first(9));
    session.read_exact(std::span(result).subspan(9));
    ensure(result == input, "record boundaries leaked into stream");
    peer.reply(Bytes<1>{42});
    peer.wire.back() ^= 1;
    Bytes<1> byte{17};
    rejects([&] { session.read_exact(byte); }, "authentication");
    ensure(byte[0] == 17, "unauthenticated plaintext");
    rejects([&] { session.write(byte); }, "failed Noise stream");
    other.queue(Bytes<15>{});
    rejects([&] { second.read_exact(byte); }, "short Noise");
    rejects([&] { second.read_exact(byte); }, "failed Noise stream");
    Peer wrong;
    rejects([&] { Noise client(wrong.stream(), peer.expected); }, "identity");
    ensure(wrong.writes == 1, "answered wrong identity");
    for (auto fault :
         {Fault::Tag, Fault::Signature, Fault::Duplicate, Fault::Varint, Fault::IdentityType}) {
        Peer bad;
        bad.fault = fault;
        const char *why = fault == Fault::Tag      ? "authentication"
                          : fault == Fault::Varint ? "protobuf"
                                                   : "identity";
        rejects([&] { Noise client(bad.stream(), bad.expected); }, why);
        ensure(bad.writes == 1, "sent client proof after handshake failure");
    }
}
} // namespace
int main() try {
    exercise();
    std::cout << "Noise XX identities, record framing and rejection controls passed\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
