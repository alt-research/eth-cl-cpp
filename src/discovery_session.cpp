// SPDX-License-Identifier: GPL-3.0-only
#include "discovery_session.hpp"
#include "cl/hash.hpp"
#include <ethash/keccak.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <set>

namespace cl::discovery {
namespace {
constexpr usize limit = 1280, iv_size = 16, fixed = iv_size + 23, tag_size = 16;
constexpr usize nonce_at = iv_size + 9;
constexpr Bytes<8> prefix{'d', 'i', 's', 'c', 'v', '5', 0, 1};
using Nonce = Bytes<12>;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Cipher = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Integer = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Group = std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)>;
using Point = std::unique_ptr<EC_POINT, decltype(&EC_POINT_clear_free)>;

void add(Buffer &out, View bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}
template <usize N> Bytes<N> random_bytes() {
    Bytes<N> out;
    ensure(RAND_bytes(out.data(), out.size()) == 1, "discovery randomness unavailable");
    return out;
}
Root keccak(View bytes) {
    auto h = ethash_keccak256(bytes.data(), bytes.size());
    Root result;
    std::copy_n(h.bytes, result.size(), result.begin());
    return result;
}
Key generate() {
    Key key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1"), EVP_PKEY_free);
    ensure(bool(key), "discovery key generation failed");
    return key;
}
Integer number(EVP_PKEY *key, const char *param) {
    BIGNUM *value = nullptr;
    ensure(EVP_PKEY_get_bn_param(key, param, &value) == 1, "missing discovery key parameter");
    return Integer(value, BN_clear_free);
}
Bytes<33> compressed(EVP_PKEY *key) {
    auto x = number(key, OSSL_PKEY_PARAM_EC_PUB_X);
    auto y = number(key, OSSL_PKEY_PARAM_EC_PUB_Y);
    Bytes<33> pub;
    pub[0] = BN_is_odd(y.get()) ? 3 : 2;
    ensure(BN_bn2binpad(x.get(), pub.data() + 1, 32) == 32, "invalid discovery identity");
    return pub;
}
Bytes<64> sign(EVP_PKEY *key, const Root &digest) {
    Context ctx(EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    Bytes<72> der;
    usize n = der.size();
    ensure(ctx && EVP_PKEY_sign_init(ctx.get()) == 1 &&
               EVP_PKEY_sign(ctx.get(), der.data(), &n, digest.data(), digest.size()) == 1,
           "discovery signing failed");
    const u8 *p = der.data();
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(d2i_ECDSA_SIG(nullptr, &p, n),
                                                              ECDSA_SIG_free);
    ensure(sig && p == der.data() + n, "invalid discovery signature");
    auto order = number(key, OSSL_PKEY_PARAM_EC_ORDER);
    auto *s = ECDSA_SIG_get0_s(sig.get());
    // EIP-778 and the identity proof use compact low-S signatures.
    ensure(BN_sub(order.get(), order.get(), s), "discovery signature normalization failed");
    if (BN_cmp(s, order.get()) > 0)
        s = order.get();
    Bytes<64> out;
    ensure(BN_bn2binpad(ECDSA_SIG_get0_r(sig.get()), out.data(), 32) == 32 &&
               BN_bn2binpad(s, out.data() + 32, 32) == 32,
           "invalid discovery signature width");
    return out;
}
Buffer record(EVP_PKEY *key) {
    // [1, "id", "v4", "secp256k1", compressed-key]. No endpoint is claimed.
    Buffer content{0xf3, 1, 0x82, 'i', 'd', 0x82, 'v', '4', 0x89,
                   's', 'e', 'c', 'p', '2', '5', '6', 'k', '1', 0xa1};
    add(content, compressed(key));
    Buffer out{0xf8, 117, 0xb8, 64};
    add(out, sign(key, keccak(content)));
    add(out, View(content).subspan(1));
    return out;
}

// discv5 uses the compressed shared point, including Y parity. The usual
// EVP_PKEY_derive ECDH output is only the X coordinate.
struct Peer {
    Group group{EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free};
    Point point{nullptr, EC_POINT_clear_free};
    Root id;
    explicit Peer(const Enr &remote) : id(remote.node_id) {
        ensure(bool(group), "secp256k1 unavailable");
        point.reset(EC_POINT_new(group.get()));
        const auto &pub = remote.public_key;
        Bytes<65> raw;
        ensure(point && (pub[0] == 2 || pub[0] == 3) &&
                   EC_POINT_oct2point(group.get(), point.get(), pub.data(), pub.size(), nullptr) == 1 &&
                   EC_POINT_is_on_curve(group.get(), point.get(), nullptr) == 1 &&
                   EC_POINT_is_at_infinity(group.get(), point.get()) == 0 &&
                   EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED,
                                      raw.data(), raw.size(), nullptr) == raw.size() &&
                   keccak(View(raw).subspan(1)) == id,
               "invalid discovery peer identity");
    }
    void derive(EVP_PKEY *ephemeral, const Root &local, View challenge, Root &keys) const {
        auto scalar = number(ephemeral, OSSL_PKEY_PARAM_PRIV_KEY);
        BN_set_flags(scalar.get(), BN_FLG_CONSTTIME);
        Point shared(EC_POINT_new(group.get()), EC_POINT_clear_free);
        struct Secret {
            Bytes<33> bytes;
            ~Secret() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
        } secret;
        ensure(shared && EC_POINT_mul(group.get(), shared.get(), nullptr, point.get(), scalar.get(),
                                      nullptr) == 1 &&
                   EC_POINT_point2oct(group.get(), shared.get(), POINT_CONVERSION_COMPRESSED,
                                      secret.bytes.data(), secret.bytes.size(), nullptr) == 33,
               "discovery key agreement failed");
        constexpr std::string_view label = "discovery v5 key agreement";
        Buffer info(label.begin(), label.end());
        add(info, local);
        add(info, id);
        Context kdf(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
        usize size = keys.size();
        ensure(kdf && EVP_PKEY_derive_init(kdf.get()) == 1 &&
                   EVP_PKEY_CTX_set_hkdf_md(kdf.get(), EVP_sha256()) == 1 &&
                   EVP_PKEY_CTX_set1_hkdf_salt(kdf.get(), challenge.data(), challenge.size()) == 1 &&
                   EVP_PKEY_CTX_set1_hkdf_key(kdf.get(), secret.bytes.data(), secret.bytes.size()) == 1 &&
                   EVP_PKEY_CTX_add1_hkdf_info(kdf.get(), info.data(), info.size()) == 1 &&
                   EVP_PKEY_derive(kdf.get(), keys.data(), &size) == 1 && size == keys.size(),
               "discovery key derivation failed");
    }
};

// Associated data is IV || unmasked header. Only the bytes after the IV
// are masked, and the ciphertext following the header is left untouched.
void mask(const Root &destination, Buffer &header) {
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, last = 0;
    auto *p = header.data() + iv_size;
    int size = int(header.size() - iv_size);
    Bytes<16> tail;
    ensure(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, destination.data(),
                                    header.data()) == 1 &&
               EVP_EncryptUpdate(ctx.get(), p, &n, p, size) == 1 && n == size &&
               EVP_EncryptFinal_ex(ctx.get(), tail.data(), &last) == 1 && !last,
           "discovery header masking failed");
}
Buffer header(u8 flag, const Nonce &nonce, View auth) {
    Buffer out;
    add(out, random_bytes<iv_size>());
    add(out, prefix);
    out.push_back(flag);
    add(out, nonce);
    out.push_back(u8(auth.size() >> 8));
    out.push_back(u8(auth.size()));
    add(out, auth);
    return out;
}
Buffer read_header(const Root &local, View packet, u8 flag, usize size) {
    ensure(packet.size() <= limit && packet.size() >= fixed + size, "invalid discovery packet size");
    Buffer h(packet.begin(), packet.begin() + fixed + size);
    mask(local, h);
    ensure(std::equal(prefix.begin(), prefix.end(), h.begin() + iv_size) && h[24] == flag &&
               h[37] == u8(size >> 8) && h[38] == u8(size),
           "invalid discovery packet header");
    return h;
}
Buffer message(View key, View ad, View input, bool encrypt) {
    ensure(encrypt || input.size() > tag_size, "missing discovery ciphertext");
    const auto n = encrypt ? input.size() : input.size() - tag_size;
    ensure(n && n <= limit - ad.size() - tag_size, "invalid discovery message length");
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    Buffer out(n + tag_size);
    int done = 0, last = 0;
    ensure(ctx && EVP_CipherInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, key.data(),
                                   ad.data() + nonce_at, encrypt) == 1 &&
               EVP_CipherUpdate(ctx.get(), nullptr, &done, ad.data(), ad.size()) == 1 &&
               EVP_CipherUpdate(ctx.get(), out.data(), &done, input.data(), n) == 1 &&
               done == int(n),
           "discovery cipher failed");
    if (!encrypt) {
        Bytes<tag_size> tag;
        std::copy_n(input.data() + n, tag_size, tag.begin());
        ensure(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, tag_size, tag.data()) == 1,
               "invalid discovery tag");
    }
    if (EVP_CipherFinal_ex(ctx.get(), out.data() + n, &last) != 1 || last) {
        OPENSSL_cleanse(out.data(), out.size());
        throw Invalid("discovery authentication failed");
    }
    if (encrypt)
        ensure(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, tag_size, out.data() + n) == 1,
               "discovery tag generation failed");
    else
        out.resize(n);
    return out;
}
} // namespace

struct Session::State {
    Peer peer;
    Key identity = generate();
    Buffer enr = record(identity.get());
    Root local = Enr::read(enr).node_id;
    Root keys{};
    enum class Phase { Fresh, Waiting, Sent, Established } phase = Phase::Fresh;
    Nonce request{};
    u32 sent = 0;
    std::set<Nonce> received;
    explicit State(const Enr &remote) : peer(remote) {}
    ~State() { OPENSSL_cleanse(keys.data(), keys.size()); }
    Nonce nonce() {
        ensure(sent < UINT32_MAX, "discovery nonce exhausted");
        auto value = random_bytes<12>();
        ++sent;
        for (usize i = 0; i < 4; ++i)
            value[i] = u8(sent >> (24 - 8 * i));
        return value;
    }
    Buffer send(u8 flag, View auth, View plaintext) {
        auto packet = header(flag, nonce(), auth);
        auto ciphertext = message(View(keys).first(16), packet, plaintext, true);
        mask(peer.id, packet);
        add(packet, ciphertext);
        return packet;
    }
};

Session::Session(const Enr &remote) : state(std::make_unique<State>(remote)) {}
Session::~Session() = default;
Root Session::id() const { return state->local; }

Buffer Session::initiate() {
    auto &s = *state;
    ensure(s.phase == State::Phase::Fresh, "discovery session already started");
    s.request = s.nonce();
    auto packet = header(0, s.request, s.local);
    mask(s.peer.id, packet);
    add(packet, random_bytes<20>());
    s.phase = State::Phase::Waiting;
    return packet;
}
Buffer Session::handshake(View packet, View plaintext) {
    auto &s = *state;
    ensure(s.phase == State::Phase::Waiting, "unexpected discovery challenge");
    ensure(packet.size() == fixed + 24, "invalid WHOAREYOU length");
    auto challenge = read_header(s.local, packet, 1, 24);
    ensure(std::equal(s.request.begin(), s.request.end(), challenge.begin() + nonce_at),
           "unmatched WHOAREYOU nonce");
    auto ephemeral = generate();
    auto pub = compressed(ephemeral.get());
    constexpr std::string_view label = "discovery v5 identity proof";
    Buffer input(label.begin(), label.end());
    add(input, challenge);
    add(input, pub);
    add(input, s.peer.id);
    Buffer auth(s.local.begin(), s.local.end());
    auth.push_back(64);
    auth.push_back(33);
    add(auth, sign(s.identity.get(), sha256(input)));
    add(auth, pub);
    if (std::all_of(challenge.end() - 8, challenge.end(), [](u8 b) { return !b; }))
        add(auth, s.enr);
    s.peer.derive(ephemeral.get(), s.local, challenge, s.keys);
    auto out = s.send(2, auth, plaintext);
    s.identity.reset();
    s.phase = State::Phase::Sent;
    return out;
}
Buffer Session::seal(View plaintext) {
    auto &s = *state;
    ensure(s.phase == State::Phase::Established, "unconfirmed discovery session");
    return s.send(0, s.local, plaintext);
}
Buffer Session::open(View packet) {
    auto &s = *state;
    ensure(s.phase == State::Phase::Sent || s.phase == State::Phase::Established,
           "discovery handshake required");
    auto h = read_header(s.local, packet, 0, 32);
    ensure(std::equal(s.peer.id.begin(), s.peer.id.end(), h.begin() + fixed),
           "wrong discovery source");
    Nonce nonce;
    std::copy_n(h.begin() + nonce_at, nonce.size(), nonce.begin());
    ensure(s.received.size() < 1024 && !s.received.contains(nonce),
           "repeated or exhausted discovery nonce");
    auto out = message(View(s.keys).last(16), h, packet.subspan(h.size()), false);
    s.received.insert(nonce);
    s.phase = State::Phase::Established;
    return out;
}
} // namespace cl::discovery
