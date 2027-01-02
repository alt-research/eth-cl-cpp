// SPDX-License-Identifier: GPL-3.0-only
#include "libp2p_noise.hpp"
#include <atomic>
#include <mutex>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#ifdef CL_LIGHT_LAZY_CRYPTO
#include "light_crypto.hpp"
#endif

namespace cl::p2p {
namespace {
constexpr usize tag_size = 16, max_plaintext = UINT16_MAX - tag_size;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Digest = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

template <usize N> struct Secret {
    Bytes<N> bytes{};
#ifdef CL_LIGHT_LAZY_CRYPTO
    // Resolve OPENSSL_cleanse before the first secret can need destruction.
    Secret() { LightCrypto::get(); }
#else
    Secret() = default;
#endif
    Secret(const Secret &) = delete;
    Secret &operator=(const Secret &) = delete;
    ~Secret() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

void append(Buffer &out, View input) {
    out.insert(out.end(), input.begin(), input.end());
}
void send_frame(const IO &io, View message) {
    ensure(message.size() <= UINT16_MAX, "oversize Noise message");
    Buffer packet;
    packet.reserve(message.size() + 2);
    packet.push_back(u8(message.size() >> 8));
    packet.push_back(u8(message.size()));
    append(packet, message);
    io.write(packet);
}
Buffer read_frame(const IO &io, usize minimum) {
    Bytes<2> prefix;
    io.read_exact(prefix);
    usize n = (usize(prefix[0]) << 8) | prefix[1];
    ensure(n >= minimum, "short Noise message");
    Buffer packet(n);
    io.read_exact(packet);
    return packet;
}
Key generate_x25519() {
    Key result(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
    ensure(bool(result), "Noise key generation failed");
    return result;
}
Root public_key(const Key &key) {
    Root result;
    usize n = result.size();
    ensure(EVP_PKEY_get_raw_public_key(key.get(), result.data(), &n) == 1 && n == result.size(),
           "invalid Noise public key");
    return result;
}

// Noise MixKey and Split both use two outputs of HKDF with empty info.
void expand(const Root &salt, View input, Root &first, Root &second) {
    Context ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    Secret<64> output;
    usize n = output.bytes.size();
    const u8 empty = 0;
    ensure(ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
               EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) == 1 &&
               EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt.data(), salt.size()) == 1 &&
               EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), input.empty() ? &empty : input.data(),
                                          input.size()) == 1 &&
               EVP_PKEY_derive(ctx.get(), output.bytes.data(), &n) == 1 && n == output.bytes.size(),
           "Noise HKDF failed");
    std::copy_n(output.bytes.begin(), 32, first.begin());
    std::copy_n(output.bytes.begin() + 32, 32, second.begin());
}
struct Cipher {
    Secret<32> key;
    u64 counter = 0;
    Buffer process(View input, View ad, bool encrypt) {
        ensure(counter != UINT64_MAX, "Noise nonce exhausted");
        ensure(encrypt || input.size() >= tag_size, "missing Noise tag");
        const auto size = encrypt ? input.size() : input.size() - tag_size;
        ensure(size <= max_plaintext, "oversize Noise plaintext");
        Bytes<12> nonce{};
        for (usize i = 0; i < 8; ++i)
            nonce[4 + i] = u8(counter >> (8 * i));
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                          EVP_CIPHER_CTX_free);
        Buffer out(size + tag_size);
        int n = 0, tail = 0;
        ensure(ctx && EVP_CipherInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, key.bytes.data(),
                                       nonce.data(), encrypt) == 1 &&
                   (ad.empty() || EVP_CipherUpdate(ctx.get(), nullptr, &n, ad.data(), ad.size()) == 1),
               "Noise cipher initialization failed");
        if (!encrypt) {
            Bytes<tag_size> tag;
            std::copy_n(input.data() + size, tag_size, tag.begin());
            ensure(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tag_size, tag.data()) == 1,
                   "invalid Noise tag");
        }
        if (EVP_CipherUpdate(ctx.get(), out.data(), &n, input.data(), size) != 1 || n != int(size) ||
            EVP_CipherFinal_ex(ctx.get(), out.data() + size, &tail) != 1 || tail) {
            OPENSSL_cleanse(out.data(), out.size());
            throw Invalid("Noise authentication failed");
        }
        if (encrypt)
            ensure(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, tag_size, out.data() + size) ==
                       1,
                   "Noise tag generation failed");
        else
            out.resize(size);
        ++counter;
        return out;
    }
};

struct Transcript {
    Secret<32> chaining;
    Root hash;
    Cipher cipher;
    Transcript() {
        constexpr std::string_view name = "Noise_XX_25519_ChaChaPoly_SHA256";
        static_assert(name.size() == Root{}.size());
        std::copy(name.begin(), name.end(), hash.begin());
        chaining.bytes = hash;
        mix({}); // Empty prologue.
    }
    void mix(View bytes) {
        Digest ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        unsigned n;
        ensure(ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1 &&
                   EVP_DigestUpdate(ctx.get(), hash.data(), hash.size()) == 1 &&
                   (bytes.empty() || EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) == 1) &&
                   EVP_DigestFinal_ex(ctx.get(), hash.data(), &n) == 1 && n == hash.size(),
               "Noise transcript hash failed");
    }
    void dh(const Key &local, View remote) {
        Key key(EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, remote.data(), remote.size()),
                EVP_PKEY_free);
        Context ctx(EVP_PKEY_CTX_new(local.get(), nullptr), EVP_PKEY_CTX_free);
        Secret<32> secret;
        usize n = secret.bytes.size();
        ensure(key && ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
                   EVP_PKEY_derive_set_peer(ctx.get(), key.get()) == 1 &&
                   EVP_PKEY_derive(ctx.get(), secret.bytes.data(), &n) == 1 && n == secret.bytes.size() &&
                   CRYPTO_memcmp(secret.bytes.data(), Root{}.data(), n) != 0,
               "invalid Noise X25519 key agreement");
        expand(chaining.bytes, secret.bytes, chaining.bytes, cipher.key.bytes);
        cipher.counter = 0;
    }
    Buffer decrypt(View ciphertext) {
        auto plain = cipher.process(ciphertext, hash, false);
        mix(ciphertext);
        return plain;
    }
    Buffer encrypt(View plain) {
        auto ciphertext = cipher.process(plain, hash, true);
        mix(ciphertext);
        return ciphertext;
    }
};

// Bounded protobuf reader for NoiseHandshakePayload and crypto.PublicKey.
// Ignore unknown fields, but reject duplicate or mistyped identity fields.
u64 varint(View &data) {
    u64 result = 0;
    for (unsigned shift = 0; shift < 64; shift += 7) {
        ensure(!data.empty(), "truncated Noise protobuf");
        auto b = data.front();
        data = data.subspan(1);
        ensure(shift < 63 || b <= 1, "oversize Noise protobuf integer");
        result |= u64(b & 127) << shift;
        if (!(b & 128))
            return result;
    }
    throw Invalid("invalid Noise protobuf integer");
}
void fields(View data, auto visit) {
    while (!data.empty()) {
        auto tag = varint(data), wire = tag & 7;
        ensure(tag >= 8 && tag <= UINT32_MAX, "invalid Noise protobuf field");
        ensure(wire == 0 || wire == 1 || wire == 2 || wire == 5, "invalid Noise protobuf wire type");
        auto value = wire == 0 ? varint(data) : 0;
        auto size = wire == 2 ? varint(data) : wire == 1 ? 8 : wire == 5 ? 4 : 0;
        ensure(size <= data.size(), "truncated Noise protobuf field");
        visit(tag >> 3, wire, value, data.first(size));
        data = data.subspan(size);
    }
}
Buffer signed_data(View noise_key) {
    constexpr std::string_view prefix = "noise-libp2p-static-key:";
    Buffer data(prefix.begin(), prefix.end());
    append(data, noise_key);
    return data;
}
void authenticate(View payload, View remote_static, Bytes<33> expected) {
    std::optional<View> key, signature;
    fields(payload, [&](u64 field, u64 wire, u64, View bytes) {
        if (field == 1 || field == 2) {
            auto &part = field == 1 ? key : signature;
            ensure(wire == 2 && !part, "invalid Noise identity payload");
            part = bytes;
        } else if (field == 4) {
            // Accept the responder's offers. Muxer negotiation is separate.
            ensure(wire == 2, "invalid Noise extensions");
            fields(bytes, [](u64 id, u64 type, u64, View) {
                ensure(id > 2 || type == 2, "invalid Noise extension");
            });
        }
    });
    ensure(key && signature && !signature->empty() && signature->size() <= 72,
           "missing or invalid Noise identity");
    bool type = false, data = false;
    fields(*key, [&](u64 field, u64 wire, u64 value, View bytes) {
        if (field == 1) {
            ensure(!type && !wire && value == 2, "expected secp256k1 Noise identity");
            type = true;
        } else if (field == 2) {
            ensure(!data && wire == 2 && std::ranges::equal(bytes, expected),
                   "Noise identity differs from ENR");
            data = true;
        }
    });
    ensure(type && data && (expected[0] == 2 || expected[0] == 3), "invalid Noise identity key");
    char group[] = "secp256k1";
    OSSL_PARAM params[]{
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, expected.data(), expected.size()),
        OSSL_PARAM_construct_end()};
    Context loader(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY *raw = nullptr;
    ensure(loader && EVP_PKEY_fromdata_init(loader.get()) == 1 &&
               EVP_PKEY_fromdata(loader.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) == 1,
           "invalid Noise identity point");
    Key pub(raw, EVP_PKEY_free);
    Context check(EVP_PKEY_CTX_new(pub.get(), nullptr), EVP_PKEY_CTX_free);
    Digest verifier(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    auto message = signed_data(remote_static);
    ensure(check && EVP_PKEY_public_check(check.get()) == 1 && verifier &&
               EVP_DigestVerifyInit(verifier.get(), nullptr, EVP_sha256(), nullptr, pub.get()) == 1 &&
               EVP_DigestVerify(verifier.get(), signature->data(), signature->size(), message.data(),
                                message.size()) == 1,
           "invalid Noise identity signature");
}
Buffer sign_identity(const Key &id, View message) {
    Digest ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    Buffer der(72);
    usize n = der.size();
    ensure(ctx && EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, id.get()) == 1 &&
               EVP_DigestSign(ctx.get(), der.data(), &n, message.data(), message.size()) == 1,
           "Noise identity signing failed");
    // Match go-libp2p's secp256k1 serialization: canonical DER with low S.
    const u8 *p = der.data();
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(d2i_ECDSA_SIG(nullptr, &p, n),
                                                              ECDSA_SIG_free);
    BIGNUM *order = nullptr;
    ensure(sig && p == der.data() + n &&
               EVP_PKEY_get_bn_param(id.get(), OSSL_PKEY_PARAM_EC_ORDER, &order) == 1,
           "invalid Noise identity signature");
    using Integer = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
    Integer alternative(order, BN_free);
    const auto *s = ECDSA_SIG_get0_s(sig.get());
    ensure(BN_sub(order, order, s), "Noise identity normalization failed");
    if (BN_cmp(s, order) > 0) {
        Integer r(BN_dup(ECDSA_SIG_get0_r(sig.get())), BN_free);
        ensure(r && ECDSA_SIG_set0(sig.get(), r.get(), alternative.get()) == 1,
               "Noise identity normalization failed");
        r.release();
        alternative.release();
    }
    auto *out = der.data();
    const int length = i2d_ECDSA_SIG(sig.get(), &out);
    ensure(length >= 8 && length <= 71, "invalid Noise identity signature length");
    der.resize(length);
    return der;
}
Buffer identity_payload(View local_static, Buffer &public_identity) {
    // Ethereum requires secp256k1 libp2p identities on both sides of XX.
    Key id(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1"), EVP_PKEY_free);
    Bytes<65> pub;
    usize size = 0;
    ensure(id && EVP_PKEY_get_octet_string_param(id.get(), OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                                pub.data(), pub.size(), &size) == 1 &&
               size == pub.size() && pub.front() == 4,
           "Noise identity generation failed");
    auto signature = sign_identity(id, signed_data(local_static));
    // PublicKey{Type: Secp256k1, Data: compressed point}.
    public_identity = {0x08, 2, 0x12, 33, u8(2 + (pub.back() & 1))};
    append(public_identity, View(pub).subspan(1, 32));
    Buffer payload{0x0a, u8(public_identity.size())};
    append(payload, public_identity);
    payload.push_back(0x12);
    payload.push_back(u8(signature.size()));
    append(payload, signature);
    return payload;
}
} // namespace

struct Noise::State {
    IO io;
    Cipher outbound, inbound;
    std::mutex writer, reader;
    std::atomic<bool> failed{false};
    Buffer buffered, identity;
    usize offset = 0;

    State(const IO &stream, const Bytes<33> &expected) : io(stream) {
        ensure(io.write && io.read_exact, "missing Noise stream callbacks");
        Transcript xx;
        auto ephemeral = generate_x25519();
        auto first = public_key(ephemeral);
        xx.mix(first);
        xx.mix({}); // -> e, empty payload
        send_frame(io, first);

        auto second = read_frame(io, 32 + 48 + tag_size);
        auto remote = View(second).first(32);
        xx.mix(remote);
        xx.dh(ephemeral, remote); // <- e, ee, s, es
        auto responder = xx.decrypt(View(second).subspan(32, 48));
        xx.dh(ephemeral, responder);
        auto payload = xx.decrypt(View(second).subspan(80));
        authenticate(payload, responder, expected);

        auto local = generate_x25519();
        auto pub = public_key(local);
        auto third = xx.encrypt(pub); // -> s, se
        xx.dh(local, remote);
        append(third, xx.encrypt(identity_payload(pub, identity)));
        expand(xx.chaining.bytes, {}, outbound.key.bytes, inbound.key.bytes);
        send_frame(io, third);
    }
};

Noise::Noise(const IO &io, const Bytes<33> &expected_key)
    : state(std::make_unique<State>(io, expected_key)) {}
Noise::~Noise() = default;
View Noise::local_identity() const { return state->identity; }

void Noise::write(View input) const {
    auto &s = *state;
    std::lock_guard lock(s.writer);
    try {
        while (!input.empty()) {
            ensure(!s.failed, "failed Noise stream");
            const auto n = std::min(input.size(), max_plaintext);
            send_frame(s.io, s.outbound.process(input.first(n), {}, true));
            input = input.subspan(n);
        }
    } catch (...) {
        s.failed = true;
        throw;
    }
}
void Noise::read_exact(std::span<u8> output) const {
    auto &s = *state;
    std::lock_guard lock(s.reader);
    try {
        while (!output.empty()) {
            ensure(!s.failed, "failed Noise stream");
            if (s.offset == s.buffered.size()) {
                s.buffered = s.inbound.process(read_frame(s.io, tag_size), {}, false);
                s.offset = 0;
            }
            const auto n = std::min(output.size(), s.buffered.size() - s.offset);
            std::copy_n(s.buffered.begin() + s.offset, n, output.begin());
            s.offset += n;
            output = output.subspan(n);
        }
    } catch (...) {
        s.failed = true;
        throw;
    }
}
} // namespace cl::p2p
