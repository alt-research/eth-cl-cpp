// SPDX-License-Identifier: GPL-3.0-only
#include "../src/discovery_session.hpp"
#include "cl/io.hpp"
#include <ethash/keccak.h>
#include <iostream>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <type_traits>

using namespace cl;
using discovery::Session;
static_assert(!std::is_copy_constructible_v<Session> && !std::is_copy_assignable_v<Session>);
namespace {
void rejects(auto action) {
    try {
        action();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("accepted invalid discovery packet or session transition");
}
using Cipher = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
void mask(Buffer &packet, View id, usize length) {
    ensure(packet.size() >= length && length >= 39 && id.size() == 32, "bad test header");
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n;
    ensure(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, id.data(), packet.data()) &&
               EVP_EncryptUpdate(ctx.get(), packet.data() + 16, &n, packet.data() + 16, length - 16) &&
               n == int(length - 16),
           "test mask");
}
// Test the in-memory peer against the published packet encodings before
// using it to challenge an initiator with a freshly generated identity.
Buffer decrypt(View key, View packet, usize header) {
    ensure(key.size() == 16 && packet.size() > header + 16, "short test packet");
    Buffer out(packet.size());
    Bytes<16> tag;
    std::copy_n(packet.end() - 16, 16, tag.begin());
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n, tail;
    ensure(ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, key.data(),
                                   packet.data() + 25) &&
               EVP_DecryptUpdate(ctx.get(), nullptr, &n, packet.data(), header) &&
               EVP_DecryptUpdate(ctx.get(), out.data(), &n, packet.data() + header,
                                 packet.size() - header - 16) &&
               EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) &&
               EVP_DecryptFinal_ex(ctx.get(), out.data() + n, &tail) == 1,
           "test recipient could not authenticate message");
    out.resize(n + tail);
    return out;
}
Buffer vectors() {
    // devp2p discovery/discv5/discv5-wire-test-vectors.md, flags 0 and 1.
    auto b = unhex("bbbb9d047f0488c0b5a93c1c3f2d8bafc7c8ff337024a55434a0d0555de64db9");
    auto ping = unhex("00000000000000000000000000000000088b3d4342774649325f313964a39e55"
                      "ea96c005ad52be8c7560413a7008f16c9e6d2f43bbea8814a546b7409ce783d3"
                      "4c4f53245d08dab84102ed931f66d1492acb308fa1c6715b9d139b81acbdcc");
    mask(ping, b, 71);
    ensure(decrypt(Bytes<16>{}, ping, 71) == unhex("01c6840000000102"), "public PING vector");
    auto challenge = unhex("00000000000000000000000000000000088b3d434277464933a1ccc59f5967ad"
                           "1d6035f15e528627dde75cd68292f9e6c27d6b66c8100a873fcbaed4e16b8d");
    mask(challenge, b, 63);
    ensure(challenge == unhex("000000000000000000000000000000006469736376350001010102030405060708"
                              "090a0b0c00180102030405060708090a0b0c0d0e0f100000000000000000"),
           "public WHOAREYOU vector");
    return challenge;
}
// A disposable recipient. There are no preloaded private keys and no sockets.
struct Recipient {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1"), EVP_PKEY_free};
    Enr record;
    Root keys{};
    Recipient() {
        Bytes<65> pub;
        usize n = 0;
        ensure(key && EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                                      pub.data(), pub.size(), &n) == 1 &&
                   n == pub.size() && pub[0] == 4,
               "test recipient key");
        record.public_key[0] = 2 + (pub.back() & 1);
        std::copy_n(pub.begin() + 1, 32, record.public_key.begin() + 1);
        auto id = ethash_keccak256(pub.data() + 1, 64);
        std::copy_n(id.bytes, 32, record.node_id.begin());
    }
    ~Recipient() { OPENSSL_cleanse(keys.data(), keys.size()); }
    void derive(View ephemeral, Buffer challenge, const Root &sender) {
        std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> group(
            EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
        ensure(group && ephemeral.size() == 33, "test group");
        std::unique_ptr<EC_POINT, decltype(&EC_POINT_clear_free)> point(EC_POINT_new(group.get()),
                                                                       EC_POINT_clear_free);
        BIGNUM *value = nullptr;
        ensure(EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, &value) == 1, "test scalar");
        std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> scalar(value, BN_clear_free);
        BN_set_flags(scalar.get(), BN_FLG_CONSTTIME);
        Bytes<33> secret;
        ensure(point && EC_POINT_oct2point(group.get(), point.get(), ephemeral.data(), 33, nullptr) &&
                   EC_POINT_mul(group.get(), point.get(), nullptr, point.get(), scalar.get(), nullptr) &&
                   EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_COMPRESSED,
                                      secret.data(), 33, nullptr) == 33,
               "test shared point");
        constexpr std::string_view label = "discovery v5 key agreement";
        Buffer info(label.begin(), label.end());
        info.insert(info.end(), sender.begin(), sender.end());
        info.insert(info.end(), record.node_id.begin(), record.node_id.end());
        char sha[] = "SHA256";
        OSSL_PARAM params[]{OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, sha, 0),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret.data(), 33),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, challenge.data(),
                                                              challenge.size()),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info.data(), info.size()),
                            OSSL_PARAM_construct_end()};
        std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr),
                                                              EVP_KDF_free);
        ensure(bool(kdf), "test HKDF");
        std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(kdf.get()),
                                                                      EVP_KDF_CTX_free);
        ensure(ctx && EVP_KDF_derive(ctx.get(), keys.data(), keys.size(), params) == 1, "test HKDF");
        OPENSSL_cleanse(secret.data(), secret.size());
    }
    Buffer reply(const Root &destination, Root source, u8 nonce, View plain) const {
        Buffer out(39);
        std::copy_n("discv5", 6, out.begin() + 16);
        out[23] = 1;
        out[38] = 32;
        out[15] = out[36] = nonce;
        out.insert(out.end(), source.begin(), source.end());
        out.resize(71 + plain.size() + 16);
        Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int n, tail;
        ensure(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, keys.data() + 16,
                                       out.data() + 25) &&
                   EVP_EncryptUpdate(ctx.get(), nullptr, &n, out.data(), 71) &&
                   EVP_EncryptUpdate(ctx.get(), out.data() + 71, &n, plain.data(), plain.size()) &&
                   EVP_EncryptFinal_ex(ctx.get(), out.data() + 71 + n, &tail) &&
                   EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + 71 + n),
               "test response encryption");
        mask(out, destination, 71);
        return out;
    }
};
void exercise() {
    auto challenge = vectors();
    Recipient peer;
    const auto remote = peer.record.node_id;
    Session client(peer.record);
    const auto local = client.id();
    ensure(local != Session(peer.record).id(), "discovery identity was reused");
    auto invalid = peer.record;
    invalid.node_id.front() ^= 1;
    rejects([&] { Session bad(invalid); });
    auto ping = unhex("01c6840000000101");
    rejects([&] { client.handshake(challenge, ping); });
    auto first = client.initiate();
    rejects([&] { client.initiate(); });
    mask(first, remote, 71);
    ensure(first[24] == 0 && std::equal(local.begin(), local.end(), first.begin() + 39),
           "wrong initial source");
    std::copy_n(first.begin() + 25, 12, challenge.begin() + 25);
    auto wire = challenge;
    mask(wire, local, 63);
    auto changed = wire;
    changed[36] ^= 1;
    rejects([&] { client.handshake(changed, ping); });
    rejects([&] { client.handshake(View(wire).first(62), ping); });
    rejects([&] { client.handshake(wire, Buffer(1281)); });
    auto auth = client.handshake(wire, ping);
    rejects([&] { client.handshake(wire, ping); });
    rejects([&] { client.seal(ping); });
    mask(auth, remote, 289);
    ensure(auth[24] == 2 && auth[37] == 0 && auth[38] == 250 && auth[71] == 64 && auth[72] == 33,
           "wrong handshake dimensions");
    auto enr = Enr::read(View(auth).subspan(170, 119));
    ensure(enr.node_id == local && enr.sequence == 1 && !enr.ip && !enr.ip6 && !enr.udp && !enr.tcp,
           "unexpected local ENR");
    peer.derive(View(auth).subspan(137, 33), challenge, local);
    ensure(decrypt(View(peer.keys).first(16), auth, 289) == ping, "wrong handshake plaintext");
    auto pong = unhex("02cc840000000101847f00000101");
    auto reply = peer.reply(local, remote, 2, pong);
    auto broken = reply;
    broken.back() ^= 1;
    rejects([&] { client.open(broken); });
    rejects([&] { client.open(peer.reply(local, local, 3, pong)); });
    rejects([&] { client.open(Buffer(1281)); });
    rejects([&] { client.open(View(reply).first(71)); });
    rejects([&] { client.seal(ping); });
    ensure(client.open(reply) == pong, "failed authenticated response");
    rejects([&] { client.open(reply); });
    ensure(client.open(peer.reply(local, remote, 1, pong)) == pong, "reordered response rejected");
    rejects([&] { client.seal({}); });
    rejects([&] { client.seal(Buffer(1194)); });
    auto a = client.seal(ping);
    auto b = client.seal(Buffer(1193, 7));
    mask(a, remote, 71);
    mask(b, remote, 71);
    ensure(!std::equal(a.begin() + 25, a.begin() + 37, b.begin() + 25) && b.size() == 1280 &&
               decrypt(View(peer.keys).first(16), a, 71) == ping &&
               decrypt(View(peer.keys).first(16), b, 71) == Buffer(1193, 7),
           "bad outgoing discovery packet");
}
} // namespace

int main() try {
    exercise();
    std::cout << "discv5.1 packet vectors and ephemeral session checks passed\n";
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
