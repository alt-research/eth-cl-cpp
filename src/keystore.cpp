// SPDX-License-Identifier: GPL-3.0-only
// EIP-2335 container, eth-cl-rattle crates/keystore/src/post_quantum.rs plaintext.
#include "cl/keystore.hpp"
#include <json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <cerrno>
#include <fcntl.h>
#include <memory>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace cl {
void ValidatorKey::clear() noexcept {
    OPENSSL_cleanse(key_seed.data(), key_seed.size());
    OPENSSL_cleanse(vrf_seed.data(), vrf_seed.size());
}
ValidatorKey::~ValidatorKey() {
    clear();
}
ValidatorKey::ValidatorKey(ValidatorKey &&other) noexcept {
    *this = std::move(other);
}
ValidatorKey &ValidatorKey::operator=(ValidatorKey &&other) noexcept {
    if (this != &other) {
        clear();
        key_seed = other.key_seed;
        vrf_seed = other.vrf_seed;
        public_key = other.public_key;
        vrf_root = other.vrf_root;
        other.clear();
    }
    return *this;
}
namespace {
using Json = nlohmann::json;
constexpr usize secret_size = 2 * sizeof(Root) + 2 * sizeof(PqPubkey);
constexpr auto invalid = "invalid Izar keystore";
constexpr auto unlock_failed = "cannot unlock Izar keystore";

template <usize N> struct Sensitive {
    Bytes<N> bytes{};
    Sensitive() = default;
    Sensitive(const Sensitive &) = delete;
    Sensitive &operator=(const Sensitive &) = delete;
    ~Sensitive() { OPENSSL_cleanse(bytes.data(), N); }
};

// Read directly into the caller's buffer, including on short reads and errors.
// The extra byte detects an oversized file without trusting its reported size.
usize read_small(const fs::path &path, std::span<u8> out) {
    struct File {
        int fd;
        ~File() {
            if (fd >= 0)
                close(fd);
        }
    } file{open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK)};
    struct stat st{};
    ensure(file.fd >= 0 && fstat(file.fd, &st) == 0 && S_ISREG(st.st_mode),
           "cannot open validator key input");
    usize size = 0;
    while (size < out.size()) {
        auto n = read(file.fd, out.data() + size, out.size() - size);
        if (n < 0 && errno == EINTR)
            continue;
        ensure(n >= 0, "cannot read validator key input");
        if (!n)
            break;
        size += usize(n);
    }
    ensure(size > 0 && size < out.size(), "invalid validator key input size");
    return size;
}

Json parse(const fs::path &path) {
    Bytes<65537> data;
    auto size = read_small(path, data);
    ensure(std::find(data.begin(), data.begin() + size, 0) == data.begin() + size, invalid);
    // Reject duplicate fields instead of allowing a second KDF or key name
    // to silently replace the first.
    std::vector<std::set<std::string>> keys;
    auto check = [&](int depth, Json::parse_event_t event, Json &value) {
        using Event = Json::parse_event_t;
        ensure(depth <= 12, invalid);
        if (event == Event::object_start)
            keys.emplace_back();
        if (event == Event::key)
            ensure(!keys.empty() && keys.back().insert(value.get<std::string>()).second, invalid);
        if (event == Event::object_end)
            keys.pop_back();
        return true;
    };
    return Json::parse(data.data(), data.data() + size, check);
}
u64 number(const Json &v) {
    ensure(v.is_number_unsigned() && v.get<u64>() <= UINT32_MAX, invalid);
    return v.get<u64>();
}
template <usize N> Bytes<N> hex_bytes(const Json &v) {
    const auto &str = v.get_ref<const std::string &>();
    ensure(str.size() == 2 * N, invalid);
    auto raw = unhex(str);
    ensure(raw.size() == N, invalid);
    Bytes<N> bytes;
    std::copy_n(raw.begin(), N, bytes.begin());
    return bytes;
}

void derive(const Json &params, const fs::path &file, Root &key) {
    const auto n = number(params.at("n")), r = number(params.at("r")), p = number(params.at("p"));
    auto salt = hex_bytes<32>(params.at("salt"));
    // Bound memory, aggregate work and the parallel section separately,
    // matching the limits in Rattle's scrypt cost checks.
    ensure(number(params.at("dklen")) == 32 && n >= 2 && !(n & (n - 1)) && r && p &&
               (r != 1 || n < (1u << 16)) && n * r <= (1ull << 23) && n * r * p <= (1ull << 25) &&
               r * p <= (1ull << 17),
           "invalid keystore scrypt parameters");
    Sensitive<4097> pass;
    auto size = read_small(file, pass.bytes);
    usize used = 0;
    // NFKD is the identity for ASCII. Remove C0 controls and DEL per EIP-2335.
    for (usize i = 0; i < size; ++i) {
        const auto c = pass.bytes[i];
        ensure(c < 0x80, "only ASCII devnet passwords supported");
        if (c >= 0x20 && c != 0x7f)
            pass.bytes[used++] = c;
    }
    ensure(used > 0, unlock_failed);
    ensure(EVP_PBE_scrypt(reinterpret_cast<const char *>(pass.bytes.data()), used, salt.data(),
                          salt.size(), n, r, p, 1ull << 30, key.data(), key.size()) == 1,
           unlock_failed);
}

ValidatorKey open_key(const Json &doc, const fs::path &password) {
    ensure(number(doc.at("version")) == 4 && doc.at("uuid").is_string(), invalid);
    const auto name = hex_bytes<48>(doc.at("pubkey"));
    ensure(std::all_of(name.begin(), name.begin() + 8, [](u8 b) { return !b; }), invalid);
    const auto &crypto = doc.at("crypto"), &kdf = crypto.at("kdf"), &check = crypto.at("checksum"),
               &cipher = crypto.at("cipher");
    ensure(kdf.at("function") == "scrypt" && kdf.at("message") == "" &&
               check.at("function") == "sha256" && check.at("params") == Json::object() &&
               cipher.at("function") == "aes-128-ctr",
           invalid);
    const auto iv = hex_bytes<16>(cipher.at("params").at("iv"));
    const auto expected = hex_bytes<32>(check.at("message"));
    const auto ciphertext = hex_bytes<secret_size>(cipher.at("message"));

    Sensitive<32> key;
    derive(kdf.at("params"), password, key.bytes);
    Sensitive<16 + secret_size> input;
    std::copy_n(key.bytes.begin() + 16, 16, input.bytes.begin());
    std::copy(ciphertext.begin(), ciphertext.end(), input.bytes.begin() + 16);
    Sensitive<32> digest;
    ensure(EVP_Digest(input.bytes.data(), input.bytes.size(), digest.bytes.data(), nullptr, EVP_sha256(),
                      nullptr) == 1 &&
               CRYPTO_memcmp(digest.bytes.data(), expected.data(), expected.size()) == 0,
           unlock_failed);

    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        EVP_CIPHER_CTX_free);
    Sensitive<secret_size + EVP_MAX_BLOCK_LENGTH> plain;
    int len = 0, tail = 0;
    ensure(ctx &&
               EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, key.bytes.data(), iv.data()) ==
                   1 &&
               EVP_DecryptUpdate(ctx.get(), plain.bytes.data(), &len, ciphertext.data(),
                                 ciphertext.size()) == 1 &&
               len == int(secret_size) &&
               EVP_DecryptFinal_ex(ctx.get(), plain.bytes.data() + len, &tail) == 1 && tail == 0 &&
               CRYPTO_memcmp(plain.bytes.data() + 64, name.data() + 8, 40) == 0,
           unlock_failed);
    ValidatorKey out;
    std::copy_n(plain.bytes.data(), 32, out.key_seed.begin());
    std::copy_n(plain.bytes.data() + 32, 32, out.vrf_seed.begin());
    std::copy_n(plain.bytes.data() + 64, 40, out.public_key.begin());
    std::copy_n(plain.bytes.data() + 104, 40, out.vrf_root.begin());
    return out;
}
} // namespace
ValidatorKey load_validator_key(const fs::path &keystore, const fs::path &password) {
    try {
        return open_key(parse(keystore), password);
    } catch (const Json::exception &) {
        // JSON exceptions can quote the key input. Keep the error generic.
        throw Invalid(invalid);
    }
}
} // namespace cl
