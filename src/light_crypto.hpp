// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <dlfcn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <stdexcept>
#include <string>

namespace cl {
// Only the optional Linux light client uses this binding. Load all functions
// together so a missing library or symbol fails before allocating any OpenSSL
// objects. Keep the handle resident for worker threads and their deleters.
class LightCrypto {
    static void *library() {
        static void *module = [] {
            auto *handle = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
            if (!handle)
                throw std::runtime_error("light client requires libcrypto.so.3 for this operation");
            return handle;
        }();
        return module;
    }
    template <typename T> static T symbol(const char *name) {
        auto *address = dlsym(library(), name);
        if (!address)
            throw std::runtime_error(std::string("missing libcrypto function ") + name);
        return reinterpret_cast<T>(address);
    }

  public:
    static const LightCrypto &get() {
        static const LightCrypto functions;
        return functions;
    }
#define CL_CRYPTO_FUNCTION(name) decltype(&::name) name = symbol<decltype(&::name)>(#name)
    CL_CRYPTO_FUNCTION(BN_bin2bn);
    CL_CRYPTO_FUNCTION(BN_bn2binpad);
    CL_CRYPTO_FUNCTION(BN_cmp);
    CL_CRYPTO_FUNCTION(BN_dup);
    CL_CRYPTO_FUNCTION(BN_free);
    CL_CRYPTO_FUNCTION(BN_rshift1);
    CL_CRYPTO_FUNCTION(BN_sub);
    CL_CRYPTO_FUNCTION(CRYPTO_memcmp);
    CL_CRYPTO_FUNCTION(ECDSA_SIG_free);
    CL_CRYPTO_FUNCTION(ECDSA_SIG_get0_r);
    CL_CRYPTO_FUNCTION(ECDSA_SIG_get0_s);
    CL_CRYPTO_FUNCTION(ECDSA_SIG_new);
    CL_CRYPTO_FUNCTION(ECDSA_SIG_set0);
    CL_CRYPTO_FUNCTION(EVP_CIPHER_CTX_ctrl);
    CL_CRYPTO_FUNCTION(EVP_CIPHER_CTX_free);
    CL_CRYPTO_FUNCTION(EVP_CIPHER_CTX_new);
    CL_CRYPTO_FUNCTION(EVP_CipherFinal_ex);
    CL_CRYPTO_FUNCTION(EVP_CipherInit_ex);
    CL_CRYPTO_FUNCTION(EVP_CipherUpdate);
    CL_CRYPTO_FUNCTION(EVP_DigestFinalXOF);
    CL_CRYPTO_FUNCTION(EVP_DigestFinal_ex);
    CL_CRYPTO_FUNCTION(EVP_DigestInit_ex);
    CL_CRYPTO_FUNCTION(EVP_DigestSign);
    CL_CRYPTO_FUNCTION(EVP_DigestSignInit);
    CL_CRYPTO_FUNCTION(EVP_DigestUpdate);
    CL_CRYPTO_FUNCTION(EVP_DigestVerify);
    CL_CRYPTO_FUNCTION(EVP_DigestVerifyInit);
    CL_CRYPTO_FUNCTION(EVP_MD_CTX_free);
    CL_CRYPTO_FUNCTION(EVP_MD_CTX_new);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_free);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_new);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_new_from_name);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_new_id);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_set1_hkdf_key);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_set1_hkdf_salt);
    CL_CRYPTO_FUNCTION(EVP_PKEY_CTX_set_hkdf_md);
    CL_CRYPTO_FUNCTION(EVP_PKEY_Q_keygen);
    CL_CRYPTO_FUNCTION(EVP_PKEY_derive);
    CL_CRYPTO_FUNCTION(EVP_PKEY_derive_init);
    CL_CRYPTO_FUNCTION(EVP_PKEY_derive_set_peer);
    CL_CRYPTO_FUNCTION(EVP_PKEY_free);
    CL_CRYPTO_FUNCTION(EVP_PKEY_fromdata);
    CL_CRYPTO_FUNCTION(EVP_PKEY_fromdata_init);
    CL_CRYPTO_FUNCTION(EVP_PKEY_get_bn_param);
    CL_CRYPTO_FUNCTION(EVP_PKEY_get_octet_string_param);
    CL_CRYPTO_FUNCTION(EVP_PKEY_get_raw_public_key);
    CL_CRYPTO_FUNCTION(EVP_PKEY_new_raw_public_key_ex);
    CL_CRYPTO_FUNCTION(EVP_PKEY_public_check);
    CL_CRYPTO_FUNCTION(EVP_PKEY_verify);
    CL_CRYPTO_FUNCTION(EVP_PKEY_verify_init);
    CL_CRYPTO_FUNCTION(EVP_chacha20_poly1305);
    CL_CRYPTO_FUNCTION(EVP_sha256);
    CL_CRYPTO_FUNCTION(EVP_shake256);
    CL_CRYPTO_FUNCTION(OPENSSL_cleanse);
    CL_CRYPTO_FUNCTION(OSSL_PARAM_construct_end);
    CL_CRYPTO_FUNCTION(OSSL_PARAM_construct_octet_string);
    CL_CRYPTO_FUNCTION(OSSL_PARAM_construct_utf8_string);
    CL_CRYPTO_FUNCTION(d2i_ECDSA_SIG);
    CL_CRYPTO_FUNCTION(i2d_ECDSA_SIG);
#undef CL_CRYPTO_FUNCTION
};
} // namespace cl

// This header must follow all system headers. Preserve function types,
// including the variadic key generator and address-taking for unique_ptr.
#define BN_bin2bn (*::cl::LightCrypto::get().BN_bin2bn)
#define BN_bn2binpad (*::cl::LightCrypto::get().BN_bn2binpad)
#define BN_cmp (*::cl::LightCrypto::get().BN_cmp)
#define BN_dup (*::cl::LightCrypto::get().BN_dup)
#define BN_free (*::cl::LightCrypto::get().BN_free)
#define BN_rshift1 (*::cl::LightCrypto::get().BN_rshift1)
#define BN_sub (*::cl::LightCrypto::get().BN_sub)
#define CRYPTO_memcmp (*::cl::LightCrypto::get().CRYPTO_memcmp)
#define ECDSA_SIG_free (*::cl::LightCrypto::get().ECDSA_SIG_free)
#define ECDSA_SIG_get0_r (*::cl::LightCrypto::get().ECDSA_SIG_get0_r)
#define ECDSA_SIG_get0_s (*::cl::LightCrypto::get().ECDSA_SIG_get0_s)
#define ECDSA_SIG_new (*::cl::LightCrypto::get().ECDSA_SIG_new)
#define ECDSA_SIG_set0 (*::cl::LightCrypto::get().ECDSA_SIG_set0)
#define EVP_CIPHER_CTX_ctrl (*::cl::LightCrypto::get().EVP_CIPHER_CTX_ctrl)
#define EVP_CIPHER_CTX_free (*::cl::LightCrypto::get().EVP_CIPHER_CTX_free)
#define EVP_CIPHER_CTX_new (*::cl::LightCrypto::get().EVP_CIPHER_CTX_new)
#define EVP_CipherFinal_ex (*::cl::LightCrypto::get().EVP_CipherFinal_ex)
#define EVP_CipherInit_ex (*::cl::LightCrypto::get().EVP_CipherInit_ex)
#define EVP_CipherUpdate (*::cl::LightCrypto::get().EVP_CipherUpdate)
#define EVP_DigestFinalXOF (*::cl::LightCrypto::get().EVP_DigestFinalXOF)
#define EVP_DigestFinal_ex (*::cl::LightCrypto::get().EVP_DigestFinal_ex)
#define EVP_DigestInit_ex (*::cl::LightCrypto::get().EVP_DigestInit_ex)
#define EVP_DigestSign (*::cl::LightCrypto::get().EVP_DigestSign)
#define EVP_DigestSignInit (*::cl::LightCrypto::get().EVP_DigestSignInit)
#define EVP_DigestUpdate (*::cl::LightCrypto::get().EVP_DigestUpdate)
#define EVP_DigestVerify (*::cl::LightCrypto::get().EVP_DigestVerify)
#define EVP_DigestVerifyInit (*::cl::LightCrypto::get().EVP_DigestVerifyInit)
#define EVP_MD_CTX_free (*::cl::LightCrypto::get().EVP_MD_CTX_free)
#define EVP_MD_CTX_new (*::cl::LightCrypto::get().EVP_MD_CTX_new)
#define EVP_PKEY_CTX_free (*::cl::LightCrypto::get().EVP_PKEY_CTX_free)
#define EVP_PKEY_CTX_new (*::cl::LightCrypto::get().EVP_PKEY_CTX_new)
#define EVP_PKEY_CTX_new_from_name (*::cl::LightCrypto::get().EVP_PKEY_CTX_new_from_name)
#define EVP_PKEY_CTX_new_id (*::cl::LightCrypto::get().EVP_PKEY_CTX_new_id)
#define EVP_PKEY_CTX_set1_hkdf_key (*::cl::LightCrypto::get().EVP_PKEY_CTX_set1_hkdf_key)
#define EVP_PKEY_CTX_set1_hkdf_salt (*::cl::LightCrypto::get().EVP_PKEY_CTX_set1_hkdf_salt)
#define EVP_PKEY_CTX_set_hkdf_md (*::cl::LightCrypto::get().EVP_PKEY_CTX_set_hkdf_md)
#define EVP_PKEY_Q_keygen (*::cl::LightCrypto::get().EVP_PKEY_Q_keygen)
#define EVP_PKEY_derive (*::cl::LightCrypto::get().EVP_PKEY_derive)
#define EVP_PKEY_derive_init (*::cl::LightCrypto::get().EVP_PKEY_derive_init)
#define EVP_PKEY_derive_set_peer (*::cl::LightCrypto::get().EVP_PKEY_derive_set_peer)
#define EVP_PKEY_free (*::cl::LightCrypto::get().EVP_PKEY_free)
#define EVP_PKEY_fromdata (*::cl::LightCrypto::get().EVP_PKEY_fromdata)
#define EVP_PKEY_fromdata_init (*::cl::LightCrypto::get().EVP_PKEY_fromdata_init)
#define EVP_PKEY_get_bn_param (*::cl::LightCrypto::get().EVP_PKEY_get_bn_param)
#define EVP_PKEY_get_octet_string_param (*::cl::LightCrypto::get().EVP_PKEY_get_octet_string_param)
#define EVP_PKEY_get_raw_public_key (*::cl::LightCrypto::get().EVP_PKEY_get_raw_public_key)
#define EVP_PKEY_new_raw_public_key_ex (*::cl::LightCrypto::get().EVP_PKEY_new_raw_public_key_ex)
#define EVP_PKEY_public_check (*::cl::LightCrypto::get().EVP_PKEY_public_check)
#define EVP_PKEY_verify (*::cl::LightCrypto::get().EVP_PKEY_verify)
#define EVP_PKEY_verify_init (*::cl::LightCrypto::get().EVP_PKEY_verify_init)
#define EVP_chacha20_poly1305 (*::cl::LightCrypto::get().EVP_chacha20_poly1305)
#define EVP_sha256 (*::cl::LightCrypto::get().EVP_sha256)
#define EVP_shake256 (*::cl::LightCrypto::get().EVP_shake256)
#define OPENSSL_cleanse (*::cl::LightCrypto::get().OPENSSL_cleanse)
#define OSSL_PARAM_construct_end (*::cl::LightCrypto::get().OSSL_PARAM_construct_end)
#define OSSL_PARAM_construct_octet_string (*::cl::LightCrypto::get().OSSL_PARAM_construct_octet_string)
#define OSSL_PARAM_construct_utf8_string (*::cl::LightCrypto::get().OSSL_PARAM_construct_utf8_string)
#define d2i_ECDSA_SIG (*::cl::LightCrypto::get().d2i_ECDSA_SIG)
#define i2d_ECDSA_SIG (*::cl::LightCrypto::get().i2d_ECDSA_SIG)
