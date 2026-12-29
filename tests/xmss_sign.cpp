// SPDX-License-Identifier: GPL-3.0-only
// Test-only deterministic seeds. Never provision these keys to validators.
#include "cl/xmss_sign.hpp"
#include "cl/transition.hpp"
#include "cl/io.hpp"
#include <iostream>

namespace {
using namespace cl;
template <usize N> Bytes<N> fixed(std::string_view x) {
    auto raw = unhex(x);
    ensure(raw.size() == N, "wrong vector length");
    Bytes<N> v;
    std::copy_n(raw.begin(), N, v.begin());
    return v;
}
usize checked = 0, rejected = 0;
void verify(const Root &seed, const PqPubkey &key, View cache, u32 leaf, const Root &root,
            std::string_view digest) {
    auto sig = sign_xmss(seed, key, cache, leaf, root);
    ensure(sha256(sig) == fixed<32>(digest), "XMSS reference signature mismatch");
    ensure(PqCheck{key, root, sig}.valid(), "XMSS verification failed");
    sig[109] ^= 1;
    ensure(!PqCheck{key, root, sig}.valid(), "modified signature accepted");
    ++checked;
}
void reject(const Root &seed, const PqPubkey &key, View cache, u32 leaf, const Root &root) {
    try {
        (void)sign_xmss(seed, key, cache, leaf, root);
    } catch (const Invalid &) {
        ++rejected;
        return;
    }
    throw Invalid("bad XMSS input accepted");
}
void spec_vectors() {
    // eth-cl-rattle 32df904, crates/xmss/src/keys.txt. Generated with the
    // consensus specs' py-lean-pq 0.26.0. Only use Izar's padded messages.
    Root seed{};
    seed.back() = 1;
    auto key =
        fixed<40>("a025ca32d70f9c2b88123139248bf8214b3b59b8142bf2a05dd1c3ed530ced00017404969bc43a96");
    auto cache = unhex("00000000ff0300000d21c6849c3cc8818b3de64d6fb83f92d8b02a8a");
    ensure(sha256(cache) ==
               fixed<32>("2fb9dea1792ce926e1a6d5171ecb45278ba681a6ba5359d3de6a423d5ad2dc54"),
           "bad test cache");
    auto root = fixed<32>("4d87bdfd6a7b66a2fa2a38f0bcab018fb572bb0711778e10b47b9ab0aa7f2c40");
    verify(seed, key, cache, 0, root,
           "e862a13999e283481d6a869078c19f525e8f25a37216ef86fecf804e4e3fad1d");
    verify(seed, key, cache, 2,
           fixed<32>("1b73ac4a41165299a37527a7a11b8c4e4192a6739ba2986db05a098e445e936a"),
           "146a43b47577e1e2bdfe8cfe9b675b62952a75646eaab35158671aa5e256c8ba");
    verify(seed, key, cache, 512,
           fixed<32>("854802dbf9565d2476d158dfeb857ebfdc155d8eeb52f0962b5cb4698cd2ade9"),
           "edcf1bd308124f43b088dae0900c4f869b8bd8209389c94ea1a68b3c13b8d009");
    verify(seed, key, cache, 928,
           fixed<32>("e15b2a51c95008d01a3975e0f216703292ada974bcd3cbd3b7f9fb92ff7c1bd7"),
           "646916f6ad30b53b6995b1ff11808bfc127d1e83a7cb8db4df99158c865eddd6");
    reject(seed, key, cache, 1024, root);
    reject(Root{}, key, cache, 0, root);
    reject(seed, key, {}, 0, root);
    reject(seed, key, View(cache).first(cache.size() - 1), 0, root);
    for (usize i : {0, 4, 27}) {
        auto bad = cache;
        bad[i] ^= 1;
        reject(seed, key, bad, 0, root);
    }
    key.back() ^= 1;
    reject(seed, key, cache, 0, root);
}
// Auxiliary fixtures from xmss::Key::from_parts(seed, height, 10, parts)
// in Rattle. Each signs the last available leaf. The large optional cache
// is generated with xmss::part for indices 0..1024 in ascending order.
void rattle_vectors(const char *file) {
    Root seed{}, root{42};
    seed[15] = 123;
    auto small = unhex("000000000000000082bf8829d48d058a32f61c2b4ae8b9bd63ea3e1e");
    verify(seed,
           fixed<40>("3677fb1b98fea6656ed072acf021f13a587c99afb7f3a4493e919c7f1791d1b732f2088e1d28a081"),
           small, 0, root, "78ce28ac8f64170b9bf887526051c80439538dcf591889c84741f12fdc073ee8");
    seed[0] = 11;
    auto cache = unhex("00000000ff0700001cc6d63cae945c87eb4477c193ec1fd6b0c29ae179e2538efbad6b41815474fc"
                       "0b1283242d24a430");
    auto pk =
        fixed<40>("e9ce0b754b44ade66dac62d07cdb877a4d1bb2141beefa186f3213a79701e119ac017ec2d4e67982");
    verify(seed, pk, cache, 2047, root,
           "22ea13a1bb3780059e2970ea79389141d8fe1557501cc97652dd3bb825fe06a2");
    cache[8] ^= 1;
    reject(seed, pk, cache, 2047, root);
    if (file) {
        seed[0] = 20;
        auto full = read_file(file);
        ensure(sha256(full) ==
                   fixed<32>("0ebaefd3eec63c190959518f048b57ffb7f5a314f79e7f562d5f87d4d77ea933"),
               "unexpected synthetic cache");
        verify(seed,
               fixed<40>(
                   "ff225d06f5ed40f4b8438f3bcc33bd1fa43f383d26a2fd6719090814f3631c92836daa989dfc4d3d"),
               full, 1048575, root, "c8bce8d17cf10b29d19979115a71318464b24514aebb268250a4d2d6f923067c");
    }
}
} // namespace
int main(int argc, char **argv) {
    try {
        set_threads(4);
        spec_vectors();
        rattle_vectors(argc == 2 ? argv[1] : nullptr);
        std::cout << "Izar XMSS " << checked << " matching signatures, " << rejected
                  << " invalid inputs rejected\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << " after " << checked << " checks\n";
        return 1;
    }
}
