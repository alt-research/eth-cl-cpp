// SPDX-License-Identifier: GPL-3.0-only
#include "cl/orb_deposit.hpp"
#include "cl/io.hpp"
#include <iostream>
#include <numeric>
using namespace cl;

namespace {
template <class F> void reject(F fn) {
    try {
        fn();
    } catch (const Invalid &) {
        return;
    }
    throw Invalid("wrong Orbit deposit accepted");
}
void run() {
    // Synthetic public inputs from Rattle's validator_core deposit test,
    // with independent SSZ SHA-256 roots for zero threshold and 32 / 33 ETH.
    PqPubkey key{}, vrf{};
    Address address{};
    std::iota(key.begin(), key.end(), 1);
    std::iota(vrf.begin(), vrf.end(), 101);
    std::iota(address.begin(), address.end(), 201);
    Buffer call(420, 0);
    call[0] = 0x22;
    call[1] = 0x89;
    call[2] = 0x51;
    call[3] = 0x18;
    call[35] = 128;
    call[67] = 224;
    call[98] = 1;
    call[99] = 32;
    call[163] = 48;
    call[259] = 32;
    call[323] = 96;
    std::copy(key.begin(), key.end(), call.begin() + 172);
    call[260] = 2;
    std::copy(address.begin(), address.end(), call.begin() + 272);
    std::copy(vrf.begin(), vrf.end(), call.begin() + 324);
    auto set_root = [&](const char *s) {
        auto root = unhex(s);
        ensure(root.size() == 32, "bad test root");
        std::copy(root.begin(), root.end(), call.begin() + 100);
    };
    auto verify = [&] { check_orb_deposit(call, key, vrf, address); };
    set_root("bf108c5f25fc52dd11b8dfb0904b5ffd12dad9124d44b376183ccae4e81b50c5");
    verify();
    for (auto &byte : call) {
        byte ^= 1;
        reject(verify);
        byte ^= 1;
    }
    key[2] ^= 1;
    reject(verify);
    key[2] ^= 1;
    vrf[34] ^= 1;
    reject(verify);
    vrf[34] ^= 1;
    address[19] ^= 1;
    reject(verify);
    address[19] ^= 1;
    call.push_back(0);
    reject(verify);
    call.pop_back();
    set_root("fcf4719df019260e40a6c3eb70d3f344628717a1f1a0e664235104659222488e");
    reject(verify);
    call[261] = 32;
    set_root("fe489892b1a2d8f9042c6ba5e9faa155dc40d542e0971e1000834750fb8aaa15");
    reject(verify);
    call.pop_back();
    reject(verify);
    call.clear();
    reject(verify);
}
} // namespace
int main() {
    try {
        run();
        std::cout << "Orbit deposit calldata checks passed\n";
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
    return 0;
}
