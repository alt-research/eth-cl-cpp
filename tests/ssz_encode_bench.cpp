// SPDX-License-Identifier: GPL-3.0-only
// Compile against each revision's include directory. No signatures are
// generated or checked here. The input is a fixed-width SSZ byte pattern.
#include "cl/types.hpp"
#include <chrono>
#include <cstdio>

using namespace cl;
namespace {
template <class T> void measure(const Spec &s, const char *name, usize width) {
    constexpr usize iterations = 150000;
    Buffer raw(width);
    for (usize i = 0; i < width; ++i)
        raw[i] = u8(37 * i + 19);
    auto item = decode<T>(s, raw);
    ensure(encode(s, item) == raw, "SSZ reference mismatch");
    auto loop = [&](usize count) {
        u64 sum = 0;
        for (usize i = 0; i < count; ++i) {
            auto encoded = encode(s, item);
            sum += encoded.at(i % width);
        }
        return sum;
    };
    auto expected = [&](usize count) {
        u64 sum = 0;
        for (usize i = 0; i < count; ++i)
            sum += raw[i % width];
        return sum;
    };
    ensure(loop(500) == expected(500), "incorrect warm-up");
    auto begin = std::chrono::steady_clock::now();
    auto sum = loop(iterations);
    auto elapsed = std::chrono::steady_clock::now() - begin;
    ensure(sum == expected(iterations) && encode(s, item) == raw, "incorrect timed SSZ output");
    double ns = std::chrono::duration<double, std::nano>(elapsed).count() / iterations;
    std::printf("%s %zu %.3f\n", name, width, ns);
}
} // namespace

int main() {
    Spec s(false, Fork::Fulu);
    measure<SingleAttestation>(s, "fulu_vote", 240);
    measure<ProposerSlashing>(s, "fulu_proposer_slashing", 416);
    measure<SignedBeaconBlockHeader>(s, "fulu_header", 208);
    measure<SignedBlsToExecutionChange>(s, "fulu_bls_change", 172);
    s.fork = Fork::Izar;
    measure<SingleAttestation>(s, "izar_vote", 2408);
    measure<SignedBeaconBlockHeader>(s, "izar_header", 2376);
}
