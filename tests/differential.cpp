// SPDX-License-Identifier: GPL-3.0-only
// Consensus transition comparison for synthetic fixtures with mock execution.
// This utility can compare a state, but never exports one for use by the node.
#include "cl/io.hpp"
#include "cl/transition.hpp"
#include <charconv>
#include <iostream>
using namespace cl;
int main(int argc, char **argv) {
    if (argc < 5) {
        std::cerr << "usage: differential FORK PRE BLOCK|+SLOTS EXPECTED [EXPECTED ...]\n";
        return 2;
    }
    try {
        Spec s(false, parse_fork(argv[1]));
        auto state = decode<BeaconState>(s, read_file(argv[2]));
        check_state(s, state);
        ensure(state.fork.current_version == s.version(s.fork), "unexpected fork");
        Shared shared;
        Step step(s, state, shared);
        std::string_view action = argv[3];
        if (action.starts_with('+')) {
            u64 slots = 0;
            auto end = action.data() + action.size();
            auto r = std::from_chars(action.data() + 1, end, slots);
            ensure(r.ec == std::errc{} && r.ptr == end && slots > 0 && slots <= 8192, "bad slot count");
            step.process_slots(add(state.slot, slots));
        } else {
            auto block = decode<SignedBeaconBlock>(s, read_file(argv[3]));
            ensure(block.message.slot >= state.slot && block.message.slot - state.slot <= 8192,
                   "block out of range");
            step.apply(block);
        }
        auto post = encode(step.s, state);
        for (int i = 4; i < argc; ++i) {
            if (read_file(argv[i]) != post)
                throw Invalid(std::string("differs from ") + argv[i]);
        }
        std::cout << "mock execution, " << argc - 4 << " identical states, root "
                  << hex(step.state_root()) << "\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
