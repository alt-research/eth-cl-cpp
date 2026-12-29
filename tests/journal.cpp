// SPDX-License-Identifier: GPL-3.0-only
// Driver for tests/journal.py. Only synthetic identities, never keystores.
#include "cl/journal.hpp"
#include <atomic>
#include <iostream>
#include <thread>
#include <unistd.h>
#include <sys/wait.h>

using namespace cl;
int main(int argc, char **argv) {
    try {
        ensure(argc == 3 || argc == 4, "expected a synthetic data directory and operation");
        Root network;
        network.fill(0x31);
        PqPubkey key;
        key.fill(0x92);
        LeafJournal journal(argv[1], network, key);
        if (argc == 4) {
            const auto n = std::stoull(argv[3]);
            auto leaf = std::string_view(argv[2]) == "ptc" ? journal.reserve_ptc(n)
                                                           : journal.reserve(std::stoull(argv[2]), n);
            std::cout << leaf << "\n";
            return 0;
        }
        std::string_view mode = argv[2];
        if (mode == "locked") {
            try {
                LeafJournal another(argv[1], network, key);
            } catch (const Invalid &) {
                return 0;
            }
            throw Invalid("second instance acquired lock");
        }
        if (mode == "fork") {
            auto child = fork();
            ensure(child >= 0, "fork failed");
            if (!child) {
                try {
                    journal.reserve(1, 2);
                } catch (const Invalid &) {
                    _exit(0);
                }
                _exit(1);
            }
            int status = 0;
            ensure(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
                   "inherited journal usable");
            return 0;
        }
        if (mode == "concurrent" || mode == "mixed") {
            std::atomic<unsigned> won{}, leaves{};
            std::vector<std::thread> threads;
            for (int i = 0; i < 8; ++i)
                threads.emplace_back([&, i] {
                    try {
                        auto leaf =
                            mode == "mixed" && i % 2 ? journal.reserve_ptc(57) : journal.reserve(1, 2);
                        leaves |= 1u << unsigned(leaf % 32);
                        ++won;
                    } catch (const Invalid &) {
                    }
                });
            for (auto &t : threads)
                t.join();
            ensure(mode == "mixed" ? won == 2 && leaves == 3 : won == 1 && leaves == 1,
                   "duplicate reservation");
            return 0;
        }
        if (mode == "interactive") {
            std::cout << "ready" << std::endl;
            std::string token;
            while (std::getline(std::cin, token)) {
                try {
                    journal.reserve(2, 4);
                    std::cout << "accepted" << std::endl;
                } catch (const Invalid &) {
                    std::cout << "rejected" << std::endl;
                }
            }
            return 0;
        }
        throw Invalid("unknown test mode");
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
