// SPDX-License-Identifier: GPL-3.0-only
#include "cl/io.hpp"
#include "cl/hash.hpp"
#include <iostream>
namespace cl {
void check_bls(const fs::path &, const std::string &);
void check_state_case(Spec, const fs::path &, const std::string &, const std::string &);
void check_light(Spec, const fs::path &, const std::string &);
void check_static(const Spec &, const fs::path &, const std::string &);
} // namespace cl
int main(int argc, char **argv) {
    using namespace cl;
    if (argc < 2 || argc > 3) {
        std::cerr << "usage: conformance TESTS [preset/fork/suite[/handler[/group[/case]]]]\n";
        return 2;
    }
    fs::path base = argv[1];
    const std::string filter = argc == 3 ? argv[2] : "";
    // Retain handler-prefix selection and also allow a path to one failing case.
    auto matches = [&](const fs::path &relative) {
        if (filter.empty())
            return true;
        auto value = relative.generic_string();
        return value.starts_with(filter) || filter.starts_with(value + "/");
    };
    set_threads(1);
    usize ok = 0, failed = 0;
    for (auto preset : {"minimal", "mainnet", "general"})
        for (auto fork : FORKS) {
            auto prefix = fs::path(preset) / names[usize(fork)];
            if (!matches(prefix))
                continue;
            Spec s(std::string_view(preset) == "minimal", fork);
            for (std::string suite : {"ssz_static", "epoch_processing", "sanity", "random", "finality",
                                      "operations", "fork", "transition", "rewards", "shuffling",
                                      "genesis", "merkle_proof", "light_client", "networking", "bls"}) {
                if (!matches(prefix / suite))
                    continue;
                auto p = base / prefix / suite;
                if (!fs::is_directory(p))
                    continue;
                for (auto &handler : fs::directory_iterator(p)) {
                    if (!handler.is_directory())
                        continue;
                    auto name = handler.path().filename().string();
                    if (suite == "networking" && name != "get_custody_groups" &&
                        name != "compute_columns_for_custody_group")
                        continue;
                    if (suite == "light_client" && name == "data_collection")
                        continue;
                    if (!matches(prefix / suite / name))
                        continue;
                    auto selected = fs::path(filter);
                    bool narrow = !filter.empty() &&
                                  filter.starts_with((prefix / suite / name).generic_string() + "/");
                    for (auto &group : fs::directory_iterator(handler.path()))
                        if (group.is_directory() &&
                            (!narrow || matches(group.path().lexically_relative(base))))
                            for (auto &entry : fs::directory_iterator(group.path()))
                                if (entry.is_directory() &&
                                    (!narrow || entry.path() == base / selected ||
                                     group.path() == base / selected)) {
                                    try {
                                        if (suite == "bls")
                                            check_bls(entry.path(), name);
                                        else if (suite == "ssz_static")
                                            check_static(s, entry.path(), name);
                                        else if (suite == "light_client" || suite == "merkle_proof")
                                            check_light(s, entry.path(), name);
                                        else
                                            check_state_case(s, entry.path(), suite, name);
                                        ++ok;
                                    } catch (const std::exception &e) {
                                        ++failed;
                                        std::cerr << entry.path().string() << ": " << e.what() << "\n";
                                    }
                                }
                }
            }
        }
    std::cout << ok << " passed, " << failed << " failed\n";
    return failed || !ok;
}
