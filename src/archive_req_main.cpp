// SPDX-License-Identifier: GPL-3.0-only
#include "cl/archive_req.hpp"
#include "cl/node.hpp"
#include <iostream>

using namespace cl;
namespace {
Root parse_root(std::string_view value) {
    auto data = unhex(value);
    ensure(data.size() == 32, "expected 32-byte root");
    return chunk(data);
}
} // namespace
int main(int argc, char *argv[]) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << "archive-req [--config FILE] --state-root HASH --head-root HASH --method ID "
                         "STATE RANGE [RANGE ...] <request >response\n";
            return 0;
        }
        fs::path config;
        std::optional<Root> trusted, head;
        std::optional<rpc::Protocol> method;
        std::vector<fs::path> paths;
        for (int i = 1; i < argc; ++i) {
            std::string_view flag = argv[i];
            auto value = [&] {
                ensure(++i < argc, "missing option value");
                return argv[i];
            };
            if (flag == "--config" && config.empty())
                config = value();
            else if (flag == "--state-root" && !trusted)
                trusted = parse_root(value());
            else if (flag == "--head-root" && !head)
                head = parse_root(value());
            else if (flag == "--method" && !method)
                method = rpc::protocol(value());
            else {
                ensure(!flag.starts_with("-"), "unknown or duplicate option");
                paths.emplace_back(flag);
            }
        }
        ensure(trusted && head && method && paths.size() >= 2, "see archive-req --help");
        auto spec = config.empty() ? Spec{} : read_network(text(config));
        // A single half-closed request, including Snappy framing overhead.
        Buffer input(65537);
        std::cin.read(reinterpret_cast<char *>(input.data()), input.size());
        ensure(std::cin.eof() && !std::cin.bad(), "request exceeds 64 KiB or input failed");
        input.resize(std::cin.gcount());
        auto state = load_state(spec, read_file(paths.front()));
        ArchiveResponder responder(spec, std::move(state), *trusted, *head, std::span(paths).subspan(1));
        responder.respond(*method, input, [](View chunk) {
            ensure(bool(std::cout.write(reinterpret_cast<const char *>(chunk.data()), chunk.size())),
                   "response write failed");
        });
        ensure(bool(std::cout.flush()), "response flush failed");
    } catch (const std::exception &e) {
        std::cerr << "archive-req " << e.what() << "\n";
        return 1;
    }
}
