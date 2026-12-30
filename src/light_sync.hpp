// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/light.hpp"
#include "cl/io.hpp"
#include <functional>
namespace cl {
struct LightHeads {
    LightHead finalized, optimistic;
};
struct LightStreamOptions {
    static constexpr usize max_extra_peers = 7;
    static constexpr usize byte_limit = 64u << 20;
    std::vector<fs::path> peers;
    // Retries share a total uncompressed SSZ allowance. Without retries
    // the former per-message limits apply unless the caller sets a cap.
    std::optional<usize> max_bytes;
    // A single signed TCP peer is mutually exclusive with Unix sockets.
    std::optional<std::string> peer_enr;
    std::optional<Root> genesis_block;
    bool allow_loopback = false;
};
LightHeads sync_light(const Spec &, const Root &genesis, const Root &trusted, u64 now, std::string url,
                      bool binary, std::span<const std::string_view> actions, const fs::path &output);
void poll_light(const Spec &, const Root &genesis, const Root &trusted, u64 now, std::string url,
                bool binary, u64 polls, const fs::path &output,
                const std::function<void(const LightHeads &)> &report);
LightHeads sync_light_stream(const Spec &, const Root &genesis, const Root &trusted, u64 now,
                             const fs::path &path, u64 timeout_ms,
                             std::span<const std::string_view> actions, const LightStreamOptions & = {});
} // namespace cl
