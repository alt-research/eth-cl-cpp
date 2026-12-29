// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/light.hpp"
#include "cl/io.hpp"
namespace cl {
struct LightHeads {
    LightHead finalized, optimistic;
};
LightHeads sync_light(const Spec &, const Root &genesis, const Root &trusted, u64 now, std::string url,
                      bool binary, std::span<const std::string_view> actions, const fs::path &output);
LightHeads sync_light_stream(const Spec &, const Root &genesis, const Root &trusted, u64 now,
                             const fs::path &path, u64 timeout_ms,
                             std::span<const std::string_view> actions);
} // namespace cl
