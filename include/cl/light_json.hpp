// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "types.hpp"

namespace cl {
// Beacon REST response bodies. Parsing enforces the fork's wire shape.
// LightStore must still authenticate the checkpoint, proofs and signatures.
inline constexpr usize max_light_json_bytes = 16u << 20;
std::pair<Fork, LightClientBootstrap> read_light_bootstrap_json(const Spec &, std::string_view);
// A full update, finality update, optimistic update, or updates-by-range array.
// Partial updates expand to full updates using fork-specific SSZ defaults.
enum class LightJsonResponse { File, Range, Finality, Optimistic };
std::vector<std::pair<Fork, LightClientUpdate>>
read_light_updates_json(const Spec &, std::string_view, LightJsonResponse = LightJsonResponse::File);
} // namespace cl
