// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "spec.hpp"
#include <filesystem>
namespace cl {
namespace fs = std::filesystem;
Buffer read_file(const fs::path &);
Buffer unsnappy(View, usize limit = 1ull << 30);
std::string text(const fs::path &);
std::string hex(View);
Buffer unhex(std::string_view);
Spec read_network(std::string_view yaml);
void configure(Spec &, const fs::path &);
} // namespace cl
