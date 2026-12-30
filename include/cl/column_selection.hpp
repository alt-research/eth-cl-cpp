// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "spec.hpp"
#include <charconv>

namespace cl {
// One reconstructible subset of the 128-column matrix. Request and store
// columns in ascending order regardless of the command-line or reply order.
inline constexpr usize follow_column_count = 64;
inline constexpr usize follow_column_limit = 128;
using ColumnSelection = std::array<u64, follow_column_count>;
inline constexpr ColumnSelection default_column_indices = [] {
    ColumnSelection indices{};
    for (usize i = 0; i < indices.size(); ++i)
        indices[i] = i;
    return indices;
}();

inline void check_column_indices(const ColumnSelection &indices) {
    for (usize i = 0; i < indices.size(); ++i)
        ensure(indices[i] < follow_column_limit && (!i || indices[i - 1] < indices[i]),
               "column indices must be distinct and increasing in 0..127");
}

inline ColumnSelection parse_column_indices(std::string_view list) {
    constexpr auto error = "expected 64 distinct comma-separated column indices in 0..127";
    ColumnSelection indices{};
    for (usize i = 0; i < indices.size(); ++i) {
        const auto comma = list.find(',');
        const auto item = list.substr(0, comma);
        ensure(!item.empty() && item.size() <= 3 && (item.size() == 1 || item[0] != '0'), error);
        const auto end = item.data() + item.size();
        const auto result = std::from_chars(item.data(), end, indices[i]);
        ensure(result.ec == std::errc{} && result.ptr == end, error);
        if (i + 1 == indices.size())
            ensure(comma == list.npos, error);
        else {
            ensure(comma != list.npos, error);
            list.remove_prefix(comma + 1);
        }
    }
    std::ranges::sort(indices);
    check_column_indices(indices);
    return indices;
}
} // namespace cl
