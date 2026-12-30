// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "cl/enr.hpp"
#include <functional>

namespace cl::p2p {
// write and read_exact either transfer the entire buffer or throw.
// The caller owns the underlying stream and enforces a shared deadline.
struct IO {
    std::function<void(View)> write;
    std::function<void(std::span<u8>)> read_exact;
};
} // namespace cl::p2p
