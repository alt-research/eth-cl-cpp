// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "sidecars.hpp"
#include <filesystem>
#include <memory>
namespace cl {
class Kzg {
    struct Data;
    std::unique_ptr<Data> data;

  public:
    explicit Kzg(const std::filesystem::path &);
    ~Kzg();
    bool blob(const BlobSidecar &) const;
    bool column(const Spec &, const DataColumnSidecar &, std::span<const Pubkey>) const;
};
} // namespace cl
