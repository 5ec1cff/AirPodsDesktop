// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace L2cap {
// Native, no Qt, no user settings or media operations.
class WearingSource
{
public:
    WearingSource(uint64_t address, std::function<void(std::optional<unsigned>)> callback);
    ~WearingSource();
    WearingSource(const WearingSource &) = delete;
    WearingSource &operator=(const WearingSource &) = delete;

private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};
uint32_t ProbeDriver();
uint32_t ProbeBluetooth();
bool IsPaired(uint64_t address);
uint64_t FindPairedAirPods();
} // namespace L2cap
