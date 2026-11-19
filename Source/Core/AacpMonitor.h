// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace Core::Aacp {

class WearingMonitor
{
public:
    struct Report {
        uint64_t address;
        uint64_t revision;
        std::optional<unsigned> count;
    };
    explicit WearingMonitor(std::function<void(Report)> callback);
    ~WearingMonitor();
    void SetTarget(uint64_t address, uint64_t revision);
    void Stop();

private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};

} // namespace Core::Aacp
