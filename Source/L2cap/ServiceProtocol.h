// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <limits>

namespace L2cap {
inline constexpr wchar_t ServiceName[] = L"AirPodsDesktopL2cap";
inline constexpr wchar_t PipeName[] = L"\\\\.\\pipe\\AirPodsDesktop.L2cap.v1";
inline constexpr uint32_t Unknown = std::numeric_limits<uint32_t>::max();
inline constexpr uint32_t ProtocolVersion = 1;
enum class Kind : uint32_t { Subscribe = 1, Query, Snapshot, Rejected, Probe };
enum class Status : uint32_t { Unavailable = 0, Ready, Denied, Invalid, Incompatible };
enum ProbeFlags : uint32_t { RadioAvailable = 1, DriverAccessible = 2, PairedDevice = 4 };

// Fixed size, native little endian, no pointers or client-selected allocation sizes.
struct Packet {
    uint32_t magic{0x31445041};
    uint32_t size{sizeof(Packet)};
    uint32_t version{ProtocolVersion};
    Kind kind{Kind::Query};
    Status status{Status::Unavailable};
    uint32_t count{Unknown};
    uint64_t instance{};
    uint64_t revision{};
    uint64_t address{};
    uint32_t detail{};
    uint32_t reserved{};
};
static_assert(sizeof(Packet) == 56);

inline bool ValidHeader(const Packet &p)
{
    return p.magic == 0x31445041 && p.size == sizeof(Packet) && p.version == ProtocolVersion &&
           !p.reserved;
}
inline bool ValidRequest(const Packet &p)
{
    if (!ValidHeader(p) || p.instance || p.status != Status::Unavailable || p.count != Unknown ||
        p.detail)
        return false;
    if (p.kind == Kind::Query)
        return !p.address && !p.revision;
    return p.kind == Kind::Subscribe && p.address && p.address <= 0xffffffffffffULL && p.revision;
}
inline bool ValidSnapshot(const Packet &p, uint64_t address, uint64_t revision)
{
    return ValidHeader(p) && p.kind == Kind::Snapshot && p.instance && p.address == address &&
           p.revision == revision &&
           ((p.status == Status::Ready && p.count <= 2) ||
            (p.status == Status::Unavailable && p.count == Unknown));
}
} // namespace L2cap
