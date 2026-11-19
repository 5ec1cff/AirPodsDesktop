// SPDX-License-Identifier: GPL-3.0-or-later
// AACP wire definitions follow HyperPods-X 5ea160c and LibrePods (C) 2025 contributors.
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace Core::Aacp {
constexpr std::array<uint8_t, 16> Handshake(uint8_t minor = 3)
{
    return {0, 0, 4, 0, 1, 0, minor, 0, 0, 0, 0, 0, 0, 0, 0, 0};
}
inline constexpr std::array<uint8_t, 14> Features{4, 0, 4, 0, 0x4d, 0, 0xd7, 0, 0, 0, 0, 0, 0, 0};
inline constexpr std::array<uint8_t, 10> Notifications{4, 0, 4, 0, 0x0f, 0, 0xff, 0xff, 0xff, 0xff};
using Bytes = std::vector<uint8_t>;
enum class WearState : uint8_t { InEar, OutOfEar, InCase, Disconnected };
struct Wearing {
    WearState primary;
    WearState secondary;
    unsigned Count() const
    {
        return unsigned(primary == WearState::InEar) + unsigned(secondary == WearState::InEar);
    }
};

inline std::optional<Wearing> DecodeWearing(std::span<const uint8_t> packet)
{
    constexpr std::array<uint8_t, 6> prefix{4, 0, 4, 0, 6, 0};
    if (packet.size() != 8 || !std::equal(prefix.begin(), prefix.end(), packet.begin()) ||
        packet[6] > 3 || packet[7] > 3)
        return std::nullopt;
    return Wearing{static_cast<WearState>(packet[6]), static_cast<WearState>(packet[7])};
}

// Known reports may be fragmented/coalesced. Unknown SDUs remain opaque: do not
// interpret a byte pattern inside an unknown payload as an ear detection report.
class Framer
{
public:
    std::vector<Bytes> Feed(std::span<const uint8_t> data)
    {
        if (_pending.size() + data.size() > 65536) {
            _pending.clear();
            return {};
        }
        _pending.insert(_pending.end(), data.begin(), data.end());
        std::vector<Bytes> frames;
        while (_pending.size() >= 4) {
            constexpr std::array<uint8_t, 4> handshake{0, 0, 4, 0};
            constexpr std::array<uint8_t, 4> header{4, 0, 4, 0};
            size_t length = 0;
            if (std::equal(handshake.begin(), handshake.end(), _pending.begin()))
                length = 16;
            else if (!std::equal(header.begin(), header.end(), _pending.begin())) {
                _pending.clear();
                break;
            }
            else {
                if (_pending.size() < 6)
                    break;
                if (_pending[5] != 0) {
                    _pending.clear();
                    break;
                }
                switch (_pending[4]) {
                case 6:
                    length = 8;
                    break;
                case 9:
                    length = 11;
                    break;
                case 0x4e:
                    length = 14;
                    break;
                case 0x0e:
                    length = 13;
                    break;
                case 0x63:
                    length = 13;
                    break;
                case 4:
                    if (_pending.size() < 7)
                        return frames;
                    if (_pending[6] < 1 || _pending[6] > 8) {
                        _pending.clear();
                        return frames;
                    }
                    length = 7 + size_t(_pending[6]) * 5;
                    break;
                case 0x4b:
                    if (_pending.size() < 8)
                        return frames;
                    length = size_t(_pending[6]) | (size_t(_pending[7]) << 8);
                    if (length < 1 || length > 64) {
                        _pending.clear();
                        return frames;
                    }
                    length += 8;
                    break;
                default:
                    // No key requests are made by this client; unexpected key/information/
                    // motion/feature reports are discarded without logging their contents.
                    frames.push_back(std::move(_pending));
                    _pending.clear();
                    return frames;
                }
            }
            if (_pending.size() < length)
                break;
            frames.emplace_back(_pending.begin(), _pending.begin() + length);
            _pending.erase(_pending.begin(), _pending.begin() + length);
        }
        return frames;
    }

private:
    Bytes _pending;
};
} // namespace Core::Aacp
