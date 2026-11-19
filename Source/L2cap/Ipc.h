// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <windows.h>
#include "ServiceProtocol.h"
#include <chrono>
#include <functional>
#include <stdexcept>
#include <utility>

namespace L2cap {
class Handle
{
public:
    explicit Handle(HANDLE value = INVALID_HANDLE_VALUE) : _value(value) {}
    ~Handle()
    {
        if (*this)
            CloseHandle(_value);
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    Handle(Handle &&other) noexcept : _value(std::exchange(other._value, INVALID_HANDLE_VALUE)) {}
    HANDLE Get() const
    {
        return _value;
    }
    explicit operator bool() const
    {
        return _value && _value != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE _value;
};
class Error : public std::runtime_error
{
public:
    Error(const char *stage, DWORD code);
    DWORD Code() const
    {
        return _code;
    }

private:
    DWORD _code;
};
class ServiceHandle
{
public:
    explicit ServiceHandle(SC_HANDLE value) : _value(value) {}
    ~ServiceHandle()
    {
        if (_value)
            CloseServiceHandle(_value);
    }
    ServiceHandle(const ServiceHandle &) = delete;
    ServiceHandle &operator=(const ServiceHandle &) = delete;
    SC_HANDLE Get() const
    {
        return _value;
    }
    explicit operator bool() const
    {
        return _value != nullptr;
    }

private:
    SC_HANDLE _value;
};
using Cancelled = std::function<bool()>;
// All overlapped operations drain cancellation before returning: buffers stay alive until
// completion.
void Complete(
    HANDLE pipe, OVERLAPPED &operation, BOOL immediate, DWORD initialError, DWORD expected,
    const Cancelled &cancelled, std::chrono::milliseconds timeout);
void ReadPacket(
    HANDLE pipe, Packet &packet, const Cancelled &cancelled,
    std::chrono::milliseconds timeout = std::chrono::hours(24));
void WritePacket(HANDLE pipe, const Packet &packet, const Cancelled &cancelled);
Handle Connect(const Cancelled &cancelled);
} // namespace L2cap
