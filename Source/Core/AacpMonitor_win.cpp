// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
    #define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <setupapi.h>
#include <initguid.h>

#include "AacpMonitor.h"
#include "AacpDriverProtocol.h"
#include "AacpProtocol.h"
#include "OS/Windows.h"
#include "../Logger.h"

#include <chrono>
#include <condition_variable>
#include <format>
#include <mutex>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <utility>

namespace Core::Aacp {
namespace {
using namespace std::chrono_literals;

[[noreturn]] void DriverError(const char *stage, uint32_t code)
{
    throw std::runtime_error(std::format("{} (code=0x{:08x})", stage, code));
}

class Channel
{
public:
    Channel()
    {
        const auto devices = SetupDiGetClassDevsW(
            &GUID_APD_L2CAP_INTERFACE, nullptr, nullptr, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
        if (devices == INVALID_HANDLE_VALUE)
            DriverError("enumerate L2CAP driver", GetLastError());
        DWORD error = ERROR_NOT_FOUND;
        std::wstring path;
        SP_DEVICE_INTERFACE_DATA data{sizeof(data)};
        if (SetupDiEnumDeviceInterfaces(devices, nullptr, &GUID_APD_L2CAP_INTERFACE, 0, &data)) {
            DWORD size = 0;
            SetupDiGetDeviceInterfaceDetailW(devices, &data, nullptr, 0, &size, nullptr);
            if (size >= sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W) && size <= 65536) {
                std::vector<uint8_t> storage(size);
                auto detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W *>(storage.data());
                detail->cbSize = sizeof(*detail);
                if (SetupDiGetDeviceInterfaceDetailW(
                        devices, &data, detail, size, nullptr, nullptr))
                    path = detail->DevicePath;
                else
                    error = GetLastError();
            }
            else
                error = ERROR_INVALID_DATA;
        }
        else
            error = GetLastError();
        SP_DEVICE_INTERFACE_DATA second{sizeof(second)};
        if (SetupDiEnumDeviceInterfaces(devices, nullptr, &GUID_APD_L2CAP_INTERFACE, 1, &second)) {
            path.clear();
            error = ERROR_NOT_SUPPORTED;
        }
        SetupDiDestroyDeviceInfoList(devices);
        if (path.empty())
            DriverError("L2CAP driver interface unavailable", error);
        _handle = CreateFileW(
            path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (_handle == INVALID_HANDLE_VALUE)
            DriverError(
                "open L2CAP driver (administrator access required or driver busy)", GetLastError());
    }

    ~Channel()
    {
        APD_HEADER input{sizeof(input), APD_L2CAP_VERSION};
        APD_RESULT result{};
        DWORD returned = 0;
        DeviceIoControl(
            _handle, IOCTL_APD_L2CAP_CLOSE, &input, sizeof(input), &result, sizeof(result),
            &returned, nullptr);
        CloseHandle(_handle);
    }
    Channel(const Channel &) = delete;
    Channel &operator=(const Channel &) = delete;

    void Connect(uint64_t address)
    {
        APD_CONNECT_INPUT input{{sizeof(input), APD_L2CAP_VERSION}, address, {0, 0}};
        APD_RESULT result{};
        Call(IOCTL_APD_L2CAP_CONNECT, input, result);
        Check(result);
    }

    void Send(std::span<const uint8_t> packet)
    {
        if (packet.empty() || packet.size() > APD_L2CAP_MAX_PACKET)
            throw std::runtime_error("invalid AACP packet length");
        const auto size = static_cast<DWORD>(offsetof(APD_SEND_INPUT, Data) + packet.size());
        APD_SEND_INPUT input{{size, APD_L2CAP_VERSION}, static_cast<ULONG>(packet.size()), 0, {}};
        std::copy(packet.begin(), packet.end(), input.Data);
        APD_RESULT result{};
        Call(IOCTL_APD_L2CAP_SEND, input, result, size);
        Check(result);
        if (result.Transferred != packet.size())
            throw std::runtime_error("incomplete AACP write");
    }

    Bytes Receive()
    {
        APD_HEADER input{sizeof(input), APD_L2CAP_VERSION};
        APD_RECEIVE_RESULT result{};
        Call(IOCTL_APD_L2CAP_RECEIVE, input, result);
        if (result.Result.State == ApdConnected &&
            (static_cast<uint32_t>(result.Result.TransportStatus) == 0xc00000b5 ||
             result.Result.TransportStatus == 0x102))
            return {};
        Check(result.Result);
        if (result.Result.Transferred > sizeof(result.Data))
            throw std::runtime_error("invalid AACP receive length");
        return {result.Data, result.Data + result.Result.Transferred};
    }

private:
    HANDLE _handle{INVALID_HANDLE_VALUE};

    static void Check(const APD_RESULT &result)
    {
        if (result.TransportStatus != 0)
            DriverError("L2CAP transport", static_cast<uint32_t>(result.TransportStatus));
        if (result.State != ApdConnected)
            throw std::runtime_error("L2CAP channel disconnected");
    }

    template <class Input, class Output>
    void Call(DWORD code, const Input &input, Output &output, DWORD inputSize = sizeof(Input))
    {
        DWORD returned = 0;
        if (!DeviceIoControl(
                _handle, code, const_cast<Input *>(&input), inputSize, &output, sizeof(output),
                &returned, nullptr))
            DriverError("L2CAP driver IOCTL", GetLastError());
        const auto &result = *reinterpret_cast<const APD_RESULT *>(&output);
        if (returned != sizeof(output) || result.Header.Version != APD_L2CAP_VERSION ||
            result.Header.Size != sizeof(output))
            throw std::runtime_error("incompatible L2CAP driver response");
    }
};
} // namespace

struct WearingMonitor::Impl {
    struct Target {
        uint64_t address{};
        uint64_t revision{};
        bool operator==(const Target &) const = default;
    };

    std::function<void(Report)> callback;
    std::mutex mutex;
    std::condition_variable_any wake;
    Target target;
    bool stopping{};
    std::jthread thread;

    explicit Impl(std::function<void(Report)> value)
        : callback(std::move(value)), thread([this](std::stop_token token) { Run(token); })
    {
    }

    Target Current()
    {
        std::lock_guard lock(mutex);
        return target;
    }

    bool Wait(std::stop_token token, Target expected, std::chrono::milliseconds duration)
    {
        std::unique_lock lock(mutex);
        wake.wait_for(lock, token, duration, [&] { return target != expected; });
        return !token.stop_requested() && target == expected;
    }

    void Run(std::stop_token token)
    {
        // The callback also performs media operations. Keep WinRT waits off Qt's STA thread.
        OS::Windows::Winrt::Initialize();
        while (!token.stop_requested()) {
            const auto selected = Current();
            if (!selected.address) {
                Wait(token, selected, 24h);
                continue;
            }
            std::optional<unsigned> published;
            std::string lastError;
            uint8_t minor = 3;
            while (!token.stop_requested() && Current() == selected) {
                try {
                    Channel channel;
                    channel.Connect(selected.address);
                    if (token.stop_requested() || Current() != selected)
                        break;
                    channel.Send(Handshake(minor));
                    if (!Wait(token, selected, 200ms))
                        break;
                    channel.Send(Features);
                    if (!Wait(token, selected, 200ms))
                        break;
                    channel.Send(Notifications);
                    LOG(Info, "AACP wearing source connected (protocol 1.{}).", minor);
                    Framer framer;
                    bool receivedWearing = false;
                    const auto initialDeadline = std::chrono::steady_clock::now() + 15s;
                    while (!token.stop_requested() && Current() == selected) {
                        const auto data = channel.Receive();
                        if (!receivedWearing && std::chrono::steady_clock::now() >= initialDeadline)
                            throw std::runtime_error("AACP initial wearing report timed out");
                        for (const auto &packet : framer.Feed(data)) {
                            const auto wearing = DecodeWearing(packet);
                            if (!wearing)
                                continue;
                            receivedWearing = true;
                            lastError.clear();
                            const auto count = wearing->primary == WearState::Disconnected &&
                                                       wearing->secondary == WearState::Disconnected
                                                   ? std::nullopt
                                                   : std::optional<unsigned>{wearing->Count()};
                            if (count != published && !token.stop_requested() &&
                                Current() == selected)
                            {
                                published = count;
                                callback({selected.address, selected.revision, count});
                            }
                        }
                    }
                }
                catch (const std::exception &error) {
                    if (token.stop_requested() || Current() != selected)
                        break;
                    if (published) {
                        published.reset();
                        callback({selected.address, selected.revision, std::nullopt});
                    }
                    if (lastError != error.what()) {
                        lastError = error.what();
                        LOG(Warn, "AACP wearing source unavailable: {}", lastError);
                    }
                    minor = minor == 3 ? 2 : 3;
                }
                if (!Wait(token, selected, 2s))
                    break;
            }
        }
    }
};

WearingMonitor::WearingMonitor(std::function<void(Report)> callback)
    : _impl(std::make_unique<Impl>(std::move(callback)))
{
}

WearingMonitor::~WearingMonitor()
{
    Stop();
}

void WearingMonitor::SetTarget(uint64_t address, uint64_t revision)
{
    {
        std::lock_guard lock(_impl->mutex);
        if (_impl->stopping)
            return;
        _impl->target = {address, revision};
        if (_impl->thread.joinable())
            CancelSynchronousIo(_impl->thread.native_handle());
    }
    _impl->wake.notify_all();
}

void WearingMonitor::Stop()
{
    {
        std::lock_guard lock(_impl->mutex);
        if (_impl->stopping)
            return;
        _impl->stopping = true;
        _impl->thread.request_stop();
        if (_impl->thread.joinable())
            CancelSynchronousIo(_impl->thread.native_handle());
    }
    _impl->wake.notify_all();
    if (_impl->thread.joinable())
        _impl->thread.join();
}
} // namespace Core::Aacp
