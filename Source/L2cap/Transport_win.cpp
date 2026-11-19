// SPDX-License-Identifier: GPL-3.0-or-later
#include "Ipc.h"
#include <winioctl.h>
#include <setupapi.h>
#include <initguid.h>
#include <bluetoothapis.h>
#include "Transport.h"
#include "../Core/AacpDriverProtocol.h"
#include "../Core/AacpProtocol.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <format>
#include <mutex>
#include <span>
#include <stop_token>
#include <thread>
#include <vector>

namespace L2cap {
namespace {
using namespace std::chrono_literals;
using namespace Core::Aacp;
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
            DriverError("open L2CAP driver", GetLastError());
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

struct WearingSource::Impl {
    std::function<void(std::optional<unsigned>)> callback;
    uint64_t address;
    std::mutex mutex;
    std::condition_variable_any wake;
    std::jthread thread;

    Impl(uint64_t value, std::function<void(std::optional<unsigned>)> changed)
        : callback(std::move(changed)), address(value),
          thread([this](std::stop_token token) { Run(token); })
    {
    }
    ~Impl()
    {
        thread.request_stop();
        CancelSynchronousIo(thread.native_handle());
        wake.notify_all();
        thread.join();
    }
    bool Wait(std::stop_token token, std::chrono::milliseconds duration)
    {
        std::unique_lock lock(mutex);
        wake.wait_for(lock, token, duration, [] { return false; });
        return !token.stop_requested();
    }
    void Run(std::stop_token token)
    {
        uint8_t minor = 3;
        while (!token.stop_requested()) {
            callback(std::nullopt);
            try {
                Channel channel;
                if (token.stop_requested())
                    break;
                if (!IsPaired(address))
                    throw std::runtime_error("target is no longer paired");
                channel.Connect(address);
                if (token.stop_requested())
                    break;
                channel.Send(Handshake(minor));
                if (!Wait(token, 200ms))
                    break;
                channel.Send(Features);
                if (!Wait(token, 200ms))
                    break;
                channel.Send(Notifications);
                Framer framer;
                bool received = false;
                std::optional<unsigned> published;
                const auto deadline = std::chrono::steady_clock::now() + 15s;
                while (!token.stop_requested()) {
                    const auto data = channel.Receive();
                    if (!received && std::chrono::steady_clock::now() >= deadline)
                        throw std::runtime_error("initial wearing report timed out");
                    for (const auto &packet : framer.Feed(data)) {
                        const auto wearing = DecodeWearing(packet);
                        if (!wearing)
                            continue;
                        received = true;
                        const auto count = wearing->primary == WearState::Disconnected &&
                                                   wearing->secondary == WearState::Disconnected
                                               ? std::nullopt
                                               : std::optional<unsigned>{wearing->Count()};
                        if (count != published && !token.stop_requested()) {
                            published = count;
                            callback(count);
                        }
                    }
                }
            }
            catch (const std::exception &) {
                callback(std::nullopt);
                minor = minor == 3 ? 2 : 3;
            }
            if (!Wait(token, 2s))
                break;
        }
    }
};
WearingSource::WearingSource(
    uint64_t address, std::function<void(std::optional<unsigned>)> callback)
    : _impl(std::make_unique<Impl>(address, std::move(callback)))
{
}
WearingSource::~WearingSource() = default;

uint32_t ProbeDriver()
{
    try {
        Channel channel;
        return ERROR_SUCCESS;
    }
    catch (...) {
        return ERROR_NOT_READY;
    }
}

namespace {
// Query the system Bluetooth cache, with no discovery, pairing or user-session broker.
// Every requested target is revalidated here, even when selected by the GUI.
uint64_t FindDevice(uint64_t address, bool &radioAvailable)
{
    BLUETOOTH_FIND_RADIO_PARAMS parameters{sizeof(parameters)};
    HANDLE raw{};
    const auto radios = BluetoothFindFirstRadio(&parameters, &raw);
    if (!radios)
        return 0;
    uint64_t found{};
    do {
        Handle radio(raw);
        radioAvailable = true;
        BLUETOOTH_DEVICE_SEARCH_PARAMS search{};
        search.dwSize = sizeof(search);
        search.fReturnAuthenticated = TRUE;
        search.fReturnRemembered = TRUE;
        search.hRadio = radio.Get();
        BLUETOOTH_DEVICE_INFO info{sizeof(info)};
        const auto devices = BluetoothFindFirstDevice(&search, &info);
        if (devices) {
            do {
                if ((info.fAuthenticated || info.fRemembered) &&
                    (address ? info.Address.ullLong == address
                             : wcsstr(info.szName, L"AirPods") != nullptr))
                {
                    found = info.Address.ullLong;
                    break;
                }
            } while (BluetoothFindNextDevice(devices, &info));
            BluetoothFindDeviceClose(devices);
        }
        if (found)
            break;
    } while (BluetoothFindNextRadio(radios, &raw));
    BluetoothFindRadioClose(radios);
    return found;
}
} // namespace
bool IsPaired(uint64_t address)
{
    bool radio{};
    return address && address <= 0xffffffffffffULL && FindDevice(address, radio) == address;
}
uint64_t FindPairedAirPods()
{
    bool radio{};
    return FindDevice(0, radio);
}
uint32_t ProbeBluetooth()
{
    bool radio{};
    const auto paired = FindDevice(0, radio);
    return (radio ? RadioAvailable : 0u) | (paired ? PairedDevice : 0u);
}
} // namespace L2cap
