// SPDX-License-Identifier: GPL-3.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winioctl.h>
#include <winternl.h>
#include <setupapi.h>
#include <bluetoothapis.h>
#include <initguid.h>
#include "../Public.h"
#include "AacpFrames.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <thread>

namespace {
std::atomic_bool stopped{false};
BOOL WINAPI ConsoleHandler(DWORD signal)
{
    if (signal != CTRL_C_EVENT && signal != CTRL_BREAK_EVENT)
        return FALSE;
    stopped = true;
    return TRUE;
}

class Handle
{
public:
    explicit Handle(HANDLE value = nullptr) : _value(value) {}
    ~Handle()
    {
        if (_value && _value != INVALID_HANDLE_VALUE)
            CloseHandle(_value);
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    HANDLE Get() const
    {
        return _value;
    }

private:
    HANDLE _value;
};

[[noreturn]] void Fail(const char *stage, DWORD error = GetLastError())
{
    throw std::runtime_error(std::string(stage) + ": Win32=" + std::to_string(error));
}

void PrintPlatform()
{
    SYSTEM_CODEINTEGRITY_INFORMATION information{};
    information.Length = sizeof(information);
    const auto status = NtQuerySystemInformation(
        SystemCodeIntegrityInformation, &information, sizeof(information), nullptr);
    if (status < 0)
        throw std::runtime_error("cannot query active code integrity policy");
    DWORD secureBoot = 0;
    DWORD length = sizeof(secureBoot);
    const auto error = RegGetValueW(
        HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        L"UEFISecureBootEnabled", RRF_RT_REG_DWORD, nullptr, &secureBoot, &length);
    std::cout << "{\"test_signing_active\":" << ((information.CodeIntegrityOptions & 2) ? 1 : 0)
              << ",\"hvci_active\":" << ((information.CodeIntegrityOptions & 0x400) ? 1 : 0)
              << ",\"secure_boot\":";
    if (error == ERROR_SUCCESS)
        std::cout << (secureBoot ? 1 : 0);
    else
        std::cout << "null";
    std::cout << "}\n";
}

std::vector<std::wstring> Interfaces()
{
    const auto devices = SetupDiGetClassDevsW(
        &GUID_APD_L2CAP_INTERFACE, nullptr, nullptr, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    if (devices == INVALID_HANDLE_VALUE)
        Fail("enumerate interfaces");
    std::vector<std::wstring> paths;
    DWORD error = ERROR_SUCCESS;
    for (DWORD index = 0;; ++index) {
        SP_DEVICE_INTERFACE_DATA data{sizeof(data)};
        if (!SetupDiEnumDeviceInterfaces(devices, nullptr, &GUID_APD_L2CAP_INTERFACE, index, &data))
        {
            error = GetLastError();
            break;
        }
        DWORD size = 0;
        SetupDiGetDeviceInterfaceDetailW(devices, &data, nullptr, 0, &size, nullptr);
        if (!size || size > 65536) {
            error = ERROR_INVALID_DATA;
            break;
        }
        std::vector<BYTE> storage(size);
        auto detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W *>(storage.data());
        detail->cbSize = sizeof(*detail);
        if (!SetupDiGetDeviceInterfaceDetailW(devices, &data, detail, size, nullptr, nullptr)) {
            error = GetLastError();
            break;
        }
        paths.emplace_back(detail->DevicePath);
    }
    SetupDiDestroyDeviceInfoList(devices);
    if (error != ERROR_SUCCESS && error != ERROR_NO_MORE_ITEMS)
        Fail("read interface", error);
    return paths;
}

void SetLocalService(bool enable)
{
    HANDLE tokenValue = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tokenValue))
        Fail("open process token");
    Handle token(tokenValue);
    TOKEN_PRIVILEGES privileges{};
    privileges.PrivilegeCount = 1;
    if (!LookupPrivilegeValueW(nullptr, SE_LOAD_DRIVER_NAME, &privileges.Privileges[0].Luid))
        Fail("lookup load-driver privilege");
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(ERROR_SUCCESS);
    if (!AdjustTokenPrivileges(token.Get(), FALSE, &privileges, 0, nullptr, nullptr))
        Fail("enable load-driver privilege");
    if (GetLastError() != ERROR_SUCCESS)
        Fail("load-driver privilege (run elevated)");
    BLUETOOTH_LOCAL_SERVICE_INFO info{};
    info.Enabled = enable ? TRUE : FALSE;
    wcscpy_s(info.szName, L"AirPodsDesktop L2CAP transport prototype");
    const auto error = BluetoothSetLocalServiceInfo(nullptr, &GUID_APD_L2CAP_SERVICE, 0, &info);
    if (error != ERROR_SUCCESS)
        Fail("set local service", error);
    std::cout << "local_service=" << (enable ? "enabled" : "disabled") << '\n';
}

struct Device {
    BTH_ADDR address;
    bool connected;
};
std::vector<Device> PairedAirPods()
{
    // The local service and this prototype both use the first available radio.
    BLUETOOTH_FIND_RADIO_PARAMS radioParameters{sizeof(radioParameters)};
    HANDLE radioValue = nullptr;
    const auto radios = BluetoothFindFirstRadio(&radioParameters, &radioValue);
    if (!radios)
        Fail("find Bluetooth radio");
    BluetoothFindRadioClose(radios);
    Handle radio(radioValue);
    BLUETOOTH_DEVICE_SEARCH_PARAMS search{};
    search.dwSize = sizeof(search);
    search.fReturnAuthenticated = TRUE;
    search.hRadio = radio.Get();
    BLUETOOTH_DEVICE_INFO info{sizeof(info)};
    auto find = BluetoothFindFirstDevice(&search, &info);
    std::vector<Device> devices;
    if (!find) {
        if (GetLastError() == ERROR_NO_MORE_ITEMS)
            return devices;
        Fail("enumerate paired devices");
    }
    DWORD error = ERROR_SUCCESS;
    do {
        std::wstring name(info.szName);
        std::transform(name.begin(), name.end(), name.begin(), [](wchar_t value) {
            return static_cast<wchar_t>(std::towlower(value));
        });
        if (info.fAuthenticated && name.find(L"airpods") != std::wstring::npos)
            devices.push_back({info.Address.ullLong, info.fConnected != FALSE});
        info = {};
        info.dwSize = sizeof(info);
        if (!BluetoothFindNextDevice(find, &info)) {
            error = GetLastError();
            break;
        }
    } while (true);
    BluetoothFindDeviceClose(find);
    if (error != ERROR_NO_MORE_ITEMS)
        Fail("enumerate paired devices", error);
    return devices;
}

void PrintResult(const char *stage, const APD_RESULT &result)
{
    std::cout << "stage=" << stage << " ntstatus=0x" << std::hex << std::setw(8)
              << std::setfill('0') << static_cast<ULONG>(result.TransportStatus) << " bth_status=0x"
              << result.BluetoothStatus << std::dec << " state=" << result.State
              << " in_mtu=" << result.InMtu << " out_mtu=" << result.OutMtu
              << " bytes=" << result.Transferred << '\n';
}

class Session
{
public:
    Session() : _device(Open()) {}
    ~Session()
    {
        APD_HEADER input{sizeof(input), APD_L2CAP_VERSION};
        APD_RESULT result{};
        DWORD returned = 0;
        DeviceIoControl(
            _device.Get(), IOCTL_APD_L2CAP_CLOSE, &input, sizeof(input), &result, sizeof(result),
            &returned, nullptr);
    }
    template <typename Input, typename Output>
    void Call(DWORD code, const Input &input, Output &output, DWORD inputSize = sizeof(Input))
    {
        DWORD returned = 0;
        if (!DeviceIoControl(
                _device.Get(), code, const_cast<Input *>(&input), inputSize, &output,
                sizeof(output), &returned, nullptr))
            Fail("driver IOCTL");
        if (returned != sizeof(output))
            throw std::runtime_error("driver returned an invalid result size");
        const auto &result = *reinterpret_cast<const APD_RESULT *>(&output);
        if (result.Header.Version != APD_L2CAP_VERSION || result.Header.Size != sizeof(output))
            throw std::runtime_error("driver returned an incompatible ABI");
    }
    APD_RESULT Status()
    {
        APD_HEADER input{sizeof(input), APD_L2CAP_VERSION};
        APD_RESULT result{};
        Call(IOCTL_APD_L2CAP_STATUS, input, result);
        return result;
    }
    void Connect(BTH_ADDR address)
    {
        APD_CONNECT_INPUT input{{sizeof(input), APD_L2CAP_VERSION}, address, {0, 0}};
        APD_RESULT result{};
        Call(IOCTL_APD_L2CAP_CONNECT, input, result);
        PrintResult("connect", result);
        if (result.TransportStatus != 0 || result.State != ApdConnected)
            throw std::runtime_error("L2CAP channel open failed (see connect statuses)");
    }
    void Send(std::span<const uint8_t> packet)
    {
        if (packet.empty() || packet.size() > APD_L2CAP_MAX_PACKET)
            throw std::runtime_error("invalid outgoing packet length");
        const auto size = static_cast<DWORD>(offsetof(APD_SEND_INPUT, Data) + packet.size());
        APD_SEND_INPUT input{{size, APD_L2CAP_VERSION}, static_cast<ULONG>(packet.size()), 0, {}};
        std::copy(packet.begin(), packet.end(), input.Data);
        APD_RESULT result{};
        Call(IOCTL_APD_L2CAP_SEND, input, result, size);
        PrintResult("send", result);
        if (result.TransportStatus != 0 || result.Transferred != packet.size())
            throw std::runtime_error("AACP packet write failed");
    }
    APD_RECEIVE_RESULT Receive()
    {
        APD_HEADER input{sizeof(input), APD_L2CAP_VERSION};
        APD_RECEIVE_RESULT result{};
        Call(IOCTL_APD_L2CAP_RECEIVE, input, result);
        if (result.Result.Transferred > sizeof(result.Data))
            throw std::runtime_error("driver returned an invalid packet length");
        return result;
    }

    void ExpectRejected(
        DWORD code, std::span<const uint8_t> input, DWORD outputSize = sizeof(APD_RESULT))
    {
        std::array<uint8_t, sizeof(APD_RECEIVE_RESULT)> output{};
        DWORD returned = 0;
        const auto accepted = DeviceIoControl(
            _device.Get(), code, const_cast<uint8_t *>(input.data()),
            static_cast<DWORD>(input.size()), output.data(), outputSize, &returned, nullptr);
        if (accepted || returned != 0)
            throw std::runtime_error("driver accepted malformed IOCTL input");
    }

    void CheckExclusive()
    {
        const auto paths = Interfaces();
        if (paths.size() != 1)
            throw std::runtime_error("driver interface changed during exclusive-open test");
        Handle second(CreateFileW(
            paths[0].c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (second.Get() != INVALID_HANDLE_VALUE)
            throw std::runtime_error("driver allowed a second exclusive handle");
    }

    static HANDLE Open(DWORD flags = FILE_ATTRIBUTE_NORMAL)
    {
        const auto interfaces = Interfaces();
        if (interfaces.empty())
            throw std::runtime_error(
                "driver interface not found (driver is not installed/started)");
        if (interfaces.size() != 1)
            throw std::runtime_error("prototype requires exactly one local service interface");
        DWORD error = ERROR_SUCCESS;
        for (unsigned attempt = 0; attempt < 40; ++attempt) {
            const auto handle = CreateFileW(
                interfaces[0].c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                flags, nullptr);
            if (handle != INVALID_HANDLE_VALUE)
                return handle;
            error = GetLastError();
            if (error != ERROR_ACCESS_DENIED && error != ERROR_SHARING_VIOLATION)
                break;
            // Process termination can precede the driver's bounded BRB/file cleanup.
            if (attempt + 1 < 40)
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        Fail(
            "open driver interface (administrator required; another session may be closing)",
            error);
    }

private:
    Handle _device;
};

const char *WearName(Aacp::WearState state)
{
    constexpr const char *names[]{"in_ear", "out_of_ear", "in_case", "disconnected"};
    return names[static_cast<unsigned>(state)];
}

void Watch(Session &session, unsigned seconds, unsigned minor)
{
    // Protocol commands follow HyperPods-X / LibrePods. No key requests or settings writes.
    session.Send(Aacp::Handshake(static_cast<uint8_t>(minor)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    session.Send(Aacp::Features);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    session.Send(Aacp::Notifications);
    Aacp::Framer framer;
    unsigned reports = 0;
    const auto start = std::chrono::steady_clock::now();
    const auto deadline = start + std::chrono::seconds(seconds);
    while (!stopped && std::chrono::steady_clock::now() < deadline) {
        auto received = session.Receive();
        const auto status = static_cast<ULONG>(received.Result.TransportStatus);
        // A BRB read timeout is expected when no packet is available.
        if (status == 0x00000102 || status == 0xc00000b5)
            continue;
        if (status != 0) {
            PrintResult("receive", received.Result);
            throw std::runtime_error("L2CAP receive failed");
        }
        if (!received.Result.Transferred)
            continue;
        for (const auto &packet : framer.Feed({received.Data, received.Result.Transferred})) {
            if (const auto wearing = Aacp::DecodeWearing(packet)) {
                ++reports;
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - start)
                                    .count();
                std::cout << "wearing t_ms=" << ms << " primary=" << WearName(wearing->primary)
                          << " secondary=" << WearName(wearing->secondary)
                          << " in_ear_count=" << wearing->Count() << std::endl;
            }
            else if (packet.size() >= 6 && packet[0] == 4)
                std::cout << "aacp opcode=" << unsigned(packet[4]) << " length=" << packet.size()
                          << '\n';
        }
    }
    std::cout << "wearing_reports=" << reports << '\n';
}

void Require(bool condition, const char *test)
{
    if (!condition)
        throw std::runtime_error(std::string("self-test failed: ") + test);
}

void DriverSelfTest()
{
    Session session;
    Require(session.Status().State == ApdClosed, "driver must start disconnected");
    session.CheckExclusive();
    const auto bytes = [](const auto &value) {
        return std::span(reinterpret_cast<const uint8_t *>(&value), sizeof(value));
    };
    APD_HEADER header{sizeof(header), APD_L2CAP_VERSION};
    session.ExpectRejected(
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8ff, METHOD_BUFFERED, APD_L2CAP_ACCESS), bytes(header));
    for (size_t length = 0; length < sizeof(header); ++length)
        session.ExpectRejected(IOCTL_APD_L2CAP_STATUS, bytes(header).first(length));
    session.ExpectRejected(IOCTL_APD_L2CAP_STATUS, bytes(header), sizeof(APD_RESULT) - 1);
    header.Version = APD_L2CAP_VERSION + 1;
    session.ExpectRejected(IOCTL_APD_L2CAP_STATUS, bytes(header));
    header = {sizeof(header) + 1, APD_L2CAP_VERSION};
    session.ExpectRejected(IOCTL_APD_L2CAP_STATUS, bytes(header));
    std::array<uint8_t, sizeof(APD_SEND_INPUT) + 1> oversized{};
    header = {sizeof(oversized), APD_L2CAP_VERSION};
    std::memcpy(oversized.data(), &header, sizeof(header));
    session.ExpectRejected(IOCTL_APD_L2CAP_STATUS, oversized);

    APD_SEND_INPUT send{{offsetof(APD_SEND_INPUT, Data), APD_L2CAP_VERSION}, 1, 0, {}};
    session.ExpectRejected(IOCTL_APD_L2CAP_SEND, bytes(send).first(send.Header.Size));
    send.Length = APD_L2CAP_MAX_PACKET + 1;
    session.ExpectRejected(IOCTL_APD_L2CAP_SEND, bytes(send).first(send.Header.Size));
    send.Length = 1;
    send.Reserved = 1;
    send.Header.Size = offsetof(APD_SEND_INPUT, Data) + 1;
    session.ExpectRejected(IOCTL_APD_L2CAP_SEND, bytes(send).first(send.Header.Size));

    APD_CONNECT_INPUT connect{{sizeof(connect), APD_L2CAP_VERSION}, 0, {0, 0}};
    APD_RESULT result{};
    session.Call(IOCTL_APD_L2CAP_CONNECT, connect, result);
    Require(result.TransportStatus < 0 && result.State == ApdClosed, "zero address rejected");
    connect.RemoteAddress = 1ull << 48;
    session.Call(IOCTL_APD_L2CAP_CONNECT, connect, result);
    Require(result.TransportStatus < 0 && result.State == ApdClosed, "oversized address rejected");
    connect.RemoteAddress = 1;
    connect.Reserved[0] = 1;
    session.Call(IOCTL_APD_L2CAP_CONNECT, connect, result);
    Require(result.TransportStatus < 0 && result.State == ApdClosed, "reserved input rejected");
    send.Reserved = 0;
    session.Call(IOCTL_APD_L2CAP_SEND, send, result, send.Header.Size);
    Require(result.TransportStatus < 0 && result.Transferred == 0, "write requires connection");
    const auto receive = session.Receive();
    Require(
        receive.Result.TransportStatus < 0 && receive.Result.Transferred == 0 &&
            std::all_of(
                std::begin(receive.Data), std::end(receive.Data),
                [](uint8_t value) { return value == 0; }),
        "disconnected read is empty");
    for (unsigned index = 0; index < 32; ++index) {
        result = session.Status();
        Require(
            result.TransportStatus == 0 && result.State == ApdClosed,
            "driver remains responsive after rejected IOCTLs");
    }
    std::cout << "driver_self_test=passed (validation, exclusive access, disconnected I/O, "
                 "repeated status)\n";
}
// Buffers and OVERLAPPED remain alive until the driver completes, including cancellation.
class AsyncOperation
{
public:
    AsyncOperation(HANDLE device, DWORD code, const void *input, DWORD inputSize, DWORD outputSize)
        : _device(device), _event(CreateEventW(nullptr, TRUE, FALSE, nullptr))
    {
        if (!_event.Get())
            Fail("create overlapped event");
        Require(inputSize <= _input.size(), "async input fits");
        std::memcpy(_input.data(), input, inputSize);
        _overlapped.hEvent = _event.Get();
        if (!DeviceIoControl(
                device, code, _input.data(), inputSize, &_output, outputSize, &_returned,
                &_overlapped))
        {
            _error = GetLastError();
            _pending = _error == ERROR_IO_PENDING;
        }
    }
    ~AsyncOperation()
    {
        if (_pending) {
            CancelIoEx(_device, &_overlapped);
            GetOverlappedResult(_device, &_overlapped, &_returned, TRUE);
        }
    }
    bool Pending() const
    {
        return _pending && WaitForSingleObject(_event.Get(), 0) == WAIT_TIMEOUT;
    }
    void Cancel()
    {
        if (!CancelIoEx(_device, &_overlapped) && GetLastError() != ERROR_NOT_FOUND)
            Fail("cancel overlapped operation");
    }
    DWORD Finish()
    {
        if (_pending) {
            Require(
                WaitForSingleObject(_event.Get(), 5000) == WAIT_OBJECT_0,
                "canceled operation completes within five seconds");
            _error = GetOverlappedResult(_device, &_overlapped, &_returned, FALSE) ? ERROR_SUCCESS
                                                                                   : GetLastError();
            _pending = false;
        }
        if (_error == ERROR_SUCCESS)
            Require(_returned == _output.Result.Header.Size, "async result length");
        else if (_error == ERROR_OPERATION_ABORTED)
            Require(_returned == 0, "canceled request exposes no output");
        return _error;
    }
    const APD_RESULT &Result() const
    {
        return _output.Result;
    }

private:
    HANDLE _device;
    Handle _event;
    OVERLAPPED _overlapped{};
    std::array<uint8_t, sizeof(APD_CONNECT_INPUT)> _input{};
    APD_RECEIVE_RESULT _output{};
    DWORD _returned{};
    DWORD _error{};
    bool _pending{};
};

void CancellationTest(BTH_ADDR address)
{
    Handle device(Session::Open(FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED));
    APD_HEADER header{sizeof(header), APD_L2CAP_VERSION};
    APD_CONNECT_INPUT connect{{sizeof(connect), APD_L2CAP_VERSION}, address, {0, 0}};
    const auto close = [&] {
        AsyncOperation operation(
            device.Get(), IOCTL_APD_L2CAP_CLOSE, &header, sizeof(header), sizeof(APD_RESULT));
        Require(
            operation.Finish() == ERROR_SUCCESS && operation.Result().TransportStatus == 0 &&
                operation.Result().State == ApdClosed,
            "close is confirmed");
    };
    const auto open = [&] {
        AsyncOperation operation(
            device.Get(), IOCTL_APD_L2CAP_CONNECT, &connect, sizeof(connect), sizeof(APD_RESULT));
        Require(
            operation.Finish() == ERROR_SUCCESS && operation.Result().TransportStatus == 0 &&
                operation.Result().State == ApdConnected,
            "native connection opens");
    };
    const auto status = [&] {
        AsyncOperation operation(
            device.Get(), IOCTL_APD_L2CAP_STATUS, &header, sizeof(header), sizeof(APD_RESULT));
        Require(
            operation.Finish() == ERROR_SUCCESS && operation.Result().TransportStatus == 0,
            "driver remains responsive after cancellation");
        return operation.Result().State;
    };
    unsigned canceledOpens = 0;
    for (unsigned iteration = 0; iteration != 4; ++iteration) {
        AsyncOperation operation(
            device.Get(), IOCTL_APD_L2CAP_CONNECT, &connect, sizeof(connect), sizeof(APD_RESULT));
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        operation.Cancel();
        const auto error = operation.Finish();
        Require(
            error == ERROR_SUCCESS || error == ERROR_OPERATION_ABORTED,
            "connect cancellation result");
        if (error == ERROR_OPERATION_ABORTED) {
            ++canceledOpens;
            Require(status() == ApdClosed, "canceled open leaves no channel");
        }
        close();
    }
    open();
    unsigned canceledReads = 0;
    unsigned pendingReads = 0;
    long long longestCancelMs = 0;
    for (unsigned iteration = 0; iteration != 32; ++iteration) {
        const auto submitted = std::chrono::steady_clock::now();
        AsyncOperation read(
            device.Get(), IOCTL_APD_L2CAP_RECEIVE, &header, sizeof(header),
            sizeof(APD_RECEIVE_RESULT));
        if (read.Pending())
            ++pendingReads;
        const auto dispatchMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - submitted).count();
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        const auto start = std::chrono::steady_clock::now();
        read.Cancel();
        const auto error = read.Finish();
        if (iteration < 3) {
            std::cout << "cancel_probe dispatch_ms=" << dispatchMs << " win32=" << error << '\n';
            if (error == ERROR_SUCCESS)
                PrintResult("cancel_probe", read.Result());
        }
        Require(
            error == ERROR_SUCCESS || error == ERROR_OPERATION_ABORTED, "read cancellation result");
        if (error == ERROR_OPERATION_ABORTED) {
            ++canceledReads;
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - start)
                                     .count();
            longestCancelMs = (std::max)(longestCancelMs, elapsed);
        }
        Require(status() == ApdConnected, "canceling a read preserves the connection");
    }
    std::cout << "cancel_probe pending_reads=" << pendingReads << " canceled_reads=" << canceledReads
              << " canceled_opens=" << canceledOpens << '\n';
    Require(canceledReads > 0, "at least one pending read was canceled");
    {
        AsyncOperation read(
            device.Get(), IOCTL_APD_L2CAP_RECEIVE, &header, sizeof(header),
            sizeof(APD_RECEIVE_RESULT));
        APD_HEADER invalid{sizeof(invalid), APD_L2CAP_VERSION + 1};
        AsyncOperation closing(
            device.Get(), IOCTL_APD_L2CAP_CLOSE, &invalid, sizeof(invalid), sizeof(APD_RESULT));
        Require(closing.Finish() != ERROR_SUCCESS, "invalid close is rejected");
        Require(read.Finish() == ERROR_SUCCESS, "invalid close does not cancel another request");
        Require(status() == ApdConnected, "invalid close preserves the channel");
    }
    {
        AsyncOperation read(
            device.Get(), IOCTL_APD_L2CAP_RECEIVE, &header, sizeof(header),
            sizeof(APD_RECEIVE_RESULT));
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        Require(read.Pending(), "pending read for close barrier test");
        AsyncOperation queuedOpen(
            device.Get(), IOCTL_APD_L2CAP_CONNECT, &connect, sizeof(connect), sizeof(APD_RESULT));
        AsyncOperation closing(
            device.Get(), IOCTL_APD_L2CAP_CLOSE, &header, sizeof(header), sizeof(APD_RESULT));
        Require(read.Finish() == ERROR_OPERATION_ABORTED, "close interrupts a pending read");
        Require(
            queuedOpen.Finish() == ERROR_OPERATION_ABORTED, "close rejects an earlier queued open");
        Require(
            closing.Finish() == ERROR_SUCCESS && closing.Result().TransportStatus == 0,
            "close completes after canceling older requests");
        Require(status() == ApdClosed, "no late reconnect after close");
    }
    open();
    {
        AsyncOperation read(
            device.Get(), IOCTL_APD_L2CAP_RECEIVE, &header, sizeof(header),
            sizeof(APD_RECEIVE_RESULT));
        AsyncOperation closing(
            device.Get(), IOCTL_APD_L2CAP_CLOSE, &header, sizeof(header), sizeof(APD_RESULT));
        closing.Cancel();
        const auto error = closing.Finish();
        Require(
            error == ERROR_SUCCESS || error == ERROR_OPERATION_ABORTED,
            "close cancellation result");
        const auto readError = read.Finish();
        Require(
            readError == ERROR_SUCCESS || readError == ERROR_OPERATION_ABORTED,
            "read during canceled close");
        status(); // A canceled queued CLOSE must release its admission barrier.
    }
    close();
    close();
    open();
    close();
    std::cout << "cancellation_test=passed canceled_opens=" << canceledOpens
              << " canceled_reads=" << canceledReads
              << " longest_read_cancel_ms=" << longestCancelMs
              << " (close barrier, queued cancellation, idempotent close, reconnect)\n";
}

void SelfTest()
{
    for (uint8_t primary = 0; primary < 4; ++primary) {
        for (uint8_t secondary = 0; secondary < 4; ++secondary) {
            const std::array<uint8_t, 8> frame{4, 0, 4, 0, 6, 0, primary, secondary};
            const auto parsed = Aacp::DecodeWearing(frame);
            Require(
                parsed && parsed->Count() == unsigned(primary == 0) + unsigned(secondary == 0),
                "all 16 wearing pairs");
            for (size_t split = 1; split < frame.size(); ++split) {
                Aacp::Framer framer;
                Require(framer.Feed(std::span(frame).first(split)).empty(), "fragment withheld");
                const auto frames = framer.Feed(std::span(frame).subspan(split));
                Require(
                    frames.size() == 1 && Aacp::DecodeWearing(frames[0]).has_value(),
                    "fragment restored");
            }
        }
    }
    const Aacp::Bytes in{4, 0, 4, 0, 6, 0, 0, 0};
    const Aacp::Bytes out{4, 0, 4, 0, 6, 0, 1, 1};
    Aacp::Bytes joined = in;
    joined.insert(joined.end(), out.begin(), out.end());
    Aacp::Framer framer;
    auto frames = framer.Feed(joined);
    Require(
        frames.size() == 2 && Aacp::DecodeWearing(frames[0])->Count() == 2 &&
            Aacp::DecodeWearing(frames[1])->Count() == 0,
        "coalesced reports");
    auto invalid = in;
    invalid[6] = 4;
    Require(!Aacp::DecodeWearing(invalid), "invalid state rejected");
    Require(!Aacp::DecodeWearing(std::span(in).first(7)), "truncated report rejected");
    invalid = in;
    invalid[5] = 1;
    Require(!Aacp::DecodeWearing(invalid), "opcode high byte rejected");
    Aacp::Bytes opaque{4, 0, 4, 0, 0x1d, 0};
    opaque.insert(opaque.end(), in.begin(), in.end());
    frames = framer.Feed(opaque);
    Require(frames.size() == 1 && !Aacp::DecodeWearing(frames[0]), "opaque payload not scanned");
    Aacp::Bytes handshake(16, 0);
    handshake[2] = 4;
    handshake.insert(handshake.end(), in.begin(), in.end());
    frames = framer.Feed(handshake);
    Require(frames.size() == 2 && Aacp::DecodeWearing(frames[1]).has_value(), "handshake boundary");
    Aacp::Bytes oversized(65537, 0);
    Require(framer.Feed(oversized).empty(), "bounded stream");
    Require(framer.Feed(in).size() == 1, "recovers after overflow");
    std::cout
        << "self_test=passed (ABI, wearing pairs, fragmentation, boundaries, invalid input)\n";
}

unsigned Number(const wchar_t *value, unsigned maximum)
{
    const std::wstring text(value);
    if (text.empty() || text.find_first_not_of(L"0123456789") != std::wstring::npos)
        throw std::runtime_error("invalid numeric argument");
    size_t consumed = 0;
    const auto number = std::stoul(text, &consumed);
    if (consumed != text.size() || number > maximum)
        throw std::runtime_error("numeric argument outside allowed range");
    return static_cast<unsigned>(number);
}
} // namespace

int wmain(int argc, wchar_t **argv)
{
    try {
        std::cout << std::unitbuf;
        SetConsoleCtrlHandler(ConsoleHandler, TRUE);
        const std::wstring command = argc > 1 ? argv[1] : L"";
        if (command == L"--self-test" && argc == 2) {
            SelfTest();
            return 0;
        }
        if (command == L"--test-driver" && argc == 2) {
            DriverSelfTest();
            return 0;
        }
        if (command == L"--platform" && argc == 2) {
            PrintPlatform();
            return 0;
        }
        if (command == L"--interfaces" && argc == 2) {
            std::cout << "driver_interfaces=" << Interfaces().size() << '\n';
            return 0;
        }
        if ((command == L"--register-local-service" || command == L"--unregister-local-service") &&
            argc == 2)
        {
            SetLocalService(command == L"--register-local-service");
            return 0;
        }
        if (command == L"--list" && argc == 2) {
            const auto devices = PairedAirPods();
            for (size_t i = 0; i < devices.size(); ++i)
                std::cout << "airpods_index=" << i << " connected=" << devices[i].connected << '\n';
            std::cout << "paired_airpods=" << devices.size() << '\n';
            return 0;
        }
        if (command == L"--status" && argc == 2) {
            Session session;
            PrintResult("status", session.Status());
            return 0;
        }
        if (command == L"--test-cancel" && argc <= 3) {
            const auto index = argc > 2 ? Number(argv[2], 255) : 0;
            const auto devices = PairedAirPods();
            if (index >= devices.size())
                throw std::runtime_error("no paired AirPods at selected index");
            CancellationTest(devices[index].address);
            return 0;
        }
        if ((command == L"--connect" || command == L"--watch-wearing") && argc <= 5) {
            const auto index = argc > 2 ? Number(argv[2], 255) : 0;
            const auto seconds = argc > 3 ? Number(argv[3], 300) : 30;
            const auto minor = argc > 4 ? Number(argv[4], 3) : 3;
            if (!seconds || minor < 2)
                throw std::runtime_error("duration must be 1..300 s; AACP minor must be 2 or 3");
            const auto devices = PairedAirPods();
            if (index >= devices.size())
                throw std::runtime_error("no paired AirPods at selected index (see --list)");
            Session session;
            PrintResult("status", session.Status());
            session.Connect(devices[index].address);
            if (command == L"--watch-wearing")
                Watch(session, seconds, minor);
            return 0;
        }
        std::cout << "Usage: AirPodsL2capClient --self-test | --test-driver | --interfaces | "
                     "--platform | --list | "
                     "--status |\n"
                     "  --connect [index] | --test-cancel [index] | --watch-wearing [index "
                     "[seconds [minor-version]]] |\n"
                     "  --register-local-service | --unregister-local-service\n";
        return 1;
    }
    catch (const std::exception &error) {
        std::cerr << "ERROR: " << error.what() << '\n';
        return 2;
    }
}
