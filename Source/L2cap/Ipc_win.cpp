// SPDX-License-Identifier: GPL-3.0-or-later
#include "Ipc.h"
#include <format>
#include <thread>

namespace L2cap {
Error::Error(const char *stage, DWORD code)
    : std::runtime_error(std::format("{} (code={})", stage, code)), _code(code)
{
}

void Complete(
    HANDLE pipe, OVERLAPPED &operation, BOOL immediate, DWORD initialError, DWORD expected,
    const Cancelled &cancelled, std::chrono::milliseconds timeout)
{
    if (!immediate && initialError != ERROR_IO_PENDING)
        throw Error("pipe I/O", initialError);
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    if (!immediate) {
        while (WaitForSingleObject(operation.hEvent, 50) == WAIT_TIMEOUT) {
            if (cancelled() || std::chrono::steady_clock::now() >= deadline) {
                CancelIoEx(pipe, &operation);
                DWORD ignored{};
                GetOverlappedResult(pipe, &operation, &ignored, TRUE);
                throw Error("pipe I/O cancelled", ERROR_OPERATION_ABORTED);
            }
        }
    }
    DWORD transferred{};
    if (!GetOverlappedResult(pipe, &operation, &transferred, TRUE))
        throw Error("pipe completion", GetLastError());
    if (cancelled())
        throw Error("pipe I/O cancelled", ERROR_OPERATION_ABORTED);
    if (transferred != expected)
        throw Error("pipe message length", ERROR_INVALID_DATA);
}

void ReadPacket(
    HANDLE pipe, Packet &packet, const Cancelled &cancelled, std::chrono::milliseconds timeout)
{
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event)
        throw Error("create pipe event", GetLastError());
    OVERLAPPED operation{};
    operation.hEvent = event.Get();
    const auto result = ReadFile(pipe, &packet, sizeof(packet), nullptr, &operation);
    const auto error = result ? ERROR_SUCCESS : GetLastError();
    Complete(pipe, operation, result, error, sizeof(packet), cancelled, timeout);
}
void WritePacket(HANDLE pipe, const Packet &packet, const Cancelled &cancelled)
{
    Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!event)
        throw Error("create pipe event", GetLastError());
    OVERLAPPED operation{};
    operation.hEvent = event.Get();
    const auto result = WriteFile(pipe, &packet, sizeof(packet), nullptr, &operation);
    const auto error = result ? ERROR_SUCCESS : GetLastError();
    Complete(pipe, operation, result, error, sizeof(packet), cancelled, std::chrono::seconds(2));
}

Handle Connect(const Cancelled &cancelled)
{
    if (cancelled())
        throw Error("pipe connection cancelled", ERROR_OPERATION_ABORTED);
    // Exclude FILE_CREATE_PIPE_INSTANCE, which GENERIC_WRITE would also request.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    HANDLE raw = INVALID_HANDLE_VALUE;
    do {
        raw = CreateFileW(
            PipeName, 0x00120183, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        const auto error = raw != INVALID_HANDLE_VALUE ? ERROR_SUCCESS : GetLastError();
        if (raw != INVALID_HANDLE_VALUE ||
            (error != ERROR_PIPE_BUSY && error != ERROR_FILE_NOT_FOUND))
            break;
        if (cancelled())
            throw Error("pipe connection cancelled", ERROR_OPERATION_ABORTED);
        if (std::chrono::steady_clock::now() >= deadline)
            throw Error("L2CAP pipe unavailable", error);
        if (error == ERROR_PIPE_BUSY)
            WaitNamedPipeW(PipeName, 50);
        else
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    } while (true);
    Handle pipe(raw);
    if (!pipe)
        throw Error("connect L2CAP service", GetLastError());
    DWORD process{};
    if (!GetNamedPipeServerProcessId(pipe.Get(), &process))
        throw Error("identify L2CAP service", GetLastError());
    ServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm)
        throw Error("open service manager", GetLastError());
    const auto service = OpenServiceW(scm.Get(), ServiceName, SERVICE_QUERY_STATUS);
    if (!service)
        throw Error("query L2CAP service", GetLastError());
    SERVICE_STATUS_PROCESS status{};
    DWORD needed{};
    const auto ok = QueryServiceStatusEx(
        service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE *>(&status), sizeof(status),
        &needed);
    CloseServiceHandle(service);
    if (!ok || !process || process != status.dwProcessId ||
        status.dwCurrentState != SERVICE_RUNNING)
        throw Error("untrusted L2CAP pipe server", ERROR_ACCESS_DENIED);
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(pipe.Get(), &mode, nullptr, nullptr))
        throw Error("set pipe message mode", GetLastError());
    return pipe;
}
} // namespace L2cap
