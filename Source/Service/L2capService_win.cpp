// SPDX-License-Identifier: GPL-3.0-or-later
#include "../L2cap/Ipc.h"
#include "../L2cap/Transport.h"
#include "../Core/L2capServiceIdentity.h"
#include <sddl.h>
#include <wtsapi32.h>
#include <bcrypt.h>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace L2cap;
using namespace std::chrono_literals;
std::atomic_bool stopping{};
SERVICE_STATUS_HANDLE statusHandle{};
SERVICE_STATUS serviceStatus{};
std::mutex statusMutex;

void ReportStatus(DWORD state, DWORD error = NO_ERROR)
{
    std::lock_guard lock(statusMutex);
    serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    serviceStatus.dwCurrentState = state;
    serviceStatus.dwControlsAccepted =
        state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    serviceStatus.dwWin32ExitCode = error;
    serviceStatus.dwServiceSpecificExitCode = error == ERROR_SERVICE_SPECIFIC_ERROR ? 1 : 0;
    serviceStatus.dwCheckPoint = state == SERVICE_STOP_PENDING ? 1 : 0;
    serviceStatus.dwWaitHint = state == SERVICE_STOP_PENDING ? 20000 : 0;
    SetServiceStatus(statusHandle, &serviceStatus);
}
DWORD WINAPI Control(DWORD control, DWORD, void *, void *)
{
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        stopping = true;
        ReportStatus(SERVICE_STOP_PENDING);
    }
    return NO_ERROR;
}

bool Authorized(HANDLE pipe, DWORD &session)
{
    if (!GetNamedPipeClientSessionId(pipe, &session) || session == 0 ||
        session != WTSGetActiveConsoleSessionId())
        return false;
    if (!ImpersonateNamedPipeClient(pipe))
        return false;
    // Never call Bluetooth/driver APIs while impersonating the client.
    HANDLE rawToken{};
    const auto opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &rawToken);
    const auto reverted = RevertToSelf();
    // Continuing under a client's token after a failed revert is unsafe.
    if (!reverted)
        std::terminate();
    if (!opened)
        return false;
    Handle token(rawToken);
    DWORD tokenSession{}, needed{};
    if (!GetTokenInformation(
            token.Get(), TokenSessionId, &tokenSession, sizeof(tokenSession), &needed) ||
        tokenSession != session)
        return false;
    GetTokenInformation(token.Get(), TokenGroups, nullptr, 0, &needed);
    if (!needed || needed > 65536)
        return false;
    std::vector<BYTE> storage(needed);
    if (!GetTokenInformation(token.Get(), TokenGroups, storage.data(), needed, &needed))
        return false;
    const auto groups = reinterpret_cast<const TOKEN_GROUPS *>(storage.data());
    for (DWORD i = 0; i < groups->GroupCount; ++i)
        if ((groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
            return true;
    return false;
}

struct Security {
    PSECURITY_DESCRIPTOR descriptor{};
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, FALSE};
    Security()
    {
        // Interactive clients can exchange data, but cannot create a server pipe instance.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;GA;;;SY)(A;;GA;;;" APD_L2CAP_SERVICE_SID L")(A;;0x00120183;;;IU)",
                SDDL_REVISION_1, &descriptor, nullptr))
            throw Error("pipe security descriptor", GetLastError());
        attributes.lpSecurityDescriptor = descriptor;
    }
    ~Security()
    {
        if (descriptor)
            LocalFree(descriptor);
    }
};

Packet Response(const Packet &request, uint64_t instance)
{
    Packet response;
    response.kind = Kind::Snapshot;
    response.instance = instance;
    response.revision = request.revision;
    response.address = request.address;
    return response;
}

void Serve(HANDLE pipe, uint64_t instance)
{
    const auto cancelled = [] { return stopping.load(); };
    Packet request;
    ReadPacket(pipe, request, cancelled, 2s);
    auto response = Response(request, instance);
    DWORD session{};
    if (!Authorized(pipe, session)) {
        response.kind = Kind::Rejected;
        response.status = Status::Denied;
        WritePacket(pipe, response, cancelled);
        return;
    }
    if (!ValidRequest(request)) {
        response.kind = Kind::Rejected;
        response.status = request.version == 1 ? Status::Invalid : Status::Incompatible;
        WritePacket(pipe, response, cancelled);
        return;
    }
    if (request.kind == Kind::Query) {
        response.kind = Kind::Probe;
        response.detail = ProbeBluetooth();
        if (ProbeDriver() == ERROR_SUCCESS)
            response.detail |= DriverAccessible;
        WritePacket(pipe, response, cancelled);
        return;
    }
    if (!IsPaired(request.address)) {
        response.kind = Kind::Rejected;
        response.status = Status::Denied;
        WritePacket(pipe, response, cancelled);
        return;
    }
    // The first unknown snapshot resets the GUI's baseline even if the service restarted.
    WritePacket(pipe, response, cancelled);
    std::mutex mutex;
    std::condition_variable wake;
    std::deque<std::optional<unsigned>> events;
    bool overflow{};
    // Declared last, so cancellation/join finishes before callback storage is destroyed.
    WearingSource source(request.address, [&](std::optional<unsigned> count) {
        std::lock_guard lock(mutex);
        if (events.size() >= 64)
            overflow = true;
        else
            events.push_back(count);
        wake.notify_all();
    });
    while (!stopping && WTSGetActiveConsoleSessionId() == session) {
        std::optional<unsigned> count;
        bool pending{};
        {
            std::unique_lock lock(mutex);
            wake.wait_for(lock, 50ms, [&] { return !events.empty() || overflow; });
            if (overflow)
                return; // Disconnect rather than silently dropping count transitions.
            if (!events.empty()) {
                count = events.front();
                events.pop_front();
                pending = true;
            }
        }
        DWORD available{};
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr) || available)
            return; // One subscription per authenticated pipe; disconnect releases ownership.
        if (pending) {
            response.count = count.value_or(Unknown);
            response.status = count ? Status::Ready : Status::Unavailable;
            WritePacket(pipe, response, [&] {
                return stopping || WTSGetActiveConsoleSessionId() != session;
            });
        }
    }
}

void RunService()
{
    Security security;
    uint64_t instance{};
    if (BCryptGenRandom(
            nullptr, reinterpret_cast<BYTE *>(&instance), sizeof(instance),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
        !instance)
        throw Error("service instance identity", ERROR_GEN_FAILURE);
    while (!stopping) {
        Handle pipe(CreateNamedPipeW(
            PipeName, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1,
            4096, 4096, 0, &security.attributes));
        if (!pipe)
            throw Error("create service pipe", GetLastError());
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event)
            throw Error("create connect event", GetLastError());
        OVERLAPPED operation{};
        operation.hEvent = event.Get();
        const auto connected = ConnectNamedPipe(pipe.Get(), &operation);
        const auto error = connected ? ERROR_SUCCESS : GetLastError();
        try {
            if (error != ERROR_PIPE_CONNECTED)
                Complete(
                    pipe.Get(), operation, connected, error, 0, [] { return stopping.load(); },
                    24h);
            if (!stopping)
                Serve(pipe.Get(), instance);
        }
        catch (const std::exception
                   &) { /* Broken, cancelled or malformed clients release the lease. */
        }
        DisconnectNamedPipe(pipe.Get());
    }
}
void WINAPI ServiceMain(DWORD, wchar_t **)
{
    statusHandle = RegisterServiceCtrlHandlerExW(ServiceName, Control, nullptr);
    if (!statusHandle)
        return;
    ReportStatus(SERVICE_RUNNING);
    try {
        RunService();
        ReportStatus(SERVICE_STOPPED);
    }
    catch (...) {
        ReportStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
    }
}

void ConfigureService()
{
    std::vector<wchar_t> path(32768);
    const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!length || length == path.size())
        throw Error("service executable path", GetLastError());
    const auto command = std::wstring(L"\"") + path.data() + L"\"";
    ServiceHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE));
    if (!scm)
        throw Error("open SCM for installation", GetLastError());
    ServiceHandle service(CreateServiceW(
        scm.Get(), ServiceName, L"AirPodsDesktop L2CAP", SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.c_str(),
        nullptr, nullptr, nullptr, L"NT AUTHORITY\\LocalService", nullptr));
    if (!service)
        throw Error("create L2CAP service", GetLastError());
    SERVICE_SID_INFO sid{SERVICE_SID_TYPE_UNRESTRICTED};
    SERVICE_DELAYED_AUTO_START_INFO delayed{TRUE};
    wchar_t privileges[] = L"SeChangeNotifyPrivilege\0SeImpersonatePrivilege\0";
    SERVICE_REQUIRED_PRIVILEGES_INFO required{privileges};
    SC_ACTION actions[] = {
        {SC_ACTION_RESTART, 2000}, {SC_ACTION_RESTART, 10000}, {SC_ACTION_NONE, 0}};
    SERVICE_FAILURE_ACTIONSW failure{86400, nullptr, nullptr, 3, actions};
    SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
    SERVICE_DESCRIPTIONW description{const_cast<wchar_t *>(
        L"Provides local, paired-device AirPods wearing counts to the active desktop session.")};
    const auto change = [&](DWORD level, void *info) {
        if (!ChangeServiceConfig2W(service.Get(), level, info)) {
            const auto error = GetLastError();
            DeleteService(service.Get());
            throw Error("configure L2CAP service", error);
        }
    };
    change(SERVICE_CONFIG_SERVICE_SID_INFO, &sid);
    change(SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed);
    change(SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &required);
    change(SERVICE_CONFIG_FAILURE_ACTIONS, &failure);
    change(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);
    change(SERVICE_CONFIG_DESCRIPTION, &description);
}

void ProtocolTest()
{
    const auto require = [](bool value) {
        if (!value)
            throw std::runtime_error("service protocol self-test failed");
    };
    Packet p;
    require(ValidRequest(p));
    p.kind = Kind::Subscribe;
    p.address = 1;
    p.revision = 1;
    require(ValidRequest(p));
    p.address = 0x1000000000000ULL;
    require(!ValidRequest(p));
    p.address = 1;
    p.reserved = 1;
    require(!ValidRequest(p));
    p.reserved = 0;
    p.version = 2;
    require(!ValidRequest(p));
    p.version = 1;
    p.revision = 0;
    require(!ValidRequest(p));
    p.revision = 1;
    p.size--;
    require(!ValidRequest(p));
    p.size = sizeof(p);
    p.kind = static_cast<Kind>(99);
    require(!ValidRequest(p));
    auto reply = Response(p, 123);
    require(ValidSnapshot(reply, 1, 1));
    require(!ValidSnapshot(reply, 1, 2) && !ValidSnapshot(reply, 2, 1));
    reply.status = Status::Ready;
    for (uint32_t count = 0; count <= 3; ++count) {
        reply.count = count;
        require(ValidSnapshot(reply, 1, 1) == (count <= 2));
    }
    reply.status = Status::Unavailable;
    require(!ValidSnapshot(reply, 1, 1));
    reply.count = Unknown;
    reply.instance = 0;
    require(!ValidSnapshot(reply, 1, 1));
    std::cout << "Service protocol self-test passed (versions, lengths, kinds, targets, counts, "
                 "revisions)\n";
}

void IpcTest()
{
    const auto never = [] { return false; };
    const auto exchange = [&](Packet request, Kind expected, Status status) {
        auto pipe = Connect(never);
        WritePacket(pipe.Get(), request, never);
        Packet reply;
        ReadPacket(pipe.Get(), reply, never, 3s);
        if (!ValidHeader(reply) || reply.kind != expected || reply.status != status)
            throw std::runtime_error("unexpected IPC validation result");
    };
    Packet request;
    request.version = 99;
    exchange(request, Kind::Rejected, Status::Incompatible);
    request = Packet{};
    request.size--;
    exchange(request, Kind::Rejected, Status::Invalid);
    request = Packet{};
    request.reserved = 1;
    exchange(request, Kind::Rejected, Status::Invalid);
    request = Packet{};
    request.kind = static_cast<Kind>(99);
    exchange(request, Kind::Rejected, Status::Invalid);
    request = Packet{};
    request.kind = Kind::Subscribe;
    request.address = 1;
    exchange(request, Kind::Rejected, Status::Invalid);
    request.revision = 1;
    exchange(request, Kind::Rejected, Status::Denied); // Not paired; no raw transport access.
    request.address = 0x1000000000000ULL;
    exchange(request, Kind::Rejected, Status::Invalid);
    for (const DWORD length : {DWORD{8}, DWORD{128}}) {
        auto pipe = Connect(never);
        std::vector<BYTE> bytes(length);
        Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!event)
            throw Error("test event", GetLastError());
        OVERLAPPED operation{};
        operation.hEvent = event.Get();
        const auto written = WriteFile(pipe.Get(), bytes.data(), length, nullptr, &operation);
        const auto error = written ? ERROR_SUCCESS : GetLastError();
        Complete(pipe.Get(), operation, written, error, length, never, 2s);
        bool rejected{};
        try {
            Packet reply;
            ReadPacket(pipe.Get(), reply, never, 3s);
        }
        catch (const Error &failure) {
            rejected =
                failure.Code() == ERROR_BROKEN_PIPE || failure.Code() == ERROR_PIPE_NOT_CONNECTED;
        }
        if (!rejected)
            throw std::runtime_error("malformed pipe frame was not disconnected");
    }
    {
        auto pipe = Connect(never);
        // A connected client cannot reserve the service indefinitely without sending a request.
        std::this_thread::sleep_for(2500ms);
        bool rejected{};
        try {
            Packet reply;
            ReadPacket(pipe.Get(), reply, never, 1s);
        }
        catch (const Error &failure) {
            rejected =
                failure.Code() == ERROR_BROKEN_PIPE || failure.Code() == ERROR_PIPE_NOT_CONNECTED;
        }
        if (!rejected)
            throw std::runtime_error("idle client request deadline failed");
    }
    exchange(Packet{}, Kind::Probe, Status::Unavailable); // Listener survives malformed clients.
    std::cout << "IPC validation passed (version, size, reserved fields, kind, revision, unpaired "
                 "target, short/long frames)\n";
}

int Diagnostic(int argc, wchar_t **argv)
{
    if (std::wstring_view(argv[1]) == L"--protocol-version") {
        std::cout << ProtocolVersion << "\n";
        return 0;
    }
    if (std::wstring_view(argv[1]) == L"--configure-service") {
        ConfigureService();
        return 0;
    }
    if (std::wstring_view(argv[1]) == L"--self-test") {
        ProtocolTest();
        return 0;
    }
    if (std::wstring_view(argv[1]) == L"--test-ipc") {
        IpcTest();
        return 0;
    }
    if (std::wstring_view(argv[1]) == L"--test-spoof") {
        // Run only with the installed service stopped, from an ordinary console session.
        Handle fake(CreateNamedPipeW(
            PipeName, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096,
            0, nullptr));
        if (!fake)
            throw Error("create fake pipe for identity test", GetLastError());
        try {
            auto pipe = Connect([] { return false; });
        }
        catch (const Error &error) {
            if (error.Code() == ERROR_ACCESS_DENIED) {
                std::cout << "Untrusted pipe server rejected\n";
                return 0;
            }
            throw;
        }
        throw std::runtime_error("fake service was accepted");
    }
    const auto never = [] { return false; };
    auto pipe = Connect(never);
    Packet request;
    const auto command = std::wstring_view(argv[1]);
    if (command == L"--watch") {
        request.kind = Kind::Subscribe;
        request.address = FindPairedAirPods();
        request.revision = 1;
        if (!request.address)
            throw Error("find paired AirPods", ERROR_NOT_FOUND);
    }
    else if (command == L"--bad-version")
        request.version = 99;
    else if (command != L"--probe")
        throw Error("unknown command", ERROR_INVALID_PARAMETER);
    WritePacket(pipe.Get(), request, never);
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::seconds(argc > 2 ? std::stoul(argv[2]) : 15);
    do {
        Packet reply;
        ReadPacket(pipe.Get(), reply, [&] { return std::chrono::steady_clock::now() >= deadline; });
        if (!ValidHeader(reply))
            throw Error("invalid service response", ERROR_INVALID_DATA);
        std::cout << "kind=" << static_cast<unsigned>(reply.kind)
                  << " status=" << static_cast<unsigned>(reply.status)
                  << " count=" << (reply.count == Unknown ? -1 : static_cast<int>(reply.count))
                  << " flags=" << reply.detail << "\n"
                  << std::flush;
        if (command != L"--watch" || reply.kind == Kind::Rejected) {
            if (command == L"--bad-version")
                return reply.kind == Kind::Rejected && reply.status == Status::Incompatible ? 0 : 1;
            return reply.kind == Kind::Rejected ? 1 : 0;
        }
    } while (std::chrono::steady_clock::now() < deadline);
    return 0;
}
} // namespace
int wmain(int argc, wchar_t **argv)
{
    try {
        if (argc > 1)
            return Diagnostic(argc, argv);
        SERVICE_TABLE_ENTRYW table[] = {
            {const_cast<wchar_t *>(L2cap::ServiceName), ServiceMain}, {nullptr, nullptr}};
        if (!StartServiceCtrlDispatcherW(table))
            throw L2cap::Error("SCM dispatcher", GetLastError());
        return 0;
    }
    catch (const L2cap::Error &error) {
        if (error.Code() == ERROR_OPERATION_ABORTED && argc > 1 &&
            std::wstring_view(argv[1]) == L"--watch")
            return 0;
        std::cerr << error.what() << "\n";
        return 1;
    }
    catch (const std::exception &error) {
        std::cerr << error.what() << "\n";
        return 1;
    }
}
