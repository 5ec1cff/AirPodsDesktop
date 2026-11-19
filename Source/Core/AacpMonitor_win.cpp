// SPDX-License-Identifier: GPL-3.0-or-later
#include "AacpMonitor.h"
#include "../L2cap/Ipc.h"
#include "OS/Windows.h"
#include "../Logger.h"
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stop_token>
#include <thread>
#include <utility>

namespace Core::Aacp {
using namespace std::chrono_literals;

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
        std::string lastError;
        while (!token.stop_requested()) {
            const auto selected = Current();
            if (!selected.address) {
                Wait(token, selected, 24h);
                continue;
            }
            const auto cancelled = [&] { return token.stop_requested() || Current() != selected; };
            try {
                auto pipe = L2cap::Connect(cancelled);
                L2cap::Packet request;
                request.kind = L2cap::Kind::Subscribe;
                request.address = selected.address;
                request.revision = selected.revision;
                L2cap::WritePacket(pipe.Get(), request, cancelled);
                uint64_t instance{};
                bool first = true;
                while (!cancelled()) {
                    L2cap::Packet report;
                    L2cap::ReadPacket(pipe.Get(), report, cancelled, first ? 5s : 24h);
                    if (!L2cap::ValidSnapshot(report, selected.address, selected.revision) ||
                        (instance && instance != report.instance) ||
                        (first && report.status != L2cap::Status::Unavailable))
                        throw std::runtime_error("invalid or rejected L2CAP service snapshot");
                    instance = report.instance;
                    first = false;
                    if (!cancelled())
                        callback(
                            {selected.address, selected.revision,
                             report.count == L2cap::Unknown
                                 ? std::nullopt
                                 : std::optional<unsigned>{report.count}});
                }
            }
            catch (const std::exception &error) {
                if (!cancelled()) {
                    callback({selected.address, selected.revision, std::nullopt});
                    const std::string message = error.what();
                    if (message != lastError) {
                        lastError = message;
                        LOG(Warn, "AACP service unavailable: {}", lastError);
                    }
                }
            }
            if (!cancelled())
                Wait(token, selected, 2s);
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
    }
    _impl->wake.notify_all();
    if (_impl->thread.joinable())
        _impl->thread.join();
}
} // namespace Core::Aacp
