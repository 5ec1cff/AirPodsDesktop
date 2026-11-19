# AirPods L2CAP development transport

This directory contains a KMDF Bluetooth profile driver, a native Windows service and a
standalone diagnostic client. The driver opens classic Bluetooth L2CAP PSM `0x1001`; the
service negotiates AACP and decodes wearing reports without Qt. The ordinary desktop
application subscribes to wearing counts over a local named pipe. The code is GPL-3.0-or-later.

The application displays an aggregate in-ear count. With automatic ear detection enabled,
a positive count changing to zero pauses media; zero changing to one or two resumes media
that the application paused. The first report and reports after a connection reset establish
a baseline without controlling playback. Unknown counts never trigger media actions.
Primary and secondary AACP slots do not identify fixed physical left and right earbuds.
BLE advertisements continue to supply battery and lid information.

## Requirements and runtime limitations

- Windows x64 with a compatible Bluetooth stack. The INF targets Windows 10 1809 or later
  and uses KMDF 1.27; other adapters and Windows versions need hardware validation.
- Visual Studio 2026 with the C++ tools, WDK integration and x64/x86 Spectre libraries.
- Matching Windows SDK and WDK build 28000. The projects use MSVC v145 and C++20.
- CMake and Qt are required for AirPodsDesktop, but not for this standalone driver/client.

The driver interface allows only SYSTEM, administrators and the dedicated
`NT SERVICE\AirPodsDesktopL2cap` SID, and permits one open handle at a time. Both the INF's
device security and the FDO security specify this ACL. Run the application normally; it
never opens the driver directly. Stop the GUI and service before elevated driver diagnostics.
An unavailable source is displayed as an unknown count; ear detection does not fall back to BLE.
The prototype requires exactly one driver interface and uses the first local Bluetooth radio.
The diagnostic client's paired-device filter matches names containing `AirPods`.

## Build and test signing

Run from the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Tools/AirPodsL2cap/Build-Driver.ps1 -Analyze
powershell -NoProfile -ExecutionPolicy Bypass -File Tools/AirPodsL2cap/Sign-TestPackage.ps1
```

The build script uses 64-bit MSBuild, enables static analysis when requested, validates the
INF/catalog, and runs the protocol self-test. It does not install a driver or change boot policy.

| Repository-relative output | Contents |
| --- | --- |
| `Build/AirPodsL2cap/Driver/AirPodsL2cap/` | Unsigned driver package |
| `Build/AirPodsL2cap/Client/AirPodsL2capClient.exe` | Diagnostic client |
| `Build/AirPodsL2cap/Service/AirPodsDesktopL2capService.exe` | Native Windows service and IPC diagnostics |
| `Build/AirPodsL2cap/TestPackage/` | Test-signed package, public certificate and SHA-256 manifest |
| `Build/AirPodsL2cap/Obj/` | Build intermediates and analysis reports |

The signing script creates or reuses a dedicated, non-exportable development certificate in
`CurrentUser/My`. It signs the SYS, regenerates the catalog, then signs the catalog. It does not
add machine trust or export the private key. Rebuilding requires preparing a new signed package.

## Install and remove a development package

The package uses a development test signature. Check the active platform policy first:

```powershell
& .\Build\AirPodsL2cap\Client\AirPodsL2capClient.exe --platform
```

The installation script requires Secure Boot to be off and test signing to be active. It does
not change these settings. Follow Microsoft's [test-signing instructions](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)
when preparing a dedicated test machine. Development loading is not a public release process.

From an elevated PowerShell in the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Tools/AirPodsL2cap/Install-TestDriver.ps1
```

The script verifies the package manifest, adds the dedicated certificate to machine trust stores
when necessary, stages the INF, and registers an independent local Bluetooth service. It records
the exact OEM INF and added trust in `Build/AirPodsL2cap/InstallState.json`. Existing state blocks
another installation; use the recorded removal procedure before reinstalling with this script.
The driver does not replace the Bluetooth adapter or audio drivers.

Exit the application and diagnostic clients before removing the development installation:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Tools/AirPodsL2cap/Remove-TestDriver.ps1
```

Removal uses the installation record to unregister the local service, remove its recorded OEM
package and remove only certificate trust added by that installation. It preserves the build
certificate and boot settings. Retain the record if removal fails, and honor any restart request.

## Ordinary desktop and background service

Install the signed driver first, then run the following from an elevated PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Tools/AirPodsL2cap/Install-L2capService.ps1
```

The default binary is `Build/AirPodsL2cap/Service/AirPodsDesktopL2capService.exe`.
Use `-ServiceBinary` to select the CMake output instead. The installer copies it to the
protected `%ProgramFiles%\AirPodsDesktopL2cap` directory, registers the SCM service as
LocalService with its dedicated service SID, enables delayed automatic startup and bounded
failure restarts, and starts it. It grants only directory read/execute access to desktop
users and the service. It records installation state in that protected directory. Upgrades
stop the service and keep `Previous.exe`; failures restore the previous executable and state.
The directory is always the native x64 Program Files directory, including when the NSIS
bootstrapper invokes 32-bit PowerShell; installation and removal resolve the same location.
NSIS packages install/upgrade this service and remove it before deleting application files.
The service can run without a driver and retries only while a GUI owns a target subscription.
Driver installation/signing remains a separate deployment prerequisite.

Launch `AirPodsDesktop.exe` without elevation. Its existing HKCU Run setting continues to
start the GUI in the user session. The GUI keeps battery scanning, settings, ear detection
policy and media controls; synchronous WinRT media waits remain on its MTA worker thread.
The service does not control user media or read user settings.

The fixed-size v1 IPC protocol only exposes a paired-device subscription and status query.
The pipe rejects remote clients and authenticates the client's actual logon token and session.
Only the active console session may subscribe; RDP/other sessions are intentionally unsupported
in this first version. The GUI checks the pipe server PID against SCM before sending its target.
Unknown/reset snapshots establish a new baseline without triggering media actions. Service
instance IDs and the GUI's target revision reject stale reports. A disconnected GUI, switched
console session, stopped service or overflowing subscriber queue releases the driver connection.
There is no raw AACP/IOCTL or arbitrary file-operation endpoint.

From an ordinary PowerShell in the active console session, with the GUI stopped:

```powershell
$service = '.\Build\AirPodsL2cap\Service\AirPodsDesktopL2capService.exe'
& $service --probe       # flags: 1 = radio, 2 = driver access, 4 = paired AirPods
& $service --watch 15    # prints counts or -1 (unknown), without controlling playback
& $service --test-ipc    # rejects malformed requests and survives short/long frames
```

`--self-test` needs no installation or hardware. `--test-spoof` checks rejection of a fake
pipe server and requires the installed service to be stopped. Keep diagnostic subscriptions
separate from the GUI because one client owns the connection at a time.

To remove the service, run elevated:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Tools/AirPodsL2cap/Remove-L2capService.ps1
```

Remove the SCM service before `Remove-TestDriver.ps1`. Removing the service does not change
driver packages, certificate trust or boot settings. Installing this service does not change
Windows driver signing requirements.

## Diagnostics

Run elevated, with the application stopped. Pair and connect the earbuds to Windows before
connection or cancellation tests. No diagnostic command performs media playback control.

```powershell
$client = '.\Build\AirPodsL2cap\Client\AirPodsL2capClient.exe'
& $client --self-test
& $client --interfaces
& $client --list
& $client --status
& $client --test-driver
& $client --connect 0
& $client --watch-wearing 0 30 3
& $client --test-cancel 0
```

`--test-driver` expects a closed channel and checks malformed requests, exclusive access,
disconnected I/O and repeated status queries. `--test-cancel` uses overlapped I/O to exercise
connect/receive cancellation, close interrupting a receive, invalidation of older queued opens,
cancellation of a queued close, malformed close isolation, idempotent close and reconnect.

`--watch-wearing [index [seconds [minor-version]]]` accepts 1-300 seconds and AACP minor
version 2 or 3. It sends handshake, features and notification messages without requesting keys
or changing earbud settings. Logs contain status and metadata, not addresses or raw payloads.
Wearing states are `0` in ear, `1` out of ear, `2` in case and `3` disconnected.

## Transport and cancellation behavior

- Five versioned, length-checked METHOD_BUFFERED IOCTLs cover status, connect, send, receive
  and close. The shared ABI is in `Source/Core/AacpDriverProtocol.h`; PSM is fixed and packets
  are limited to 672 bytes.
- A sequential queue dispatches to passive work items. Lower BRBs use asynchronous WDF
  requests backed by device-owned memory. The waiting worker checks cancellation every 10 ms
  and waits for actual completion before reusing the request or completing its caller.
- A valid CLOSE invalidates older queued operations before joining the queue. Admission is
  blocked while close is pending, and canceling a queued close releases that barrier.
- Receive uses a 100 ms WDF timeout. Connect/send use 12 seconds. Close uses a 2-second
  timeout and retries selected transient failures up to three attempts. These are request
  deadlines, not hard limits on cleanup if the lower stack fails to complete cancellation.
- File cleanup, remote disconnect and device stopping interrupt active operations. Power and
  removal paths drain requests, work items and callback rundown before releasing the interface.
- Unconfirmed close retains the old channel and reports `ApdCloseFailed` (state 3) plus the last
  close error. Later opens can attempt recovery. Persistent failure retains device/interface
  references rather than freeing live callback state; a device or system restart may be needed.
- Normal device disable may be vetoed while a process holds an open handle. Close clients
  before disabling or updating. Sleep/resume, physical adapter removal, Driver Verifier and
  permanent lower-stack failures still require dedicated validation.
- The user-mode framer handles known fragmented/coalesced reports conservatively. Unknown
  SDUs stay opaque and can hide subsequent reports coalesced with unknown data.

## References

- [Windows Bluetooth driver stack](https://learn.microsoft.com/en-us/windows-hardware/drivers/bluetooth/using-the-bluetooth-driver-stack)
- [L2CAP channel requests](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/bthddi/ns-bthddi-_brb_l2ca_open_channel)
- [Local Bluetooth service registration](https://learn.microsoft.com/en-us/windows/win32/api/bluetoothapis/nf-bluetoothapis-bluetoothsetlocalserviceinfo)
- [Microsoft BthEcho sample](https://github.com/microsoft/Windows-driver-samples/tree/main/bluetooth/bthecho)
- [HyperPods-X protocol reference](https://github.com/YeFeng233/HyperPods-X/blob/5ea160cd9ea0ce9cd2de5f3b771b38f9a71977ad/core/protocol/src/main/kotlin/com/hyper/podsrx/protocol/Aacp.kt)
