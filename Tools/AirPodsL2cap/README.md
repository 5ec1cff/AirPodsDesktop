# AirPods L2CAP development transport

This directory contains a KMDF Bluetooth profile driver and a standalone diagnostic client.
The driver opens classic Bluetooth L2CAP PSM `0x1001`; the client and AirPodsDesktop perform
AACP negotiation and decode wearing reports in user mode. The code is GPL-3.0-or-later.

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

The interface allows only administrators and SYSTEM, and permits one open handle at a time.
Run the application elevated and exit it before running driver diagnostics. Ordinary logon
startup does not elevate the application, so it cannot access this development interface.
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
