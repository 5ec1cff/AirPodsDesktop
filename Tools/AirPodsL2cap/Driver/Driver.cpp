// SPDX-License-Identifier: GPL-3.0-or-later
// Original transport prototype using documented Bluetooth DDIs. See README.md.
#include <ntddk.h>
#pragma warning(push)
#pragma warning(disable : 4471) // KMDF 1.27 declares an opaque enum without its C++ base type.
#include <wdf.h>
#pragma warning(pop)
#include <bthdef.h>
#include <bthioctl.h>
#include <bthddi.h>
#include <initguid.h>
#include <bthguid.h>
#include "../Public.h"
#include "../../../Source/Core/L2capServiceIdentity.h"

namespace {
constexpr ULONG ReadTimeoutMs = 100;
constexpr ULONG OperationTimeoutMs = 12000;
constexpr ULONG CloseTimeoutMs = 2000;
constexpr ULONG CancelPollMs = 10;

struct DeviceContext {
    WDFDEVICE Device;
    WDFWAITLOCK Lock;
    WDFREQUEST Request;
    WDFMEMORY BrbMemory;
    BRB Brb;
    KEVENT CompletionEvent;
    NTSTATUS CompletionStatus;
    EX_RUNDOWN_REF Indications;
    WDFWORKITEM DisconnectWork;
    WDFWORKITEM IoWork;
    WDFQUEUE Queue;
    WDFREQUEST PendingRequest;
    BTH_PROFILE_DRIVER_INTERFACE Profile;
    L2CAP_CHANNEL_HANDLE Channel;
    BTH_ADDR Address;
    USHORT InMtu;
    USHORT OutMtu;
    BOOLEAN Ready;
    BOOLEAN CloseFailed;
    BOOLEAN ChannelReference;
    BOOLEAN IndicationsStopped;
    NTSTATUS LastCloseStatus;
    volatile LONG Stopping;
    volatile LONG Generation;
    volatile LONG RemoteDisconnected;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DeviceContext, GetContext);

struct FileContext {
    volatile LONG Closing;
    volatile LONG ClosePending;
    volatile LONG Generation;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(FileContext, GetFileContext);

struct RequestContext {
    LONG DeviceGeneration;
    LONG FileGeneration;
    BOOLEAN IsClose;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(RequestContext, GetRequestContext);

EVT_WDF_DRIVER_DEVICE_ADD DeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE PrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE ReleaseHardware;
EVT_WDF_DEVICE_D0_ENTRY D0Entry;
EVT_WDF_DEVICE_D0_EXIT D0Exit;
EVT_WDF_DEVICE_FILE_CREATE FileCreate;
EVT_WDF_FILE_CLEANUP FileCleanup;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL DeviceControl;
EVT_WDF_WORKITEM DisconnectWork;
EVT_WDF_WORKITEM IoWork;
EVT_WDF_IO_IN_CALLER_CONTEXT InCallerContext;
EVT_WDF_IO_QUEUE_IO_CANCELED_ON_QUEUE CanceledOnQueue;
EVT_WDF_DEVICE_SELF_MANAGED_IO_SUSPEND Suspend;
EVT_WDF_DEVICE_SELF_MANAGED_IO_INIT Resume;
EVT_WDF_DEVICE_SURPRISE_REMOVAL SurpriseRemoval;
EVT_WDF_REQUEST_COMPLETION_ROUTINE BrbComplete;

LONG ReadFlag(volatile LONG *value)
{
    return InterlockedCompareExchange(value, 0, 0);
}

bool Interrupted(DeviceContext *context, WDFREQUEST request)
{
    if (!request)
        return false; // Teardown BRBs must finish even after their caller is gone.
    const auto saved = GetRequestContext(request);
    const auto file = WdfRequestGetFileObject(request);
    return WdfRequestIsCanceled(request) || ReadFlag(&context->Stopping) ||
           saved->DeviceGeneration != ReadFlag(&context->Generation) || !file ||
           ReadFlag(&GetFileContext(file)->Closing) ||
           saved->FileGeneration != ReadFlag(&GetFileContext(file)->Generation);
}

void BrbComplete(
    WDFREQUEST request, WDFIOTARGET target, PWDF_REQUEST_COMPLETION_PARAMS parameters,
    WDFCONTEXT opaque)
{
    UNREFERENCED_PARAMETER(request);
    UNREFERENCED_PARAMETER(target);
    auto context = static_cast<DeviceContext *>(opaque);
    context->CompletionStatus = parameters->IoStatus.Status;
    KeSetEvent(&context->CompletionEvent, IO_NO_INCREMENT, FALSE);
}

// The operation lock owns the request until its completion callback has run.
// Only this waiting thread cancels/reuses it; no cancel callback races its lifetime.
NTSTATUS Submit(
    DeviceContext *context, PBRB brb, ULONG size, ULONG timeoutMs, WDFREQUEST owner = nullptr,
    bool remoteCancel = false)
{
    if (Interrupted(context, owner))
        return STATUS_CANCELLED;
    WDF_REQUEST_REUSE_PARAMS reuse;
    WDF_REQUEST_REUSE_PARAMS_INIT(&reuse, WDF_REQUEST_REUSE_NO_FLAGS, STATUS_SUCCESS);
    auto status = WdfRequestReuse(context->Request, &reuse);
    if (!NT_SUCCESS(status))
        return status;
    RtlCopyMemory(&context->Brb, brb, size);
    WDFMEMORY_OFFSET offset{0, size};
    status = WdfIoTargetFormatRequestForInternalIoctlOthers(
        WdfDeviceGetIoTarget(context->Device), context->Request, IOCTL_INTERNAL_BTH_SUBMIT_BRB,
        context->BrbMemory, &offset, nullptr, nullptr, nullptr, nullptr);
    if (!NT_SUCCESS(status))
        return status;
    KeClearEvent(&context->CompletionEvent);
    WdfRequestSetCompletionRoutine(context->Request, BrbComplete, context);
    WDF_REQUEST_SEND_OPTIONS options;
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&options, WDF_REL_TIMEOUT_IN_MS(timeoutMs));
    if (!WdfRequestSend(context->Request, WdfDeviceGetIoTarget(context->Device), &options))
        return WdfRequestGetStatus(context->Request);
    bool canceled = false;
    LARGE_INTEGER interval;
    interval.QuadPart = WDF_REL_TIMEOUT_IN_MS(CancelPollMs);
    while (
        KeWaitForSingleObject(&context->CompletionEvent, Executive, KernelMode, FALSE, &interval) ==
        STATUS_TIMEOUT)
    {
        if (!canceled && (Interrupted(context, owner) ||
                          (remoteCancel && ReadFlag(&context->RemoteDisconnected))))
        {
            canceled = true;
            WdfRequestCancelSentRequest(context->Request);
        }
    }
    // A cancellation request alone is not completion. In particular, an OPEN can
    // still yield a channel which its caller must close before completing upward.
    RtlCopyMemory(brb, &context->Brb, size);
    status = canceled ? STATUS_CANCELLED : context->CompletionStatus;
    if (status == STATUS_SUCCESS && BTH_ERROR(brb->BrbHeader.Status))
        return STATUS_UNSUCCESSFUL;
    return status;
}

NTSTATUS CloseChannel(DeviceContext *context, ULONG *bluetoothStatus = nullptr)
{
    if (bluetoothStatus)
        *bluetoothStatus = 0;
    if (!context->Channel)
        return STATUS_SUCCESS;
    if (!context->Profile.BthInitializeBrb)
        return STATUS_DEVICE_NOT_READY;
    context->CloseFailed = TRUE;
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        BRB brb{};
        context->Profile.BthInitializeBrb(&brb, BRB_L2CA_CLOSE_CHANNEL);
        brb.BrbL2caCloseChannel.BtAddress = context->Address;
        brb.BrbL2caCloseChannel.ChannelHandle = context->Channel;
        status = Submit(context, &brb, sizeof(brb.BrbL2caCloseChannel), CloseTimeoutMs);
        if (bluetoothStatus)
            *bluetoothStatus = brb.BrbHeader.Status;
        if (status != STATUS_IO_TIMEOUT && status != STATUS_TIMEOUT && status != STATUS_CANCELLED &&
            status != STATUS_DEVICE_BUSY && status != STATUS_UNSUCCESSFUL)
            break;
    }
    if (status == STATUS_TIMEOUT)
        status = STATUS_IO_TIMEOUT;
    // Retain a handle on an unexpected failure: do not allow a new session over
    // an old channel whose close has not been confirmed by the local stack.
    if (status == STATUS_SUCCESS || status == STATUS_DEVICE_NOT_CONNECTED ||
        status == STATUS_CONNECTION_DISCONNECTED || status == STATUS_ALREADY_DISCONNECTED ||
        status == STATUS_DELETE_PENDING)
    {
        context->Channel = nullptr;
        context->Address = 0;
        context->InMtu = 0;
        context->OutMtu = 0;
        context->CloseFailed = FALSE;
        InterlockedExchange(&context->RemoteDisconnected, 0);
        status = STATUS_SUCCESS;
        if (context->ChannelReference) {
            context->ChannelReference = FALSE;
            WdfObjectDereference(context->Device);
        }
    }
    context->LastCloseStatus = status;
    return status;
}

void Indication(PVOID opaque, INDICATION_CODE indication, PINDICATION_PARAMETERS parameters)
{
    UNREFERENCED_PARAMETER(parameters);
    auto context = static_cast<DeviceContext *>(opaque);
    if (!ExAcquireRundownProtection(&context->Indications))
        return;
    if (indication == IndicationRemoteDisconnect) {
        InterlockedExchange(&context->RemoteDisconnected, 1);
        WdfWorkItemEnqueue(context->DisconnectWork);
    }
    ExReleaseRundownProtection(&context->Indications);
}

void DisconnectWork(WDFWORKITEM work)
{
    auto context = GetContext(static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(work)));
    WdfWaitLockAcquire(context->Lock, nullptr);
    if (context->Profile.BthInitializeBrb &&
        InterlockedCompareExchange(&context->RemoteDisconnected, 0, 0))
        CloseChannel(context);
    WdfWaitLockRelease(context->Lock);
}

void FillState(DeviceContext *context, APD_RESULT *result, ULONG size)
{
    result->Header = {size, APD_L2CAP_VERSION};
    result->State = !context->Channel                        ? ApdClosed
                    : context->CloseFailed                   ? ApdCloseFailed
                    : ReadFlag(&context->RemoteDisconnected) ? ApdRemoteDisconnected
                                                             : ApdConnected;
    result->InMtu = context->InMtu;
    result->OutMtu = context->OutMtu;
}

NTSTATUS OpenChannel(DeviceContext *context, BTH_ADDR address, APD_RESULT *result, WDFREQUEST owner)
{
    if (context->Channel && context->CloseFailed) {
        const auto status = CloseChannel(context, &result->BluetoothStatus);
        if (!NT_SUCCESS(status))
            return status;
    }
    if (context->Channel)
        return STATUS_DEVICE_BUSY;
    if (!address || (address >> 48) != 0)
        return STATUS_INVALID_PARAMETER;
    BRB brb{};
    context->Profile.BthInitializeBrb(&brb, BRB_L2CA_OPEN_CHANNEL);
    auto &open = brb.BrbL2caOpenChannel;
    open.BtAddress = address;
    open.Psm = APD_L2CAP_PSM;
    open.ChannelFlags = CF_LINK_ENCRYPTED | CF_LINK_AUTHENTICATED | CF_LINK_SUPPRESS_PIN;
    open.ConfigOut.Flags = CFG_MTU;
    open.ConfigOut.Mtu.Min = L2CAP_MIN_MTU;
    open.ConfigOut.Mtu.Max = APD_L2CAP_MAX_PACKET;
    open.ConfigOut.Mtu.Preferred = L2CAP_DEFAULT_MTU;
    open.ConfigIn.Flags = CFG_MTU;
    open.ConfigIn.Mtu = open.ConfigOut.Mtu;
    open.CallbackFlags = CALLBACK_DISCONNECT;
    open.Callback = Indication;
    open.CallbackContext = context;
    open.ReferenceObject = WdfDeviceWdmGetDeviceObject(context->Device);
    open.IncomingQueueDepth = 32;
    WdfObjectReference(context->Device);
    context->ChannelReference = TRUE;
    InterlockedExchange(&context->RemoteDisconnected, 0);
    const auto status = Submit(context, &brb, sizeof(open), OperationTimeoutMs, owner, true);
    result->BluetoothStatus = brb.BrbHeader.Status;
    if (open.ChannelHandle) {
        context->Channel = open.ChannelHandle;
        context->Address = address;
        context->InMtu = open.InResults.Params.Mtu;
        context->OutMtu = open.OutResults.Params.Mtu;
        if (status != STATUS_SUCCESS)
            CloseChannel(context);
    }
    else {
        context->ChannelReference = FALSE;
        WdfObjectDereference(context->Device);
    }
    if (status == STATUS_SUCCESS && !context->Channel)
        return STATUS_DEVICE_PROTOCOL_ERROR;
    return status;
}

NTSTATUS
Transfer(
    DeviceContext *context, PVOID buffer, ULONG length, bool receive, APD_RESULT *result,
    WDFREQUEST owner)
{
    if (context->CloseFailed)
        return context->LastCloseStatus;
    if (!context->Channel || InterlockedCompareExchange(&context->RemoteDisconnected, 0, 0))
        return STATUS_DEVICE_NOT_CONNECTED;
    if (!receive && length > context->OutMtu)
        return STATUS_INVALID_BUFFER_SIZE;
    BRB brb{};
    context->Profile.BthInitializeBrb(&brb, BRB_L2CA_ACL_TRANSFER);
    auto &transfer = brb.BrbL2caAclTransfer;
    transfer.BtAddress = context->Address;
    transfer.ChannelHandle = context->Channel;
    transfer.Buffer = buffer;
    transfer.BufferSize = length;
    // Use one WDF deadline for the pending read. Do not combine BthPort's BRB
    // timeout with the framework timer (some stacks finish that BRB immediately).
    transfer.TransferFlags = receive ? ACL_TRANSFER_DIRECTION_IN | ACL_SHORT_TRANSFER_OK
                                    : ACL_TRANSFER_DIRECTION_OUT;
    auto status = Submit(
        context, &brb, sizeof(transfer), receive ? ReadTimeoutMs : OperationTimeoutMs, owner,
        true);
    result->BluetoothStatus = brb.BrbHeader.Status;
    if (status == STATUS_SUCCESS) {
        if (transfer.BufferSize > length)
            status = STATUS_DEVICE_PROTOCOL_ERROR;
        else
            result->Transferred = transfer.BufferSize;
    }
    return status;
}

void ReleaseCloseBarrier(WDFREQUEST request)
{
    const auto file = WdfRequestGetFileObject(request);
    if (GetRequestContext(request)->IsClose && file)
        InterlockedExchange(&GetFileContext(file)->ClosePending, 0);
}

void CanceledOnQueue(WDFQUEUE queue, WDFREQUEST request)
{
    UNREFERENCED_PARAMETER(queue);
    ReleaseCloseBarrier(request);
    WdfRequestComplete(request, STATUS_CANCELLED);
}

void InCallerContext(WDFDEVICE device, WDFREQUEST request)
{
    WDF_REQUEST_PARAMETERS parameters;
    WDF_REQUEST_PARAMETERS_INIT(&parameters);
    WdfRequestGetParameters(request, &parameters);
    const auto file = WdfRequestGetFileObject(request);
    if (parameters.Type != WdfRequestTypeDeviceControl || !file) {
        WdfRequestComplete(request, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }
    const auto context = GetContext(device);
    const auto fileContext = GetFileContext(file);
    const auto saved = GetRequestContext(request);
    saved->IsClose = FALSE;
    saved->DeviceGeneration = ReadFlag(&context->Generation);
    saved->FileGeneration = ReadFlag(&fileContext->Generation);
    if (ReadFlag(&context->Stopping) || ReadFlag(&fileContext->Closing)) {
        WdfRequestComplete(request, STATUS_DEVICE_NOT_READY);
        return;
    }
    if (ReadFlag(&fileContext->ClosePending)) {
        WdfRequestComplete(request, STATUS_DEVICE_BUSY);
        return;
    }
    if (parameters.Parameters.DeviceIoControl.IoControlCode == IOCTL_APD_L2CAP_CLOSE) {
        PVOID buffer = nullptr;
        const auto &io = parameters.Parameters.DeviceIoControl;
        auto status =
            io.InputBufferLength == sizeof(APD_HEADER) &&
                    io.OutputBufferLength >= sizeof(APD_RESULT)
                ? WdfRequestRetrieveInputBuffer(request, sizeof(APD_HEADER), &buffer, nullptr)
                : STATUS_INVALID_BUFFER_SIZE;
        if (NT_SUCCESS(status)) {
            const auto header = static_cast<const APD_HEADER *>(buffer);
            if (header->Size != sizeof(APD_HEADER) || header->Version != APD_L2CAP_VERSION)
                status = STATUS_REVISION_MISMATCH;
        }
        if (!NT_SUCCESS(status)) {
            WdfRequestComplete(request, status);
            return;
        }
        if (InterlockedCompareExchange(&fileContext->ClosePending, 1, 0)) {
            WdfRequestComplete(request, STATUS_DEVICE_BUSY);
            return;
        }
        saved->IsClose = TRUE;
        // Invalidate earlier queued CONNECT/SEND/RECEIVE requests before CLOSE
        // reaches the sequential queue, including the currently pending BRB.
        saved->FileGeneration = InterlockedIncrement(&fileContext->Generation);
    }
    const auto status = WdfDeviceEnqueueRequest(device, request);
    if (!NT_SUCCESS(status)) {
        ReleaseCloseBarrier(request);
        WdfRequestComplete(request, status);
    }
}

void ProcessDeviceControl(
    WDFQUEUE queue, WDFREQUEST request, size_t outputLength, size_t inputLength, ULONG code)
{
    auto context = GetContext(WdfIoQueueGetDevice(queue));
    APD_SEND_INPUT input{};
    PVOID source = nullptr;
    PVOID destination = nullptr;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t requiredInput = sizeof(APD_HEADER);
    const size_t requiredOutput =
        code == IOCTL_APD_L2CAP_RECEIVE ? sizeof(APD_RECEIVE_RESULT) : sizeof(APD_RESULT);
    if (code == IOCTL_APD_L2CAP_CONNECT)
        requiredInput = sizeof(APD_CONNECT_INPUT);
    else if (code == IOCTL_APD_L2CAP_SEND)
        requiredInput = FIELD_OFFSET(APD_SEND_INPUT, Data);
    else if (
        code != IOCTL_APD_L2CAP_STATUS && code != IOCTL_APD_L2CAP_RECEIVE &&
        code != IOCTL_APD_L2CAP_CLOSE)
        goto Complete;

    if (inputLength < requiredInput || inputLength > sizeof(input) || outputLength < requiredOutput)
    {
        status = STATUS_INVALID_BUFFER_SIZE;
        goto Complete;
    }
    status = WdfRequestRetrieveInputBuffer(request, inputLength, &source, nullptr);
    if (!NT_SUCCESS(status))
        goto Complete;
    // METHOD_BUFFERED aliases input and output: take our own copy before clearing output.
    RtlCopyMemory(&input, source, inputLength);
    if (input.Header.Version != APD_L2CAP_VERSION || input.Header.Size != inputLength) {
        status = STATUS_REVISION_MISMATCH;
        goto Complete;
    }
    if (code == IOCTL_APD_L2CAP_SEND) {
        if (!input.Length || input.Length > APD_L2CAP_MAX_PACKET || input.Reserved ||
            inputLength != FIELD_OFFSET(APD_SEND_INPUT, Data) + input.Length)
        {
            status = STATUS_INVALID_PARAMETER;
            goto Complete;
        }
    }
    else if (inputLength != requiredInput) {
        status = STATUS_INVALID_BUFFER_SIZE;
        goto Complete;
    }
    status = WdfRequestRetrieveOutputBuffer(request, requiredOutput, &destination, nullptr);
    if (!NT_SUCCESS(status))
        goto Complete;
    RtlZeroMemory(destination, requiredOutput);
    WdfWaitLockAcquire(context->Lock, nullptr);
    {
        auto result = static_cast<APD_RESULT *>(destination);
        bool opened = false;
        const auto file = WdfRequestGetFileObject(request);
        if (!file || InterlockedCompareExchange(&GetFileContext(file)->Closing, 0, 0))
            status = STATUS_FILE_CLOSED;
        else if (Interrupted(context, request))
            status = STATUS_CANCELLED;
        else if (!context->Ready)
            status = STATUS_DEVICE_NOT_READY;
        else if (code == IOCTL_APD_L2CAP_CONNECT) {
            const auto connect = reinterpret_cast<const APD_CONNECT_INPUT *>(&input);
            status = connect->Reserved[0] || connect->Reserved[1]
                         ? STATUS_INVALID_PARAMETER
                         : OpenChannel(context, connect->RemoteAddress, result, request);
            opened = status == STATUS_SUCCESS && context->Channel;
        }
        else if (code == IOCTL_APD_L2CAP_SEND)
            status = Transfer(context, input.Data, input.Length, false, result, request);
        else if (code == IOCTL_APD_L2CAP_RECEIVE) {
            auto receive = static_cast<APD_RECEIVE_RESULT *>(destination);
            status = Transfer(context, receive->Data, sizeof(receive->Data), true, result, request);
        }
        else if (code == IOCTL_APD_L2CAP_CLOSE)
            status = CloseChannel(context, &result->BluetoothStatus);
        else
            status = context->CloseFailed ? context->LastCloseStatus : STATUS_SUCCESS;
        if (Interrupted(context, request)) {
            if (opened)
                CloseChannel(context);
            status = STATUS_CANCELLED;
            result->Transferred = 0;
            if (code == IOCTL_APD_L2CAP_RECEIVE)
                RtlZeroMemory(
                    static_cast<APD_RECEIVE_RESULT *>(destination)->Data, APD_L2CAP_MAX_PACKET);
        }
        result->TransportStatus = status;
        FillState(context, result, static_cast<ULONG>(requiredOutput));
    }
    WdfWaitLockRelease(context->Lock);
    ReleaseCloseBarrier(request);
    if (status == STATUS_CANCELLED) {
        WdfRequestComplete(request, STATUS_CANCELLED);
        return;
    }
    // Transport failures are returned in the result so diagnostics retain both statuses.
    WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, requiredOutput);
    return;
Complete:
    ReleaseCloseBarrier(request);
    WdfRequestComplete(request, status);
}

void DeviceControl(
    WDFQUEUE queue, WDFREQUEST request, size_t outputLength, size_t inputLength, ULONG code)
{
    UNREFERENCED_PARAMETER(outputLength);
    UNREFERENCED_PARAMETER(inputLength);
    UNREFERENCED_PARAMETER(code);
    const auto context = GetContext(WdfIoQueueGetDevice(queue));
    // Never wait in dispatch: overlapped DeviceIoControl must return so its
    // caller can issue CancelIoEx or CLOSE on the same thread.
    context->PendingRequest = request;
    WdfWorkItemEnqueue(context->IoWork);
}

void IoWork(WDFWORKITEM work)
{
    const auto context = GetContext(static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(work)));
    const auto request = context->PendingRequest;
    WDF_REQUEST_PARAMETERS parameters;
    WDF_REQUEST_PARAMETERS_INIT(&parameters);
    WdfRequestGetParameters(request, &parameters);
    const auto &io = parameters.Parameters.DeviceIoControl;
    ProcessDeviceControl(
        context->Queue, request, io.OutputBufferLength, io.InputBufferLength, io.IoControlCode);
    // Completing request can queue the next callback on this work item. Do not
    // access PendingRequest again here (KMDF >= 1.7 permits re-enqueue while running).
}

void FileCreate(WDFDEVICE device, WDFREQUEST request, WDFFILEOBJECT file)
{
    InterlockedExchange(&GetFileContext(file)->Closing, 0);
    auto context = GetContext(device);
    WdfWaitLockAcquire(context->Lock, nullptr);
    auto status =
        context->Ready && !ReadFlag(&context->Stopping) ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY;
    if (NT_SUCCESS(status) && context->Channel)
        status = CloseChannel(context); // Recover an orphan from an earlier file cleanup.
    WdfWaitLockRelease(context->Lock);
    WdfRequestComplete(request, status);
}

void FileCleanup(WDFFILEOBJECT file)
{
    InterlockedExchange(&GetFileContext(file)->Closing, 1);
    InterlockedIncrement(&GetFileContext(file)->Generation);
    auto context = GetContext(WdfFileObjectGetDevice(file));
    WdfWaitLockAcquire(context->Lock, nullptr);
    if (context->Profile.BthInitializeBrb)
        CloseChannel(context);
    WdfWaitLockRelease(context->Lock);
}

NTSTATUS PrepareHardware(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated)
{
    UNREFERENCED_PARAMETER(raw);
    UNREFERENCED_PARAMETER(translated);
    auto context = GetContext(device);
    if (context->Channel || context->Profile.BthInitializeBrb)
        return STATUS_DEVICE_BUSY; // Never overwrite an interface retained after failed teardown.
    if (context->IndicationsStopped) {
        ExReInitializeRundownProtection(&context->Indications);
        context->IndicationsStopped = FALSE;
    }
    return WdfFdoQueryForInterface(
        device, &GUID_BTHDDI_PROFILE_DRIVER_INTERFACE,
        reinterpret_cast<PINTERFACE>(&context->Profile), sizeof(context->Profile),
        BTHDDI_PROFILE_DRIVER_INTERFACE_VERSION_FOR_QI, nullptr);
}

NTSTATUS D0Entry(WDFDEVICE device, WDF_POWER_DEVICE_STATE previous)
{
    UNREFERENCED_PARAMETER(previous);
    auto context = GetContext(device);
    WdfWaitLockAcquire(context->Lock, nullptr);
    const auto status = context->Channel ? CloseChannel(context) : STATUS_SUCCESS;
    context->Ready = NT_SUCCESS(status) && context->Profile.BthInitializeBrb;
    if (context->Ready)
        InterlockedExchange(&context->Stopping, 0);
    WdfWaitLockRelease(context->Lock);
    if (context->Ready)
        WdfIoQueueStart(context->Queue);
    return context->Ready ? STATUS_SUCCESS : NT_SUCCESS(status) ? STATUS_DEVICE_NOT_READY : status;
}

void BeginStop(DeviceContext *context)
{
    if (!InterlockedExchange(&context->Stopping, 1))
        InterlockedIncrement(&context->Generation);
}

NTSTATUS Suspend(WDFDEVICE device)
{
    auto context = GetContext(device);
    BeginStop(context); // Set BEFORE acquiring the lock: Submit can now cancel its active BRB.
    WdfIoQueueStopSynchronously(context->Queue);
    WdfWorkItemFlush(context->IoWork);
    WdfWaitLockAcquire(context->Lock, nullptr);
    context->Ready = FALSE;
    const auto status = CloseChannel(context);
    WdfWaitLockRelease(context->Lock);
    return status;
}

NTSTATUS Resume(WDFDEVICE device)
{
    return GetContext(device)->Ready ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY;
}

NTSTATUS D0Exit(WDFDEVICE device, WDF_POWER_DEVICE_STATE next)
{
    UNREFERENCED_PARAMETER(next);
    return Suspend(device);
}

void SurpriseRemoval(WDFDEVICE device)
{
    BeginStop(GetContext(device));
}

NTSTATUS ReleaseHardware(WDFDEVICE device, WDFCMRESLIST translated)
{
    UNREFERENCED_PARAMETER(translated);
    auto context = GetContext(device);
    BeginStop(context);
    WdfIoQueuePurgeSynchronously(context->Queue);
    WdfWorkItemFlush(context->IoWork);
    // Stop callbacks before flushing: a late indication must not enqueue work
    // after the flush or use an object deleted by PnP teardown.
    if (!context->IndicationsStopped) {
        ExWaitForRundownProtectionRelease(&context->Indications);
        context->IndicationsStopped = TRUE;
    }
    WdfWorkItemFlush(context->DisconnectWork);
    WdfWaitLockAcquire(context->Lock, nullptr);
    context->Ready = FALSE;
    const auto status = CloseChannel(context);
    if (!context->Channel) {
        if (context->Profile.Interface.InterfaceDereference)
            context->Profile.Interface.InterfaceDereference(context->Profile.Interface.Context);
        RtlZeroMemory(&context->Profile, sizeof(context->Profile));
    }
    // On an unconfirmed close retain both the interface and the device reference.
    // Report a failed device rather than releasing callback state still owned by BthPort.
    WdfWaitLockRelease(context->Lock);
    return status;
}

NTSTATUS DeviceAdd(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    UNREFERENCED_PARAMETER(driver);
    WdfDeviceInitSetDeviceType(init, FILE_DEVICE_UNKNOWN);
    WdfDeviceInitSetExclusive(init, TRUE);
    WdfDeviceInitSetIoType(init, WdfDeviceIoBuffered);
    WdfDeviceInitSetCharacteristics(init, FILE_AUTOGENERATED_DEVICE_NAME, TRUE);
    WdfDeviceInitSetIoInCallerContextCallback(init, InCallerContext);
    WDF_OBJECT_ATTRIBUTES requestAttributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&requestAttributes, RequestContext);
    WdfDeviceInitSetRequestAttributes(init, &requestAttributes);
    UNICODE_STRING security;
    RtlInitUnicodeString(&security, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" APD_L2CAP_SERVICE_SID L")");
    auto status = WdfDeviceInitAssignSDDLString(init, &security);
    if (!NT_SUCCESS(status))
        return status;
    WDF_PNPPOWER_EVENT_CALLBACKS power;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&power);
    power.EvtDevicePrepareHardware = PrepareHardware;
    power.EvtDeviceReleaseHardware = ReleaseHardware;
    power.EvtDeviceD0Entry = D0Entry;
    power.EvtDeviceD0Exit = D0Exit;
    power.EvtDeviceSelfManagedIoSuspend = Suspend;
    power.EvtDeviceSelfManagedIoInit = Resume;
    power.EvtDeviceSelfManagedIoRestart = Resume;
    power.EvtDeviceSurpriseRemoval = SurpriseRemoval;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &power);
    WDF_FILEOBJECT_CONFIG files;
    WDF_FILEOBJECT_CONFIG_INIT(&files, FileCreate, WDF_NO_EVENT_CALLBACK, FileCleanup);
    WDF_OBJECT_ATTRIBUTES fileAttributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&fileAttributes, FileContext);
    fileAttributes.ExecutionLevel = WdfExecutionLevelPassive;
    fileAttributes.SynchronizationScope = WdfSynchronizationScopeNone;
    WdfDeviceInitSetFileObjectConfig(init, &files, &fileAttributes);
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, DeviceContext);
    attributes.ExecutionLevel = WdfExecutionLevelPassive;
    attributes.SynchronizationScope = WdfSynchronizationScopeNone;
    WDFDEVICE device;
    status = WdfDeviceCreate(&init, &attributes, &device);
    if (!NT_SUCCESS(status))
        return status;
    auto context = GetContext(device);
    context->Device = device;
    InterlockedExchange(&context->Stopping, 1);
    KeInitializeEvent(&context->CompletionEvent, NotificationEvent, FALSE);
    ExInitializeRundownProtection(&context->Indications);
    WDF_OBJECT_ATTRIBUTES child;
    WDF_OBJECT_ATTRIBUTES_INIT(&child);
    child.ParentObject = device;
    status = WdfWaitLockCreate(&child, &context->Lock);
    if (!NT_SUCCESS(status))
        return status;
    status = WdfRequestCreate(&child, WdfDeviceGetIoTarget(device), &context->Request);
    if (!NT_SUCCESS(status))
        return status;
    status = WdfRequestAllocateTimer(context->Request);
    if (!NT_SUCCESS(status))
        return status;
    status = WdfMemoryCreatePreallocated(
        &child, &context->Brb, sizeof(context->Brb), &context->BrbMemory);
    if (!NT_SUCCESS(status))
        return status;
    WDF_WORKITEM_CONFIG work;
    WDF_WORKITEM_CONFIG_INIT(&work, DisconnectWork);
    work.AutomaticSerialization = FALSE;
    status = WdfWorkItemCreate(&work, &child, &context->DisconnectWork);
    if (!NT_SUCCESS(status))
        return status;
    WDF_WORKITEM_CONFIG_INIT(&work, IoWork);
    work.AutomaticSerialization = FALSE;
    status = WdfWorkItemCreate(&work, &child, &context->IoWork);
    if (!NT_SUCCESS(status))
        return status;
    WDF_IO_QUEUE_CONFIG queue;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchSequential);
    queue.PowerManaged = WdfFalse;
    queue.EvtIoDeviceControl = DeviceControl;
    queue.EvtIoCanceledOnQueue = CanceledOnQueue;
    status = WdfIoQueueCreate(device, &queue, WDF_NO_OBJECT_ATTRIBUTES, &context->Queue);
    if (!NT_SUCCESS(status))
        return status;
    return WdfDeviceCreateDeviceInterface(device, &GUID_APD_L2CAP_INTERFACE, nullptr);
}
} // namespace

extern "C" DRIVER_INITIALIZE DriverEntry;
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, DeviceAdd);
    config.DriverPoolTag = '2LpA';
    return WdfDriverCreate(driver, registry, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
}
