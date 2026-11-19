// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Shared userspace/kernel ABI. Include Windows.h + winioctl.h or ntddk.h first.
#define APD_L2CAP_VERSION 1u
#define APD_L2CAP_PSM 0x1001u
#define APD_L2CAP_MAX_PACKET 672u
#define APD_L2CAP_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_APD_L2CAP_STATUS                                                                     \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, APD_L2CAP_ACCESS)
#define IOCTL_APD_L2CAP_CONNECT                                                                    \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, APD_L2CAP_ACCESS)
#define IOCTL_APD_L2CAP_SEND CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, APD_L2CAP_ACCESS)
#define IOCTL_APD_L2CAP_RECEIVE                                                                    \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, APD_L2CAP_ACCESS)
#define IOCTL_APD_L2CAP_CLOSE                                                                      \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, APD_L2CAP_ACCESS)

// These GUIDs identify our local PnP service and user-mode interface, respectively.
// Neither is advertised by, nor required in the SDP records of, the AirPods.
DEFINE_GUID(
    GUID_APD_L2CAP_SERVICE, 0xb54324d8, 0xd9f7, 0x49f0, 0xb7, 0x73, 0xe1, 0xa3, 0x6f, 0x4e, 0x9d,
    0x60);
DEFINE_GUID(
    GUID_APD_L2CAP_INTERFACE, 0x4dff9d51, 0x67e4, 0x41aa, 0x82, 0x4b, 0x0e, 0x6a, 0xc3, 0xbb, 0x49,
    0xd2);

enum APD_L2CAP_STATE {
    ApdClosed = 0,
    ApdConnected = 1,
    ApdRemoteDisconnected = 2,
    ApdCloseFailed = 3,
};

struct APD_HEADER {
    ULONG Size;
    ULONG Version;
};

struct APD_CONNECT_INPUT {
    APD_HEADER Header;
    ULONGLONG RemoteAddress;
    ULONG Reserved[2];
};

struct APD_SEND_INPUT {
    APD_HEADER Header;
    ULONG Length;
    ULONG Reserved;
    UCHAR Data[APD_L2CAP_MAX_PACKET];
};

struct APD_RESULT {
    APD_HEADER Header;
    LONG TransportStatus;
    ULONG BluetoothStatus;
    ULONG State;
    ULONG InMtu;
    ULONG OutMtu;
    ULONG Transferred;
};

struct APD_RECEIVE_RESULT {
    APD_RESULT Result;
    UCHAR Data[APD_L2CAP_MAX_PACKET];
};

static_assert(sizeof(APD_HEADER) == 8);
static_assert(sizeof(APD_CONNECT_INPUT) == 24);
static_assert(sizeof(APD_RESULT) == 32);
static_assert(sizeof(APD_RECEIVE_RESULT) == 704);
