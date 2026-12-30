// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once

// Optional settings shared by the examples and tools/generate.py.
// Replace these test identities with your own product information.
#define PEM_VENDOR_NAME "PEM"
#define PEM_PRODUCT_NAME "PEM Device"
#define PEM_ORDER_NUMBER "PEM-001"
#define PEM_HW_VERSION 1
#define PEM_SW_MAJOR 1
#define PEM_SW_MINOR 0
#define PEM_SW_PATCH 0

// Application bytes. Inputs travel to the PLC, outputs travel to the device.
#define PEM_INPUT_BYTES 256
#define PEM_OUTPUT_BYTES 256
// Swap the bytes in each 16-bit word in both directions. Requires even lengths.
#define PEM_BYTE_SWAP 0

// PROFINET
#define PEM_PN_VENDOR_ID 0xF000
#define PEM_PN_DEVICE_ID 0x0001

// EtherNet/IP
#define PEM_EIP_VENDOR_ID 0xFFFF
#define PEM_EIP_PRODUCT_CODE 1
#define PEM_EIP_MAJOR_REV 1
#define PEM_EIP_MINOR_REV 0

// Unprivileged example port. The library's Modbus default remains 502.
#define PEM_MB_PORT 1502
#define PEM_MB_UNIT_ID 1
