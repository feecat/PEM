// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once

#include "pem.hpp"

// Define one PEM_PLATFORM_* before including this header to override detection.
// Custom ports need only pem.hpp. The core never includes platform SDKs.
#if (defined(PEM_PLATFORM_WINDOWS) + defined(PEM_PLATFORM_LINUX) + defined(PEM_PLATFORM_LWIP) +    \
     defined(PEM_PLATFORM_CUSTOM)) > 1
#error "Select at most one PEM platform"
#endif

#if !defined(PEM_PLATFORM_WINDOWS) && !defined(PEM_PLATFORM_LINUX) &&                              \
    !defined(PEM_PLATFORM_LWIP) && !defined(PEM_PLATFORM_CUSTOM)
#if defined(ESP_PLATFORM) || (defined(PEM_WITH_LWIP) && PEM_WITH_LWIP)
#define PEM_PLATFORM_LWIP
#elif defined(_WIN32)
#define PEM_PLATFORM_WINDOWS
#elif defined(__linux__)
#define PEM_PLATFORM_LINUX
#else
#define PEM_PLATFORM_CUSTOM
#endif
#endif

#if defined(PEM_PLATFORM_WINDOWS)
#include "platform/pem_windows.hpp"
#elif defined(PEM_PLATFORM_LINUX)
#include "platform/pem_linux.hpp"
#elif defined(PEM_PLATFORM_LWIP)
#include "platform/pem_lwip.hpp"
#endif
