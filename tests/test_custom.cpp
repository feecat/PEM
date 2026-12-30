// SPDX-License-Identifier: MIT
#include "pem.hpp"

#if defined(PEM_PLATFORM_WINDOWS) || defined(PEM_PLATFORM_LINUX) || defined(PEM_PLATFORM_LWIP) ||  \
    defined(PEM_PLATFORM_CUSTOM) || defined(PEM_INPUT_BYTES)
#error "The core must not select a platform or load product settings"
#endif

#define PEM_PLATFORM_CUSTOM
#include "pem_platform.hpp"
#include "support.hpp"

#if defined(PEM_PLATFORM_WINDOWS) || defined(PEM_PLATFORM_LINUX) || defined(PEM_PLATFORM_LWIP) ||  \
    defined(PEM_BYTE_SWAP)
#error "Custom ports must bypass automatic detection and product settings"
#endif

int main() {
    // Two independent applications can share a core built without product settings.
    fixture::Board a, b;
    CHECK(a.device.set_byte_swap(true));
    CHECK(!b.device.byte_swap());
    CHECK(a.device.set_link(true, 0));
    CHECK(b.device.set_link(true, 0));
    a.deliver(fixture::identify(), 1);
    b.deliver(fixture::identify(), 2);
    CHECK(a.eth.sent == 1 && a.eth.last == b.eth.last);
    return 0;
}
