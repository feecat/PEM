// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
// Offline DCP example. The fake MAC only inspects a frame. No network I/O.
#include "pem.hpp"

#include <cstdio>
#include <cstring>

class CapturePort final : public pem::EthernetPort {
  public:
    bool got_reply{};
    bool send(pem::Bytes frame) noexcept override {
        got_reply = frame.size >= 26 && frame.data[14] == 0xfe && frame.data[15] == 0xff &&
                    frame.data[16] == 5 && frame.data[17] == 1;
        std::printf("DCP Identify response: %zu bytes\n", frame.size);
        return got_reply;
    }
};

int main() {
    CapturePort ethernet;
    pem::NetworkConfig network;
    pem::Identity id{};
    id.mac = {0x02, 0, 0, 0, 0, 1};
    id.vendor_id = 0xffff; // test fixture only
    id.device_id = 1;
    std::memcpy(id.product.data(), "PEM demo", 9);
    std::memcpy(id.station.data(), "demo-1", 7);
    std::uint8_t in[16]{}, out[16]{};
    pem::Device device(id, ethernet, network, {in, sizeof in}, {out, sizeof out});
    if (!device.set_link(true, 0)) return 1;

    // No IP, no process driver. The reply is delayed by the response factor.
    const std::uint8_t query[]{1,    14, 207, 0, 0, 0, 2, 0, 0, 0, 0, 2,    0x88, 0x92, 0xfe,
                               0xfe, 5,  0,   0, 0, 0, 1, 0, 2, 0, 4, 0xff, 0xff, 0,    0};
    if (!device.receive({query, sizeof query}, 0)) return 2;
    device.poll(10'000);
    return ethernet.got_reply && !device.status().driver_running ? 0 : 3;
}
