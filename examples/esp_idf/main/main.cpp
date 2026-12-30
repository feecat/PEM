// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
// Compile/link smoke test only. No driver, network configuration or traffic.
#include "pem_platform.hpp"
#include "device_config.hpp"
#include "lwip/netif.h"

static_assert(__cplusplus == 201703L, "Compile the smoke example in C++17 mode");

extern "C" void app_main() {
    using namespace pem_example::config;
    static netif nic{};
    static pem::LwipEthernetPort ethernet(nic);
    static pem::LwipTcpPort tcp;
    static pem::LwipUdpPort udp;
    static pem::IoBuffer<PEM_INPUT_BYTES, PEM_OUTPUT_BYTES> io{};
#if PEM_ENABLE_MODBUSTCP
    static std::uint8_t staging[PEM_OUTPUT_BYTES]{};
    static pem::ModbusTcpServer modbus(tcp, {{{}, PEM_MB_PORT}, PEM_MB_UNIT_ID},
                                       {staging, sizeof staging});
#endif
#if PEM_ENABLE_ETHERNETIP
    static pem::EtherNetIpServer eip(tcp, udp, make_ethernetip_config());
#endif
#if PEM_ENABLE_PROFINET
    static pem::ProfinetServer profinet(ethernet, udp, make_profinet_config());
#endif
    static pem::NetworkConfig network;
    auto id = make_identity();
    id.mac = {0x02, 0, 0, 0, 0, 1};
    static pem::Device device(id, ethernet, network, io.inputs(), io.outputs());
    if (!device.set_byte_swap(PEM_BYTE_SWAP != 0)) return;
    // The real board application must pass a live netif and configure link events.
#if PEM_ENABLE_PROFINET
    device.select(&profinet, 0);
#elif PEM_ENABLE_ETHERNETIP
    device.select(&eip, 0);
#elif PEM_ENABLE_MODBUSTCP
    device.select(&modbus, 0);
#else
    (void)tcp;
    (void)udp;
#endif
#if PEM_ENABLE_MODBUSTCP
    (void)modbus;
#endif
#if PEM_ENABLE_ETHERNETIP
    (void)eip;
#endif
    device.poll(0);
}
