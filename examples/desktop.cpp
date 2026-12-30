// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#include "pem_platform.hpp"
#include "device_config.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <thread>

using namespace pem_example::config;

namespace {
#if defined(PEM_PLATFORM_WINDOWS)
using Ethernet = pem::WindowsEthernetPort;
#elif defined(PEM_PLATFORM_LINUX)
using Ethernet = pem::LinuxEthernetPort;
#else
#error "The desktop example requires the Windows or Linux adapter"
#endif

volatile std::sig_atomic_t interrupted = 0;
void interrupt(int) { interrupted = 1; }

bool list_interfaces() {
    bool listed = false;
    const bool ok = Ethernet::enumerate([&](const pem::EthernetInterface& nic) {
        const auto& m = nic.mac;
        const auto& ip = nic.ip;
        if (nic.guid && *nic.guid) {
            std::printf("%s  %s  %-4s  %02x:%02x:%02x:%02x:%02x:%02x  %u.%u.%u.%u  %s\n", nic.id,
                        nic.guid, nic.up ? "up" : "down", m[0], m[1], m[2], m[3], m[4], m[5], ip[0],
                        ip[1], ip[2], ip[3], nic.name ? nic.name : "");
        } else {
            std::printf("%-16s %-4s %02x:%02x:%02x:%02x:%02x:%02x  %u.%u.%u.%u\n", nic.id,
                        nic.up ? "up" : "down", m[0], m[1], m[2], m[3], m[4], m[5], ip[0], ip[1],
                        ip[2], ip[3]);
        }
        listed = true;
    });
    if (!ok) {
        std::fputs("Failed to query Ethernet interfaces.\n", stderr);
        return false;
    }
    if (!listed) std::fputs("No Ethernet interfaces found.\n", stderr);
    return listed;
}

class ReadOnly final : public pem::NetworkConfig {
    void on_dcp_signal() noexcept override { std::puts("DCP Signal received"); }
};

void usage(const char* app) {
    std::printf("Usage:\n  %s --list\n  %s --interface ID [--bus dcp]\n", app, app);
#if PEM_ENABLE_MODBUSTCP
    std::printf("  %s --interface ID --bus modbus [--port PORT]\n"
                "  %s --tcp-only [--port PORT]   (127.0.0.1, no DCP)\n",
                app, app);
#endif
#if PEM_ENABLE_ETHERNETIP
    std::printf("  %s --interface ID --bus eip\n", app);
#endif
#if PEM_ENABLE_PROFINET
    std::printf("  %s --interface ID --bus profinet\n", app);
#endif
#ifdef PEM_PLATFORM_WINDOWS
    std::printf("  %s --check-npcap\nID is an interface index or {GUID}.\n", app);
#else
    std::puts("ID is a Linux interface name. L2 Ethernet requires CAP_NET_RAW.");
#endif
#if PEM_ENABLE_MODBUSTCP
    std::printf("Modbus defaults to port %u and unit %u.\n", unsigned(PEM_MB_PORT),
                unsigned(PEM_MB_UNIT_ID));
#endif
    std::puts("DCP is read-only. Use an isolated test network. Ctrl+C stops the example.");
}

struct Options {
    const char* nic{};
    bool loopback{};
    pem::Bus bus{pem::Bus::none};
    std::uint16_t port{PEM_MB_PORT};
};

bool parse(int argc, char** argv, Options& opt) {
    bool bus_set{}, port_set{};
    for (int i = 1; i < argc; ++i) {
        const auto is = [&](const char* s) { return std::strcmp(argv[i], s) == 0; };
        if (is("--interface") && !opt.nic && i + 1 < argc) {
            opt.nic = argv[++i];
            if (!*opt.nic || *opt.nic == '-') return false;
        } else if (is("--tcp-only") && !opt.loopback) {
            opt.loopback = true;
        } else if (is("--bus") && !bus_set && i + 1 < argc) {
            bus_set = true;
            ++i;
            if (is("modbus"))
                opt.bus = pem::Bus::modbus_tcp;
            else if (is("eip"))
                opt.bus = pem::Bus::ethernet_ip;
            else if (is("profinet"))
                opt.bus = pem::Bus::profinet;
            else if (!is("dcp"))
                return false;
        } else if (is("--port") && !port_set && i + 1 < argc) {
            port_set = true;
            unsigned value{};
            for (const char* c = argv[++i]; *c; ++c) {
                if (*c < '0' || *c > '9') return false;
                value = value * 10 + static_cast<unsigned>(*c - '0');
                if (value > 65535) return false;
            }
            if (!value) return false;
            opt.port = static_cast<std::uint16_t>(value);
        } else {
            return false;
        }
    }
    if (opt.loopback) {
        if (opt.nic || bus_set) return false;
        opt.bus = pem::Bus::modbus_tcp;
    }
    if (!(opt.nic || opt.loopback)) return false;
    if (port_set && opt.bus != pem::Bus::modbus_tcp) return false;
    if (opt.bus == pem::Bus::modbus_tcp && !PEM_ENABLE_MODBUSTCP) return false;
    if (opt.bus == pem::Bus::ethernet_ip && !PEM_ENABLE_ETHERNETIP) return false;
    if (opt.bus == pem::Bus::profinet && !PEM_ENABLE_PROFINET) return false;
    return true;
}

const char* bus_label(pem::Bus bus) {
    switch (bus) {
    case pem::Bus::modbus_tcp:
        return "Modbus";
    case pem::Bus::ethernet_ip:
        return "EtherNet/IP";
    case pem::Bus::profinet:
        return "PROFINET";
    default:
        return "Driver";
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 1 || (argc == 2 && std::strcmp(argv[1], "--help") == 0)) {
        usage(argv[0]);
        return 0;
    }
    if (argc == 2 && std::strcmp(argv[1], "--list") == 0) return list_interfaces() ? 0 : 1;
#ifdef PEM_PLATFORM_WINDOWS
    if (argc == 2 && std::strcmp(argv[1], "--check-npcap") == 0) {
        const bool ok = Ethernet::npcap_available();
        std::puts(ok ? "Npcap runtime loaded (offline check)." : "Npcap runtime unavailable.");
        return ok ? 0 : 1;
    }
#endif
    Options opt;
    if (!parse(argc, argv, opt)) {
        usage(argv[0]);
        return 2;
    }

    Ethernet ethernet;
    ReadOnly network;
    auto id = make_identity();
    std::memcpy(id.station.data(), "pem-demo", sizeof("pem-demo"));
    if (opt.loopback) {
        id.mac = {2, 0, 0, 0, 0, 1}; // No raw port is opened in this mode.
    } else {
        const auto filter = opt.bus == pem::Bus::profinet ? pem::EthernetFilter::profinet
                                                          : pem::EthernetFilter::dcp_only;
        if (!ethernet.open(opt.nic, id, filter)) {
            std::fprintf(stderr, "Interface open failed: %s\n", ethernet.error());
            return 1;
        }
    }

    // One shared input/output array pair for every bus.
    pem::IoBuffer<PEM_INPUT_BYTES, PEM_OUTPUT_BYTES> io{};
#if PEM_ENABLE_MODBUSTCP || PEM_ENABLE_ETHERNETIP
    pem::DesktopTcpPort tcp;
#endif
#if PEM_ENABLE_ETHERNETIP || PEM_ENABLE_PROFINET
    pem::DesktopUdpPort udp_io;
#endif
#if PEM_ENABLE_ETHERNETIP
    pem::DesktopUdpPort udp_discovery;
#endif

#if PEM_ENABLE_MODBUSTCP
    pem::ModbusTcpConfig mb_config{};
    mb_config.unit_id = std::uint8_t{PEM_MB_UNIT_ID};
    mb_config.local.port = opt.port;
    if (opt.loopback) mb_config.local.address = {127, 0, 0, 1};
    std::uint8_t staging[PEM_OUTPUT_BYTES]{};
    pem::ModbusTcpServer modbus(tcp, mb_config, {staging, sizeof staging});
#endif
#if PEM_ENABLE_ETHERNETIP
    pem::EtherNetIpServer eip(tcp, udp_io, make_ethernetip_config(), &udp_discovery);
#endif
#if PEM_ENABLE_PROFINET
    pem::ProfinetServer profinet(ethernet, udp_io, make_profinet_config());
#endif

    pem::Device device(id, ethernet, network, io.inputs(), io.outputs());
    if (!device.valid()) {
        std::fputs("Invalid MAC address or IP configuration.\n", stderr);
        return 1;
    }
    if (!device.set_byte_swap(PEM_BYTE_SWAP != 0)) return 1;

    // Echo outputs back into inputs so any bus can verify round-trip data.
    const auto echo = [&] {
        constexpr auto count =
            PEM_INPUT_BYTES < PEM_OUTPUT_BYTES ? PEM_INPUT_BYTES : PEM_OUTPUT_BYTES;
        std::memcpy(io.input_storage.data(), io.output_storage.data(), count);
        device.publish_inputs(io.input_view());
    };
    echo();

#if PEM_ENABLE_MODBUSTCP
    if (opt.bus == pem::Bus::modbus_tcp) {
        if constexpr ((PEM_INPUT_BYTES | PEM_OUTPUT_BYTES) & 1u) {
            std::fputs("Modbus requires complete 16-bit registers.\n", stderr);
            return 1;
        }
        if (!device.select(&modbus, 0)) return 1;
        std::printf("Modbus TCP %s:%u, unit %u, %zu input / %zu holding registers\n",
                    opt.loopback ? "127.0.0.1" : opt.nic,
                    unsigned(opt.port), unsigned(mb_config.unit_id), std::size_t(PEM_INPUT_BYTES / 2),
                    std::size_t(PEM_OUTPUT_BYTES / 2));
    }
#endif
#if PEM_ENABLE_ETHERNETIP
    if (opt.bus == pem::Bus::ethernet_ip) {
        if (!device.select(&eip, 0)) return 1;
        std::printf("EtherNet/IP 44818 (UDP 2222), %zu in / %zu out bytes\n",
                    std::size_t(PEM_INPUT_BYTES), std::size_t(PEM_OUTPUT_BYTES));
    }
#endif
#if PEM_ENABLE_PROFINET
    if (opt.bus == pem::Bus::profinet) {
        if (!device.select(&profinet, 0)) return 1;
        std::printf("PROFINET IO 34964, %zu in / %zu out bytes\n",
                    std::size_t(PEM_INPUT_BYTES), std::size_t(PEM_OUTPUT_BYTES));
    }
#endif
    if (!opt.loopback) std::puts("DCP enabled for pem-demo. Network changes are locked.");

    std::signal(SIGINT, interrupt);
    std::signal(SIGTERM, interrupt);
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    std::uint64_t next_check{};
    std::uint8_t frame[pem::max_frame_size]{};
    bool running{};
    while (!interrupted) {
        const auto now = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - start).count());
        if (now >= next_check) {
            const bool up = opt.loopback || ethernet.link_up();
            pem::IpSuite ip{};
            if (up && !opt.loopback && ethernet.local_ip(ip)) {
                const auto& a = ip.address;
                if (!next_check || a != device.identity().ip.address) {
                    if (a == pem::Ipv4Address{}) std::puts("No IPv4 address. DCP only.");
                    else std::printf("IPv4 %u.%u.%u.%u\n", a[0], a[1], a[2], a[3]);
                }
                device.sync_local_ip(ip, now);
            }
            if (next_check == 0 || up != device.status().link_up) {
                if (!device.set_link(up, now)) {
                    std::fprintf(stderr, "%s start failed. Check the address and ports.\n",
                                 bus_label(opt.bus));
                    if (opt.loopback) return 1;
                    std::fprintf(stderr, "DCP stays active. Retrying %s.\n", bus_label(opt.bus));
                }
                std::puts(up ? "Link up" : "Link down");
            }
            next_check = now + 500'000;
        }
        if (!opt.loopback && device.status().link_up) {
            // Bound the RX work so that timeouts and delayed DCP replies are serviced.
            for (unsigned i = 0; i < 32; ++i) {
                const auto rx = ethernet.receive({frame, sizeof frame});
                if (rx.status == pem::IoStatus::would_block) break;
                if (rx.status != pem::IoStatus::ok) {
                    std::fprintf(stderr, "Receive failed: %s\n", ethernet.error());
                    return 1;
                }
                device.receive({frame, rx.size}, now);
            }
        }
        device.poll(now);
        // Invalidated outputs are zeroed by ProcessImage. Echo the current image back.
        echo();
        if (device.status().driver_running != running) {
            running = device.status().driver_running;
            std::printf("%s %s\n", bus_label(opt.bus), running ? "listening" : "stopped");
            std::fflush(stdout);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return 0;
}
