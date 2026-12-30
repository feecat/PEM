# PEM

[简体中文](README.zh-CN.md) · [MIT License](LICENSE)

PEM is a lightweight, zero-allocation C++17 industrial Ethernet device library with no OS headers in its core. It supports PROFINET (DCP / IO), EtherNet/IP, and Modbus TCP over one shared input/output buffer. For scanning devices and assigning names or IPs over DCP, try [ProfinetScanner](https://github.com/feecat/ProfinetScanner).

## Supported Protocols

| Module | Summary |
| --- | --- |
| **PROFINET DCP** | Identify (all / exact name), Get, single-block Set (name, IP, Signal LED blink, reset), single 802.1Q VLAN tag. |
| **PROFINET IO** | Single-slot CC-A device (`ProfinetServer`, 1–1440 B/dir, with I&M0) and GSDML V2.4 generator. |
| **EtherNet/IP** | Exclusive Owner adapter (`EtherNetIpServer`, 1–500 B/dir, TCP 44818 + UDP 2222) and EDS generator. |
| **Modbus TCP** | Single-client server (`ModbusTcpServer`, FC03/04/06/16, writer timeout, idle disconnect, optional staged commit; even byte counts). |

## Layout & Integration

- [pem.hpp](pem.hpp) + [pem.cpp](pem.cpp): portable core and all built-in protocol servers; sufficient on their own with custom ports.
- [pem_platform.hpp](pem_platform.hpp) + `platform/`: built-in adapters for Windows (Winsock2 + Npcap), Linux (POSIX + `AF_PACKET`), and lwIP.
- [examples/pem_config.hpp](examples/pem_config.hpp): sample product config shared by the examples and `tools/generate.py`.

**CMake**

```cmake
add_subdirectory(PEM)
target_link_libraries(my_device PRIVATE pem::pem)
if(WIN32)
    target_link_libraries(my_device PRIVATE ws2_32 iphlpapi)
endif()
```

- Toggle protocols with `PEM_ENABLE_PROFINET`, `PEM_ENABLE_ETHERNETIP`, and `PEM_ENABLE_MODBUSTCP` (all off leaves a standalone DCP responder).
- ESP-IDF selects lwIP automatically. For other lwIP projects, define `PEM_PLATFORM_LWIP` (or configure `PEM_WITH_LWIP` / `PEM_WITH_LWIP_SOCKETS`) and include `pem_platform.hpp` before `lwip/sockets.h`.

## Quick Start

```cpp
#include "pem_platform.hpp"

pem::NetworkConfig network; // read-only by default; override apply() / on_dcp_signal() as needed
pem::IoBuffer<256, 256> io; // shared across all process buses
pem::ProfinetServer profinet(ethernet, udp);
pem::EtherNetIpServer eip(tcp, udp, eip_cfg);
pem::ModbusTcpServer modbus(tcp, mb_cfg);

pem::Device device(id, ethernet, network, io.inputs(), io.outputs());
device.select(&profinet, now); // choose &profinet, &eip, &modbus, or nullptr (DCP only)
device.set_link(link_up, now); // call at startup and on link changes
```

Run `Device` in a single event loop with monotonic microsecond timestamps (`now`; see [examples/desktop.cpp](examples/desktop.cpp)): feed incoming L2 frames to `device.receive(frame, now)`, call `device.poll(now)` regularly (1 ms recommended, not exceeding the cycle time), call `publish_inputs()` for fresh PLC inputs, and check `image().outputs_valid()` before reading outputs.

Built-in drivers follow the device's IPv4 address automatically: with no IP only DCP runs, and the selected driver starts once an IP is assigned via DCP or `sync_local_ip()` (explicit bind addresses remain fixed).

## Key Functions

### Device & Process Data (`pem::Device` / `pem::IoBuffer`)

| Function | Purpose |
| --- | --- |
| `io.inputs()` / `io.outputs()` | Mutable buffer views passed to `Device` (PLC perspective: `inputs` = device → PLC, `outputs` = PLC → device). |
| `device.valid()` | Checks buffer non-overlap and identity validity (MAC, station name, IP suite). |
| `device.select(driver, now)` | Selects or switches the active process driver (`&profinet` / `&eip` / `&modbus`), or `nullptr` for DCP only. |
| `device.set_link(up, now)` | Reports link state changes; link-down stops the driver and zeroes outputs. |
| `device.receive(frame, now)` | Feeds an incoming L2 Ethernet frame; returns `true` if consumed by PEM, `false` to pass to the host stack. |
| `device.poll(now)` | Advances protocol state machines, cyclic TX, delayed DCP replies, and watchdogs; call regularly even when idle. |
| `device.publish_inputs(bytes)` | Publishes a complete snapshot of device inputs for the PLC. |
| `device.image()` | Accesses the process image: check `outputs_valid()` before reading `outputs()` (cleared on timeout or link loss). |
| `device.status()` | Returns selected bus, link state, connection state, output ownership, and error counters. |
| `device.set_byte_swap(enabled)` | Toggles global 16-bit word byte swapping while stopped (even byte lengths required); use `swap16`/`swap32`/`swap64`/`swap_words32` for mixed layouts. |

### DCP & Network Config (`pem::Device` / `pem::NetworkConfig`)

| Function | Purpose |
| --- | --- |
| `device.set_dcp_write_enabled(en)` | Enables or disables DCP configuration writes (on by default; automatically rejected while a controller is driving outputs, and requires `NetworkConfig::apply()` to return `true`). |
| `device.sync_local_ip(ip, now)` | Notifies PEM after DHCP or external code changes the host IP, restarting the driver if needed. |
| `NetworkConfig::apply(change)` | Called on DCP rename, IP set, or reset requests; return `true` only after committing the change (defaults to `false`). |
| `NetworkConfig::on_dcp_signal()` | Called on DCP Signal (LED blink) requests; always allowed regardless of the write lock. |

### Platform Adapters (`platform/`)

| Function | Purpose |
| --- | --- |
| `WindowsEthernetPort` / `LinuxEthernetPort::enumerate(cb)` | Enumerates local Ethernet adapters via callback (`id`, MAC, IP, link state). |
| `open(id, identity, filter)` | Opens the adapter and fills MAC/IP; pass `EthernetFilter::profinet` for PROFINET or default `dcp_only` for DCP. |
| `local_ip(ip)` | Reads the current adapter IPv4 settings (useful with `device.sync_local_ip()`). |
| `receive(buf)` / `link_up()` | Nonblocking read of one matching L2 frame / queries current link status. |
| `LwipEthernetPort::input(pbuf, device, now)` | Intercepts L2 frames before `netif->input`; `true` means consumed and freed, `false` leaves ownership with the caller. |

## Generating GSDML & EDS

Edit your `pem_config.hpp` and run (writes to `generated/` by default):

```sh
python tools/generate.py --hpp pem_config.hpp
```

Pass `gsdml` or `eds` for a single format (see `python tools/generate.py --help` for all options). CMake generates files for enabled protocols: use `-DPEM_GENERATE_DEVICE_FILES=ON` for standalone builds, or call `pem_generate_device_files(HEADER pem_config.hpp OUTPUT generated)` after `add_subdirectory(PEM)`.

## Building, Testing & Examples

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

On Windows with VS 2022, you can run `.\tools\test.ps1`. The desktop example supports `--bus dcp | modbus | eip | profinet` and echoes outputs back to inputs:

```powershell
# Windows (L2 requires Npcap)
.\build\Release\pem_windows.exe --list
.\build\Release\pem_windows.exe --tcp-only
.\build\Release\pem_windows.exe --interface 12 --bus profinet
```

```sh
# Linux (L2 requires CAP_NET_RAW or sudo)
./build/pem_linux --list
./build/pem_linux --tcp-only
sudo ./build/pem_linux --interface eth0 --bus profinet
```

## Notes

PEM is MIT-licensed and written from scratch without bundled third-party stacks (Npcap, lwIP, and ESP-IDF remain under their own licenses). Formal PI/ODVA certification has not been performed—verify interoperability and timing on real hardware before shipping.
