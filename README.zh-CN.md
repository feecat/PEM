# PEM

[English](README.md) · [MIT 协议](LICENSE)

PEM 是一个轻量的 C++17 工业以太网从站库，零堆分配、不依赖系统头文件。支持 PROFINET（DCP / IO）、EtherNet/IP 和 Modbus TCP，所有总线共用同一组输入/输出数组。推荐使用 [ProfinetScanner](https://github.com/feecat/ProfinetScanner) 进行扫描和分配 IP。

## 支持的协议

| 模块 | 说明 |
| --- | --- |
| **PROFINET DCP** | Identify（全量/按站名）、Get、单块 Set（站名、IP、闪灯定位、复位）、单层 VLAN。 |
| **PROFINET IO** | 单槽 CC-A 从站（`ProfinetServer`，每方向 1–1440 字节，含 I&M0）及 GSDML V2.4 生成脚本。 |
| **EtherNet/IP** | 独占控制从站（`EtherNetIpServer`，每方向 1–500 字节，TCP 44818 + UDP 2222）及 EDS 生成脚本。 |
| **Modbus TCP** | 单客户端（`ModbusTcpServer`，FC03/04/06/16，写超时、空闲断连、可选原子提交，长度须为偶数）。 |

## 目录与接入

- [pem.hpp](pem.hpp) + [pem.cpp](pem.cpp)：核心库与全部内置协议，自定义网口只需这两个文件。
- [pem_platform.hpp](pem_platform.hpp) + `platform/`：Windows（Winsock2 + Npcap）、Linux（POSIX + `AF_PACKET`）、lwIP 平台适配。
- [examples/pem_config.hpp](examples/pem_config.hpp)：示例与描述文件生成器共用的配置模板。

**CMake 引入**

```cmake
add_subdirectory(PEM)
target_link_libraries(my_device PRIVATE pem::pem)
if(WIN32)
    target_link_libraries(my_device PRIVATE ws2_32 iphlpapi)
endif()
```

- 通过 `PEM_ENABLE_PROFINET`、`PEM_ENABLE_ETHERNETIP`、`PEM_ENABLE_MODBUSTCP` 按需开关协议（全关即为纯 DCP）。
- ESP-IDF 自动启用 lwIP；其他 lwIP 工程在包含 `pem_platform.hpp` 前定义 `PEM_PLATFORM_LWIP`（或配置 `PEM_WITH_LWIP` / `PEM_WITH_LWIP_SOCKETS`），且务必先包含 `pem_platform.hpp` 再包含 `lwip/sockets.h`。

## 快速上手

```cpp
#include "pem_platform.hpp"

pem::NetworkConfig network; // 默认只读，可继承重写 apply() / on_dcp_signal()
pem::IoBuffer<256, 256> io; // 所有总线共用这一组输入/输出数组
pem::ProfinetServer profinet(ethernet, udp);
pem::EtherNetIpServer eip(tcp, udp, eip_cfg);
pem::ModbusTcpServer modbus(tcp, mb_cfg);

pem::Device device(id, ethernet, network, io.inputs(), io.outputs());
device.select(&profinet, now); // 可选 &profinet / &eip / &modbus / nullptr（仅 DCP）
device.set_link(link_up, now); // 启动及网口链路变化时调用
```

主循环（单线程调用，传单调递增微秒时间戳 `now`，完整代码见 [examples/desktop.cpp](examples/desktop.cpp)）：收到的二层帧交给 `device.receive(frame, now)`，定时调用 `device.poll(now)`（建议 1 ms，不超过通信周期），用 `publish_inputs()` 更新发往 PLC 的数据，读来自 PLC 的输出前先检查 `image().outputs_valid()`。

内置驱动默认跟随设备 IPv4 自动启停：无 IP 时仅运行 DCP，DCP 设址或调用 `sync_local_ip()` 后自动启动（显式指定绑定地址则保持固定）。

## 主要函数说明

### 设备与过程数据（`pem::Device` / `pem::IoBuffer`）

| 函数 | 用途 |
| --- | --- |
| `io.inputs()` / `io.outputs()` | 获取传给 `Device` 构造函数的输入/输出缓冲区视图（方向以 PLC 视角为准：`inputs` 发往 PLC，`outputs` 来自 PLC）。 |
| `device.valid()` | 校验构造参数（缓冲区是否重叠、MAC/站名/IP 套件是否合法）。 |
| `device.select(driver, now)` | 选择或切换当前过程协议（`&profinet` / `&eip` / `&modbus`），传 `nullptr` 停掉过程协议仅保留 DCP。 |
| `device.set_link(up, now)` | 上报网口链路通断；断链会自动停止驱动并清空输出。 |
| `device.receive(frame, now)` | 喂入收到的二层以太网帧；返回 `true` 表示已由 PEM 消费，返回 `false` 时交回常规协议栈。 |
| `device.poll(now)` | 驱动协议状态机、周期发送、DCP 延迟应答与超时看门狗，即使无收包也需持续调用。 |
| `device.publish_inputs(bytes)` | 发布新一帧完整的设备输入数据供 PLC 读取。 |
| `device.image()` | 访问过程映像：先查 `outputs_valid()`，有效时再读 `outputs()`（超时或断链会自动清零）。 |
| `device.status()` | 查询当前选中总线、链路状态、连接状态、输出控制权及失败计数。 |
| `device.set_byte_swap(enabled)` | 停驱状态下开关全局 16 位字节序交换（双向长度须为偶数）；混合结构可用 `swap16`/`swap32`/`swap64`/`swap_words32`。 |

### DCP 与网络配置（`pem::Device` / `pem::NetworkConfig`）

| 函数 | 用途 |
| --- | --- |
| `device.set_dcp_write_enabled(en)` | 打开或关闭 DCP 写入权限（默认打开；主站在线控制期间自动拒绝，最终需 `NetworkConfig::apply()` 返回 `true`）。 |
| `device.sync_local_ip(ip, now)` | 当 DHCP 或应用层外部修改了本机 IP 时，同步更新 PEM 内部地址并按需重启驱动。 |
| `NetworkConfig::apply(change)` | 收到 DCP 改站名、改 IP 或复位请求时回调；实际生效并持久化后返回 `true`，默认只读返回 `false`。 |
| `NetworkConfig::on_dcp_signal()` | 收到 DCP 闪灯定位（Signal）请求时回调，不受写入锁限制。 |

### 平台适配接口（`platform/`）

| 函数 | 用途 |
| --- | --- |
| `WindowsEthernetPort` / `LinuxEthernetPort::enumerate(cb)` | 通过回调枚举本机以太网口（返回 `id`、MAC、IP、链路状态）。 |
| `open(id, identity, filter)` | 打开指定网口并填充 MAC/IP；运行 PROFINET 时传 `EthernetFilter::profinet`，仅 DCP 用默认 `dcp_only`。 |
| `local_ip(ip)` | 读取当前网卡 IPv4 配置（可配合 `device.sync_local_ip()` 定时同步）。 |
| `receive(buf)` / `link_up()` | 非阻塞读取一帧匹配的二层报文 / 查询当前物理链路状态。 |
| `LwipEthernetPort::input(pbuf, device, now)` | 在 `netif->input` 前拦截二层帧；返回 `true` 表示已消费并释放 `pbuf`，返回 `false` 时由调用方继续处理。 |

## 生成 GSDML 与 EDS

修改你的 `pem_config.hpp` 后执行（默认输出到 `generated/`）：

```sh
python tools/generate.py --hpp pem_config.hpp
```

可加 `gsdml` 或 `eds` 单独生成，更多参数见 `python tools/generate.py --help`。CMake 会按已启用的协议自动生成：独立构建传 `-DPEM_GENERATE_DEVICE_FILES=ON`，子项目在 `add_subdirectory(PEM)` 后调用 `pem_generate_device_files(HEADER pem_config.hpp OUTPUT generated)`。

## 编译、测试与示例

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Windows + VS 2022 可直接运行 `.\tools\test.ps1`。桌面示例支持 `--bus dcp | modbus | eip | profinet`（收到输出自动回环到输入）：

```powershell
# Windows（二层功能需安装 Npcap）
.\build\Release\pem_windows.exe --list
.\build\Release\pem_windows.exe --tcp-only
.\build\Release\pem_windows.exe --interface 12 --bus profinet
```

```sh
# Linux（二层功能需 CAP_NET_RAW 或 sudo）
./build/pem_linux --list
./build/pem_linux --tcp-only
sudo ./build/pem_linux --interface eth0 --bus profinet
```

## 说明

PEM 采用 MIT 许可，协议逻辑为自主实现，不包含第三方协议栈（Npcap / lwIP / ESP-IDF 遵循各自许可）。目前尚未进行 PI/ODVA 官方认证，量产前请在真实 PLC 和硬件环境中充分验证。
