// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// Supply the same settings to every translation unit, including pem.cpp.
// DCP remains available with all process protocols disabled.
#ifndef PEM_ENABLE_PROFINET
#define PEM_ENABLE_PROFINET 1
#endif
#ifndef PEM_ENABLE_ETHERNETIP
#define PEM_ENABLE_ETHERNETIP 1
#endif
#ifndef PEM_ENABLE_MODBUSTCP
#define PEM_ENABLE_MODBUSTCP 1
#endif

namespace pem {

inline constexpr std::string_view version = "0.4.0";

// Basic types -----------------------------------------------------------------

// Views borrow storage. A null pointer is only valid for an empty range.
struct Bytes {
    const std::uint8_t* data{};
    std::size_t size{};
};

struct MutableBytes {
    std::uint8_t* data{};
    std::size_t size{};
};

using MacAddress = std::array<std::uint8_t, 6>;
using Ipv4Address = std::array<std::uint8_t, 4>;

struct Endpoint {
    Ipv4Address address{}; // Wire order
    std::uint16_t port{};  // Host order
};

enum class IoStatus { ok, would_block, closed, error };
struct IoResult {
    IoStatus status{IoStatus::error};
    std::size_t size{};
};

enum class Bus { none, profinet, ethernet_ip, modbus_tcp };

struct IpSuite {
    Ipv4Address address{}, mask{}, gateway{};
};

struct Identity {
    MacAddress mac{};
    std::uint16_t vendor_id{}, device_id{};
    std::array<char, 64> product{};
    std::array<char, 241> station{};
    IpSuite ip{};
};

struct NetworkChange {
    bool set_station{}, set_ip{}, reset{}, permanent{};
    std::array<char, 241> station{};
    IpSuite ip{};
};

// Byte order utilities --------------------------------------------------------

constexpr std::uint16_t bswap16(std::uint16_t v) noexcept {
    return static_cast<std::uint16_t>((v >> 8) | (v << 8));
}

constexpr std::uint32_t bswap32(std::uint32_t v) noexcept {
    return (static_cast<std::uint32_t>(bswap16(static_cast<std::uint16_t>(v))) << 16) |
           bswap16(static_cast<std::uint16_t>(v >> 16));
}

constexpr std::uint64_t bswap64(std::uint64_t v) noexcept {
    return (static_cast<std::uint64_t>(bswap32(static_cast<std::uint32_t>(v))) << 32) |
           bswap32(static_cast<std::uint32_t>(v >> 32));
}

namespace endian_detail {
// XOR 1, 3, 7 reverses bytes in each element. XOR 2 exchanges 16-bit words.
template <std::size_t Width, std::size_t Mask>
inline bool permute(void* buffer, std::size_t bytes) noexcept {
    static_assert(Mask < Width);
    if ((!buffer && bytes) || bytes % Width) return false;
    auto* p = static_cast<unsigned char*>(buffer);
    for (std::size_t offset = 0; offset < bytes; offset += Width) {
        for (std::size_t i = 0; i < Width; ++i) {
            const auto j = i ^ Mask;
            if (i < j) {
                const auto temp = p[offset + i];
                p[offset + i] = p[offset + j];
                p[offset + j] = temp;
            }
        }
    }
    return true;
}
} // namespace endian_detail

// Lengths are in bytes. Buffers may be unaligned. Invalid ranges are left intact.
inline bool swap16(void* data, std::size_t bytes) noexcept {
    return endian_detail::permute<2, 1>(data, bytes);
}
inline bool swap32(void* data, std::size_t bytes) noexcept {
    return endian_detail::permute<4, 3>(data, bytes);
}
inline bool swap64(void* data, std::size_t bytes) noexcept {
    return endian_detail::permute<8, 7>(data, bytes);
}
inline bool swap_words32(void* data, std::size_t bytes) noexcept {
    return endian_detail::permute<4, 2>(data, bytes);
}

// Network interfaces ----------------------------------------------------------

inline constexpr std::size_t max_frame_size = 1518; // One 802.1Q tag, no FCS

struct EthernetHeader {
    std::uint16_t ether_type{};
    std::size_t payload_offset{};
};

inline EthernetHeader ethernet_header(Bytes bytes) noexcept {
    if (!bytes.data || bytes.size < 14) return {};
    const auto read = [bytes](std::size_t i) {
        return static_cast<std::uint16_t>((static_cast<unsigned>(bytes.data[i]) << 8) |
                                          bytes.data[i + 1]);
    };
    if (read(12) != 0x8100) return {read(12), 14};
    if (bytes.size < 18) return {};
    return {read(16), 18};
}

// Can operate on a short prefix, including the complete Ethernet header.
inline bool fieldbus_frame(Bytes prefix) noexcept {
    const auto type = ethernet_header(prefix).ether_type;
    return type == 0x8892 || type == 0x88cc;
}

class EthernetPort {
  public:
    virtual ~EthernetPort() = default;
    // Consume synchronously or copy before returning. MAC header included, no FCS.
    virtual bool send(Bytes frame) noexcept = 0;
};

class TcpPort {
  public:
    virtual ~TcpPort() = default;
    virtual bool listen(Endpoint local) noexcept = 0;
    virtual IoStatus accept() noexcept = 0;
    virtual Endpoint peer_endpoint() const noexcept { return {}; }
    virtual IoResult receive(MutableBytes destination) noexcept = 0;
    virtual IoResult send(Bytes source) noexcept = 0;
    virtual void close_client() noexcept = 0;
    virtual void stop() noexcept = 0;
};

class UdpPort {
  public:
    virtual ~UdpPort() = default;
    virtual bool bind(Endpoint local) noexcept = 0;
    virtual bool bind_discovery(Endpoint local) noexcept { return bind(local); }
    virtual IoResult receive(MutableBytes destination, Endpoint& peer) noexcept = 0;
    virtual IoResult send(Bytes source, Endpoint peer) noexcept = 0;
    virtual void stop() noexcept = 0;
};

class NetworkConfig {
  public:
    virtual ~NetworkConfig() = default;
    // Read-only by default. Return true only after committing the entire change.
    virtual bool apply(const NetworkChange&) noexcept { return false; }
    virtual void on_dcp_signal() noexcept {}
};

#if PEM_ENABLE_MODBUSTCP || PEM_ENABLE_ETHERNETIP
namespace detail {
// Shared nonblocking single-client TCP framing helper.
struct TcpStream {
    bool connected{};
    std::size_t rx_len{}, tx_len{}, tx_sent{};
    std::uint64_t activity_us{};

    bool idle_expired(std::uint64_t now_us, std::uint64_t timeout_us) const noexcept;
    template <std::size_t N, class FrameSize>
    IoStatus receive_frame(TcpPort& port, std::array<std::uint8_t, N>& buf, std::uint64_t now_us,
                           std::size_t prefix, FrameSize frame_size) noexcept;
    bool send_pending(TcpPort& port, const std::uint8_t* buf, std::uint64_t now_us) noexcept;
    void close(TcpPort& port) noexcept;
};
} // namespace detail
#endif

// Process image ---------------------------------------------------------------

// Fixed-size input/output byte arrays shared across all process buses.
template <std::size_t InputBytes, std::size_t OutputBytes> struct IoBuffer {
    static constexpr std::size_t input_size = InputBytes;
    static constexpr std::size_t output_size = OutputBytes;

    std::array<std::uint8_t, InputBytes ? InputBytes : 1> input_storage{};
    std::array<std::uint8_t, OutputBytes ? OutputBytes : 1> output_storage{};

    MutableBytes inputs() noexcept {
        return {InputBytes ? input_storage.data() : nullptr, InputBytes};
    }
    MutableBytes outputs() noexcept {
        return {OutputBytes ? output_storage.data() : nullptr, OutputBytes};
    }
    Bytes input_view() const noexcept {
        return {InputBytes ? input_storage.data() : nullptr, InputBytes};
    }
    Bytes output_view() const noexcept {
        return {OutputBytes ? output_storage.data() : nullptr, OutputBytes};
    }
};

struct OutputState {
    Bus owner{Bus::none};
    bool valid{};
    std::uint64_t session{}, generation{}, last_write_us{};
};

// Serialized access only. Directions are relative to the PLC.
class ProcessImage final {
  public:
    ProcessImage(MutableBytes inputs, MutableBytes outputs) noexcept;
    ProcessImage(const ProcessImage&) = delete;
    ProcessImage& operator=(const ProcessImage&) = delete;

    bool valid_storage() const noexcept { return valid_storage_; }
    bool overlaps(MutableBytes other) const noexcept;
    bool publish_inputs(Bytes data) noexcept;
    Bytes inputs() const noexcept { return {inputs_.data, inputs_.size}; }
    bool inputs_valid() const noexcept { return inputs_valid_; }
    bool byte_swap() const noexcept { return byte_swap_; }
    bool copy_inputs_to_wire(MutableBytes destination) const noexcept;

    void activate(Bus bus) noexcept;
    bool write_outputs(Bus bus, Bytes data, std::uint64_t now_us) noexcept;
    void invalidate_outputs(Bus bus) noexcept;
    Bytes outputs() const noexcept { return {outputs_.data, outputs_.size}; }
    std::size_t output_size() const noexcept { return outputs_.size; }
    bool outputs_valid() const noexcept { return state_.valid; }
    OutputState output_state() const noexcept { return state_; }

  private:
    friend class Device;
    bool byte_swap_{}, valid_storage_{}, inputs_valid_{};
    MutableBytes inputs_{}, outputs_{};
    OutputState state_{};
};

// Process drivers -------------------------------------------------------------

class Device;

// Implementations must not retain packet views or reenter Device from a callback.
class BusDriver {
  public:
    BusDriver() = default;
    virtual ~BusDriver();
    BusDriver(const BusDriver&) = delete;
    BusDriver& operator=(const BusDriver&) = delete;
    virtual Bus kind() const noexcept = 0;
    virtual bool start(ProcessImage& image, std::uint64_t now_us) noexcept = 0;
    virtual void poll(std::uint64_t now_us) noexcept = 0;
    virtual bool receive(Bytes, std::uint64_t) noexcept { return false; }
    virtual void stop() noexcept = 0;
    virtual bool connected() const noexcept = 0;
    virtual bool controls_outputs() const noexcept = 0;

  protected:
    const Identity* owner_identity() const noexcept;
    Endpoint local_endpoint(Endpoint configured) const noexcept;

  private:
    friend class Device;
    virtual bool needs_device_ip() const noexcept { return false; }
    Device* owner_{};
};

#if PEM_ENABLE_PROFINET || PEM_ENABLE_ETHERNETIP
// Shared single-owner cyclic I/O lifecycle and watchdog base.
class CyclicDriver : public BusDriver {
  public:
    CyclicDriver(const CyclicDriver&) = delete;
    CyclicDriver& operator=(const CyclicDriver&) = delete;

    bool start(ProcessImage& image, std::uint64_t now_us) noexcept final;
    void poll(std::uint64_t now_us) noexcept final;
    void stop() noexcept final;
    bool connected() const noexcept final { return session_; }
    bool controls_outputs() const noexcept final { return session_; }

  protected:
    explicit CyclicDriver(const Identity* fallback_identity = nullptr) noexcept
        : fallback_identity_(fallback_identity) {}
    virtual bool matches(const ProcessImage& image) const noexcept = 0;
    virtual bool on_start(std::uint64_t now_us) noexcept = 0;
    virtual void on_poll(std::uint64_t now_us) noexcept = 0;
    virtual void on_stop() noexcept = 0;
    virtual void on_timeout() noexcept = 0;

    bool establish(std::uint64_t now_us, std::uint64_t timeout_us) noexcept;
    bool touch(std::uint64_t now_us, std::uint64_t timeout_us = 0) noexcept;
    bool copy_inputs_to_wire(MutableBytes destination) const noexcept {
        return image_ && image_->copy_inputs_to_wire(destination);
    }
    bool accept_outputs(Bytes payload, bool running, std::uint64_t now_us) noexcept;
    void release() noexcept;
    const ProcessImage* process_image() const noexcept { return image_; }
    const Identity* active_identity() const noexcept;
    void seed_random(std::uint64_t now_us) noexcept;
    std::uint32_t next_random() noexcept;
    bool expire(std::uint64_t now_us) noexcept;

  private:
    const Identity* fallback_identity_{};
    ProcessImage* image_{};
    std::uint64_t last_frame_us_{}, timeout_us_{}, rng_{};
    bool session_{};
};
#endif

// DCP responder ---------------------------------------------------------------

bool valid_station_name(std::string_view name) noexcept;
bool valid_ip_suite(const IpSuite& ip) noexcept;

class DcpResponder {
  public:
    DcpResponder(Identity& identity, EthernetPort& port, NetworkConfig& config) noexcept;
    DcpResponder(const DcpResponder&) = delete;
    DcpResponder& operator=(const DcpResponder&) = delete;

    bool receive(Bytes frame, std::uint64_t now_us) noexcept;
    void poll(std::uint64_t now_us) noexcept;
    void cancel_pending_replies() noexcept;
    std::uint32_t tx_failures() const noexcept { return tx_failures_; }

  private:
    struct Request {
        MacAddress source{};
        std::uint32_t xid{};
        std::uint16_t tci{};
        bool tagged{};
    };
    struct Pending {
        std::uint64_t start_us{};
        std::uint32_t wait_us{};
        Request request{};
        bool by_name{};
    };
    class Reply;

    bool identify(const Request& request, Bytes data, std::uint16_t factor,
                  std::uint64_t now_us) noexcept;
    void reply_identify(const Request& request) noexcept;
    bool get(const Request& request, Bytes data) noexcept;
    bool set(const Request& request, Bytes data) noexcept;
    std::uint8_t apply(std::uint16_t selector, std::uint16_t qualifier, Bytes value) noexcept;

    Identity& identity_;
    EthernetPort& port_;
    NetworkConfig& config_;
    std::array<Pending, 4> pending_{};
    std::array<std::uint8_t, 512> output_{};
    std::uint32_t tx_failures_{};
};

// PROFINET IO Device ----------------------------------------------------------

#if PEM_ENABLE_PROFINET

// Minimal single-slot CC-A device (DCE/RPC + RT_CLASS_1 + RTA abort).
// Payload byte lengths are taken directly from ProcessImage at start().
struct ProfinetConfig {
    Endpoint rpc_local{{0, 0, 0, 0}, 34964};
    std::uint16_t hw_revision{1};
    std::uint8_t sw_major{1}, sw_minor{0}, sw_patch{0};
    std::array<char, 21> order_id{};

    static constexpr std::uint16_t slot = 1;
    static constexpr std::uint16_t subslot = 1;
    static constexpr std::uint32_t dap_id = 1;
    static constexpr std::uint32_t module_id = 0x32;
    static constexpr std::uint32_t submodule_id = 0x132;
    static constexpr std::uint16_t max_bytes = 1440;
};

struct ProfinetImpl;

class ProfinetServer final : public CyclicDriver {
  public:
    ProfinetServer(EthernetPort& ethernet, UdpPort& rpc, ProfinetConfig config = {},
                   const Identity* fallback_identity = nullptr) noexcept;
    ~ProfinetServer() override { stop(); }
    ProfinetServer(const ProfinetServer&) = delete;
    ProfinetServer& operator=(const ProfinetServer&) = delete;

    Bus kind() const noexcept override { return Bus::profinet; }
    const ProfinetConfig& config() const noexcept { return config_; }
    bool receive(Bytes frame, std::uint64_t now_us) noexcept override;

  private:
    friend struct ProfinetImpl;
    bool needs_device_ip() const noexcept override { return config_.rpc_local.address == Ipv4Address{}; }
    static constexpr std::size_t subslot_count = 4;
    static constexpr std::size_t max_rt_sdu = max_frame_size - 20 - 4; // Tagged RT header + status
    static constexpr std::size_t max_rpc_size = 1464;

    enum class Phase : std::uint8_t { idle, param, ready_sent, data };
    struct Cr {
        std::uint16_t id{}, ref{}, size{}, step{}, tag{}, hold{};
        std::uint32_t interval_us{};
        std::array<std::uint16_t, subslot_count> data{}, iocs{};
    };
    struct Ar {
        Phase phase{Phase::idle};
        std::array<std::uint8_t, 16> uuid{}, object{};
        MacAddress peer_mac{};
        Ipv4Address peer_ip{};
        std::uint16_t key{}, rpc_port{}, alarm_ref{}, last_rx{};
        Cr input{}, output{};
        std::uint64_t next_tx_us{}, ready_retry_at_us{};
        std::uint8_t ready_tries{};
        bool have_rx{}, outputs_good{};
    };

    bool matches(const ProcessImage& image) const noexcept override;
    bool on_start(std::uint64_t now_us) noexcept override;
    void on_poll(std::uint64_t now_us) noexcept override;
    void on_stop() noexcept override;
    void on_timeout() noexcept override;

    EthernetPort& ethernet_;
    UdpPort& rpc_;
    ProfinetConfig config_;
    std::uint32_t boot_time_{};
    Ar ar_{};
    std::array<std::uint8_t, max_rpc_size> rpc_request_{}, rpc_reply_{};
    std::array<std::uint8_t, 132> ready_packet_{};
    std::array<std::uint8_t, 20 + max_rt_sdu + 4> rt_frame_{};
    // Last setup reply: RPC prefix, AR, two IOCRs, AlarmCR and optional RPC port.
    std::array<std::uint8_t, 100 + 34 + 2 * 12 + 12 + 8> setup_reply_{};
};
#endif

// EtherNet/IP Adapter ---------------------------------------------------------

#if PEM_ENABLE_ETHERNETIP

// Exclusive-owner adapter (TCP 44818 Encapsulation/CIP + UDP 2222 Class 1 I/O).
struct EtherNetIpConfig {
    Endpoint tcp_local{{0, 0, 0, 0}, 44818};
    Endpoint io_local{{0, 0, 0, 0}, 2222};
    std::uint16_t vendor_id{0xffff};
    std::uint16_t product_code{1};
    std::uint8_t major_revision{1}, minor_revision{};
    std::uint32_t min_rpi_us{8000};
    std::uint64_t tcp_idle_timeout_us{10'000'000};

    static constexpr std::uint16_t device_type = 12;
    static constexpr std::uint16_t input_assembly = 100;
    static constexpr std::uint16_t output_assembly = 150;
    static constexpr std::uint16_t max_bytes = 500;
};

struct EipImpl;

class EtherNetIpServer final : public CyclicDriver {
  public:
    EtherNetIpServer(TcpPort& tcp, UdpPort& io, EtherNetIpConfig config = {},
                     UdpPort* discovery = nullptr,
                     const Identity* fallback_identity = nullptr) noexcept;
    ~EtherNetIpServer() override { stop(); }
    EtherNetIpServer(const EtherNetIpServer&) = delete;
    EtherNetIpServer& operator=(const EtherNetIpServer&) = delete;

    Bus kind() const noexcept override { return Bus::ethernet_ip; }
    const EtherNetIpConfig& config() const noexcept { return config_; }

  private:
    friend struct EipImpl;
    bool needs_device_ip() const noexcept override {
        return config_.tcp_local.address == Ipv4Address{} || config_.io_local.address == Ipv4Address{};
    }
    static constexpr std::size_t max_explicit_size = 600;
    static constexpr std::size_t max_io_packet = 18 + 2 + 4 + EtherNetIpConfig::max_bytes;

    struct Conn {
        bool received{}, running{};
        Endpoint peer{};
        std::uint32_t consume_id{}, produce_id{}, rpi_us{}, rx_seq{}, tx_seq{};
        std::uint64_t timeout_us{}, next_tx_us{};
        std::uint16_t data_seq{};
        std::array<std::uint8_t, 8> owner{};
        std::array<std::uint8_t, EtherNetIpConfig::max_bytes> last_output{};
    };

    bool matches(const ProcessImage& image) const noexcept override;
    bool on_start(std::uint64_t now_us) noexcept override;
    void on_poll(std::uint64_t now_us) noexcept override;
    void on_stop() noexcept override;
    void on_timeout() noexcept override;

    TcpPort& tcp_;
    UdpPort& io_;
    UdpPort* discovery_{};
    EtherNetIpConfig config_;
    bool io_started_{}, discovery_started_{};
    detail::TcpStream stream_{};
    std::uint32_t session_{};
    std::array<std::uint8_t, max_explicit_size> tcp_rx_{}, tcp_tx_{};
    Conn conn_{};
    std::array<std::uint8_t, max_io_packet> io_buf_{};
};
#endif

// Modbus TCP server -----------------------------------------------------------

#if PEM_ENABLE_MODBUSTCP

struct ModbusTcpConfig {
    Endpoint local{{0, 0, 0, 0}, 502};
    std::uint8_t unit_id{1};
    std::uint64_t writer_timeout_us{1'000'000};
    std::uint64_t idle_timeout_us{10'000'000};
    bool staged_commit{false};
};

class ModbusTcpServer final : public BusDriver {
  public:
    static constexpr std::size_t inline_capacity = 256;

    explicit ModbusTcpServer(TcpPort& port, ModbusTcpConfig config = {},
                             MutableBytes staging = {}) noexcept;
    ~ModbusTcpServer() override { stop(); }
    ModbusTcpServer(const ModbusTcpServer&) = delete;
    ModbusTcpServer& operator=(const ModbusTcpServer&) = delete;

    Bus kind() const noexcept override { return Bus::modbus_tcp; }
    bool start(ProcessImage& image, std::uint64_t now_us) noexcept override;
    void poll(std::uint64_t now_us) noexcept override;
    void stop() noexcept override;
    bool connected() const noexcept override { return stream_.connected; }
    bool controls_outputs() const noexcept override { return writer_active_ || staged_bytes_ != 0; }
    bool writer_active() const noexcept { return writer_active_; }
    std::size_t staged_bytes() const noexcept { return staged_bytes_; }

  private:
    bool needs_device_ip() const noexcept override { return config_.local.address == Ipv4Address{}; }
    void disconnect() noexcept;
    void handle_request(std::uint64_t now_us) noexcept;
    void reply(std::size_t size) noexcept;
    void exception(std::uint8_t code) noexcept;
    void read_registers() noexcept;
    void write_registers(std::uint64_t now_us) noexcept;
    bool publish(std::uint64_t now_us) noexcept;

    TcpPort& port_;
    ModbusTcpConfig config_;
    ProcessImage* image_{};
    std::array<std::uint8_t, inline_capacity> local_storage_{};
    MutableBytes staging_;
    std::array<std::uint8_t, 260> adu_{};
    detail::TcpStream stream_{};
    std::size_t staged_bytes_{};
    std::uint64_t written_us_{}, stage_started_us_{};
    bool writer_active_{};
};

#endif

// Device and link lifecycle ---------------------------------------------------

struct DeviceStatus {
    Bus selected{};
    bool link_up{}, driver_running{}, connected{}, controls_outputs{};
    OutputState output{};
    std::uint32_t rejected_changes{}, dcp_send_failures{}, driver_start_failures{};
};

class Device final : private NetworkConfig {
  public:
    Device(const Identity& identity, EthernetPort& ethernet, NetworkConfig& network,
           MutableBytes inputs, MutableBytes outputs) noexcept;
    ~Device() override;
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;

    bool valid() const noexcept { return valid_; }
    const Identity& identity() const noexcept { return identity_; }
    DeviceStatus status() const noexcept;

    bool select(BusDriver* driver, std::uint64_t now_us) noexcept;
    bool set_link(bool up, std::uint64_t now_us) noexcept;
    bool receive(Bytes frame, std::uint64_t now_us) noexcept;
    void poll(std::uint64_t now_us) noexcept;
    bool sync_local_ip(const IpSuite& ip, std::uint64_t now_us) noexcept;
    // Enabled by default; writes still require apply() approval and idle outputs.
    void set_dcp_write_enabled(bool enabled) noexcept { dcp_write_enabled_ = enabled; }
    bool dcp_write_enabled() const noexcept { return dcp_write_enabled_; }
    bool set_byte_swap(bool enabled) noexcept;
    bool byte_swap() const noexcept { return image_.byte_swap(); }
    bool publish_inputs(Bytes data) noexcept { return valid_ && image_.publish_inputs(data); }
    const ProcessImage& image() const noexcept { return image_; }

  private:
    friend class BusDriver;
    void detach() noexcept;
    bool apply(const NetworkChange& change) noexcept override;
    void on_dcp_signal() noexcept override;
    bool start_driver(std::uint64_t now_us) noexcept;
    void stop_driver() noexcept;

    Identity identity_;
    NetworkConfig& network_;
    ProcessImage image_;
    DcpResponder dcp_;
    BusDriver* driver_{};
    std::uint32_t rejected_{}, start_failures_{};
    std::uint64_t failed_at_us_{};
    bool valid_{}, link_up_{}, running_{}, dcp_write_enabled_{true}, rebind_{};
};

} // namespace pem
