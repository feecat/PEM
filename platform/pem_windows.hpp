// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once

#if !defined(_WIN32)
#error "PEM_PLATFORM_WINDOWS requires a Windows target"
#endif

#ifndef PEM_PLATFORM_WINDOWS
#define PEM_PLATFORM_WINDOWS
#endif

#if defined(__has_include)
#if __has_include("pem.hpp")
#include "pem.hpp"
#else
#include "../pem.hpp"
#endif
#else
#include "pem.hpp"
#endif

// Include PEM before windows.h, or define WIN32_LEAN_AND_MEAN and NOMINMAX globally.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <climits>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>

namespace pem {

// Windows TCP/UDP (Winsock2) --------------------------------------------------

namespace desktop_ip {

using Handle = SOCKET;
using AddressSize = int;
inline constexpr Handle invalid = INVALID_SOCKET;
inline constexpr int send_flags = 0;
inline constexpr int datagram_flags = 0; // WSAEMSGSIZE reports truncation.

inline int buffer_length(std::size_t n) noexcept {
    return n > INT_MAX ? INT_MAX : static_cast<int>(n);
}

inline IoStatus last_error(bool stream = false) noexcept {
    const int error = ::WSAGetLastError();
    if (error == WSAEWOULDBLOCK || error == WSAEINTR) return IoStatus::would_block;
    if (stream && (error == WSAECONNRESET || error == WSAECONNABORTED || error == WSAENOTCONN ||
                   error == WSAESHUTDOWN))
        return IoStatus::closed;
    return IoStatus::error;
}

inline bool nonblocking(Handle socket) noexcept {
    u_long enabled = 1;
    return ::ioctlsocket(socket, FIONBIO, &enabled) == 0;
}

inline void close_socket(Handle& socket) noexcept {
    if (socket == invalid) return;
    ::closesocket(socket);
    socket = invalid;
}

inline sockaddr_in address(Endpoint endpoint) noexcept {
    sockaddr_in result{};
    result.sin_family = AF_INET;
    result.sin_port = htons(endpoint.port);
    std::memcpy(&result.sin_addr.s_addr, endpoint.address.data(), endpoint.address.size());
    return result;
}

inline Endpoint endpoint(const sockaddr_in& address) noexcept {
    Endpoint result{};
    result.port = ntohs(address.sin_port);
    std::memcpy(result.address.data(), &address.sin_addr.s_addr, result.address.size());
    return result;
}

// Each port holds one Winsock reference for its lifetime. Link ws2_32.
class BoundSocket {
  public:
    BoundSocket() noexcept {
        WSADATA data{};
        ready_ = ::WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }
    ~BoundSocket() {
        stop();
        if (ready_) ::WSACleanup();
    }
    BoundSocket(const BoundSocket&) = delete;
    BoundSocket& operator=(const BoundSocket&) = delete;

    Handle get() const noexcept { return socket_; }
    void stop() noexcept { close_socket(socket_); }

    bool bind(int type, Endpoint local) noexcept {
        if (socket_ != invalid || !ready_) return false;
        socket_ = ::socket(AF_INET, type, 0);
        if (socket_ == invalid) return false;
        if (!nonblocking(socket_)) {
            stop();
            return false;
        }
        const auto addr = address(local);
        if (::bind(socket_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            stop();
            return false;
        }
        return true;
    }

    Endpoint local_endpoint() const noexcept {
        sockaddr_in addr{};
        AddressSize size = sizeof(addr);
        if (socket_ == invalid ||
            ::getsockname(socket_, reinterpret_cast<sockaddr*>(&addr), &size) != 0 ||
            size != sizeof(addr) || addr.sin_family != AF_INET)
            return {};
        return endpoint(addr);
    }

  private:
    Handle socket_{invalid};
    bool ready_{};
};

} // namespace desktop_ip

// IPv4, one nonblocking client. A zero local port requests an ephemeral port.
class DesktopTcpPort final : public TcpPort {
  public:
    DesktopTcpPort() noexcept = default;
    ~DesktopTcpPort() override { close_client(); }
    DesktopTcpPort(const DesktopTcpPort&) = delete;
    DesktopTcpPort& operator=(const DesktopTcpPort&) = delete;

    Endpoint local_endpoint() const noexcept { return listener_.local_endpoint(); }

    bool listen(Endpoint local) noexcept override {
        if (!listener_.bind(SOCK_STREAM, local)) return false;
        if (::listen(listener_.get(), 1) == 0) return true;
        listener_.stop();
        return false;
    }

    IoStatus accept() noexcept override {
        if (listener_.get() == desktop_ip::invalid) return IoStatus::closed;
        if (client_ != desktop_ip::invalid) return IoStatus::would_block;
        sockaddr_in peer{};
        desktop_ip::AddressSize len = sizeof(peer);
        client_ = ::accept(listener_.get(), reinterpret_cast<sockaddr*>(&peer), &len);
        if (client_ == desktop_ip::invalid) return desktop_ip::last_error();
        if (!desktop_ip::nonblocking(client_)) {
            close_client();
            return IoStatus::error;
        }
        peer_ = (len == sizeof(peer) && peer.sin_family == AF_INET) ? desktop_ip::endpoint(peer)
                                                                    : Endpoint{};
        return IoStatus::ok;
    }

    Endpoint peer_endpoint() const noexcept override { return peer_; }

    IoResult receive(MutableBytes destination) noexcept override {
        if (client_ == desktop_ip::invalid) return {IoStatus::closed, 0};
        if (!destination.data || !destination.size) return {IoStatus::error, 0};
        const auto n = ::recv(client_, reinterpret_cast<char*>(destination.data),
                              desktop_ip::buffer_length(destination.size), 0);
        if (n < 0) return {desktop_ip::last_error(true), 0};
        if (!n) return {IoStatus::closed, 0};
        return {IoStatus::ok, static_cast<std::size_t>(n)};
    }

    IoResult send(Bytes source) noexcept override {
        if (client_ == desktop_ip::invalid) return {IoStatus::closed, 0};
        if (!source.size) return {IoStatus::ok, 0};
        if (!source.data) return {IoStatus::error, 0};
        const auto n = ::send(client_, reinterpret_cast<const char*>(source.data),
                              desktop_ip::buffer_length(source.size), desktop_ip::send_flags);
        if (n < 0) return {desktop_ip::last_error(true), 0};
        if (!n) return {IoStatus::would_block, 0};
        return {IoStatus::ok, static_cast<std::size_t>(n)};
    }

    void close_client() noexcept override {
        desktop_ip::close_socket(client_);
        peer_ = {};
    }
    void stop() noexcept override {
        close_client();
        listener_.stop();
    }

  private:
    desktop_ip::BoundSocket listener_;
    desktop_ip::Handle client_{desktop_ip::invalid};
    Endpoint peer_{};
};

class DesktopUdpPort final : public UdpPort {
  public:
    DesktopUdpPort() noexcept = default;
    ~DesktopUdpPort() override = default;
    DesktopUdpPort(const DesktopUdpPort&) = delete;
    DesktopUdpPort& operator=(const DesktopUdpPort&) = delete;

    Endpoint local_endpoint() const noexcept { return socket_.local_endpoint(); }
    bool bind(Endpoint local) noexcept override { return socket_.bind(SOCK_DGRAM, local); }

    // Discard truncated datagrams. Only a complete datagram changes peer.
    IoResult receive(MutableBytes destination, Endpoint& peer) noexcept override {
        if (socket_.get() == desktop_ip::invalid) return {IoStatus::closed, 0};
        if (!destination.data || !destination.size) return {IoStatus::error, 0};
        sockaddr_in from{};
        desktop_ip::AddressSize size = sizeof(from);
        const auto n =
            ::recvfrom(socket_.get(), reinterpret_cast<char*>(destination.data),
                       desktop_ip::buffer_length(destination.size), desktop_ip::datagram_flags,
                       reinterpret_cast<sockaddr*>(&from), &size);
        if (n < 0) return {desktop_ip::last_error(), 0};
        if (static_cast<std::size_t>(n) > destination.size || size != sizeof(from) ||
            from.sin_family != AF_INET)
            return {IoStatus::error, 0};
        peer = desktop_ip::endpoint(from);
        return {IoStatus::ok, static_cast<std::size_t>(n)};
    }

    IoResult send(Bytes source, Endpoint peer) noexcept override {
        if (socket_.get() == desktop_ip::invalid) return {IoStatus::closed, 0};
        constexpr std::size_t max_payload = 65535 - 20 - 8;
        if ((source.size && !source.data) || source.size > max_payload) return {IoStatus::error, 0};
        const auto addr = desktop_ip::address(peer);
        const char* data = source.size ? reinterpret_cast<const char*>(source.data) : "";
        const auto n = ::sendto(socket_.get(), data, desktop_ip::buffer_length(source.size),
                                desktop_ip::send_flags, reinterpret_cast<const sockaddr*>(&addr),
                                sizeof(addr));
        if (n < 0) return {desktop_ip::last_error(), 0};
        if (static_cast<std::size_t>(n) != source.size) return {IoStatus::error, 0};
        return {IoStatus::ok, source.size};
    }

    void stop() noexcept override { socket_.stop(); }

  private:
    desktop_ip::BoundSocket socket_;
};

// Windows Ethernet via Npcap --------------------------------------------------

struct EthernetInterface {
    const char* id{};
    const char* guid{};
    const char* name{};
    MacAddress mac{};
    Ipv4Address ip{};
    bool up{};
};

enum class EthernetFilter { dcp_only, profinet };

// Link iphlpapi and ws2_32. DCP loads Npcap at runtime.
// All methods, including close(), run on the application's event loop.
class WindowsEthernetPort final : public EthernetPort {
  public:
    WindowsEthernetPort() noexcept = default;
    WindowsEthernetPort(const WindowsEthernetPort&) = delete;
    WindowsEthernetPort& operator=(const WindowsEthernetPort&) = delete;
    ~WindowsEthernetPort() override { close(); }

    // Visit every non-filter Ethernet adapter. Strings are valid only during the callback.
    template <typename Visit> static bool enumerate(Visit&& visit) noexcept {
        WindowsEthernetPort probe;
        Adapter unused{};
        return probe.scan(nullptr, unused, &visit);
    }

    // Verify DLL resolution and filter compilation without touching a live adapter.
    static bool npcap_available() noexcept {
        WindowsEthernetPort probe;
        if (!probe.load_npcap()) return false;
        probe.handle_ = probe.api_.open_dead(ethernet, max_frame_size);
        if (!probe.handle_) return false;
        Filter filter{};
        if (!probe.compile_filter({0x02, 0, 0, 0, 0, 1}, filter)) return false;
        probe.api_.freecode(&filter);
        return true;
    }

    // Accepts an interface index, persistent {GUID}, or \Device\NPF_{GUID} path.
    bool open(const char* interface_id, Identity& identity,
              EthernetFilter filter = EthernetFilter::dcp_only) noexcept {
        close();
        error_[0] = '\0';
        if (!interface_id || !*interface_id) return fail("Missing Ethernet interface identifier");
        Adapter adapter{};
        if (!scan(interface_id, adapter)) return false;
        filter_ = filter;
        if (!start_npcap(adapter)) {
            close();
            return false;
        }
        luid_ = adapter.luid;
        mac_ = identity.mac = adapter.mac;
        identity.ip = adapter.ip;
        return true;
    }

    bool local_ip(IpSuite& ip) noexcept {
        Adapter adapter{};
        if (!luid_.Value || !scan(nullptr, adapter)) return false;
        ip = adapter.ip;
        return true;
    }

    bool link_up() const noexcept {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = luid_;
        return luid_.Value && GetIfEntry2(&row) == NO_ERROR && row.OperStatus == IfOperStatusUp &&
               row.PhysicalAddressLength == mac_.size() &&
               std::memcmp(row.PhysicalAddress, mac_.data(), mac_.size()) == 0;
    }

    // Return at most one complete Ethernet frame matching the selected filter.
    IoResult receive(MutableBytes frame) noexcept {
        if (!handle_) return {IoStatus::closed, 0};
        if (!frame.data || frame.size < 14) {
            fail("Invalid Ethernet receive buffer");
            return {IoStatus::error, 0};
        }
        for (int skipped = 0; skipped < 32; ++skipped) {
            PacketHeader* header{};
            const std::uint8_t* data{};
            const int result = api_.next_ex(handle_, &header, &data);
            if (result == 0) return {IoStatus::would_block, 0};
            if (result != 1) {
                fail(api_.geterr(handle_));
                return {IoStatus::error, 0};
            }
            if (header->captured != header->length || !accepts({data, header->length})) continue;
            if (frame.size < header->length) {
                fail("Ethernet receive buffer is too small");
                return {IoStatus::error, 0};
            }
            std::memcpy(frame.data, data, header->length);
            return {IoStatus::ok, header->length};
        }
        return {IoStatus::would_block, 0};
    }

    bool send(Bytes frame) noexcept override {
        if (!handle_) return fail("Ethernet port is closed");
        const auto h = ethernet_header(frame);
        if (!h.payload_offset || frame.size > h.payload_offset + 1500 ||
            std::memcmp(frame.data + 6, mac_.data(), mac_.size()) != 0)
            return fail("Expected an Ethernet frame from the selected adapter");
        if (filter_ == EthernetFilter::profinet) {
            const bool is_pn = h.ether_type == 0x8892 && frame.size >= h.payload_offset + 2 &&
                               !(frame.data[0] & 1u);
            const bool is_lldp = h.ether_type == 0x88cc &&
                                 std::memcmp(frame.data, lldp_group.data(), 6) == 0;
            if (!is_pn && !is_lldp) return fail("Expected a PROFINET or LLDP frame");
        } else {
            const auto reply = dcp_service(frame);
            if ((reply != dcp_identify_res && reply != dcp_get_res && reply != dcp_set_res) ||
                (frame.data[0] & 1u))
                return fail("Expected a unicast DCP reply from the selected adapter");
        }
        std::uint8_t padded[60]{}; // Minimum Ethernet frame without FCS.
        if (frame.size < sizeof(padded)) {
            std::memcpy(padded, frame.data, frame.size);
            frame = {padded, sizeof(padded)};
        }
        return api_.sendpacket(handle_, frame.data, static_cast<int>(frame.size)) == 0 ||
               fail(api_.geterr(handle_));
    }

    void close() noexcept {
        if (handle_) api_.close(handle_);
        if (module_) FreeLibrary(module_);
        handle_ = nullptr;
        module_ = nullptr;
        api_ = {};
        luid_ = {};
        mac_ = {};
        filter_ = EthernetFilter::dcp_only;
    }

    const char* error() const noexcept { return error_; }

  private:
    friend struct WindowsEthernetPortTest;

    static constexpr MacAddress dcp_group{0x01, 0x0e, 0xcf, 0, 0, 0};
    static constexpr MacAddress lldp_group{0x01, 0x80, 0xc2, 0, 0, 0x0e};
    static constexpr std::uint32_t dcp_identify_req = 0xfefe0500u;
    static constexpr std::uint32_t dcp_identify_res = 0xfeff0501u;
    static constexpr std::uint32_t dcp_get_req = 0xfefd0300u;
    static constexpr std::uint32_t dcp_get_res = 0xfefd0301u;
    static constexpr std::uint32_t dcp_set_req = 0xfefd0400u;
    static constexpr std::uint32_t dcp_set_res = 0xfefd0401u;

    struct Adapter {
        NET_LUID luid{};
        MacAddress mac{};
        IpSuite ip{};
        char device[MAX_ADAPTER_NAME_LENGTH + 32]{};
    };

    static Ipv4Address ipv4(const SOCKET_ADDRESS& address) noexcept {
        Ipv4Address ip{};
        if (address.lpSockaddr && address.lpSockaddr->sa_family == AF_INET &&
            address.iSockaddrLength >= static_cast<int>(sizeof(sockaddr_in))) {
            const auto* v4 = reinterpret_cast<const sockaddr_in*>(address.lpSockaddr);
            std::memcpy(ip.data(), &v4->sin_addr, ip.size());
        }
        return ip;
    }

    static IpSuite addresses(const IP_ADAPTER_ADDRESSES& adapter) noexcept {
        for (auto* a = adapter.FirstUnicastAddress; a; a = a->Next) {
            ULONG mask{};
            if (a->DadState != IpDadStatePreferred || !a->OnLinkPrefixLength ||
                ConvertLengthToIpv4Mask(a->OnLinkPrefixLength, &mask) != NO_ERROR)
                continue;
            IpSuite ip{};
            ip.address = ipv4(a->Address);
            std::memcpy(ip.mask.data(), &mask, ip.mask.size());
            if (!valid_ip_suite(ip)) continue;
            for (auto* g = adapter.FirstGatewayAddress; g; g = g->Next) {
                ip.gateway = ipv4(g->Address);
                if (ip.gateway != Ipv4Address{} && valid_ip_suite(ip)) break;
                ip.gateway = {};
            }
            return ip;
        }
        return {}; // DCP can operate without an assigned IPv4 address.
    }

    static void format_mac(char (&text)[18], const MacAddress& m) noexcept {
        std::snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3],
                      m[4], m[5]);
    }

    // Without an interface key or visitor, refresh the open adapter by LUID.
    template <typename Visit = void(const EthernetInterface&)>
    bool scan(const char* key, Adapter& out, Visit* visit = nullptr) noexcept {
        constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS |
                                GAA_FLAG_INCLUDE_ALL_INTERFACES;
        ULONG bytes = 15 * 1024;
        ULONG result = ERROR_BUFFER_OVERFLOW;
        std::unique_ptr<unsigned char[]> storage;
        IP_ADAPTER_ADDRESSES* head{};
        for (int attempt = 0; attempt < 3 && result == ERROR_BUFFER_OVERFLOW; ++attempt) {
            storage.reset(new (std::nothrow) unsigned char[bytes]);
            if (!storage) return fail("Cannot allocate adapter snapshot");
            head = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.get());
            result = GetAdaptersAddresses(AF_INET, flags, nullptr, head, &bytes);
        }
        if (result != NO_ERROR) return fail("GetAdaptersAddresses failed", result);

        for (auto* a = head; a; a = a->Next) {
            if (a->IfType != IF_TYPE_ETHERNET_CSMACD || !a->AdapterName || !a->Luid.Value ||
                a->PhysicalAddressLength != out.mac.size() || (a->PhysicalAddress[0] & 1u))
                continue;
            if (!key && !visit && a->Luid.Value != luid_.Value) continue;
            std::memcpy(out.mac.data(), a->PhysicalAddress, out.mac.size());
            if (out.mac == MacAddress{}) continue;
            char index[16]{};
            std::snprintf(index, sizeof(index), "%lu", a->IfIndex);
            std::snprintf(out.device, sizeof(out.device), "\\Device\\NPF_%s", a->AdapterName);
            if (key && std::strcmp(key, index) && _stricmp(key, a->AdapterName) &&
                _stricmp(key, out.device))
                continue;
            // INCLUDE_ALL_INTERFACES keeps ports with IPv4 disabled, but also reports
            // separate NDIS filter modules that duplicate the underlying adapter.
            MIB_IF_ROW2 row{};
            row.InterfaceLuid = a->Luid;
            if (GetIfEntry2(&row) != NO_ERROR || row.InterfaceAndOperStatusFlags.FilterInterface)
                continue;
            out.luid = a->Luid;
            out.ip = addresses(*a);
            if (!visit) return true;
            char label[1024]{};
            if (a->FriendlyName)
                WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, label, sizeof(label),
                                    nullptr, nullptr);
            (*visit)(EthernetInterface{index, a->AdapterName, label, out.mac, out.ip.address,
                                       a->OperStatus == IfOperStatusUp});
        }
        return visit || fail("No matching Ethernet interface");
    }

    // Minimal Windows libpcap C ABI. Neither the Npcap driver nor its SDK is embedded.
    static constexpr int ethernet = 1; // DLT_EN10MB
    struct Capture;
    struct PacketHeader {
        timeval timestamp;
        std::uint32_t captured;
        std::uint32_t length;
    };
    struct Filter {
        unsigned int count;
        void* instructions;
    };
    struct Api {
        Capture*(__cdecl* open_live)(const char*, int, int, int, char*);
        Capture*(__cdecl* open_dead)(int, int);
        void(__cdecl* close)(Capture*);
        int(__cdecl* datalink)(Capture*);
        int(__cdecl* compile)(Capture*, Filter*, const char*, int, std::uint32_t);
        int(__cdecl* setfilter)(Capture*, Filter*);
        void(__cdecl* freecode)(Filter*);
        int(__cdecl* setnonblock)(Capture*, int, char*);
        int(__cdecl* next_ex)(Capture*, PacketHeader**, const std::uint8_t**);
        int(__cdecl* sendpacket)(Capture*, const std::uint8_t*, int);
        char*(__cdecl* geterr)(Capture*);
    };

    template <typename Function> bool resolve(Function& function, const char* name) noexcept {
        const auto entry = GetProcAddress(module_, name);
        static_assert(sizeof(entry) == sizeof(function));
        if (!entry) return fail("Incomplete Npcap runtime", GetLastError());
        std::memcpy(&function, &entry, sizeof(entry));
        return true;
    }

    bool load_npcap() noexcept {
        wchar_t path[MAX_PATH]{};
        constexpr wchar_t suffix[] = L"\\Npcap\\wpcap.dll";
        const UINT n = GetSystemDirectoryW(path, MAX_PATH);
        if (!n || n > MAX_PATH - sizeof(suffix) / sizeof(wchar_t))
            return fail("Cannot locate the Windows system directory");
        std::memcpy(path + n, suffix, sizeof(suffix));
        module_ = LoadLibraryExW(path, nullptr,
                                 LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module_) return fail("Cannot load Npcap. Check the installation", GetLastError());
        return resolve(api_.open_live, "pcap_open_live") &&
               resolve(api_.open_dead, "pcap_open_dead") && resolve(api_.close, "pcap_close") &&
               resolve(api_.datalink, "pcap_datalink") && resolve(api_.compile, "pcap_compile") &&
               resolve(api_.setfilter, "pcap_setfilter") &&
               resolve(api_.freecode, "pcap_freecode") &&
               resolve(api_.setnonblock, "pcap_setnonblock") &&
               resolve(api_.next_ex, "pcap_next_ex") &&
               resolve(api_.sendpacket, "pcap_sendpacket") && resolve(api_.geterr, "pcap_geterr");
    }

    // Frame ID, Service ID and Service Type. Zero also denotes a malformed header.
    static std::uint32_t dcp_service(Bytes frame) noexcept {
        const auto h = ethernet_header(frame);
        if (h.ether_type != 0x8892 || frame.size < h.payload_offset + 12 ||
            frame.size > h.payload_offset + 1500)
            return 0;
        const auto* p = frame.data + h.payload_offset;
        return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
               (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
    }

    // Recheck the destination before handing a packet to the application, even for frames
    // queued between opening the handle and installing the filter.
    bool accepts(Bytes frame) const noexcept {
        const auto h = ethernet_header(frame);
        if (!h.payload_offset || frame.size > h.payload_offset + 1500 || (frame.data[6] & 1u) ||
            std::memcmp(frame.data + 6, mac_.data(), mac_.size()) == 0)
            return false;
        const bool local = std::memcmp(frame.data, mac_.data(), mac_.size()) == 0;
        if (filter_ == EthernetFilter::profinet) {
            if (h.ether_type == 0x88cc)
                return std::memcmp(frame.data, lldp_group.data(), lldp_group.size()) == 0;
            if (h.ether_type == 0x8892 && frame.size >= h.payload_offset + 2) {
                if (local) return true;
                return std::memcmp(frame.data, dcp_group.data(), dcp_group.size()) == 0 &&
                       dcp_service(frame) == dcp_identify_req;
            }
            return false;
        }
        const auto request = dcp_service(frame);
        if (!request) return false;
        if (request != dcp_identify_req)
            return local && (request == dcp_get_req || request == dcp_set_req);
        return local || std::memcmp(frame.data, dcp_group.data(), dcp_group.size()) == 0;
    }

    bool compile_filter(const MacAddress& address, Filter& filter) noexcept {
        char mac[18]{};
        format_mac(mac, address);
        // Explicit offsets keep the untagged and single-tag branches independent.
        if (filter_ == EthernetFilter::profinet) {
            constexpr char pn_rules[] =
                "not ether src %s and (ether[6] & 1 = 0) and ("
                "(ether dst %s and (ether[12:2] = 0x8892 or "
                "(ether[12:2] = 0x8100 and ether[16:2] = 0x8892))) or "
                "(ether dst 01:0e:cf:00:00:00 and ("
                "(ether[12:2] = 0x8892 and ether[14:4] = 0xfefe0500) or "
                "(ether[12:2] = 0x8100 and ether[16:2] = 0x8892 and ether[18:4] = 0xfefe0500))) or "
                "(ether dst 01:80:c2:00:00:0e and ether[12:2] = 0x88cc))";
            char expression[sizeof(pn_rules) + 2 * sizeof(mac)]{};
            std::snprintf(expression, sizeof(expression), pn_rules, mac, mac);
            return api_.compile(handle_, &filter, expression, 1, 0xffffffffu) == 0 ||
                   fail(api_.geterr(handle_));
        }
        constexpr char rules[] =
            "not ether src %s and (ether[6] & 1 = 0) and ("
            "((ether dst %s or ether dst 01:0e:cf:00:00:00) and ("
            "(ether[12:2] = 0x8892 and ether[14:4] = 0xfefe0500) or "
            "(ether[12:2] = 0x8100 and ether[16:2] = 0x8892 and ether[18:4] = 0xfefe0500))) or "
            "(ether dst %s and ("
            "(ether[12:2] = 0x8892 and (ether[14:4] = 0xfefd0300 or ether[14:4] = 0xfefd0400)) or "
            "(ether[12:2] = 0x8100 and ether[16:2] = 0x8892 and "
            "(ether[18:4] = 0xfefd0300 or ether[18:4] = 0xfefd0400)))))";
        char expression[sizeof(rules) + 3 * sizeof(mac)]{};
        std::snprintf(expression, sizeof(expression), rules, mac, mac, mac);
        return api_.compile(handle_, &filter, expression, 1, 0xffffffffu) == 0 ||
               fail(api_.geterr(handle_));
    }

    bool start_npcap(const Adapter& adapter) noexcept {
        if (!load_npcap()) return false;
        // Windows has no user-mode API to join non-IP L2 multicast groups (01:0e:cf:00:00:00),
        // so Npcap must open in promiscuous mode; the kernel BPF filter and accepts() still drop
        // everything except frames addressed to this adapter or PROFINET multicast.
        handle_ = api_.open_live(adapter.device, max_frame_size, 1, 1, error_);
        if (!handle_) return false;
        if (api_.datalink(handle_) != ethernet) return fail("Npcap requires an Ethernet adapter");
        Filter filter{};
        if (!compile_filter(adapter.mac, filter)) return false;
        const int result = api_.setfilter(handle_, &filter);
        api_.freecode(&filter);
        if (result != 0) return fail(api_.geterr(handle_));
        return api_.setnonblock(handle_, 1, error_) == 0;
    }

    bool fail(const char* message, ULONG code = 0) noexcept {
        if (code)
            std::snprintf(error_, sizeof(error_), "%s (Windows %lu)", message, code);
        else
            std::snprintf(error_, sizeof(error_), "%s", message);
        return false;
    }

    NET_LUID luid_{};
    MacAddress mac_{};
    EthernetFilter filter_{EthernetFilter::dcp_only};
    HMODULE module_{};
    Api api_{};
    Capture* handle_{};
    char error_[256]{}; // PCAP_ERRBUF_SIZE
};

} // namespace pem
