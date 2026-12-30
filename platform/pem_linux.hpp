// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once

#if !defined(__linux__)
#error "PEM_PLATFORM_LINUX requires a Linux target"
#endif

#ifndef PEM_PLATFORM_LINUX
#define PEM_PLATFORM_LINUX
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

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>

namespace pem {

// Linux TCP/UDP (POSIX sockets) -----------------------------------------------

namespace desktop_ip {

using Handle = int;
using AddressSize = socklen_t;
inline constexpr Handle invalid = -1;
inline constexpr int send_flags = MSG_NOSIGNAL;
inline constexpr int datagram_flags = MSG_TRUNC; // Linux returns the original datagram length.

inline std::size_t buffer_length(std::size_t n) noexcept { return n; }

inline IoStatus last_error(bool stream = false) noexcept {
    const int error = errno;
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) return IoStatus::would_block;
    if (stream &&
        (error == ECONNRESET || error == ECONNABORTED || error == ENOTCONN || error == EPIPE))
        return IoStatus::closed;
    return IoStatus::error;
}

inline void close_socket(Handle& socket) noexcept {
    if (socket == invalid) return;
    ::close(socket);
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

class BoundSocket {
  public:
    BoundSocket() noexcept = default;
    ~BoundSocket() { stop(); }
    BoundSocket(const BoundSocket&) = delete;
    BoundSocket& operator=(const BoundSocket&) = delete;

    Handle get() const noexcept { return socket_; }
    void stop() noexcept { close_socket(socket_); }

    bool bind(int type, Endpoint local, const char* nic = nullptr) noexcept {
        if (socket_ != invalid) return false;
        socket_ = ::socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (socket_ == invalid) return false;
        if (type == SOCK_STREAM) {
            // Allow listener restarts while old client connections are in TIME_WAIT.
            const int enabled = 1;
            if (::setsockopt(socket_, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled)) != 0) {
                stop();
                return false;
            }
        }
        const auto addr = address(local);
        if ((nic && ::setsockopt(socket_, SOL_SOCKET, SO_BINDTODEVICE, nic,
                                 static_cast<socklen_t>(std::strcspn(nic, ":"))) != 0) ||
            ::bind(socket_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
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
        client_ = ::accept4(listener_.get(), reinterpret_cast<sockaddr*>(&peer), &len,
                            SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client_ == desktop_ip::invalid) return desktop_ip::last_error();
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

    // Receive ListIdentity broadcasts only on the interface owning the selected address.
    bool bind_discovery(Endpoint local) noexcept override {
        if (local.address == Ipv4Address{}) return bind(local);
        ifaddrs* entries{};
        if (::getifaddrs(&entries) != 0) return false;
        bool bound = false;
        for (auto* e = entries; e; e = e->ifa_next) {
            if (!e->ifa_addr || e->ifa_addr->sa_family != AF_INET) continue;
            const auto* addr = reinterpret_cast<const sockaddr_in*>(e->ifa_addr);
            if (desktop_ip::endpoint(*addr).address != local.address) continue;
            bound = socket_.bind(SOCK_DGRAM, {{}, local.port}, e->ifa_name);
            break;
        }
        ::freeifaddrs(entries);
        return bound;
    }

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

// Linux Ethernet via AF_PACKET ------------------------------------------------

struct EthernetInterface {
    const char* id{};
    const char* guid{};
    const char* name{};
    MacAddress mac{};
    Ipv4Address ip{};
    bool up{};
};

enum class EthernetFilter { dcp_only, profinet };

namespace linux_packet {

inline constexpr MacAddress group{0x01, 0x0e, 0xcf, 0, 0, 0};
inline constexpr MacAddress lldp_group{0x01, 0x80, 0xc2, 0, 0, 0x0e};
inline constexpr std::uint32_t dcp_identify_req = 0xfefe0500u;
inline constexpr std::uint32_t dcp_identify_res = 0xfeff0501u;
inline constexpr std::uint32_t dcp_get_req = 0xfefd0300u;
inline constexpr std::uint32_t dcp_get_res = 0xfefd0301u;
inline constexpr std::uint32_t dcp_set_req = 0xfefd0400u;
inline constexpr std::uint32_t dcp_set_res = 0xfefd0401u;

inline std::uint16_t word(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

inline std::uint32_t dword(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(word(p)) << 16) | word(p + 2);
}

inline std::array<sock_filter, 26> request_filter(const MacAddress& mac) noexcept {
    constexpr auto packet_type = static_cast<std::uint32_t>(SKF_AD_OFF + SKF_AD_PKTTYPE);
    // Classic socket filter. Admit only inbound requests to this MAC or the
    // DCP discovery group. X holds the length of an in-band 802.1Q tag.
    return {{
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, packet_type),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dword(group.data()), 0, 2),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, word(group.data() + 4), 4, 3),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dword(mac.data()), 0, 2),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, word(mac.data() + 4), 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),

        BPF_STMT(BPF_LDX | BPF_IMM, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021Q, 0, 2),
        BPF_STMT(BPF_LDX | BPF_IMM, 4),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8892, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),

        // FrameID, ServiceID and ServiceType in one network-order word.
        BPF_STMT(BPF_LD | BPF_W | BPF_IND, 14),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dcp_identify_req, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dcp_get_req, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dcp_set_req, 0, 2),
        // Only Identify may use the multicast group. Since the destination is already known
        // to be either unicast mac or multicast group (01:...), the first 4 bytes distinguish them.
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dword(mac.data()), 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
    }};
}

// Admit inbound PROFINET (0x8892, with optional 802.1Q tag) to local MAC or DCP group, plus LLDP.
inline std::array<sock_filter, 23> profinet_filter(const MacAddress& mac) noexcept {
    constexpr auto packet_type = static_cast<std::uint32_t>(SKF_AD_OFF + SKF_AD_PKTTYPE);
    return {{
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, packet_type),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0),

        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x88cc, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dword(lldp_group.data()), 0, 2),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, word(lldp_group.data() + 4), 13, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021Q, 0, 1),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 16),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8892, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dword(mac.data()), 0, 2),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, word(mac.data() + 4), 4, 3),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dword(group.data()), 0, 2),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, word(group.data() + 4), 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
    }};
}

// NIC or kernel VLAN offload can strip even a priority-only tag (TCI = 0).
// Return the restored length, or zero for unsupported or truncated frames.
inline std::size_t restore_vlan(MutableBytes frame, std::size_t n,
                                const tpacket_auxdata& aux) noexcept {
    if (!frame.data || n < ETH_HLEN || n > frame.size || n > max_frame_size) return 0;
    if (!(aux.tp_status & TP_STATUS_VLAN_VALID)) return n;
    if (((aux.tp_status & TP_STATUS_VLAN_TPID_VALID) && aux.tp_vlan_tpid != ETH_P_8021Q) ||
        frame.size - n < 4 || n + 4 > max_frame_size || word(frame.data + 12) != 0x8892)
        return 0;
    std::memmove(frame.data + 16, frame.data + 12, n - 12);
    frame.data[12] = 0x81;
    frame.data[13] = 0;
    frame.data[14] = static_cast<std::uint8_t>(aux.tp_vlan_tci >> 8);
    frame.data[15] = static_cast<std::uint8_t>(aux.tp_vlan_tci);
    return n + 4;
}

} // namespace linux_packet

// One local DCP responder via AF_PACKET (requires CAP_NET_RAW).
class LinuxEthernetPort final : public EthernetPort {
  public:
    LinuxEthernetPort() noexcept = default;
    ~LinuxEthernetPort() override { close(); }
    LinuxEthernetPort(const LinuxEthernetPort&) = delete;
    LinuxEthernetPort& operator=(const LinuxEthernetPort&) = delete;

    // Visit every non-loopback Ethernet interface. Strings are valid only during the callback.
    template <typename Visit> static bool enumerate(Visit&& visit) noexcept {
        ifaddrs* entries{};
        if (::getifaddrs(&entries) != 0) return false;
        for (auto* entry = entries; entry; entry = entry->ifa_next) {
            const auto* link = ethernet(entry);
            if (!link) continue;
            MacAddress mac{};
            std::memcpy(mac.data(), link->sll_addr, mac.size());
            const auto ip = ipv4(entries, entry->ifa_name);
            visit(EthernetInterface{entry->ifa_name, "", entry->ifa_name, mac, ip.address,
                                    up(entry->ifa_flags)});
        }
        ::freeifaddrs(entries);
        return true;
    }

    // Snapshot the first valid IPv4 address and mask. Unnumbered ports are valid.
    // No route lookup or OS configuration change is performed.
    bool open(const char* interface_id, Identity& identity,
              EthernetFilter filter = EthernetFilter::dcp_only) noexcept {
        close();
        error_[0] = '\0';
        if (!interface_id || !*interface_id) return fail("Missing interface name");
        ifaddrs* entries{};
        if (::getifaddrs(&entries) != 0) return fail("getifaddrs", errno);
        IpSuite ip{};
        for (auto* entry = entries; entry; entry = entry->ifa_next) {
            const auto* link = ethernet(entry);
            if (!link || std::strcmp(entry->ifa_name, interface_id) != 0) continue;
            index_ = link->sll_ifindex;
            std::memcpy(mac_.data(), link->sll_addr, mac_.size());
            ip = ipv4(entries, interface_id);
            break;
        }
        ::freeifaddrs(entries);
        if (!index_) return fail("Ethernet interface not found");

        filter_ = filter;
        // Protocol zero prevents delivery on any interface until bind() below.
        fd_ = ::socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd_ < 0) {
            close();
            return fail("AF_PACKET (requires CAP_NET_RAW)", errno);
        }
        if (!enable_l2()) {
            close();
            return false;
        }
        identity.mac = mac_;
        identity.ip = ip;
        return true;
    }

    bool local_ip(IpSuite& ip) const noexcept {
        char name[IF_NAMESIZE]{};
        ifaddrs* entries{};
        if (!::if_indextoname(static_cast<unsigned>(index_), name) || ::getifaddrs(&entries) != 0)
            return false;
        ip = ipv4(entries, name);
        ::freeifaddrs(entries);
        return true;
    }

    bool link_up() const noexcept {
        ifreq req{};
        req.ifr_ifindex = index_;
        return fd_ >= 0 && ::ioctl(fd_, SIOCGIFNAME, &req) == 0 &&
               ::ioctl(fd_, SIOCGIFFLAGS, &req) == 0 && up(req.ifr_flags) &&
               ::ioctl(fd_, SIOCGIFHWADDR, &req) == 0 &&
               std::memcmp(req.ifr_hwaddr.sa_data, mac_.data(), mac_.size()) == 0;
    }

    // Return at most one complete Ethernet frame matching the selected filter.
    IoResult receive(MutableBytes frame) noexcept {
        if (fd_ < 0) return {IoStatus::closed, 0};
        if (!frame.data || frame.size < ETH_HLEN) {
            fail("Invalid Ethernet receive buffer");
            return {IoStatus::error, 0};
        }
        for (int skipped = 0; skipped < 32; ++skipped) {
            alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(tpacket_auxdata))]{};
            iovec part{frame.data, frame.size};
            msghdr msg{};
            msg.msg_iov = &part;
            msg.msg_iovlen = 1;
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
            const auto received = ::recvmsg(fd_, &msg, 0);
            if (received < 0) {
                if (errno == ENETDOWN || desktop_ip::last_error() == IoStatus::would_block)
                    return {IoStatus::would_block, 0};
                fail("recvmsg", errno);
                return {IoStatus::error, 0};
            }
            if (received < ETH_HLEN || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) continue;
            auto n = static_cast<std::size_t>(received);
            if (std::memcmp(frame.data + 6, mac_.data(), 6) == 0) continue;

            const tpacket_auxdata* aux_ptr{};
            tpacket_auxdata aux{};
            for (auto* cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
                if (cmsg->cmsg_level == SOL_PACKET && cmsg->cmsg_type == PACKET_AUXDATA &&
                    cmsg->cmsg_len >= CMSG_LEN(sizeof(tpacket_auxdata))) {
                    std::memcpy(&aux, CMSG_DATA(cmsg), sizeof(aux));
                    aux_ptr = &aux;
                    break;
                }
            }
            if (!aux_ptr) continue;
            n = linux_packet::restore_vlan(frame, n, *aux_ptr);
            if (n) return {IoStatus::ok, n};
        }
        return {IoStatus::would_block, 0};
    }

    bool send(Bytes frame) noexcept override {
        const auto header = ethernet_header(frame);
        if (fd_ < 0 || !header.payload_offset || frame.size > header.payload_offset + 1500 ||
            std::memcmp(frame.data + 6, mac_.data(), 6) != 0)
            return fail("Invalid Ethernet frame");
        if (filter_ == EthernetFilter::profinet) {
            const bool is_pn = header.ether_type == 0x8892 &&
                               frame.size >= header.payload_offset + 2 && !(frame.data[0] & 1u);
            const bool is_lldp =
                header.ether_type == 0x88cc &&
                std::memcmp(frame.data, linux_packet::lldp_group.data(), 6) == 0;
            if (!is_pn && !is_lldp) return fail("Unsupported PROFINET or LLDP frame");
        } else {
            if (header.ether_type != 0x8892 || frame.size < header.payload_offset + 12 ||
                (frame.data[0] & 1u))
                return fail("Invalid local DCP reply");
            const auto reply = linux_packet::dword(frame.data + header.payload_offset);
            if (reply != linux_packet::dcp_identify_res && reply != linux_packet::dcp_get_res &&
                reply != linux_packet::dcp_set_res)
                return fail("Unsupported DCP reply");
        }

        std::uint8_t padded[60]{}; // Minimum Ethernet frame without FCS.
        if (frame.size < sizeof(padded)) {
            std::memcpy(padded, frame.data, frame.size);
            frame = {padded, sizeof(padded)};
        }

        sockaddr_ll peer{};
        peer.sll_family = AF_PACKET;
        peer.sll_ifindex = index_;
        peer.sll_halen = ETH_ALEN;
        std::memcpy(&peer.sll_protocol, frame.data + 12, 2);
        std::memcpy(peer.sll_addr, frame.data, ETH_ALEN);
        const auto n = ::sendto(fd_, frame.data, frame.size, 0,
                                reinterpret_cast<const sockaddr*>(&peer), sizeof(peer));
        if (n < 0) return fail("sendto", errno);
        if (static_cast<std::size_t>(n) != frame.size) return fail("Incomplete frame send");
        return true;
    }

    void close() noexcept {
        desktop_ip::close_socket(fd_); // Also releases multicast membership.
        index_ = 0;
        mac_ = {};
        filter_ = EthernetFilter::dcp_only;
    }

    const char* error() const noexcept { return error_; }

  private:
    static bool up(unsigned flags) noexcept {
        return (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING);
    }

    static const sockaddr_ll* ethernet(const ifaddrs* entry) noexcept {
        if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_PACKET) return nullptr;
        const auto* link = reinterpret_cast<const sockaddr_ll*>(entry->ifa_addr);
        if (link->sll_hatype != ARPHRD_ETHER || link->sll_halen != ETH_ALEN ||
            (link->sll_addr[0] & 1u) || std::memcmp(link->sll_addr, MacAddress{}.data(), 6) == 0)
            return nullptr;
        return link;
    }

    static IpSuite ipv4(const ifaddrs* entries, const char* name) noexcept {
        for (auto* e = entries; e; e = e->ifa_next) {
            if (!e->ifa_addr || e->ifa_addr->sa_family != AF_INET || !e->ifa_netmask ||
                std::strcmp(e->ifa_name, name) != 0)
                continue;
            IpSuite ip{};
            ip.address =
                desktop_ip::endpoint(*reinterpret_cast<const sockaddr_in*>(e->ifa_addr)).address;
            ip.mask =
                desktop_ip::endpoint(*reinterpret_cast<const sockaddr_in*>(e->ifa_netmask)).address;
            if (valid_ip_suite(ip)) return ip;
        }
        return {};
    }

    bool add_multicast(const MacAddress& group) noexcept {
        packet_mreq membership{};
        membership.mr_ifindex = index_;
        membership.mr_type = PACKET_MR_MULTICAST;
        membership.mr_alen = ETH_ALEN;
        std::memcpy(membership.mr_address, group.data(), ETH_ALEN);
        return ::setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &membership,
                            sizeof(membership)) == 0;
    }

    bool enable_l2() noexcept {
        if (filter_ == EthernetFilter::profinet) {
            auto code = linux_packet::profinet_filter(mac_);
            sock_fprog filter{static_cast<unsigned short>(code.size()), code.data()};
            if (::setsockopt(fd_, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0)
                return fail("SO_ATTACH_FILTER", errno);
        } else {
            auto code = linux_packet::request_filter(mac_);
            sock_fprog filter{static_cast<unsigned short>(code.size()), code.data()};
            if (::setsockopt(fd_, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0)
                return fail("SO_ATTACH_FILTER", errno);
        }
        const int enabled = 1;
        if (::setsockopt(fd_, SOL_PACKET, PACKET_AUXDATA, &enabled, sizeof(enabled)) != 0)
            return fail("PACKET_AUXDATA", errno);
        if (!add_multicast(linux_packet::group)) return fail("DCP multicast membership", errno);
        if (filter_ == EthernetFilter::profinet && !add_multicast(linux_packet::lldp_group))
            return fail("LLDP multicast membership", errno);

        sockaddr_ll local{};
        local.sll_family = AF_PACKET;
        local.sll_protocol = htons(ETH_P_ALL); // Both native and VLAN EtherTypes, filtered above.
        local.sll_ifindex = index_;
        if (::bind(fd_, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0)
            return fail("AF_PACKET bind", errno);
        return true;
    }

    bool fail(const char* message, int code = 0) noexcept {
        std::snprintf(error_, sizeof(error_), "%s%s%s", message, code ? ": " : "",
                      code ? std::strerror(code) : "");
        return false;
    }

    int fd_{-1};
    int index_{};
    MacAddress mac_{};
    EthernetFilter filter_{EthernetFilter::dcp_only};
    char error_[192]{};
};

} // namespace pem
