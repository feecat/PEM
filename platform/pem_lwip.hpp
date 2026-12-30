// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once

#ifndef PEM_PLATFORM_LWIP
#define PEM_PLATFORM_LWIP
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

#include <cstring>
#include "lwip/opt.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"

#ifndef PEM_WITH_LWIP_SOCKETS
#define PEM_WITH_LWIP_SOCKETS (!NO_SYS && LWIP_SOCKET && LWIP_NETCONN)
#endif

#if PEM_WITH_LWIP_SOCKETS
#if NO_SYS || !LWIP_NETCONN || !LWIP_SOCKET || !LWIP_IPV4 || !LWIP_TCP || !LWIP_UDP
#error                                                                                             \
    "PEM lwIP sockets require NO_SYS=0, LWIP_NETCONN, LWIP_SOCKET, LWIP_IPV4, LWIP_TCP and LWIP_UDP"
#endif
#include "lwip/def.h"
#include "lwip/errno.h"
#include "lwip/sockets.h"
#if !defined(EWOULDBLOCK)
#include <cerrno>
#endif
// Avoid clashes between BSD compatibility macros and C++ method names.
#undef accept
#undef bind
#undef listen
#undef poll
#undef select
#undef send
#endif

namespace pem {

// lwIP Ethernet (netif / pbuf) ------------------------------------------------

namespace lwip_detail {

inline constexpr std::size_t untagged_header = 14;
inline constexpr std::size_t vlan_header = 18;
inline constexpr std::size_t minimum_frame = 60; // FCS is supplied by the MAC.
inline constexpr std::size_t alignment_pad = ETH_PAD_SIZE;
static_assert(alignment_pad + max_frame_size <= 0xffffu, "lwIP pbuf length overflow");

inline bool fits_mtu(Bytes prefix, std::size_t size, std::size_t mtu) noexcept {
    const auto header = ethernet_header(prefix).payload_offset;
    return header && size >= header && size - header <= mtu &&
           size - header <= max_frame_size - vlan_header;
}

} // namespace lwip_detail

// One port per Ethernet netif. The driver owns the netif for the port's lifetime.
class LwipEthernetPort final : public EthernetPort {
  public:
    explicit LwipEthernetPort(netif& nic) noexcept : interface_(nic) {}
    LwipEthernetPort(const LwipEthernetPort&) = delete;
    LwipEthernetPort& operator=(const LwipEthernetPort&) = delete;

    // Call before netif->input, in the same serialized context as Device.
    // true: consumed and released the caller's reference. false: still caller-owned.
    bool input(pbuf* packet, Device& device, std::uint64_t now_us) noexcept {
        if (!packet || packet->tot_len < lwip_detail::alignment_pad + lwip_detail::untagged_header ||
            packet->tot_len > lwip_detail::alignment_pad + rx_.size())
            return false;

        const std::size_t size = packet->tot_len - lwip_detail::alignment_pad;
        const auto count =
            static_cast<u16_t>(size < lwip_detail::vlan_header ? size : lwip_detail::vlan_header);
        const Bytes prefix{rx_.data(), count};
        if (pbuf_copy_partial(packet, rx_.data(), count, ETH_PAD_SIZE) != count ||
            !fieldbus_frame(prefix) || !lwip_detail::fits_mtu(prefix, size, interface_.mtu))
            return false;

        // The MAC header itself may straddle two pbufs. Leave the chain untouched
        // until Device has decided whether to consume this frame.
        const auto rest = static_cast<u16_t>(size - count);
        const auto offset = static_cast<u16_t>(lwip_detail::alignment_pad + count);
        if (rest && pbuf_copy_partial(packet, rx_.data() + count, rest, offset) != rest)
            return false;
        if (!device.receive({rx_.data(), size}, now_us)) return false;
        pbuf_free(packet);
        return true;
    }

    bool send(Bytes frame) noexcept override {
        if (!interface_.linkoutput || !netif_is_up(&interface_) || !netif_is_link_up(&interface_) ||
            !lwip_detail::fits_mtu(frame, frame.size, interface_.mtu))
            return false;

        const std::size_t wire_size =
            frame.size < lwip_detail::minimum_frame ? lwip_detail::minimum_frame : frame.size;
        const auto total = static_cast<u16_t>(lwip_detail::alignment_pad + wire_size);
        pbuf* packet = pbuf_alloc(PBUF_RAW_TX, total, PBUF_RAM);
        if (!packet) return false;

        // The driver removes ETH_PAD_SIZE before transmission. Zero both kinds
        // of padding so that short frames cannot expose stale packet memory.
        static constexpr std::uint8_t zeros[lwip_detail::minimum_frame +
                                            lwip_detail::alignment_pad]{};
        bool ok = true;
#if ETH_PAD_SIZE
        ok = pbuf_take_at(packet, zeros, ETH_PAD_SIZE, 0) == ERR_OK;
#endif
        if (ok)
            ok = pbuf_take_at(packet, frame.data, static_cast<u16_t>(frame.size), ETH_PAD_SIZE) ==
                 ERR_OK;
        if (ok && wire_size > frame.size) {
            const auto count = static_cast<u16_t>(wire_size - frame.size);
            const auto offset = static_cast<u16_t>(lwip_detail::alignment_pad + frame.size);
            ok = pbuf_take_at(packet, zeros, count, offset) == ERR_OK;
        }
        if (ok) ok = interface_.linkoutput(&interface_, packet) == ERR_OK;
        pbuf_free(packet);
        return ok;
    }

  private:
    netif& interface_;
    std::array<std::uint8_t, max_frame_size> rx_{};
};

// Optional lwIP IPv4 sockets --------------------------------------------------

#if PEM_WITH_LWIP_SOCKETS

namespace lwip_detail {

inline constexpr std::size_t max_ipv4_datagram = 65535 - 20 - 8;

inline sockaddr_in socket_address(Endpoint endpoint) noexcept {
    sockaddr_in address{};
#if LWIP_SOCKET_HAVE_SA_LEN
    address.sin_len = static_cast<decltype(address.sin_len)>(sizeof(address));
#endif
    address.sin_family = AF_INET;
    address.sin_port = lwip_htons(endpoint.port);
    std::memcpy(&address.sin_addr.s_addr, endpoint.address.data(), endpoint.address.size());
    return address;
}

inline IoStatus socket_error(int code, bool stream = false) noexcept {
    if (code == EWOULDBLOCK || code == EAGAIN || code == EINTR) return IoStatus::would_block;
    if (stream && (code == ECONNRESET || code == ECONNABORTED || code == ENOTCONN || code == EPIPE))
        return IoStatus::closed;
    return IoStatus::error;
}

inline void close_socket(int& descriptor) noexcept {
    if (descriptor >= 0) {
        ::lwip_close(descriptor);
        descriptor = -1;
    }
}

inline int open_bound_socket(int type, Endpoint local) noexcept {
    int descriptor = ::lwip_socket(AF_INET, type, 0);
    if (descriptor < 0) return -1;
    const auto address = socket_address(local);
    if (::lwip_fcntl(descriptor, F_SETFL, O_NONBLOCK) < 0 ||
        ::lwip_bind(descriptor, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        close_socket(descriptor);
    }
    return descriptor;
}

} // namespace lwip_detail

// Socket calls run in an application task, outside the lwIP core lock.
// One listener and at most one accepted connection per instance.
class LwipTcpPort final : public TcpPort {
  public:
    LwipTcpPort() noexcept = default;
    ~LwipTcpPort() override { stop(); }
    LwipTcpPort(const LwipTcpPort&) = delete;
    LwipTcpPort& operator=(const LwipTcpPort&) = delete;

    bool listen(Endpoint local) noexcept override {
        if (listener_ >= 0) return false;
        listener_ = lwip_detail::open_bound_socket(SOCK_STREAM, local);
        if (listener_ < 0) return false;
        if (::lwip_listen(listener_, 1) < 0) {
            stop();
            return false;
        }
        return true;
    }

    IoStatus accept() noexcept override {
        if (listener_ < 0) return IoStatus::closed;
        if (client_ >= 0) return IoStatus::would_block;
        sockaddr_in peer{};
        auto len = static_cast<decltype(msghdr::msg_namelen)>(sizeof(peer));
        const int descriptor =
            ::lwip_accept(listener_, reinterpret_cast<sockaddr*>(&peer), &len);
        if (descriptor < 0) return lwip_detail::socket_error(errno);
        client_ = descriptor;
        if (::lwip_fcntl(client_, F_SETFL, O_NONBLOCK) < 0) {
            close_client();
            return IoStatus::error;
        }
        if (len >= sizeof(peer) && peer.sin_family == AF_INET) {
            std::memcpy(peer_.address.data(), &peer.sin_addr.s_addr, peer_.address.size());
            peer_.port = lwip_ntohs(peer.sin_port);
        } else {
            peer_ = {};
        }
        return IoStatus::ok;
    }

    Endpoint peer_endpoint() const noexcept override { return peer_; }

    IoResult receive(MutableBytes destination) noexcept override {
        if (client_ < 0) return {IoStatus::closed, 0};
        if (!destination.data || !destination.size) return {IoStatus::error, 0};
        const auto count = ::lwip_recv(client_, destination.data, destination.size, 0);
        if (count < 0) return {lwip_detail::socket_error(errno, true), 0};
        if (count == 0) return {IoStatus::closed, 0};
        return {IoStatus::ok, static_cast<std::size_t>(count)};
    }

    IoResult send(Bytes source) noexcept override {
        if (client_ < 0) return {IoStatus::closed, 0};
        if (!source.size) return {IoStatus::ok, 0};
        if (!source.data) return {IoStatus::error, 0};
        const auto count = ::lwip_send(client_, source.data, source.size, 0);
        if (count < 0) return {lwip_detail::socket_error(errno, true), 0};
        if (count == 0) return {IoStatus::would_block, 0};
        return {IoStatus::ok, static_cast<std::size_t>(count)};
    }

    void close_client() noexcept override {
        lwip_detail::close_socket(client_);
        peer_ = {};
    }

    void stop() noexcept override {
        close_client();
        lwip_detail::close_socket(listener_);
    }

  private:
    int listener_{-1};
    int client_{-1};
    Endpoint peer_{};
};

class LwipUdpPort final : public UdpPort {
  public:
    LwipUdpPort() noexcept = default;
    ~LwipUdpPort() override { stop(); }
    LwipUdpPort(const LwipUdpPort&) = delete;
    LwipUdpPort& operator=(const LwipUdpPort&) = delete;

    bool bind(Endpoint local) noexcept override {
        if (socket_ >= 0) return false;
        socket_ = lwip_detail::open_bound_socket(SOCK_DGRAM, local);
        return socket_ >= 0;
    }

    // A truncated datagram is discarded. Only complete datagrams update peer.
    IoResult receive(MutableBytes destination, Endpoint& peer) noexcept override {
        if (socket_ < 0) return {IoStatus::closed, 0};
        if (!destination.data || !destination.size) return {IoStatus::error, 0};

        // recvmsg exposes truncation, even if a datagram exactly fills the buffer.
        sockaddr_in from{};
        iovec buffer{};
        buffer.iov_base = destination.data;
        buffer.iov_len = destination.size;
        msghdr message{};
        message.msg_name = &from;
        message.msg_namelen = sizeof(from);
        message.msg_iov = &buffer;
        message.msg_iovlen = 1;
        const auto count = ::lwip_recvmsg(socket_, &message, 0);
        if (count < 0) return {lwip_detail::socket_error(errno), 0};
        if ((message.msg_flags & MSG_TRUNC) || static_cast<std::size_t>(count) > destination.size ||
            message.msg_namelen < sizeof(from) || from.sin_family != AF_INET)
            return {IoStatus::error, 0};
        std::memcpy(peer.address.data(), &from.sin_addr.s_addr, peer.address.size());
        peer.port = lwip_ntohs(from.sin_port);
        return {IoStatus::ok, static_cast<std::size_t>(count)};
    }

    IoResult send(Bytes source, Endpoint peer) noexcept override {
        if (socket_ < 0) return {IoStatus::closed, 0};
        if ((source.size && !source.data) || source.size > lwip_detail::max_ipv4_datagram)
            return {IoStatus::error, 0};
        const auto address = lwip_detail::socket_address(peer);
        static constexpr std::uint8_t empty{};
        const auto count =
            ::lwip_sendto(socket_, source.size ? source.data : &empty, source.size, 0,
                          reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        if (count < 0) return {lwip_detail::socket_error(errno), 0};
        if (static_cast<std::size_t>(count) != source.size) return {IoStatus::error, 0};
        return {IoStatus::ok, source.size};
    }

    void stop() noexcept override { lwip_detail::close_socket(socket_); }

  private:
    int socket_{-1};
};

#endif

} // namespace pem
