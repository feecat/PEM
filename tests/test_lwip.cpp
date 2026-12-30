// SPDX-License-Identifier: MIT
#include "pem_platform.hpp"
#include "support.hpp"
#include "lwip/netif.h"
#include "lwip/sockets.h"

#include <cerrno>

using namespace fixture;
using namespace pem;

static Packet tx_memory, wire;
static pbuf tx{};
static int received_frees{}, tx_frees{};
static bool oom{}, truncated{}, fail_bind{};
static int closes{};
static int receive_result = 1;
static int receive_errno = EWOULDBLOCK;
static int udp_errno = 0;
static sockaddr_in bound{};

pbuf* pbuf_alloc(int layer, u16_t length, int type) {
    CHECK(layer == PBUF_RAW_TX && type == PBUF_RAM);
    if (oom) return nullptr;
    tx_memory.assign(length, 0xcc);
    tx = {nullptr, tx_memory.data(), length, length};
    return &tx;
}
int pbuf_free(pbuf* p) {
    if (p == &tx)
        ++tx_frees;
    else
        ++received_frees;
    return 1;
}
u16_t pbuf_copy_partial(const pbuf* p, void* out, u16_t length, u16_t offset) {
    auto* dst = static_cast<std::uint8_t*>(out);
    u16_t copied = 0;
    for (; p && copied < length; p = p->next) {
        if (offset >= p->len) {
            offset -= p->len;
            continue;
        }
        const auto n = static_cast<u16_t>(std::min(length - copied, p->len - offset));
        std::memcpy(dst + copied, p->payload + offset, n);
        copied += n;
        offset = 0;
    }
    return copied;
}
int pbuf_take_at(pbuf* p, const void* data, u16_t length, u16_t offset) {
    if (offset + length > p->len) return -1;
    std::memcpy(p->payload + offset, data, length);
    return ERR_OK;
}
static int transmit(netif*, pbuf* p) {
    wire.assign(p->payload, p->payload + p->len);
    return ERR_OK;
}

static void test_l2() {
    netif nic{true, true, 1500, transmit};
    LwipEthernetPort eth(nic);
    Configuration config;
    Device device(identity(), eth, config, {}, {});
    CHECK(device.select(nullptr, 0));
    CHECK(device.set_link(true, 0));
    device.poll(0);
    auto request = identify();
    request.insert(request.begin() + 12, {0x81, 0, 0xa0, 1});
    request.insert(request.begin(), ETH_PAD_SIZE, 0xaa);
    const auto n = static_cast<u16_t>(request.size());
    pbuf tail{nullptr, request.data() + 11, static_cast<u16_t>(n - 11), static_cast<u16_t>(n - 11)};
    pbuf head{&tail, request.data(), 11, n};
    CHECK(eth.input(&head, device, 1));
    CHECK(received_frees == 1 && tx_frees == 1);
    CHECK(wire.size() >= ETH_PAD_SIZE + 60 && wire[ETH_PAD_SIZE + 12] == 0x81 &&
          wire[ETH_PAD_SIZE + 18] == 0xfe && wire[ETH_PAD_SIZE + 19] == 0xff);
    CHECK(std::all_of(wire.begin(), wire.begin() + ETH_PAD_SIZE, [](auto c) { return c == 0; }));
    request[ETH_PAD_SIZE + 16] = 8;
    const auto original = request;
    CHECK(!eth.input(&head, device, 2) && request == original && received_frees == 1);
    head.next = nullptr;
    CHECK(!eth.input(&head, device, 3) && received_frees == 1);
    const std::uint8_t small[14]{};
    CHECK(eth.send({small, 14}) && wire.size() == 60 + ETH_PAD_SIZE);
    CHECK(std::all_of(wire.begin(), wire.end(), [](auto c) { return c == 0; }));
    oom = true;
    CHECK(!eth.send({small, 14}) && tx_frees == 2);
    oom = false;
    nic.linked = false;
    CHECK(!eth.send({small, 14}) && !eth.send({nullptr, 14}));
}

int lwip_socket(int family, int type, int protocol) {
    CHECK(family == AF_INET && !protocol);
    return type == SOCK_STREAM ? 10 : 11;
}
int lwip_fcntl(int, int flag, int value) {
    CHECK(flag == F_SETFL && value == O_NONBLOCK);
    return 0;
}
int lwip_close(int fd) {
    CHECK(fd >= 10 && fd <= 12);
    ++closes;
    return 0;
}
int lwip_bind(int, const sockaddr* addr, std::size_t n) {
    CHECK(n == sizeof bound);
    std::memcpy(&bound, addr, n);
    return fail_bind ? -1 : 0;
}
int lwip_listen(int fd, int count) {
    CHECK(fd == 10 && count == 1);
    return 0;
}
int lwip_accept(int fd, sockaddr*, void*) {
    CHECK(fd == 10);
    return 12;
}
int lwip_recv(int fd, void*, std::size_t, int) {
    CHECK(fd == 12);
    if (receive_result < 0) errno = receive_errno;
    return receive_result;
}
int lwip_send(int fd, const void*, std::size_t n, int) {
    CHECK(fd == 12 && n == 4);
    return 2;
}
int lwip_recvmsg(int fd, msghdr* msg, int) {
    CHECK(fd == 11 && msg->msg_iovlen == 1 && msg->msg_iov->iov_len >= 1);
    if (udp_errno) {
        errno = udp_errno;
        return -1;
    }
    std::memcpy(msg->msg_name, &bound, sizeof bound);
    msg->msg_flags = truncated ? MSG_TRUNC : 0;
    static_cast<std::uint8_t*>(msg->msg_iov->iov_base)[0] = 123;
    return 1;
}
int lwip_sendto(int fd, const void*, std::size_t n, int, const sockaddr* addr, std::size_t len) {
    CHECK(fd == 11 && len == sizeof bound && !std::memcmp(addr, &bound, len));
    if (udp_errno) {
        errno = udp_errno;
        return -1;
    }
    return static_cast<int>(n);
}

static void test_sockets() {
    LwipTcpPort tcp;
    LwipUdpPort udp;
    const Endpoint endpoint{{192, 0, 2, 11}, 502};
    std::uint8_t data[4]{};
    CHECK(tcp.accept() == IoStatus::closed);
    fail_bind = true;
    CHECK(!tcp.listen(endpoint) && closes == 1);
    fail_bind = false;
    CHECK(tcp.listen(endpoint) && !tcp.listen(endpoint));
    CHECK(bound.sin_port == lwip_htons(502) && bound.sin_family == AF_INET &&
          std::memcmp(&bound.sin_addr.s_addr, endpoint.address.data(), 4) == 0);
    CHECK(tcp.accept() == IoStatus::ok && tcp.accept() == IoStatus::would_block);
    CHECK(tcp.send({data, 4}).size == 2);
    receive_result = -1;
    receive_errno = EWOULDBLOCK;
    CHECK(tcp.receive({data, 4}).status == IoStatus::would_block);
    receive_errno = ECONNRESET;
    CHECK(tcp.receive({data, 4}).status == IoStatus::closed);
    receive_result = 0;
    CHECK(tcp.receive({data, 4}).status == IoStatus::closed);
    tcp.stop();
    tcp.stop();
    CHECK(closes == 3);
    CHECK(udp.bind(endpoint));
    Endpoint peer{};
    udp_errno = ECONNRESET;
    CHECK(udp.receive({data, 4}, peer).status == IoStatus::error);
    CHECK(udp.send({data, 4}, endpoint).status == IoStatus::error);
    udp_errno = 0;
    truncated = true;
    CHECK(udp.receive({data, 4}, peer).status == IoStatus::error && !peer.port);
    truncated = false;
    CHECK(udp.receive({data, 4}, peer).size == 1 && data[0] == 123);
    CHECK(peer.address == endpoint.address && peer.port == 502);
    CHECK(udp.send({data, 4}, peer).size == 4);
    udp.stop();
    CHECK(closes == 4 && udp.send({data, 4}, peer).status == IoStatus::closed);
}

int main() {
    test_l2();
    test_sockets();
}
