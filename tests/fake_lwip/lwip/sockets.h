// SPDX-License-Identifier: MIT
#pragma once
#include "def.h"
#include <cstddef>

constexpr int AF_INET = 2, SOCK_STREAM = 1, SOCK_DGRAM = 2, F_SETFL = 4, O_NONBLOCK = 8,
              MSG_TRUNC = 16;
struct sockaddr {};
struct sockaddr_in {
    std::uint8_t sin_len, sin_family;
    u16_t sin_port;
    struct {
        std::uint32_t s_addr;
    } sin_addr;
};
struct iovec {
    void* iov_base;
    std::size_t iov_len;
};
struct msghdr {
    void* msg_name;
    std::size_t msg_namelen;
    iovec* msg_iov;
    std::size_t msg_iovlen;
    int msg_flags;
};
int lwip_socket(int, int, int);
int lwip_fcntl(int, int, int);
int lwip_close(int);
int lwip_bind(int, const sockaddr*, std::size_t);
int lwip_listen(int, int);
int lwip_accept(int, sockaddr*, void*);
int lwip_recv(int, void*, std::size_t, int);
int lwip_send(int, const void*, std::size_t, int);
int lwip_recvmsg(int, msghdr*, int);
int lwip_sendto(int, const void*, std::size_t, int, const sockaddr*, std::size_t);

// Model the BSD aliases enabled by LWIP_COMPAT_SOCKETS=1.
#define accept(s, a, n) lwip_accept(s, a, n)
#define bind(s, a, n) lwip_bind(s, a, n)
#define listen(s, n) lwip_listen(s, n)
#define poll(fds, n, timeout) lwip_poll(fds, n, timeout)
#define select(n, r, w, e, t) lwip_select(n, r, w, e, t)
#define send(s, p, n, flags) lwip_send(s, p, n, flags)
