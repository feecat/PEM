// SPDX-License-Identifier: MIT
#include "pem_platform.hpp"
#ifndef _WIN32
#include <poll.h>
#endif
#include "check.hpp"

#include <chrono>
#include <cstring>
#include <thread>

using namespace pem;

namespace {
constexpr Endpoint loopback{{127, 0, 0, 1}, 0};

template <typename Predicate> void wait_for(Predicate done) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!done()) {
        CHECK(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

template <typename Action> IoResult wait_io(Action action) {
    IoResult result;
    wait_for([&] {
        result = action();
        return result.status != IoStatus::would_block;
    });
    return result;
}

// Independent TCP client. Connect only to a port assigned to our own listener.
class Client {
  public:
    explicit Client(Endpoint server) {
        CHECK(server.address == loopback.address && server.port);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(server.port);
#if defined(_WIN32)
        socket_ = ::socket(AF_INET, SOCK_STREAM, 0);
        CHECK(socket_ != INVALID_SOCKET);
        u_long enabled = 1;
        CHECK(::ioctlsocket(socket_, FIONBIO, &enabled) == 0);
#else
        socket_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        CHECK(socket_ >= 0);
#endif
        if (::connect(socket_, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) return;
#if defined(_WIN32)
        CHECK(::WSAGetLastError() == WSAEWOULDBLOCK);
        WSAPOLLFD event{socket_, POLLWRNORM, 0};
        CHECK(::WSAPoll(&event, 1, 3000) == 1);
#else
        CHECK(errno == EINPROGRESS);
        pollfd event{socket_, POLLOUT, 0};
        CHECK(::poll(&event, 1, 3000) == 1);
#endif
        CHECK((event.revents & POLLOUT) && !(event.revents & (POLLERR | POLLHUP | POLLNVAL)));
    }

    ~Client() { desktop_ip::close_socket(socket_); }
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    template <std::size_t N> void write(const std::uint8_t (&data)[N]) {
        std::size_t sent = 0;
        wait_for([&] {
            const auto n = ::send(socket_, reinterpret_cast<const char*>(data + sent),
                                  static_cast<int>(N - sent), desktop_ip::send_flags);
            if (n < 0) {
                CHECK(desktop_ip::last_error() == IoStatus::would_block);
                return false;
            }
            CHECK(n > 0);
            sent += static_cast<std::size_t>(n);
            return sent == N;
        });
    }

    template <std::size_t N, typename Poll>
    void expect(const std::uint8_t (&expected)[N], Poll poll) {
        std::uint8_t reply[N]{};
        std::size_t received = 0;
        wait_for([&] {
            poll();
            const auto n = ::recv(socket_, reinterpret_cast<char*>(reply + received),
                                  static_cast<int>(N - received), 0);
            if (n < 0) {
                CHECK(desktop_ip::last_error() == IoStatus::would_block);
                return false;
            }
            CHECK(n > 0);
            received += static_cast<std::size_t>(n);
            return received == N;
        });
        CHECK(std::memcmp(reply, expected, N) == 0);
    }

  private:
    desktop_ip::Handle socket_;
};

void test_tcp() {
    DesktopTcpPort port;
    std::uint8_t data[3]{};
    CHECK(port.accept() == IoStatus::closed);
    CHECK(port.receive({data, sizeof(data)}).status == IoStatus::closed);
    CHECK(port.listen(loopback) && !port.listen(loopback));
    CHECK(port.accept() == IoStatus::would_block);
    const auto local = port.local_endpoint();
    DesktopTcpPort another;
    CHECK(!another.listen(local));
    CHECK(another.listen(loopback)); // A failed bind leaves the object reusable.
    {
        Client client(local);
        wait_for([&] { return port.accept() == IoStatus::ok; });
        CHECK(port.accept() == IoStatus::would_block);
        CHECK(port.receive({}).status == IoStatus::error);
        CHECK(port.receive({data, sizeof(data)}).status == IoStatus::would_block);
        CHECK(port.send({}).status == IoStatus::ok);
        CHECK(port.send({nullptr, 1}).status == IoStatus::error);
        const std::uint8_t packet[]{0, 0x81, 0xff};
        client.write(packet);
        for (auto& byte : data) {
            const auto r = wait_io([&] { return port.receive({&byte, 1}); });
            CHECK(r.status == IoStatus::ok && r.size == 1);
        }
        CHECK(std::memcmp(data, packet, sizeof(data)) == 0);
        std::size_t sent = 0;
        while (sent < sizeof(data)) {
            const auto r = wait_io([&] { return port.send({data + sent, sizeof(data) - sent}); });
            CHECK(r.status == IoStatus::ok && r.size && r.size <= sizeof(data) - sent);
            sent += r.size;
        }
        client.expect(packet, [] {});
    }
    CHECK(wait_io([&] { return port.receive({data, sizeof(data)}); }).status == IoStatus::closed);
    port.close_client();
    CHECK(port.send({data, sizeof(data)}).status == IoStatus::closed);
    {
        Client next(local);
        wait_for([&] { return port.accept() == IoStatus::ok; });
        port.stop();
    }
    port.stop();
    CHECK(!port.local_endpoint().port && port.accept() == IoStatus::closed);
    CHECK(port.listen(loopback));
}

void test_udp() {
    DesktopUdpPort receiver, sender;
    CHECK(receiver.bind(loopback) && !receiver.bind(loopback));
    const auto local = receiver.local_endpoint();
    CHECK(local.address == loopback.address && local.port);
    CHECK(!sender.bind(local) && sender.bind(loopback));
    const auto remote = sender.local_endpoint();
    CHECK(remote.address == loopback.address && remote.port && remote.port != local.port);
    Endpoint peer = local;
    std::uint8_t data[3]{};
    const auto read = [&] { return receiver.receive({data, sizeof(data)}, peer); };
    CHECK(receiver.receive({}, peer).status == IoStatus::error);
    CHECK(read().status == IoStatus::would_block && peer.port == local.port);

    const std::uint8_t packet[]{1, 0x80, 3, 4};
    CHECK(sender.send({nullptr, 1}, local).status == IoStatus::error);
    static constexpr std::uint8_t oversized[65508]{};
    CHECK(sender.send({oversized, sizeof(oversized)}, local).status == IoStatus::error);
    CHECK(sender.send({packet, sizeof(packet)}, local).size == sizeof(packet));
    auto result = wait_io(read);
    CHECK(result.status == IoStatus::error && !result.size);
    CHECK(peer.address == local.address && peer.port == local.port);

    CHECK(sender.send({packet, sizeof(data)}, local).size == sizeof(data));
    result = wait_io(read);
    CHECK(result.status == IoStatus::ok && result.size == sizeof(data));
    CHECK(std::memcmp(packet, data, sizeof(data)) == 0);
    CHECK(peer.address == remote.address && peer.port == remote.port);
    CHECK(receiver.send({}, peer).status == IoStatus::ok);
    result = wait_io([&] { return sender.receive({data, sizeof(data)}, peer); });
    CHECK(result.status == IoStatus::ok && !result.size);
    CHECK(peer.address == local.address && peer.port == local.port);
    receiver.stop();
    receiver.stop();
    CHECK(!receiver.local_endpoint().port && read().status == IoStatus::closed);
    CHECK(receiver.send({}, remote).status == IoStatus::closed);
    CHECK(receiver.bind(local));
}

// Production Modbus configurations require a nonzero port. Let the OS assign a
// private test port atomically without a reserve/close/rebind race.
struct EphemeralPort final : TcpPort {
    DesktopTcpPort tcp;
    bool listen(Endpoint requested) noexcept override {
        return requested.address == loopback.address && tcp.listen(loopback);
    }
    IoStatus accept() noexcept override { return tcp.accept(); }
    IoResult receive(MutableBytes b) noexcept override { return tcp.receive(b); }
    IoResult send(Bytes b) noexcept override { return tcp.send(b); }
    void close_client() noexcept override { tcp.close_client(); }
    void stop() noexcept override { tcp.stop(); }
};

void test_modbus() {
    EphemeralPort port;
    ModbusTcpConfig config;
    config.local.address = loopback.address;
    std::uint8_t input[2]{}, output[2]{};
    ProcessImage image({input, sizeof(input)}, {output, sizeof(output)});
    image.activate(Bus::modbus_tcp);
    const std::uint8_t sample[]{0xab, 0xcd};
    CHECK(image.publish_inputs({sample, sizeof(sample)}));
    ModbusTcpServer server(port, config);
    std::uint64_t now = 0;
    CHECK(server.start(image, now));
    auto poll = [&] { server.poll(++now); };
    {
        Client client(port.tcp.local_endpoint());
        const std::uint8_t read[]{0x12, 0x34, 0, 0, 0, 6, 1, 4, 0, 0, 0, 1};
        const std::uint8_t response[]{0x12, 0x34, 0, 0, 0, 5, 1, 4, 2, 0xab, 0xcd};
        client.write(read);
        client.expect(response, poll);
        CHECK(server.connected() && !image.outputs_valid());
        const std::uint8_t write[]{0x12, 0x35, 0, 0, 0, 6, 1, 6, 0, 0, 0x77, 0x88};
        client.write(write);
        client.expect(write, poll);
        CHECK(image.outputs_valid() && output[0] == 0x77 && output[1] == 0x88);
    }
    wait_for([&] {
        poll();
        return !server.connected();
    });
    CHECK(!image.outputs_valid() && output[0] == 0 && output[1] == 0);
    server.stop();
    CHECK(!port.tcp.local_endpoint().port);
}
} // namespace

int main() {
    test_tcp();
    test_udp();
    test_modbus();
}
