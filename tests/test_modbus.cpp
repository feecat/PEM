// SPDX-License-Identifier: MIT
#include "pem.hpp"
#include "check.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <initializer_list>

namespace {
using namespace pem;
using List = std::initializer_list<std::uint8_t>;

// A deterministic byte stream with no sockets or wall-clock dependencies.
struct Port final : TcpPort {
    std::array<std::uint8_t, 600> rx{};
    std::array<std::uint8_t, 600> tx{};
    std::size_t queued{}, consumed{}, sent{};
    std::size_t max_read{260}, max_write{260};
    bool listening{}, open{}, allow_listen{true};
    IoStatus next_client{IoStatus::ok};
    IoStatus read_status{IoStatus::ok}, write_status{IoStatus::ok};
    Endpoint bound{};

    bool listen(Endpoint local) noexcept override {
        bound = local;
        listening = true;
        return allow_listen;
    }
    IoStatus accept() noexcept override {
        CHECK(listening && !open);
        open = next_client == IoStatus::ok;
        return next_client;
    }
    IoResult receive(MutableBytes to) noexcept override {
        CHECK(open && to.size > 0);
        if (read_status != IoStatus::ok) return {read_status, 0};
        if (consumed == queued) return {IoStatus::would_block, 0};
        const auto n = std::min({to.size, queued - consumed, max_read});
        std::memcpy(to.data, rx.data() + consumed, n);
        consumed += n;
        return {IoStatus::ok, n};
    }
    IoResult send(Bytes from) noexcept override {
        CHECK(open && from.size > 0);
        if (write_status != IoStatus::ok) return {write_status, 0};
        const auto n = std::min(from.size, max_write);
        CHECK(sent + n <= tx.size());
        std::memcpy(tx.data() + sent, from.data, n);
        sent += n;
        return {IoStatus::ok, n};
    }
    void close_client() noexcept override {
        CHECK(open);
        open = false;
        consumed = queued = 0;
    }
    void stop() noexcept override {
        CHECK(!open);
        listening = false;
    }

    void append(Bytes pdu, std::uint8_t unit = 1, std::uint8_t id = 0x23) {
        if (consumed == queued) consumed = queued = 0;
        CHECK(queued + 7 + pdu.size <= rx.size() && pdu.size <= 253);
        for (const auto c :
             List{0x01, id, 0, 0, 0, static_cast<std::uint8_t>(pdu.size + 1), unit}) {
            rx[queued++] = c;
        }
        std::memcpy(rx.data() + queued, pdu.data, pdu.size);
        queued += pdu.size;
    }
    void queue(List pdu, std::uint8_t unit = 1, std::uint8_t id = 0x23) {
        append({pdu.begin(), pdu.size()}, unit, id);
    }
    void expect(List pdu, std::uint8_t unit = 1, std::uint8_t id = 0x23) {
        CHECK(sent == pdu.size() + 7);
        CHECK(tx[0] == 1 && tx[1] == id && tx[2] == 0 && tx[3] == 0);
        CHECK(tx[4] == 0 && tx[5] == pdu.size() + 1 && tx[6] == unit);
        CHECK(std::memcmp(tx.data() + 7, pdu.begin(), pdu.size()) == 0);
        sent = 0;
    }
};

struct Setup {
    std::uint8_t inputs[6]{}, outputs[6]{};
    Port port;
    ProcessImage image{{inputs, sizeof inputs}, {outputs, sizeof outputs}};
    ModbusTcpServer server;

    explicit Setup(ModbusTcpConfig config = {}) : server(port, config) {
        image.activate(Bus::modbus_tcp);
        CHECK(server.kind() == Bus::modbus_tcp);
        CHECK(server.start(image, 0));
        CHECK(port.listening && !server.connected() && !server.controls_outputs());
    }
    ~Setup() { server.stop(); }
    void exchange(std::uint64_t now, List request, List reply) {
        port.queue(request);
        server.poll(now);
        port.expect(reply);
    }
};

void registers_and_writer() {
    Setup s;
    CHECK(s.port.bound.port == 502);
    s.port.next_client = IoStatus::would_block;
    s.server.poll(0);
    CHECK(!s.server.connected());
    s.port.next_client = IoStatus::ok;
    s.exchange(0, {4, 0, 0, 0, 1}, {0x84, 4});
    s.exchange(0, {3, 0, 0, 0, 1}, {0x83, 4});
    const std::uint8_t sample[] = {0x11, 0x22, 0x43, 0x21, 0xab, 0xcd};
    CHECK(s.image.publish_inputs({sample, sizeof sample}));
    s.exchange(0, {4, 0, 1, 0, 2}, {4, 4, 0x43, 0x21, 0xab, 0xcd});
    CHECK(s.server.connected() && !s.server.controls_outputs());

    s.exchange(0, {6, 0, 2, 0xfe, 0xed}, {6, 0, 2, 0xfe, 0xed});
    CHECK(s.image.outputs_valid() && s.server.writer_active() && s.server.controls_outputs());
    CHECK(s.outputs[0] == 0 && s.outputs[4] == 0xfe && s.outputs[5] == 0xed);
    s.exchange(10, {16, 0, 0, 0, 2, 4, 1, 2, 3, 4}, {16, 0, 0, 0, 2});
    s.exchange(1'000'009, {3, 0, 0, 0, 3}, {3, 6, 1, 2, 3, 4, 0xfe, 0xed});
    CHECK(s.image.output_state().generation == 2 && s.image.output_state().last_write_us == 10);
    s.exchange(1'000'010, {3, 0, 0, 0, 1}, {0x83, 4});
    CHECK(!s.image.outputs_valid() && !s.server.controls_outputs() && s.server.connected());
    s.exchange(1'000'011, {6, 0, 1, 7, 8}, {6, 0, 1, 7, 8});
    s.exchange(1'000'012, {3, 0, 0, 0, 3}, {3, 6, 0, 0, 7, 8, 0, 0});
    s.port.read_status = IoStatus::closed;
    s.server.poll(1'000'013);
    CHECK(!s.image.outputs_valid() && !s.server.controls_outputs() && !s.server.connected());
    CHECK(s.port.listening && !s.port.open);
    s.port.read_status = IoStatus::ok;
    s.exchange(1'000'014, {6, 0, 0, 1, 0}, {6, 0, 0, 1, 0});
    s.server.stop();
    s.server.poll(1'000'015);
    CHECK(!s.port.listening && !s.server.connected() && !s.image.outputs_valid());
}

void fragmented_pipeline() {
    ModbusTcpConfig config;
    config.unit_id = 17;
    config.local = {{192, 0, 2, 1}, 1502};
    Setup s(config);
    CHECK(s.port.bound.address == config.local.address && s.port.bound.port == 1502);
    s.port.queue({6, 0, 0, 9, 8}, 18);
    s.port.queue({6, 0, 2, 5, 4}, 17);
    s.port.queue({3, 0, 2, 0, 1}, 17, 0x44);
    s.server.poll(0); // A complete ADU for another unit is ignored.
    CHECK(!s.server.controls_outputs() && !s.image.outputs_valid() && s.port.sent == 0);
    s.port.max_read = 1;
    s.port.max_write = 1;
    s.port.write_status = IoStatus::would_block;
    for (unsigned i = 1; i <= 20; ++i)
        s.server.poll(i);
    CHECK(s.image.output_state().generation == 1 && s.port.sent == 0 && s.port.consumed == 24);
    s.port.write_status = IoStatus::ok;
    for (unsigned i = 21; i <= 32; ++i)
        s.server.poll(i);
    s.port.expect({6, 0, 2, 5, 4}, 17);
    CHECK(s.port.consumed == 24);
    for (unsigned i = 33; i <= 64; ++i)
        s.server.poll(i);
    s.port.expect({3, 2, 5, 4}, 17, 0x44);
    CHECK(s.image.output_state().generation == 1 && s.port.consumed == 36);
}

void exceptions_and_bad_frames() {
    Setup s;
    s.exchange(0, {1}, {0x81, 1});
    s.exchange(1, {3, 0, 0, 0, 0}, {0x83, 3});
    s.exchange(2, {4, 0, 0, 0, 126}, {0x84, 3});
    s.exchange(3, {3, 0xff, 0xff, 0, 2}, {0x83, 2});
    s.exchange(4, {6, 0, 3, 0, 1}, {0x86, 2});
    s.exchange(5, {6, 0, 1, 0}, {0x86, 3});
    s.exchange(6, {4, 0, 1, 0, 1, 0}, {0x84, 3});
    s.exchange(7, {16}, {0x90, 3});
    s.exchange(8, {16, 0, 0, 0, 1, 2, 1}, {0x90, 3});
    s.exchange(9, {16, 0, 0, 0, 1, 1, 1}, {0x90, 3});
    s.exchange(10, {16, 0, 0, 0, 0, 0}, {0x90, 3});
    s.exchange(11, {16, 0, 0, 0, 124, 248}, {0x90, 3});
    s.exchange(12, {16, 0, 2, 0, 2, 4, 0, 0, 0, 0}, {0x90, 2});
    CHECK(!s.image.outputs_valid() && !s.server.controls_outputs());
    s.image.activate(Bus::ethernet_ip);
    s.exchange(13, {6, 0, 0, 0, 1}, {0x86, 4});
    CHECK(!s.image.outputs_valid() && !s.server.controls_outputs());
    s.image.activate(Bus::modbus_tcp);
    for (const auto len : List{0, 1, 255, 6}) {
        s.exchange(14, {6, 0, 1, 1, 2}, {6, 0, 1, 1, 2});
        s.port.queue({6, 0, 0, 9, 8});
        if (len == 6) s.port.rx[3] = 1; // Nonzero protocol identifier
        s.port.rx[5] = len;
        s.server.poll(15);
        CHECK(!s.server.connected() && !s.image.outputs_valid() && !s.port.sent);
    }
    s.port.queue({6, 0, 0, 8, 8});
    s.port.write_status = IoStatus::error;
    s.server.poll(16);
    CHECK(!s.server.connected() && !s.image.outputs_valid());
}

void staged_commit_and_timeouts() {
    ModbusTcpConfig config;
    config.staged_commit = true;
    config.writer_timeout_us = 100;
    config.idle_timeout_us = 200;
    Setup s(config);
    s.exchange(0, {6, 0, 1, 1, 2}, {0x86, 2}); // Gap
    s.exchange(1, {6, 0, 0, 1, 2}, {6, 0, 0, 1, 2});
    CHECK(s.server.controls_outputs() && !s.server.writer_active() && !s.image.outputs_valid());
    s.exchange(2, {6, 0, 3, 0, 1}, {0x86, 3}); // Incomplete image
    s.exchange(3, {16, 0, 1, 0, 2, 4, 3, 4, 5, 6}, {16, 0, 1, 0, 2});
    s.exchange(4, {6, 0, 3, 0, 2}, {0x86, 3});
    CHECK(s.server.staged_bytes() == 6 && !s.image.outputs_valid());
    s.exchange(5, {6, 0, 3, 0, 1}, {6, 0, 3, 0, 1});
    CHECK(s.server.staged_bytes() == 0 && s.image.output_state().generation == 1);
    s.exchange(10, {6, 0, 0, 9, 9}, {6, 0, 0, 9, 9});
    s.exchange(20, {3, 0, 0, 0, 3}, {3, 6, 1, 2, 3, 4, 5, 6});
    s.exchange(30, {6, 0, 3, 0, 0}, {6, 0, 3, 0, 0}); // Cancel
    CHECK(s.server.staged_bytes() == 0 && s.server.writer_active());
    s.exchange(40, {6, 0, 0, 9, 9}, {6, 0, 0, 9, 9});
    s.exchange(105, {6, 0, 1, 8, 8}, {6, 0, 1, 8, 8});
    CHECK(!s.image.outputs_valid() && !s.server.writer_active() && s.server.controls_outputs());
    s.exchange(140, {6, 0, 2, 7, 7}, {0x86, 2});
    CHECK(!s.server.controls_outputs() && s.server.staged_bytes() == 0);
    s.exchange(141, {6, 0, 0, 4, 5}, {6, 0, 0, 4, 5});
    s.server.poll(341);
    CHECK(!s.server.connected() && !s.server.controls_outputs());
    s.exchange(342, {6, 0, 1, 1, 1}, {0x86, 2});
}

void pending_and_idle() {
    ModbusTcpConfig config;
    config.writer_timeout_us = 50;
    config.idle_timeout_us = 100;
    Setup s(config);
    s.port.max_read = 3;
    s.port.queue({6, 0, 0, 1, 2});
    s.server.poll(0);
    CHECK(s.port.consumed == 3 && !s.server.controls_outputs());
    s.server.poll(100);
    CHECK(!s.server.connected() && s.port.sent == 0);
    s.port.max_read = 260;
    s.port.write_status = IoStatus::would_block;
    s.port.queue({6, 0, 0, 3, 4});
    s.server.poll(101);
    CHECK(s.image.outputs_valid() && s.server.connected() && !s.port.sent);
    s.server.poll(151);
    CHECK(!s.image.outputs_valid() && !s.server.controls_outputs() && s.server.connected());
    s.server.poll(201);
    CHECK(!s.server.connected() && !s.port.sent);
    s.port.write_status = IoStatus::ok;
    s.exchange(202, {6, 0, 0, 5, 6}, {6, 0, 0, 5, 6});
    s.port.read_status = IoStatus::error;
    s.server.poll(203);
    CHECK(!s.server.connected() && !s.image.outputs_valid() && !s.port.sent);
    CHECK(s.server.start(s.image, 204) == false);
    s.server.stop();
    CHECK(s.server.start(s.image, 205));
    s.port.read_status = IoStatus::ok;
    s.exchange(206, {6, 0, 0, 7, 8}, {6, 0, 0, 7, 8});
}

void single_direction_and_config() {
    std::uint8_t data[4]{};
    Port port;
    ProcessImage input_only{{data, sizeof data}, {}};
    ModbusTcpServer server(port);
    CHECK(server.start(input_only, 0));
    port.queue({6, 0, 0, 0, 1});
    server.poll(0);
    port.expect({0x86, 2});
    server.stop();
    ProcessImage output_only{{}, {data, sizeof data}};
    output_only.activate(Bus::modbus_tcp);
    CHECK(server.start(output_only, 1));
    port.queue({4, 0, 0, 0, 1});
    server.poll(1);
    port.expect({0x84, 2});
    port.queue({6, 0, 1, 2, 3});
    server.poll(2);
    port.expect({6, 0, 1, 2, 3});
    CHECK(output_only.outputs_valid());
    server.stop();
    ProcessImage empty{{}, {}};
    CHECK(!server.start(empty, 3));
    ModbusTcpConfig config;
    config.writer_timeout_us = 0;
    ModbusTcpServer disabled(port, config);
    CHECK(!disabled.start(output_only, 4));
    ModbusTcpServer aliased(port, {}, {data + 2, 2});
    CHECK(!aliased.start(input_only, 5));
    CHECK(!port.listening);
}

void capacities_and_maximum_requests() {
    std::uint8_t inputs[250]{}, outputs[258]{}, storage[258]{};
    ProcessImage image{{inputs, sizeof inputs}, {outputs, sizeof outputs}};
    image.activate(Bus::modbus_tcp);
    Port p;
    ModbusTcpConfig config;
    config.staged_commit = true;
    ModbusTcpServer small(p, config);
    ModbusTcpServer alias(p, config, {outputs, sizeof outputs});
    CHECK(!small.start(image, 0) && !alias.start(image, 0));
    ModbusTcpServer server(p, config, {storage, sizeof storage});
    ProcessImage odd{{inputs, 3}, {}};
    CHECK(!server.start(odd, 0));
    p.allow_listen = false;
    CHECK(!server.start(image, 0) && !p.listening);
    p.allow_listen = true;
    CHECK(server.start(image, 0) && !server.start(image, 0));
    std::uint8_t pdu[252] = {16, 0, 0, 0, 123, 246};
    for (std::size_t i = 6; i < sizeof pdu; ++i)
        pdu[i] = static_cast<std::uint8_t>(i);
    p.append({pdu, sizeof pdu});
    server.poll(0);
    p.expect({16, 0, 0, 0, 123});
    p.queue({16, 0, 123, 0, 6, 12, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13});
    server.poll(1);
    p.expect({16, 0, 123, 0, 6});
    CHECK(!image.outputs_valid() && server.staged_bytes() == sizeof outputs);
    p.queue({6, 0, 129, 0, 1});
    server.poll(2);
    p.expect({6, 0, 129, 0, 1});
    CHECK(image.outputs_valid() && image.output_state().generation == 1);
    CHECK(std::memcmp(outputs, pdu + 6, 246) == 0 && outputs[246] == 2 && outputs[257] == 13);
    CHECK(image.publish_inputs({outputs, sizeof inputs}));
    p.queue({4, 0, 0, 0, 125});
    server.poll(3);
    CHECK(p.sent == 259 && p.tx[5] == 253 && p.tx[7] == 4 && p.tx[8] == 250);
    CHECK(std::memcmp(p.tx.data() + 9, outputs, sizeof inputs) == 0);
    server.stop();
}

void backward_clock_and_destructor() {
    std::uint8_t inputs[4]{}, outputs[4]{};
    Port port;
    ProcessImage image{{inputs, sizeof inputs}, {outputs, sizeof outputs}};
    image.activate(Bus::modbus_tcp);
    {
        ModbusTcpConfig cfg{};
        cfg.writer_timeout_us = 100;
        cfg.idle_timeout_us = 500;
        ModbusTcpServer server(port, cfg);
        CHECK(server.start(image, 1000));
        port.queue({6, 0, 0, 0x12, 0x34});
        server.poll(1000);
        port.expect({6, 0, 0, 0x12, 0x34});
        CHECK(server.connected() && server.writer_active() && image.outputs_valid());
        // A non-monotonic timestamp must not underflow and prematurely expire the session.
        server.poll(900);
        CHECK(server.connected() && server.writer_active() && image.outputs_valid());
        // Destroying a running server without calling stop() still invalidates outputs and stops.
    }
    CHECK(!port.listening && !port.open && !image.outputs_valid());
    CHECK(outputs[0] == 0 && outputs[1] == 0);
}

} // namespace

int main() {
    registers_and_writer();
    fragmented_pipeline();
    exceptions_and_bad_frames();
    staged_commit_and_timeouts();
    pending_and_idle();
    single_direction_and_config();
    capacities_and_maximum_requests();
    backward_clock_and_destructor();
    return 0;
}
