// SPDX-License-Identifier: MIT
#include "support.hpp"

using namespace fixture;
using namespace pem;

namespace {
void dcp_and_modbus() {
    Stream stream;
    ModbusTcpConfig options{};
    options.writer_timeout_us = 100;
    ModbusTcpServer server(stream, options);
    Board b;
    auto& d = b.device;
    CHECK(d.set_link(true, 0));
    stream.fail = true;
    CHECK(!d.select(&server, 1));
    CHECK(d.status().selected == Bus::none && d.status().driver_start_failures == 1);
    b.deliver(identify(), 2);
    CHECK(!d.status().driver_running && b.eth.sent == 1);
    stream.fail = false;
    CHECK(d.select(&server, 3) && stream.listening);
    d.poll(4);
    CHECK(d.status().connected && !d.status().controls_outputs && !d.image().outputs_valid());
    d.set_dcp_write_enabled(true);
    const auto starts = stream.starts;
    b.deliver(rename_station(), 5);
    CHECK(b.eth.block_error() == 0 && stream.starts == starts && d.status().connected);
    stream.queued = {0, 1, 0, 0, 0, 6, 1, 6, 0, 1, 0x12, 0x34};
    d.poll(10);
    CHECK(d.status().controls_outputs && d.image().outputs_valid() && b.output[3] == 0x34);
    Board another;
    CHECK(another.device.set_link(true, 10));
    CHECK(!another.device.select(&server, 10) && another.device.status().selected == Bus::none);
    CHECK(d.status().connected && d.image().outputs_valid() && stream.client);
    auto change = set({1, 2, 0, 14, 0, 1, 192, 0, 2, 7, 255, 255, 255, 0, 192, 0, 2, 1});
    b.deliver(identify(), 11);
    b.deliver(change, 12);
    CHECK(b.eth.block_error() != 0 && b.config.applied == 1 && stream.starts == starts);
    b.deliver(set({5, 3, 0, 4, 0, 0, 1, 0}), 13);
    CHECK(b.config.signals == 1 && b.eth.block_error() == 0);
    b.deliver(set({5, 6, 0, 2, 0, 4}), 14);
    CHECK(b.eth.block_error() != 0 && b.output[3] == 0x34);
    d.poll(110);
    CHECK(!d.image().outputs_valid() && d.status().connected);
    b.deliver(change, 112);
    CHECK(b.eth.block_error() == 0 && d.identity().ip.address[3] == 7 && b.config.change.permanent);
    CHECK(stream.starts == starts + 1 && !stream.client);
    CHECK(stream.local.address == d.identity().ip.address);
    CHECK(d.sync_local_ip(d.identity().ip, 113) && stream.starts == starts + 1);
    b.deliver(change, 114);
    CHECK(stream.starts == starts + 1);
    stream.queued = {0, 2, 0, 0, 0, 6, 1, 6, 0, 0, 0x77, 0x88};
    d.poll(115);
    CHECK(d.image().outputs_valid());
    CHECK(d.sync_local_ip({{192, 0, 2, 4}, {255, 255, 255, 0}, {}}, 116));
    CHECK(!d.image().outputs_valid() && !stream.client && stream.starts == starts + 2);
    CHECK(stream.local.address == d.identity().ip.address);
    CHECK(d.set_link(false, 117) && !stream.listening);
    CHECK(d.set_link(true, 118) && stream.listening && d.dcp_write_enabled());
    CHECK(d.select(nullptr, 119) && !stream.listening);
    b.deliver(identify(), 120);
    CHECK(b.eth.last[15] == 0xff);
    CHECK(d.select(&server, 121));
    stream.fail = true;
    b.deliver(change, 122);
    CHECK(!d.status().driver_running && d.status().selected == Bus::modbus_tcp);
    CHECK(d.status().driver_start_failures == 2 && b.eth.block_error() == 0);
    stream.fail = false;
    b.deliver(identify(), 123);
    CHECK(b.eth.last[15] == 0xff);
    d.poll(500121);
    CHECK(!stream.listening);
    d.poll(500122);
    CHECK(stream.listening && d.status().driver_running);
    CHECK(d.sync_local_ip({}, 500123) && !stream.listening);
    d.poll(1000123);
    CHECK(d.status().selected == Bus::modbus_tcp && d.status().driver_start_failures == 2);
    const auto sent = b.eth.sent;
    b.deliver(identify(), 1000124);
    CHECK(b.eth.sent == sent + 1 && b.eth.last[15] == 0xff && !d.status().driver_running);
    b.deliver(change, 1000125);
    CHECK(stream.listening && stream.local.address == d.identity().ip.address);
    CHECK(d.select(nullptr, 1000126));
    {
        ModbusTcpServer local(stream);
        stream.fail = true;
        CHECK(!d.select(&local, 1000127));
    }
    CHECK(d.status().selected == Bus::none);
    CHECK(d.set_link(false, 1000128) && d.set_link(true, 1000129));
    CHECK(!d.status().driver_running);
}

Packet chunk(std::uint8_t start, std::uint8_t registers, std::uint8_t value) {
    const auto count = static_cast<std::uint8_t>(2 * registers);
    Packet p{0, start, 0, 0,         0,    static_cast<std::uint8_t>(7 + count), 1, 16,
             0, start, 0, registers, count};
    p.insert(p.end(), count, value);
    return p;
}

void staged_commit() {
    const Packet commit{0, 3, 0, 0, 0, 6, 1, 6, 0, 128, 0, 1};
    IoBuffer<256, 256> io;
    Stream transport;
    Configuration config;
    Ethernet ethernet;
    ModbusTcpConfig opt{};
    opt.staged_commit = true;
    ModbusTcpServer modbus(transport, opt);
    Device dev(identity(), ethernet, config, io.inputs(), io.outputs());
    CHECK(dev.select(&modbus, 0) && dev.set_link(true, 1));
    dev.set_dcp_write_enabled(true);

    const auto exchange = [&](const Packet& request, std::uint64_t now) {
        transport.queued = request;
        transport.last.clear();
        dev.poll(now);
        CHECK(transport.queued.empty() && transport.last.size() >= 9);
    };

    exchange(chunk(0, 123, 0xaa), 2);
    CHECK(!dev.image().outputs_valid() && dev.status().controls_outputs);
    CHECK(dev.receive(view(identify()), 3) && ethernet.sent == 1);
    CHECK(dev.receive(view(rename_station()), 4) && ethernet.block_error() != 0 && !config.applied);
    exchange(commit, 5);
    CHECK(transport.last[7] == 0x86 && !dev.image().outputs_valid());
    exchange(chunk(123, 5, 0xbb), 6);
    CHECK(!dev.image().outputs_valid());
    exchange(commit, 7);
    CHECK(dev.image().outputs_valid() && dev.status().output.generation == 1);
    const auto& out = io.output_storage;
    for (unsigned i = 0; i < out.size(); ++i)
        CHECK(out[i] == (i < 246 ? 0xaa : 0xbb));

    // While constructing the next image only the last committed one is observable.
    exchange(chunk(0, 123, 0xcc), 8);
    CHECK(out[0] == 0xaa && out[255] == 0xbb && dev.status().output.generation == 1);
    CHECK(dev.set_link(false, 9) && !dev.image().outputs_valid());
    CHECK(dev.set_link(true, 10));
    exchange(chunk(123, 5, 0xdd), 11);
    CHECK(transport.last[7] == 0x90 && transport.last[8] == 2);
    exchange(commit, 12);
    CHECK(!dev.image().outputs_valid() && dev.status().output.generation == 1);
}
} // namespace

int main() {
    dcp_and_modbus();
    staged_commit();
}
