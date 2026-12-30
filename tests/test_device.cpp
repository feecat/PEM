// SPDX-License-Identifier: MIT
#include "support.hpp"

using namespace fixture;
using namespace pem;

static void storage() {
    std::uint8_t memory[12]{1, 2, 3, 4, 5, 6, 7, 8};
    ProcessImage bad({memory, 6}, {memory + 4, 4});
    CHECK(!bad.valid_storage() && memory[0] == 1);
    CHECK(!ProcessImage({nullptr, 10}, {}).valid_storage());
    ProcessImage image({memory, 4}, {memory + 4, 4});
    CHECK(image.valid_storage() && memory[0] == 0 && memory[7] == 0);
    CHECK(!image.inputs_valid() && !image.outputs_valid());
    CHECK(image.overlaps({memory + 7, 2}) && !image.overlaps({memory + 8, 4}));
    const std::uint8_t data[]{1, 2, 3, 4};
    CHECK(!image.publish_inputs({nullptr, 4}));
    CHECK(image.publish_inputs({data, 4}) && image.inputs().data[3] == 4);
    image.activate(Bus::ethernet_ip);
    CHECK(!image.write_outputs(Bus::modbus_tcp, {data, 4}, 1));
    CHECK(!image.write_outputs(Bus::ethernet_ip, {data, 3}, 2));
    CHECK(image.write_outputs(Bus::ethernet_ip, {data, 4}, 3));
    CHECK(!image.write_outputs(Bus::ethernet_ip, {data, 4}, 1));
    CHECK(image.output_state().last_write_us == 3 && image.output_state().generation == 1);
    image.invalidate_outputs(Bus::profinet);
    CHECK(image.outputs_valid());
    auto old = image.output_state().session;
    image.activate(Bus::modbus_tcp);
    CHECK(image.output_state().session > old && !image.outputs_valid() && memory[7] == 0);
    CHECK(image.inputs_valid() && image.inputs().data[0] == 1);
}

int main() {
    storage();
    Board a;
    NetworkConfig read_only;
    Ethernet eth;
    Device b(identity(), eth, read_only, {}, {});
    auto& d = a.device;
    CHECK(d.valid() && !d.receive(view(identify()), 0));
    CHECK(d.set_link(true, 1));
    a.deliver(identify(10), 2);
    CHECK(!a.eth.sent);
    d.poll(70001);
    CHECK(!a.eth.sent);
    d.poll(70002);
    CHECK(a.eth.sent == 1 && a.eth.last[15] == 0xff);
    CHECK(!eth.sent && !b.status().link_up);
    CHECK(d.dcp_write_enabled());
    a.deliver(identify(10), 80000);
    CHECK(d.set_link(false, 80001) && d.dcp_write_enabled());
    CHECK(d.set_link(true, 80002));
    d.poll(200000);
    CHECK(a.eth.sent == 1);
    d.set_dcp_write_enabled(false);
    a.deliver(rename_station(), 200001);
    CHECK(a.eth.block_error() != 0 && !a.config.applied && d.status().rejected_changes == 1);
    d.set_dcp_write_enabled(true);
    a.config.allow = false;
    a.deliver(rename_station(), 200002);
    CHECK(a.eth.block_error() != 0 && d.identity().station[0] == 'f' && a.config.applied == 1);
    a.config.allow = true;
    a.deliver(rename_station(), 200003);
    CHECK(a.eth.block_error() == 0 && d.identity().station[0] == 't');
    CHECK(b.set_link(true, 200003));
    CHECK(b.dcp_write_enabled() && b.receive(view(rename_station()), 200004));
    CHECK(eth.block_error() != 0 && b.identity().station[0] == 'f');
    a.eth.success = false;
    a.deliver(identify(), 200004);
    CHECK(d.status().dcp_send_failures == 1);
    CHECK(!d.receive({nullptr, 1500}, 200005));
    auto frame = identify();
    frame[12] = 8;
    frame[13] = 0;
    CHECK(!d.receive(view(frame), 200006));
    frame.resize(1600);
    CHECK(!d.receive(view(frame), 200007));
    auto id = identity();
    id.mac[0] = 1;
    Device invalid(id, a.eth, a.config, {}, {});
    CHECK(!invalid.valid() && !invalid.set_link(true, 0));
    id = identity();
    id.station.fill('x');
    CHECK(!Device(id, a.eth, a.config, {}, {}).valid());
    CHECK(!d.sync_local_ip({{224, 0, 0, 1}, {255, 255, 255, 0}, {}}, 200008));
}
