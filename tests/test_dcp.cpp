// SPDX-License-Identifier: MIT
#include "pem.hpp"
#include "check.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <initializer_list>

namespace {

using namespace pem;
using Byte = std::uint8_t;
constexpr MacAddress local{2, 0, 0, 0, 1, 7};
constexpr MacAddress tool{2, 8, 7, 6, 5, 4};
constexpr MacAddress group{1, 0x0e, 0xcf, 0, 0, 0};
constexpr IpSuite assigned{{192, 168, 4, 81}, {255, 255, 255, 0}, {192, 168, 4, 1}};

struct Frame {
    std::array<Byte, 1519> data{};
    std::size_t size{};

    Bytes view() const noexcept { return {data.data(), size}; }

    void append(std::initializer_list<Byte> values) noexcept {
        CHECK(size + values.size() <= data.size());
        std::copy(values.begin(), values.end(), data.begin() + size);
        size += values.size();
    }

    void expect(std::size_t offset, std::initializer_list<Byte> values) const noexcept {
        CHECK(offset + values.size() <= size);
        CHECK(std::equal(values.begin(), values.end(), data.begin() + offset));
    }
};

struct Capture final : EthernetPort {
    Frame last{};
    bool fail{};
    unsigned total{};

    bool send(Bytes frame) noexcept override {
        CHECK(frame.size >= 60 && frame.size <= last.data.size());
        ++total;
        std::memcpy(last.data.data(), frame.data, frame.size);
        last.size = frame.size;
        return !fail;
    }
};

struct Policy final : NetworkConfig {
    NetworkChange last{};
    bool allow{};
    unsigned calls{};
    unsigned signals{};

    bool apply(const NetworkChange& change) noexcept override {
        ++calls;
        last = change;
        return allow;
    }
    void on_dcp_signal() noexcept override { ++signals; }
};

struct Fixture {
    Identity id{local, 0x1234, 0x5678, {'P', 'E', 'M'}, {'p', '-', '7'}, assigned};
    Capture wire{};
    Policy policy{};
    DcpResponder dcp{id, wire, policy};

    void check_set(std::initializer_list<Byte> block, Byte status);
};

Frame request(Byte service, std::initializer_list<Byte> payload, bool tagged = false,
              Byte factor = 0) noexcept {
    Frame f;
    const auto& destination = service == 5 ? group : local;
    std::copy(destination.begin(), destination.end(), f.data.begin());
    std::copy(tool.begin(), tool.end(), f.data.begin() + 6);
    f.size = 12;
    if (tagged) f.append({0x81, 0, 0xa0, 0x42});
    const Byte frame_id = service == 5 ? 0xfe : 0xfd;
    CHECK(payload.size() <= 255);
    f.append({0x88, 0x92, 0xfe, frame_id, service, 0, 0xde, 0xad, 0xbe, 0xef, 0, factor, 0,
              static_cast<Byte>(payload.size())});
    f.append(payload);
    return f;
}

void Fixture::check_set(std::initializer_list<Byte> block, Byte status) {
    CHECK(block.size() >= 2);
    const auto sent = wire.total;
    CHECK(dcp.receive(request(4, block).view(), 0));
    CHECK(wire.total == sent + 1);
    CHECK(wire.last.size == 60);
    wire.last.expect(0, {2,
                         8,
                         7,
                         6,
                         5,
                         4,
                         2,
                         0,
                         0,
                         0,
                         1,
                         7,
                         0x88,
                         0x92,
                         0xfe,
                         0xfd,
                         4,
                         1,
                         0xde,
                         0xad,
                         0xbe,
                         0xef,
                         0,
                         0,
                         0,
                         8,
                         5,
                         4,
                         0,
                         3,
                         block.begin()[0],
                         block.begin()[1],
                         status,
                         0});
    for (std::size_t i = 34; i < wire.last.size; ++i)
        CHECK(wire.last.data[i] == 0);
}

void validators() {
    for (auto name : {"a", "42", "x-1.y-2", "port-12", "port-1ab", "a.port-123", "port-000-1234",
                      "1234.5.6.7", "1.2.3.4.5"})
        CHECK(valid_station_name(name));
    for (auto name :
         {"", "A", "a..b", ".a", "a.", "-a", "a-", "b.-c", "b.c-", "x y", "a_b", "0.12.1.999",
          "192.168.4.81", "port-000", "port-901.x", "port-555-01234", "port-555-01234.z"})
        CHECK(!valid_station_name(name));
    CHECK(!valid_station_name({"xy\0z", 4}));
    std::array<char, 241> name{};
    name.fill('x');
    CHECK(valid_station_name({name.data(), 63}));
    CHECK(!valid_station_name({name.data(), 64}));
    name[63] = name[127] = name[191] = '.';
    CHECK(valid_station_name({name.data(), 240}));
    CHECK(!valid_station_name({name.data(), 241}));

    CHECK(valid_ip_suite({}));
    CHECK(valid_ip_suite(assigned));
    CHECK(valid_ip_suite({assigned.address, assigned.mask, {}}));
    CHECK(valid_ip_suite({assigned.address, assigned.mask, assigned.address}));
    CHECK(valid_ip_suite({{10, 0, 0, 2}, {255, 255, 255, 252}, {10, 0, 0, 1}}));
    for (const auto& invalid : {Ipv4Address{}, Ipv4Address{0, 1, 2, 3}, Ipv4Address{127, 0, 0, 1},
                                Ipv4Address{224, 1, 2, 3}, Ipv4Address{255, 255, 255, 255},
                                Ipv4Address{192, 168, 4, 0}, Ipv4Address{192, 168, 4, 255}})
        CHECK(!valid_ip_suite({invalid, assigned.mask, {}}));
    for (const auto& mask : {Ipv4Address{}, Ipv4Address{255, 255, 255, 254},
                             Ipv4Address{255, 255, 255, 255}, Ipv4Address{255, 0, 255, 0}})
        CHECK(!valid_ip_suite({assigned.address, mask, {}}));
    CHECK(!valid_ip_suite({assigned.address, assigned.mask, {192, 168, 5, 1}}));
    CHECK(!valid_ip_suite({assigned.address, assigned.mask, {192, 168, 4, 255}}));
    CHECK(!valid_ip_suite({{}, {}, assigned.gateway}));
}

void identify_wire_image() {
    Fixture f;
    auto query = request(5, {0xff, 0xff, 0, 0});
    // This padding is outside DCPDataLength.
    query.size = 60;
    CHECK(f.dcp.receive(query.view(), 0));
    CHECK(f.wire.total == 1);
    CHECK(f.wire.last.size == 108);
    f.wire.last.expect(
        0, {2,   8,    7,    6,    5,    4, 2, 0, 0,   0,   1,   7,   0x88, 0x92, 0xfe, 0xff, 5,
            1,   0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 82,  2,   1,   0,   5,    0,    0,    'P',  'E',
            'M', 0,    2,    2,    0,    5, 0, 0, 'p', '-', '7', 0,   2,    3,    0,    6,    0,
            0,   0x12, 0x34, 0x56, 0x78, 2, 4, 0, 4,   0,   0,   1,   0,    2,    5,    0,    22,
            0,   0,    1,    1,    1,    2, 2, 1, 2,   2,   2,   3,   2,    4,    2,    5,    5,
            3,   5,    6,    255,  255,  1, 2, 0, 14,  0,   1,   192, 168,  4,    81,   255,  255,
            255, 0,    192,  168,  4,    1});
    CHECK(f.dcp.receive(request(5, {2, 2, 0, 3, 'p', '-', '7', 0}).view(), 1));
    CHECK(!f.dcp.receive(request(5, {2, 2, 0, 3, 'p', '-', '8', 0}).view(), 2));
    CHECK(!f.dcp.receive(request(5, {2, 2, 0, 2, 'p', '-'}).view(), 2));
    CHECK(!f.dcp.receive(request(5, {2, 2, 0, 0}).view(), 2));
    CHECK(!f.dcp.receive(request(5, {255, 255, 0, 2, 0, 0}).view(), 2));
    CHECK(!f.dcp.receive(request(5, {255, 255, 0, 0, 255, 255, 0, 0}).view(), 2));
    CHECK(f.wire.total == 2);
    CHECK(!f.policy.calls && !f.policy.signals);
}

void delay_and_link_reset() {
    Fixture f;
    // MAC suffix 0x0107 = 263. Factor 10 selects 3 ten-millisecond slots.
    auto delayed = request(5, {255, 255, 0, 0}, true, 10);
    CHECK(f.dcp.receive(delayed.view(), 100));
    CHECK(f.dcp.receive(delayed.view(), 200));
    delayed.data.fill(0); // The driver has reused the RX buffer.
    f.dcp.poll(30099);
    CHECK(f.wire.total == 0);
    f.dcp.poll(30100);
    f.dcp.poll(60000);
    CHECK(f.wire.total == 1);
    CHECK(f.wire.last.size == 112);
    f.wire.last.expect(12, {0x81, 0, 0xa0, 0x42, 0x88, 0x92, 0xfe, 0xff, 5, 1, 0xde, 0xad, 0xbe,
                            0xef, 0, 0, 0, 82});

    auto query = request(5, {255, 255, 0, 0}, false, 10);
    for (Byte i = 0; i < 5; ++i) {
        query.data[21] = i;
        CHECK(f.dcp.receive(query.view(), 70000) == (i < 4));
    }
    f.dcp.poll(100000);
    CHECK(f.wire.total == 5);
    CHECK(f.dcp.receive(query.view(), 110000));
    f.dcp.cancel_pending_replies();
    f.dcp.poll(300000);
    CHECK(f.wire.total == 5);
    query.data[22] = 0x19;
    query.data[23] = 1; // 6401 outside supported range
    CHECK(!f.dcp.receive(query.view(), 300001));
}

void get_requests() {
    Fixture f;
    CHECK(f.dcp.receive(request(3, {1, 1, 2, 2, 3, 1, 2, 99}).view(), 0));
    CHECK(f.wire.last.size == 64);
    f.wire.last.expect(14,
                       {0xfe, 0xfd, 3, 1, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 38, 1, 1,   0,   8,   0,
                        0,    2,    0, 0, 0,    1,    7,    2,    2, 0, 5, 0,  0, 'p', '-', '7', 0,
                        5,    4,    0, 3, 3,    1,    1,    0,    5, 4, 0, 3,  2, 99,  2,   0});
    CHECK(f.dcp.receive(request(3, {255, 255}).view(), 1));
    CHECK(f.wire.last.size == 108);
    CHECK(!f.dcp.receive(request(3, {255, 255, 2, 1}).view(), 1));
    CHECK(!f.dcp.receive(request(3, {2}).view(), 1));
    CHECK(!f.dcp.receive(request(3, {}).view(), 1));
    CHECK(f.wire.total == 2);
}

void write_policy_and_identity() {
    Fixture f;
    const std::initializer_list<Byte> name{2, 2, 0, 7, 0, 1, 'a', '.', 'b', '-', '2', 0};
    f.check_set(name, 5);
    CHECK(f.policy.calls == 1);
    CHECK(std::strcmp(f.id.station.data(), "p-7") == 0);
    CHECK(f.policy.last.set_station && f.policy.last.permanent && !f.policy.last.set_ip);
    CHECK(!f.policy.last.reset);
    CHECK(std::strcmp(f.policy.last.station.data(), "a.b-2") == 0);

    f.policy.allow = true;
    CHECK(f.dcp.receive(request(5, {2, 2, 0, 3, 'p', '-', '7', 0}, false, 10).view(), 0));
    f.check_set(name, 0);
    CHECK(std::strcmp(f.id.station.data(), "a.b-2") == 0);
    f.dcp.poll(50000);
    CHECK(f.wire.total == 2); // The queued name no longer matches.
    CHECK(f.dcp.receive(request(3, {2, 2}).view(), 50001));
    f.wire.last.expect(24, {0, 12, 2, 2, 0, 7, 0, 0, 'a', '.', 'b', '-', '2', 0});
    f.check_set({2, 2, 0, 4, 0, 0, 'n', '8'}, 0);
    CHECK(!f.policy.last.permanent && f.id.station[2] == '\0' && f.id.station[4] == '\0');

    f.check_set({1, 2, 0, 14, 0, 0, 10, 0, 0, 10, 255, 255, 255, 0, 10, 0, 0, 1}, 0);
    CHECK(f.policy.last.set_ip && !f.policy.last.set_station && !f.policy.last.permanent);
    CHECK(f.id.ip.address == Ipv4Address{10, 0, 0, 10});
    CHECK(f.id.ip.gateway == Ipv4Address{10, 0, 0, 1});
    CHECK(f.id.ip.mask == assigned.mask);
    f.check_set({1, 2, 0, 14, 0, 1, 10, 3, 0, 10, 255, 255, 0, 0, 0, 0, 0, 0}, 0);
    CHECK(f.policy.last.permanent);
    CHECK(f.id.ip.address == Ipv4Address{10, 3, 0, 10});

    f.policy.allow = false;
    f.check_set({5, 6, 0, 2, 0, 4}, 5);
    CHECK(f.policy.last.set_station && f.policy.last.set_ip);
    CHECK(f.policy.last.reset && f.policy.last.permanent);
    CHECK(f.id.ip.address == Ipv4Address{10, 3, 0, 10});
    CHECK(f.id.station[0] == 'n');
    f.policy.allow = true;
    f.check_set({5, 6, 0, 2, 0, 4}, 0);
    CHECK(f.id.station[0] == '\0' && f.id.ip.address == Ipv4Address{});
    CHECK(f.id.ip.mask == Ipv4Address{} && f.id.ip.gateway == Ipv4Address{});
    CHECK(f.id.product[0] == 'P' && f.id.mac == local && f.id.vendor_id == 0x1234);
    CHECK(f.dcp.receive(request(3, {2, 2, 1, 2}).view(), 51000));
    f.wire.last.expect(24, {0, 24, 2, 2, 0, 2, 0, 0, 1, 2, 0, 14, 0, 0});
    CHECK(f.policy.calls == 7);
}

void no_partial_configuration() {
    Fixture f;
    f.policy.allow = true;
    f.check_set({1, 2, 0, 14, 0, 1, 10, 0, 0, 0, 255, 255, 255, 0, 0, 0, 0, 0}, 3);
    f.check_set({1, 2, 0, 6, 0, 0, 192, 168, 1, 10}, 3);
    f.check_set({2, 2, 0, 3, 0, 1, 'X', 0}, 3);
    f.check_set({2, 2, 0, 4, 0, 2, 'x', 'y'}, 3);
    f.check_set({2, 2, 0, 2, 0, 1}, 3);
    f.check_set({2, 2, 0, 4, 0, 1, 'x', 0}, 3);
    f.check_set({2, 3, 0, 2, 0, 1}, 3);
    f.check_set({5, 6, 0, 2, 0, 8}, 3);
    f.check_set({5, 5, 0, 2, 0, 0}, 2);
    f.check_set({9, 9, 0, 2, 0, 0}, 1);
    f.check_set({5, 3, 0, 4, 0, 0, 0, 1}, 3);
    f.check_set({5, 3, 0, 4, 0, 1, 1, 0}, 3);
    CHECK(
        f.dcp.receive(request(4, {2, 2, 0, 4, 0, 1, 'x', 'y', 5, 3, 0, 4, 0, 0, 1, 0}).view(), 0));
    f.wire.last.expect(24, {0, 16, 5, 4, 0, 3, 2, 2, 5, 0, 5, 4, 0, 3, 5, 3, 5, 0});
    CHECK(!f.dcp.receive(request(4, {2, 2, 0, 4, 0, 1, 'x', 'y', 5, 6, 0, 2}).view(), 0));
    CHECK(!f.dcp.receive(request(4, {5, 3, 0, 4, 0, 0, 1, 0, 2}).view(), 0));
    CHECK(!f.dcp.receive(request(4, {2, 2, 0, 3, 0, 1, 'x'}).view(), 0));
    CHECK(!f.dcp.receive(request(4, {2, 2, 0, 1, 0, 0}).view(), 0));
    CHECK(!f.dcp.receive(request(4, {2, 2, 255, 255, 0, 0}).view(), 0));
    CHECK(f.wire.total == 13);
    CHECK(f.policy.calls == 0 && f.policy.signals == 0);
    CHECK(f.id.ip.address == assigned.address && f.id.station[0] == 'p');
    f.check_set({5, 3, 0, 4, 0, 0, 1, 0}, 0);
    CHECK(f.policy.signals == 1 && f.policy.calls == 0);
}

void frame_checks() {
    Fixture f;
    f.policy.allow = true;
    CHECK(!f.dcp.receive({nullptr, 60}, 0));
    for (bool tagged : {false, true}) {
        auto set = request(4, {2, 2, 0, 4, 0, 1, 'x', 'y'}, tagged);
        for (std::size_t i = 0; i < set.size; ++i)
            CHECK(!f.dcp.receive({set.data.data(), i}, 0));
        auto id = request(5, {255, 255, 0, 0}, tagged);
        for (std::size_t i = 0; i < id.size; ++i)
            CHECK(!f.dcp.receive({id.data.data(), i}, 0));
        set.size = tagged ? 1519 : 1515;
        CHECK(!f.dcp.receive(set.view(), 0));
    }

    auto set = request(4, {2, 2, 0, 4, 0, 1, 'x', 'y'});
    const auto reject_byte = [&](std::size_t pos, Byte value) {
        auto altered = set;
        altered.data[pos] = value;
        CHECK(!f.dcp.receive(altered.view(), 0));
    };
    reject_byte(5, 9);     // Another station
    reject_byte(6, 1);     // Multicast source
    reject_byte(12, 0x08); // Wrong EtherType
    reject_byte(15, 0xfe); // Mismatched FrameID
    reject_byte(16, 6);    // Wrong service
    reject_byte(17, 1);    // Response
    reject_byte(23, 1);    // Reserved
    reject_byte(24, 255);  // DCPDataLength overrun
    std::copy(group.begin(), group.end(), set.data.begin());
    CHECK(!f.dcp.receive(set.view(), 0));
    auto query = request(5, {255, 255, 0, 0});
    std::copy(local.begin(), local.end(), query.data.begin() + 6);
    CHECK(!f.dcp.receive(query.view(), 0));
    std::fill_n(query.data.begin() + 6, 6, Byte{0});
    CHECK(!f.dcp.receive(query.view(), 0));
    auto vlan = request(3, {2, 2}, true);
    vlan.data[14] = 0x0f;
    vlan.data[15] = 255;
    CHECK(!f.dcp.receive(vlan.view(), 0));
    vlan.data[14] = 0;
    vlan.data[16] = 0x81;
    vlan.data[17] = 0;
    CHECK(!f.dcp.receive(vlan.view(), 0));
    CHECK(f.wire.total == 0 && f.policy.calls == 0 && f.policy.signals == 0);
}

// Only the exact two-byte ResetToFactory qualifier may reach the policy.
// Exercise both independent 16-bit lengths, including wraparound boundaries.
void declared_lengths() {
    Fixture f;
    f.policy.allow = true;
    for (const auto offset : {28u, 32u}) {
        auto frame = request(4, {5, 6, 0, 2, 0, 4}, true);
        for (std::uint32_t n = 0; n <= 65535; ++n) {
            frame.data[offset] = static_cast<Byte>(n >> 8);
            frame.data[offset + 1] = static_cast<Byte>(n);
            const bool exact = n == (offset == 28 ? 6u : 2u);
            CHECK(f.dcp.receive(frame.view(), n) == exact);
        }
    }
    CHECK(f.policy.calls == 2 && f.wire.total == 2);
}

void capacity_and_send_failure() {
    Fixture f;
    f.policy.allow = true;
    auto set = request(4, {});
    set.data[25] = 246;
    set.append({2, 2, 0, 242, 0, 1});
    for (unsigned i = 1; i <= 240; ++i)
        set.data[set.size++] = i % 64 ? 'x' : '.';
    CHECK(f.dcp.receive(set.view(), 0));
    CHECK(std::strlen(f.id.station.data()) == 240);
    CHECK(f.dcp.receive(request(3, {255, 255}, true).view(), 0));
    CHECK(f.wire.last.size == 348);
    CHECK(!f.dcp.receive(request(3, {2, 2, 2, 2}).view(), 0)); // 518 > 512
    CHECK(f.wire.total == 2);
    CHECK(!f.dcp.receive(request(3, {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                     1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1})
                             .view(),
                         0));
    auto multi = request(4, {});
    for (int i = 0; i < 17; ++i)
        multi.append({5, 6, 0, 2, 0, 4});
    multi.data[25] = 102;
    CHECK(!f.dcp.receive(multi.view(), 0));
    CHECK(f.policy.calls == 1 && f.wire.total == 2);
    f.wire.fail = true;
    f.check_set({2, 2, 0, 4, 0, 0, 'o', 'k'}, 0);
    CHECK(f.policy.calls == 2 && std::strcmp(f.id.station.data(), "ok") == 0);
    CHECK(f.dcp.tx_failures() == 1);
    f.dcp.cancel_pending_replies();
    CHECK(f.dcp.tx_failures() == 1);
}

} // namespace

int main() {
    validators();
    identify_wire_image();
    delay_and_link_reset();
    get_requests();
    write_policy_and_identity();
    no_partial_configuration();
    frame_checks();
    declared_lengths();
    capacity_and_send_failure();
}
