// SPDX-License-Identifier: MIT
#include "support.hpp"
#include <array>

using namespace fixture;
using namespace pem;

static_assert(bswap16(0x1234) == 0x3412);
static_assert(bswap32(0x12345678u) == 0x78563412u);
static_assert(bswap64(0x0123456789abcdefULL) == 0xefcdab8967452301ULL);
static_assert(bswap64(0xffffffffffffffffULL) == 0xffffffffffffffffULL);

static void helpers() {
    using Data = std::array<std::uint8_t, 10>;
    const Data original{0xaa, 1, 2, 3, 4, 5, 6, 7, 8, 0xbb};
    const auto check = [&](bool (*swap)(void*, std::size_t) noexcept, Data result) {
        alignas(8) Data x = original;
        CHECK(swap(nullptr, 0) && !swap(nullptr, 8));
        CHECK(!swap(x.data() + 1, 7) && x == original);
        CHECK(swap(x.data() + 1, 8) && x == result);
        CHECK(swap(x.data() + 1, 8) && x == original);
    };
    check(swap16, {0xaa, 2, 1, 4, 3, 6, 5, 8, 7, 0xbb});
    check(swap32, {0xaa, 4, 3, 2, 1, 8, 7, 6, 5, 0xbb});
    check(swap64, {0xaa, 8, 7, 6, 5, 4, 3, 2, 1, 0xbb});
    check(swap_words32, {0xaa, 3, 4, 1, 2, 7, 8, 5, 6, 0xbb});
    std::uint8_t data[256]{};
    for (unsigned i = 0; i < sizeof data; ++i)
        data[i] = static_cast<std::uint8_t>(i);
    CHECK(swap16(data, 64) && swap32(data + 64, 128));
    for (unsigned i = 0; i < sizeof data; ++i)
        CHECK(data[i] == (i ^ (i < 64 ? 1u : i < 192 ? 3u : 0u)));
}

static void mode() {
    Board b;
    auto& dev = b.device;
    CHECK(!dev.byte_swap());
    CHECK(dev.set_link(true, 0));
    b.deliver(identify(), 1);
    const auto response = b.eth.last;
    const std::uint8_t local[]{0x34, 0x12, 0x78, 0x56};
    std::uint8_t wire[4]{};
    CHECK(!dev.image().copy_inputs_to_wire({wire, 4}));
    CHECK(dev.publish_inputs({local, 4}));
    CHECK(dev.set_byte_swap(true) && dev.byte_swap());
    CHECK(dev.image().copy_inputs_to_wire({wire, 4}));
    CHECK(wire[0] == 0x12 && wire[1] == 0x34 && wire[2] == 0x56 && wire[3] == 0x78);
    CHECK(!dev.image().copy_inputs_to_wire({b.input, 4}));
    CHECK(!dev.image().copy_inputs_to_wire({b.output, 4}));
    CHECK(!dev.image().copy_inputs_to_wire({nullptr, 4}));
    CHECK(!dev.image().copy_inputs_to_wire({wire, 2}));
    CHECK(!std::memcmp(b.input, local, 4));
    b.deliver(identify(), 2);
    CHECK(response == b.eth.last);
    CHECK(dev.set_byte_swap(false) && !dev.byte_swap());
    CHECK(dev.image().copy_inputs_to_wire({wire, 4}) && !std::memcmp(wire, local, 4));

    std::uint8_t odd[3]{}, even[2]{};
    Device a(identity(), b.eth, b.config, {odd, 3}, {even, 2});
    Device c(identity(), b.eth, b.config, {even, 2}, {odd, 3});
    CHECK(a.valid() && c.valid());
    CHECK(!a.set_byte_swap(true) && !a.byte_swap());
    CHECK(!c.set_byte_swap(true) && !c.byte_swap());
    Device invalid(identity(), b.eth, b.config, {odd, 2}, {odd, 2});
    CHECK(!invalid.set_byte_swap(true));
}

#if PEM_ENABLE_MODBUSTCP
static void modbus(bool staged) {
    Stream tcp;
    ModbusTcpConfig cfg{};
    cfg.staged_commit = staged;
    ModbusTcpServer server(tcp, cfg);
    Board b;
    auto& dev = b.device;
    const std::uint8_t local[]{0x34, 0x12, 0x78, 0x56};
    CHECK(dev.set_byte_swap(true) && dev.publish_inputs({local, 4}));
    CHECK(dev.select(&server, 0) && dev.set_link(true, 0));
    CHECK(!dev.set_byte_swap(false) && dev.set_byte_swap(true) && dev.byte_swap());
    std::uint64_t now{};
    const auto exchange = [&](Packet pdu, Packet expected) {
        tcp.queued = {0x23, 0x45, 0, 0, 0, static_cast<std::uint8_t>(1 + pdu.size()), 1};
        tcp.queued.insert(tcp.queued.end(), pdu.begin(), pdu.end());
        tcp.last.clear();
        dev.poll(++now);
        Packet reply{0x23, 0x45, 0, 0, 0, static_cast<std::uint8_t>(1 + expected.size()), 1};
        reply.insert(reply.end(), expected.begin(), expected.end());
        CHECK(tcp.queued.empty() && tcp.last == reply);
    };
    exchange({4, 0, 0, 0, 2}, {4, 4, 0x12, 0x34, 0x56, 0x78});
    exchange({4, 0, 1, 0, 1}, {4, 2, 0x56, 0x78});
    CHECK(!std::memcmp(b.input, local, 4));
    exchange({6, 0, 0, 0x12, 0x34}, {6, 0, 0, 0x12, 0x34});
    exchange({16, 0, 1, 0, 1, 2, 0x56, 0x78}, {16, 0, 1, 0, 1});
    if (staged) {
        CHECK(!dev.image().outputs_valid());
        exchange({6, 0, 2, 0, 1}, {6, 0, 2, 0, 1});
    }
    CHECK(dev.image().outputs_valid() && !std::memcmp(b.output, local, 4));
    exchange({3, 0, 0, 0, 2}, {3, 4, 0x12, 0x34, 0x56, 0x78});
    CHECK(!std::memcmp(b.output, local, 4));
    CHECK(dev.select(nullptr, ++now) && dev.set_byte_swap(false));
    CHECK(dev.select(&server, ++now));
    exchange({4, 0, 0, 0, 2}, {4, 4, 0x34, 0x12, 0x78, 0x56});
}
#endif

int main() {
    helpers();
    mode();
#if PEM_ENABLE_MODBUSTCP
    modbus(false);
    modbus(true);
#endif
}
