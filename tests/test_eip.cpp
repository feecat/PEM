// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#include "support.hpp"

using namespace fixture;
using namespace pem;

namespace {

std::uint16_t le16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0] | (static_cast<unsigned>(p[1]) << 8));
}
std::uint32_t le32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(le16(p)) | (static_cast<std::uint32_t>(le16(p + 2)) << 16);
}

struct MockTcp final : TcpPort {
    Endpoint peer{{192, 168, 1, 50}, 50000};
    bool listening{}, open{}, fail_listen{};
    Packet rx, tx;
    static constexpr std::size_t full_reply = 600;
    std::size_t reply_limit{full_reply};

    bool listen(Endpoint) noexcept override {
        listening = true;
        return !fail_listen;
    }
    IoStatus accept() noexcept override {
        if (!listening || open) return IoStatus::would_block;
        open = true;
        return IoStatus::ok;
    }
    Endpoint peer_endpoint() const noexcept override { return open ? peer : Endpoint{}; }
    IoResult receive(MutableBytes dst) noexcept override {
        if (rx.empty()) return {IoStatus::would_block, 0};
        const auto n = std::min(rx.size(), dst.size);
        std::memcpy(dst.data, rx.data(), n);
        rx.erase(rx.begin(), rx.begin() + static_cast<std::ptrdiff_t>(n));
        return {IoStatus::ok, n};
    }
    IoResult send(Bytes src) noexcept override {
        if (tx.size() >= reply_limit) return {IoStatus::error, 0};
        const auto n = std::min(src.size, reply_limit - tx.size());
        tx.insert(tx.end(), src.data, src.data + n);
        return {IoStatus::ok, n};
    }
    void close_client() noexcept override {
        open = false;
        rx.clear();
    }
    void stop() noexcept override {
        close_client();
        listening = false;
    }
};

Packet encap(std::uint16_t cmd, std::uint32_t session, const Packet& payload) {
    Packet p(24 + payload.size(), 0);
    w16_le(p.data(), cmd);
    w16_le(p.data() + 2, static_cast<std::uint16_t>(payload.size()));
    w32_le(p.data() + 4, session);
    if (!payload.empty()) std::memcpy(p.data() + 24, payload.data(), payload.size());
    return p;
}

Packet rr_cip(const Packet& cip) {
    Packet p(16 + cip.size(), 0);
    w16_le(p.data() + 6, 2);
    w16_le(p.data() + 12, 0x00b2);
    w16_le(p.data() + 14, static_cast<std::uint16_t>(cip.size()));
    std::memcpy(p.data() + 16, cip.data(), cip.size());
    return p;
}

Packet forward_open_cip(std::uint32_t produce_id, std::uint32_t rpi_us, std::uint16_t ot_size,
                        std::uint16_t to_size, std::uint8_t timeout_mult = 0) {
    const std::uint8_t path[]{0x34, 4, 0x34, 0x12, 12, 0, 7, 0, 0x82, 1,
                              0x20, 4, 0x2c, 150,  0x2c, 100};
    Packet c(2 + 4 + 36 + sizeof(path), 0);
    c[0] = 0x54; // Forward_Open
    c[1] = 2;    // Path size in words
    c[2] = 0x20;
    c[3] = 0x06; // Connection Manager
    c[4] = 0x24;
    c[5] = 0x01;
    auto* p = c.data() + 6;
    w32_le(p + 6, produce_id);
    // Connection serial / originator vendor / serial (8 bytes owner)
    p[10] = 1;
    p[12] = 0xaa;
    p[14] = 0xbb;
    p[18] = timeout_mult;
    w32_le(p + 22, rpi_us);
    w16_le(p + 26, static_cast<std::uint16_t>(0x4000u | ot_size));
    w32_le(p + 28, rpi_us);
    w16_le(p + 32, static_cast<std::uint16_t>(0x4000u | to_size));
    p[34] = 1; // Exclusive owner trigger
    p[35] = sizeof(path) / 2;
    std::memcpy(p + 36, path, sizeof(path));
    return c;
}

Packet forward_close_cip() {
    const std::uint8_t path[]{0x20, 4, 0x2c, 150, 0x2c, 100};
    Packet c(2 + 4 + 12 + sizeof(path), 0);
    c[0] = 0x4e;
    c[1] = 2;
    c[2] = 0x20;
    c[3] = 0x06;
    c[4] = 0x24;
    c[5] = 0x01;
    auto* p = c.data() + 6;
    p[2] = 1;
    p[4] = 0xaa;
    p[6] = 0xbb;
    p[10] = sizeof(path) / 2;
    std::memcpy(p + 12, path, sizeof(path));
    return c;
}

Packet io_ot_packet(std::uint32_t consume_id, std::uint32_t seq, std::uint16_t data_seq, bool run,
                    const std::uint8_t* payload, std::size_t len) {
    Packet p(18 + 6 + len, 0);
    w16_le(p.data(), 2);
    w16_le(p.data() + 2, 0x8002);
    w16_le(p.data() + 4, 8);
    w32_le(p.data() + 6, consume_id);
    w32_le(p.data() + 10, seq);
    w16_le(p.data() + 14, 0x00b1);
    w16_le(p.data() + 16, static_cast<std::uint16_t>(6 + len));
    w16_le(p.data() + 18, data_seq);
    w32_le(p.data() + 20, run ? 1u : 0u);
    std::memcpy(p.data() + 24, payload, len);
    return p;
}

} // namespace

int main() {
    Ethernet eth;
    Configuration net;
    MockTcp tcp;
    MockUdp io_udp, disc_udp;

    auto id = identity();
    id.ip = {{192, 168, 1, 10}, {255, 255, 255, 0}, {192, 168, 1, 1}};
    IoBuffer<8, 6> io{};

    EtherNetIpConfig cfg{};
    cfg.vendor_id = 0x1234;
    cfg.product_code = 7;
    cfg.tcp_local.address = {192, 168, 1, 11};
    cfg.major_revision = 2;
    cfg.minor_revision = 3;
    EtherNetIpServer server(tcp, io_udp, cfg, &disc_udp);

    Device dev(id, eth, net, io.inputs(), io.outputs());
    CHECK(dev.valid() && dev.set_byte_swap(true));
    tcp.fail_listen = true;
    CHECK(dev.select(&server, 0) && !dev.set_link(true, 10));
    CHECK(!tcp.listening && !io_udp.stops && !disc_udp.stops);
    tcp.fail_listen = false;
    io_udp.fail_bind = true;
    CHECK(!dev.set_link(true, 20) && !tcp.listening && io_udp.stops == 1 && !disc_udp.stops);
    io_udp.fail_bind = false;
    disc_udp.fail_bind = true;
    CHECK(!dev.set_link(true, 30) && !tcp.listening && io_udp.stops == 2 && disc_udp.stops == 1);
    disc_udp.fail_bind = false;
    CHECK(dev.set_link(true, 100));
    CHECK(tcp.listening && io_udp.bound && disc_udp.bound);

    // Publish local-order inputs: wire order will be 16-bit byte swapped.
    const std::uint8_t local_in[8]{0x02, 0x01, 0x04, 0x03, 0x06, 0x05, 0x08, 0x07};
    CHECK(dev.publish_inputs({local_in, sizeof(local_in)}));

    // UDP ListIdentity discovery
    disc_udp.rx.push_back({encap(0x0063, 0, {}), {{192, 168, 1, 99}, 55555}});
    dev.poll(1000);
    CHECK(disc_udp.tx.size() == 1 && disc_udp.tx.front().data.size() > 50);
    CHECK(le16(disc_udp.tx.front().data.data()) == 0x0063 &&
          le32(disc_udp.tx.front().data.data() + 8) == 0);
    CHECK(!std::memcmp(disc_udp.tx.front().data.data() + 36, cfg.tcp_local.address.data(), 4));
    disc_udp.tx.clear();

    auto call = [&](const Packet& req, std::uint64_t now) -> Packet {
        tcp.tx.clear();
        tcp.rx = req;
        dev.poll(now);
        CHECK(tcp.rx.empty() && tcp.tx.size() >= 24);
        return tcp.tx;
    };

    tcp.rx = encap(0x0063, 0, {});
    w16_le(tcp.rx.data() + 2, 577); // One byte over the 600-byte frame limit.
    dev.poll(1100);
    CHECK(!tcp.open && tcp.tx.empty());

    // Fragment RegisterSession across the header and payload, then queue ListServices.
    Packet reg_payload(4, 0);
    w32_le(reg_payload.data(), 1);
    const auto reg = encap(0x0065, 0, reg_payload), services = encap(4, 0, {});
    tcp.rx.assign(reg.begin(), reg.begin() + 10);
    dev.poll(1200);
    CHECK(tcp.open && tcp.rx.empty() && tcp.tx.empty());
    tcp.rx.assign(reg.begin() + 10, reg.end() - 1);
    dev.poll(1300);
    CHECK(tcp.open && tcp.rx.empty() && tcp.tx.empty());
    tcp.rx.push_back(reg.back());
    tcp.rx.insert(tcp.rx.end(), services.begin(), services.end());
    dev.poll(2000);
    auto res = tcp.tx;
    CHECK(tcp.rx == services && res.size() == 28 && le32(res.data() + 8) == 0);
    auto session = le32(res.data() + 4);
    CHECK(session != 0);
    tcp.tx.clear();
    dev.poll(2100);
    CHECK(tcp.rx.empty() && tcp.tx.size() == 50 && le16(tcp.tx.data()) == 4);
    CHECK(le16(tcp.tx.data() + 32) == 0x0120 && !std::memcmp(tcp.tx.data() + 34, "Communications", 15));

    // CIP Identity Get_Attributes_All
    res = call(encap(0x006f, session, rr_cip({0x01, 2, 0x20, 1, 0x24, 1})), 3000);
    CHECK(le32(res.data() + 8) == 0 && res[40] == 0x81 && res[42] == 0);
    CHECK(le16(res.data() + 44) == 0x1234 && le16(res.data() + 46) == 12 &&
          le16(res.data() + 48) == 7);

    // CIP Assembly 100 attr 4 (size=8) and attr 3 (wire-order inputs)
    res = call(encap(0x006f, session, rr_cip({0x0e, 3, 0x20, 4, 0x24, 100, 0x30, 4})), 4000);
    CHECK(res[42] == 0 && le16(res.data() + 44) == 8);
    res = call(encap(0x006f, session, rr_cip({0x0e, 3, 0x20, 4, 0x24, 100, 0x30, 3})), 5000);
    CHECK(res[42] == 0 && res[44] == 0x01 && res[45] == 0x02 && res[50] == 0x07 && res[51] == 0x08);

    // Bad Forward_Open (wrong O->T size) returns extended error 0x0127
    res = call(encap(0x006f, session, rr_cip(forward_open_cip(0x11223344u, 8000, 10, 10))), 6000);
    CHECK(res[40] == 0xd4 && res[42] == 1 && le16(res.data() + 44) == 0x0127);

    // A failed or partial Forward_Open reply must allow an immediate retry.
    const auto open = rr_cip(forward_open_cip(0x11223344u, 8000, 12, 10));
    std::uint64_t now = 6000;
    for (auto limit : {0u, 32u}) {
        tcp.reply_limit = limit;
        tcp.tx.clear();
        tcp.rx = encap(0x006f, session, open);
        dev.poll(++now);
        CHECK(!dev.status().connected && io_udp.tx.empty());
        if (limit) dev.poll(++now);
        CHECK(tcp.tx.size() == limit && !tcp.open && !dev.status().controls_outputs);
        tcp.reply_limit = MockTcp::full_reply;
        session = le32(call(encap(0x0065, 0, reg_payload), ++now).data() + 4);
        CHECK(session);
    }

    // Valid Forward_Open (O->T = 6 + 6 = 12, T->O = 2 + 8 = 10, RPI = 8 ms, timeout = 32 ms)
    tcp.reply_limit = 32;
    res = call(encap(0x006f, session, open), 7000);
    CHECK(res.size() == 32 && !dev.status().connected && io_udp.tx.empty());
    tcp.reply_limit = MockTcp::full_reply;
    dev.poll(7001);
    res = tcp.tx;
    CHECK(res.size() >= 52);
    CHECK(res[40] == 0xd4 && res[42] == 0);
    const auto consume_id = le32(res.data() + 44);
    const auto produce_id = le32(res.data() + 48);
    CHECK(consume_id != 0 && produce_id == 0x11223344u);
    CHECK(dev.status().connected && dev.status().controls_outputs);

    // Class 1 O->T packet with Run=1 -> updates outputs (byte-swapped to local order)
    const std::uint8_t wire_out[6]{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
    io_udp.rx.push_back({io_ot_packet(consume_id, 1, 1, true, wire_out, 6), tcp.peer});
    dev.poll(15000);
    CHECK(dev.image().outputs_valid());
    CHECK(io.output_storage[0] == 0x34 && io.output_storage[1] == 0x12 &&
          io.output_storage[4] == 0xbc && io.output_storage[5] == 0x9a);
    // Server also transmits T->O cyclic packet carrying wire-order inputs
    CHECK(!io_udp.tx.empty());
    const auto& tx0 = io_udp.tx.front();
    CHECK(tx0.peer.address == tcp.peer.address && tx0.peer.port == 2222);
    CHECK(tx0.data.size() == 18 + 2 + 8 && le32(tx0.data.data() + 6) == produce_id);
    CHECK(tx0.data[20] == 0x01 && tx0.data[21] == 0x02 && tx0.data[26] == 0x07 &&
          tx0.data[27] == 0x08);
    io_udp.tx.clear();

    // A later TCP send failure must preserve established Class 1 I/O.
    tcp.reply_limit = 0;
    tcp.tx.clear();
    tcp.rx = encap(0x0063, 0, {});
    dev.poll(16000);
    CHECK(!tcp.open && dev.status().connected && dev.image().outputs_valid());
    tcp.reply_limit = MockTcp::full_reply;

    // O->T with Run=0 (Idle) invalidates and zeroes outputs while keeping connection alive
    io_udp.rx.push_back({io_ot_packet(consume_id, 2, 2, false, wire_out, 6), tcp.peer});
    dev.poll(23000);
    CHECK(dev.status().connected && !dev.image().outputs_valid() && io.output_storage[0] == 0);

    // Watchdog expires after 32 ms without O->T
    dev.poll(23000 + 32000);
    CHECK(!dev.status().connected && !dev.status().controls_outputs);

    // Reopen and close explicitly via Forward_Close
    session = le32(call(encap(0x0065, 0, reg_payload), 59000).data() + 4);
    res = call(encap(0x006f, session, rr_cip(forward_open_cip(0x22334455u, 8000, 12, 10))), 60000);
    CHECK(res[40] == 0xd4 && res[42] == 0 && dev.status().connected);
    res = call(encap(0x006f, session, rr_cip(forward_close_cip())), 61000);
    CHECK(res[40] == 0xce && res[42] == 0 && !dev.status().connected);

    // UnregisterSession closes TCP. A link restart must also clear Class 1 I/O.
    call(encap(0x006f, session, open), 61500);
    CHECK(dev.status().connected);
    tcp.tx.clear();
    tcp.rx = encap(0x0066, session, {});
    dev.poll(62000);
    CHECK(!tcp.open && dev.status().connected);
    CHECK(dev.set_link(false, 62001) && dev.set_link(true, 62002));
    dev.poll(62003);
    CHECK(!dev.status().connected && !dev.status().controls_outputs);
    return 0;
}
