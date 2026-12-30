// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#include "support.hpp"

using namespace fixture;
using namespace pem;

namespace {

std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}
std::uint32_t be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(be16(p)) << 16) | be16(p + 2);
}
void w16(std::uint8_t* p, std::uint16_t v) {
    p[0] = static_cast<std::uint8_t>(v >> 8);
    p[1] = static_cast<std::uint8_t>(v);
}
void w32(std::uint8_t* p, std::uint32_t v) {
    w16(p, static_cast<std::uint16_t>(v >> 16));
    w16(p + 2, static_cast<std::uint16_t>(v));
}

constexpr MacAddress plc_mac{2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
constexpr Endpoint plc_rpc{{192, 168, 1, 2}, 49152};
constexpr Endpoint plc_callback{plc_rpc.address, 48000};
constexpr std::uint8_t device_if[16]{0xde, 0xa0, 0,    1,    0x6c, 0x97, 0x11, 0xd1,
                                     0x82, 0x71, 0,    0xa0, 0x24, 0x42, 0xdf, 0x7d};
constexpr std::uint8_t ar_uuid[16]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
constexpr std::uint8_t cm_obj[16]{0xde, 0xa0, 0, 0, 0x6c, 0x97, 0x11, 0xd1,
                                  0x82, 0x71, 0, 1, 0,    1,    0,    0x2a};

void block_hdr(std::uint8_t* p, std::uint16_t type, std::size_t total) {
    w16(p, type);
    w16(p + 2, static_cast<std::uint16_t>(total - 4));
    w16(p + 4, 0x0100);
}

Packet rpc_call(std::uint16_t op, std::uint32_t seq, const Packet& body, bool little = false) {
    const auto put16 = little ? w16_le : w16;
    const auto put32 = little ? w32_le : w32;
    const auto size = static_cast<std::uint32_t>(body.size());
    Packet p(100 + body.size(), 0);
    p[0] = 4;
    p[4] = little ? 0x10 : 0x00;
    put32(p.data() + 24, be32(device_if));
    put16(p.data() + 28, be16(device_if + 4));
    put16(p.data() + 30, be16(device_if + 6));
    std::memcpy(p.data() + 32, device_if + 8, 8);
    p[40] = 0x77; // Activity UUID
    put32(p.data() + 60, 1);
    put32(p.data() + 64, seq);
    put16(p.data() + 68, op);
    put16(p.data() + 74, static_cast<std::uint16_t>(20 + size));
    put32(p.data() + 80, 1024);
    put32(p.data() + 84, size);
    put32(p.data() + 88, 1024);
    put32(p.data() + 96, size);
    if (!body.empty()) std::memcpy(p.data() + 100, body.data(), body.size());
    return p;
}

Packet connect_body(std::uint16_t in_bytes, std::uint16_t out_bytes, std::uint16_t ratio = 8,
                    unsigned port_blocks = 1) {
    Packet body;
    auto append = [&](const Packet& block) {
        body.insert(body.end(), block.begin(), block.end());
    };

    // ARBlockReq (0x0101)
    const char init_name[] = "plc-1";
    Packet ar(58 + 5, 0);
    block_hdr(ar.data(), 0x0101, ar.size());
    w16(ar.data() + 6, 1);
    std::memcpy(ar.data() + 8, ar_uuid, 16);
    w16(ar.data() + 24, 1);
    std::memcpy(ar.data() + 26, plc_mac.data(), 6);
    std::memcpy(ar.data() + 32, cm_obj, 16);
    w16(ar.data() + 52, 10); // 1.0 s setup timeout
    w16(ar.data() + 54, 0x8892);
    w16(ar.data() + 56, 5);
    std::memcpy(ar.data() + 58, init_name, 5);
    append(ar);

    // IOCRs have two groups (data and IOCS), with five slot/subslot/offset entries in total.
    for (bool input : {true, false}) {
        Packet cr(50 + 2 * 2 + 5 * 6, 0);
        auto* p = cr.data();
        const std::uint16_t dir = input ? 1 : 2;
        const std::uint16_t offset = input ? 6 : 5;
        const auto bytes = input ? in_bytes : out_bytes;
        block_hdr(p, 0x0102, cr.size());
        w16(p + 6, dir);
        w16(p + 8, dir); // IOCR reference
        w16(p + 10, 0x8892);
        w32(p + 12, 1);
        w16(p + 16, std::max<std::uint16_t>(40, offset + bytes + 1));
        w16(p + 18, input ? 0xc000 : 0xffff); // Device allocates the output FrameID
        w16(p + 20, 32); // 1 ms send clock
        w16(p + 22, input ? 8 : ratio);
        w16(p + 24, 1);
        w16(p + 34, 3); // Hold factor
        w16(p + 36, 0xc000);
        w16(p + 44, 1);

        std::size_t pos = 50;
        auto group = [&](bool dap, std::uint16_t slot1_offset) {
            const std::uint16_t entries[][3]{
                {0, 1, 0}, {0, 0x8000, 1}, {0, 0x8001, 2}, {1, 1, slot1_offset}};
            w16(p + pos, dap ? 4 : 1);
            pos += 2;
            for (int i = dap ? 0 : 3; i < 4; ++i) {
                for (auto field : entries[i]) {
                    w16(p + pos, field);
                    pos += 2;
                }
            }
        };
        group(input, offset); // Data + IOPS
        group(!input, 3);     // IOCS
        append(cr);
    }

    // AlarmCRBlockReq (0x0103)
    Packet alarm(26, 0);
    block_hdr(alarm.data(), 0x0103, alarm.size());
    w16(alarm.data() + 6, 1);
    w16(alarm.data() + 8, 0x8892);
    w16(alarm.data() + 14, 10);
    w16(alarm.data() + 16, 3);
    w16(alarm.data() + 18, 2); // Initiator alarm ref
    w16(alarm.data() + 20, 200);
    append(alarm);

    // ExpectedSubmoduleBlockReq (0x0104): Slot 0 (subslots 1, 0x8000, 0x8001) + Slot 1 (subslot 1)
    const std::size_t exp_size = 8 + (14 + 3 * (8 + 6)) + (14 + (8 + 2 * 6));
    Packet exp(exp_size, 0);
    block_hdr(exp.data(), 0x0104, exp.size());
    w16(exp.data() + 6, 2);
    std::size_t pos = 8;
    // Slot 0
    w32(exp.data() + pos, 0);
    w16(exp.data() + pos + 4, 0);
    w32(exp.data() + pos + 6, 1);
    w16(exp.data() + pos + 12, 3);
    pos += 14;
    const std::uint16_t s0_subs[3][2]{{1, 1}, {0x8000, 2}, {0x8001, 3}};
    for (const auto& s : s0_subs) {
        w16(exp.data() + pos, s[0]);
        w32(exp.data() + pos + 2, s[1]);
        w16(exp.data() + pos + 6, 0);
        w16(exp.data() + pos + 8, 1);
        w16(exp.data() + pos + 10, 0);
        w16(exp.data() + pos + 12, 0x0101);
        pos += 14;
    }
    // Slot 1
    w32(exp.data() + pos, 0);
    w16(exp.data() + pos + 4, 1);
    w32(exp.data() + pos + 6, 0x32);
    w16(exp.data() + pos + 12, 1);
    pos += 14;
    w16(exp.data() + pos, 1);
    w32(exp.data() + pos + 2, 0x132);
    w16(exp.data() + pos + 6, 3);
    w16(exp.data() + pos + 8, 1);
    w16(exp.data() + pos + 10, in_bytes);
    w16(exp.data() + pos + 12, 0x0101);
    w16(exp.data() + pos + 14, 2);
    w16(exp.data() + pos + 16, out_bytes);
    w16(exp.data() + pos + 18, 0x0101);
    append(exp);

    // InitiatorRpcPort (0x0107)
    Packet rport(8, 0);
    block_hdr(rport.data(), 0x0107, 8);
    w16(rport.data() + 6, plc_callback.port);
    for (unsigned i = 0; i < port_blocks; ++i) append(rport);

    return body;
}

Packet control_block(std::uint16_t type, std::uint16_t cmd) {
    Packet b(32, 0);
    block_hdr(b.data(), type, 32);
    std::memcpy(b.data() + 8, ar_uuid, 16);
    w16(b.data() + 24, 1);
    w16(b.data() + 28, cmd);
    return b;
}

Packet read_record_block(bool implicit, std::uint16_t slot, std::uint16_t subslot,
                         std::uint16_t index) {
    Packet b(64, 0);
    block_hdr(b.data(), 9, 64);
    if (!implicit) std::memcpy(b.data() + 8, ar_uuid, 16);
    w16(b.data() + 28, slot);
    w16(b.data() + 30, subslot);
    w16(b.data() + 34, index);
    w32(b.data() + 36, 512);
    return b;
}

Packet rt_output_frame(const MacAddress& dst, std::uint16_t frame_id, std::uint16_t cycle,
                       std::uint8_t data_status, const std::uint8_t* payload, std::size_t len,
                       bool iops_good = true) {
    Packet f(20 + 40 + 4, 0);
    std::memcpy(f.data(), dst.data(), 6);
    std::memcpy(f.data() + 6, plc_mac.data(), 6);
    w16(f.data() + 12, 0x8100);
    w16(f.data() + 14, 0xc000);
    w16(f.data() + 16, 0x8892);
    w16(f.data() + 18, frame_id);
    // Output CR placed slot 1 data at offset 5
    std::memcpy(f.data() + 20 + 5, payload, len);
    f[20 + 5 + len] = iops_good ? 0x80 : 0x00;
    auto* st = f.data() + 20 + 40;
    w16(st, cycle);
    st[2] = data_status;
    st[3] = 0;
    return f;
}

} // namespace

int main() {
    Ethernet eth;
    Configuration net;
    MockUdp rpc;

    auto id = identity();
    id.vendor_id = 0x1234;
    id.device_id = 0x0055;
    id.ip = {{192, 168, 1, 10}, {255, 255, 255, 0}, {192, 168, 1, 1}};

    IoBuffer<8, 6> io{};
    ProfinetConfig cfg{};
    cfg.hw_revision = 0x0102;
    cfg.sw_major = 3;
    cfg.sw_minor = 4;
    cfg.sw_patch = 5;
    std::memcpy(cfg.order_id.data(), "PEM-001", 8);
    ProfinetServer server(eth, rpc, cfg);

    Device dev(id, eth, net, io.inputs(), io.outputs());
    CHECK(dev.valid() && dev.set_byte_swap(true));
    CHECK(dev.select(&server, 0) && dev.set_link(true, 100));
    CHECK(rpc.bound);

    const std::uint8_t local_in[8]{0x02, 0x01, 0x04, 0x03, 0x06, 0x05, 0x08, 0x07};
    CHECK(dev.publish_inputs({local_in, sizeof(local_in)}));

    // ReadImplicit I&M0 (0xaff0) and RealIdentificationData (0xf000) before Connect
    rpc.rx.push_back({rpc_call(5, 1, read_record_block(true, 1, 1, 0xaff0)), plc_rpc});
    dev.poll(400);
    CHECK(rpc.tx.size() == 1 && be32(rpc.tx.front().data.data() + 80) == 0);
    const auto* im = rpc.tx.front().data.data() + 164;
    CHECK(be16(im + 6) == id.vendor_id && be16(im + 44) == cfg.hw_revision);
    CHECK(im[46] == 'V' && im[47] == 3 && im[48] == 4 && im[49] == 5);
    rpc.tx.clear();

    rpc.rx.push_back({rpc_call(5, 2, read_record_block(true, 0, 1, 0xf000)), plc_rpc});
    dev.poll(500);
    CHECK(rpc.tx.size() == 1 && be32(rpc.tx.front().data.data() + 80) == 0);
    CHECK(be16(rpc.tx.front().data.data() + 164) == 0x0013); // RealIdentificationData block
    rpc.tx.clear();

    // Connect (little-endian NDR like Siemens S7)
    const auto connect = rpc_call(0, 3, connect_body(8, 6), true);
    rpc.fail_send = true;
    rpc.rx.push_back({connect, plc_rpc});
    dev.poll(900);
    CHECK(!dev.status().connected);
    rpc.fail_send = false;
    rpc.rx.push_back({connect, plc_rpc});
    dev.poll(1000);
    CHECK(rpc.tx.size() == 1 && rpc.tx.front().data.size() > 160);
    CHECK(be32(rpc.tx.front().data.data() + 80) == 0); // PNIO status OK
    CHECK(dev.status().connected && dev.status().controls_outputs);
    // Output CR was allocated 0xc001 since Input CR took 0xc000
    const auto conn_res = rpc.tx.front().data;
    CHECK(be16(conn_res.data() + 100 + 34 + 12 + 10) == 0xc001);
    rpc.tx.clear();
    rpc.rx.push_back({connect, plc_rpc});
    rpc.rx.push_back({rpc_call(0, 4, connect_body(8, 6), true), plc_rpc});
    dev.poll(1100);
    CHECK(rpc.tx.size() == 2 && rpc.tx[0].data == conn_res);
    CHECK(be32(rpc.tx[1].data.data() + 80) != 0); // Different sequence, AR already active.
    rpc.tx.clear();

    // Write PDInterfaceAdjust (0x8071) during parameterization
    Packet wr_blk(64, 0);
    block_hdr(wr_blk.data(), 8, 64);
    std::memcpy(wr_blk.data() + 8, ar_uuid, 16);
    w16(wr_blk.data() + 28, 0);
    w16(wr_blk.data() + 30, 0x8000);
    w16(wr_blk.data() + 34, 0x8071);
    rpc.rx.push_back({rpc_call(3, 4, wr_blk), plc_rpc}); // Empty record must fail.
    wr_blk.resize(76);
    w32(wr_blk.data() + 36, 12);
    block_hdr(wr_blk.data() + 64, 0x0250, 12);
    rpc.rx.push_back({rpc_call(3, 5, wr_blk), plc_rpc});
    dev.poll(1500);
    CHECK(rpc.tx.size() == 2 && rpc.tx[0].data.size() == 164 && rpc.tx[1].data.size() == 164);
    CHECK(be32(rpc.tx[0].data.data() + 144) == 0xdf80b000u);
    const auto* write = rpc.tx[1].data.data();
    CHECK(!be32(write + 80) && be16(write + 100) == 0x8008 && !be32(write + 144));
    rpc.tx.clear();

    // PrmEnd -> replies PrmEnd.rsp and sends ApplicationReady RPC back to PLC
    const auto prm_end = rpc_call(4, 6, control_block(0x0110, 1));
    rpc.fail_send = true;
    rpc.rx.push_back({prm_end, plc_rpc});
    dev.poll(1900);
    rpc.fail_send = false;
    rpc.rx.push_back({prm_end, plc_rpc});
    dev.poll(2000);
    CHECK(rpc.tx.size() == 2);
    CHECK(rpc.tx[0].peer.port == plc_rpc.port && rpc.tx[1].peer.port == plc_callback.port);
    CHECK(be16(rpc.tx[0].data.data() + 100) == 0x8110); // PrmEnd response
    const auto ready_req = rpc.tx[1].data;
    CHECK(ready_req.size() == 132 && be16(ready_req.data() + 100) == 0x0112); // ApplicationReady
    rpc.tx.clear();

    rpc.rx.push_back({prm_end, plc_rpc});
    dev.poll(2100);
    CHECK(rpc.tx.size() == 1 && !be32(rpc.tx.front().data.data() + 80));
    rpc.tx.clear();

    // PLC replies ApplicationReady.rsp -> enters PN_DATA
    auto acknowledge = [&](Packet ready) {
        ready[1] = 2;
        w32(ready.data() + 80, 0);
        w16(ready.data() + 100, 0x8112);
        w16(ready.data() + 128, 8);
        rpc.rx.push_back({ready, plc_callback});
    };
    acknowledge(ready_req);
    dev.poll(3000);

    // Send RT output frame (Run + Valid + StationOK = 0x35)
    const std::uint8_t wire_out[6]{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
    auto rt_out = rt_output_frame(id.mac, 0xc001, 256, 0x35, wire_out, 6);
    CHECK(dev.receive(view(rt_out), 4000));
    CHECK(dev.image().outputs_valid());
    CHECK(io.output_storage[0] == 0x34 && io.output_storage[1] == 0x12 &&
          io.output_storage[4] == 0xbc && io.output_storage[5] == 0x9a);

    // Poll at next 8 ms cycle -> emits RT input frame with wire-order inputs at offset 6
    eth.sent = 0;
    dev.poll(12000);
    CHECK(eth.sent == 1);
    const auto& rt_in = eth.last;
    CHECK(rt_in.size() == 64 && be16(rt_in.data() + 16) == 0x8892 &&
          be16(rt_in.data() + 18) == 0xc000);
    CHECK(rt_in[20 + 0] == 0x80 && rt_in[20 + 3] == 0x80); // DAP IOPS & Output IOCS
    CHECK(rt_in[20 + 6] == 0x01 && rt_in[20 + 7] == 0x02 && rt_in[20 + 12] == 0x07 &&
          rt_in[20 + 13] == 0x08 && rt_in[20 + 14] == 0x80); // Slot 1 data + IOPS
    CHECK(rt_in[20 + 40 + 2] == 0x35);                       // DataStatus Run+Valid

    // Stop DataStatus (bit 4 = 0 -> 0x25) revokes outputs while staying connected
    rt_out = rt_output_frame(id.mac, 0xc001, 512, 0x25, wire_out, 6);
    CHECK(dev.receive(view(rt_out), 13000));
    CHECK(dev.status().connected && !dev.image().outputs_valid() && io.output_storage[0] == 0);

    // RTA Alarm Abort (0xfe01, PDU type 0x14) tears down AR immediately
    Packet abort_frame(14 + 14, 0);
    std::memcpy(abort_frame.data(), id.mac.data(), 6);
    std::memcpy(abort_frame.data() + 6, plc_mac.data(), 6);
    w16(abort_frame.data() + 12, 0x8892);
    w16(abort_frame.data() + 14, 0xfe01);
    w16(abort_frame.data() + 16, 1); // dst alarm ref
    w16(abort_frame.data() + 18, 2); // src alarm ref
    abort_frame[20] = 0x14;          // RTA-ERR
    CHECK(dev.receive(view(abort_frame), 14000));
    CHECK(!dev.status().connected && !dev.status().controls_outputs);

    // Reject duplicate InitiatorRpcPort blocks, then reconnect without the optional block.
    rpc.rx.push_back({rpc_call(0, 6, connect_body(8, 6, 8, 2)), plc_rpc});
    dev.poll(19000);
    CHECK(!dev.status().connected && rpc.tx.size() == 1 && be32(rpc.tx[0].data.data() + 80));
    rpc.tx.clear();
    rpc.rx.push_back({rpc_call(0, 7, connect_body(8, 6, 8, 0)), plc_rpc});
    dev.poll(20000);
    CHECK(dev.status().connected);
    rpc.tx.clear();
    rpc.rx.push_back({rpc_call(1, 8, control_block(0x0114, 4)), plc_rpc});
    dev.poll(21000);
    CHECK(rpc.tx.size() == 1 && be16(rpc.tx.front().data.data() + 100) == 0x8114);
    CHECK(!dev.status().connected);
    rpc.tx.clear();

    // Reconnect and verify watchdog expiration
    rpc.rx.push_back({rpc_call(0, 9, connect_body(8, 6)), plc_rpc});
    dev.poll(30000);
    CHECK(dev.status().connected);
    dev.poll(30000 + 1'000'000); // Setup timeout (1.0 s) expires
    CHECK(!dev.status().connected);
    rpc.tx.clear();

    // Wraparound, stale frames, the 512 ms half-turn and watchdog expiry.
    for (auto ratio : std::array<std::uint16_t, 3>{128, 256, 512}) {
        const auto t = 2'000'000ULL + ratio * 10'000ULL;
        rpc.rx.push_back({rpc_call(0, 10, connect_body(8, 6, ratio)), plc_rpc});
        rpc.rx.push_back({prm_end, plc_rpc});
        dev.poll(t);
        CHECK(rpc.tx.size() == 3);
        acknowledge(rpc.tx.back().data);
        rpc.tx.clear();
        dev.poll(t + 1);
        const auto prev = static_cast<std::uint16_t>(65536 - 32 * ratio);
        auto old = rt_output_frame(id.mac, 0xc001, prev, 0x35, wire_out, 6);
        auto stop = rt_output_frame(id.mac, 0xc001, 0, 0x25, wire_out, 6);
        const auto period = ratio * 1000u;
        auto last = t + 2 + period;
        CHECK(dev.receive(view(old), t + 2) && dev.image().outputs_valid());
        CHECK(dev.receive(view(stop), last) && !dev.image().outputs_valid());
        CHECK(dev.receive(view(old), last + 1) && !dev.image().outputs_valid());
        const auto half = rt_output_frame(id.mac, 0xc001, 0x8000, 0x35, wire_out, 6);
        CHECK(dev.receive(view(half), last + 2) && dev.image().outputs_valid() == (ratio == 512));
        if (ratio == 512) last += 2;
        const auto generation = dev.status().output.generation;
        CHECK(dev.receive(view(half), last + period) && dev.status().output.generation == generation);
        dev.poll(last + 3 * period - 1);
        CHECK(dev.status().connected);
        dev.poll(last + 3 * period);
        CHECK(!dev.status().connected && !dev.image().outputs_valid());
    }

    // The IOCR includes status bytes and gaps beyond the application payload.
    IoBuffer<1440, 1440> large;
    CHECK(dev.select(nullptr, 11'000'000));
    Device full(id, eth, net, large.inputs(), large.outputs());
    CHECK(full.select(&server, 0) && full.set_link(true, 0));
    rpc.rx.push_back({rpc_call(0, 11, connect_body(1440, 1440)), plc_rpc});
    full.poll(1);
    CHECK(full.status().connected && eth.last.size() == 20 + 1447 + 4);
    return 0;
}
