// SPDX-License-Identifier: MIT
#include "pem_platform.hpp"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "check.hpp"
#include <cstdio>
#include <cstring>

using u8 = std::uint8_t;
constexpr int pad = ETH_PAD_SIZE, length = pad + 60;
const u8 source[] = {2, 1, 2, 3, 4, 5}, local[] = {2, 9, 8, 7, 6, 5},
         group[] = {1, 14, 207, 0, 0, 0};
static pbuf* held = nullptr;
static unsigned sent = 0;
static err_t capture(netif*, pbuf* packet) {
    CHECK(!held && packet && packet->ref == 1);
    pbuf_ref(packet);
    held = packet;
    ++sent;
    return ERR_OK;
}
static int read16(const u8* p) { return (p[0] << 8) | p[1]; }
static void release_tx(u8* data, int& size) {
    CHECK(held && held->ref == 1);
    size = held->tot_len;
    CHECK(size <= 1600);
    CHECK(pbuf_copy_partial(held, data, held->tot_len, 0) == held->tot_len);
    CHECK(pbuf_free(held) == 1);
    held = nullptr;
    for (int j = 0; j < pad; ++j)
        CHECK(data[j] == 0);
}
int main() {
    mem_init();
    memp_init();
    netif nic{};
    nic.linkoutput = capture;
    nic.mtu = 1500;
    nic.flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP | NETIF_FLAG_ETHERNET;
    pem::LwipEthernetPort port(nic);
    pem::NetworkConfig cfg;
    pem::Identity id{};
    std::memcpy(id.mac.data(), local, 6);
    std::memcpy(id.station.data(), "port-a", 7);
    std::memcpy(id.product.data(), "Demo", 5);
    id.device_id = 1;
    id.vendor_id = 0xffff;
    u8 in[4]{}, out[4]{};
    pem::Device device(id, port, cfg, {in, 4}, {out, 4});
    CHECK(device.valid() && device.set_link(true, 0));
    std::uint64_t clock = 1;
    unsigned counters[] = {0, 0, 0};
    for (int tagged = 0; tagged < 2; ++tagged)
        for (int op = 0; op < 3; ++op) {
            u8 input[length]{};
            if constexpr (pad > 0) std::memset(input, 0xa5, pad);
            u8* frame = input + pad;
            std::memcpy(frame, op == 0 ? group : local, 6);
            std::memcpy(frame + 6, source, 6);
            if (tagged) {
                const u8 vlan[] = {0x81, 0, 0xa0, 42};
                std::memcpy(frame + 12, vlan, 4);
            }
            int h = tagged ? 18 : 14;
            frame[h - 2] = op == 2 ? 8 : 0x88;
            frame[h - 1] = op == 2 ? 6 : 0x92;
            const u8 identify[] = {0xfe, 0xfe, 5, 0, 0xca, 0xfe, 0xba, 0xbe,
                                   0,    0,    0, 4, 0xff, 0xff, 0,    0};
            const u8 get[] = {0xfe, 0xfd, 3, 0, 0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2, 2, 2};
            if (op == 0) std::memcpy(frame + h, identify, sizeof(identify));
            if (op == 1) std::memcpy(frame + h, get, sizeof(get));
            for (int split = 1; split < length; ++split) {
                pbuf* a = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(split), PBUF_RAM);
                pbuf* b = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(length - split), PBUF_POOL);
                CHECK(a && b);
                pbuf_cat(a, b);
                CHECK(a->tot_len == length && a->next == b && b->next == nullptr);
                CHECK(pbuf_take(a, input, length) == ERR_OK);
                pbuf_ref(a);
                bool consumed = port.input(a, device, clock++);
                CHECK(consumed == (op != 2));
                CHECK(a->ref == (consumed ? 1 : 2) && a->next == b);
                u8 check[length];
                CHECK(pbuf_copy_partial(a, check, length, 0) == length &&
                      !std::memcmp(input, check, length));
                if (!consumed) CHECK(pbuf_free(a) == 0);
                CHECK(pbuf_free(a) == 2);
                ++counters[op];
                if (!consumed) {
                    CHECK(!held);
                    continue;
                }
                u8 data[1600];
                int size{};
                release_tx(data, size);
                const u8* reply = data + pad;
                CHECK(!std::memcmp(reply, source, 6) && !std::memcmp(reply + 6, local, 6));
                CHECK(!std::memcmp(reply + 12, frame + 12, h - 12));
                const u8* d = reply + h;
                CHECK(read16(d) == (op == 0 ? 0xfeff : 0xfefd));
                CHECK(d[2] == (op == 0 ? 5 : 3) && d[3] == 1);
                CHECK(!std::memcmp(d + 4, frame + h + 4, 6));
                const int payload = read16(d + 10);
                const u8 station[] = {2, 2, 0, 8, 0, 0, 'p', 'o', 'r', 't', '-', 'a'};
                if (op == 0) {
                    CHECK(size == pad + h + 12 + payload && payload >= 22);
                    CHECK(!std::memcmp(d + 22, station, sizeof(station)));
                } else {
                    CHECK(payload == 12 && size == length);
                    CHECK(!std::memcmp(d + 12, station, sizeof(station)));
                    for (int j = pad + h + 12 + payload; j < size; ++j)
                        CHECK(data[j] == 0);
                }
            }
        }
    CHECK(device.status().dcp_send_failures == 0 && sent == counters[0] + counters[1]);
    u8 short_frame[19]{};
    short_frame[12] = 0x88;
    short_frame[13] = 0xcc;
    short_frame[18] = 7;
    CHECK(port.send({short_frame, sizeof(short_frame)}));
    u8 data[1600];
    int size{};
    release_tx(data, size);
    CHECK(size == length && !std::memcmp(data + pad, short_frame, 19));
    for (int j = pad + 19; j < length; ++j)
        CHECK(!data[j]);
    std::printf("PASS NO_SYS=1 ETH_PAD_SIZE=%d split=1..%d x untagged and TCI 0xa02a: Identify=%u "
                "GetStation=%u ARP_passthrough=%u TX_total=%u incl. one 19-byte raw frame padded "
                "to 60; refcounts OK\n",
                pad, length - 1, counters[0], counters[1], counters[2], sent);
}
