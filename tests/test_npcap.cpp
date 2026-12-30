// SPDX-License-Identifier: MIT
#include "pem_platform.hpp"
#include "check.hpp"

#include <cstring>

namespace pem {

// Exercise the real filter with an offline pcap handle. Never open a network adapter.
struct WindowsEthernetPortTest {
    using Port = WindowsEthernetPort;
    static constexpr MacAddress local{2, 0, 0, 0, 0, 1};
    static constexpr MacAddress peer{2, 0, 0, 0, 0, 2};
    static constexpr MacAddress group{1, 0x0e, 0xcf, 0, 0, 0};

    static void test_metadata() {
        IP_ADAPTER_ADDRESSES adapter{};
        IP_ADAPTER_UNICAST_ADDRESS unicast{};
        IP_ADAPTER_GATEWAY_ADDRESS_LH gateway{};
        auto address = desktop_ip::address({{192, 0, 2, 30}, 0});
        auto router = desktop_ip::address({{192, 0, 2, 1}, 0});
        adapter.FirstUnicastAddress = &unicast;
        adapter.FirstGatewayAddress = &gateway;
        unicast.Address = {reinterpret_cast<sockaddr*>(&address), sizeof(address)};
        unicast.OnLinkPrefixLength = 24;
        unicast.DadState = IpDadStatePreferred;
        gateway.Address = {reinterpret_cast<sockaddr*>(&router), sizeof(router)};
        const auto suite = Port::addresses(adapter);
        CHECK(suite.address == Ipv4Address{192, 0, 2, 30});
        CHECK(suite.mask == Ipv4Address{255, 255, 255, 0});
        CHECK(suite.gateway == Ipv4Address{192, 0, 2, 1});
        router = desktop_ip::address({{198, 51, 100, 1}, 0});
        CHECK(Port::addresses(adapter).gateway == Ipv4Address{});
        unicast.DadState = IpDadStateTentative;
        CHECK(Port::addresses(adapter).address == Ipv4Address{});
    }

    static void test_io() {
        Port port;
        std::uint8_t buffer[max_frame_size]{};
        CHECK(port.receive({buffer, sizeof(buffer)}).status == IoStatus::closed);
        static Port::PacketHeader header{{0, 0}, 60, 60};
        static std::uint8_t bytes[60]{2, 0, 0, 0,    0,    1,    2,    0, 0,
                                      0, 0, 2, 0x88, 0x92, 0xfe, 0xfd, 3, 0};
        port.mac_ = local;
        port.handle_ = reinterpret_cast<Port::Capture*>(&header);
        port.api_.close = [](Port::Capture*) {};
        port.api_.next_ex = [](Port::Capture*, Port::PacketHeader** h, const std::uint8_t** data) {
            *h = &header;
            *data = bytes;
            return 1;
        };
        port.api_.sendpacket = [](Port::Capture*, const std::uint8_t* data, int size) {
            CHECK(size == 60 && std::memcmp(data, bytes, 26) == 0);
            for (int i = 26; i < size; ++i)
                CHECK(data[i] == 0);
            return 0;
        };
        const auto read = [&] { return port.receive({buffer, sizeof(buffer)}); };
        const auto packet = read();
        CHECK(packet.status == IoStatus::ok && packet.size == 60);
        CHECK(std::memcmp(buffer, bytes, 60) == 0);
        CHECK(port.receive({buffer, 32}).status == IoStatus::error);
        ++header.length;
        CHECK(read().status == IoStatus::would_block);
        // A single ignored packet must be skipped so a valid packet queued behind it is delivered.
        static int call_count = 0;
        call_count = 0;
        port.api_.next_ex = [](Port::Capture*, Port::PacketHeader** h, const std::uint8_t** data) {
            static Port::PacketHeader bad{{0, 0}, 60, 61};
            static Port::PacketHeader good{{0, 0}, 60, 60};
            *h = call_count++ == 0 ? &bad : &good;
            *data = bytes;
            return 1;
        };
        const auto skipped_then_ok = read();
        CHECK(skipped_then_ok.status == IoStatus::ok && skipped_then_ok.size == 60 &&
              call_count == 2);
        CHECK(!port.send({bytes, 26})); // Incoming request
        bytes[5] = 2;
        bytes[11] = 1;
        bytes[17] = 1;
        bytes[26] = 0xaa; // The caller only supplies 26 bytes.
        CHECK(port.send({bytes, 26}));
        CHECK(!port.send({bytes, 25}));
        bytes[0] = 1;
        CHECK(!port.send({bytes, 26}));
        port.close();
        port.close();
    }

    static int run() {
        test_metadata();
        test_io();
        Port port;
        if (!port.load_npcap()) {
            std::fprintf(stderr, "%s\n", port.error());
            return port.module_ ? 1 : 77;
        }
        CHECK(Port::npcap_available());
        port.mac_ = local;
        port.handle_ = port.api_.open_dead(Port::ethernet, max_frame_size);
        CHECK(port.handle_);
        Port::Filter filter{};
        CHECK(port.compile_filter(local, filter));
        using Offline =
            int(__cdecl*)(const Port::Filter*, const Port::PacketHeader*, const std::uint8_t*);
        Offline offline{};
        CHECK(port.resolve(offline, "pcap_offline_filter"));
        for (bool tag : {false, true}) {
            const auto expect = [&](MacAddress dst, MacAddress src, std::uint32_t service,
                                    bool accepted, std::uint16_t type = 0x8892) {
                std::uint8_t bytes[60]{};
                std::memcpy(bytes, dst.data(), 6);
                std::memcpy(bytes + 6, src.data(), 6);
                if (tag) bytes[12] = 0x81;
                const int offset = tag ? 16 : 12;
                const auto protocol = htons(type);
                const auto request = htonl(service);
                std::memcpy(bytes + offset, &protocol, 2);
                std::memcpy(bytes + offset + 2, &request, 4);
                const Port::PacketHeader header{{0, 0}, 60, 60};
                CHECK((offline(&filter, &header, bytes) != 0) == accepted);
                CHECK(port.accepts({bytes, sizeof(bytes)}) == accepted);
            };
            expect(group, peer, 0xfefe0500, true);
            expect(local, peer, 0xfefe0500, true);
            expect(local, peer, 0xfefd0300, true);
            expect(local, peer, 0xfefd0400, true);
            expect(group, peer, 0xfefd0400, false);
            expect(group, local, 0xfefe0500, false);
            expect(peer, peer, 0xfefd0300, false);
            expect(local, group, 0xfefd0300, false);
            expect(local, peer, 0xfefd0301, false);
            expect(local, peer, 0x80010000, false);
            expect(local, peer, 0xfefd0400, false, 0x0800);
        }
        port.api_.freecode(&filter);

        // Verify PROFINET filter mode accepts unicast RT frames and LLDP in addition to DCP.
        port.filter_ = EthernetFilter::profinet;
        Port::Filter pn_filter{};
        CHECK(port.compile_filter(local, pn_filter));
        std::uint8_t rt_frame[60]{};
        std::memcpy(rt_frame, local.data(), 6);
        std::memcpy(rt_frame + 6, peer.data(), 6);
        rt_frame[12] = 0x88;
        rt_frame[13] = 0x92;
        rt_frame[14] = 0xc0;
        rt_frame[15] = 0x01;
        const Port::PacketHeader hdr{{0, 0}, 60, 60};
        CHECK(offline(&pn_filter, &hdr, rt_frame) != 0 && port.accepts({rt_frame, sizeof(rt_frame)}));
        std::uint8_t lldp_frame[60]{0x01, 0x80, 0xc2, 0, 0, 0x0e};
        std::memcpy(lldp_frame + 6, peer.data(), 6);
        lldp_frame[12] = 0x88;
        lldp_frame[13] = 0xcc;
        CHECK(offline(&pn_filter, &hdr, lldp_frame) != 0 &&
              port.accepts({lldp_frame, sizeof(lldp_frame)}));
        port.api_.freecode(&pn_filter);
        return 0;
    }
};

} // namespace pem

int main() { return pem::WindowsEthernetPortTest::run(); }
