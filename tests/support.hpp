// SPDX-License-Identifier: MIT
#pragma once

#include "check.hpp"
#include "pem.hpp"

#include <algorithm>
#include <cstring>
#include <deque>
#include <initializer_list>
#include <utility>
#include <vector>

namespace fixture {
using Packet = std::vector<std::uint8_t>;
inline pem::Bytes view(const Packet& p) { return {p.data(), p.size()}; }

inline void w16_le(std::uint8_t* p, std::uint16_t v) {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
}
inline void w32_le(std::uint8_t* p, std::uint32_t v) {
    w16_le(p, static_cast<std::uint16_t>(v));
    w16_le(p + 2, static_cast<std::uint16_t>(v >> 16));
}

inline pem::Identity identity() {
    pem::Identity id{};
    id.mac = {2, 0, 0, 1, 0, 7};
    id.ip = {{192, 0, 2, 2}, {255, 255, 255, 0}, {}};
    id.vendor_id = 0xffff; // test fixture
    id.device_id = 1;
    std::memcpy(id.product.data(), "PEM lab", 8);
    std::memcpy(id.station.data(), "fixture", 8);
    return id;
}

inline Packet identify(std::uint8_t factor = 0) {
    return {1,    14, 207, 0,    0,    0,    2,    0, 0,      0, 0, 9,    0x88, 0x92, 0xfe,
            0xfe, 5,  0,   0x11, 0x22, 0x33, 0x44, 0, factor, 0, 4, 0xff, 0xff, 0,    0};
}

inline Packet set(std::initializer_list<std::uint8_t> data) {
    Packet p{2, 0, 0, 1, 0, 7, 2, 0, 0, 0, 0, 9, 0x88, 0x92, 0xfe, 0xfd,
             4, 0, 0x44, 0x55, 0x66, 0x77, 0, 0, 0, static_cast<std::uint8_t>(data.size())};
    p.insert(p.end(), data);
    return p;
}
inline Packet rename_station() { return set({2, 2, 0, 6, 0, 0, 't', 'e', 's', 't'}); }

struct Ethernet : pem::EthernetPort {
    Packet last;
    int sent{};
    bool success{true};
    bool send(pem::Bytes frame) noexcept override {
        last.assign(frame.data, frame.data + frame.size);
        ++sent;
        return success;
    }
    int block_error() const {
        CHECK(last.size() >= 34 && last[16] == 4 && last[26] == 5 && last[27] == 4);
        return last[32];
    }
};

struct Configuration : pem::NetworkConfig {
    int applied{}, signals{};
    bool allow{true};
    pem::NetworkChange change{};
    bool apply(const pem::NetworkChange& c) noexcept override {
        ++applied;
        change = c;
        return allow;
    }
    void on_dcp_signal() noexcept override { ++signals; }
};

struct Datagram {
    Packet data;
    pem::Endpoint peer;
};

struct MockUdp final : pem::UdpPort {
    bool bound{}, fail_bind{}, fail_send{};
    unsigned stops{};
    std::deque<Datagram> rx, tx;

    bool bind(pem::Endpoint) noexcept override {
        bound = true;
        return !fail_bind;
    }
    pem::IoResult receive(pem::MutableBytes dst, pem::Endpoint& peer) noexcept override {
        if (rx.empty()) return {pem::IoStatus::would_block, 0};
        auto front = std::move(rx.front());
        rx.pop_front();
        if (front.data.size() > dst.size) return {pem::IoStatus::error, 0};
        std::memcpy(dst.data, front.data.data(), front.data.size());
        peer = front.peer;
        return {pem::IoStatus::ok, front.data.size()};
    }
    pem::IoResult send(pem::Bytes src, pem::Endpoint peer) noexcept override {
        if (fail_send) return {pem::IoStatus::error, 0};
        tx.push_back({Packet(src.data, src.data + src.size), peer});
        return {pem::IoStatus::ok, src.size};
    }
    void stop() noexcept override {
        ++stops;
        bound = false;
        rx.clear();
    }
};

struct Stream : pem::TcpPort {
    bool listening{}, client{}, fail{};
    int starts{}, stops{};
    Packet queued, last;
    pem::Endpoint local{};
    bool listen(pem::Endpoint endpoint) noexcept override {
        local = endpoint;
        ++starts;
        listening = !fail;
        return listening;
    }
    pem::IoStatus accept() noexcept override {
        if (!listening || client) return pem::IoStatus::would_block;
        client = true;
        return pem::IoStatus::ok;
    }
    pem::IoResult receive(pem::MutableBytes to) noexcept override {
        if (queued.empty()) return {pem::IoStatus::would_block, 0};
        const auto n = std::min(queued.size(), to.size);
        std::memcpy(to.data, queued.data(), n);
        queued.erase(queued.begin(), queued.begin() + n);
        return {pem::IoStatus::ok, n};
    }
    pem::IoResult send(pem::Bytes data) noexcept override {
        last.assign(data.data, data.data + data.size);
        return {pem::IoStatus::ok, data.size};
    }
    void close_client() noexcept override {
        client = false;
        queued.clear();
    }
    void stop() noexcept override {
        close_client();
        ++stops;
        listening = false;
    }
};

struct Board {
    Ethernet eth;
    Configuration config;
    std::uint8_t input[4]{}, output[4]{};
    pem::Device device{identity(), eth, config, {input, 4}, {output, 4}};
    void deliver(const Packet& p, std::uint64_t now) { CHECK(device.receive(view(p), now)); }
};
} // namespace fixture
