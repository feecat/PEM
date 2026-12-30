// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#include "support.hpp"
#include "device_config.hpp"

using namespace fixture;
using namespace pem;

namespace {

// Minimal custom CyclicDriver backend verifying lifecycle, watchdog, byte swap and bus switching.
struct CustomCyclic final : CyclicDriver {
    Bus bus;
    std::size_t max_bytes;
    int timeouts{}, stops{}, starts{}, polls{}, frames{};

    CustomCyclic(Bus b, std::size_t limit) noexcept : bus(b), max_bytes(limit) {}

    using CyclicDriver::accept_outputs;
    using CyclicDriver::copy_inputs_to_wire;
    using CyclicDriver::establish;
    using CyclicDriver::release;
    using CyclicDriver::touch;

    Bus kind() const noexcept override { return bus; }
    bool receive(Bytes frame, std::uint64_t now_us) noexcept override {
        if (!process_image() || !fieldbus_frame(frame) || frame.size > max_frame_size) return false;
        expire(now_us);
        ++frames;
        return true;
    }

  protected:
    bool matches(const ProcessImage& image) const noexcept override {
        return image.inputs().size >= 1 && image.inputs().size <= max_bytes &&
               image.output_size() >= 1 && image.output_size() <= max_bytes;
    }
    bool on_start(std::uint64_t) noexcept override {
        ++starts;
        return true;
    }
    void on_poll(std::uint64_t) noexcept override { ++polls; }
    void on_stop() noexcept override { ++stops; }
    void on_timeout() noexcept override { ++timeouts; }
};

} // namespace

int main() {
#if PEM_ENABLE_PROFINET
    static_assert(ProfinetConfig::slot == 1 && ProfinetConfig::subslot == 1);
    static_assert(ProfinetConfig::max_bytes == 1440);
#endif
#if PEM_ENABLE_ETHERNETIP
    constexpr auto cfg = pem_example::config::make_ethernetip_config();
    static_assert(cfg.vendor_id == PEM_EIP_VENDOR_ID && cfg.product_code == PEM_EIP_PRODUCT_CODE);
    static_assert(cfg.major_revision == PEM_EIP_MAJOR_REV && cfg.minor_revision == PEM_EIP_MINOR_REV);
    static_assert(EtherNetIpConfig::input_assembly == 100 &&
                  EtherNetIpConfig::output_assembly == 150);
    static_assert(EtherNetIpConfig::max_bytes == 500 && EtherNetIpConfig::device_type == 12);
    static_assert(PEM_INPUT_BYTES <= EtherNetIpConfig::max_bytes &&
                  PEM_OUTPUT_BYTES <= EtherNetIpConfig::max_bytes);
#endif

#if PEM_ENABLE_PROFINET && PEM_ENABLE_ETHERNETIP
    // Verify shared IoBuffer + byte swap across bus switches.
    CustomCyclic pn(Bus::profinet, ProfinetConfig::max_bytes);
    CustomCyclic eip(Bus::ethernet_ip, EtherNetIpConfig::max_bytes);
    CustomCyclic tiny(Bus::profinet, 2);

    Ethernet eth;
    Configuration config;
    IoBuffer<6, 4> io{};
    Device dev(identity(), eth, config, io.inputs(), io.outputs());
    CHECK(dev.set_link(true, 0) && !dev.select(&tiny, 0));
    CHECK(dev.set_byte_swap(true));

    const std::uint8_t app[]{2, 1, 4, 3, 6, 5};
    const std::uint8_t wire_expected[]{1, 2, 3, 4, 5, 6};
    std::uint8_t wire[6]{};
    CHECK(dev.publish_inputs({app, 6}) && dev.select(&pn, 0));
    CHECK(!pn.copy_inputs_to_wire({wire, 4}));
    CHECK(pn.copy_inputs_to_wire({wire, 6}) && !std::memcmp(wire, wire_expected, 6));
    CHECK(pn.establish(1, 10) && pn.accept_outputs({wire_expected, 4}, true, 2));
    CHECK(!std::memcmp(io.output_storage.data(), app, 4) && !dev.set_byte_swap(false));

    // Switch driver -> revokes old outputs, preserves inputs
    CHECK(dev.select(&eip, 3) && pn.stops == 1 && !pn.copy_inputs_to_wire({wire, 6}));
    CHECK(!dev.image().outputs_valid() && io.output_storage[0] == 0);
    CHECK(eip.establish(4, 10) && eip.accept_outputs({wire_expected, 4}, true, 5));
    CHECK(!std::memcmp(io.output_storage.data(), app, 4));
    CHECK(eip.copy_inputs_to_wire({wire, 6}) && !std::memcmp(wire, wire_expected, 6));

    // Idle revokes outputs while keeping session; touch() extends watchdog; timeout ends session.
    CHECK(eip.accept_outputs({wire_expected, 4}, false, 6));
    CHECK(eip.connected() && !dev.image().outputs_valid());
    CHECK(eip.touch(8, 20));
    dev.poll(27);
    CHECK(eip.connected() && eip.polls == 1);
    dev.poll(28);
    CHECK(!eip.connected() && eip.timeouts == 1);

    // Frame routing and DCP write protection
    CHECK(dev.select(&pn, 30));
    auto frame = identify();
    frame[14] = 0xc0;
    frame[15] = 1;
    CHECK(dev.receive(view(frame), 31));
    frame[13] = 0xcc;
    CHECK(dev.receive(view(frame), 32));
    CHECK(pn.frames == 2);
    dev.set_dcp_write_enabled(true);
    CHECK(pn.establish(33, 10) && pn.accept_outputs({wire_expected, 4}, true, 34));
    CHECK(dev.receive(view(rename_station()), 35));
    CHECK(eth.block_error() != 0 && dev.image().outputs_valid());
    CHECK(dev.select(nullptr, 36) && !dev.image().outputs_valid());
#endif
    return 0;
}
