// SPDX-License-Identifier: MIT
#include "pem_platform.hpp"
#include "check.hpp"

#include <array>
#include <cstring>

using namespace pem;

namespace {
constexpr MacAddress local{2, 0, 0, 1, 2, 3};

// Evaluate the small instruction subset used by the actual filter. No socket,
// interface or elevated privileges are needed to check its branch offsets.
bool accepts(Bytes frame, unsigned type = PACKET_HOST) {
    const auto code = linux_packet::request_filter(local);
    std::uint32_t a = 0, x = 0;
    for (std::size_t pc = 0; pc < code.size(); ++pc) {
        const auto& op = code[pc];
        switch (op.code) {
        case BPF_LD | BPF_B | BPF_ABS:
            CHECK(op.k == static_cast<std::uint32_t>(SKF_AD_OFF + SKF_AD_PKTTYPE));
            a = type;
            break;
        case BPF_LD | BPF_H | BPF_ABS:
        case BPF_LD | BPF_W | BPF_ABS:
        case BPF_LD | BPF_W | BPF_IND: {
            const auto start = op.k + (BPF_MODE(op.code) == BPF_IND ? x : 0);
            const auto width = BPF_SIZE(op.code) == BPF_H ? 2u : 4u;
            if (start + width > frame.size) return false;
            a = 0;
            for (unsigned i = 0; i < width; ++i)
                a = (a << 8) | frame.data[start + i];
            break;
        }
        case BPF_LDX | BPF_IMM:
            x = op.k;
            break;
        case BPF_JMP | BPF_JEQ | BPF_K:
            pc += a == op.k ? op.jt : op.jf;
            break;
        case BPF_RET | BPF_K:
            return op.k != 0;
        default:
            CHECK(false);
        }
    }
    CHECK(false);
    return false;
}
} // namespace

int main() {
    std::array<std::uint8_t, 64> bytes{1, 0x0e, 0xcf, 0,    0,    0,    2,    0, 0,
                                       0, 0,    7,    0x88, 0x92, 0xfe, 0xfe, 5, 0};
    const Bytes frame{bytes.data(), 60};
    CHECK(accepts(frame, PACKET_MULTICAST));
    CHECK(!accepts(frame, PACKET_OUTGOING));
    CHECK(!accepts({bytes.data(), 17}));
    bytes[5] = 1;
    CHECK(!accepts(frame));
    bytes[5] = 0;
    bytes[15] = 0xfd;
    bytes[16] = 3;
    CHECK(!accepts(frame));
    std::memcpy(bytes.data(), local.data(), local.size());
    CHECK(accepts(frame));
    bytes[16] = 4;
    CHECK(accepts(frame));
    bytes[17] = 1;
    CHECK(!accepts(frame));
    bytes[17] = 0;
    bytes[13] = 0xcc;
    CHECK(!accepts(frame));
    bytes[13] = 0x92;

    using linux_packet::restore_vlan;
    const MutableBytes storage{bytes.data(), bytes.size()};
    tpacket_auxdata aux{};
    CHECK(restore_vlan(storage, 60, aux) == 60);
    aux.tp_status = TP_STATUS_VLAN_VALID | TP_STATUS_VLAN_TPID_VALID;
    aux.tp_vlan_tpid = 0x88a8;
    CHECK(!restore_vlan(storage, 60, aux));
    aux.tp_vlan_tpid = 0x8100;
    CHECK(!restore_vlan({bytes.data(), 63}, 60, aux));
    const auto original = bytes;
    CHECK(restore_vlan(storage, 60, aux) == 64);
    CHECK(bytes[12] == 0x81 && bytes[13] == 0 && bytes[14] == 0 && bytes[15] == 0);
    CHECK(!std::memcmp(bytes.data() + 16, original.data() + 12, 48));
    CHECK(accepts({bytes.data(), 64}));
    CHECK(!restore_vlan(storage, 60, aux)); // No stacked tags.
    bytes = original;
    aux.tp_vlan_tci = 0xa123;
    CHECK(restore_vlan(storage, 60, aux) == 64 && bytes[14] == 0xa1 && bytes[15] == 0x23);

    // Verify PROFINET filter accepts RT and LLDP frames as well as DCP.
    const auto pn_code = linux_packet::profinet_filter(local);
    auto pn_accepts = [&](Bytes f, unsigned type = PACKET_HOST) {
        std::uint32_t a = 0;
        for (std::size_t pc = 0; pc < pn_code.size(); ++pc) {
            const auto& op = pn_code[pc];
            switch (op.code) {
            case BPF_LD | BPF_B | BPF_ABS:
                a = type;
                break;
            case BPF_LD | BPF_H | BPF_ABS:
            case BPF_LD | BPF_W | BPF_ABS: {
                const auto width = BPF_SIZE(op.code) == BPF_H ? 2u : 4u;
                if (op.k + width > f.size) return false;
                a = 0;
                for (unsigned i = 0; i < width; ++i)
                    a = (a << 8) | f.data[op.k + i];
                break;
            }
            case BPF_JMP | BPF_JEQ | BPF_K:
                pc += a == op.k ? op.jt : op.jf;
                break;
            case BPF_RET | BPF_K:
                return op.k != 0;
            default:
                CHECK(false);
            }
        }
        return false;
    };
    std::array<std::uint8_t, 60> rt{};
    std::memcpy(rt.data(), local.data(), 6);
    rt[12] = 0x88;
    rt[13] = 0x92;
    rt[14] = 0xc0;
    rt[15] = 0x01;
    CHECK(pn_accepts({rt.data(), rt.size()}));
    std::array<std::uint8_t, 60> lldp{0x01, 0x80, 0xc2, 0, 0, 0x0e};
    lldp[12] = 0x88;
    lldp[13] = 0xcc;
    CHECK(pn_accepts({lldp.data(), lldp.size()}, PACKET_MULTICAST));
    CHECK(!pn_accepts({lldp.data(), lldp.size()}, PACKET_OUTGOING));
}
