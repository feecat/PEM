// SPDX-License-Identifier: MIT
// Copyright (c) 2026 PEM contributors (https://github.com/feecat/PEM)
#pragma once
#include "pem.hpp"

#if __has_include(<pem_config.hpp>)
#include <pem_config.hpp>
#else
#include "pem_config.hpp"
#endif

namespace pem_example::config {
static_assert(!PEM_BYTE_SWAP || ((PEM_INPUT_BYTES | PEM_OUTPUT_BYTES) & 1u) == 0,
              "PEM_BYTE_SWAP requires even input and output sizes");

inline pem::Identity make_identity() {
    pem::Identity id{};
    id.vendor_id = std::uint16_t{PEM_PN_VENDOR_ID};
    id.device_id = std::uint16_t{PEM_PN_DEVICE_ID};
    constexpr std::string_view name{PEM_PRODUCT_NAME};
    static_assert(name.size() < id.product.size(), "PEM_PRODUCT_NAME exceeds 63 bytes");
    name.copy(id.product.data(), name.size());
    return id;
}

#if PEM_ENABLE_PROFINET
inline pem::ProfinetConfig make_profinet_config() {
    pem::ProfinetConfig cfg{};
    constexpr std::string_view order{PEM_ORDER_NUMBER};
    static_assert(order.size() < cfg.order_id.size(), "PEM_ORDER_NUMBER exceeds 20 bytes");
    order.copy(cfg.order_id.data(), order.size());
    cfg.hw_revision = std::uint16_t{PEM_HW_VERSION};
    cfg.sw_major = std::uint8_t{PEM_SW_MAJOR};
    cfg.sw_minor = std::uint8_t{PEM_SW_MINOR};
    cfg.sw_patch = std::uint8_t{PEM_SW_PATCH};
    return cfg;
}
#endif

#if PEM_ENABLE_ETHERNETIP
constexpr pem::EtherNetIpConfig make_ethernetip_config() {
    static_assert(PEM_EIP_MAJOR_REV >= 1 && PEM_EIP_MAJOR_REV <= 127);
    pem::EtherNetIpConfig cfg{};
    cfg.vendor_id = std::uint16_t{PEM_EIP_VENDOR_ID};
    cfg.product_code = std::uint16_t{PEM_EIP_PRODUCT_CODE};
    cfg.major_revision = std::uint8_t{PEM_EIP_MAJOR_REV};
    cfg.minor_revision = std::uint8_t{PEM_EIP_MINOR_REV};
    return cfg;
}
#endif
} // namespace pem_example::config
