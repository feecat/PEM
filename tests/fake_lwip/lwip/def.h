// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>

using u16_t = std::uint16_t;

inline u16_t lwip_htons(u16_t n) { return static_cast<u16_t>((n << 8) | (n >> 8)); }
inline u16_t lwip_ntohs(u16_t n) { return lwip_htons(n); }
