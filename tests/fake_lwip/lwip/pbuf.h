// SPDX-License-Identifier: MIT
#pragma once
#include "def.h"
#include "opt.h"

constexpr int ERR_OK = 0, PBUF_RAW_TX = 1, PBUF_RAM = 2;
struct pbuf {
    pbuf* next;
    std::uint8_t* payload;
    u16_t len, tot_len;
};
pbuf* pbuf_alloc(int layer, u16_t length, int type);
int pbuf_free(pbuf* packet);
u16_t pbuf_copy_partial(const pbuf* p, void* out, u16_t length, u16_t offset);
int pbuf_take_at(pbuf* p, const void* src, u16_t length, u16_t offset);
