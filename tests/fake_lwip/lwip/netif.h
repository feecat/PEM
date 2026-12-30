// SPDX-License-Identifier: MIT
#pragma once
#include "pbuf.h"
struct netif {
    bool up, linked;
    u16_t mtu;
    int (*linkoutput)(netif*, pbuf*);
};
inline bool netif_is_up(const netif* n) { return n->up; }
inline bool netif_is_link_up(const netif* n) { return n->linked; }
