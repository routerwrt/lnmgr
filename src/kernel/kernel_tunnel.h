#pragma once

#include <stdint.h>
#include "node.h"

/* IPv4 endpoints in network byte order; keys and GRE flags in host order. */
struct tunnel_attrs {
    uint32_t local, remote, ikey, okey;
    uint16_t iflags, oflags;
    uint8_t ttl, tos, pmtudisc;
};

#define TUN_GRE_CSUM 0x8000u
#define TUN_GRE_KEY  0x2000u
#define TUN_GRE_SEQ  0x1000u

int kernel_tunnel_create(const char *name, node_kind_t kind, const char *dev,
                         const struct tunnel_attrs *attrs);
