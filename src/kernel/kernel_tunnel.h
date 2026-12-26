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

/* Actual RTNL data. Missing attributes must not be inferred from intent. */
enum tunnel_field {
    TUN_DEV, TUN_LOCAL, TUN_REMOTE, TUN_TTL, TUN_TOS, TUN_PMTUDISC,
    TUN_IFLAGS, TUN_OFLAGS, TUN_IKEY, TUN_OKEY, TUN_PROTO
};

struct tunnel_observation {
    node_kind_t kind; /* KIND_LINK_GENERIC when not a supported tunnel */
    struct tunnel_attrs attrs;
    uint32_t dev_ifindex;
    uint16_t mask;
    uint8_t proto;
};

struct rtattr;
int kernel_tunnel_parse_linkinfo(const struct rtattr *info,
                                struct tunnel_observation *obs);

int kernel_tunnel_create(const char *name, node_kind_t kind, const char *dev,
                         const struct tunnel_attrs *attrs);
