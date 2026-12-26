#pragma once

#include <stdint.h>
#include "node.h"

/* IPv4 endpoints in network byte order; keys and GRE flags in host order. */
struct tunnel_attrs {
    uint32_t local, remote, ikey, okey;
    uint16_t iflags, oflags;
    uint8_t ttl, tos, pmtudisc;
};

/* IPv6 outer endpoints; flags and packed flowinfo in host byte order.
 * GRE keys/flags remain in the common tunnel_attrs structure. */
struct tunnel6_attrs {
    uint8_t local[16], remote[16];
    uint32_t flowinfo, flags;
    uint8_t hoplimit, encaplimit, proto;
};

int kernel_tunnel6_create(const char *name, node_kind_t kind, const char *dev,
                          const struct tunnel_attrs *attrs,
                          const struct tunnel6_attrs *ip6);

#define TUN_GRE_CSUM 0x8000u
#define TUN_GRE_KEY  0x2000u
#define TUN_GRE_SEQ  0x1000u

/* Actual RTNL data. Missing attributes must not be inferred from intent. */
enum tunnel_field {
    TUN_DEV, TUN_LOCAL, TUN_REMOTE, TUN_TTL, TUN_TOS, TUN_PMTUDISC,
    TUN_IFLAGS, TUN_OFLAGS, TUN_IKEY, TUN_OKEY, TUN_PROTO,
    TUN_ENCAPLIMIT, TUN_FLOWINFO, TUN_FLAGS
};

struct tunnel_observation {
    node_kind_t kind; /* KIND_LINK_GENERIC when not a supported tunnel */
    struct tunnel_attrs attrs;
    struct tunnel6_attrs ip6;
    uint32_t dev_ifindex;
    uint16_t mask;
    uint8_t proto;
};

struct rtattr;
int kernel_tunnel_parse_linkinfo(const struct rtattr *info,
                                struct tunnel_observation *obs);

int kernel_tunnel_create(const char *name, node_kind_t kind, const char *dev,
                         const struct tunnel_attrs *attrs);
