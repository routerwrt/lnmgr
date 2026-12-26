#pragma once

#include <stdint.h>
#include "node.h"

/* IPv4 endpoints in network byte order; keys and GRE flags in host order. */
struct tunnel_attrs {
    uint32_t local, remote, ikey, okey, fwmark;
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
    TUN_ENCAPLIMIT, TUN_FLOWINFO, TUN_FLAGS, TUN_FWMARK, TUN_IF_ID
};

struct tunnel_observation {
    node_kind_t kind; /* KIND_LINK_GENERIC when not a supported tunnel */
    struct tunnel_attrs attrs;
    struct tunnel6_attrs ip6;
    uint32_t dev_ifindex, if_id;
    uint16_t mask;
    uint8_t proto;
    bool external;
};

struct rtattr;
int kernel_tunnel_parse_linkinfo(const struct rtattr *info,
                                struct tunnel_observation *obs);

int kernel_tunnel_create(const char *name, node_kind_t kind, const char *dev,
                         const struct tunnel_attrs *attrs);

/* UDP encapsulated Ethernet overlays. Values are host order except addresses. */
enum overlay_field {
    OV_ID, OV_REMOTE, OV_PORT, OV_TTL, OV_TOS, OV_DF, OV_LABEL,
    OV_CSUM, OV_ZERO_TX, OV_ZERO_RX,
    OV_LOCAL, OV_DEV, OV_GROUP, OV_LEARNING, OV_AGEING, OV_LIMIT, OV_SRCPORT,
    OV_COUNT
};
#define OV_FIELD(k) (1u << (k))
#define OV_TTL_INHERIT 256u

struct overlay_attrs {
    uint32_t fields;
    int family;
    uint8_t remote[16], local[16];
    uint32_t value[OV_COUNT];
    uint16_t srcport[2];
};

int kernel_overlay_create(const char *name, node_kind_t kind, const char *dev,
                          const struct overlay_attrs *attrs);

/* Same attributes as intent, but only fields actually seen in RTNL.
 * OV_DEV stores the observed ifindex, not a configured device name. */
struct overlay_observation {
    node_kind_t kind;
    struct overlay_attrs attrs;
    bool external;
};

int kernel_overlay_parse_linkinfo(const struct rtattr *info,
                                  struct overlay_observation *obs);

int kernel_vti_create(const char *name, node_kind_t kind, const char *dev,
                      const struct tunnel_attrs *attrs,
                      const struct tunnel6_attrs *ip6);
int kernel_xfrm_create(const char *name, const char *dev, uint32_t if_id,
                       bool external);
