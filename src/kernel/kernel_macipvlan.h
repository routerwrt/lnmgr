#pragma once

#include <stdbool.h>
#include <stdint.h>

struct macipvlan_attrs {
    uint32_t mode;
    uint16_t flags;
    bool mode_set;
    bool flags_set;
};

enum macipvlan_kind {
    MACIPVLAN_NONE,
    MACIPVLAN_MAC,
    MACIPVLAN_IP,
    MACIPVLAN_IPVTAP, /* shares the IPVLAN parent port */
};

struct macipvlan_observation {
    enum macipvlan_kind kind;
    struct macipvlan_attrs attrs;
    uint32_t parent_ifindex; /* local lower link only; zero = unknown/remote */
};

struct rtattr;
int kernel_macipvlan_parse_linkinfo(const struct rtattr *info,
                                   struct macipvlan_observation *obs);

int kernel_macipvlan_create(const char *name, const char *parent, bool ipvlan,
                            const struct macipvlan_attrs *attrs);
