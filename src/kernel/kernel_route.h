#pragma once

#include "kernel/kernel_address.h"

/* Unicast route. The node supplies the output interface.
 * Metric is normalized to the kernel's family default when omitted. */
struct ip_route {
    struct ip_address dst;
    uint8_t via[16];
    uint32_t metric, table;
    uint8_t src[16];
    bool has_via, has_src, onlink;
};

/* Linux IP6_RT_PRIO_USER, without the conflicting Linux IPv6 UAPI types. */
#define LNMGR_IPV6_ROUTE_METRIC_DEFAULT 1024u

#define IP_ROUTE_JSON_SIZE (IP_ADDRESS_TEXT_SIZE + 2 * INET6_ADDRSTRLEN + 104)

int ip_route_format_json(const struct ip_route *route, char *buf, size_t len);
int kernel_route_add(const char *ifname, const struct ip_route *route);
