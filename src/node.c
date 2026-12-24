#include <string.h>
#include <errno.h>
#include <stdio.h>

#include "node.h"
#include "actions/actions.h"
#include "graph.h"

/* authoritative table */
static const struct node_kind_desc kind_table[] = {
    /* ---------------- LINK ---------------- */
    { KIND_LINK_GENERIC,   "link",       NODE_LINK, 0 },
    { KIND_LINK_LOOPBACK,  "loopback",   NODE_LINK, 0 },
    { KIND_LINK_ETHERNET,  "ethernet",   NODE_LINK, NKF_PHYSICAL | NKF_PRODUCES_L2 },
    { KIND_LINK_WIFI,      "wifi",       NODE_LINK, NKF_PHYSICAL | NKF_PRODUCES_L2 },
    { KIND_LINK_DSA_PORT,  "dsa-port",   NODE_LINK, NKF_PHYSICAL | NKF_PRODUCES_L2 },
    { KIND_LINK_TAP,       "tap",        NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_TUN,       "tun",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_GRE,       "gre",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_VTI,       "vti",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_XFRM,      "xfrm",       NODE_LINK, NKF_PRODUCES_L3 },

    /* ---------------- L2 ---------------- */
    { KIND_L2_BRIDGE,      "bridge",     NODE_L2_AGGREGATE,
        NKF_HAS_PORTS | NKF_HAS_VLANS },
    { KIND_L2_BOND,        "bond",       NODE_L2_AGGREGATE,
        NKF_HAS_PORTS },
    { KIND_L2_TEAM,        "team",       NODE_L2_AGGREGATE,
        NKF_HAS_PORTS },
    { KIND_L2_LAG,         "lag",        NODE_L2_AGGREGATE,
        NKF_HAS_PORTS },
    { KIND_L2_VLAN_DOMAIN, "vlan",       NODE_L2_AGGREGATE,
        NKF_HAS_PORTS | NKF_HAS_VLANS },

    /* ---------------- L3 ---------------- */
    { KIND_L3_IPV4,        "ipv4",       NODE_L3_NETWORK, NKF_HAS_IP },
    { KIND_L3_IPV6,        "ipv6",       NODE_L3_NETWORK, NKF_HAS_IP },
    { KIND_L3_DUALSTACK,   "dualstack",  NODE_L3_NETWORK, NKF_HAS_IP },
    { KIND_L3_VRF,         "vrf",        NODE_L3_NETWORK, NKF_HAS_IP },

    /* ---------------- SERVICES ---------------- */
    { KIND_SVC_DHCP_CLIENT, "dhcp-client", NODE_SERVICE, 0 },
    { KIND_SVC_DHCP_SERVER, "dhcp-server", NODE_SERVICE, 0 },
    { KIND_SVC_ROUTER,      "router",      NODE_SERVICE, 0 },
    { KIND_SVC_FIREWALL,    "firewall",    NODE_SERVICE, 0 },
    { KIND_SVC_VPN,         "vpn",         NODE_SERVICE, 0 },
    { KIND_SVC_MONITOR,     "monitor",     NODE_SERVICE, 0 },
};

#define KIND_TABLE_LEN (sizeof(kind_table)/sizeof(kind_table[0]))

const struct node_kind_desc *node_kind_lookup(node_kind_t kind)
{
    for (size_t i = 0; i < KIND_TABLE_LEN; i++) {
        if (kind_table[i].kind == kind)
            return &kind_table[i];
    }
    return NULL;
}

const struct node_kind_desc *node_kind_lookup_name(const char *name)
{
    if (!name)
        return NULL;

    for (size_t i = 0; i < KIND_TABLE_LEN; i++) {
        if (strcmp(kind_table[i].name, name) == 0)
            return &kind_table[i];
    }
    return NULL;
}

void node_on_present(struct node *n)
{
    const struct node_kind_desc *kd =
        node_kind_lookup(n->kind);

    if (!(kd->flags & NKF_PHYSICAL))
        return;

    if (n->present)
        return;   /* no edge */

    n->present = true;

    /*
     * New lifecycle starts.
     * Auto-up is allowed again exactly once.
     */
    n->auto_latched = false;
    n->activated    = false;

    /*
     * DO NOT touch n->state here.
     * Promotion out of NODE_INACTIVE is handled
     * exclusively by graph_apply_auto_up().
     */
}

void node_on_absent(struct node *n)
{
    const struct node_kind_desc *kd =
        node_kind_lookup(n->kind);

    if (!(kd->flags & NKF_PHYSICAL))
        return;

    if (!n->present)
        return;   /* no edge */

    n->present = false;

    /*
     * Lifecycle ends.
     * Node is no longer eligible for evaluation.
     */
    n->auto_latched = false;
    n->activated    = false;
    n->state        = NODE_INACTIVE;
}
