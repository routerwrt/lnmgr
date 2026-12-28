#include <string.h>
#include <errno.h>
#include <stdio.h>

#include "node.h"
#include "actions/actions.h"
#include "graph.h"

/* authoritative table */
static const struct node_kind_desc kind_table[] = {
    /* ---------------- LINK ---------------- */
    { KIND_LINK_GENERIC,   "netdev",     NODE_LINK, NKF_EXTERNAL },
    { KIND_LINK_PPP,       "ppp",        NODE_LINK, NKF_EXTERNAL | NKF_PRODUCES_L3 },
    { KIND_LINK_LOOPBACK,  "loopback",   NODE_LINK, 0 },
    { KIND_LINK_ETHERNET,  "ethernet",   NODE_LINK, NKF_PHYSICAL | NKF_PRODUCES_L2 },
    { KIND_LINK_WIFI,      "wifi",       NODE_LINK, NKF_PHYSICAL | NKF_PRODUCES_L2 },
    { KIND_LINK_DSA_PORT,  "dsa-port",   NODE_LINK, NKF_PHYSICAL | NKF_PRODUCES_L2 },
    { KIND_LINK_TAP,       "tap",        NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_TUN,       "tun",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_GRE,       "gre",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_GRETAP,    "gretap",     NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_IPIP,      "ipip",       NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_SIT,       "sit",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_IP6GRE,    "ip6gre",     NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_IP6GRETAP, "ip6gretap",  NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_IP6TNL,    "ip6tnl",     NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_VXLAN,     "vxlan",      NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_GENEVE,    "geneve",     NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_VTI,       "vti",        NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_VTI6,      "vti6",       NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_XFRM,      "xfrm",       NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_IFB,       "ifb",        NODE_LINK, 0 },
    { KIND_LINK_WIREGUARD, "wireguard",  NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_OVPN,      "ovpn",       NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_DUMMY,     "dummy",      NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_VETH,      "veth",       NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_CAN,       "can",        NODE_LINK, NKF_PHYSICAL },
    { KIND_LINK_VCAN,      "vcan",       NODE_LINK, 0 },
    { KIND_LINK_VXCAN,     "vxcan",      NODE_LINK, 0 },
    { KIND_LINK_MACVLAN,   "macvlan",    NODE_LINK, NKF_PRODUCES_L2 },
    { KIND_LINK_IPVLAN,    "ipvlan",     NODE_LINK, NKF_PRODUCES_L3 },
    { KIND_LINK_VLAN,      "vlan",       NODE_LINK, NKF_PRODUCES_L2 },

    /* ---------------- L2 ---------------- */
    { KIND_L2_BRIDGE,      "bridge",     NODE_L2_AGGREGATE,
        NKF_HAS_PORTS | NKF_HAS_VLANS },
    { KIND_L2_BOND,        "bond",       NODE_L2_AGGREGATE,
        NKF_HAS_PORTS | NKF_PRODUCES_L2 },
    { KIND_L2_BATADV,      "batadv",     NODE_L2_AGGREGATE,
        NKF_HAS_PORTS | NKF_PRODUCES_L2 },
    { KIND_L2_TEAM,        "team",       NODE_L2_AGGREGATE,
        NKF_HAS_PORTS },
    { KIND_L2_LAG,         "lag",        NODE_L2_AGGREGATE,
        NKF_HAS_PORTS },

    /* ---------------- L3 ---------------- */
    { KIND_L3_IPV4,        "ipv4",       NODE_L3_NETWORK, NKF_HAS_IP },
    { KIND_L3_IPV6,        "ipv6",       NODE_L3_NETWORK, NKF_HAS_IP },
    { KIND_L3_DUALSTACK,   "dualstack",  NODE_L3_NETWORK, NKF_HAS_IP },
    { KIND_L3_VRF,         "vrf",        NODE_LINK, NKF_HAS_IP | NKF_HAS_PORTS },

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

    /* The original generic name remains readable; SAVE uses netdev. */
    if (!strcmp(name, "link"))
        return node_kind_lookup(KIND_LINK_GENERIC);

    for (size_t i = 0; i < KIND_TABLE_LEN; i++) {
        if (strcmp(kind_table[i].name, name) == 0)
            return &kind_table[i];
    }
    return NULL;
}

void node_on_present(struct node *n)
{
    if (n->type != NODE_LINK && n->type != NODE_L2_AGGREGATE)
        return;

    if (n->present)
        return;   /* no edge */

    n->present = true;

    /*
     * New lifecycle starts.
     * Auto-up is allowed again exactly once.
     */
    n->bond_prepared = false;
    n->auto_latched = false;
    n->activated    = false;

    /*
     * Readiness and optional activation are evaluated by the graph.
     */
}

void node_on_absent(struct node *n)
{
    if (n->type != NODE_LINK && n->type != NODE_L2_AGGREGATE)
        return;

    if (!n->present)
        return;   /* no edge */

    n->present = false;

    /*
     * A real netdevice lifecycle ends. In particular, do not immediately
     * recreate a deleted virtual device: only its next observed presence
     * re-arms auto activation.
     */
    n->bond_prepared = false;
    n->auto_latched = false;
    n->activated    = false;
    if (n->fail_reason != FAIL_TOPOLOGY)
        n->state = NODE_INACTIVE;
}
