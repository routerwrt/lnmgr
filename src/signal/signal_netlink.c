#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <stdio.h>
#include <fcntl.h>     /* fcntl, F_GETFL, F_SETFL, O_NONBLOCK */
#include <unistd.h>   /* close */
#include <poll.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>

#include "signal_netlink.h"
#include "signal_nl80211.h"
#include "graph.h"
#include "node.h"
#include "signal_address.h"
#include "signal_route.h"
#include "signal_vrf.h"
#include "kernel/kernel_batadv.h"
#include "kernel/kernel_vrf.h"
#include "kernel/kernel_bond.h"
#include "kernel/kernel_bridge.h"
#include "kernel/kernel_macipvlan.h"
#include "kernel/kernel_tunnel.h"
#include "kernel/kernel_tuntap.h"
#include "kernel/kernel_can.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_netlink.h"

/* private netlink socket */
static int nl_fd = -1;
static uint32_t dump_seq;
static bool address_sync_needed;
static bool route_sync_needed;
static bool full_sync_needed;
static bool dump_link_activity;

/* ------------------------------------------------------------ */

static int open_rtnetlink(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -1;

    /* ---- CRITICAL: increase receive buffer ---- */
    int rcvbuf = 4 * 1024 * 1024;   /* 4 MB */
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
                   &rcvbuf, sizeof(rcvbuf)) < 0) {
        perror("setsockopt(SO_RCVBUF)");
        close(fd);
        return -1;
    }

    /* make non-blocking */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_nl sa = {
        .nl_family = AF_NETLINK,
        .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
                     RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_IFINFO,
    };

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static int request_dump(unsigned int type, uint32_t seq)
{
    struct {
        struct nlmsghdr nh;
        union {
            struct ifinfomsg link;
            struct ifaddrmsg addr;
            struct rtmsg route;
        } msg;
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(type == RTM_GETLINK ?
                         sizeof(struct ifinfomsg) : type == RTM_GETADDR ?
                         sizeof(struct ifaddrmsg) : sizeof(struct rtmsg)),
            .nlmsg_type = type,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
            .nlmsg_seq = seq,
        },
    };
    /* All family fields are zero (AF_UNSPEC). */
    ssize_t len = send(nl_fd, &req, req.nh.nlmsg_len, MSG_DONTWAIT);
    if (len < 0)
        return -1;
    if (len != (ssize_t)req.nh.nlmsg_len) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int signal_ra_flag(const struct node *n, unsigned int flag)
{
    if (!n->link_known || !n->kernel_present || !n->ra_flags_known)
        return -1;
    return !!(n->ra_flags & flag);
}

static bool observe_ra(struct node *n, int flags)
{
    if (!n)
        return false;
    bool known = flags >= 0;
    uint8_t value = known ? flags & (LNMGR_RA_MANAGED | LNMGR_RA_OTHER) : 0;
    bool changed = n->ra_flags_known != known || n->ra_flags != value;
    n->ra_flags_known = known;
    n->ra_flags = value;
    return changed;
}

/* Return -1 for absent attributes, -2 for malformed nested attributes. */
static int parse_ra_flags(const struct rtattr *container)
{
    int len = RTA_PAYLOAD(container), result = -1;
    for (struct rtattr *a = RTA_DATA(container); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if ((a->rta_type & NLA_TYPE_MASK) != IFLA_INET6_FLAGS)
            continue;
        uint32_t flags;
        if (RTA_PAYLOAD(a) != sizeof(flags))
            return -2;
        memcpy(&flags, RTA_DATA(a), sizeof(flags));
        result = flags & (LNMGR_RA_MANAGED | LNMGR_RA_OTHER);
    }
    return len ? -2 : result;
}

static int parse_ra_afspec(const struct rtattr *container)
{
    int len = RTA_PAYLOAD(container), result = -1;
    for (struct rtattr *a = RTA_DATA(container); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == AF_INET6)
            result = parse_ra_flags(a);
    return len ? -2 : result;
}

/* IPv6 IFINFO messages are protocol-only observations. Never feed their
 * partial link attributes into the AF_UNSPEC topology parser. */
static bool apply_ipv6_ifinfo(struct graph *g, const struct nlmsghdr *nh)
{
    const struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct node *n = g->nodes;
    while (n && (!n->kernel_present || n->kernel_ifindex != (unsigned int)ifi->ifi_index))
        n = n->next;
    if (!n)
        return false;
    if (nh->nlmsg_type == RTM_DELLINK)
        return observe_ra(n, -1);

    int len = IFLA_PAYLOAD(nh), flags = -1;
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_PROTINFO)
            flags = parse_ra_flags(a);
    return !len && flags >= 0 && observe_ra(n, flags);
}

/* ------------------------------------------------------------ */
/* common link → signal translation                             */

static bool clear_link_state(struct graph *g, const char *ifname)
{
    bool changed = false;

    struct node *n = graph_find_node(g, ifname);
    if (!n)
        return false;

    changed |= !n->link_known || !n->address_known;
    n->link_known = n->address_known = true;
    if (!n->route_known) {
        n->route_known = true;
        changed = true;
    }
    if (n->kernel_present) {
        n->link_lifecycle++;
        n->kernel_present = false;
        changed = true;
    }

    /* ---- absence edge ---- */
    if (n->present) {
        node_on_absent(n);
        changed = true;
    }

    changed |= graph_clear_link_attrs(n);
    changed |= signal_address_clear(n);
    changed |= observe_ra(n, -1);
    changed |= signal_route_clear(n);
    n->link_seen = false;
    changed |= graph_observe_link(n, 0, 0);
    changed |= signal_vrf_absent(n);

    /* ---- signals ---- */
    changed |= graph_set_signal(g, ifname, "carrier",  false);
    changed |= graph_set_signal(g, ifname, "admin_up", false);
    changed |= graph_set_signal(g, ifname, "running",  false);
    if (n->kind == KIND_LINK_WIFI)
        changed |= signal_nl80211_clear_sta(n);
    if (n->kind == KIND_LINK_WIFI && n->topo.is_bridge_port) {
        changed |= graph_set_signal(g, ifname, "ap_mode", false);
        for (struct signal *s = n->signals; s; s = s->next)
            if ((n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
                (!strcmp(s->name, "ap_mode") || !strcmp(s->name, "running") ||
                 !strcmp(s->name, "admin_up") || !strcmp(s->name, "carrier")))
                s->observed = false;
    }

    return changed;
}

/* Bond failover and LACP can notify only the member, even while the
 * master carrier stays up. Coalesce those notifications into one
 * read-only GETLINK per affected bond after draining the event batch.
 * Members need not be configured in our graph. */
static void mark_bond_refresh(struct graph *g, unsigned int index,
                              unsigned int master, unsigned int previous)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->kernel_ifindex || !n->kernel_present ||
            (!n->bond_observed && n->kind != KIND_L2_BOND))
            continue;
        if (n->kernel_ifindex == master || n->kernel_ifindex == previous ||
            (n->bond_observed &&
             n->bond_observed->active_slave_ifindex == index))
            n->bond_refresh_pending = true;
    }
}

static bool refresh_bonds(struct graph *g)
{
    bool changed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->bond_refresh_pending)
            continue;
        n->bond_refresh_pending = false;
        if (!n->kernel_present || !n->link_known || !n->kernel_ifindex)
            continue;
        struct bond_observation obs;
        if (kernel_bond_get_observation(n->kernel_ifindex, &obs) < 0) {
            /* Don't publish stale aggregator/active member as current.
             * A later kernel notification or resync can restore it. */
            changed |= graph_observe_bond(n, NULL);
            continue;
        }
        kernel_bond_resolve_active(&obs);
        changed |= graph_observe_bond(n, &obs);
    }
    return changed;
}

/* Mode and isolation flags belong to the IPVLAN port, not a child.
 * Any complete IPVLAN/IPVTAP link notification describes the same
 * settings for all siblings on that actual local lower link, even when
 * its originating interface is not tracked. No GETLINK or timer needed.
 * Never equate ifindices belonging to different network namespaces. */
static bool observe_ipvlan_siblings(struct graph *g, unsigned int source,
                                     const struct macipvlan_observation *obs)
{
    if ((obs->kind != MACIPVLAN_IP && obs->kind != MACIPVLAN_IPVTAP) ||
        !obs->parent_ifindex || (!obs->attrs.mode_set && !obs->attrs.flags_set))
        return false;
    bool changed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        const struct macipvlan_observation *old = n->macipvlan_observed;
        if (!n->kernel_present || !n->link_known || n->kernel_ifindex == source ||
            !old || old->kind != MACIPVLAN_IP ||
            old->parent_ifindex != obs->parent_ifindex)
            continue;
        struct macipvlan_observation next = *old;
        if (obs->attrs.mode_set) {
            next.attrs.mode = obs->attrs.mode;
            next.attrs.mode_set = true;
        }
        if (obs->attrs.flags_set) {
            next.attrs.flags = obs->attrs.flags;
            next.attrs.flags_set = true;
        }
        changed |= graph_observe_macipvlan(n, &next);
    }
    return changed;
}

static bool apply_link_state(struct graph *g,
                             const char *ifname,
                             unsigned int flags,
                             unsigned int ifindex,
                             unsigned int master_ifindex,
                             const struct link_attrs *attrs,
                             struct bond_observation *bond,
                             const struct macipvlan_observation *macipvlan,
                             const struct tunnel_observation *tunnel,
                             const struct overlay_observation *overlay,
                             const struct tuntap_observation *tuntap,
                             int ovpn_mode,
                             const struct can_observation *can,
                             const struct vrf_link_info *vrf)
{
    bool changed = false;

    struct node *n = graph_find_node(g, ifname);
    /* A renamed interface must not leave the old name's addresses behind. */
    for (struct node *old = g->nodes; old; old = old->next)
        if (old != n && old->kernel_ifindex == ifindex)
            changed |= clear_link_state(g, old->id);
    if (!n)
        return changed;

    /* Same name, new ifindex: end the old netdevice lifecycle. */
    if (n->kernel_ifindex && n->kernel_ifindex != ifindex)
        changed |= clear_link_state(g, ifname);

    changed |= !n->link_known;
    if (!n->link_known || !n->kernel_present) {
        n->offload_refresh_pending = true;
        n->ethtool_params_pending = ET_PARAMS_MASK;
    }
    n->link_known = true;
    if (!n->kernel_present) {
        n->link_lifecycle++;
        n->address_known = false;
        n->kernel_present = true;
        address_sync_needed = route_sync_needed = true;
        n->route_known = false;
        changed = true;
    }
    n->link_seen = true;

    /* ---- presence edge ---- */
    if (!n->present) {
        node_on_present(n);
        changed = true;
    }

    bool vrf_hint = vrf->vrf_slave || (!vrf->slave_kind_known &&
                    master_ifindex && n->kernel_master_ifindex == master_ifindex &&
                    n->vrf_member_hint);
    changed |= graph_observe_link(n, ifindex, master_ifindex);
    changed |= signal_vrf_member(g, n, vrf->is_vrf, vrf_hint);
    changed |= graph_observe_link_attrs(n, attrs);
    kernel_bond_resolve_active(bond);
    changed |= graph_observe_bond(n, bond);
    changed |= graph_observe_macipvlan(n, macipvlan);
    changed |= graph_observe_tunnel(n, tunnel);
    changed |= graph_observe_overlay(n, overlay);
    changed |= graph_observe_tuntap(n, tuntap);
    changed |= graph_observe_ovpn(n, ovpn_mode);
    changed |= graph_observe_can(n, can);

    /* ---- signals ---- */
    changed |= graph_set_signal(g, ifname, "carrier",
                                !!(flags & IFF_LOWER_UP));
    changed |= graph_set_signal(g, ifname, "admin_up",
                                !!(flags & IFF_UP));
    changed |= graph_set_signal(g, ifname, "running",
                                !!(flags & IFF_RUNNING));

    if (n->kind == KIND_LINK_WIFI && !(flags & IFF_UP))
        changed |= signal_nl80211_link_down(g, n);

    DPRINTF("link %s: carrier=%d admin=%d running=%d\n",
            ifname,
            !!(flags & IFF_LOWER_UP),
            !!(flags & IFF_UP),
            !!(flags & IFF_RUNNING));

    return changed;
}

/* Protocol-only IPv6 and bridge notifications are not device activity. */
static bool device_link_activity(const struct nlmsghdr *nh)
{
    if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK)
        return false;
    return nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifinfomsg)) &&
           ((const struct ifinfomsg *)NLMSG_DATA(nh))->ifi_family == AF_UNSPEC;
}

/* STP transitions are AF_BRIDGE NEWLINK with nested PROTINFO. These
 * are partial port updates, not link lifecycle or VLAN observations. */
static bool apply_bridge_ifinfo(struct graph *g, const struct nlmsghdr *nh)
{
    if (nh->nlmsg_type != RTM_NEWLINK)
        return false;
    const struct ifinfomsg *ifi = NLMSG_DATA(nh);
    uint32_t master = 0;
    const char *name = NULL;
    const struct rtattr *data = NULL;
    int len = IFLA_PAYLOAD(nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len);
         a = RTA_NEXT(a, len)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_MASTER:
            if (RTA_PAYLOAD(a) != sizeof(master))
                return false;
            memcpy(&master, RTA_DATA(a), sizeof(master));
            break;
        case IFLA_IFNAME:
            if (!RTA_PAYLOAD(a) || !memchr(RTA_DATA(a), 0, RTA_PAYLOAD(a)))
                return false;
            name = RTA_DATA(a);
            break;
        case IFLA_PROTINFO:
            /* Older kernels use nla_nest_start_noflag(). A legacy
             * one-byte PROTINFO is not a nested attribute stream. */
            if (RTA_PAYLOAD(a) >= sizeof(struct rtattr))
                data = a;
            break;
        }
    }
    if (len || !master || !data)
        return false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->link_known || !n->kernel_present ||
            n->kernel_ifindex != (unsigned int)ifi->ifi_index ||
            n->kernel_master_ifindex != master || (name && strcmp(name, n->id)))
            continue;
        struct bridge_observation obs = { .valid = true, .kind = BR_PARAMS_PORT };
        if (n->bridge_observed) {
            if (n->bridge_observed->kind != BR_PARAMS_PORT)
                return false;
            obs = *n->bridge_observed;
        }
        if (kernel_bridge_parse_data(data, &obs) ||
            (!obs.params.mask && !obs.state_known))
            return false;
        return graph_observe_bridge(n, &obs);
    }
    return false;
}

bool signal_netlink_apply(struct graph *g, const struct nlmsghdr *nh)
{
    if (nh->nlmsg_type == RTM_NEWADDR || nh->nlmsg_type == RTM_DELADDR)
        return signal_address_apply(g, nh);
    if (nh->nlmsg_type == RTM_NEWROUTE || nh->nlmsg_type == RTM_DELROUTE)
        return signal_route_apply(g, nh, false);
    if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK)
        return false;
    if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return false;

    const struct ifinfomsg *ifi = NLMSG_DATA(nh);
    if (ifi->ifi_index <= 0)
        return false;
    if (ifi->ifi_family == AF_INET6)
        return apply_ipv6_ifinfo(g, nh);
    if (ifi->ifi_family == AF_BRIDGE)
        return apply_bridge_ifinfo(g, nh);
    if (ifi->ifi_family != AF_UNSPEC)
        return false;

    const char *ifname = NULL;
    unsigned int master = 0;
    uint32_t lower = 0;
    bool remote_lower = false;
    bool wireless = false;
    bool batadv = false;
    int ra_flags = -1;
    struct link_attrs attrs = {0};
    struct bond_observation bond = {0};
    struct bridge_observation bridge = {0};
    struct macipvlan_observation macipvlan = {0};
    struct tunnel_observation tunnel = {0};
    struct overlay_observation overlay = {0};
    struct tuntap_observation tuntap = {0};
    int ovpn_mode = -1;
    struct can_observation can = {0};
    struct vrf_link_info vrf = {0};
    int attrlen = IFLA_PAYLOAD(nh);
    for (struct rtattr *rta = IFLA_RTA(ifi); RTA_OK(rta, attrlen);
         rta = RTA_NEXT(rta, attrlen)) {
        switch (rta->rta_type & NLA_TYPE_MASK) {
        case IFLA_IFNAME:
            if (RTA_PAYLOAD(rta) && memchr(RTA_DATA(rta), 0, RTA_PAYLOAD(rta)))
                ifname = RTA_DATA(rta);
            break;
        case IFLA_MASTER:
            if (RTA_PAYLOAD(rta) != sizeof(master))
                return false;
            memcpy(&master, RTA_DATA(rta), sizeof(master));
            break;
        case IFLA_LINK:
            if (RTA_PAYLOAD(rta) != sizeof(lower))
                return false;
            memcpy(&lower, RTA_DATA(rta), sizeof(lower));
            break;
        case IFLA_LINK_NETNSID:
            remote_lower = true;
            break;
        case IFLA_AF_SPEC:
            ra_flags = parse_ra_afspec(rta);
            break;
        case IFLA_WIRELESS:
            wireless = true;
            break;
        case IFLA_LINKINFO:
            batadv = kernel_batadv_linkinfo(rta);
            if (nh->nlmsg_type == RTM_NEWLINK &&
                (kernel_bond_parse_linkinfo(rta, &bond) ||
                 kernel_bridge_parse_linkinfo(rta, &bridge) ||
                 kernel_macipvlan_parse_linkinfo(rta, &macipvlan) ||
                 kernel_tunnel_parse_linkinfo(rta, &tunnel) ||
                 kernel_overlay_parse_linkinfo(rta, &overlay) ||
                 kernel_tuntap_parse_linkinfo(rta, &tuntap) ||
                 kernel_ovpn_parse_linkinfo(rta, &ovpn_mode) ||
                 kernel_can_parse_linkinfo(rta, &can)))
                return false;
            if (nh->nlmsg_type == RTM_NEWLINK &&
                kernel_vrf_parse_linkinfo(rta, &vrf)) {
                vrf.table = 0;
                g->vrf_cache_complete = false;
                g->vrf_cache_incomplete = true;
            }
            break;
        default:
            if (nh->nlmsg_type == RTM_NEWLINK &&
                kernel_link_parse_attr(&attrs, rta))
                return false;
            break;
        }
    }

    if (!ifname || attrlen)
        return false;

    /* WEXT emits AF_UNSPEC NEWLINK with IFNAME and WIRELESS, not a
     * complete link snapshot. It may be queued behind real link changes.
     * Do not infer missing attributes, membership or presence from it.
     * The caller still records link_activity for the nl80211 refresh. */
    if (nh->nlmsg_type == RTM_NEWLINK && wireless && !attrs.mtu_known)
        return false;

    /* Dump rows are already snapshots. Only live notifications trigger
     * an additional targeted read, including events on untracked ports. */
    if (!(nh->nlmsg_flags & NLM_F_MULTI)) {
        struct node *old = graph_find_node(g, ifname);
        mark_bond_refresh(g, (unsigned int)ifi->ifi_index, master,
                          old && old->kernel_ifindex == (unsigned int)ifi->ifi_index ?
                          old->kernel_master_ifindex : 0);
    }
    /* Refresh hardif observations when their actual master changes or
     * emits a link event (even for an untracked mesh). */
    for (struct node *port = g->nodes; port; port = port->next)
        if (port->kernel_master_ifindex == (unsigned int)ifi->ifi_index)
            port->batadv_refresh_pending = true;
    if (nh->nlmsg_type == RTM_DELLINK) {
        bool changed = signal_vrf_apply(g, (unsigned int)ifi->ifi_index, NULL);
        struct node *n = graph_find_node(g, ifname);
        if (!n || (n->kernel_ifindex &&
                   n->kernel_ifindex != (unsigned int)ifi->ifi_index))
            return changed;
        return clear_link_state(g, ifname) || changed;
    }

    if (!remote_lower)
        macipvlan.parent_ifindex = lower;
    if (remote_lower) {
        tunnel.dev_ifindex = 0;
        tunnel.mask &= ~(1u << TUN_DEV);
        overlay.attrs.value[OV_DEV] = 0;
        overlay.attrs.fields &= ~OV_FIELD(OV_DEV);
    }
    bool changed = signal_vrf_apply(g, (unsigned int)ifi->ifi_index, &vrf);
    changed |= apply_link_state(g, ifname, ifi->ifi_flags,
                                (unsigned int)ifi->ifi_index, master,
                                &attrs, &bond, &macipvlan, &tunnel, &overlay, &tuntap,
                                ovpn_mode, &can, &vrf);
    struct node *n = graph_find_node(g, ifname);
    if (n) {
        changed |= graph_observe_bridge(n, &bridge);
        if (n->batadv_mesh_hint != batadv) {
            n->batadv_mesh_hint = batadv;
            n->link_attr_revision++;
            changed = true;
        }
        n->batadv_refresh_pending = batadv || master || n->batadv_observed;
    }
    if (ra_flags >= 0 || (nh->nlmsg_flags & NLM_F_MULTI))
        changed |= observe_ra(n, ra_flags);
    changed |= observe_ipvlan_siblings(g, (unsigned int)ifi->ifi_index, &macipvlan);
    return changed;
}

/* ------------------------------------------------------------ */

int signal_netlink_fd(void)
{
    if (nl_fd >= 0)
        return nl_fd;

    nl_fd = open_rtnetlink();
    return nl_fd;
}

/* Read complete kernel datagrams. A truncated datagram is a lost
 * observation, just like ENOBUFS, and must trigger a resync.
 */
static ssize_t receive(void *buf, size_t size, uint32_t *groups)
{
    ssize_t len = kernel_nl_recv(nl_fd, buf, size, groups);
    if (len < 0) {
        errno = len == -EMSGSIZE ? ENOBUFS : (int)-len;
        return -1;
    }
    return len;
}

/* Process multicast notifications even while a dump is in progress.
 * Only the matching sequence can complete the requested snapshot. */
static int receive_dump(struct graph *g, unsigned int type)
{
    uint32_t seq = ++dump_seq;
    if (!seq)
        seq = ++dump_seq;
    int64_t deadline = kernel_nl_deadline();
    if (deadline < 0) {
        errno = (int)-deadline;
        return -1;
    }
    if (request_dump(type, seq) < 0)
        return -1;

    unsigned int row_type = type == RTM_GETLINK ? RTM_NEWLINK :
                            type == RTM_GETADDR ? RTM_NEWADDR : RTM_NEWROUTE;
    bool done = false, interrupted = false;
    int result = 0;
    while (!done) {
        union { struct nlmsghdr align; char bytes[8192]; } buf;
        uint32_t groups;
        ssize_t len = kernel_nl_recv_until(nl_fd, buf.bytes, sizeof(buf.bytes), deadline, &groups);
        if (len < 0) {
            errno = len == -EMSGSIZE ? ENOBUFS : (int)-len;
            return -1;
        }

        for (struct nlmsghdr *nh = (void *)buf.bytes;
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
            if (!groups && nh->nlmsg_seq == seq) {
                if (done) {
                    errno = EPROTO;
                    return -1;
                }
                interrupted |= !!(nh->nlmsg_flags & NLM_F_DUMP_INTR);
                if (nh->nlmsg_type == NLMSG_DONE) {
                    if (NLMSG_PAYLOAD(nh, 0) && NLMSG_PAYLOAD(nh, 0) < sizeof(int)) {
                        errno = EPROTO;
                        return -1;
                    }
                    if (NLMSG_PAYLOAD(nh, 0) >= sizeof(int))
                        memcpy(&result, NLMSG_DATA(nh), sizeof(result));
                    done = true;
                    continue;
                }
                if (nh->nlmsg_type == NLMSG_ERROR) {
                    if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)))
                        result = -EPROTO;
                    else
                        result = ((struct nlmsgerr *)NLMSG_DATA(nh))->error;
                    if (result)
                        done = true;
                    continue;
                }
            }
            if (nh->nlmsg_type == NLMSG_OVERRUN) {
                errno = ENOBUFS;
                return -1;
            }
            if (!groups && nh->nlmsg_seq == seq && nh->nlmsg_type != row_type) {
                errno = EPROTO;
                return -1;
            }
            if (!groups && nh->nlmsg_seq == seq && type == RTM_GETROUTE)
                signal_route_apply(g, nh, true);
            else if (groups || nh->nlmsg_seq == seq || !nh->nlmsg_seq) {
                if (device_link_activity(nh))
                    dump_link_activity = true;
                bool applied = signal_netlink_apply(g, nh);
                /* A multicast change interleaved with a route dump can
                 * precede a stale dump row for that same route. Recheck
                 * before publishing the snapshot, not after waking WAIT. */
                if (type == RTM_GETROUTE && !done && applied &&
                    (nh->nlmsg_type == RTM_NEWROUTE || nh->nlmsg_type == RTM_DELROUTE))
                    g->route_resync = true;
            }
        }
        if (len) {
            errno = EPROTO;
            return -1;
        }
    }

    if (result || interrupted) {
        errno = result < 0 ? -result : result ? EPROTO : EINTR;
        return -1;
    }
    return 0;
}

static int sync_addresses(struct graph *g)
{
    address_sync_needed = false;
    signal_address_dump_begin(g);
    int ret = receive_dump(g, RTM_GETADDR);
    if (ret < 0 && errno == EINTR) {
        for (struct node *n = g->nodes; n; n = n->next)
            n->address_epoch++;
        signal_address_dump_begin(g);
        ret = receive_dump(g, RTM_GETADDR);
    }
    if (!signal_address_dump_end(g, ret == 0) && ret == 0) {
        errno = ENOMEM;
        ret = -1;
    }
    if (ret < 0) {
        if (errno == ENOBUFS || errno == EPROTO) {
            signal_netlink_invalidate(g);
            full_sync_needed = true;
        }
        perror("RTM_GETADDR");
        /* Retry on the next kernel activity, never on a timer. */
        address_sync_needed = true;
        return ret;
    }
    /* Recheck links discovered during this dump in sync_observations,
     * under the same bounded pass count as route resynchronization. */
    return 0;
}

static int sync_routes(struct graph *g)
{
    route_sync_needed = false;
    g->route_resync = false;
    signal_route_dump_begin(g);
    int ret = receive_dump(g, RTM_GETROUTE);
    if (ret < 0 && errno == EINTR) {
        for (struct node *n = g->nodes; n; n = n->next)
            n->route_epoch++;
        signal_route_dump_begin(g);
        ret = receive_dump(g, RTM_GETROUTE);
    }
    if (!signal_route_dump_end(g, ret == 0) && ret == 0) {
        errno = EPROTO;
        ret = -1;
    }
    if (ret < 0) {
        if (errno == ENOBUFS || errno == EPROTO) {
            signal_netlink_invalidate(g);
            full_sync_needed = true;
        }
        perror("RTM_GETROUTE");
        route_sync_needed = true;
    }
    return ret;
}

/* A link can appear during either dump. Repeat only the needed snapshots,
 * so newly discovered devices receive both address and route baselines. */
static int sync_observations(struct graph *g)
{
    unsigned int passes = 0;
    do {
        if (passes++ == 3) {
            if (address_sync_needed || g->address_incomplete)
                signal_address_dump_end(g, false);
            if (route_sync_needed || g->route_resync || g->route_incomplete)
                signal_route_dump_end(g, false);
            errno = EAGAIN;
            return -1;
        }
        if (address_sync_needed || g->address_incomplete)
            if (sync_addresses(g) < 0)
                return -1;
        if (route_sync_needed || g->route_resync || g->route_incomplete) {
            if (sync_routes(g) < 0)
                return -1;
        }
    } while (address_sync_needed || route_sync_needed || g->route_resync);
    return 0;
}

/* Observations across lost notifications cannot establish a change. */
void signal_netlink_invalidate(struct graph *g)
{
    signal_vrf_invalidate(g);
    for (struct node *n = g->nodes; n; n = n->next) {
        n->link_known = n->address_known = false;
        graph_observe_bridge(n, NULL);
        observe_ra(n, -1);
        n->link_epoch++;
        n->address_epoch++;
        n->route_known = false;
        n->route_epoch++;
        if (n->kind == KIND_LINK_WIFI)
            signal_nl80211_clear_sta(n);
        for (struct signal *s = n->signals; s; s = s->next)
            if ((n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
                (!strcmp(s->name, "ap_mode") || !strcmp(s->name, "running") ||
                 !strcmp(s->name, "admin_up") || !strcmp(s->name, "carrier")))
                s->observed = false;
    }
}

/* Startup and recovery after lost netlink notifications. */
int signal_netlink_sync(struct graph *g)
{
    int ret;
    for (unsigned int attempt = 0; ; attempt++) {
        for (struct node *n = g->nodes; n; n = n->next)
            n->link_seen = false;
        signal_vrf_dump_begin(g);
        ret = receive_dump(g, RTM_GETLINK);
        if (ret == 0 || errno != EINTR || attempt)
            break;
        signal_netlink_invalidate(g);
    }
    if (ret < 0) {
        perror("RTM_GETLINK");
        signal_netlink_invalidate(g);
        signal_address_dump_end(g, false);
        signal_route_dump_end(g, false);
        full_sync_needed = true;
        return -1;
    }
    full_sync_needed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (n->kernel_present && !n->link_seen)
            clear_link_state(g, n->id);
        n->link_known = true;
    }
    signal_vrf_dump_end(g, true);
    address_sync_needed = route_sync_needed = true;
    ret = sync_observations(g);
    refresh_bonds(g);
    return ret;
}

bool signal_netlink_handle(struct graph *g, bool *link_activity)
{
    bool changed = false;
    *link_activity = false;
    for (unsigned int i = 0; i < NETLINK_EVENT_BATCH_MAX; i++) {
        union { struct nlmsghdr align; char bytes[8192]; } buf;
        uint32_t groups;
        ssize_t len = receive(buf.bytes, sizeof(buf.bytes), &groups);
        if (len < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                *link_activity = true;
                signal_netlink_invalidate(g);
                signal_netlink_sync(g);
                return true;
            }
            break;
        }
        for (struct nlmsghdr *nh = (void *)buf.bytes;
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_type == NLMSG_OVERRUN) {
                *link_activity = true;
                signal_netlink_invalidate(g);
                signal_netlink_sync(g);
                return true;
            }
            if (!groups && (nh->nlmsg_seq || (nh->nlmsg_flags & NLM_F_MULTI)))
                continue; /* stale reply after an earlier failed resync */
            if (device_link_activity(nh))
                *link_activity = true;
            changed |= signal_netlink_apply(g, nh);
        }
        if (len) {
            *link_activity = true;
            signal_netlink_invalidate(g);
            signal_netlink_sync(g);
            return true;
        }
    }
    /* A newly observed name may already have addresses (e.g. rename).
     * One snapshot per discovery batch, never per ordinary link event. */
    if (full_sync_needed) {
        signal_netlink_sync(g);
        *link_activity = true;
        changed = true;
    } else if (address_sync_needed || g->address_incomplete ||
               route_sync_needed || g->route_resync || g->route_incomplete) {
        if (address_sync_needed || g->address_incomplete)
            *link_activity = true;
        dump_link_activity = false;
        sync_observations(g);
        *link_activity |= dump_link_activity || full_sync_needed;
        changed = true;
    }
    changed |= refresh_bonds(g);
    return changed;
}

/* ------------------------------------------------------------ */

void signal_netlink_close(void)
{
    if (nl_fd >= 0) {
        close(nl_fd);
        nl_fd = -1;
    }
    address_sync_needed = route_sync_needed = false;
    full_sync_needed = dump_link_activity = false;
}