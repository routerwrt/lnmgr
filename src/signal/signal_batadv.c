// SPDX-License-Identifier: MIT
#include <errno.h>
#include <linux/batman_adv.h>
#include <linux/genetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include "graph.h"
#include "kernel/kernel_batadv.h"
#include "signal_batadv.h"
#include "signal_genl.h"
#include "kernel/kernel_netlink.h"

static int nl_fd = -1;
static uint16_t family_id;

/* Use the actual RTNL master, never the configured master. A mesh can be
 * external to the graph; identify that master with a targeted GETLINK. */
static uint32_t mesh_index(struct graph *g, struct node *n)
{
    if (!n->link_known || !n->kernel_present)
        return 0;
    if (n->batadv_mesh_hint)
        return n->kernel_ifindex;
    uint32_t master = n->kernel_master_ifindex;
    if (!master)
        return 0;
    for (struct node *m = g->nodes; m; m = m->next)
        if (m->kernel_ifindex == master && m->link_known && m->kernel_present)
            return m->batadv_mesh_hint ? master : 0;
    return kernel_batadv_is_mesh(master) ? master : 0;
}

int signal_batadv_fd(struct graph *g)
{
    if (nl_fd >= 0)
        return nl_fd;
    /* Do not load/probe an optional family on machines without mesh links. */
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->batadv_refresh_pending || !mesh_index(g, n))
            continue;
        nl_fd = signal_genl_subscribe(BATADV_NL_NAME, BATADV_NL_MCAST_GROUP_CONFIG,
                                     &family_id);
        if (nl_fd >= 0)
            signal_batadv_resync(g);
        break;
    }
    return nl_fd;
}

void signal_batadv_close(void)
{
    if (nl_fd >= 0)
        close(nl_fd);
    nl_fd = -1;
}

void signal_batadv_resync(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next)
        n->batadv_refresh_pending = n->batadv_mesh_hint ||
            n->kernel_master_ifindex || n->batadv_observed;
}

int signal_batadv_apply(struct graph *g, const struct nlmsghdr *nh, uint16_t family)
{
    if (nh->nlmsg_type == NLMSG_OVERRUN)
        return -ENOBUFS;
    if (nh->nlmsg_type != family)
        return 0;
    if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
        return -EPROTO;
    const struct genlmsghdr *genl = NLMSG_DATA(nh);
    bool hard = genl->cmd == BATADV_CMD_SET_HARDIF;
    if (!hard && genl->cmd != BATADV_CMD_SET_MESH)
        return 0;
    uint32_t mesh = 0, index = 0;
    int rem = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    for (struct nlattr *a = (void *)((const char *)genl + GENL_HDRLEN);
         nla_ok(a, rem); a = nla_next(a, &rem)) {
        unsigned type = a->nla_type & NLA_TYPE_MASK;
        if (type == BATADV_ATTR_MESH_IFINDEX &&
            !nla_read(a, &mesh, sizeof(mesh)))
            return -EPROTO;
        if (hard && type == BATADV_ATTR_HARD_IFINDEX &&
            !nla_read(a, &index, sizeof(index)))
            return -EPROTO;
    }
    if (rem || !mesh || (hard && !index))
        return -EPROTO;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->kernel_present)
            continue;
        if ((!hard && (n->kernel_ifindex == mesh ||
                       n->kernel_master_ifindex == mesh)) ||
            (hard && n->kernel_ifindex == index &&
                     n->kernel_master_ifindex == mesh))
            n->batadv_refresh_pending = true;
    }
    return 0;
}

bool signal_batadv_refresh(struct graph *g)
{
    bool changed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->batadv_refresh_pending)
            continue;
        n->batadv_refresh_pending = false;
        uint32_t mesh = mesh_index(g, n);
        struct batadv_observation obs;
        if (mesh && !kernel_batadv_get(mesh,
                n->batadv_mesh_hint ? 0 : n->kernel_ifindex, &obs))
            changed |= graph_observe_batadv(n, &obs);
        else
            changed |= graph_observe_batadv(n, NULL);
    }
    return changed;
}

void signal_batadv_handle(struct graph *g)
{
    for (unsigned int i = 0; i < NETLINK_EVENT_BATCH_MAX; i++) {
        union { struct nlmsghdr align; char bytes[8192]; } buf;
        struct sockaddr_nl sender;
        socklen_t slen = sizeof(sender);
        ssize_t len = recvfrom(nl_fd, buf.bytes, sizeof(buf.bytes),
                               MSG_DONTWAIT | MSG_TRUNC,
                               (struct sockaddr *)&sender, &slen);
        if (len < 0) {
            if (errno == EINTR)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                signal_batadv_resync(g);
            break;
        }
        if (!len)
            break;
        if (slen != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid)
            continue;
        if ((size_t)len > sizeof(buf.bytes)) {
            signal_batadv_resync(g);
            continue;
        }
        for (struct nlmsghdr *nh = (void *)buf.bytes;
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len))
            if (signal_batadv_apply(g, nh, family_id) < 0)
                signal_batadv_resync(g);
        if (len)
            signal_batadv_resync(g);
    }
}
