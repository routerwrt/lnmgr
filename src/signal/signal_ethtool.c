// SPDX-License-Identifier: MIT
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/ethtool_netlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include "graph.h"
#include "kernel/kernel_ethtool.h"
#include "signal_ethtool.h"
#include "signal_genl.h"

static int nl_fd = -1;
static uint16_t family_id;

int signal_ethtool_fd(void)
{
    if (nl_fd < 0)
        nl_fd = signal_genl_subscribe(ETHTOOL_GENL_NAME,
                                     ETHTOOL_MCGRP_MONITOR_NAME, &family_id);
    return nl_fd;
}

void signal_ethtool_close(void)
{
    if (nl_fd >= 0)
        close(nl_fd);
    nl_fd = -1;
}

/* Notifications contain feature bitsets, sometimes only changed bits.
 * Use the shared ioctl reader for a complete effective group snapshot.
 * Multiple notifications for one interface in a batch coalesce. */
int signal_ethtool_apply(struct graph *g, const struct nlmsghdr *nh,
                         uint16_t family)
{
    if (nh->nlmsg_type == NLMSG_OVERRUN)
        return -ENOBUFS;
    if (nh->nlmsg_type != family)
        return 0;
    if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
        return -EPROTO;
    const struct genlmsghdr *genl = NLMSG_DATA(nh);
    if (genl->cmd != ETHTOOL_MSG_FEATURES_NTF)
        return 0;

    uint32_t index = 0;
    int rem = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    for (struct nlattr *a = (void *)((const char *)genl + GENL_HDRLEN);
         nla_ok(a, rem); a = nla_next(a, &rem)) {
        if ((a->nla_type & NLA_TYPE_MASK) != ETHTOOL_A_FEATURES_HEADER)
            continue;
        int left = a->nla_len - NLA_HDRLEN;
        for (struct nlattr *h = (void *)((char *)a + NLA_HDRLEN);
             nla_ok(h, left); h = nla_next(h, &left)) {
            if ((h->nla_type & NLA_TYPE_MASK) == ETHTOOL_A_HEADER_DEV_INDEX &&
                !nla_read(h, &index, sizeof(index)))
                return -EPROTO;
        }
        if (left)
            return -EPROTO;
    }
    if (rem || !index)
        return -EPROTO;
    for (struct node *n = g->nodes; n; n = n->next)
        if (n->kernel_present && n->kernel_ifindex == index)
            n->offload_refresh_pending = true;
    return 0;
}

void signal_ethtool_resync(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next)
        n->offload_refresh_pending = n->kernel_present;
}

bool signal_ethtool_refresh(struct graph *g)
{
    bool changed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->offload_refresh_pending)
            continue;
        n->offload_refresh_pending = false;
        struct offload_attrs obs = {0};
        if (n->link_known && n->kernel_present)
            kernel_ethtool_get(n->id, &obs);
        changed |= graph_observe_offload(n, obs.fields, obs.enabled);
    }
    return changed;
}

bool signal_ethtool_clear(struct graph *g)
{
    bool changed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        n->offload_refresh_pending = false;
        changed |= graph_observe_offload(n, 0, 0);
    }
    return changed;
}

void signal_ethtool_handle(struct graph *g)
{
    for (;;) {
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
                signal_ethtool_resync(g);
            break;
        }
        if (!len)
            break;
        if (slen != sizeof(sender) || sender.nl_pid != 0)
            continue;
        if ((size_t)len > sizeof(buf.bytes)) {
            signal_ethtool_resync(g);
            continue;
        }
        for (struct nlmsghdr *nh = (void *)buf.bytes;
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len))
            if (signal_ethtool_apply(g, nh, family_id) < 0)
                signal_ethtool_resync(g);
        if (len)
            signal_ethtool_resync(g);
    }
}
