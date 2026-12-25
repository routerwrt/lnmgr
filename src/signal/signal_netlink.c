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
#include "graph.h"
#include "node.h"
#include "signal_address.h"

/* private netlink socket */
static int nl_fd = -1;
static uint32_t dump_seq;
static bool address_sync_needed;
static bool full_sync_needed;

/* ------------------------------------------------------------ */

static int open_rtnetlink(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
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
        .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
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
        } msg;
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(type == RTM_GETLINK ?
                         sizeof(struct ifinfomsg) : sizeof(struct ifaddrmsg)),
            .nlmsg_type = type,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
            .nlmsg_seq = seq,
        },
    };
    /* Both family fields are zero (AF_UNSPEC). */
    return send(nl_fd, &req, req.nh.nlmsg_len, 0) < 0 ? -1 : 0;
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

    changed |= signal_address_clear(n);
    n->link_seen = false;
    changed |= graph_observe_link(n, 0, 0);

    /* ---- signals ---- */
    changed |= graph_set_signal(g, ifname, "carrier",  false);
    changed |= graph_set_signal(g, ifname, "admin_up", false);
    changed |= graph_set_signal(g, ifname, "running",  false);
    if (n->kind == KIND_LINK_WIFI && n->topo.is_bridge_port) {
        changed |= graph_set_signal(g, ifname, "ap_mode", false);
        for (struct signal *s = n->signals; s; s = s->next)
            if (!strcmp(s->name, "ap_mode"))
                s->observed = false;
    }

    return changed;
}

static bool apply_link_state(struct graph *g,
                             const char *ifname,
                             unsigned int flags,
                             unsigned int ifindex,
                             unsigned int master_ifindex)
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
    n->link_known = true;
    if (!n->kernel_present) {
        n->link_lifecycle++;
        n->address_known = false;
        n->kernel_present = true;
        address_sync_needed = true;
        changed = true;
    }
    n->link_seen = true;

    /* ---- presence edge ---- */
    if (!n->present) {
        node_on_present(n);
        changed = true;
    }

    changed |= graph_observe_link(n, ifindex, master_ifindex);

    /* ---- signals ---- */
    changed |= graph_set_signal(g, ifname, "carrier",
                                !!(flags & IFF_LOWER_UP));
    changed |= graph_set_signal(g, ifname, "admin_up",
                                !!(flags & IFF_UP));
    changed |= graph_set_signal(g, ifname, "running",
                                !!(flags & IFF_RUNNING));

    DPRINTF("link %s: carrier=%d admin=%d running=%d\n",
            ifname,
            !!(flags & IFF_LOWER_UP),
            !!(flags & IFF_UP),
            !!(flags & IFF_RUNNING));

    return changed;
}

/* AF_BRIDGE VLAN notifications are not complete link observations. */
bool signal_netlink_apply(struct graph *g, const struct nlmsghdr *nh)
{
    if (nh->nlmsg_type == RTM_NEWADDR || nh->nlmsg_type == RTM_DELADDR)
        return signal_address_apply(g, nh);
    if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK)
        return false;
    if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return false;

    const struct ifinfomsg *ifi = NLMSG_DATA(nh);
    if (ifi->ifi_family != AF_UNSPEC || ifi->ifi_index <= 0)
        return false;

    const char *ifname = NULL;
    unsigned int master = 0;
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
        }
    }

    if (!ifname || attrlen)
        return false;
    if (nh->nlmsg_type == RTM_DELLINK) {
        struct node *n = graph_find_node(g, ifname);
        if (!n || (n->kernel_ifindex &&
                   n->kernel_ifindex != (unsigned int)ifi->ifi_index))
            return false;
        return clear_link_state(g, ifname);
    }

    return apply_link_state(g, ifname, ifi->ifi_flags,
                            (unsigned int)ifi->ifi_index, master);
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
static ssize_t receive(void *buf, size_t size)
{
    struct iovec iov = { .iov_base = buf, .iov_len = size };
    struct sockaddr_nl sa = {0};
    struct msghdr msg = {
        .msg_name = &sa,
        .msg_namelen = sizeof(sa),
        .msg_iov = &iov,
        .msg_iovlen = 1,
    };
    ssize_t len = recvmsg(nl_fd, &msg, 0);
    if (len >= 0 && (msg.msg_flags & MSG_TRUNC)) {
        errno = ENOBUFS;
        return -1;
    }
    if (len >= 0 && sa.nl_pid != 0)
        return 0;
    return len;
}

/* Process multicast notifications even while a dump is in progress.
 * Only the matching sequence can complete the requested snapshot. */
static int receive_dump(struct graph *g, unsigned int type)
{
    uint32_t seq = ++dump_seq;
    if (request_dump(type, seq) < 0)
        return -1;

    bool done = false, interrupted = false;
    int result = 0;
    while (!done) {
        union { struct nlmsghdr align; char bytes[8192]; } buf;
        ssize_t len = receive(buf.bytes, sizeof(buf.bytes));
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { .fd = nl_fd, .events = POLLIN };
                if (poll(&pfd, 1, -1) < 0)
                    return -1;
                continue;
            }
            return -1;
        }

        for (struct nlmsghdr *nh = (void *)buf.bytes;
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_seq == seq) {
                interrupted |= !!(nh->nlmsg_flags & NLM_F_DUMP_INTR);
                if (nh->nlmsg_type == NLMSG_DONE) {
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
            if (nh->nlmsg_seq == seq || !(nh->nlmsg_flags & NLM_F_MULTI))
                signal_netlink_apply(g, nh);
        }
        if (len) {
            errno = EPROTO;
            return -1;
        }
    }

    if (result || interrupted) {
        errno = result < 0 ? -result : EINTR;
        return -1;
    }
    return 0;
}

static int sync_addresses(struct graph *g)
{
    do {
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
        /* A link discovered during this dump may have appeared after its
         * address records were traversed. Observe its initial state too. */
    } while (address_sync_needed);
    return 0;
}

/* Observations across lost notifications cannot establish a change. */
void signal_netlink_invalidate(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        n->link_known = n->address_known = false;
        n->link_epoch++;
        n->address_epoch++;
        for (struct signal *s = n->signals; s; s = s->next)
            if (!strcmp(s->name, "ap_mode"))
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
        ret = receive_dump(g, RTM_GETLINK);
        if (ret == 0 || errno != EINTR || attempt)
            break;
        signal_netlink_invalidate(g);
    }
    if (ret < 0) {
        perror("RTM_GETLINK");
        signal_netlink_invalidate(g);
        signal_address_dump_end(g, false);
        full_sync_needed = true;
        return -1;
    }
    full_sync_needed = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (n->kernel_present && !n->link_seen)
            clear_link_state(g, n->id);
        n->link_known = true;
    }
    return sync_addresses(g);
}

bool signal_netlink_handle(struct graph *g, bool *link_activity)
{
    bool changed = false;
    *link_activity = false;
    for (;;) {
        union { struct nlmsghdr align; char bytes[8192]; } buf;
        ssize_t len = receive(buf.bytes, sizeof(buf.bytes));
        if (len < 0) {
            if (errno == ENOBUFS) {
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
            if (nh->nlmsg_flags & NLM_F_MULTI)
                continue; /* stale dump after an earlier failed resync */
            if (nh->nlmsg_type == RTM_NEWLINK || nh->nlmsg_type == RTM_DELLINK)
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
    } else if (address_sync_needed || g->address_incomplete) {
        sync_addresses(g);
        *link_activity = true;
        changed = true;
    }
    return changed;
}

/* ------------------------------------------------------------ */

void signal_netlink_close(void)
{
    if (nl_fd >= 0) {
        close(nl_fd);
        nl_fd = -1;
    }
    address_sync_needed = false;
    full_sync_needed = false;
}