// SPDX-License-Identifier: MIT
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <net/if.h>

#include "signal_nl80211.h"
#include "graph.h"

static int nl_fd = -1;
static uint16_t nl80211_family;
static uint32_t seq;

static bool nla_ok(const struct nlattr *nla, int rem)
{
    return rem >= (int)sizeof(*nla) &&
           nla->nla_len >= sizeof(*nla) &&
           nla->nla_len <= rem;
}

static struct nlattr *nla_next(const struct nlattr *nla, int *rem)
{
    int len = NLA_ALIGN(nla->nla_len);
    *rem -= len;
    return (struct nlattr *)((char *)nla + len);
}

static bool nla_read(const struct nlattr *nla, void *out, size_t size)
{
    if (nla->nla_len != NLA_HDRLEN + size)
        return false;
    memcpy(out, (const char *)nla + NLA_HDRLEN, size);
    return true;
}

static uint32_t config_group(const struct nlattr *groups)
{
    int rem = groups->nla_len - NLA_HDRLEN;
    for (struct nlattr *group = (void *)((char *)groups + NLA_HDRLEN);
         nla_ok(group, rem); group = nla_next(group, &rem)) {
        uint32_t id = 0;
        bool config = false;
        int left = group->nla_len - NLA_HDRLEN;
        for (struct nlattr *a = (void *)((char *)group + NLA_HDRLEN);
             nla_ok(a, left); a = nla_next(a, &left)) {
            switch (a->nla_type & NLA_TYPE_MASK) {
            case CTRL_ATTR_MCAST_GRP_ID:
                nla_read(a, &id, sizeof(id));
                break;
            case CTRL_ATTR_MCAST_GRP_NAME:
                config = a->nla_len == NLA_HDRLEN + sizeof("config") &&
                         !memcmp((char *)a + NLA_HDRLEN, "config", sizeof("config"));
                break;
            }
        }
        if (config)
            return id;
    }
    return 0;
}

/* Resolve both the family (u16) and the config multicast group (u32). */
static int genl_resolve_family(int fd, uint32_t *group)
{
    struct {
        struct nlmsghdr nlh;
        struct genlmsghdr genl;
        struct nlattr attr;
        char name[NLMSG_ALIGN(sizeof("nl80211"))];
    } req = {
        .nlh = {
            .nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN) +
                         NLA_ALIGN(NLA_HDRLEN + sizeof("nl80211")),
            .nlmsg_type = GENL_ID_CTRL,
            .nlmsg_flags = NLM_F_REQUEST,
            .nlmsg_seq = ++seq,
        },
        .genl = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 },
        .attr = {
            .nla_type = CTRL_ATTR_FAMILY_NAME,
            .nla_len = NLA_HDRLEN + sizeof("nl80211"),
        },
        .name = "nl80211",
    };

    if (send(fd, &req, req.nlh.nlmsg_len, 0) < 0)
        return -errno;

    union { struct nlmsghdr align; char buf[8192]; } reply;
    ssize_t len;
    do {
        len = recv(fd, reply.buf, sizeof(reply.buf), MSG_TRUNC);
    } while (len < 0 && errno == EINTR);
    if (len < 0)
        return -errno;
    if ((size_t)len > sizeof(reply.buf))
        return -EMSGSIZE;

    for (struct nlmsghdr *nh = (void *)reply.buf; NLMSG_OK(nh, len);
         nh = NLMSG_NEXT(nh, len)) {
        if (nh->nlmsg_type != GENL_ID_CTRL ||
            nh->nlmsg_seq != req.nlh.nlmsg_seq ||
            nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
            continue;

        struct genlmsghdr *genl = NLMSG_DATA(nh);
        uint16_t family = 0;
        int rem = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
        for (struct nlattr *a = (void *)((char *)genl + GENL_HDRLEN);
             nla_ok(a, rem); a = nla_next(a, &rem)) {
            switch (a->nla_type & NLA_TYPE_MASK) {
            case CTRL_ATTR_FAMILY_ID:
                nla_read(a, &family, sizeof(family));
                break;
            case CTRL_ATTR_MCAST_GROUPS:
                *group = config_group(a);
                break;
            }
        }
        return family && *group ? family : -ENOENT;
    }
    return -ENOENT;
}

int signal_nl80211_fd(void)
{
    if (nl_fd >= 0)
        return nl_fd;

    nl_fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (nl_fd < 0)
        return -1;

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(nl_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        goto fail;

    uint32_t group = 0;
    int family = genl_resolve_family(nl_fd, &group);
    if (family < 0 ||
        setsockopt(nl_fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
                   &group, sizeof(group)) < 0)
        goto fail;

    nl80211_family = (uint16_t)family;
    return nl_fd;

fail:
    close(nl_fd);
    nl_fd = -1;
    return -1;
}

/* Snapshot requests are asynchronous; replies use NEW_INTERFACE. */
int signal_nl80211_sync(struct graph *g)
{
    if (nl_fd < 0)
        return -ENODEV;

    int ret = 0;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (n->kind != KIND_LINK_WIFI || !n->enabled ||
            !n->kernel_present || !n->topo.is_bridge_port)
            continue;

        uint32_t ifindex = if_nametoindex(n->id);
        if (!ifindex)
            continue;

        struct {
            struct nlmsghdr nlh;
            struct genlmsghdr genl;
            struct nlattr attr;
            uint32_t ifindex;
        } req = {
            .nlh = {
                .nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN) +
                             NLA_ALIGN(NLA_HDRLEN + sizeof(ifindex)),
                .nlmsg_type = nl80211_family,
                .nlmsg_flags = NLM_F_REQUEST,
                .nlmsg_seq = ++seq,
            },
            .genl = { .cmd = NL80211_CMD_GET_INTERFACE },
            .attr = {
                .nla_type = NL80211_ATTR_IFINDEX,
                .nla_len = NLA_HDRLEN + sizeof(ifindex),
            },
            .ifindex = ifindex,
        };
        if (send(nl_fd, &req, req.nlh.nlmsg_len, MSG_DONTWAIT) < 0)
            ret = -errno;
    }
    return ret;
}

/* Mode change notifications use SET_INTERFACE, creation/snapshot NEW_INTERFACE. */
static bool handle_interface(struct graph *g, struct nlmsghdr *nh)
{
    if (nh->nlmsg_type != nl80211_family ||
        nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
        return false;

    struct genlmsghdr *genl = NLMSG_DATA(nh);
    if (genl->cmd != NL80211_CMD_NEW_INTERFACE &&
        genl->cmd != NL80211_CMD_SET_INTERFACE &&
        genl->cmd != NL80211_CMD_DEL_INTERFACE)
        return false;

    uint32_t ifindex = 0, mode = NL80211_IFTYPE_UNSPECIFIED;
    bool have_mode = false;
    int rem = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    for (struct nlattr *a = (void *)((char *)genl + GENL_HDRLEN);
         nla_ok(a, rem); a = nla_next(a, &rem)) {
        switch (a->nla_type & NLA_TYPE_MASK) {
        case NL80211_ATTR_IFINDEX:
            nla_read(a, &ifindex, sizeof(ifindex));
            break;
        case NL80211_ATTR_IFTYPE:
            have_mode = nla_read(a, &mode, sizeof(mode));
            break;
        }
    }

    char ifname[IF_NAMESIZE];
    if (!ifindex || !if_indextoname(ifindex, ifname))
        return false;

    struct node *n = graph_find_node(g, ifname);
    if (!n || n->kind != KIND_LINK_WIFI || !n->kernel_present ||
        !n->topo.is_bridge_port)
        return false;

    if (genl->cmd == NL80211_CMD_DEL_INTERFACE)
        return graph_set_signal(g, ifname, "ap_mode", false);
    if (!have_mode)
        return false;

    return graph_set_signal(g, ifname, "ap_mode", mode == NL80211_IFTYPE_AP);
}

/* A missed nl80211 notification makes the cached mode uncertain until a
 * new interface snapshot arrives. */
bool signal_nl80211_invalidate(struct graph *g)
{
    bool changed = false;
    for (struct node *n = g->nodes; n; n = n->next)
        for (struct signal *s = n->signals; s; s = s->next)
            if (!strcmp(s->name, "ap_mode") && s->observed) {
                s->observed = false;
                changed = true;
            }
    return changed;
}

bool signal_nl80211_handle(struct graph *g)
{
    bool changed = false;
    for (;;) {
        union { struct nlmsghdr align; char buf[8192]; } reply;
        ssize_t len = recv(nl_fd, reply.buf, sizeof(reply.buf),
                           MSG_DONTWAIT | MSG_TRUNC);
        if (len < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOBUFS) {
                changed |= signal_nl80211_invalidate(g);
                signal_nl80211_sync(g);
            }
            break;
        }
        if (!len)
            break;
        if ((size_t)len > sizeof(reply.buf)) {
            changed |= signal_nl80211_invalidate(g);
            signal_nl80211_sync(g);
            continue;
        }
        for (struct nlmsghdr *nh = (void *)reply.buf; NLMSG_OK(nh, len);
             nh = NLMSG_NEXT(nh, len))
            changed |= handle_interface(g, nh);
    }
    return changed;
}

void signal_nl80211_close(void)
{
    if (nl_fd >= 0) {
        close(nl_fd);
        nl_fd = -1;
    }
}
