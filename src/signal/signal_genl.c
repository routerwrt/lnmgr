// SPDX-License-Identifier: MIT
#include <linux/genetlink.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "signal_genl.h"
#include "kernel/kernel_netlink.h"

static uint32_t find_group(const struct nlattr *groups, const char *name)
{
    int rem = groups->nla_len - NLA_HDRLEN;
    for (struct nlattr *group = (void *)((char *)groups + NLA_HDRLEN);
         nla_ok(group, rem); group = nla_next(group, &rem)) {
        uint32_t id = 0;
        bool match = false;
        int left = group->nla_len - NLA_HDRLEN;
        for (struct nlattr *a = (void *)((char *)group + NLA_HDRLEN);
             nla_ok(a, left); a = nla_next(a, &left)) {
            switch (a->nla_type & NLA_TYPE_MASK) {
            case CTRL_ATTR_MCAST_GRP_ID:
                nla_read(a, &id, sizeof(id));
                break;
            case CTRL_ATTR_MCAST_GRP_NAME:
                match = a->nla_len == NLA_HDRLEN + strlen(name) + 1 &&
                        !memcmp((char *)a + NLA_HDRLEN, name, strlen(name) + 1);
                break;
            }
        }
        if (match)
            return id;
    }
    return 0;
}

/* Resolve the family (u16) and multicast group (u32). */
static int genl_resolve_family(int fd, const char *name, const char *group_name, uint32_t *group,
                               const char *extra_name, uint32_t *extra)
{
    struct {
        struct nlmsghdr nlh;
        struct genlmsghdr genl;
        struct nlattr attr;
        char name[GENL_NAMSIZ];
    } req = {
        .nlh = {
            .nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN) +
                         NLA_ALIGN(NLA_HDRLEN + (strlen(name) + 1)),
            .nlmsg_type = GENL_ID_CTRL,
            .nlmsg_flags = NLM_F_REQUEST,
            .nlmsg_seq = 1,
        },
        .genl = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 },
        .attr = {
            .nla_type = CTRL_ATTR_FAMILY_NAME,
            .nla_len = NLA_HDRLEN + (strlen(name) + 1),
        },
    };

    memcpy(req.name, name, strlen(name) + 1);
    int64_t deadline = kernel_nl_deadline();
    if (deadline < 0)
        return (int)deadline;
    ssize_t len = send(fd, &req, req.nlh.nlmsg_len, MSG_DONTWAIT);
    if (len < 0)
        return -errno;
    if (len != (ssize_t)req.nlh.nlmsg_len)
        return -EIO;

    union { struct nlmsghdr align; char buf[8192]; } reply;
    len = kernel_nl_recv_until(fd, reply.buf, sizeof(reply.buf), deadline, NULL);
    if (len < 0)
        return (int)len;

    for (struct nlmsghdr *nh = (void *)reply.buf; NLMSG_OK(nh, len);
         nh = NLMSG_NEXT(nh, len)) {
        if (nh->nlmsg_seq == req.nlh.nlmsg_seq && nh->nlmsg_type == NLMSG_ERROR &&
            nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
            const struct nlmsgerr *err = NLMSG_DATA(nh);
            return err->error < 0 ? err->error : -EPROTO;
        }
        if (nh->nlmsg_type != GENL_ID_CTRL ||
            nh->nlmsg_seq != req.nlh.nlmsg_seq ||
            nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
            continue;

        struct genlmsghdr *genl = NLMSG_DATA(nh);
        if (genl->cmd != CTRL_CMD_NEWFAMILY ||
            (nh->nlmsg_flags & NLM_F_DUMP_INTR) || (size_t)len != NLMSG_ALIGN(nh->nlmsg_len))
            return -EPROTO;
        uint16_t family = 0;
        int rem = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
        for (struct nlattr *a = (void *)((char *)genl + GENL_HDRLEN);
             nla_ok(a, rem); a = nla_next(a, &rem)) {
            switch (a->nla_type & NLA_TYPE_MASK) {
            case CTRL_ATTR_FAMILY_ID:
                nla_read(a, &family, sizeof(family));
                break;
            case CTRL_ATTR_MCAST_GROUPS:
                *group = find_group(a, group_name);
                if (extra_name)
                    *extra = find_group(a, extra_name);
                break;
            }
        }
        return rem ? -EPROTO : family && *group ? family : -ENOENT;
    }
    return -ENOENT;
}

int signal_genl_subscribe_extra(const char *family, const char *group,
                                const char *extra, uint16_t *id)
{
    if (strlen(family) >= GENL_NAMSIZ)
        return -1;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0)
        return -1;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        goto fail;
    uint32_t group_id = 0, extra_id = 0;
    int family_id = genl_resolve_family(fd, family, group, &group_id, extra, &extra_id);
    if (family_id < 0 ||
        setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
                   &group_id, sizeof(group_id)) < 0)
        goto fail;
    /* The optional group must not disable the primary observer. */
    if (extra_id)
        (void)setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
                         &extra_id, sizeof(extra_id));
    *id = (uint16_t)family_id;
    return fd;
fail:
    close(fd);
    return -1;
}

int signal_genl_subscribe(const char *family, const char *group, uint16_t *id)
{
    return signal_genl_subscribe_extra(family, group, NULL, id);
}
