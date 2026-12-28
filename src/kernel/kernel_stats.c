#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include "kernel_stats.h"
#include "kernel_netlink.h"

#define STATS_RX_SIZE 32768

/* Attributes are only four-byte aligned: copy, never dereference a u64
 * pointer directly (important on 32-bit and strict-alignment targets). */
static int parse_link(const struct nlmsghdr *nh, const char *selected,
                      link_stats_fn fn, void *arg)
{
    if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return -EPROTO;
    const struct ifinfomsg *ifi = NLMSG_DATA(nh);
    int left = IFLA_PAYLOAD(nh);
    const char *name = NULL;
    const void *data = NULL;
    for (struct rtattr *rta = IFLA_RTA(ifi); RTA_OK(rta, left);
         rta = RTA_NEXT(rta, left)) {
        if (rta->rta_type == IFLA_IFNAME) {
            size_t len = RTA_PAYLOAD(rta);
            if (!len || len > IFNAMSIZ ||
                !memchr(RTA_DATA(rta), '\0', len))
                return -EPROTO;
            name = RTA_DATA(rta);
        } else if (rta->rta_type == IFLA_STATS64 &&
                   RTA_PAYLOAD(rta) >= sizeof(struct link_stats)) {
            data = RTA_DATA(rta);
        }
    }
    if (left || !name || (selected && strcmp(selected, name)))
        return -EPROTO;
    if (data) {
        struct link_stats stats;
        memcpy(&stats, data, sizeof(stats));
        fn(name, &stats, arg);
    }
    return 0;
}

int kernel_stats_snapshot(const char *name, link_stats_fn fn, void *arg)
{
    /* A graph ID need not be a valid Linux interface name. */
    if (name && strlen(name) >= IFNAMSIZ)
        return 0;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[RTA_SPACE(IFNAMSIZ)];
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = RTM_GETLINK,
            .nlmsg_flags = NLM_F_REQUEST | (name ? 0 : NLM_F_DUMP),
            .nlmsg_seq = 1,
        },
        .ifi = { .ifi_family = AF_UNSPEC },
    };
    if (name) {
        struct rtattr *rta = (void *)req.attrs;
        size_t len = strlen(name) + 1;
        rta->rta_type = IFLA_IFNAME;
        rta->rta_len = RTA_LENGTH(len);
        memcpy(RTA_DATA(rta), name, len);
        req.nh.nlmsg_len += RTA_ALIGN(rta->rta_len);
    }

    /* Separate unicast socket, not the graph's multicast observer.
     * Bounded wait for a complete snapshot; never publish partial dumps. */
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    void *buf = malloc(STATS_RX_SIZE);
    int ret = -ENOMEM;
    if (!buf)
        goto out;
    int64_t deadline = kernel_nl_deadline();
    if (deadline < 0) {
        ret = (int)deadline;
        goto out;
    }
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    ssize_t sent = sendto(fd, &req, req.nh.nlmsg_len, MSG_DONTWAIT,
                          (struct sockaddr *)&kernel, sizeof(kernel));
    if (sent != (ssize_t)req.nh.nlmsg_len) {
        ret = sent < 0 ? -errno : -EIO;
        goto out;
    }

    for (;;) {
        ssize_t len = kernel_nl_recv_until(fd, buf, STATS_RX_SIZE, deadline, NULL);
        if (len < 0) {
            ret = (int)len;
            break;
        }
        ret = -EPROTO;
        for (struct nlmsghdr *nh = buf; NLMSG_OK(nh, len);
             nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_seq != req.nh.nlmsg_seq)
                continue;
            if (nh->nlmsg_flags & NLM_F_DUMP_INTR) {
                ret = -EINTR;
                goto out;
            }
            if (nh->nlmsg_type == NLMSG_DONE && !name) {
                int result = 0;
                if (NLMSG_PAYLOAD(nh, 0) &&
                    NLMSG_PAYLOAD(nh, 0) < sizeof(result)) {
                    ret = -EPROTO;
                    goto out;
                }
                if (NLMSG_PAYLOAD(nh, 0) >= sizeof(result))
                    memcpy(&result, NLMSG_DATA(nh), sizeof(result));
                ret = result <= 0 && (size_t)len == NLMSG_ALIGN(nh->nlmsg_len) ? result : -EPROTO;
                goto out;
            }
            if (nh->nlmsg_type == NLMSG_ERROR &&
                nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                const struct nlmsgerr *err = NLMSG_DATA(nh);
                ret = err->error < 0 ? err->error : -EPROTO;
                if (name && ret == -ENODEV)
                    ret = 0;
                goto out;
            }
            if (nh->nlmsg_type != RTM_NEWLINK) {
                ret = -EPROTO;
                goto out;
            }
            if (name && (size_t)len != NLMSG_ALIGN(nh->nlmsg_len))
                goto out;
            ret = parse_link(nh, name, fn, arg);
            if (ret || name)
                goto out;
        }
        if (len) {
            ret = -EPROTO;
            break;
        }
    }
out:
    free(buf);
    close(fd);
    return ret;
}
