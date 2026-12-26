#define _GNU_SOURCE

#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdbool.h>

#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include "kernel_link.h"

/* One request per socket; wait for its actual kernel ACK. */
int kernel_rtnl_ack(struct nlmsghdr *nh)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;

    int ret;
    if (sendto(fd, nh, nh->nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        ret = -errno;
        goto out;
    }

    /* ACKs may contain the original request; only the header is needed. */
    union {
        struct nlmsghdr align;
        char buf[4096];
    } reply;

    ssize_t len;
    do {
        len = recv(fd, reply.buf, sizeof(reply.buf), 0);
    } while (len < 0 && errno == EINTR);

    if (len < 0) {
        ret = -errno;
        goto out;
    }

    struct nlmsghdr *ack = (struct nlmsghdr *)reply.buf;
    if (!NLMSG_OK(ack, len) || ack->nlmsg_type != NLMSG_ERROR ||
        ack->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
        ack->nlmsg_seq != nh->nlmsg_seq) {
        ret = -EPROTO;
        goto out;
    }

    const struct nlmsgerr *err = NLMSG_DATA(ack);
    ret = err->error;
out:
    close(fd);
    return ret;
}

/* Validated single-interface RTM_GETLINK response in aligned caller storage. */
int kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = RTM_GETLINK,
            .nlmsg_flags = NLM_F_REQUEST,
        },
        .ifm = { .ifi_index = index },
    };

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;

    if (sendto(fd, &req, req.nh.nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int ret = -errno;
        close(fd);
        return ret;
    }

    ssize_t len;
    do {
        len = recv(fd, buf, size, 0);
    } while (len < 0 && errno == EINTR);

    int ret = len < 0 ? -errno : 0;
    close(fd);
    if (ret)
        return ret;

    struct nlmsghdr *nh = (struct nlmsghdr *)buf;
    if (!NLMSG_OK(nh, len) || nh->nlmsg_seq != req.nh.nlmsg_seq)
        return -EPROTO;
    if (nh->nlmsg_type == NLMSG_ERROR &&
        nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
        const struct nlmsgerr *err = NLMSG_DATA(nh);
        return err->error < 0 ? err->error : -EPROTO;
    }
    if (nh->nlmsg_type != RTM_NEWLINK ||
        nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return -EPROTO;

    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    if (ifi->ifi_index != index)
        return -EPROTO;

    return 0;
}

static int rtnl_set_link_updown(const char *ifname, bool up)
{
    int ifindex = kernel_link_get_ifindex(ifname);
    if (ifindex <= 0)
        return -ENODEV;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
    } req = {0};

    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type  = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    req.ifm.ifi_family = AF_UNSPEC;
    req.ifm.ifi_index  = ifindex;
    req.ifm.ifi_change = IFF_UP;
    req.ifm.ifi_flags  = up ? IFF_UP : 0;

    return kernel_rtnl_ack(&req.nh);
}

/* Public API */

int kernel_link_set_updown(const char *ifname, bool up)
{
    return rtnl_set_link_updown(ifname, up);
}

bool kernel_link_is_up(const char *ifname)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return false;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));

    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        close(fd);
        return false;
    }

    close(fd);
    return !!(ifr.ifr_flags & IFF_UP);
}

bool kernel_link_exists(const char *ifname)
{
    return if_nametoindex(ifname) != 0;
}

int kernel_link_get_ifindex(const char *ifname)
{
    unsigned int index = if_nametoindex(ifname);
    return index ? (int)index : -errno;
}
