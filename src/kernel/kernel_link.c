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
#include "kernel_netlink.h"

/* One request per socket; wait for its actual kernel reply. */
static int rtnl_exchange(struct nlmsghdr *req, void *buf, size_t size)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    int64_t deadline = kernel_nl_deadline();
    ssize_t len = deadline;
    if (deadline >= 0) {
        len = sendto(fd, req, req->nlmsg_len, MSG_DONTWAIT,
                     (struct sockaddr *)&sa, sizeof(sa));
        if (len < 0)
            len = -errno;
        else if (len != (ssize_t)req->nlmsg_len)
            len = -EIO;
        else
            len = kernel_nl_recv_until(fd, buf, size, deadline, NULL);
    }
    close(fd);
    if (len < 0)
        return (int)len;

    struct nlmsghdr *nh = buf;
    if (!NLMSG_OK(nh, len) || nh->nlmsg_seq != req->nlmsg_seq ||
        (nh->nlmsg_flags & NLM_F_DUMP_INTR) ||
        (size_t)len != NLMSG_ALIGN(nh->nlmsg_len))
        return -EPROTO;
    return 0;
}

int kernel_rtnl_ack(struct nlmsghdr *nh)
{
    union { struct nlmsghdr align; char buf[4096]; } reply;
    int ret = rtnl_exchange(nh, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    const struct nlmsghdr *ack = &reply.align;
    if (ack->nlmsg_type != NLMSG_ERROR ||
        ack->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)))
        return -EPROTO;
    const struct nlmsgerr *err = NLMSG_DATA(ack);
    return err->error <= 0 ? err->error : -EPROTO;
}

/* Validated single-interface RTM_GETLINK response in aligned caller storage. */
int kernel_rtnl_getlink(int index, void *buf, size_t size)
{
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
    int ret = rtnl_exchange(&req.nh, buf, size);
    if (ret)
        return ret;
    struct nlmsghdr *nh = buf;
    if (nh->nlmsg_type == NLMSG_ERROR &&
        nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
        const struct nlmsgerr *err = NLMSG_DATA(nh);
        return err->error < 0 ? err->error : -EPROTO;
    }
    if (nh->nlmsg_type != RTM_NEWLINK ||
        nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return -EPROTO;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    return ifi->ifi_index == index ? 0 : -EPROTO;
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
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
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
