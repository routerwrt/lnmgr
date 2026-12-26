#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>

#include "kernel/kernel_link.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_tuntap.h"

static const struct rtattr *find(const struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}
static const struct rtattr *nested(const struct rtattr *a, unsigned int type)
{
    return a ? find(RTA_DATA(a), RTA_PAYLOAD(a), type) : NULL;
}
static bool matches(const struct rtattr *a, const void *value, size_t len)
{
    return a && RTA_PAYLOAD(a) == len && !memcmp(RTA_DATA(a), value, len);
}

/* Read without attaching a queue or mutating an existing device. Both
 * TUN and TAP use kernel kind "tun"; distinguish via IFLA_TUN_TYPE. */
static int tuntap_matches(int index, bool tap, const struct tuntap_attrs *a)
{
    union { struct nlmsghdr align; char buf[4096]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    const struct rtattr *info =
        find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    const struct rtattr *data = nested(info, IFLA_INFO_DATA);
    uint8_t mode = tap ? IFF_TAP : IFF_TUN, persist = 1;
    if (!matches(nested(info, IFLA_INFO_KIND), "tun", sizeof("tun")) ||
        !matches(nested(data, IFLA_TUN_TYPE), &mode, sizeof(mode)) ||
        !matches(nested(data, IFLA_TUN_PERSIST), &persist, sizeof(persist)))
        return -EINVAL;
    static const unsigned int flags[] = {
        IFLA_TUN_PI, IFLA_TUN_VNET_HDR, IFLA_TUN_MULTI_QUEUE
    };
    for (unsigned int i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        uint8_t b = !!(a->flags & TT_FIELD(TT_PI + i));
        if (!matches(nested(data, flags[i]), &b, sizeof(b)))
            return -EINVAL;
    }
    const struct rtattr *owner = nested(data, IFLA_TUN_OWNER);
    const struct rtattr *group = nested(data, IFLA_TUN_GROUP);
    if ((a->fields & TT_FIELD(TT_USER) ?
         !matches(owner, &a->user, sizeof(a->user)) : owner != NULL) ||
        (a->fields & TT_FIELD(TT_GROUP) ?
         !matches(group, &a->group, sizeof(a->group)) : group != NULL))
        return -EINVAL;
    return 0;
}

int kernel_tuntap_create(const char *name, bool tap, const struct tuntap_attrs *a)
{
    if (!a || !kernel_virtual_name_valid(name))
        return -EINVAL;
    int index = kernel_link_get_ifindex(name);
    if (index > 0)
        return tuntap_matches(index, tap, a);
    if (index != -ENODEV && index != -ENXIO)
        return index ? index : -ENODEV;

    /* EXCL also protects against another creator racing the GETLINK.
     * Persistence is set LAST: failure closes the only queue, so no
     * half-configured persistent interface remains. */
    struct ifreq ifr = {0};
    memcpy(ifr.ifr_name, name, strlen(name) + 1);
    ifr.ifr_flags = (tap ? IFF_TAP : IFF_TUN) | IFF_TUN_EXCL;
    if (!(a->flags & TT_FIELD(TT_PI)))
        ifr.ifr_flags |= IFF_NO_PI;
    if (a->flags & TT_FIELD(TT_VNET_HDR))
        ifr.ifr_flags |= IFF_VNET_HDR;
    if (a->flags & TT_FIELD(TT_MULTI_QUEUE))
        ifr.ifr_flags |= IFF_MULTI_QUEUE;

    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    int ret = 0;
    if (ioctl(fd, TUNSETIFF, &ifr) < 0 ||
        ((a->fields & TT_FIELD(TT_USER)) &&
         ioctl(fd, TUNSETOWNER, (unsigned long)a->user) < 0) ||
        ((a->fields & TT_FIELD(TT_GROUP)) &&
         ioctl(fd, TUNSETGROUP, (unsigned long)a->group) < 0) ||
        ioctl(fd, TUNSETPERSIST, 1UL) < 0)
        ret = -errno;
    close(fd);
    return ret;
}
