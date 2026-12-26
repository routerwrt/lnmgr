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

/* Both modes use kernel kind "tun". Decode full RTNL snapshots without
 * guessing queue counts or flags that the kernel did not provide. */
int kernel_tuntap_parse_linkinfo(const struct rtattr *info,
                                struct tuntap_observation *obs)
{
    const struct rtattr *data = nested(info, IFLA_INFO_DATA);
    if (!matches(nested(info, IFLA_INFO_KIND), "tun", sizeof("tun")) || !data)
        return 0;

    struct tuntap_observation o = {0};
    int len = RTA_PAYLOAD(data);
    for (const struct rtattr *r = RTA_DATA(data); RTA_OK(r, len);
         r = RTA_NEXT(r, len)) {
        unsigned int f = r->rta_type & NLA_TYPE_MASK;
        uint8_t bit = 0;
        uint32_t *value = NULL;
        switch (f) {
        case IFLA_TUN_OWNER: value = &o.attrs.user; bit = TT_FIELD(TT_USER); break;
        case IFLA_TUN_GROUP: value = &o.attrs.group; bit = TT_FIELD(TT_GROUP); break;
        case IFLA_TUN_NUM_QUEUES: value = &o.numqueues; break;
        case IFLA_TUN_NUM_DISABLED_QUEUES: value = &o.numdisabled; break;
        }
        if (value) {
            if (RTA_PAYLOAD(r) != sizeof(*value))
                return -EINVAL;
            memcpy(value, RTA_DATA(r), sizeof(*value));
            o.attrs.fields |= bit;
            if (f == IFLA_TUN_NUM_QUEUES)
                o.known |= TT_FIELD(TT_NUMQUEUES);
            if (f == IFLA_TUN_NUM_DISABLED_QUEUES)
                o.known |= TT_FIELD(TT_NUMDISABLED);
            continue;
        }
        switch (f) {
        case IFLA_TUN_TYPE:
        case IFLA_TUN_PI:
        case IFLA_TUN_VNET_HDR:
        case IFLA_TUN_MULTI_QUEUE:
        case IFLA_TUN_PERSIST: {
            if (RTA_PAYLOAD(r) != 1)
                return -EINVAL;
            uint8_t v = *(const uint8_t *)RTA_DATA(r);
            if (f == IFLA_TUN_TYPE) {
                if (v != IFF_TUN && v != IFF_TAP)
                    return -EINVAL;
                o.type = v;
                break;
            }
            if (v > 1)
                return -EINVAL;
            if (f == IFLA_TUN_PERSIST) {
                o.known |= TT_FIELD(TT_PERSIST);
                o.persist = v;
                break;
            }
            bit = TT_FIELD(f == IFLA_TUN_PI ? TT_PI :
                           f == IFLA_TUN_VNET_HDR ? TT_VNET_HDR : TT_MULTI_QUEUE);
            o.attrs.fields |= bit;
            o.attrs.flags = (o.attrs.flags & ~bit) | (v ? bit : 0);
            break;
        }
        default:
            break;
        }
    }
    if (len)
        return -EINVAL;
    *obs = o;
    return 0;
}

/* Read without attaching a queue or mutating an existing device. */
static int tuntap_matches(int index, bool tap, const struct tuntap_attrs *a)
{
    union { struct nlmsghdr align; char buf[4096]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct tuntap_observation o = {0};
    ret = kernel_tuntap_parse_linkinfo(
        find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO), &o);
    if (ret)
        return ret;
    const unsigned int flags = TT_FIELD(TT_PI) | TT_FIELD(TT_VNET_HDR) |
                               TT_FIELD(TT_MULTI_QUEUE);
    const unsigned int owners = TT_FIELD(TT_USER) | TT_FIELD(TT_GROUP);
    if (o.type != (tap ? IFF_TAP : IFF_TUN) ||
        !(o.known & TT_FIELD(TT_PERSIST)) || !o.persist ||
        (o.attrs.fields & flags) != flags ||
        (o.attrs.flags & flags) != (a->flags & flags) ||
        (o.attrs.fields & owners) != (a->fields & owners) ||
        ((a->fields & TT_FIELD(TT_USER)) && o.attrs.user != a->user) ||
        ((a->fields & TT_FIELD(TT_GROUP)) && o.attrs.group != a->group))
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
