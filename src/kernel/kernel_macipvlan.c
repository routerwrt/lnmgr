#include <errno.h>
#include <string.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "kernel_link.h"
#include "kernel_virtual.h"
#include "kernel_macipvlan.h"

static struct rtattr *put_attr(struct nlmsghdr *nh, uint16_t type,
                               const void *value, size_t len)
{
    size_t off = NLMSG_ALIGN(nh->nlmsg_len);
    struct rtattr *a = (void *)((char *)nh + off);
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(a), value, len);
    nh->nlmsg_len = off + RTA_ALIGN(a->rta_len);
    return a;
}

static void end_nest(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}

static struct rtattr *find_attr(struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}

static bool read_attr(struct rtattr *a, int len, unsigned int type,
                      void *dst, size_t size)
{
    a = find_attr(a, len, type);
    if (!a || RTA_PAYLOAD(a) != size)
        return false;
    memcpy(dst, RTA_DATA(a), size);
    return true;
}

static bool kind_matches(const struct rtattr *a, const char *kind)
{
    return a && RTA_PAYLOAD(a) == strlen(kind) + 1 &&
           !memcmp(RTA_DATA(a), kind, strlen(kind) + 1);
}

/* Parse actual kernel data, independently of configuration. Unknown
 * attributes are ignored; missing mode/flags remain unknown. */
int kernel_macipvlan_parse_linkinfo(const struct rtattr *info,
                                   struct macipvlan_observation *obs)
{
    memset(obs, 0, sizeof(*obs));
    int len = RTA_PAYLOAD(info);
    const struct rtattr *data = NULL;
    for (struct rtattr *a = RTA_DATA(info); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_INFO_KIND:
            if (kind_matches(a, "macvlan"))
                obs->kind = MACIPVLAN_MAC;
            else if (kind_matches(a, "ipvlan"))
                obs->kind = MACIPVLAN_IP;
            else if (kind_matches(a, "ipvtap"))
                obs->kind = MACIPVLAN_IPVTAP;
            break;
        case IFLA_INFO_DATA:
            data = a;
            break;
        }
    }
    if (len)
        return -EPROTO;
    if (!obs->kind || !data)
        return 0;

    bool ipvlan = obs->kind != MACIPVLAN_MAC;
    len = RTA_PAYLOAD(data);
    for (struct rtattr *a = RTA_DATA(data); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        unsigned int type = a->rta_type & NLA_TYPE_MASK;
        if (type == (ipvlan ? IFLA_IPVLAN_MODE : IFLA_MACVLAN_MODE)) {
            if (ipvlan) {
                uint16_t mode;
                if (RTA_PAYLOAD(a) != sizeof(mode))
                    return -EPROTO;
                memcpy(&mode, RTA_DATA(a), sizeof(mode));
                obs->attrs.mode = mode;
            } else {
                if (RTA_PAYLOAD(a) != sizeof(obs->attrs.mode))
                    return -EPROTO;
                memcpy(&obs->attrs.mode, RTA_DATA(a), sizeof(obs->attrs.mode));
            }
            obs->attrs.mode_set = true;
        } else if (type == (ipvlan ? IFLA_IPVLAN_FLAGS : IFLA_MACVLAN_FLAGS)) {
            if (RTA_PAYLOAD(a) != sizeof(obs->attrs.flags))
                return -EPROTO;
            memcpy(&obs->attrs.flags, RTA_DATA(a), sizeof(obs->attrs.flags));
            obs->attrs.flags_set = true;
        }
    }
    return len ? -EPROTO : 0;
}

/* Read-only identity probe. For a sibling scan, nonmatching kinds and
 * parents are irrelevant. A matching kind/parent must have valid data. */
static int inspect(int index, uint32_t parent, bool ipvlan,
                   const struct macipvlan_attrs *attrs, bool sibling)
{
    union {
        struct nlmsghdr align;
        char buf[4096];
    } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *a = IFLA_RTA(ifi);
    int len = IFLA_PAYLOAD(nh);
    uint32_t lower = 0;
    struct rtattr *info = find_attr(a, len, IFLA_LINKINFO);
    if (!info || find_attr(a, len, IFLA_LINK_NETNSID) ||
        !read_attr(a, len, IFLA_LINK, &lower, sizeof(lower)) || lower != parent)
        return sibling ? 0 : -EINVAL;

    struct macipvlan_observation obs;
    ret = kernel_macipvlan_parse_linkinfo(info, &obs);
    if (ret)
        return ret;
    if (obs.kind != (ipvlan ? MACIPVLAN_IP : MACIPVLAN_MAC) &&
        !(sibling && ipvlan && obs.kind == MACIPVLAN_IPVTAP))
        return sibling ? 0 : -EINVAL;
    if (!obs.attrs.mode_set || !obs.attrs.flags_set)
        return -EPROTO;
    return obs.attrs.mode == attrs->mode && obs.attrs.flags == attrs->flags ? 0 :
           (sibling ? -EBUSY : -EINVAL);
}

/* IPVLAN mode and flags belong to the parent port. Adding a child can
 * change all existing children, not just the new one. Check sibling
 * settings before creation, including unmanaged links in this netns.
 * This is a one-shot check, not polling or an atomic cross-netns guard. */
static int ipvlan_check_siblings(uint32_t parent, const struct macipvlan_attrs *attrs)
{
    struct if_nameindex *links = if_nameindex();
    if (!links)
        return errno ? -errno : -EIO;
    int ret = 0;
    for (struct if_nameindex *i = links; i->if_index; i++) {
        if (i->if_index == parent)
            continue;
        ret = inspect(i->if_index, parent, true, attrs, true);
        if (ret)
            break;
    }
    if_freenameindex(links);
    return ret;
}

int kernel_macipvlan_create(const char *name, const char *parent, bool ipvlan,
                            const struct macipvlan_attrs *attrs)
{
    if (!attrs || !kernel_virtual_name_valid(name))
        return -EINVAL;
    int lower = kernel_link_get_ifindex(parent);
    if (lower <= 0)
        return lower < 0 ? lower : -ENODEV;

    int existing = kernel_link_get_ifindex(name);
    if (existing > 0)
        return inspect(existing, (uint32_t)lower, ipvlan, attrs, false);
    if (existing < 0 && existing != -ENODEV && existing != -ENXIO)
        return existing;
    if (ipvlan) {
        int ret = ipvlan_check_siblings((uint32_t)lower, attrs);
        if (ret)
            return ret;
    }

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char attrs[128];
    } req = {0};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

    uint32_t index = lower;
    put_attr(&req.nh, IFLA_LINK, &index, sizeof(index));
    put_attr(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    const char *kind = ipvlan ? "ipvlan" : "macvlan";
    put_attr(&req.nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    struct rtattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    if (ipvlan) {
        uint16_t mode = attrs->mode;
        put_attr(&req.nh, IFLA_IPVLAN_MODE, &mode, sizeof(mode));
        put_attr(&req.nh, IFLA_IPVLAN_FLAGS, &attrs->flags, sizeof(attrs->flags));
    } else {
        put_attr(&req.nh, IFLA_MACVLAN_MODE, &attrs->mode, sizeof(attrs->mode));
        if (attrs->flags_set)
            put_attr(&req.nh, IFLA_MACVLAN_FLAGS, &attrs->flags, sizeof(attrs->flags));
    }
    end_nest(&req.nh, data);
    end_nest(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}
