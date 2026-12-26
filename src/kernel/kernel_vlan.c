#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "kernel_link.h"
#include "kernel_vlan.h"

/* Requests use fixed, zeroed storage and an IFNAMSIZ-bounded name. */
static struct rtattr *put_attr(struct nlmsghdr *nh, uint16_t type,
                               const void *data, size_t len)
{
    size_t off = NLMSG_ALIGN(nh->nlmsg_len);
    struct rtattr *rta = (struct rtattr *)((char *)nh + off);
    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = off + RTA_ALIGN(rta->rta_len);
    return rta;
}

static void end_nest(struct nlmsghdr *nh, struct rtattr *rta)
{
    rta->rta_len = (char *)nh + nh->nlmsg_len - (char *)rta;
}

/* Never adopt an existing interface merely because its name matches. */
static int vlan_matches(int index, uint32_t parent, uint16_t vid)
{
    union {
        struct nlmsghdr align;
        char buf[4096];
    } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (struct nlmsghdr *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);

    uint32_t lower = 0;
    struct rtattr *info = NULL;
    int alen = IFLA_PAYLOAD(nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, alen);
         a = RTA_NEXT(a, alen)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_LINK:
            if (RTA_PAYLOAD(a) == sizeof(lower))
                memcpy(&lower, RTA_DATA(a), sizeof(lower));
            break;
        case IFLA_LINKINFO:
            info = a;
            break;
        }
    }

    if (lower != parent || !info)
        return -EINVAL;

    bool is_vlan = false;
    struct rtattr *data = NULL;
    alen = RTA_PAYLOAD(info);
    for (struct rtattr *a = RTA_DATA(info); RTA_OK(a, alen);
         a = RTA_NEXT(a, alen)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_INFO_KIND:
            is_vlan = RTA_PAYLOAD(a) == sizeof("vlan") &&
                      !memcmp(RTA_DATA(a), "vlan", sizeof("vlan"));
            break;
        case IFLA_INFO_DATA:
            data = a;
            break;
        }
    }
    if (!is_vlan || !data)
        return -EINVAL;

    uint16_t actual_vid = 0;
    uint16_t protocol = htons(ETH_P_8021Q);
    alen = RTA_PAYLOAD(data);
    for (struct rtattr *a = RTA_DATA(data); RTA_OK(a, alen);
         a = RTA_NEXT(a, alen)) {
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_VLAN_ID &&
            RTA_PAYLOAD(a) == sizeof(actual_vid))
            memcpy(&actual_vid, RTA_DATA(a), sizeof(actual_vid));
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_VLAN_PROTOCOL &&
            RTA_PAYLOAD(a) == sizeof(protocol))
            memcpy(&protocol, RTA_DATA(a), sizeof(protocol));
    }

    return actual_vid == vid && protocol == htons(ETH_P_8021Q)
           ? 0 : -EINVAL;
}

int kernel_vlan_create(const char *name, const char *parent, uint16_t vid)
{
    if (!name[0] || strlen(name) >= IFNAMSIZ || vid < 1 || vid > 4094)
        return -EINVAL;

    int lower = kernel_link_get_ifindex(parent);
    if (lower <= 0)
        return -ENODEV;

    int existing = kernel_link_get_ifindex(name);
    if (existing > 0)
        return vlan_matches(existing, lower, vid);

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char attrs[128];
    } req = {0};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

    uint32_t parent_index = lower;
    put_attr(&req.nh, IFLA_LINK, &parent_index, sizeof(parent_index));
    put_attr(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);

    struct rtattr *info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_INFO_KIND, "vlan", sizeof("vlan"));
    struct rtattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_VLAN_ID, &vid, sizeof(vid));
    end_nest(&req.nh, data);
    end_nest(&req.nh, info);

    return kernel_rtnl_ack(&req.nh);
}
