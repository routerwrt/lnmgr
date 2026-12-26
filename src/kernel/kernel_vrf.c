#include <errno.h>
#include <string.h>
#include <linux/rtnetlink.h>

#include "kernel_link.h"
#include "kernel_virtual.h"
#include "kernel_vrf.h"

bool kernel_vrf_table_valid(uint32_t table)
{
    return table && table != RT_TABLE_DEFAULT &&
           table != RT_TABLE_MAIN && table != RT_TABLE_LOCAL;
}

/* Fixed-size messages: names are validated and bounded by IFNAMSIZ. */
static struct rtattr *put_attr(struct nlmsghdr *nh, uint16_t type,
                               const void *value, size_t size)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    if (size)
        memcpy(RTA_DATA(a), value, size);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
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

static int vrf_matches(int index, uint32_t table)
{
    union { struct nlmsghdr align; char buf[8192]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *info = find_attr(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    if (!info)
        return -EINVAL;
    struct rtattr *kind = find_attr(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_KIND);
    if (!kind || RTA_PAYLOAD(kind) != sizeof("vrf") ||
        memcmp(RTA_DATA(kind), "vrf", sizeof("vrf")))
        return -EINVAL;
    struct rtattr *data = find_attr(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_DATA);
    struct rtattr *attr = data ?
        find_attr(RTA_DATA(data), RTA_PAYLOAD(data), IFLA_VRF_TABLE) : NULL;
    if (!attr)
        return -EOPNOTSUPP;
    uint32_t current;
    if (RTA_PAYLOAD(attr) != sizeof(current))
        return -EPROTO;
    memcpy(&current, RTA_DATA(attr), sizeof(current));
    return current == table ? 0 : -EOPNOTSUPP;
}

int kernel_vrf_create(const char *name, uint32_t table)
{
    if (!kernel_virtual_name_valid(name) || !kernel_vrf_table_valid(table))
        return -EINVAL;
    int index = kernel_link_get_ifindex(name);
    if (index > 0)
        return vrf_matches(index, table);
    if (index != -ENODEV && index != -ENXIO)
        return index;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char attrs[96];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

    put_attr(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_INFO_KIND, "vrf", sizeof("vrf"));
    struct rtattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_VRF_TABLE, &table, sizeof(table));
    end_nest(&req.nh, data);
    end_nest(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}

int kernel_vrf_add_port(const char *vrf, uint32_t table, const char *port)
{
    int master = kernel_link_get_ifindex(vrf);
    int index = kernel_link_get_ifindex(port);
    if (master <= 0 || index <= 0)
        return -ENODEV;
    if (master == index || !kernel_vrf_table_valid(table))
        return -EINVAL;

    int ret = vrf_matches(master, table);
    if (ret)
        return ret;
    union { struct nlmsghdr align; char buf[8192]; } reply;
    ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *a = find_attr(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_MASTER);
    if (a) {
        uint32_t current;
        if (RTA_PAYLOAD(a) != sizeof(current))
            return -EPROTO;
        memcpy(&current, RTA_DATA(a), sizeof(current));
        if (current == (uint32_t)master)
            return 0;
        if (current)
            return -EBUSY;
    }

    /* Do not detach foreign masters or force a link down. The kernel owns
     * the FIB migration and any link transitions needed for enslavement. */
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char attrs[16];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifm.ifi_index = index;
    uint32_t m = (uint32_t)master;
    put_attr(&req.nh, IFLA_MASTER, &m, sizeof(m));
    return kernel_rtnl_ack(&req.nh);
}
