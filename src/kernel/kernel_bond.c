#include <errno.h>
#include <string.h>

#include <net/if.h>
#include <linux/rtnetlink.h>

#include "kernel_bond.h"
#include "kernel_link.h"
#include "kernel_virtual.h"

static const uint16_t attr_types[BOND_OPTION_COUNT] = {
    [BOND_MODE] = IFLA_BOND_MODE,
    [BOND_MIIMON] = IFLA_BOND_MIIMON,
    [BOND_XMIT_HASH_POLICY] = IFLA_BOND_XMIT_HASH_POLICY,
    [BOND_LACP_RATE] = IFLA_BOND_AD_LACP_RATE,
    [BOND_MIN_LINKS] = IFLA_BOND_MIN_LINKS,
};

static bool is_u32(unsigned int opt)
{
    return opt == BOND_MIIMON || opt == BOND_MIN_LINKS;
}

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

static struct rtattr *find_attr(struct rtattr *a, int len, uint16_t type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}

static int bond_matches(int index, const struct bond_attrs *attrs)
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
    if (!kind || RTA_PAYLOAD(kind) != sizeof("bond") ||
        memcmp(RTA_DATA(kind), "bond", sizeof("bond")))
        return -EINVAL;
    if (!attrs || !attrs->mask)
        return 0;
    struct rtattr *data = find_attr(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_DATA);
    if (!data)
        return -EOPNOTSUPP;
    for (unsigned int opt = 0; opt < BOND_OPTION_COUNT; opt++) {
        if (!(attrs->mask & (1u << opt)))
            continue;
        struct rtattr *a = find_attr(RTA_DATA(data), RTA_PAYLOAD(data), attr_types[opt]);
        uint32_t value;
        if (!a)
            return -EOPNOTSUPP;
        if (is_u32(opt)) {
            if (RTA_PAYLOAD(a) != sizeof(value))
                return -EPROTO;
            memcpy(&value, RTA_DATA(a), sizeof(value));
        } else {
            if (RTA_PAYLOAD(a) != sizeof(uint8_t))
                return -EPROTO;
            value = *(uint8_t *)RTA_DATA(a);
        }
        if (value != attrs->value[opt])
            return -EOPNOTSUPP;
    }
    return 0;
}

int kernel_bond_create(const char *name, const struct bond_attrs *attrs)
{
    if (!kernel_virtual_name_valid(name))
        return -EINVAL;
    int index = kernel_link_get_ifindex(name);
    if (index > 0)
        return bond_matches(index, attrs);
    if (index != -ENODEV && index != -ENXIO)
        return index;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char buf[256];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

    put_attr(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_INFO_KIND, "bond", sizeof("bond"));
    if (attrs && attrs->mask) {
        struct rtattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
        /* Mode first, before mode-specific options. */
        for (unsigned int opt = 0; opt < BOND_OPTION_COUNT; opt++) {
            if (!(attrs->mask & (1u << opt)))
                continue;
            uint32_t value = attrs->value[opt];
            if (is_u32(opt)) {
                put_attr(&req.nh, attr_types[opt], &value, sizeof(value));
            } else {
                uint8_t byte = (uint8_t)value;
                put_attr(&req.nh, attr_types[opt], &byte, sizeof(byte));
            }
        }
        end_nest(&req.nh, data);
    }
    end_nest(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}

int kernel_bond_add_port(const char *bond, const char *port)
{
    int master = kernel_link_get_ifindex(bond);
    int index = kernel_link_get_ifindex(port);
    if (master <= 0 || index <= 0)
        return -ENODEV;

    union { struct nlmsghdr align; char buf[8192]; } reply;
    int ret = bond_matches(master, NULL);
    if (ret)
        return ret;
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
            return -EBUSY; /* do not implicitly detach a foreign master */
    }

    /* No forced-down or nomaster transition. Let the kernel accept or
     * reject attachment of the existing interface. */
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char buf[16];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifm.ifi_index = index;
    uint32_t m = (uint32_t)master;
    put_attr(&req.nh, IFLA_MASTER, &m, sizeof(m));
    return kernel_rtnl_ack(&req.nh);
}

static int parse_ad_info(const struct rtattr *data, struct bond_observation *obs)
{
    static const uint16_t types[BOND_AD_FIELD_COUNT] = {
        IFLA_BOND_AD_INFO_AGGREGATOR, IFLA_BOND_AD_INFO_NUM_PORTS,
        IFLA_BOND_AD_INFO_ACTOR_KEY, IFLA_BOND_AD_INFO_PARTNER_KEY,
        IFLA_BOND_AD_INFO_PARTNER_MAC,
    };
    int len = RTA_PAYLOAD(data);
    for (struct rtattr *a = RTA_DATA(data); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        for (unsigned int i = 0; i < BOND_AD_FIELD_COUNT; i++) {
            if ((a->rta_type & NLA_TYPE_MASK) != types[i])
                continue;
            bool mac = i == BOND_AD_PARTNER_MAC;
            size_t size = mac ? sizeof(obs->ad_partner_mac) :
                                sizeof(obs->ad_value[0]);
            if (RTA_PAYLOAD(a) != size)
                return -EPROTO;
            memcpy(mac ? (void *)obs->ad_partner_mac : (void *)&obs->ad_value[i],
                   RTA_DATA(a), size);
            obs->ad_mask |= 1u << i;
            break;
        }
    }
    return len ? -EPROTO : 0;
}

int kernel_bond_parse_linkinfo(const struct rtattr *info,
                              struct bond_observation *obs)
{
    memset(obs, 0, sizeof(*obs));
    int len = RTA_PAYLOAD(info);
    const struct rtattr *data = NULL;
    for (struct rtattr *a = RTA_DATA(info); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_INFO_KIND:
            obs->is_bond = RTA_PAYLOAD(a) == sizeof("bond") &&
                           !memcmp(RTA_DATA(a), "bond", sizeof("bond"));
            break;
        case IFLA_INFO_DATA:
            data = a;
            break;
        }
    }
    if (len)
        return -EPROTO;
    if (!obs->is_bond || !data)
        return 0;
    len = RTA_PAYLOAD(data);
    for (struct rtattr *a = RTA_DATA(data); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        unsigned int type = a->rta_type & NLA_TYPE_MASK;
        if (type == IFLA_BOND_ACTIVE_SLAVE) {
            if (RTA_PAYLOAD(a) != sizeof(obs->active_slave_ifindex))
                return -EPROTO;
            memcpy(&obs->active_slave_ifindex, RTA_DATA(a),
                   sizeof(obs->active_slave_ifindex));
            obs->active_slave_known = true;
        } else if (type == IFLA_BOND_AD_INFO) {
            int ret = parse_ad_info(a, obs);
            if (ret)
                return ret;
        } else {
            for (unsigned int opt = 0; opt < BOND_OPTION_COUNT; opt++) {
                if (type != attr_types[opt])
                    continue;
                if (is_u32(opt)) {
                    if (RTA_PAYLOAD(a) != sizeof(uint32_t))
                        return -EPROTO;
                    memcpy(&obs->attrs.value[opt], RTA_DATA(a), sizeof(uint32_t));
                } else {
                    if (RTA_PAYLOAD(a) != sizeof(uint8_t))
                        return -EPROTO;
                    obs->attrs.value[opt] = *(uint8_t *)RTA_DATA(a);
                }
                obs->attrs.mask |= 1u << opt;
                break;
            }
        }
    }
    return len ? -EPROTO : 0;
}

int kernel_bond_get_observation(int index, struct bond_observation *obs)
{
    union { struct nlmsghdr align; char buf[8192]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    memset(obs, 0, sizeof(*obs));
    struct nlmsghdr *nh = (void *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *info = find_attr(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    return info ? kernel_bond_parse_linkinfo(info, obs) : 0;
}

void kernel_bond_resolve_active(struct bond_observation *obs)
{
    _Static_assert(sizeof(obs->active_slave) == IF_NAMESIZE, "interface name size");
    memset(obs->active_slave, 0, sizeof(obs->active_slave));
    if (obs->active_slave_known && obs->active_slave_ifindex &&
        !if_indextoname(obs->active_slave_ifindex, obs->active_slave))
        obs->active_slave[0] = '\0';
}
