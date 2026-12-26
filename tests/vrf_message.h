#pragma once

#include "bond_message.h"

static inline void vrf_test_message(struct nlmsghdr *nh, const char *name,
                                     unsigned int index, uint32_t master,
                                     const char *kind, const char *slave_kind,
                                     uint32_t table)
{
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    memset(ifi, 0, sizeof(*ifi));
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    if (master)
        bond_test_attr(nh, IFLA_MASTER, &master, sizeof(master));
    if (!kind && !slave_kind)
        return;
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    if (kind)
        bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    if (table) {
        struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
        bond_test_attr(nh, IFLA_VRF_TABLE, &table, sizeof(table));
        bond_test_end(nh, data);
    }
    if (slave_kind)
        bond_test_attr(nh, IFLA_INFO_SLAVE_KIND, slave_kind, strlen(slave_kind) + 1);
    bond_test_end(nh, info);
}
