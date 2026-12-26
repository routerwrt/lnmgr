#pragma once

/* Full link observations, including zero-valued IPVLAN enums and flags. */
#include "bond_message.h"

static inline void macipvlan_test_message(struct nlmsghdr *nh, const char *name,
                                           unsigned int index, uint32_t lower,
                                           const char *kind, uint32_t mode,
                                           uint16_t flags, unsigned int fields,
                                           bool remote)
{
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    memset(ifi, 0, sizeof(*ifi));
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    if (lower)
        bond_test_attr(nh, IFLA_LINK, &lower, sizeof(lower));
    if (remote) {
        int32_t netnsid = 0;
        bond_test_attr(nh, IFLA_LINK_NETNSID, &netnsid, sizeof(netnsid));
    }
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    bool ipvlan = strcmp(kind, "macvlan") != 0;
    if (fields & 1) {
        if (ipvlan) {
            uint16_t short_mode = mode;
            bond_test_attr(nh, IFLA_IPVLAN_MODE, &short_mode, sizeof(short_mode));
        } else {
            bond_test_attr(nh, IFLA_MACVLAN_MODE, &mode, sizeof(mode));
        }
    }
    if (fields & 2)
        bond_test_attr(nh, ipvlan ? IFLA_IPVLAN_FLAGS : IFLA_MACVLAN_FLAGS,
                       &flags, sizeof(flags));
    bond_test_end(nh, data);
    bond_test_end(nh, info);
}
