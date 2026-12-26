#pragma once

/* Synthetic kernel link messages shared by protocol and RTNL batch tests. */
#include <assert.h>
#include <string.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>

static inline struct rtattr *bond_test_attr(struct nlmsghdr *nh, uint16_t type,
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
static inline void bond_test_end(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}
static inline void bond_test_message(struct nlmsghdr *nh, const char *name,
                                     unsigned int index, uint8_t mode,
                                     uint32_t active, uint16_t ports)
{
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    memset(ifi, 0, sizeof(*ifi));
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_INFO_KIND, "bond", sizeof("bond"));
    struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    uint8_t hash = 2, rate = 1;
    uint32_t miimon = 100, min_links = 1;
    bond_test_attr(nh, IFLA_BOND_MODE, &mode, 1);
    bond_test_attr(nh, IFLA_BOND_MIIMON, &miimon, 4);
    bond_test_attr(nh, IFLA_BOND_XMIT_HASH_POLICY, &hash, 1);
    bond_test_attr(nh, IFLA_BOND_AD_LACP_RATE, &rate, 1);
    bond_test_attr(nh, IFLA_BOND_MIN_LINKS, &min_links, 4);
    bond_test_attr(nh, IFLA_BOND_ACTIVE_SLAVE, &active, 4);
    if (mode == 4 && ports) {
        struct rtattr *ad = bond_test_attr(nh, IFLA_BOND_AD_INFO | NLA_F_NESTED, NULL, 0);
        uint16_t aggregator = 2, key = 15;
        uint8_t mac[6] = {2, 0, 0, 0, 0, 99};
        bond_test_attr(nh, IFLA_BOND_AD_INFO_AGGREGATOR, &aggregator, 2);
        bond_test_attr(nh, IFLA_BOND_AD_INFO_NUM_PORTS, &ports, 2);
        bond_test_attr(nh, IFLA_BOND_AD_INFO_ACTOR_KEY, &key, 2);
        bond_test_attr(nh, IFLA_BOND_AD_INFO_PARTNER_KEY, &key, 2);
        bond_test_attr(nh, IFLA_BOND_AD_INFO_PARTNER_MAC, mac, sizeof(mac));
        bond_test_end(nh, ad);
    }
    bond_test_end(nh, data);
    bond_test_end(nh, info);
}

char *__wrap_if_indextoname(unsigned int index, char *name);
char *__wrap_if_indextoname(unsigned int index, char *name)
{
    if (index == 1001)
        return strcpy(name, "member1");
    if (index == 1002)
        return strcpy(name, "member2");
    return NULL;
}
