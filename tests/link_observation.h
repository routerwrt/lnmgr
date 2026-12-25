#ifndef TEST_LINK_OBSERVATION_H
#define TEST_LINK_OBSERVATION_H

#include <assert.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

#include "signal/signal_netlink.h"

/* A real RTNL link message, with IFLA_MASTER omitted when unenslaved. */
static bool observe_link(struct graph *g, const char *name,
                         unsigned int index, unsigned int master,
                         unsigned int flags, unsigned char family,
                         unsigned short type)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[64];
    } msg = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = type,
        },
        .ifi = {
            .ifi_index = (int)index,
            .ifi_family = family,
            .ifi_flags = flags,
        },
    };

    size_t len = strlen(name) + 1;
    struct rtattr *a = (void *)msg.attrs;
    assert(RTA_ALIGN(RTA_LENGTH(len)) + RTA_LENGTH(sizeof(master))
           <= sizeof(msg.attrs));
    a->rta_type = IFLA_IFNAME;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), name, len);
    msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    if (master) {
        a = (void *)((char *)a + RTA_ALIGN(a->rta_len));
        a->rta_type = IFLA_MASTER;
        a->rta_len = RTA_LENGTH(sizeof(master));
        memcpy(RTA_DATA(a), &master, sizeof(master));
        msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    }

    return signal_netlink_apply(g, &msg.nh);
}

#endif
