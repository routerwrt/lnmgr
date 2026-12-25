#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_bridge.h>   /* struct bridge_vlan_info + flags */
#include <linux/if.h>
#include <linux/if_link.h>     /* IFLA_* */
#include <unistd.h>

#include "kernel_bridge.h"
#include "kernel_link.h"

/* ------------------------------------------------------------ */
/* bridge lifecycle */

/* Requests use fixed, zeroed storage and an IFNAMSIZ-bounded name and an IFNAMSIZ-bounded name. */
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

static int bridge_matches(const char *br, bool vlan_filtering);

int kernel_bridge_create(const char *br, bool vlan_filtering)
{
    if (!br[0] || strlen(br) >= IFNAMSIZ)
        return -EINVAL;

    if (kernel_link_exists(br))
        return bridge_matches(br, vlan_filtering);

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char buf[256];
    } req = {0};

    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type  = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

    put_attr(&req.nh, IFLA_IFNAME, br, strlen(br) + 1);
    struct rtattr *info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED,
                                  NULL, 0);
    put_attr(&req.nh, IFLA_INFO_KIND, "bridge", sizeof("bridge"));

    if (vlan_filtering) {
        struct rtattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED,
                                      NULL, 0);
        uint8_t filtering = 1;
        uint16_t default_pvid = 0;

        /* Never create implicit VLAN 1 memberships on an aware bridge. */
        put_attr(&req.nh, IFLA_BR_VLAN_DEFAULT_PVID, &default_pvid,
                 sizeof(default_pvid));
        put_attr(&req.nh, IFLA_BR_VLAN_FILTERING, &filtering,
                 sizeof(filtering));
        end_nest(&req.nh, data);
    }
    end_nest(&req.nh, info);

    return kernel_rtnl_ack(&req.nh);
}

int kernel_bridge_delete(const char *br)
{
    int ifindex = kernel_link_get_ifindex(br);
    if (ifindex <= 0)
        return 0;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
    } req = {0};

    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type  = RTM_DELLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifm.ifi_index  = ifindex;

    return kernel_rtnl_ack(&req.nh);
}

/* ------------------------------------------------------------ */
/* admin */

int kernel_bridge_set_up(const char *br)
{
    return kernel_link_set_updown(br, true);
}

/* ------------------------------------------------------------ */
/* vlan filtering */


static int bridge_matches(const char *br, bool vlan_filtering)
{
    int br_ifindex = kernel_link_get_ifindex(br);
    if (br_ifindex < 0)
        return -ENOENT;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
    } req = {0};

    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    req.nh.nlmsg_type  = RTM_GETLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST;
    req.ifm.ifi_family = AF_UNSPEC;
    req.ifm.ifi_index  = br_ifindex;

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;

    if (sendto(fd, &req, req.nh.nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int ret = -errno;
        close(fd);
        return ret;
    }

    char buf[4096];
    ssize_t len = recv(fd, buf, sizeof(buf), 0);
    int ret = len < 0 ? -errno : 0;
    close(fd);

    if (ret)
        return ret;

    struct nlmsghdr *nh = (struct nlmsghdr *)buf;
    if (!NLMSG_OK(nh, len))
        return -EPROTO;
    if (nh->nlmsg_type == NLMSG_ERROR &&
        nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
        const struct nlmsgerr *err = NLMSG_DATA(nh);
        return err->error < 0 ? err->error : -EPROTO;
    }
    if (nh->nlmsg_type != RTM_NEWLINK ||
        nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return -EPROTO;

    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    int attrlen = IFLA_PAYLOAD(nh);

    for (struct rtattr *rta = IFLA_RTA(ifi);
         RTA_OK(rta, attrlen);
         rta = RTA_NEXT(rta, attrlen)) {
        if ((rta->rta_type & NLA_TYPE_MASK) != IFLA_LINKINFO)
            continue;

        int alen = RTA_PAYLOAD(rta);
        bool is_bridge = false;
        struct rtattr *data = NULL;
        for (struct rtattr *a = RTA_DATA(rta);
             RTA_OK(a, alen);
             a = RTA_NEXT(a, alen)) {
            switch (a->rta_type & NLA_TYPE_MASK) {
            case IFLA_INFO_KIND:
                is_bridge = RTA_PAYLOAD(a) == sizeof("bridge") &&
                            !memcmp(RTA_DATA(a), "bridge", sizeof("bridge"));
                break;
            case IFLA_INFO_DATA:
                data = a;
                break;
            }
        }

        if (!is_bridge || !data)
            return -EINVAL;

        bool filtering = false;
        uint16_t default_pvid = 1;
        int dlen = RTA_PAYLOAD(data);
        for (struct rtattr *a = RTA_DATA(data);
             RTA_OK(a, dlen);
             a = RTA_NEXT(a, dlen)) {
            switch (a->rta_type & NLA_TYPE_MASK) {
            case IFLA_BR_VLAN_FILTERING:
                if (RTA_PAYLOAD(a) == sizeof(uint8_t))
                    filtering = !!*(uint8_t *)RTA_DATA(a);
                break;
            case IFLA_BR_VLAN_DEFAULT_PVID:
                if (RTA_PAYLOAD(a) == sizeof(default_pvid))
                    memcpy(&default_pvid, RTA_DATA(a), sizeof(default_pvid));
                break;
            }
        }

        /* Do not silently change a live bridge's filtering policy. */
        if (filtering != vlan_filtering || (filtering && default_pvid != 0))
            return -EOPNOTSUPP;
        return 0;
    }

    return -EINVAL;
}

/* ------------------------------------------------------------ */
/* ports */

static int rtnl_set_master(int ifindex, int master)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char buf[64];
    } req = {0};

    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type  = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    req.ifm.ifi_index = ifindex;

    struct rtattr *rta = (struct rtattr *)req.buf;
    rta->rta_type = IFLA_MASTER;
    rta->rta_len  = RTA_LENGTH(sizeof(uint32_t));
    *(uint32_t *)RTA_DATA(rta) = master;

    req.nh.nlmsg_len += rta->rta_len;

    return kernel_rtnl_ack(&req.nh);
}

int kernel_bridge_add_port(const char *bridge, const char *port)
{
    int br_ifindex   = kernel_link_get_ifindex(bridge);
    int port_ifindex = kernel_link_get_ifindex(port);

    if (br_ifindex <= 0 || port_ifindex <= 0)
        return -ENOENT;

    return rtnl_set_master(port_ifindex, br_ifindex);
}

int kernel_bridge_del_port(const char *bridge, const char *port)
{
    (void)bridge; /* not needed */

    int port_ifindex = kernel_link_get_ifindex(port);
    if (port_ifindex <= 0)
        return -ENOENT;

    return rtnl_set_master(port_ifindex, 0);
}

/* AF_BRIDGE membership is distinct from an 802.1Q VLAN netdevice. */
static int rtnl_bridge_vlan_modify(const char *dev, uint16_t vid,
                                  bool untagged, bool pvid, bool self,
                                  bool add)
{
    int ifindex = kernel_link_get_ifindex(dev);
    if (ifindex <= 0)
        return -ENOENT;
    if (vid < 1 || vid > 4094)
        return -EINVAL;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char buf[64];
    } req = {0};

    req.nh.nlmsg_len   = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type  = add ? RTM_SETLINK : RTM_DELLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifm.ifi_family = AF_BRIDGE;
    req.ifm.ifi_index  = ifindex;

    uint16_t flags = self ? BRIDGE_FLAGS_SELF : BRIDGE_FLAGS_MASTER;
    struct bridge_vlan_info vinfo = { .vid = vid };
    if (add) {
        if (untagged)
            vinfo.flags |= BRIDGE_VLAN_INFO_UNTAGGED;
        if (pvid)
            vinfo.flags |= BRIDGE_VLAN_INFO_PVID;
    }

    struct rtattr *af = put_attr(&req.nh, IFLA_AF_SPEC | NLA_F_NESTED,
                                NULL, 0);
    put_attr(&req.nh, IFLA_BRIDGE_FLAGS, &flags, sizeof(flags));
    put_attr(&req.nh, IFLA_BRIDGE_VLAN_INFO, &vinfo, sizeof(vinfo));
    end_nest(&req.nh, af);

    return kernel_rtnl_ack(&req.nh);
}

int kernel_bridge_vlan_add(const char *dev, uint16_t vid,
                           bool untagged, bool pvid, bool self)
{
    return rtnl_bridge_vlan_modify(dev, vid, untagged, pvid, self, true);
}

int kernel_bridge_vlan_del(const char *dev, uint16_t vid, bool self)
{
    return rtnl_bridge_vlan_modify(dev, vid, false, false, self, false);
}
