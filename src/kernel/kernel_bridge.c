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

static int bridge_matches(const char *br, bool vlan_filtering,
                          bool explicit_pvid, uint16_t pvid);

static int bridge_create(const char *br, bool vlan_filtering,
                         bool explicit_pvid, uint16_t pvid)
{
    if (!br[0] || strlen(br) >= IFNAMSIZ)
        return -EINVAL;

    if (kernel_link_exists(br))
        return bridge_matches(br, vlan_filtering, explicit_pvid, pvid);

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

    if (vlan_filtering || explicit_pvid) {
        struct rtattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED,
                                      NULL, 0);
        uint8_t filtering = vlan_filtering;
        uint16_t default_pvid = explicit_pvid ? pvid : 0;

        /* No implicit VLAN 1 on aware bridges unless explicitly requested. */
        put_attr(&req.nh, IFLA_BR_VLAN_DEFAULT_PVID, &default_pvid,
                 sizeof(default_pvid));
        put_attr(&req.nh, IFLA_BR_VLAN_FILTERING, &filtering,
                 sizeof(filtering));
        end_nest(&req.nh, data);
    }
    end_nest(&req.nh, info);

    return kernel_rtnl_ack(&req.nh);
}

int kernel_bridge_create(const char *br, bool vlan_filtering)
{
    return bridge_create(br, vlan_filtering, false, 0);
}

int kernel_bridge_create_pvid(const char *br, bool vlan_filtering, uint16_t pvid)
{
    if (pvid > 4094)
        return -EINVAL;
    return bridge_create(br, vlan_filtering, true, pvid);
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


static int bridge_matches(const char *br, bool vlan_filtering,
                          bool explicit_pvid, uint16_t pvid)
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
        bool pvid_known = false;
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
                if (RTA_PAYLOAD(a) == sizeof(default_pvid)) {
                    memcpy(&default_pvid, RTA_DATA(a), sizeof(default_pvid));
                    pvid_known = true;
                }
                break;
            }
        }

        /* Do not silently change a live bridge's filtering policy. */
        if (filtering != vlan_filtering || (explicit_pvid && !pvid_known) ||
            ((explicit_pvid || filtering) && default_pvid != (explicit_pvid ? pvid : 0)))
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

/* Netlink widths are the kernel ABI; timers in configuration are seconds. */
#define PARAM(name, attr, type, max) { name, attr, type, max }
#define FLAG(name, attr) PARAM(name, attr, BR_PARAM_BOOL8, 1)
const struct bridge_param_spec bridge_param_specs[2][BR_PARAM_PORT_COUNT] = {
    [BR_PARAMS_BRIDGE] = {
        [BR_PARAM_PVID] = PARAM("vlan_default_pvid", IFLA_BR_VLAN_DEFAULT_PVID, BR_PARAM_U16, 4094),
        PARAM("stp_state", IFLA_BR_STP_STATE, BR_PARAM_BOOL32, 1),
        PARAM("priority", IFLA_BR_PRIORITY, BR_PARAM_U16, UINT16_MAX),
        PARAM("forward_delay", IFLA_BR_FORWARD_DELAY, BR_PARAM_SECONDS, UINT32_MAX),
        PARAM("hello_time", IFLA_BR_HELLO_TIME, BR_PARAM_SECONDS, UINT32_MAX),
        PARAM("max_age", IFLA_BR_MAX_AGE, BR_PARAM_SECONDS, UINT32_MAX),
        PARAM("ageing_time", IFLA_BR_AGEING_TIME, BR_PARAM_SECONDS, UINT32_MAX),
        FLAG("mcast_snooping", IFLA_BR_MCAST_SNOOPING),
        FLAG("mcast_querier", IFLA_BR_MCAST_QUERIER),
    },
    [BR_PARAMS_PORT] = {
        FLAG("learning", IFLA_BRPORT_LEARNING),
        FLAG("isolated", IFLA_BRPORT_ISOLATED),
        FLAG("hairpin", IFLA_BRPORT_MODE),
        FLAG("flood", IFLA_BRPORT_UNICAST_FLOOD),
        FLAG("mcast_flood", IFLA_BRPORT_MCAST_FLOOD),
        FLAG("bcast_flood", IFLA_BRPORT_BCAST_FLOOD),
        PARAM("priority", IFLA_BRPORT_PRIORITY, BR_PARAM_U16, UINT16_MAX),
        PARAM("cost", IFLA_BRPORT_COST, BR_PARAM_U32, UINT32_MAX),
        FLAG("guard", IFLA_BRPORT_GUARD),
        FLAG("root_block", IFLA_BRPORT_PROTECT),
    },
};
#undef FLAG
#undef PARAM

int kernel_bridge_params_set(const char *dev, enum bridge_param_kind kind,
                             const struct bridge_params *params)
{
    if (!params || (unsigned)kind > BR_PARAMS_PORT)
        return -EINVAL;
    unsigned count = kind == BR_PARAMS_BRIDGE ? BR_PARAM_BR_COUNT : BR_PARAM_PORT_COUNT;
    if (params->mask & ~((1u << count) - 1))
        return -EINVAL;
    /* PVID is a structural setting, handled at creation/reuse, never
     * implicitly rewritten on a live bridge. */
    unsigned mask = params->mask;
    if (kind == BR_PARAMS_BRIDGE)
        mask &= ~(1u << BR_PARAM_PVID);
    if (!mask)
        return 0;
    int index = kernel_link_get_ifindex(dev);
    if (index <= 0)
        return -ENOENT;
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char buf[128];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nh.nlmsg_type = kind == BR_PARAMS_BRIDGE ? RTM_NEWLINK : RTM_SETLINK;
    req.ifm.ifi_index = index;
    struct rtattr *info = NULL, *data;
    if (kind == BR_PARAMS_BRIDGE) {
        info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
        put_attr(&req.nh, IFLA_INFO_KIND, "bridge", sizeof("bridge"));
        data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    } else {
        req.ifm.ifi_family = AF_BRIDGE;
        data = put_attr(&req.nh, IFLA_PROTINFO | NLA_F_NESTED, NULL, 0);
    }
    for (unsigned i = 0; i < count; i++) {
        if (!(mask & (1u << i)))
            continue;
        const struct bridge_param_spec *s = &bridge_param_specs[kind][i];
        uint32_t value = params->value[i];
        if (value > s->max)
            return -EINVAL;
        if (s->type == BR_PARAM_SECONDS) {
            long hz = sysconf(_SC_CLK_TCK);
            if (hz <= 0 || (uint64_t)value * hz > UINT32_MAX)
                return -ERANGE;
            value *= (uint32_t)hz;
        }
        if (s->type == BR_PARAM_BOOL8) {
            uint8_t v = value;
            put_attr(&req.nh, s->attr, &v, sizeof(v));
        } else if (s->type == BR_PARAM_U16) {
            uint16_t v = value;
            put_attr(&req.nh, s->attr, &v, sizeof(v));
        } else {
            put_attr(&req.nh, s->attr, &value, sizeof(value));
        }
    }
    end_nest(&req.nh, data);
    if (info)
        end_nest(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}

/* Both full LINKINFO data and AF_BRIDGE PROTINFO use the same port
 * attributes. Decode exact widths, with no intent defaults or limits. */
int kernel_bridge_parse_data(const struct rtattr *data,
                             struct bridge_observation *obs)
{
    int len = RTA_PAYLOAD(data);
    unsigned count = obs->kind == BR_PARAMS_PORT ?
                     BR_PARAM_PORT_COUNT : BR_PARAM_BR_COUNT;
    for (struct rtattr *a = RTA_DATA(data); RTA_OK(a, len);
         a = RTA_NEXT(a, len)) {
        unsigned type = a->rta_type & NLA_TYPE_MASK;
        if ((obs->kind == BR_PARAMS_PORT && type == IFLA_BRPORT_STATE) ||
            (obs->kind == BR_PARAMS_BRIDGE && type == IFLA_BR_VLAN_FILTERING)) {
            uint8_t v;
            if (RTA_PAYLOAD(a) != sizeof(v))
                return -EINVAL;
            memcpy(&v, RTA_DATA(a), sizeof(v));
            if (obs->kind == BR_PARAMS_PORT) {
                obs->state_known = true;
                obs->state = v;
            } else {
                obs->vlan_filtering_known = true;
                obs->vlan_filtering = !!v;
            }
            continue;
        }
        for (unsigned i = 0; i < count; i++) {
            const struct bridge_param_spec *s = &bridge_param_specs[obs->kind][i];
            if (type != s->attr)
                continue;
            uint32_t v;
            if (s->type == BR_PARAM_BOOL8) {
                uint8_t x;
                if (RTA_PAYLOAD(a) != sizeof(x))
                    return -EINVAL;
                memcpy(&x, RTA_DATA(a), sizeof(x));
                v = !!x;
            } else if (s->type == BR_PARAM_U16) {
                uint16_t x;
                if (RTA_PAYLOAD(a) != sizeof(x))
                    return -EINVAL;
                memcpy(&x, RTA_DATA(a), sizeof(x));
                v = x;
            } else {
                if (RTA_PAYLOAD(a) != sizeof(v))
                    return -EINVAL;
                memcpy(&v, RTA_DATA(a), sizeof(v));
            }
            obs->params.value[i] = v;
            obs->params.mask |= 1u << i;
            break;
        }
    }
    return len ? -EINVAL : 0;
}

int kernel_bridge_parse_linkinfo(const struct rtattr *info,
                                 struct bridge_observation *obs)
{
    const struct rtattr *data = NULL, *slave_data = NULL;
    bool bridge = false, port = false;
    int len = RTA_PAYLOAD(info);
    for (struct rtattr *a = RTA_DATA(info); RTA_OK(a, len);
         a = RTA_NEXT(a, len)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_INFO_KIND:
        case IFLA_INFO_SLAVE_KIND: {
            bool match = RTA_PAYLOAD(a) == sizeof("bridge") &&
                         !memcmp(RTA_DATA(a), "bridge", sizeof("bridge"));
            if ((a->rta_type & NLA_TYPE_MASK) == IFLA_INFO_KIND)
                bridge = match;
            else
                port = match;
            break;
        }
        case IFLA_INFO_DATA:
            data = a;
            break;
        case IFLA_INFO_SLAVE_DATA:
            slave_data = a;
            break;
        }
    }
    if (len)
        return -EINVAL;
    if (!bridge && !port)
        return 0;
    obs->valid = true;
    obs->kind = bridge ? BR_PARAMS_BRIDGE : BR_PARAMS_PORT;
    data = bridge ? data : slave_data;
    return data ? kernel_bridge_parse_data(data, obs) : 0;
}
