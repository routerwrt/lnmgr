#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/rtnetlink.h>
#include <linux/genetlink.h>
#include <linux/batman_adv.h>

#include "kernel_batadv.h"
#include "kernel_link.h"
#include "kernel_virtual.h"
#include "signal/signal_genl.h"

/* Stable BATMAN-adv link creation ABI (private to the driver). */
#define LNMGR_IFLA_BATADV_ALGO_NAME 1

const char *batadv_algo_name(uint32_t value)
{
    return value == 0 ? "BATMAN_IV" : value == 1 ? "BATMAN_V" : NULL;
}

static const struct {
    uint16_t type;
    bool u32;
} options[BAT_OPTION_COUNT] = {
    [BAT_ROUTING_ALGO] = { BATADV_ATTR_ALGO_NAME, false },
    [BAT_ORIG_INTERVAL] = { BATADV_ATTR_ORIG_INTERVAL, true },
    [BAT_HOP_PENALTY] = { BATADV_ATTR_HOP_PENALTY, false },
    [BAT_AGGREGATION] = { BATADV_ATTR_AGGREGATED_OGMS_ENABLED, false },
    [BAT_FRAGMENTATION] = { BATADV_ATTR_FRAGMENTATION_ENABLED, false },
    [BAT_BONDING] = { BATADV_ATTR_BONDING_ENABLED, false },
    [BAT_BLA] = { BATADV_ATTR_BRIDGE_LOOP_AVOIDANCE_ENABLED, false },
    [BAT_DAT] = { BATADV_ATTR_DISTRIBUTED_ARP_TABLE_ENABLED, false },
    [BAT_MULTICAST_FORCEFLOOD] = { BATADV_ATTR_MULTICAST_FORCEFLOOD_ENABLED, false },
    [BAT_MULTICAST_FANOUT] = { BATADV_ATTR_MULTICAST_FANOUT, true },
    [BAT_AP_ISOLATION] = { BATADV_ATTR_AP_ISOLATION_ENABLED, false },
    [BAT_HARD_HOP_PENALTY] = { BATADV_ATTR_HOP_PENALTY, false },
    [BAT_ELP_INTERVAL] = { BATADV_ATTR_ELP_INTERVAL, true },
    [BAT_THROUGHPUT_OVERRIDE] = { BATADV_ATTR_THROUGHPUT_OVERRIDE, true },
};

/* rtattr and nlattr share the same header layout and alignment. All
 * requests have fixed-size, zeroed storage sufficient for all attributes. */
static struct nlattr *put_attr(struct nlmsghdr *nh, uint16_t type,
                               const void *value, size_t size)
{
    size_t off = NLMSG_ALIGN(nh->nlmsg_len);
    struct nlattr *a = (void *)((char *)nh + off);
    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + size;
    if (size)
        memcpy((char *)a + NLA_HDRLEN, value, size);
    nh->nlmsg_len = off + NLA_ALIGN(a->nla_len);
    return a;
}

static void end_nest(struct nlmsghdr *nh, struct nlattr *a)
{
    a->nla_len = (char *)nh + nh->nlmsg_len - (char *)a;
}

static int create_link(const char *name, const char *algo)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[128];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifi));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    put_attr(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct nlattr *info = put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_INFO_KIND, "batadv", sizeof("batadv"));
    if (algo) {
        struct nlattr *data = put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
        put_attr(&req.nh, LNMGR_IFLA_BATADV_ALGO_NAME, algo, strlen(algo) + 1);
        end_nest(&req.nh, data);
    }
    end_nest(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}

struct genl_request {
    struct nlmsghdr nh;
    struct genlmsghdr genl;
    char attrs[256];
};
union genl_reply {
    struct nlmsghdr nh;
    char buf[8192];
};
static void init_request(struct genl_request *req, uint16_t family, uint8_t cmd,
                         bool set)
{
    memset(req, 0, sizeof(*req));
    req->nh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    req->nh.nlmsg_type = family;
    req->nh.nlmsg_flags = NLM_F_REQUEST | (set ? NLM_F_ACK : 0);
    req->genl.cmd = cmd;
    req->genl.version = 1;
}

static int exchange(int fd, struct genl_request *req, union genl_reply *reply,
                    uint32_t *seq)
{
    req->nh.nlmsg_seq = ++*seq;
    ssize_t n;
    do {
        n = send(fd, req, req->nh.nlmsg_len, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return -errno;
    if (n != (ssize_t)req->nh.nlmsg_len)
        return -EIO;

    struct sockaddr_nl sender;
    socklen_t slen;
    do {
        slen = sizeof(sender);
        n = recvfrom(fd, reply->buf, sizeof(reply->buf), MSG_TRUNC,
                     (struct sockaddr *)&sender, &slen);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return -errno;
    if ((size_t)n > sizeof(reply->buf))
        return -EMSGSIZE;
    struct nlmsghdr *nh = &reply->nh;
    if (slen != sizeof(sender) || sender.nl_family != AF_NETLINK ||
        sender.nl_pid || !NLMSG_OK(nh, n) || nh->nlmsg_seq != *seq)
        return -EPROTO;
    if (nh->nlmsg_type == NLMSG_ERROR) {
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)))
            return -EPROTO;
        const struct nlmsgerr *err = NLMSG_DATA(nh);
        return err->error ? err->error :
               (req->nh.nlmsg_flags & NLM_F_ACK) ? 0 : -EPROTO;
    }
    if ((req->nh.nlmsg_flags & NLM_F_ACK) || nh->nlmsg_type != req->nh.nlmsg_type ||
        nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
        return -EPROTO;
    struct genlmsghdr *genl = NLMSG_DATA(nh);
    uint8_t cmd = req->nh.nlmsg_type == GENL_ID_CTRL ?
                  CTRL_CMD_NEWFAMILY : req->genl.cmd;
    return genl->cmd == cmd ? 0 : -EPROTO;
}

static struct nlattr *reply_attr(union genl_reply *reply, unsigned type)
{
    int len = reply->nh.nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    for (struct nlattr *a = (void *)(reply->buf + NLMSG_LENGTH(GENL_HDRLEN));
         nla_ok(a, len); a = nla_next(a, &len))
        if ((a->nla_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}

static bool read_value(union genl_reply *reply, unsigned type,
                       void *value, size_t size)
{
    struct nlattr *a = reply_attr(reply, type);
    return a && nla_read(a, value, size);
}

struct bat_socket {
    int fd;
    uint16_t family;
    uint32_t seq;
};

static int open_bat(struct bat_socket *s)
{
    s->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    s->seq = 0;
    if (s->fd < 0)
        return -errno;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    struct timeval timeout = { .tv_sec = 1 };
    int ret;
    if (bind(s->fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
        setsockopt(s->fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
        ret = -errno;
        goto fail;
    }
    struct genl_request req;
    union genl_reply reply;
    init_request(&req, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, false);
    put_attr(&req.nh, CTRL_ATTR_FAMILY_NAME, BATADV_NL_NAME, sizeof(BATADV_NL_NAME));
    ret = exchange(s->fd, &req, &reply, &s->seq);
    if (!ret && (!read_value(&reply, CTRL_ATTR_FAMILY_ID, &s->family,
                             sizeof(s->family)) || s->family < GENL_MIN_ID))
        ret = -EPROTO;
    if (!ret)
        return 0;
fail:
    close(s->fd);
    return ret;
}

bool kernel_batadv_linkinfo(const struct rtattr *info)
{
    int len = RTA_PAYLOAD(info);
    for (struct rtattr *a = RTA_DATA(info); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_INFO_KIND)
            return RTA_PAYLOAD(a) == sizeof("batadv") &&
                   !memcmp(RTA_DATA(a), "batadv", sizeof("batadv"));
    return false;
}

bool kernel_batadv_is_mesh(uint32_t index)
{
    union genl_reply reply;
    if (kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf)))
        return false;
    struct ifinfomsg *ifi = NLMSG_DATA(&reply.nh);
    int len = IFLA_PAYLOAD(&reply.nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_LINKINFO)
            return kernel_batadv_linkinfo(a);
    return false;
}

/* Complete GET, independent of configured intent. Missing optional attributes
 * are unknown, except ACTIVE, whose presence is the kernel's boolean flag. */
int kernel_batadv_get(uint32_t mesh, uint32_t hard,
                      struct batadv_observation *obs)
{
    struct bat_socket s;
    int ret = open_bat(&s);
    if (ret)
        return ret;
    struct genl_request req;
    union genl_reply reply;
    init_request(&req, s.family, hard ? BATADV_CMD_GET_HARDIF : BATADV_CMD_GET_MESH, false);
    put_attr(&req.nh, BATADV_ATTR_MESH_IFINDEX, &mesh, sizeof(mesh));
    if (hard)
        put_attr(&req.nh, BATADV_ATTR_HARD_IFINDEX, &hard, sizeof(hard));
    ret = exchange(s.fd, &req, &reply, &s.seq);
    close(s.fd);
    if (ret)
        return ret;
    struct batadv_observation result = {0};
    uint32_t index;
    if (!read_value(&reply, BATADV_ATTR_MESH_IFINDEX, &index, sizeof(index)) ||
        index != mesh ||
        (hard && (!read_value(&reply, BATADV_ATTR_HARD_IFINDEX, &index, sizeof(index)) ||
                  index != hard)))
        return -EPROTO;
    result.mesh_ifindex = mesh;
    result.hard_ifindex = hard;
    if (hard) {
        struct nlattr *a = reply_attr(&reply, BATADV_ATTR_ACTIVE);
        if (a && a->nla_len != NLA_HDRLEN)
            return -EPROTO;
        result.active = a != NULL;
    }
    int len = reply.nh.nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    for (struct nlattr *a = (void *)(reply.buf + NLMSG_LENGTH(GENL_HDRLEN));
         nla_ok(a, len); a = nla_next(a, &len)) {}
    if (len)
        return -EPROTO;
    for (unsigned i = hard ? BAT_HARD_HOP_PENALTY : 0;
         i < (hard ? BAT_OPTION_COUNT : BAT_HARD_HOP_PENALTY); i++) {
        struct nlattr *a = reply_attr(&reply, options[i].type);
        if (!a)
            continue;
        uint32_t value = 0;
        if (i == BAT_ROUTING_ALGO) {
            unsigned j;
            for (j = 0; j < 2; j++) {
                const char *name = batadv_algo_name(j);
                if (a->nla_len == NLA_HDRLEN + strlen(name) + 1 &&
                    !memcmp((char *)a + NLA_HDRLEN, name, strlen(name) + 1))
                    break;
            }
            if (j == 2)
                continue;
            value = j;
        } else if (options[i].u32) {
            if (!nla_read(a, &value, sizeof(value)))
                return -EPROTO;
        } else {
            uint8_t v;
            if (!nla_read(a, &v, sizeof(v)))
                return -EPROTO;
            value = v;
        }
        result.attrs.mask |= 1u << i;
        result.attrs.value[i] = value;
    }
    *obs = result;
    return 0;
}

/* Return only explicitly requested mismatches, never modify defaults. */
static int get_attrs(struct bat_socket *s, uint32_t mesh, uint32_t hard,
                     const struct batadv_attrs *attrs, uint32_t *diff,
                     int *algo)
{
    struct genl_request req;
    union genl_reply reply;
    init_request(&req, s->family, hard ? BATADV_CMD_GET_HARDIF : BATADV_CMD_GET_MESH, false);
    put_attr(&req.nh, BATADV_ATTR_MESH_IFINDEX, &mesh, sizeof(mesh));
    if (hard)
        put_attr(&req.nh, BATADV_ATTR_HARD_IFINDEX, &hard, sizeof(hard));
    int ret = exchange(s->fd, &req, &reply, &s->seq);
    if (ret)
        return ret;
    uint32_t index;
    if (!read_value(&reply, BATADV_ATTR_MESH_IFINDEX, &index, sizeof(index)) ||
        index != mesh ||
        (hard && (!read_value(&reply, BATADV_ATTR_HARD_IFINDEX, &index, sizeof(index)) ||
                  index != hard)))
        return -EPROTO;
    if (!hard) {
        struct nlattr *a = reply_attr(&reply, BATADV_ATTR_ALGO_NAME);
        *algo = -1;
        if (a)
            for (int i = 0; i < 2; i++) {
                const char *name = batadv_algo_name(i);
                if (a->nla_len == NLA_HDRLEN + strlen(name) + 1 &&
                    !memcmp((char *)a + NLA_HDRLEN, name, strlen(name) + 1))
                    *algo = i;
            }
        if (attrs && (attrs->mask & (1u << BAT_ROUTING_ALGO)) &&
            *algo != (int)attrs->value[BAT_ROUTING_ALGO])
            return -EINVAL; /* creation-time algorithm cannot be changed */
    }
    *diff = 0;
    for (unsigned i = hard ? BAT_HARD_HOP_PENALTY : BAT_ORIG_INTERVAL;
         attrs && i < (hard ? BAT_OPTION_COUNT : BAT_HARD_HOP_PENALTY); i++) {
        if (!(attrs->mask & (1u << i)))
            continue;
        uint32_t value = attrs->value[i], actual;
        if (i == BAT_THROUGHPUT_OVERRIDE)
            value /= 100;
        struct nlattr *a = reply_attr(&reply, options[i].type);
        if (!a)
            return -EOPNOTSUPP;
        if (options[i].u32) {
            if (!nla_read(a, &actual, sizeof(actual)))
                return -EPROTO;
        } else {
            uint8_t v;
            if (!nla_read(a, &v, sizeof(v)))
                return -EPROTO;
            actual = v;
        }
        if (value != actual)
            *diff |= 1u << i;
    }
    return 0;
}

static int configure(struct bat_socket *s, uint32_t mesh, uint32_t hard,
                     const struct batadv_attrs *attrs, int *algo)
{
    uint32_t diff;
    int ret = get_attrs(s, mesh, hard, attrs, &diff, algo);
    if (ret || !diff)
        return ret;
    struct genl_request req;
    union genl_reply reply;
    init_request(&req, s->family, hard ? BATADV_CMD_SET_HARDIF : BATADV_CMD_SET_MESH, true);
    put_attr(&req.nh, BATADV_ATTR_MESH_IFINDEX, &mesh, sizeof(mesh));
    if (hard)
        put_attr(&req.nh, BATADV_ATTR_HARD_IFINDEX, &hard, sizeof(hard));
    for (unsigned i = 0; i < BAT_OPTION_COUNT; i++) {
        if (!(diff & (1u << i)))
            continue;
        uint32_t value = attrs->value[i];
        if (i == BAT_THROUGHPUT_OVERRIDE)
            value /= 100;
        if (options[i].u32)
            put_attr(&req.nh, options[i].type, &value, sizeof(value));
        else {
            uint8_t v = value;
            put_attr(&req.nh, options[i].type, &v, sizeof(v));
        }
    }
    ret = exchange(s->fd, &req, &reply, &s->seq);
    if (ret)
        return ret;
    ret = get_attrs(s, mesh, hard, attrs, &diff, algo);
    return ret ? ret : diff ? -EOPNOTSUPP : 0;
}

int kernel_batadv_create(const char *name, const struct batadv_attrs *attrs)
{
    if (!kernel_virtual_name_valid(name))
        return -EINVAL;
    int mesh = kernel_link_get_ifindex(name);
    if (mesh == -ENODEV || mesh == -ENXIO) {
        const char *algo = attrs && (attrs->mask & (1u << BAT_ROUTING_ALGO)) ?
                           batadv_algo_name(attrs->value[BAT_ROUTING_ALGO]) : NULL;
        int ret = create_link(name, algo);
        if (ret)
            return ret;
        mesh = kernel_link_get_ifindex(name);
    }
    if (mesh <= 0)
        return mesh ? mesh : -ENODEV;
    struct bat_socket s;
    int ret = open_bat(&s), algo;
    if (ret)
        return ret;
    /* GET_MESH also rejects an existing non-batadv device of the same name. */
    ret = configure(&s, mesh, 0, attrs, &algo);
    close(s.fd);
    return ret;
}

static int attach(uint32_t mesh, uint32_t hard)
{
    union genl_reply reply;
    int ret = kernel_rtnl_getlink(hard, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct ifinfomsg *ifi = NLMSG_DATA(&reply.nh);
    int len = IFLA_PAYLOAD(&reply.nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if ((a->rta_type & NLA_TYPE_MASK) != IFLA_MASTER)
            continue;
        uint32_t current;
        if (RTA_PAYLOAD(a) != sizeof(current))
            return -EPROTO;
        memcpy(&current, RTA_DATA(a), sizeof(current));
        if (current == mesh)
            return 0;
        if (current)
            return -EBUSY;
    }
    if (len)
        return -EPROTO;
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[16];
    } req = {0};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifi));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifi.ifi_index = hard;
    put_attr(&req.nh, IFLA_MASTER, &mesh, sizeof(mesh));
    return kernel_rtnl_ack(&req.nh);
}

int kernel_batadv_attach(const char *mesh_name, const char *hard_name,
                         const struct batadv_attrs *attrs)
{
    int mesh = kernel_link_get_ifindex(mesh_name);
    int hard = kernel_link_get_ifindex(hard_name);
    if (mesh <= 0 || hard <= 0)
        return -ENODEV;
    struct bat_socket s;
    int ret = open_bat(&s), algo;
    if (ret)
        return ret;
    uint32_t diff;
    ret = get_attrs(&s, mesh, 0, NULL, &diff, &algo);
    if (!ret && attrs &&
        (attrs->mask & ((1u << BAT_ELP_INTERVAL) | (1u << BAT_THROUGHPUT_OVERRIDE))) &&
        algo != 1)
        ret = -EOPNOTSUPP;
    if (!ret)
        ret = attach(mesh, hard);
    if (!ret && attrs && attrs->mask)
        ret = configure(&s, mesh, hard, attrs, &algo);
    close(s.fd);
    return ret;
}
