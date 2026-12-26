#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/if.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "kernel_link.h"
#include <linux/veth.h>

#include "kernel_virtual.h"
#include "protocol.h"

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
static int virtual_matches(int index, const char *kind, int peer)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = RTM_GETLINK,
            .nlmsg_flags = NLM_F_REQUEST,
        },
        .ifm = { .ifi_index = index },
    };

    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;

    if (sendto(fd, &req, req.nh.nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int ret = -errno;
        close(fd);
        return ret;
    }

    union {
        struct nlmsghdr align;
        char buf[4096];
    } reply;

    ssize_t len;
    do {
        len = recv(fd, reply.buf, sizeof(reply.buf), 0);
    } while (len < 0 && errno == EINTR);

    int ret = len < 0 ? -errno : 0;
    close(fd);
    if (ret)
        return ret;

    struct nlmsghdr *nh = (struct nlmsghdr *)reply.buf;
    if (!NLMSG_OK(nh, len) || nh->nlmsg_seq != req.nh.nlmsg_seq)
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
    if (ifi->ifi_index != index)
        return -EPROTO;


    uint32_t lower = 0;
    bool remote = false;
    bool matches = false;
    int alen = IFLA_PAYLOAD(nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, alen);
         a = RTA_NEXT(a, alen)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_LINK:
            if (RTA_PAYLOAD(a) == sizeof(lower))
                memcpy(&lower, RTA_DATA(a), sizeof(lower));
            break;
        case IFLA_LINK_NETNSID:
            remote = true;
            break;
        case IFLA_LINKINFO: {
            int ilen = RTA_PAYLOAD(a);
            for (struct rtattr *i = RTA_DATA(a); RTA_OK(i, ilen);
                 i = RTA_NEXT(i, ilen)) {
                if ((i->rta_type & NLA_TYPE_MASK) == IFLA_INFO_KIND)
                    matches = RTA_PAYLOAD(i) == strlen(kind) + 1 &&
                              !memcmp(RTA_DATA(i), kind, strlen(kind) + 1);
            }
            break;
        }
        }
    }
    if (!matches || (peer && (remote || lower != (uint32_t)peer)))
        return -EINVAL;
    return 0;
}

bool kernel_virtual_name_valid(const char *name)
{
    return name && lnmgr_valid_name(name) && strlen(name) < IFNAMSIZ &&
           strcmp(name, ".") && strcmp(name, "..") &&
           !strpbrk(name, "/:%");
}

static int virtual_create(const char *name, const char *kind, const char *peer)
{
    if (!kernel_virtual_name_valid(name) ||
        (peer && (!kernel_virtual_name_valid(peer) || !strcmp(name, peer))))
        return -EINVAL;

    int existing = kernel_link_get_ifindex(name);
    int other = peer ? kernel_link_get_ifindex(peer) : 0;
    if (existing < 0 && existing != -ENODEV && existing != -ENXIO)
        return existing;
    if (other < 0 && other != -ENODEV && other != -ENXIO)
        return other;

    if (existing > 0) {
        if (peer && other <= 0)
            return -EINVAL;
        int ret = virtual_matches(existing, kind, other);
        if (ret || !peer)
            return ret;
        return virtual_matches(other, kind, existing);
    }
    if (other > 0)
        return -EEXIST;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char attrs[128];
    } req = {0};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

    put_attr(&req.nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info =
        put_attr(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put_attr(&req.nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    if (peer) {
        struct ifinfomsg peer_ifm = {0};
        struct rtattr *data =
            put_attr(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
        /* VETH_INFO_PEER begins with an ifinfomsg, then link attributes. */
        struct rtattr *p =
            put_attr(&req.nh, VETH_INFO_PEER | NLA_F_NESTED,
                     &peer_ifm, sizeof(peer_ifm));
        put_attr(&req.nh, IFLA_IFNAME, peer, strlen(peer) + 1);
        end_nest(&req.nh, p);
        end_nest(&req.nh, data);
    }
    end_nest(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}

int kernel_dummy_create(const char *name)
{
    return virtual_create(name, "dummy", NULL);
}

int kernel_veth_create(const char *name, const char *peer)
{
    if (!peer)
        return -EINVAL;
    return virtual_create(name, "veth", peer);
}
