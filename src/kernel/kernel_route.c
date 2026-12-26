#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>

#include "kernel_route.h"
#include "kernel_link.h"

int ip_route_format_json(const struct ip_route *route, char *buf, size_t len)
{
    char dst[IP_ADDRESS_TEXT_SIZE], via[INET6_ADDRSTRLEN], src[INET6_ADDRSTRLEN];
    if (ip_address_format(&route->dst, dst, sizeof(dst)) < 0 ||
        (route->has_via && !inet_ntop(route->dst.family, route->via, via, sizeof(via))) ||
        (route->has_src && !inet_ntop(route->dst.family, route->src, src, sizeof(src))))
        return -EINVAL;

    int n = snprintf(buf, len,
                     "{ \"dst\": \"%s\"%s%s%s%s%s%s, \"metric\": %" PRIu32
                     ", \"table\": %" PRIu32 "%s }",
                     dst,
                     route->has_via ? ", \"via\": \"" : "",
                     route->has_via ? via : "", route->has_via ? "\"" : "",
                     route->has_src ? ", \"src\": \"" : "",
                     route->has_src ? src : "", route->has_src ? "\"" : "",
                     route->metric, route->table,
                     route->onlink ? ", \"onlink\": true" : "");
    return n >= 0 && (size_t)n < len ? 0 : -ENOSPC;
}

static uint8_t route_scope(const struct ip_route *r)
{
    return r->dst.family == AF_INET && !r->has_via ?
           RT_SCOPE_LINK : RT_SCOPE_UNIVERSE;
}

static void put_attr(struct nlmsghdr *nh, uint16_t type,
                     const void *data, size_t len)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

/* Check the configured fields, not ownership/protocol. A pre-existing
 * compatible route is a success, but EEXIST by itself proves nothing.
 * Never confuse a lookup's best match or a multipath route with intent. */
static bool route_matches(const struct nlmsghdr *nh, unsigned int index,
                          const struct ip_route *r)
{
    if (nh->nlmsg_type != RTM_NEWROUTE ||
        nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)))
        return false;
    const struct rtmsg *m = NLMSG_DATA(nh);
    if (m->rtm_family != r->dst.family || m->rtm_dst_len != r->dst.prefixlen ||
        m->rtm_src_len || m->rtm_tos || m->rtm_type != RTN_UNICAST ||
        m->rtm_scope != route_scope(r) || !!(m->rtm_flags & RTNH_F_ONLINK) != r->onlink)
        return false;

    size_t bytes = r->dst.family == AF_INET ? 4 : 16;
    static const uint8_t zero[16];
    const void *dst = NULL, *via = NULL, *src = NULL;
    uint32_t oif = 0, metric = 0, table = m->rtm_table;
    int len = RTM_PAYLOAD(nh);
    for (struct rtattr *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        uint32_t *value = NULL;
        switch (a->rta_type & NLA_TYPE_MASK) {
        case RTA_DST:
            if (RTA_PAYLOAD(a) != bytes)
                return false;
            dst = RTA_DATA(a);
            break;
        case RTA_GATEWAY:
            if (RTA_PAYLOAD(a) != bytes)
                return false;
            via = RTA_DATA(a);
            break;
        case RTA_PREFSRC:
            if (RTA_PAYLOAD(a) != bytes)
                return false;
            src = RTA_DATA(a);
            break;
        case RTA_OIF: value = &oif; break;
        case RTA_PRIORITY: value = &metric; break;
        case RTA_TABLE: value = &table; break;
        case RTA_MULTIPATH:
        case RTA_VIA:
        case RTA_NH_ID:
        case RTA_ENCAP:
        case RTA_ENCAP_TYPE:
            return false;
        default:
            break;
        }
        if (value) {
            if (RTA_PAYLOAD(a) != sizeof(*value))
                return false;
            memcpy(value, RTA_DATA(a), sizeof(*value));
        }
    }

    if (!dst && r->dst.prefixlen)
        return false;
    return !len && table == r->table && oif == index &&
           metric == r->metric && !memcmp(dst ? dst : zero, r->dst.bytes, bytes) &&
           (r->has_via ? via && !memcmp(via, r->via, bytes) : !via) &&
           (!r->has_src || (src && !memcmp(src, r->src, bytes)));
}

/* Only used on EEXIST (e.g. daemon restart). This is an isolated,
 * read-only dump, not a subscription or persistent route cache. */
static bool route_exists(unsigned int index, const struct ip_route *route)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return false;
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    struct {
        struct nlmsghdr nh;
        struct rtmsg rtm;
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)),
            .nlmsg_type = RTM_GETROUTE,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
            .nlmsg_seq = 1,
        },
        .rtm = { .rtm_family = route->dst.family },
    };
    bool found = false, complete = false, success = false;
    if (sendto(fd, &req, req.nh.nlmsg_len, 0,
               (struct sockaddr *)&kernel, sizeof(kernel)) < 0)
        goto out;
    while (!complete) {
        union { struct nlmsghdr align; char data[8192]; } reply;
        struct sockaddr_nl sender = {0};
        struct iovec iov = { .iov_base = reply.data, .iov_len = sizeof(reply.data) };
        struct msghdr msg = { .msg_name = &sender, .msg_namelen = sizeof(sender),
                              .msg_iov = &iov, .msg_iovlen = 1 };
        ssize_t len;
        do {
            len = recvmsg(fd, &msg, 0);
        } while (len < 0 && errno == EINTR);
        if (len <= 0 || (msg.msg_flags & MSG_TRUNC))
            goto out;
        if (sender.nl_pid)
            continue;
        for (struct nlmsghdr *nh = (void *)reply.data;
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_seq != req.nh.nlmsg_seq)
                continue;
            if (nh->nlmsg_flags & NLM_F_DUMP_INTR ||
                nh->nlmsg_type == NLMSG_ERROR ||
                nh->nlmsg_type == NLMSG_OVERRUN)
                goto out;
            if (nh->nlmsg_type == NLMSG_DONE) {
                int error = 0;
                if (NLMSG_PAYLOAD(nh, 0) >= sizeof(error))
                    memcpy(&error, NLMSG_DATA(nh), sizeof(error));
                if (error)
                    goto out;
                complete = true;
            } else {
                found |= route_matches(nh, index, route);
            }
        }
        if (len) {
            complete = false;
            goto out;
        }
    }
    success = found;
out:
    close(fd);
    return success;
}

int kernel_route_add(const char *ifname, const struct ip_route *route)
{
    size_t bytes;
    if (route->dst.family == AF_INET && route->dst.prefixlen <= 32)
        bytes = 4;
    else if (route->dst.family == AF_INET6 && route->dst.prefixlen <= 128)
        bytes = 16;
    else
        return -EINVAL;

    if (!route->table || (route->onlink && !route->has_via))
        return -EINVAL;

    int index = kernel_link_get_ifindex(ifname);
    if (index <= 0)
        return index < 0 ? index : -ENODEV;

    struct {
        struct nlmsghdr nh;
        struct rtmsg rtm;
        char attrs[3 * RTA_SPACE(16) + 3 * RTA_SPACE(sizeof(uint32_t))];
    } req = {0};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rtm));
    req.nh.nlmsg_type = RTM_NEWROUTE;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    req.rtm.rtm_family = route->dst.family;
    req.rtm.rtm_dst_len = route->dst.prefixlen;
    req.rtm.rtm_table = route->table <= UINT8_MAX ? route->table : RT_TABLE_UNSPEC;
    if (route->onlink)
        req.rtm.rtm_flags |= RTNH_F_ONLINK;
    req.rtm.rtm_protocol = RTPROT_STATIC;
    req.rtm.rtm_scope = route_scope(route);
    req.rtm.rtm_type = RTN_UNICAST;

    if (route->dst.prefixlen)
        put_attr(&req.nh, RTA_DST, route->dst.bytes, bytes);
    if (route->has_via)
        put_attr(&req.nh, RTA_GATEWAY, route->via, bytes);
    if (route->has_src)
        put_attr(&req.nh, RTA_PREFSRC, route->src, bytes);
    if (route->table > UINT8_MAX)
        put_attr(&req.nh, RTA_TABLE, &route->table, sizeof(route->table));
    uint32_t oif = index;
    put_attr(&req.nh, RTA_OIF, &oif, sizeof(oif));
    if (route->metric)
        put_attr(&req.nh, RTA_PRIORITY, &route->metric, sizeof(route->metric));

    int ret = kernel_rtnl_ack(&req.nh);
    if (ret == -EEXIST && route_exists(index, route))
        return 0;
    return ret;
}
