#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>

#include "kernel_address.h"
#include "kernel_link.h"

/* Parse an IP literal with an optional CIDR prefix. A bare literal
 * represents a host prefix; local-address intent requires explicit CIDR. */
int ip_address_parse(const char *text, struct ip_address *addr, bool require_prefix)
{
    char buf[IP_ADDRESS_TEXT_SIZE];
    if (!text || !*text || strlen(text) >= sizeof(buf))
        return -EINVAL;
    strcpy(buf, text);
    char *prefix = strchr(buf, '/');
    if (prefix)
        *prefix++ = 0;
    else if (require_prefix)
        return -EINVAL;

    memset(addr, 0, sizeof(*addr));
    unsigned int max;
    if (inet_pton(AF_INET, buf, addr->bytes) == 1) {
        addr->family = AF_INET;
        max = 32;
    } else if (inet_pton(AF_INET6, buf, addr->bytes) == 1) {
        addr->family = AF_INET6;
        max = 128;
    } else {
        return -EINVAL;
    }

    unsigned int n = max;
    if (prefix) {
        if (!*prefix)
            return -EINVAL;
        n = 0;
        for (; *prefix; prefix++) {
            if (*prefix < '0' || *prefix > '9')
                return -EINVAL;
            n = n * 10 + (unsigned int)(*prefix - '0');
            if (n > max)
                return -EINVAL;
        }
    }
    addr->prefixlen = n;
    return 0;
}

int ip_address_format(const struct ip_address *addr, char *buf, size_t len)
{
    char ip[INET6_ADDRSTRLEN];
    if (!inet_ntop(addr->family, addr->bytes, ip, sizeof(ip)))
        return -errno;
    int n = snprintf(buf, len, "%s/%u", ip, addr->prefixlen);
    return n >= 0 && (size_t)n < len ? 0 : -ENOSPC;
}

/* EEXIST alone is not proof of the requested prefix. Check the exact
 * local address and mask without modifying any existing addresses.
 */
static bool address_exists(const char *ifname, const struct ip_address *addr)
{
    struct ifaddrs *list;
    if (getifaddrs(&list) < 0)
        return false;

    bool found = false;
    size_t len = addr->family == AF_INET ? 4 : 16;
    for (struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_netmask ||
            ifa->ifa_addr->sa_family != addr->family ||
            ifa->ifa_netmask->sa_family != addr->family ||
            strcmp(ifa->ifa_name, ifname))
            continue;

        const void *local, *mask;
        if (addr->family == AF_INET) {
            local = &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
            mask = &((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr;
        } else {
            local = &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
            mask = &((struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr;
        }
        if (memcmp(local, addr->bytes, len))
            continue;

        /* Compare every mask bit, not just the number of set bits. */
        const uint8_t *m = mask;
        unsigned int bits = addr->prefixlen;
        found = true;
        for (size_t i = 0; i < len; i++) {
            uint8_t expected = bits >= 8 ? 0xff :
                               (uint8_t)(0xffu << (8 - bits));
            if (m[i] != expected) {
                found = false;
                break;
            }
            bits = bits >= 8 ? bits - 8 : 0;
        }
        if (found)
            break;
    }
    freeifaddrs(list);
    return found;
}

static void put_attr(struct nlmsghdr *nh, uint16_t type,
                     const void *data, size_t len)
{
    struct rtattr *rta = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

int kernel_address_add(const char *ifname, const struct ip_address *addr)
{
    size_t len;
    uint8_t scope = RT_SCOPE_UNIVERSE;
    if (addr->family == AF_INET && addr->prefixlen <= 32) {
        len = 4;
        if (addr->bytes[0] == 127)
            scope = RT_SCOPE_HOST;
    } else if (addr->family == AF_INET6 && addr->prefixlen <= 128) {
        len = 16;
        if (!memcmp(addr->bytes, &in6addr_loopback, len))
            scope = RT_SCOPE_HOST;
        else if (addr->bytes[0] == 0xfe && (addr->bytes[1] & 0xc0) == 0x80)
            scope = RT_SCOPE_LINK;
    } else {
        return -EINVAL;
    }

    int index = kernel_link_get_ifindex(ifname);
    if (index <= 0)
        return index < 0 ? index : -ENODEV;

    struct {
        struct nlmsghdr nh;
        struct ifaddrmsg ifa;
        char attrs[2 * RTA_SPACE(16)];
    } req = {0};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifa));
    req.nh.nlmsg_type = RTM_NEWADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    req.ifa.ifa_family = addr->family;
    req.ifa.ifa_prefixlen = addr->prefixlen;
    req.ifa.ifa_index = index;
    req.ifa.ifa_scope = scope;

    /* For IPv4, IFA_LOCAL identifies the local end; no separate peer. */
    if (addr->family == AF_INET)
        put_attr(&req.nh, IFA_LOCAL, addr->bytes, len);
    put_attr(&req.nh, IFA_ADDRESS, addr->bytes, len);

    int ret = kernel_rtnl_ack(&req.nh);
    if (ret == -EEXIST && address_exists(ifname, addr))
        return 0;
    return ret;
}
