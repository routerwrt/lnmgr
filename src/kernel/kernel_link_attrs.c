#include <errno.h>
#include <string.h>
#include <linux/rtnetlink.h>

#include "kernel_link.h"
#include "kernel_link_attrs.h"

int kernel_link_parse_attr(struct link_attrs *attrs, const struct rtattr *a)
{
    switch (a->rta_type & NLA_TYPE_MASK) {
    case IFLA_MTU:
        if (RTA_PAYLOAD(a) != sizeof(attrs->mtu))
            return -EPROTO;
        memcpy(&attrs->mtu, RTA_DATA(a), sizeof(attrs->mtu));
        attrs->mtu_known = true;
        break;
    case IFLA_ADDRESS:
        attrs->address_known = false;
        if (RTA_PAYLOAD(a) == sizeof(attrs->address)) {
            memcpy(attrs->address, RTA_DATA(a), sizeof(attrs->address));
            attrs->address_known = true;
        }
        break;
    case IFLA_IFALIAS: {
        size_t size = RTA_PAYLOAD(a);
        if (size && ((const char *)RTA_DATA(a))[size - 1] == '\0')
            size--;
        if (size >= sizeof(attrs->alias))
            return -EPROTO;
        memcpy(attrs->alias, RTA_DATA(a), size);
        attrs->alias[size] = '\0';
        break;
    }
    }
    return 0;
}

int kernel_link_get_attrs(int index, struct link_attrs *attrs)
{
    union {
        struct nlmsghdr align;
        char buf[4096];
    } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;

    memset(attrs, 0, sizeof(*attrs));
    struct nlmsghdr *nh = (struct nlmsghdr *)reply.buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    int len = IFLA_PAYLOAD(nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len);
         a = RTA_NEXT(a, len)) {
        ret = kernel_link_parse_attr(attrs, a);
        if (ret)
            return ret;
    }
    return len ? -EPROTO : 0;
}

/* One attribute per ACK: report exactly which operation failed.
 * Never set IFF_UP/IFF_DOWN or recreate a device to force a change. */
static int set_attr(int index, uint16_t type, const void *value, size_t size)
{
    if (index <= 0 || size >= LINK_ALIAS_SIZE)
        return -EINVAL;
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifm;
        char attrs[RTA_SPACE(LINK_ALIAS_SIZE)];
    } req = {0};

    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.ifm));
    req.nh.nlmsg_type = RTM_NEWLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifm.ifi_index = index;

    struct rtattr *a = IFLA_RTA(&req.ifm);
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    memcpy(RTA_DATA(a), value, size);
    req.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    return kernel_rtnl_ack(&req.nh);
}

int kernel_link_set_mtu(int index, uint32_t mtu)
{
    return set_attr(index, IFLA_MTU, &mtu, sizeof(mtu));
}

int kernel_link_set_address(int index, const uint8_t address[LINK_ADDRESS_SIZE])
{
    return set_attr(index, IFLA_ADDRESS, address, LINK_ADDRESS_SIZE);
}

int kernel_link_set_alias(int index, const char *alias)
{
    /* Like ip link set alias: a zero-length payload clears the alias. */
    return set_attr(index, IFLA_IFALIAS, alias, strlen(alias));
}
