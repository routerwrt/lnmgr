#include <errno.h>
#include <string.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

#include "kernel/kernel_can.h"
#include "kernel/kernel_link.h"
#include "kernel/kernel_virtual.h"

/* Shared decoder for activation and passive RTNL observation. */
static bool read_value(const struct rtattr *a, void *out, size_t size)
{
    if (RTA_PAYLOAD(a) != size)
        return false;
    memcpy(out, RTA_DATA(a), size);
    return true;
}

int kernel_can_parse_linkinfo(const struct rtattr *info, struct can_observation *obs)
{
    const struct rtattr *data = NULL, *stats = NULL;
    int len = RTA_PAYLOAD(info);
    for (const struct rtattr *i = RTA_DATA(info); RTA_OK(i, len);
         i = RTA_NEXT(i, len)) {
        switch (i->rta_type & NLA_TYPE_MASK) {
        case IFLA_INFO_KIND:
            if (RTA_PAYLOAD(i) == sizeof("can") &&
                !memcmp(RTA_DATA(i), "can", sizeof("can")))
                obs->kind = CAN_LINK_PHYSICAL;
            else if (RTA_PAYLOAD(i) == sizeof("vcan") &&
                     !memcmp(RTA_DATA(i), "vcan", sizeof("vcan")))
                obs->kind = CAN_LINK_VCAN;
            else if (RTA_PAYLOAD(i) == sizeof("vxcan") &&
                     !memcmp(RTA_DATA(i), "vxcan", sizeof("vxcan")))
                obs->kind = CAN_LINK_VXCAN;
            break;
        case IFLA_INFO_DATA:
            data = i;
            break;
        case IFLA_INFO_XSTATS:
            stats = i;
            break;
        }
    }
    if (len)
        return -EPROTO;
    /* Virtual CAN has no hardware controller or controller counters. */
    if (obs->kind != CAN_LINK_PHYSICAL)
        return 0;
    if (stats) {
        if (!read_value(stats, &obs->stats, sizeof(obs->stats)))
            return -EPROTO;
        obs->stats_known = true;
    }
    if (!data)
        return 0;

    struct can_attrs *aobs = &obs->attrs;
    len = RTA_PAYLOAD(data);
    for (const struct rtattr *a = RTA_DATA(data); RTA_OK(a, len);
         a = RTA_NEXT(a, len)) {
        switch (a->rta_type & NLA_TYPE_MASK) {
        case IFLA_CAN_BITTIMING:
        case IFLA_CAN_DATA_BITTIMING: {
            struct can_bittiming bt;
            if (!read_value(a, &bt, sizeof(bt)))
                return -EPROTO;
            unsigned int k = (a->rta_type & NLA_TYPE_MASK) == IFLA_CAN_BITTIMING ?
                             CF_BITRATE : CF_DBITRATE;
            aobs->values[k] = bt.bitrate;
            aobs->values[k + 1] = bt.sample_point;
            aobs->fields |= CAN_FIELD(k) | CAN_FIELD(k + 1);
            break;
        }
        case IFLA_CAN_CTRLMODE: {
            struct can_ctrlmode cm;
            if (!read_value(a, &cm, sizeof(cm)))
                return -EPROTO;
            /* GETLINK reports flags, not the SET mask. */
            aobs->mask = CAN_CTRLMODE_LOOPBACK | CAN_CTRLMODE_LISTENONLY |
                CAN_CTRLMODE_3_SAMPLES | CAN_CTRLMODE_ONE_SHOT |
                CAN_CTRLMODE_BERR_REPORTING | CAN_CTRLMODE_FD |
                CAN_CTRLMODE_FD_NON_ISO | CAN_CTRLMODE_PRESUME_ACK |
                CAN_CTRLMODE_CC_LEN8_DLC;
            aobs->flags = cm.flags & aobs->mask;
            break;
        }
        case IFLA_CAN_STATE:
            if (!read_value(a, &obs->state, sizeof(obs->state)))
                return -EPROTO;
            obs->state_known = true;
            break;
        case IFLA_CAN_BERR_COUNTER:
            if (!read_value(a, &obs->berr, sizeof(obs->berr)))
                return -EPROTO;
            obs->berr_known = true;
            break;
        case IFLA_CAN_RESTART_MS:
            if (!read_value(a, &aobs->values[CF_RESTART_MS], sizeof(uint32_t)))
                return -EPROTO;
            aobs->fields |= CAN_FIELD(CF_RESTART_MS);
            break;
        case IFLA_CAN_TERMINATION: {
            uint16_t term;
            if (!read_value(a, &term, sizeof(term)))
                return -EPROTO;
            aobs->values[CF_TERMINATION] = term;
            aobs->fields |= CAN_FIELD(CF_TERMINATION);
            break;
        }
        }
    }
    return len ? -EPROTO : 0;
}

/* Reuse the same decoder for the existing one-shot activation read. */
static int read_can(const struct nlmsghdr *nh, struct can_attrs *attrs)
{
    const struct ifinfomsg *ifi = NLMSG_DATA(nh);
    int len = IFLA_PAYLOAD(nh);
    struct can_observation obs = {0};
    for (const struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len);
         a = RTA_NEXT(a, len)) {
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_LINKINFO) {
            int ret = kernel_can_parse_linkinfo(a, &obs);
            if (ret)
                return ret;
        }
    }
    if (len)
        return -EPROTO;
    if (obs.kind != CAN_LINK_PHYSICAL)
        return -EINVAL;
    *attrs = obs.attrs;
    return 0;
}

static struct rtattr *put(struct nlmsghdr *nh, uint16_t type,
                          const void *value, size_t len)
{
    size_t off = NLMSG_ALIGN(nh->nlmsg_len);
    struct rtattr *a = (void *)((char *)nh + off);
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(a), value, len);
    nh->nlmsg_len = off + RTA_ALIGN(a->rta_len);
    return a;
}
static void end(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}

static bool timing_differs(const struct can_attrs *a, const struct can_attrs *obs,
                            unsigned int k)
{
    if (!(a->fields & CAN_FIELD(k)))
        return false;
    if (!(obs->fields & CAN_FIELD(k)) || a->values[k] != obs->values[k])
        return true;
    /* Omitted or zero sample point lets the kernel select a value. */
    return (a->fields & CAN_FIELD(k + 1)) && a->values[k + 1] &&
           (!(obs->fields & CAN_FIELD(k + 1)) || a->values[k + 1] != obs->values[k + 1]);
}

int kernel_can_configure(const char *name, const struct can_attrs *attrs)
{
    if (!kernel_virtual_name_valid(name))
        return -EINVAL;
    int index = kernel_link_get_ifindex(name);
    if (index <= 0)
        return index < 0 ? index : -ENODEV;

    union { struct nlmsghdr align; char buf[4096]; } reply;
    int ret = kernel_rtnl_getlink(index, reply.buf, sizeof(reply.buf));
    if (ret)
        return ret;
    struct can_attrs obs = {0};
    ret = read_can(&reply.align, &obs);
    if (ret || !attrs)
        return ret;

    bool nominal = timing_differs(attrs, &obs, CF_BITRATE);
    bool data = timing_differs(attrs, &obs, CF_DBITRATE);
    struct can_ctrlmode cm = {
        .mask = attrs->mask & ((attrs->flags ^ obs.flags) | ~obs.mask),
    };
    /* Kernel requires both timing structures and FD flag in one message
     * when requesting FD or its data timing. Keep other bits untouched. */
    if ((attrs->flags & CAN_CTRLMODE_FD) &&
        (nominal || data || (cm.mask & CAN_CTRLMODE_FD))) {
        nominal = data = true;
        cm.mask |= CAN_CTRLMODE_FD;
    }
    cm.flags = attrs->flags & cm.mask;
    unsigned int changed = 0;
    for (unsigned int k = CF_RESTART_MS; k < CF_COUNT; k++)
        if ((attrs->fields & CAN_FIELD(k)) &&
            (!(obs.fields & CAN_FIELD(k)) || attrs->values[k] != obs.values[k]))
            changed |= CAN_FIELD(k);
    if (!nominal && !data && !cm.mask && !changed)
        return 0;

    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[160];
    } req = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = RTM_NEWLINK,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
        },
        .ifi = { .ifi_index = index },
    };
    struct rtattr *info = put(&req.nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    put(&req.nh, IFLA_INFO_KIND, "can", sizeof("can"));
    struct rtattr *nest = put(&req.nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    if (cm.mask)
        put(&req.nh, IFLA_CAN_CTRLMODE, &cm, sizeof(cm));
    if (nominal) {
        struct can_bittiming bt = {
            .bitrate = attrs->values[CF_BITRATE],
            .sample_point = attrs->values[CF_SAMPLE_POINT],
        };
        put(&req.nh, IFLA_CAN_BITTIMING, &bt, sizeof(bt));
    }
    if (data) {
        struct can_bittiming bt = {
            .bitrate = attrs->values[CF_DBITRATE],
            .sample_point = attrs->values[CF_DSAMPLE_POINT],
        };
        put(&req.nh, IFLA_CAN_DATA_BITTIMING, &bt, sizeof(bt));
    }
    if (changed & CAN_FIELD(CF_RESTART_MS))
        put(&req.nh, IFLA_CAN_RESTART_MS, &attrs->values[CF_RESTART_MS], sizeof(uint32_t));
    if (changed & CAN_FIELD(CF_TERMINATION)) {
        uint16_t term = (uint16_t)attrs->values[CF_TERMINATION];
        put(&req.nh, IFLA_CAN_TERMINATION, &term, sizeof(term));
    }
    end(&req.nh, nest);
    end(&req.nh, info);
    return kernel_rtnl_ack(&req.nh);
}
