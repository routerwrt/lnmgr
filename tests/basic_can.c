/* Physical CAN activation with real RTNL messages, simulated controller. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>

#include "config.h"
#include "graph.h"
#include "kernel/kernel_can.h"
#include "link_observation.h"

#define IDX 19
#define ALL_FLAGS (CAN_CTRLMODE_LOOPBACK | CAN_CTRLMODE_LISTENONLY | CAN_CTRLMODE_3_SAMPLES | \
    CAN_CTRLMODE_ONE_SHOT | CAN_CTRLMODE_BERR_REPORTING | CAN_CTRLMODE_FD | \
    CAN_CTRLMODE_FD_NON_ISO | CAN_CTRLMODE_PRESUME_ACK | CAN_CTRLMODE_CC_LEN8_DLC)
#define ENABLED_FLAGS (CAN_CTRLMODE_LISTENONLY | CAN_CTRLMODE_ONE_SHOT | \
    CAN_CTRLMODE_BERR_REPORTING | CAN_CTRLMODE_FD | CAN_CTRLMODE_FD_NON_ISO | \
    CAN_CTRLMODE_PRESUME_ACK)
static bool exists, up, malformed, wrong_kind;
static unsigned int gets, writes, ups;
static int ack_error;
static struct can_bittiming nominal, data;
static uint32_t flags, restart_ms;
static uint16_t termination;

unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_link_set_updown(const char *name, bool value);

unsigned int __wrap_if_nametoindex(const char *name)
{
    assert(!strcmp(name, "can0"));
    if (exists)
        return IDX;
    errno = ENODEV;
    return 0;
}
static struct rtattr *put(struct nlmsghdr *nh, uint16_t type,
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
static void end(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}
static const struct rtattr *find(const struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    assert(exists && index == IDX && size >= 256);
    gets++;
    memset(buf, 0, size);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = IDX;
    ifi->ifi_flags = up ? IFF_UP : 0;
    struct rtattr *info = put(nh, IFLA_LINKINFO, NULL, 0);
    put(nh, IFLA_INFO_KIND, wrong_kind ? "vcan" : "can",
        wrong_kind ? sizeof("vcan") : sizeof("can"));
    struct rtattr *nest = put(nh, IFLA_INFO_DATA, NULL, 0);
    if (nominal.bitrate)
        put(nh, IFLA_CAN_BITTIMING, &nominal, sizeof(nominal));
    if (data.bitrate)
        put(nh, IFLA_CAN_DATA_BITTIMING, &data, sizeof(data));
    struct can_ctrlmode cm = { .flags = flags };
    put(nh, IFLA_CAN_CTRLMODE, &cm, malformed ? 1 : sizeof(cm));
    put(nh, IFLA_CAN_RESTART_MS, &restart_ms, sizeof(restart_ms));
    put(nh, IFLA_CAN_TERMINATION, &termination, sizeof(termination));
    end(nh, nest);
    end(nh, info);
    return 0;
}
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    writes++;
    assert(nh->nlmsg_type == RTM_NEWLINK &&
           nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_ACK));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    assert(ifi->ifi_index == IDX && !ifi->ifi_change && !ifi->ifi_flags);
    const struct rtattr *info = find(IFLA_RTA(ifi), IFLA_PAYLOAD(nh), IFLA_LINKINFO);
    assert(info);
    const struct rtattr *kind = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_KIND);
    assert(kind && !strcmp(RTA_DATA(kind), "can"));
    const struct rtattr *nest = find(RTA_DATA(info), RTA_PAYLOAD(info), IFLA_INFO_DATA);
    assert(nest);
    const struct rtattr *a = find(RTA_DATA(nest), RTA_PAYLOAD(nest), IFLA_CAN_CTRLMODE);
    struct can_ctrlmode cm = {0};
    if (a) {
        assert(RTA_PAYLOAD(a) == sizeof(cm));
        memcpy(&cm, RTA_DATA(a), sizeof(cm));
        assert(!(cm.flags & ~cm.mask));
        assert(!(cm.mask & ~ALL_FLAGS));
    }
    const struct rtattr *bt = find(RTA_DATA(nest), RTA_PAYLOAD(nest), IFLA_CAN_BITTIMING);
    const struct rtattr *dbt = find(RTA_DATA(nest), RTA_PAYLOAD(nest), IFLA_CAN_DATA_BITTIMING);
    if ((cm.flags & CAN_CTRLMODE_FD) || dbt)
        assert(bt && dbt && (cm.flags & CAN_CTRLMODE_FD));
    if (up && (bt || dbt || cm.mask))
        return -EBUSY;
    if (ack_error)
        return ack_error;
    if (writes == 1) {
        assert(!up && cm.mask == ALL_FLAGS && cm.flags == ENABLED_FLAGS);
        assert(bt && dbt);
    }
    if (bt) {
        assert(RTA_PAYLOAD(bt) == sizeof(nominal));
        memcpy(&nominal, RTA_DATA(bt), sizeof(nominal));
        assert(!nominal.tq && !nominal.prop_seg && !nominal.phase_seg1 &&
               !nominal.phase_seg2 && !nominal.sjw && !nominal.brp);
    }
    if (dbt) {
        assert(RTA_PAYLOAD(dbt) == sizeof(data));
        memcpy(&data, RTA_DATA(dbt), sizeof(data));
    }
    flags = (flags & ~cm.mask) | cm.flags;
    a = find(RTA_DATA(nest), RTA_PAYLOAD(nest), IFLA_CAN_RESTART_MS);
    if (a) {
        assert(RTA_PAYLOAD(a) == sizeof(restart_ms));
        memcpy(&restart_ms, RTA_DATA(a), sizeof(restart_ms));
    }
    a = find(RTA_DATA(nest), RTA_PAYLOAD(nest), IFLA_CAN_TERMINATION);
    if (a) {
        assert(RTA_PAYLOAD(a) == sizeof(termination));
        memcpy(&termination, RTA_DATA(a), sizeof(termination));
    }
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool value)
{
    assert(exists && !strcmp(name, "can0") && value);
    assert(nominal.bitrate);
    ups++;
    up = true;
    return 0;
}

#define PREFIX "{\"id\":\"can0\",\"type\":\"can\",\"enabled\":true,"
#define INTENT PREFIX "\"auto\":true,\"can\":{\"bitrate\":500000,\"sample-point\":0.875," \
    "\"dbitrate\":2000000,\"dsample-point\":0.8,\"restart-ms\":100,\"termination\":120," \
    "\"loopback\":false,\"listen-only\":true,\"triple-sampling\":false,\"one-shot\":true," \
    "\"berr-reporting\":true,\"fd\":true,\"fd-non-iso\":true,\"presume-ack\":true,\"cc-len8-dlc\":false}}"

static struct graph *load(const char *json)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    if (config_add_node_json(g, json)) {
        graph_destroy(g);
        return NULL;
    }
    return g;
}
static void appear(struct graph *g)
{
    exists = true;
    assert(observe_link(g, "can0", IDX, 0, up ? IFF_UP : 0, AF_UNSPEC, RTM_NEWLINK));
    graph_evaluate(g);
}
static void saved(struct graph *g)
{
    FILE *f = tmpfile();
    assert(f && !graph_save_json(g, fileno(f)));
    rewind(f);
    char buf[4096];
    assert(fgets(buf, sizeof(buf), f));
    assert(strstr(buf, "\"bitrate\": 500000") && strstr(buf, "\"sample-point\": 0.875"));
    assert(strstr(buf, "\"dbitrate\": 2000000") && strstr(buf, "\"dsample-point\": 0.800"));
    assert(strstr(buf, "\"restart-ms\": 100") && strstr(buf, "\"termination\": 120"));
    assert(strstr(buf, "\"loopback\": false") && strstr(buf, "\"listen-only\": true"));
    assert(strstr(buf, "\"triple-sampling\": false") && strstr(buf, "\"one-shot\": true"));
    assert(strstr(buf, "\"berr-reporting\": true") && strstr(buf, "\"fd\": true"));
    assert(strstr(buf, "\"fd-non-iso\": true") && strstr(buf, "\"presume-ack\": true"));
    assert(strstr(buf, "\"cc-len8-dlc\": false"));
    fclose(f);
}
int main(void)
{
    /* Ensure every bit changes, including explicit false. */
    flags = (ALL_FLAGS ^ ENABLED_FLAGS) | CAN_CTRLMODE_TDC_AUTO;
    struct graph *g = load(INTENT);
    assert(g);
    graph_evaluate(g);
    assert(!gets && !writes && !ups);
    appear(g);
    struct node *n = graph_find_node(g, "can0");
    assert(n->activated && gets == 1 && writes == 1 && ups == 1);
    assert(nominal.bitrate == 500000 && nominal.sample_point == 875);
    assert(data.bitrate == 2000000 && data.sample_point == 800);
    assert(restart_ms == 100 && termination == 120);
    assert(flags == (ENABLED_FLAGS | CAN_CTRLMODE_TDC_AUTO));
    saved(g);
    graph_evaluate(g);
    assert(writes == 1 && ups == 1 && gets == 1);
    graph_destroy(g);
    /* Restart while up: identical settings never write CAN config. */
    g = load(INTENT);
    assert(g);
    appear(g);
    assert(graph_find_node(g, "can0")->activated && gets == 2 && writes == 1 && ups == 2);
    /* Explicit replacement differs: report EBUSY, never force down. */
    assert(!config_replace_node_json(g, PREFIX "\"auto\":true,\"can\":{\"bitrate\":250000}}"));
    graph_evaluate(g);
    n = graph_find_node(g, "can0");
    assert(n->state == NODE_FAILED && n->action_errno == EBUSY &&
           !strcmp(n->action_operation, "can_configure") && up && ups == 2);
    graph_destroy(g);

    /* Passive only, even when intent is present. */
    unsigned int before = writes;
    g = load(PREFIX "\"auto\":false,\"can\":{\"bitrate\":250000}}");
    assert(g);
    appear(g);
    assert(!graph_find_node(g, "can0")->activated && writes == before);
    graph_destroy(g);

    /* On a down controller, even a solely changed FD data rate carries both
     * timing structures and FD, without resetting unconfigured flags. */
    up = false;
    g = load(PREFIX "\"auto\":true,\"can\":{\"bitrate\":500000,\"dbitrate\":1000000,\"fd\":true}}");
    assert(g);
    appear(g);
    assert(graph_find_node(g, "can0")->activated && writes == before + 1 &&
           data.bitrate == 1000000 && flags == (ENABLED_FLAGS | CAN_CTRLMODE_TDC_AUTO));
    graph_destroy(g);
    up = false;

    /* ACK failure prevents UP and latches until next lifecycle. */
    before = writes;
    unsigned int before_up = ups;
    ack_error = -EOPNOTSUPP;
    g = load(PREFIX "\"auto\":true,\"can\":{\"termination\":0}}");
    assert(g);
    appear(g);
    n = graph_find_node(g, "can0");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP && !up);
    graph_evaluate(g);
    assert(writes == before + 1 && ups == before_up);
    graph_destroy(g);
    ack_error = 0;
    g = load(PREFIX "\"auto\":true,\"can\":{\"termination\":0,\"restart-ms\":0}}");
    assert(g);
    appear(g);
    assert(!termination && !restart_ms && up);
    graph_destroy(g);

    before = writes;
    malformed = true;
    assert(kernel_can_configure("can0", NULL) == -EPROTO);
    malformed = false;
    wrong_kind = true;
    assert(kernel_can_configure("can0", NULL) == -EINVAL && writes == before);
    wrong_kind = false;
    assert(kernel_can_configure("can0", NULL) == 0 && writes == before);
    assert(!load(PREFIX "\"can\":{\"bitrate\":0}}"));
    assert(!load(PREFIX "\"can\":{\"sample-point\":0.8}}"));
    assert(!load(PREFIX "\"can\":{\"bitrate\":100000,\"sample-point\":1.0}}"));
    assert(!load(PREFIX "\"can\":{\"bitrate\":100000,\"sample-point\":0.1234}}"));
    assert(!load(PREFIX "\"can\":{\"bitrate\":500000,\"fd\":true}}"));
    assert(!load(PREFIX "\"can\":{\"dbitrate\":2000000,\"fd\":false}}"));
    assert(!load(PREFIX "\"can\":{\"dsample-point\":0.8}}"));
    assert(!load(PREFIX "\"can\":{\"fd-non-iso\":true}}"));
    assert(!load(PREFIX "\"can\":{\"termination\":65536}}"));
    assert(!load(PREFIX "\"can\":{\"loopback\":1}}"));
    assert(!load(PREFIX "\"can\":{\"unknown\":true}}"));
    assert(!load(PREFIX "\"can\":{\"fd\":false,\"fd\":true}}"));
    assert(!load(PREFIX "\"addresses\":[\"192.0.2.1/24\"]}"));
    assert(!load(PREFIX "\"mtu\":72}"));
    assert(!load(PREFIX "\"offload\":{\"gro\":false}}"));
    assert(!load("{\"id\":\"vcan0\",\"type\":\"vcan\",\"can\":{\"bitrate\":500000}}"));
    assert(!load("{\"id\":\"vcan0\",\"type\":\"vcan\",\"mtu\":1500}"));
    puts("basic physical CAN configuration and FD: OK");
    return 0;
}
