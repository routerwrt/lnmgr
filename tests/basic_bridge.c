/*
 * JSON -> graph -> real action and RTNL request code, with mock kernel ACKs.
 * No CAP_NET_ADMIN required.
 */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/if_bridge.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

#include "config.h"
#include "graph.h"
#include "features/features_bridge.h"
#include "features/features_bridge_port.h"
#include "link_observation.h"

enum op { CREATE, BR_UP, LAN1_MASTER, LAN1_UP, LAN2_MASTER, LAN2_UP, SELF_100, LAN1_100, LAN1_200, LAN2_100, LAN2_200, BR_SET, LAN1_SET, LAN2_SET };
static enum op ops[24];
static unsigned int count;
static unsigned int bridge_index;
static int ack_error;
static int fail_op = -1;
static bool getlink;
static bool existing_filtering;
static bool existing_wrong_kind;
static bool want_filtering;
static bool want_params;
static uint16_t want_pvid;
static uint16_t existing_default_pvid = 1;

unsigned int __wrap_if_nametoindex(const char *id);
int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
int __wrap_close(int fd);

unsigned int __wrap_if_nametoindex(const char *id)
{
    if (!strcmp(id, "br-lan"))
        return bridge_index;
    if (!strcmp(id, "lan1"))
        return 2;
    if (!strcmp(id, "lan2"))
        return 3;
    errno = ENODEV;
    return 0;
}

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) &&
           protocol == NETLINK_ROUTE);
    return 17;
}

static void expect_params(struct rtattr *data, bool port, bool only_learning)
{
    static const struct { unsigned attr, width; uint32_t value; bool timer; } br[] = {
        {IFLA_BR_STP_STATE, 4, 1, false},
        {IFLA_BR_PRIORITY, 2, 4096, false},
        {IFLA_BR_FORWARD_DELAY, 4, 15, true},
        {IFLA_BR_HELLO_TIME, 4, 2, true},
        {IFLA_BR_MAX_AGE, 4, 20, true},
        {IFLA_BR_AGEING_TIME, 4, 300, true},
        {IFLA_BR_MCAST_SNOOPING, 1, 1, false},
        {IFLA_BR_MCAST_QUERIER, 1, 0, false},
    }, bp[] = {
        {IFLA_BRPORT_LEARNING, 1, 0, false},
        {IFLA_BRPORT_ISOLATED, 1, 1, false},
        {IFLA_BRPORT_MODE, 1, 0, false},
        {IFLA_BRPORT_UNICAST_FLOOD, 1, 1, false},
        {IFLA_BRPORT_MCAST_FLOOD, 1, 0, false},
        {IFLA_BRPORT_BCAST_FLOOD, 1, 1, false},
        {IFLA_BRPORT_PRIORITY, 2, 32, false},
        {IFLA_BRPORT_COST, 4, 100, false},
        {IFLA_BRPORT_GUARD, 1, 0, false},
        {IFLA_BRPORT_PROTECT, 1, 1, false},
    };
    unsigned fields = port ? (only_learning ? 1 : ARRAY_SIZE(bp)) : ARRAY_SIZE(br);
    unsigned seen = 0;
    int len = RTA_PAYLOAD(data);
    for (struct rtattr *a = RTA_DATA(data); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        unsigned i;
        for (i = 0; i < fields; i++)
            if (a->rta_type == (port ? bp[i].attr : br[i].attr))
                break;
        assert(i < fields && !(seen & (1u << i)));
        seen |= 1u << i;
        unsigned width = port ? bp[i].width : br[i].width;
        uint32_t value = port ? bp[i].value : br[i].value;
        if (!port && br[i].timer)
            value *= sysconf(_SC_CLK_TCK);
        assert(RTA_PAYLOAD(a) == width);
        uint32_t actual;
        if (width == 1)
            actual = *(uint8_t *)RTA_DATA(a);
        else if (width == 2) {
            uint16_t v;
            memcpy(&v, RTA_DATA(a), sizeof(v));
            actual = v;
        } else
            memcpy(&actual, RTA_DATA(a), sizeof(actual));
        assert(actual == value);
    }
    assert(!len && seen == (1u << fields) - 1);
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen)
{
    (void)flags;
    (void)addr;
    (void)addrlen;
    assert(fd == 17);
    const struct nlmsghdr *nh = buf;
    assert(nh->nlmsg_len == len);
    getlink = nh->nlmsg_type == RTM_GETLINK;
    if (getlink) {
        struct ifinfomsg *ifi = NLMSG_DATA(nh);
        assert(ifi->ifi_index == 10);
        return (ssize_t)len;
    }
    assert(nh->nlmsg_type == RTM_NEWLINK || nh->nlmsg_type == RTM_SETLINK);
    assert(nh->nlmsg_flags & NLM_F_ACK);
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    enum op op;

    if (nh->nlmsg_flags & NLM_F_CREATE) {
        assert(!bridge_index);
        int alen = IFLA_PAYLOAD(nh);
        struct rtattr *a = IFLA_RTA(ifi);
        assert(RTA_OK(a, alen) && a->rta_type == IFLA_IFNAME);
        assert(!strcmp(RTA_DATA(a), "br-lan"));
        a = RTA_NEXT(a, alen);
        assert(RTA_OK(a, alen));
        assert((a->rta_type & NLA_TYPE_MASK) == IFLA_LINKINFO);
        int ilen = RTA_PAYLOAD(a);
        struct rtattr *kind = RTA_DATA(a);
        assert(RTA_OK(kind, ilen) && kind->rta_type == IFLA_INFO_KIND);
        assert(!strcmp(RTA_DATA(kind), "bridge"));
        kind = RTA_NEXT(kind, ilen);
        if (want_filtering) {
            assert(RTA_OK(kind, ilen));
            assert((kind->rta_type & NLA_TYPE_MASK) == IFLA_INFO_DATA);
            int dlen = RTA_PAYLOAD(kind);
            struct rtattr *d = RTA_DATA(kind);
            bool saw_pvid = false, saw_filtering = false;
            for (; RTA_OK(d, dlen); d = RTA_NEXT(d, dlen)) {
                if (d->rta_type == IFLA_BR_VLAN_DEFAULT_PVID) {
                    assert(RTA_PAYLOAD(d) == sizeof(uint16_t));
                    assert(*(uint16_t *)RTA_DATA(d) == want_pvid);
                    saw_pvid = true;
                } else if (d->rta_type == IFLA_BR_VLAN_FILTERING) {
                    assert(RTA_PAYLOAD(d) == sizeof(uint8_t));
                    assert(*(uint8_t *)RTA_DATA(d) == 1);
                    saw_filtering = true;
                } else {
                    assert(0);
                }
            }
            assert(dlen == 0 && saw_pvid && saw_filtering);
            kind = RTA_NEXT(kind, ilen);
        }
        assert(ilen == 0);
        op = CREATE;
    } else if (want_params && nh->nlmsg_type == RTM_NEWLINK &&
               !(ifi->ifi_change & IFF_UP) && ifi->ifi_index == 10) {
        int attrlen = IFLA_PAYLOAD(nh);
        struct rtattr *info = IFLA_RTA(ifi);
        assert(RTA_OK(info, attrlen) && (info->rta_type & NLA_TYPE_MASK) == IFLA_LINKINFO);
        int ilen = RTA_PAYLOAD(info);
        struct rtattr *kind = RTA_DATA(info);
        assert(RTA_OK(kind, ilen) && kind->rta_type == IFLA_INFO_KIND);
        assert(!strcmp(RTA_DATA(kind), "bridge"));
        struct rtattr *data = RTA_NEXT(kind, ilen);
        assert(RTA_OK(data, ilen) && (data->rta_type & NLA_TYPE_MASK) == IFLA_INFO_DATA);
        expect_params(data, false, false);
        op = BR_SET;
    } else if (want_params && nh->nlmsg_type == RTM_SETLINK &&
               (IFLA_RTA(ifi)->rta_type & NLA_TYPE_MASK) == IFLA_PROTINFO) {
        assert(ifi->ifi_family == AF_BRIDGE && (ifi->ifi_index == 2 || ifi->ifi_index == 3));
        expect_params(IFLA_RTA(ifi), true, ifi->ifi_index == 3);
        op = ifi->ifi_index == 2 ? LAN1_SET : LAN2_SET;
    } else if (nh->nlmsg_type == RTM_SETLINK) {
        assert(want_filtering && bridge_index);
        assert(ifi->ifi_family == AF_BRIDGE);
        int alen = IFLA_PAYLOAD(nh);
        struct rtattr *af = IFLA_RTA(ifi);
        assert(RTA_OK(af, alen) &&
               (af->rta_type & NLA_TYPE_MASK) == IFLA_AF_SPEC);
        int vlen = RTA_PAYLOAD(af);
        struct rtattr *a = RTA_DATA(af);
        assert(RTA_OK(a, vlen) && a->rta_type == IFLA_BRIDGE_FLAGS);
        assert(RTA_PAYLOAD(a) == sizeof(uint16_t));
        uint16_t bridge_flags = *(uint16_t *)RTA_DATA(a);
        a = RTA_NEXT(a, vlen);
        assert(RTA_OK(a, vlen) && a->rta_type == IFLA_BRIDGE_VLAN_INFO);
        assert(RTA_PAYLOAD(a) == sizeof(struct bridge_vlan_info));
        struct bridge_vlan_info *v = RTA_DATA(a);
        if (ifi->ifi_index == 10) {
            assert(bridge_flags == BRIDGE_FLAGS_SELF && v->vid == 100 && !v->flags);
            op = SELF_100;
        } else {
            assert(bridge_flags == BRIDGE_FLAGS_MASTER);
            assert(v->vid == 100 || v->vid == 200);
            if (ifi->ifi_index == 2) {
                assert(v->flags == (v->vid == 100 ?
                    BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED : 0));
                op = v->vid == 100 ? LAN1_100 : LAN1_200;
            } else {
                assert(ifi->ifi_index == 3 && !v->flags);
                op = v->vid == 100 ? LAN2_100 : LAN2_200;
            }
        }
        a = RTA_NEXT(a, vlen);
        assert(vlen == 0);
    } else if (ifi->ifi_change & IFF_UP) {
        assert(ifi->ifi_flags & IFF_UP);
        assert(bridge_index);
        op = ifi->ifi_index == 10 ? BR_UP :
             ifi->ifi_index == 2 ? LAN1_UP : LAN2_UP;
    } else {
        assert(bridge_index);
        int alen = IFLA_PAYLOAD(nh);
        struct rtattr *a = IFLA_RTA(ifi);
        assert(RTA_OK(a, alen) && a->rta_type == IFLA_MASTER);
        assert(*(int *)RTA_DATA(a) == 10);
        assert(ifi->ifi_index == 2 || ifi->ifi_index == 3);
        op = ifi->ifi_index == 2 ? LAN1_MASTER : LAN2_MASTER;
    }
    assert(count < ARRAY_SIZE(ops));
    ops[count++] = op;
    ack_error = (int)op == fail_op ?
        (op == LAN1_200 ? -ENOSPC : -EPERM) : 0;
    if (op == CREATE && !ack_error)
        bridge_index = 10;
    return (ssize_t)len;
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == 17);
    if (getlink) {
        struct {
            struct nlmsghdr nh;
            struct ifinfomsg ifi;
            char attrs[64];
        } reply = {0};

        reply.nh.nlmsg_len = NLMSG_LENGTH(sizeof(reply.ifi));
        reply.nh.nlmsg_type = RTM_NEWLINK;
        reply.ifi.ifi_index = 10;
        struct rtattr *info = (struct rtattr *)reply.attrs;
        info->rta_type = IFLA_LINKINFO | NLA_F_NESTED;
        struct rtattr *kind = RTA_DATA(info);
        kind->rta_type = IFLA_INFO_KIND;
        kind->rta_len = RTA_LENGTH(sizeof("bridge"));
        memcpy(RTA_DATA(kind), existing_wrong_kind ? "dummyx" : "bridge",
               sizeof("bridge"));
        struct rtattr *data = (struct rtattr *)((char *)kind +
                                               RTA_ALIGN(kind->rta_len));
        data->rta_type = IFLA_INFO_DATA | NLA_F_NESTED;
        struct rtattr *vf = RTA_DATA(data);
        vf->rta_type = IFLA_BR_VLAN_FILTERING;
        vf->rta_len = RTA_LENGTH(sizeof(uint8_t));
        *(uint8_t *)RTA_DATA(vf) = existing_filtering;
        struct rtattr *pvid = (struct rtattr *)((char *)vf + RTA_ALIGN(vf->rta_len));
        pvid->rta_type = IFLA_BR_VLAN_DEFAULT_PVID;
        pvid->rta_len = RTA_LENGTH(sizeof(uint16_t));
        *(uint16_t *)RTA_DATA(pvid) = existing_default_pvid;
        data->rta_len = RTA_LENGTH(RTA_ALIGN(vf->rta_len) + RTA_ALIGN(pvid->rta_len));
        info->rta_len = RTA_LENGTH(RTA_ALIGN(kind->rta_len) +
                                   RTA_ALIGN(data->rta_len));
        reply.nh.nlmsg_len += RTA_ALIGN(info->rta_len);
        assert(len >= reply.nh.nlmsg_len);
        memcpy(buf, &reply, reply.nh.nlmsg_len);
        return reply.nh.nlmsg_len;
    }
    struct {
        struct nlmsghdr nh;
        struct nlmsgerr err;
    } reply = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr)),
            .nlmsg_type = NLMSG_ERROR,
        },
        .err = { .error = ack_error },
    };
    assert(len >= sizeof(reply));
    memcpy(buf, &reply, sizeof(reply));
    return sizeof(reply);
}

int __wrap_close(int fd)
{
    assert(fd == 17);
    return 0;
}

static struct graph *load_bridge(void)
{
    count = 0;
    bridge_index = 0;
    want_filtering = false;
    existing_filtering = false;
    struct graph *g = graph_create();
    assert(g);
    assert(config_load_file(g, "examples/basic_bridge.json") == 0);
    assert(count == 0); /* parsing must not touch the kernel */
    assert(graph_prepare(g) == 0);
    assert(count == 0);

    struct node *br = graph_find_node(g, "br-lan");
    struct node *lan1 = graph_find_node(g, "lan1");
    struct node *lan2 = graph_find_node(g, "lan2");
    assert(br && lan1 && lan2);
    assert(br->topo.is_bridge && !br->topo.vlan_filtering);
    assert(lan1->topo.master == br && lan1->topo.is_bridge_port);
    assert(lan2->topo.master == br && lan2->topo.is_bridge_port);
    assert(lan1->kind == KIND_LINK_ETHERNET);
    observe_link(g, "lan1", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "lan2", 3, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    /* Bridge carrier stays down until ports have been activated. */
    graph_set_signal(g, br->id, "carrier", false);
    return g;
}

static struct graph *load_bridge_vlan(void)
{
    count = 0;
    want_filtering = true;
    struct graph *g = graph_create();
    assert(g);
    assert(config_load_file(g, "examples/bridge_vlan.json") == 0);
    assert(graph_prepare(g) == 0);
    struct node *br = graph_find_node(g, "br-lan");
    assert(br->topo.vlan_filtering);
    assert(br->topo.vlans->vid == 100 && !br->topo.vlans->next);
    observe_link(g, "lan1", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "lan2", 3, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    return g;
}

static void reject_config(const char *nodes)
{
    char path[] = "/tmp/lnmgr-bridge-vlan-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fprintf(f, "{\"version\":1,\"nodes\":[%s]}", nodes);
    assert(fclose(f) == 0);
    struct graph *g = graph_create();
    assert(g);
    count = 0;
    assert(config_load_file(g, path) < 0 || graph_prepare(g) < 0);
    assert(count == 0);
    graph_destroy(g);
    unlink(path);
}

static struct graph *load_bridge_params(bool passive)
{
    char path[] = "/tmp/lnmgr-bridge-params-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fprintf(f, "{\"version\":1,\"nodes\":["
        "{\"id\":\"br-lan\",\"type\":\"bridge\",\"enabled\":true,\"auto\":%s,"
        "\"bridge\":{\"vlan_filtering\":true,\"vlan_default_pvid\":7,"
        "\"stp_state\":true,\"priority\":4096,\"forward_delay\":15,"
        "\"hello_time\":2,\"max_age\":20,\"ageing_time\":300,"
        "\"mcast_snooping\":true,\"mcast_querier\":false}},"
        "{\"id\":\"lan1\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":%s,\"master\":\"br-lan\","
        "\"bridge-port\":{\"learning\":false,\"isolated\":true,\"hairpin\":false,"
        "\"flood\":true,\"mcast_flood\":false,\"bcast_flood\":true,"
        "\"priority\":32,\"cost\":100,\"guard\":false,\"root_block\":true}},"
        "{\"id\":\"lan2\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":%s,\"master\":\"br-lan\","
        "\"bridge-port\":{\"learning\":false}}]}",
        passive ? "false" : "true", passive ? "false" : "true", passive ? "false" : "true");
    assert(!fclose(f));
    struct graph *g = graph_create();
    assert(g);
    count = 0;
    assert(!config_load_file(g, path) && !graph_prepare(g));
    unlink(path);
    assert(!count);
    observe_link(g, "lan1", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "lan2", 3, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    return g;
}

static void test_bridge_params(void)
{
    want_params = want_filtering = true;
    want_pvid = 7;
    bridge_index = 0;
    struct graph *g = load_bridge_params(false);
    graph_evaluate(g);
    const enum op expected[] = {
        CREATE, BR_SET, BR_UP, LAN2_MASTER, LAN2_SET, LAN2_UP,
        LAN1_MASTER, LAN1_SET, LAN1_UP
    };
    assert(count == ARRAY_SIZE(expected) && !memcmp(ops, expected, sizeof(expected)));
    graph_evaluate(g);
    assert(count == ARRAY_SIZE(expected));

    char path[] = "/tmp/lnmgr-bridge-params-save-XXXXXX";
    int fd = mkstemp(path);
    FILE *saved = fdopen(fd, "w");
    assert(saved && !graph_save_json(g, fileno(saved)));
    assert(!fclose(saved));
    graph_destroy(g);
    g = graph_create();
    assert(!config_load_file(g, path) && !graph_prepare(g));
    unlink(path);
    const struct feat_bridge *br = (const struct feat_bridge *)
        node_feature_find(graph_find_node(g, "br-lan"), FEAT_BRIDGE);
    const struct feat_bridge_port *bp = (const struct feat_bridge_port *)
        node_feature_find(graph_find_node(g, "lan1"), FEAT_BRIDGE_PORT);
    const struct feat_bridge_port *bp2 = (const struct feat_bridge_port *)
        node_feature_find(graph_find_node(g, "lan2"), FEAT_BRIDGE_PORT);
    const uint32_t br_values[] = {7, 1, 4096, 15, 2, 20, 300, 1, 0};
    const uint32_t bp_values[] = {0, 1, 0, 1, 0, 1, 32, 100, 0, 1};
    assert(br && br->params.mask == 0x1ff &&
           !memcmp(br->params.value, br_values, sizeof(br_values)));
    assert(bp && bp->params.mask == 0x3ff &&
           !memcmp(bp->params.value, bp_values, sizeof(bp_values)));
    assert(bp2 && bp2->params.mask == 1 && bp2->params.value[0] == 0);
    graph_destroy(g);

    existing_filtering = true;
    existing_default_pvid = 7;
    g = load_bridge_params(false);
    graph_evaluate(g);
    assert(count == ARRAY_SIZE(expected) - 1 &&
           !memcmp(ops, expected + 1, sizeof(expected) - sizeof(expected[0])));
    graph_destroy(g);
    existing_default_pvid = 0;
    g = load_bridge_params(false);
    graph_evaluate(g);
    assert(!count && graph_find_node(g, "br-lan")->state == NODE_FAILED);
    graph_destroy(g);

    bridge_index = 0;
    fail_op = BR_SET;
    g = load_bridge_params(false);
    graph_evaluate(g);
    assert(count == 2 && graph_find_node(g, "br-lan")->state == NODE_FAILED);
    assert(!strcmp(graph_find_node(g, "br-lan")->action_operation, "bridge_set"));
    graph_destroy(g);
    bridge_index = 0;
    fail_op = LAN1_SET;
    g = load_bridge_params(false);
    graph_evaluate(g);
    assert(count == ARRAY_SIZE(expected) - 1 && ops[count - 1] == LAN1_SET);
    assert(!strcmp(graph_find_node(g, "lan1")->action_operation, "bridge_port_set"));
    graph_destroy(g);
    fail_op = -1;
    bridge_index = 0;
    g = load_bridge_params(true);
    graph_evaluate(g);
    assert(!count);
    graph_destroy(g);
    want_params = want_filtering = false;
    want_pvid = 0;
    puts("bridge and bridge-port parameters: OK");
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    assert(msg->msg_iovlen == 1);
    struct sockaddr_nl *sender = msg->msg_name;
    assert(msg->msg_namelen == sizeof(*sender));
    *sender = (struct sockaddr_nl){ .nl_family = AF_NETLINK };
    msg->msg_flags = 0;
    return __wrap_recv(fd, msg->msg_iov->iov_base, msg->msg_iov->iov_len, flags);
}

int main(void)
{
    struct graph *g = load_bridge();
    graph_evaluate(g);
    assert(count == 6);
    assert(ops[0] == CREATE && ops[1] == BR_UP);
    assert(ops[2] == LAN2_MASTER && ops[3] == LAN2_UP);
    assert(ops[4] == LAN1_MASTER && ops[5] == LAN1_UP);
    struct node *br = graph_find_node(g, "br-lan");
    assert(br->activated && br->state == NODE_WAITING);
    assert(graph_find_node(g, "lan1")->state == NODE_WAITING);
    observe_link(g, "lan1", 2, 10, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(graph_find_node(g, "lan1")->state == NODE_ACTIVE);
    assert(count == 6);
    observe_link(g, "br-lan", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(br->state == NODE_ACTIVE && count == 6);
    graph_set_signal(g, br->id, "carrier", false);
    graph_evaluate(g);
    graph_evaluate(g);
    assert(br->state == NODE_WAITING && count == 6);
    graph_destroy(g);

    fail_op = CREATE;
    g = load_bridge();
    graph_evaluate(g);
    assert(count == 1);
    br = graph_find_node(g, "br-lan");
    assert(br->state == NODE_FAILED && br->fail_reason == FAIL_ACTION);
    assert(br->action_errno == EPERM && !br->action_vid);
    assert(!strcmp(br->action_operation, "bridge_create"));
    assert(graph_find_node(g, "lan1")->state == NODE_WAITING);
    graph_evaluate(g);
    assert(count == 1);
    graph_destroy(g);

    fail_op = LAN1_MASTER;
    g = load_bridge();
    graph_evaluate(g);
    assert(count == 5);
    assert(graph_find_node(g, "lan1")->state == NODE_FAILED);
    graph_evaluate(g);
    assert(count == 5);
    graph_destroy(g);

    fail_op = -1;
    g = load_bridge();
    bridge_index = 10;
    graph_evaluate(g);
    assert(count == 5 && ops[0] == BR_UP); /* reuse existing plain bridge */
    graph_destroy(g);

    g = load_bridge();
    bridge_index = 10;
    existing_filtering = true;
    graph_evaluate(g);
    assert(count == 0 && graph_find_node(g, "br-lan")->state == NODE_FAILED);
    graph_destroy(g);

    g = load_bridge();
    bridge_index = 10;
    existing_filtering = false;
    existing_wrong_kind = true;
    graph_evaluate(g);
    assert(count == 0 && graph_find_node(g, "br-lan")->state == NODE_FAILED);
    graph_destroy(g);

    existing_wrong_kind = false;
    bridge_index = 0;
    g = load_bridge_vlan();
    graph_evaluate(g);
    const enum op expected[] = {
        CREATE, SELF_100, BR_UP, LAN2_MASTER, LAN2_100, LAN2_200,
        LAN2_UP, LAN1_MASTER, LAN1_100, LAN1_200, LAN1_UP
    };
    assert(count == ARRAY_SIZE(expected));
    assert(!memcmp(ops, expected, sizeof(expected)));
    graph_evaluate(g);
    assert(count == ARRAY_SIZE(expected));

    /* SAVE must preserve explicit memberships, not kernel defaults. */
    char path[] = "/tmp/lnmgr-bridge-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *saved = fdopen(fd, "w");
    assert(saved && graph_save_json(g, fileno(saved)) == 0);
    assert(fclose(saved) == 0);
    graph_destroy(g);
    g = graph_create();
    assert(config_load_file(g, path) == 0 && graph_prepare(g) == 0);
    unlink(path);
    br = graph_find_node(g, "br-lan");
    assert(br->topo.vlan_filtering && br->topo.vlans->vid == 100 &&
           !br->topo.vlans->next);
    struct l2_vlan *v = graph_find_node(g, "lan1")->topo.vlans;
    assert(v->vid == 100 && v->pvid && v->untagged);
    assert(v->next->vid == 200 && !v->next->pvid && !v->next->untagged);
    graph_destroy(g);

    /* Restart with the same filtering policy. */
    existing_filtering = true;
    existing_default_pvid = 0;
    g = load_bridge_vlan();
    graph_evaluate(g);
    assert(count == ARRAY_SIZE(expected) - 1);
    assert(!memcmp(ops, expected + 1, sizeof(expected) - sizeof(expected[0])));
    graph_destroy(g);

    existing_default_pvid = 1;
    g = load_bridge_vlan();
    graph_evaluate(g);
    assert(count == 0 && graph_find_node(g, "br-lan")->state == NODE_FAILED);
    graph_destroy(g);

    /* Failed membership must not be followed by admin up. */
    bridge_index = 0;
    fail_op = LAN1_200;
    g = load_bridge_vlan();
    graph_evaluate(g);
    assert(count == 10 && ops[count - 2] == LAN1_100 &&
           ops[count - 1] == LAN1_200);
    struct node *lan1 = graph_find_node(g, "lan1");
    assert(lan1->state == NODE_FAILED && lan1->action_errno == ENOSPC);
    assert(lan1->action_vid == 200 && !strcmp(lan1->action_operation, "vlan_add"));
    graph_evaluate(g);
    assert(count == 10 && lan1->action_errno == ENOSPC);
    assert(graph_find_node(g, "lan2")->activated);
    graph_destroy(g);
    fail_op = SELF_100;
    bridge_index = 0;
    g = load_bridge_vlan();
    graph_evaluate(g);
    assert(count == 2 && ops[1] == SELF_100);
    br = graph_find_node(g, "br-lan");
    assert(br->state == NODE_FAILED && br->action_errno == EPERM);
    assert(br->action_vid == 100 && !strcmp(br->action_operation, "vlan_add"));
    graph_destroy(g);
    fail_op = -1;

    /* Master loss, replacement and reinstatement are observations only. */
    g = load_bridge();
    graph_evaluate(g);
    lan1 = graph_find_node(g, "lan1");
    assert(count == 6);
    observe_link(g, "br-lan", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "lan1", 2, 10, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(lan1->kernel_master_ifindex == 10 && lan1->activated && count == 6);

    /* Ignore AF_BRIDGE VLAN notifications lacking IFLA_MASTER. */
    assert(!observe_link(g, "lan1", 2, 0, IFF_UP, AF_BRIDGE, RTM_NEWLINK));
    graph_evaluate(g);
    assert(lan1->kernel_master_ifindex == 10 && count == 6);

    /* Manual nomaster while otherwise up: no reattachment or demotion. */
    assert(observe_link(g, "lan1", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                        AF_UNSPEC, RTM_NEWLINK));
    graph_evaluate(g);
    assert(lan1->kernel_master_ifindex == 0 && lan1->activated &&
           lan1->state == NODE_ACTIVE && count == 6);

    /* Admin and carrier down/up do not reset activation even after nomaster. */
    observe_link(g, "lan1", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(lan1->activated && lan1->state == NODE_WAITING && count == 6);
    observe_link(g, "lan1", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(lan1->activated && lan1->state == NODE_ACTIVE && count == 6);

    observe_link(g, "lan1", 2, 99, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(lan1->kernel_master_ifindex == 99 && count == 6);

    /* Only a genuinely new device lifecycle re-arms auto-up. */
    observe_link(g, "lan1", 2, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(!lan1->activated && !lan1->present && count == 6);
    observe_link(g, "lan1", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(lan1->activated && count == 8 &&
           ops[6] == LAN1_MASTER && ops[7] == LAN1_UP);
    graph_evaluate(g);
    assert(count == 8);
    graph_destroy(g);

    /* An auto port can attach to an externally managed bridge. */
    g = load_bridge();
    br = graph_find_node(g, "br-lan");
    br->auto_up = false;
    graph_evaluate(g);
    assert(count == 0 && !br->activated);
    bridge_index = 10;
    observe_link(g, "br-lan", 10, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(count == 4 && ops[0] == LAN2_MASTER && ops[2] == LAN1_MASTER);
    assert(!br->activated && br->state == NODE_WAITING);
    graph_destroy(g);

    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"vlans\":[{\"vid\":100}]}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":4095}]}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":100},{\"vid\":100}]}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":100,\"pvid\":true},{\"vid\":200,\"pvid\":true}]}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\"},"
                  "{\"id\":\"lan1\",\"type\":\"ethernet\",\"master\":\"br-lan\","
                  "\"bridge-port\":{\"vlans\":[{\"vid\":100}]}}");
    reject_config("{\"id\":\"lan1\",\"type\":\"ethernet\","
                  "\"bridge-port\":{\"vlans\":[{\"vid\":100}]}}");

    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"vlan_default_pvid\":4095}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"stp_state\":1}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"priority\":65536}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"hello_time\":-1}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\","
                  "\"bridge\":{\"stp_state\":false,\"stp_state\":true}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\"},"
                  "{\"id\":\"lan1\",\"type\":\"ethernet\",\"master\":\"br-lan\","
                  "\"bridge-port\":{\"isolated\":\"on\"}}");
    reject_config("{\"id\":\"br-lan\",\"type\":\"bridge\"},"
                  "{\"id\":\"lan1\",\"type\":\"ethernet\",\"master\":\"br-lan\","
                  "\"bridge-port\":{\"learning\":true,\"learning\":false}}");
    reject_config("{\"id\":\"lan1\",\"type\":\"ethernet\","
                  "\"bridge-port\":{\"learning\":false}}");
    test_bridge_params();
    puts("basic bridge: OK");
    return 0;
}
