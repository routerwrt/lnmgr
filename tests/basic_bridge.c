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
#include "link_observation.h"

enum op { CREATE, BR_UP, LAN1_MASTER, LAN1_UP, LAN2_MASTER, LAN2_UP, SELF_100, LAN1_100, LAN1_200, LAN2_100, LAN2_200 };
static enum op ops[16];
static unsigned int count;
static unsigned int bridge_index;
static int ack_error;
static int fail_op = -1;
static bool getlink;
static bool existing_filtering;
static bool existing_wrong_kind;
static bool want_filtering;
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
    assert(domain == AF_NETLINK && type == SOCK_RAW &&
           protocol == NETLINK_ROUTE);
    return 17;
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
                    assert(*(uint16_t *)RTA_DATA(d) == 0);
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

    puts("basic bridge: OK");
    return 0;
}
