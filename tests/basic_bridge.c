/*
 * JSON -> graph -> real action and RTNL request code, with mock kernel ACKs.
 * No CAP_NET_ADMIN required.
 */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

#include "config.h"
#include "graph.h"

enum op { CREATE, BR_UP, LAN1_MASTER, LAN1_UP, LAN2_MASTER, LAN2_UP };
static enum op ops[16];
static unsigned int count;
static unsigned int bridge_index;
static int ack_error;
static int fail_op = -1;
static bool getlink;
static bool existing_filtering;
static bool existing_wrong_kind;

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
    assert(nh->nlmsg_type == RTM_NEWLINK);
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
        op = CREATE;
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
    ack_error = (int)op == fail_op ? -EPERM : 0;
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
            char attrs[32];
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
        data->rta_len = RTA_LENGTH(RTA_ALIGN(vf->rta_len));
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
    node_on_present(lan1);
    node_on_present(lan2);
    /* Bridge carrier stays down until ports have been activated. */
    graph_set_signal(g, br->id, "carrier", false);
    return g;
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
    assert(graph_find_node(g, "lan1")->state == NODE_ACTIVE);
    graph_evaluate(g);
    assert(count == 6);
    graph_set_signal(g, br->id, "carrier", true);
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

    /* Fail closed until actual VID programming is implemented. */
    g = graph_create();
    assert(config_load_file(g, "examples/bridge_vlan.json") == 0);
    assert(graph_prepare(g) < 0);
    assert(count == 0);
    graph_destroy(g);

    puts("basic bridge: OK");
    return 0;
}
