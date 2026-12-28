/* Exercise JSON, graph, real VLAN RTNL encoding and kernel ACK handling. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>

#include "config.h"
#include "graph.h"

enum operation { PARENT_UP, CREATE_VLAN, VLAN_UP, GET_VLAN };
static enum operation ops[16];
static unsigned int count, vlan_index;
static bool getlink, fail_create, wrong_vid;
static int ack_error;
static union {
    struct nlmsghdr align;
    char bytes[256];
} vlan_reply;
static size_t vlan_reply_len;

unsigned int __wrap_if_nametoindex(const char *id);
int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
int __wrap_close(int fd);

unsigned int __wrap_if_nametoindex(const char *id)
{
    if (!strcmp(id, "wan"))
        return 2;
    if (!strcmp(id, "wan.7"))
        return vlan_index;
    errno = ENODEV;
    return 0;
}

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) &&
           protocol == NETLINK_ROUTE);
    return 17;
}

static struct rtattr *find_attr(struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    }
    assert(!"missing netlink attribute");
    return NULL;
}

static struct rtattr *validate_vlan(struct nlmsghdr *nh)
{
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *attrs = IFLA_RTA(ifi);
    int len = IFLA_PAYLOAD(nh);

    struct rtattr *name = find_attr(attrs, len, IFLA_IFNAME);
    assert(!strcmp(RTA_DATA(name), "wan.7"));
    struct rtattr *lower = find_attr(attrs, len, IFLA_LINK);
    assert(RTA_PAYLOAD(lower) == sizeof(uint32_t));
    assert(*(uint32_t *)RTA_DATA(lower) == 2);

    struct rtattr *info = find_attr(attrs, len, IFLA_LINKINFO);
    struct rtattr *kind = find_attr(RTA_DATA(info), RTA_PAYLOAD(info),
                                     IFLA_INFO_KIND);
    assert(!strcmp(RTA_DATA(kind), "vlan"));
    struct rtattr *data = find_attr(RTA_DATA(info), RTA_PAYLOAD(info),
                                     IFLA_INFO_DATA);
    struct rtattr *vid = find_attr(RTA_DATA(data), RTA_PAYLOAD(data), IFLA_VLAN_ID);
    assert(RTA_PAYLOAD(vid) == sizeof(uint16_t));
    assert(*(uint16_t *)RTA_DATA(vid) == 7);
    return vid;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen)
{
    (void)flags;
    (void)addr;
    (void)addrlen;
    assert(fd == 17);
    const struct nlmsghdr *nh = buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    assert(nh->nlmsg_len == len);
    assert(count < ARRAY_SIZE(ops));
    getlink = nh->nlmsg_type == RTM_GETLINK;
    ack_error = 0;

    if (getlink) {
        assert(ifi->ifi_index == 7);
        ops[count++] = GET_VLAN;
    } else {
        assert(nh->nlmsg_type == RTM_NEWLINK);
        assert(nh->nlmsg_flags & NLM_F_ACK);
        if (nh->nlmsg_flags & NLM_F_CREATE) {
            assert(nh->nlmsg_flags & NLM_F_EXCL);
            assert(!vlan_index && len <= sizeof(vlan_reply.bytes));
            memcpy(vlan_reply.bytes, buf, len);
            vlan_reply_len = len;
            struct nlmsghdr *copy = (struct nlmsghdr *)vlan_reply.bytes;
            validate_vlan(copy);
            struct ifinfomsg *vifi = NLMSG_DATA(copy);
            vifi->ifi_index = 7;
            ops[count++] = CREATE_VLAN;
            vlan_index = fail_create ? 0 : 7;
            ack_error = fail_create ? -EPERM : 0;
        } else {
            assert(ifi->ifi_change & IFF_UP);
            assert(ifi->ifi_flags & IFF_UP);
            if (ifi->ifi_index == 2)
                ops[count++] = PARENT_UP;
            else {
                assert(ifi->ifi_index == 7 && vlan_index);
                ops[count++] = VLAN_UP;
            }
        }
    }
    return (ssize_t)len;
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == 17);
    if (getlink) {
        struct nlmsghdr *copy = (struct nlmsghdr *)vlan_reply.bytes;
        struct rtattr *vid = validate_vlan(copy);
        if (wrong_vid)
            *(uint16_t *)RTA_DATA(vid) = 8;
        assert(len >= vlan_reply_len);
        memcpy(buf, copy, vlan_reply_len);
        *(uint16_t *)RTA_DATA(vid) = 7;
        return vlan_reply_len;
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

static struct graph *load_vlan(void)
{
    count = 0;
    struct graph *g = graph_create();
    assert(g);
    assert(config_load_file(g, "examples/basic_vlan.json") == 0);
    assert(graph_prepare(g) == 0);
    assert(count == 0);

    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    assert(wan && vlan);
    assert(vlan->kind == KIND_LINK_VLAN && vlan->type == NODE_LINK);
    assert(vlan->topo.parent == wan && vlan->topo.vid == 7);
    assert(!vlan->topo.master);
    node_on_present(wan);
    wan->link_known = wan->kernel_present = true;
    graph_set_signal(g, "wan", "running", true);
    graph_set_signal(g, "wan", "admin_up", true);
    graph_set_signal(g, "wan", "carrier", false);
    return g;
}

static void reject_config(const char *nodes)
{
    char path[] = "/tmp/lnmgr-vlan-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fprintf(f, "{\"version\":1,\"nodes\":[%s]}", nodes);
    assert(fclose(f) == 0);
    struct graph *g = graph_create();
    assert(g);
    assert(config_load_file(g, path) < 0 || graph_prepare(g) < 0);
    graph_destroy(g);
    unlink(path);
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
    struct graph *g = load_vlan();
    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    graph_evaluate(g);
    assert(count == 3 && ops[0] == PARENT_UP &&
           ops[1] == CREATE_VLAN && ops[2] == VLAN_UP);
    assert(wan->state == NODE_WAITING && wan->activated);
    assert(vlan->state == NODE_WAITING && vlan->activated);
    graph_evaluate(g);
    assert(count == 3);

    vlan->link_known = vlan->kernel_present = true;
    graph_set_signal(g, "wan.7", "running", true);
    graph_set_signal(g, "wan.7", "admin_up", true);
    graph_set_signal(g, "wan.7", "carrier", false);
    graph_evaluate(g);
    assert(vlan->state == NODE_WAITING);
    graph_set_signal(g, "wan.7", "carrier", true);
    graph_set_signal(g, "wan", "carrier", true);
    graph_evaluate(g);
    assert(vlan->state == NODE_ACTIVE && count == 3);
    graph_set_signal(g, "wan.7", "carrier", false);
    graph_evaluate(g);
    assert(vlan->state == NODE_WAITING && count == 3);
    FILE *saved = tmpfile();
    assert(saved);
    assert(graph_save_json(g, fileno(saved)) == 0);
    rewind(saved);
    char json[2048];
    assert(fgets(json, sizeof(json), saved));
    assert(strstr(json, "\"parent\": \"wan\", \"vid\": 7"));
    fclose(saved);
    graph_destroy(g);

    /* A restart reuses the device only if lower link, VID and kind match. */
    g = load_vlan();
    graph_evaluate(g);
    assert(count == 3 && ops[1] == GET_VLAN && ops[2] == VLAN_UP);
    graph_destroy(g);

    wrong_vid = true;
    g = load_vlan();
    graph_evaluate(g);
    assert(count == 2 && ops[1] == GET_VLAN);
    assert(graph_find_node(g, "wan.7")->state == NODE_FAILED);
    graph_destroy(g);
    wrong_vid = false;

    vlan_index = 0;
    fail_create = true;
    g = load_vlan();
    graph_evaluate(g);
    assert(count == 2 && ops[1] == CREATE_VLAN);
    vlan = graph_find_node(g, "wan.7");
    assert(vlan->state == NODE_FAILED && vlan->action_errno == EPERM);
    assert(vlan->action_vid == 7 && !strcmp(vlan->action_operation, "vlan_create"));
    graph_evaluate(g);
    assert(count == 2);
    graph_destroy(g);

    reject_config("{\"id\":\"v\",\"type\":\"vlan\",\"vid\":7}");
    reject_config("{\"id\":\"v\",\"type\":\"vlan\",\"parent\":\"missing\",\"vid\":7}");
    reject_config("{\"id\":\"v\",\"type\":\"vlan\",\"parent\":\"v\",\"vid\":7}");
    reject_config("{\"id\":\"v\",\"type\":\"vlan\",\"parent\":\"wan\",\"vid\":4095}");
    reject_config("{\"id\":\"v\",\"type\":\"vlan\",\"parent\":\"wan\",\"vid\":4294967303}");
    reject_config("{\"id\":\"a\",\"type\":\"vlan\",\"parent\":\"b\",\"vid\":7},"
                  "{\"id\":\"b\",\"type\":\"vlan\",\"parent\":\"a\",\"vid\":8}");
    puts("basic VLAN: OK");
    return 0;
}
