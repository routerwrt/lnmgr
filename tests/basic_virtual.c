/* Native dummy/veth creation, adoption, graph intent and lifecycle. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <linux/can/vxcan.h>

#include "config.h"
#include "graph.h"
#include "kernel/kernel_virtual.h"

struct link {
    const char *name;
    const char *kind;
    unsigned int index, peer;
    bool remote, up;
};
static struct link links[] = {
    { .name = "dummy0", .kind = "dummy" },
    { .name = "veth0", .kind = "veth" },
    { .name = "veth1", .kind = "veth" },
    { .name = "vcan0", .kind = "vcan" },
    { .name = "vxcan0", .kind = "vxcan" },
    { .name = "vxcan1", .kind = "vxcan" },
};
static unsigned int creates, ups, gets, attaches;
static int ack_error, create_error;
static struct link *query;

unsigned int __wrap_if_nametoindex(const char *id);
int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
int __wrap_close(int fd);
int __real_close(int fd);
int __wrap_kernel_bridge_create(const char *br, bool filtering);
int __wrap_kernel_bridge_add_port(const char *br, const char *port);

static struct link *by_name(const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (!strcmp(links[i].name, name))
            return &links[i];
    return NULL;
}
static struct link *by_index(unsigned int index)
{
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (links[i].index && links[i].index == index)
            return &links[i];
    return NULL;
}
unsigned int __wrap_if_nametoindex(const char *id)
{
    struct link *l = by_name(id);
    if (l && l->index)
        return l->index;
    if (!strcmp(id, "br-test"))
        return 10;
    errno = ENODEV;
    return 0;
}
int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) && protocol == NETLINK_ROUTE);
    return 12345;
}
int __wrap_close(int fd)
{
    return fd == 12345 ? 0 : __real_close(fd);
}
static struct rtattr *attr(struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    assert(!"missing netlink attribute");
    return NULL;
}
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen)
{
    (void)flags; (void)addr; (void)addrlen;
    assert(fd == 12345);
    const struct nlmsghdr *nh = buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    assert(nh->nlmsg_len == len);
    query = NULL;
    ack_error = 0;
    if (nh->nlmsg_type == RTM_GETLINK) {
        query = by_index(ifi->ifi_index);
        assert(query);
        gets++;
    } else {
        assert(nh->nlmsg_type == RTM_NEWLINK && (nh->nlmsg_flags & NLM_F_ACK));
        if (nh->nlmsg_flags & NLM_F_CREATE) {
            assert(nh->nlmsg_flags & NLM_F_EXCL);
            struct rtattr *a = IFLA_RTA(ifi);
            int alen = IFLA_PAYLOAD(nh);
            struct link *l = by_name(RTA_DATA(attr(a, alen, IFLA_IFNAME)));
            assert(l && !l->index);
            struct rtattr *info = attr(a, alen, IFLA_LINKINFO);
            const char *kind = RTA_DATA(attr(RTA_DATA(info), RTA_PAYLOAD(info),
                                             IFLA_INFO_KIND));
            assert(!strcmp(kind, l->kind));
            creates++;
            ack_error = create_error;
            if (!strcmp(kind, "veth") || !strcmp(kind, "vxcan")) {
                struct rtattr *d = attr(RTA_DATA(info), RTA_PAYLOAD(info),
                                        IFLA_INFO_DATA);
                struct rtattr *p = attr(RTA_DATA(d), RTA_PAYLOAD(d),
                    !strcmp(kind, "vxcan") ? VXCAN_INFO_PEER : VETH_INFO_PEER);
                assert(RTA_PAYLOAD(p) >= sizeof(struct ifinfomsg));
                struct ifinfomsg *pifi = RTA_DATA(p);
                assert(!pifi->ifi_index && !pifi->ifi_flags);
                struct link *other = by_name(RTA_DATA(attr(IFLA_RTA(pifi),
                    RTA_PAYLOAD(p) - NLMSG_ALIGN(sizeof(*pifi)), IFLA_IFNAME)));
                assert(other && other != l && !other->index);
                if (!ack_error) {
                    l->index = 2 + (unsigned int)(l - links);
                    other->index = 2 + (unsigned int)(other - links);
                    l->peer = other->index;
                    other->peer = l->index;
                }
            } else if (!ack_error) {
                l->index = 2 + (unsigned int)(l - links);
            }
        } else {
            assert((ifi->ifi_change & IFF_UP) && (ifi->ifi_flags & IFF_UP));
            struct link *l = by_index(ifi->ifi_index);
            if (l)
                l->up = true;
            else
                assert(ifi->ifi_index == 10);
            ups++;
        }
    }
    return (ssize_t)len;
}
static struct rtattr *put(struct nlmsghdr *nh, unsigned short type,
                           const void *data, size_t size)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    if (size)
        memcpy(RTA_DATA(a), data, size);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == 12345 && len >= 256);
    memset(buf, 0, 256);
    struct nlmsghdr *nh = buf;
    if (query) {
        nh->nlmsg_type = RTM_NEWLINK;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
        struct ifinfomsg *ifi = NLMSG_DATA(nh);
        ifi->ifi_index = query->index;
        if (query->peer)
            put(nh, IFLA_LINK, &query->peer, sizeof(query->peer));
        if (query->remote) {
            int netnsid = 0;
            put(nh, IFLA_LINK_NETNSID, &netnsid, sizeof(netnsid));
        }
        struct rtattr *info = put(nh, IFLA_LINKINFO, NULL, 0);
        put(nh, IFLA_INFO_KIND, query->kind, strlen(query->kind) + 1);
        info->rta_len = (char *)nh + nh->nlmsg_len - (char *)info;
    } else {
        nh->nlmsg_type = NLMSG_ERROR;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
        ((struct nlmsgerr *)NLMSG_DATA(nh))->error = ack_error;
    }
    return nh->nlmsg_len;
}
int __wrap_kernel_bridge_create(const char *br, bool filtering)
{
    assert(!strcmp(br, "br-test") && !filtering);
    return 0;
}
int __wrap_kernel_bridge_add_port(const char *br, const char *port)
{
    assert(!strcmp(br, "br-test"));
    assert(__wrap_if_nametoindex(port));
    attaches++;
    return 0;
}

static struct graph *load_config(const char *nodes)
{
    char path[] = "/tmp/lnmgr-virtual-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fprintf(f, "{\"version\":1,\"nodes\":[%s]}", nodes);
    assert(fclose(f) == 0);
    struct graph *g = graph_create();
    assert(g);
    int ret = config_load_file(g, path);
    unlink(path);
    if (ret || graph_prepare(g)) {
        graph_destroy(g);
        return NULL;
    }
    return g;
}

#define DUMMY "{\"id\":\"dummy0\",\"type\":\"dummy\",\"enabled\":true,\"auto\":true}"
#define VETH0 "{\"id\":\"veth0\",\"type\":\"veth\",\"peer\":\"veth1\",\"enabled\":true,\"auto\":true}"
#define VETH1 "{\"id\":\"veth1\",\"type\":\"veth\",\"peer\":\"veth0\",\"enabled\":true,\"auto\":true}"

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
    struct graph *g = load_config(DUMMY "," VETH0 "," VETH1);
    assert(g && !creates && !gets && !ups);
    graph_evaluate(g);
    assert(creates == 2 && ups == 3 && gets == 2);
    assert(links[0].up && links[1].up && links[2].up);
    graph_evaluate(g);
    assert(creates == 2 && ups == 3 && gets == 2);
    FILE *saved = tmpfile();
    assert(saved && !graph_save_json(g, fileno(saved)));
    rewind(saved);
    char json[2048];
    assert(fgets(json, sizeof(json), saved));
    assert(strstr(json, "\"peer\": \"veth0\"") && strstr(json, "\"peer\": \"veth1\""));
    fclose(saved);
    graph_destroy(g);

    /* Restart validates actual type and both peer ifindexes. */
    g = load_config(DUMMY "," VETH0 "," VETH1);
    assert(g);
    graph_evaluate(g);
    assert(creates == 2 && ups == 6 && gets == 7);
    graph_destroy(g);
    links[0].kind = "bridge";
    assert(kernel_dummy_create("dummy0") == -EINVAL);
    links[0].kind = "dummy";
    links[2].remote = true;
    assert(kernel_veth_create("veth0", "veth1") == -EINVAL);
    links[2].remote = false;
    links[2].peer = 99;
    assert(kernel_veth_create("veth0", "veth1") == -EINVAL);
    links[2].peer = links[1].index;
    links[1].index = 0;
    assert(kernel_veth_create("veth0", "veth1") == -EEXIST);
    assert(kernel_veth_create("veth1", "veth0") == -EINVAL);
    links[2].index = 0;
    links[0].index = 0;
    assert(creates == 2 && ups == 6);

    /* A passive peer is not raised merely because its mate is created. */
    g = load_config(VETH0 ",{\"id\":\"veth1\",\"type\":\"veth\",\"peer\":\"veth0\",\"enabled\":true,\"auto\":false}");
    assert(g);
    links[2].up = false;
    graph_evaluate(g);
    assert(creates == 3 && ups == 7 && !links[2].up);
    assert(!graph_find_node(g, "veth1")->activated);
    assert(config_add_node_json(g, "{\"id\":\"other\",\"type\":\"veth\",\"peer\":\"veth1\"}") < 0);
    assert(config_replace_node_json(g, "{\"id\":\"veth0\",\"type\":\"veth\",\"peer\":\"other\"}") < 0);
    assert(!config_replace_node_json(g, VETH1));
    graph_evaluate(g);
    assert(creates == 3 && ups == 8 && links[2].up);
    struct node *n = graph_find_node(g, "veth0");
    node_on_absent(n);
    links[1].index = links[2].index = 0;
    node_on_absent(graph_find_node(g, "veth1"));
    graph_evaluate(g);
    assert(creates == 3 && ups == 8);
    assert(!graph_del_node(g, "veth0"));
    assert(!graph_find_node(g, "veth0"));
    graph_destroy(g);

    /* Kernel creation failures are sticky and retain the operation. */
    g = load_config(DUMMY);
    assert(g);
    create_error = -EOPNOTSUPP;
    graph_evaluate(g);
    n = graph_find_node(g, "dummy0");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP);
    assert(!strcmp(n->action_operation, "dummy_create"));
    graph_evaluate(g);
    assert(creates == 4 && ups == 8);
    graph_destroy(g);
    create_error = 0;

    /* Bridge port topology must not discard the virtual materializer. */
    g = load_config("{\"id\":\"br-test\",\"type\":\"bridge\",\"enabled\":true,\"auto\":true},"
                    "{\"id\":\"dummy0\",\"type\":\"dummy\",\"master\":\"br-test\",\"enabled\":true,\"auto\":true}");
    assert(g);
    graph_evaluate(g);
    assert(creates == 5 && attaches == 1 && links[0].up);
    graph_destroy(g);

    /* A single declared veth can create a peer outside the graph and be
     * attached to a bridge in that same activation. Deleting its intent
     * does not delete either kernel endpoint. */
    g = load_config("{\"id\":\"br-test\",\"type\":\"bridge\",\"enabled\":true,\"auto\":true},"
                    "{\"id\":\"veth0\",\"type\":\"veth\",\"peer\":\"veth1\",\"master\":\"br-test\",\"enabled\":true,\"auto\":true}");
    assert(g);
    links[2].up = false;
    graph_evaluate(g);
    assert(creates == 6 && attaches == 2 && links[1].up && !links[2].up);
    assert(!graph_find_node(g, "veth1"));
    assert(!graph_del_node(g, "veth0"));
    assert(links[1].index && links[2].index);
    graph_destroy(g);

    assert(!load_config("{\"id\":\"veth0\",\"type\":\"veth\"}"));
    assert(!load_config("{\"id\":\"veth0\",\"type\":\"veth\",\"peer\":\"veth0\"}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"peer\":\"veth0\"}"));
    assert(!load_config("{\"id\":\"veth0\",\"type\":\"veth\",\"peer\":\"bad%0\"}"));
    assert(!load_config("{\"id\":\"0123456789abcdef\",\"type\":\"dummy\"}"));
    assert(!load_config(VETH0 ",{\"id\":\"veth1\",\"type\":\"dummy\"}"));
    assert(!load_config(VETH0 ",{\"id\":\"veth1\",\"type\":\"veth\",\"peer\":\"other\"}"));
    assert(!load_config(VETH0 ",{\"id\":\"other\",\"type\":\"veth\",\"peer\":\"veth1\"}"));
    puts("basic dummy/veth: OK");

    /* Same virtual pair machinery, separate kernel kind and peer UAPI. */
#define VCAN "{\"id\":\"vcan0\",\"type\":\"vcan\",\"enabled\":true,\"auto\":true}"
#define VX0 "{\"id\":\"vxcan0\",\"type\":\"vxcan\",\"peer\":\"vxcan1\",\"enabled\":true,\"auto\":true}"
#define VX1 "{\"id\":\"vxcan1\",\"type\":\"vxcan\",\"peer\":\"vxcan0\",\"enabled\":true,\"auto\":true}"
    unsigned int previous = creates;
    g = load_config(VCAN "," VX0 "," VX1);
    assert(g);
    graph_evaluate(g);
    assert(creates == previous + 2 && links[3].up && links[4].up && links[5].up);
    assert(links[4].peer == links[5].index && links[5].peer == links[4].index);
    graph_destroy(g);
    g = load_config(VCAN "," VX0 "," VX1);
    assert(g);
    graph_evaluate(g);
    assert(creates == previous + 2);
    assert(graph_find_node(g, "vxcan0")->activated && graph_find_node(g, "vxcan1")->activated);
    assert(!graph_del_node(g, "vxcan0") && links[4].index && links[5].index);
    graph_destroy(g);
    assert(kernel_vcan_create("vxcan0") == -EINVAL);
    assert(kernel_vxcan_create("vxcan0", "veth0") == -EINVAL);
    links[5].remote = true;
    assert(kernel_vxcan_create("vxcan0", "vxcan1") == -EINVAL);
    links[5].remote = false;
    links[5].peer = 99;
    assert(kernel_vxcan_create("vxcan0", "vxcan1") == -EINVAL);
    links[4].index = links[5].index = 0;
    links[4].up = links[5].up = false;
    g = load_config(VX0 ",{\"id\":\"vxcan1\",\"type\":\"vxcan\",\"peer\":\"vxcan0\",\"auto\":false,\"enabled\":true}");
    assert(g);
    graph_evaluate(g);
    assert(creates == previous + 3 && links[4].up && !links[5].up);
    assert(!graph_find_node(g, "vxcan1")->activated);
    node_on_absent(graph_find_node(g, "vxcan0"));
    node_on_absent(graph_find_node(g, "vxcan1"));
    links[4].index = links[5].index = 0;
    graph_evaluate(g);
    assert(creates == previous + 3);
    graph_destroy(g);
    assert(!load_config("{\"id\":\"vxcan0\",\"type\":\"vxcan\"}"));
    assert(!load_config("{\"id\":\"vxcan0\",\"type\":\"vxcan\",\"peer\":\"vxcan0\"}"));
    assert(!load_config(VX0 ",{\"id\":\"vxcan1\",\"type\":\"veth\",\"peer\":\"vxcan0\"}"));
    assert(!load_config(VX0 ",{\"id\":\"vxcan1\",\"type\":\"ethernet\"}"));
    assert(!load_config(VX0 ",{\"id\":\"other\",\"type\":\"vxcan\",\"peer\":\"vxcan1\"}"));
    puts("basic VCAN/VXCAN: OK");
    return 0;
}
