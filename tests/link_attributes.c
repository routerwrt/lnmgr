/* Exercise intent, action ordering, actual RTNL encoding and idempotence. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "graph.h"
#include "kernel/kernel_link_attrs.h"

enum operation { CREATE, GET, MTU, ADDRESS, ALIAS, UP };
static enum operation ops[64];
static size_t count;
static unsigned int mock_index;
static struct link_attrs observed = { .mtu = 1500, .address_known = true };
static bool getlink, up;
static int ack, fail_attr, get_error;
static const uint8_t mac[6] = { 2, 0, 0, 0, 0, 16 };

unsigned int __wrap_if_nametoindex(const char *id);
int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
int __wrap_close(int fd);
int __real_close(int fd);
int __wrap_kernel_dummy_create(const char *name);

static void record(enum operation op)
{
    assert(count < ARRAY_SIZE(ops));
    ops[count++] = op;
}
unsigned int __wrap_if_nametoindex(const char *id)
{
    assert(!strcmp(id, "dummy0"));
    if (!mock_index)
        errno = ENODEV;
    return mock_index;
}
int __wrap_kernel_dummy_create(const char *name)
{
    assert(!strcmp(name, "dummy0"));
    record(CREATE);
    mock_index = 7;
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
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen)
{
    (void)flags; (void)addr; (void)addrlen;
    assert(fd == 12345);
    const struct nlmsghdr *nh = buf;
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    assert(nh->nlmsg_len == len && ifi->ifi_index == (int)mock_index);
    getlink = nh->nlmsg_type == RTM_GETLINK;
    ack = 0;
    if (getlink) {
        record(GET);
        ack = get_error;
        return (ssize_t)len;
    }
    assert(nh->nlmsg_type == RTM_NEWLINK &&
           nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_ACK));
    if (ifi->ifi_change) {
        assert(ifi->ifi_change == IFF_UP && ifi->ifi_flags == IFF_UP);
        record(UP);
        up = true;
        return (ssize_t)len;
    }
    assert(!ifi->ifi_flags);
    int left = IFLA_PAYLOAD(nh);
    struct rtattr *a = IFLA_RTA(ifi);
    assert(RTA_OK(a, left));
    assert(left == (int)RTA_ALIGN(a->rta_len)); /* exactly one attribute */
    if (a->rta_type == fail_attr)
        ack = -EBUSY;
    switch (a->rta_type) {
    case IFLA_MTU:
        record(MTU);
        assert(RTA_PAYLOAD(a) == sizeof(observed.mtu));
        if (!ack)
            memcpy(&observed.mtu, RTA_DATA(a), sizeof(observed.mtu));
        break;
    case IFLA_ADDRESS:
        record(ADDRESS);
        assert(RTA_PAYLOAD(a) == sizeof(observed.address));
        /* Some drivers refuse all MAC writes after admin UP. */
        if (up)
            ack = -EBUSY;
        if (!ack)
            memcpy(observed.address, RTA_DATA(a), sizeof(observed.address));
        break;
    case IFLA_IFALIAS:
        record(ALIAS);
        assert(RTA_PAYLOAD(a) < sizeof(observed.alias));
        if (!ack) {
            memset(observed.alias, 0, sizeof(observed.alias));
            memcpy(observed.alias, RTA_DATA(a), RTA_PAYLOAD(a));
        }
        break;
    default:
        assert(!"unexpected attr");
    }
    return (ssize_t)len;
}
static void put(struct nlmsghdr *nh, uint16_t type, const void *v, size_t size)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    memcpy(RTA_DATA(a), v, size);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == 12345 && len >= 512);
    memset(buf, 0, 512);
    struct nlmsghdr *nh = buf;
    if (getlink && !ack) {
        nh->nlmsg_type = RTM_NEWLINK;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
        ((struct ifinfomsg *)NLMSG_DATA(nh))->ifi_index = mock_index;
        put(nh, IFLA_MTU, &observed.mtu, sizeof(observed.mtu));
        put(nh, IFLA_ADDRESS, observed.address, sizeof(observed.address));
        if (*observed.alias)
            put(nh, IFLA_IFALIAS, observed.alias, strlen(observed.alias) + 1);
    } else {
        nh->nlmsg_type = NLMSG_ERROR;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
        ((struct nlmsgerr *)NLMSG_DATA(nh))->error = ack;
    }
    return nh->nlmsg_len;
}

#define INTENT "{\"id\":\"dummy0\",\"type\":\"dummy\",\"enabled\":true,\"auto\":true," \
               "\"mtu\":1400,\"address\":\"02:00:00:00:00:10\",\"alias\":\"Test link\"}"
static struct graph *load_config(const char *nodes)
{
    char path[] = "/tmp/lnmgr-link-attrs-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fprintf(f, "{\"version\":1,\"nodes\":[%s]}", nodes);
    assert(!fclose(f));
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

static struct node *node(struct graph *g)
{
    struct node *n = graph_find_node(g, "dummy0");
    assert(n);
    return n;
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
    struct graph *g = load_config(INTENT);
    assert(g && !count);
    graph_evaluate(g);
    assert(count == 6 && ops[0] == CREATE && ops[1] == GET &&
           ops[2] == MTU && ops[3] == ADDRESS && ops[4] == ALIAS &&
           ops[5] == UP);
    assert(node(g)->activated && observed.mtu == 1400 &&
           !memcmp(observed.address, mac, sizeof(mac)) &&
           !strcmp(observed.alias, "Test link"));
    graph_evaluate(g);
    assert(count == 6);

    /* SAVE retains intent, even if a user changes the actual values. */
    observed.mtu = 1300;
    memcpy(observed.alias, "manual", sizeof("manual"));
    graph_evaluate(g);
    assert(count == 6);
    FILE *saved = tmpfile();
    assert(saved && !graph_save_json(g, fileno(saved)));
    rewind(saved);
    char json[2048];
    assert(fgets(json, sizeof(json), saved));
    assert(strstr(json, "\"mtu\": 1400") &&
           strstr(json, "\"address\": \"02:00:00:00:00:10\"") &&
           strstr(json, "\"alias\": \"Test link\"") &&
           !strstr(json, "manual"));
    fclose(saved);
    graph_destroy(g);

    /* Restart reapplies changed attributes, not the already-matching MAC. */
    g = load_config(INTENT);
    assert(g);
    count = 0;
    graph_evaluate(g);
    assert(count == 5 && ops[0] == CREATE && ops[1] == GET &&
           ops[2] == MTU && ops[3] == ALIAS && ops[4] == UP &&
           node(g)->activated);

    /* Omission preserves prior settings; explicit empty alias clears it. */
    assert(!config_replace_node_json(g, "{\"id\":\"dummy0\",\"type\":\"dummy\","
        "\"enabled\":true,\"auto\":true,\"alias\":\"\"}"));
    count = 0;
    graph_evaluate(g);
    assert(count == 4 && ops[2] == ALIAS && ops[3] == UP);
    assert(!*observed.alias && observed.mtu == 1400 &&
           !memcmp(observed.address, mac, sizeof(mac)));
    graph_destroy(g);

    /* Passive nodes are never written, even with configured attributes. */
    g = load_config("{\"id\":\"dummy0\",\"type\":\"netdev\",\"enabled\":true,"
                    "\"auto\":false,\"mtu\":1200,\"alias\":\"passive\"}");
    assert(g);
    count = 0;
    node_on_present(node(g));
    node(g)->kernel_present = true;
    graph_evaluate(g);
    assert(!count && !node(g)->activated && observed.mtu == 1400);
    graph_destroy(g);

    /* Existing-only auto node must wait for actual presence. */
    g = load_config("{\"id\":\"dummy0\",\"type\":\"netdev\",\"enabled\":true,"
                    "\"auto\":true,\"mtu\":1200}");
    assert(g);
    graph_evaluate(g);
    assert(!count);
    node_on_present(node(g));
    node(g)->kernel_present = true;
    graph_evaluate(g);
    assert(count == 2 && ops[0] == GET && ops[1] == MTU &&
           node(g)->activated && observed.mtu == 1200);
    graph_destroy(g);

    /* Failed attributes preserve errno and stop activation, with no forced down. */
    g = load_config(INTENT);
    assert(g);
    count = 0;
    fail_attr = IFLA_MTU;
    graph_evaluate(g);
    assert(count == 3 && node(g)->state == NODE_FAILED &&
           node(g)->action_errno == EBUSY &&
           !strcmp(node(g)->action_operation, "link_set_mtu"));
    graph_evaluate(g);
    assert(count == 3);
    graph_destroy(g);
    fail_attr = 0;

    g = load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"enabled\":true,"
                    "\"auto\":true,\"address\":\"02:00:00:00:00:99\"}");
    assert(g);
    count = 0;
    graph_evaluate(g);
    assert(count == 3 && node(g)->state == NODE_FAILED &&
           node(g)->action_errno == EBUSY &&
           !strcmp(node(g)->action_operation, "link_set_address") && up);
    graph_destroy(g);

    g = load_config(INTENT);
    assert(g);
    count = 0;
    get_error = -ENODEV;
    graph_evaluate(g);
    assert(count == 2 && node(g)->state == NODE_FAILED &&
           node(g)->action_errno == ENODEV &&
           !strcmp(node(g)->action_operation, "link_get"));
    graph_destroy(g);
    get_error = 0;

    /* Untouched configurations incur no extra GETLINK. */
    g = load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"enabled\":true,\"auto\":true}");
    assert(g);
    count = 0;
    graph_evaluate(g);
    assert(count == 2 && ops[0] == CREATE && ops[1] == UP);
    graph_destroy(g);

    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"mtu\":0}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"mtu\":-1}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"mtu\":2147483648}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"mtu\":\"1400\"}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"address\":\"02:00:00:00:00:gg\"}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"address\":\"192.0.2.1/24\"}"));
    assert(!load_config("{\"id\":\"svc\",\"type\":\"monitor\",\"alias\":\"wrong type\"}"));
    assert(!load_config("{\"id\":\"dummy0\",\"type\":\"dummy\",\"alias\":true}"));
    char alias[LINK_ALIAS_SIZE+1], config[512];
    memset(alias, 'x', sizeof(alias)-1);
    alias[sizeof(alias)-1] = '\0';
    snprintf(config, sizeof(config), "{\"id\":\"dummy0\",\"type\":\"dummy\",\"alias\":\"%s\"}", alias);
    assert(!load_config(config));
    alias[LINK_ALIAS_SIZE-1] = '\0';
    snprintf(config, sizeof(config), "{\"id\":\"dummy0\",\"type\":\"dummy\",\"alias\":\"%s\"}", alias);
    g = load_config(config);
    assert(g);
    graph_destroy(g);

    /* A runtime ADD accepts the same attributes; the largest legal alias
     * is encoded without truncation. */
    g = graph_create();
    assert(g && !graph_prepare(g));
    snprintf(config, sizeof(config),
             "{\"id\":\"dummy0\",\"type\":\"dummy\",\"enabled\":true,"
             "\"auto\":true,\"alias\":\"%s\"}", alias);
    assert(!config_add_node_json(g, config));
    count = 0;
    graph_evaluate(g);
    assert(count == 4 && ops[2] == ALIAS &&
           !strcmp(observed.alias, alias));
    assert(!config_replace_node_json(g, "{\"id\":\"dummy0\",\"type\":\"dummy\","
        "\"enabled\":true,\"auto\":true,\"alias\":\"changed\"}"));
    count = 0;
    fail_attr = IFLA_IFALIAS;
    graph_evaluate(g);
    assert(count == 3 && node(g)->action_errno == EBUSY &&
           !strcmp(node(g)->action_operation, "link_set_alias") &&
           !strcmp(observed.alias, alias));
    graph_destroy(g);

    puts("generic link attributes: OK");
    return 0;
}
