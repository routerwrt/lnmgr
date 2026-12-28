/* Exercise actual route netlink encoding and exclusive-add/idempotence.
 * All kernel calls are wrapped; no privileges or real netdevs needed. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "graph.h"
#include "features/features_route.h"
#include "link_observation.h"
#include "socket.h"

static unsigned int up[16], addresses[16], routes[16], dumps;
static int route_error;
static unsigned int error_index, error_call;
enum mismatch {
    EXACT, WRONG_TABLE, WRONG_DEV, WRONG_METRIC, WRONG_GATEWAY,
    WRONG_PREFIX, WRONG_SCOPE, WRONG_TYPE, MULTIPATH, INTERRUPTED,
    TRUNCATED, NO_ROUTE, DUMP_ERROR, WRONG_SRC, WRONG_ONLINK, NO_SRC,
};
static enum mismatch mismatch;
static union { struct nlmsghdr align; char data[256]; } last_route;
static int dump_pair[2];
static bool dump_sent;

unsigned int __wrap_if_nametoindex(const char *id);
int __wrap_kernel_link_set_updown(const char *id, bool enabled);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);

unsigned int __wrap_if_nametoindex(const char *id)
{
    if (!strcmp(id, "wan")) return 2;
    if (!strcmp(id, "ppp0")) return 9;
    if (!strcmp(id, "fail")) return 10;
    if (!strcmp(id, "passive")) return 11;
    errno = ENODEV;
    return 0;
}

int __wrap_kernel_link_set_updown(const char *id, bool enabled)
{
    unsigned int index = __wrap_if_nametoindex(id);
    assert(index && enabled);
    up[index]++;
    return 0;
}

static struct rtattr *find_attr(struct nlmsghdr *nh, int type)
{
    struct rtmsg *m = NLMSG_DATA(nh);
    int len = RTM_PAYLOAD(nh);
    for (struct rtattr *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if (a->rta_type == type)
            return a;
    return NULL;
}

static uint32_t u32_attr(struct nlmsghdr *nh, int type)
{
    struct rtattr *a = find_attr(nh, type);
    uint32_t v = 0;
    if (a) {
        assert(RTA_PAYLOAD(a) == sizeof(v));
        memcpy(&v, RTA_DATA(a), sizeof(v));
    }
    return v;
}

static void check_ip(struct nlmsghdr *nh, int attr, const char *text, int family)
{
    struct rtattr *a = find_attr(nh, attr);
    if (!text) {
        assert(!a);
        return;
    }
    uint8_t bytes[16];
    assert(inet_pton(family, text, bytes) == 1);
    size_t size = family == AF_INET ? 4 : 16;
    assert(a && RTA_PAYLOAD(a) == size && !memcmp(RTA_DATA(a), bytes, size));
}

static bool check_graph_order;

int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL));
    if (nh->nlmsg_type == RTM_NEWADDR) {
        struct ifaddrmsg *ifa = NLMSG_DATA(nh);
        assert(up[ifa->ifa_index] && !routes[ifa->ifa_index]);
        addresses[ifa->ifa_index]++;
        return 0;
    }
    assert(nh->nlmsg_type == RTM_NEWROUTE);
    struct rtmsg *m = NLMSG_DATA(nh);
    assert(m->rtm_protocol == RTPROT_STATIC &&
           m->rtm_type == RTN_UNICAST && !m->rtm_src_len && !m->rtm_tos);
    unsigned int index = u32_attr(nh, RTA_OIF);
    assert(index > 0 && index < ARRAY_SIZE(routes));
    unsigned int call = ++routes[index];
    if (check_graph_order && index == 2) {
        assert(up[index] && addresses[index] == 2);
        if (call % 4 == 1) {
            assert(m->rtm_family == AF_INET && !m->rtm_dst_len &&
                   m->rtm_scope == RT_SCOPE_UNIVERSE);
            check_ip(nh, RTA_DST, NULL, AF_INET);
            check_ip(nh, RTA_GATEWAY, "192.0.2.1", AF_INET);
            assert(u32_attr(nh, RTA_PRIORITY) == 100);
            assert(m->rtm_table == RT_TABLE_UNSPEC &&
                   u32_attr(nh, RTA_TABLE) == 1000 && (m->rtm_flags & RTNH_F_ONLINK));
            check_ip(nh, RTA_PREFSRC, "192.0.2.2", AF_INET);
        } else if (call % 4 == 2) {
            assert(m->rtm_family == AF_INET && m->rtm_dst_len == 24 &&
                   m->rtm_scope == RT_SCOPE_LINK);
            check_ip(nh, RTA_DST, "198.51.100.0", AF_INET);
            check_ip(nh, RTA_GATEWAY, NULL, AF_INET);
            assert(!find_attr(nh, RTA_PRIORITY));
        } else if (call % 4 == 3) {
            assert(m->rtm_family == AF_INET6 && !m->rtm_dst_len &&
                   m->rtm_scope == RT_SCOPE_UNIVERSE);
            check_ip(nh, RTA_DST, NULL, AF_INET6);
            check_ip(nh, RTA_GATEWAY, "fe80::1", AF_INET6);
            assert(u32_attr(nh, RTA_PRIORITY) == LNMGR_IPV6_ROUTE_METRIC_DEFAULT);
        } else {
            assert(m->rtm_family == AF_INET6 && m->rtm_dst_len == 64 &&
                   m->rtm_scope == RT_SCOPE_UNIVERSE);
            check_ip(nh, RTA_DST, "2001:db8:8::", AF_INET6);
            check_ip(nh, RTA_GATEWAY, NULL, AF_INET6);
            assert(u32_attr(nh, RTA_PRIORITY) == UINT32_MAX);
        }
    }

    assert(nh->nlmsg_len <= sizeof(last_route.data));
    memcpy(last_route.data, nh, nh->nlmsg_len);
    if (index == error_index && (!error_call || call == error_call))
        return route_error;
    return 0;
}

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) && protocol == NETLINK_ROUTE);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, dump_pair) == 0);
    dump_sent = false;
    dumps++;
    return dump_pair[0];
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen)
{
    (void)flags;
    const struct nlmsghdr *nh = buf;
    const struct rtmsg *m = NLMSG_DATA(nh);
    assert(fd == dump_pair[0] && nh->nlmsg_type == RTM_GETROUTE &&
           nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_DUMP) &&
           nh->nlmsg_seq == 1 && nh->nlmsg_len == len);
    assert(addrlen == sizeof(struct sockaddr_nl) &&
           ((const struct sockaddr_nl *)addr)->nl_pid == 0);
    assert(m->rtm_family == ((struct rtmsg *)NLMSG_DATA(&last_route.align))->rtm_family);
    dump_sent = true;
    return len;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    (void)flags;
    assert(fd == dump_pair[0] && dump_sent);
    dump_sent = false;
    close(dump_pair[1]);
    *(struct sockaddr_nl *)msg->msg_name = (struct sockaddr_nl){ .nl_family = AF_NETLINK };
    if (mismatch == DUMP_ERROR) {
        errno = EIO;
        return -1;
    }
    char *buf = msg->msg_iov->iov_base;
    size_t len = 0;
    if (mismatch != NO_ROUTE) {
        struct nlmsghdr *nh = (void *)buf;
        memcpy(nh, last_route.data, last_route.align.nlmsg_len);
        nh->nlmsg_seq = 1;
        nh->nlmsg_flags = NLM_F_MULTI;
        struct rtmsg *m = NLMSG_DATA(nh);
        m->rtm_protocol = RTPROT_BOOT; /* different ownership is fine */
        if (mismatch == WRONG_TABLE) {
            struct rtattr *table = find_attr(nh, RTA_TABLE);
            if (table)
                *(uint32_t *)RTA_DATA(table) ^= 1;
            else
                m->rtm_table ^= 1;
        }
        if (mismatch == WRONG_SRC)
            ((uint8_t *)RTA_DATA(find_attr(nh, RTA_PREFSRC)))[0] ^= 1;
        if (mismatch == NO_SRC)
            find_attr(nh, RTA_PREFSRC)->rta_type = RTA_UNSPEC;
        if (mismatch == WRONG_ONLINK)
            m->rtm_flags ^= RTNH_F_ONLINK;
        if (mismatch == WRONG_PREFIX) m->rtm_dst_len++;
        if (mismatch == WRONG_SCOPE) m->rtm_scope = RT_SCOPE_LINK;
        if (mismatch == WRONG_TYPE) m->rtm_type = RTN_BLACKHOLE;
        if (mismatch == WRONG_DEV)
            *(uint32_t *)RTA_DATA(find_attr(nh, RTA_OIF)) = 99;
        if (mismatch == WRONG_METRIC)
            *(uint32_t *)RTA_DATA(find_attr(nh, RTA_PRIORITY)) = 55;
        if (mismatch == WRONG_GATEWAY)
            ((uint8_t *)RTA_DATA(find_attr(nh, RTA_GATEWAY)))[0] ^= 1;
        if (mismatch == MULTIPATH)
            find_attr(nh, RTA_OIF)->rta_type = RTA_MULTIPATH;
        len = NLMSG_ALIGN(nh->nlmsg_len);
    }
    struct nlmsghdr *done = (void *)(buf + len);
    memset(done, 0, NLMSG_SPACE(sizeof(int)));
    done->nlmsg_len = NLMSG_LENGTH(sizeof(int));
    done->nlmsg_type = NLMSG_DONE;
    done->nlmsg_seq = 1;
    if (mismatch == INTERRUPTED)
        done->nlmsg_flags = NLM_F_DUMP_INTR;
    if (mismatch == TRUNCATED)
        msg->msg_flags |= MSG_TRUNC;
    return len + NLMSG_ALIGN(done->nlmsg_len);
}

static struct graph *load(const char *nodes, bool valid)
{
    char path[] = "/tmp/lnmgr-routes-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
    struct graph *g = graph_create();
    assert(g);
    int ret = config_load_file(g, path);
    unlink(path);
    if (!ret)
        ret = graph_prepare(g);
    assert((ret == 0) == valid);
    if (!valid) {
        graph_destroy(g);
        return NULL;
    }
    graph_init_presence(g);
    return g;
}

static void test_invalid(void)
{
    const char *bad[] = {
        "\"default\"", "[{}]", "[{\"via\":\"192.0.2.1\"}]",
        "[{\"dst\":\"default\"}]",
        "[{\"dst\":\"192.0.2.1/24\"}]", "[{\"dst\":\"192.0.2.0/33\"}]",
        "[{\"dst\":\"2001:db8::1/64\"}]", "[{\"dst\":\"fd00::/129\"}]",
        "[{\"dst\":\"default\",\"via\":\"::\"}]",
        "[{\"dst\":\"default\",\"via\":\"192.0.2.1/24\"}]",
        "[{\"dst\":\"0.0.0.0/0\",\"via\":\"fe80::1\"}]",
        "[{\"dst\":\"::/0\",\"via\":\"192.0.2.1\"}]",
        "[{\"dst\":\"0.0.0.0/0\",\"metric\":-1}]",
        "[{\"dst\":\"0.0.0.0/0\",\"metric\":4294967296}]",
        "[{\"dst\":\"::/0\",\"metric\":1.2}]",
        "[{\"dst\":\"::/0\",\"table\":0}]",
        "[{\"dst\":\"::/0\",\"table\":4294967296}]",
        "[{\"dst\":\"::/0\",\"table\":-1}]",
        "[{\"dst\":\"::/0\",\"table\":\"main\"}]",
        "[{\"dst\":\"::/0\",\"src\":\"192.0.2.1\"}]",
        "[{\"dst\":\"0.0.0.0/0\",\"src\":\"0.0.0.0\"}]",
        "[{\"dst\":\"::/0\",\"src\":\"fd00::1/64\"}]",
        "[{\"dst\":\"::/0\",\"onlink\":true}]",
        "[{\"dst\":\"::/0\",\"onlink\":1}]",
        "[{\"dst\":\"::/0\",\"table\":254},{\"dst\":\"::/0\"}]",
        "[{\"dst\":\"::/0\",\"dev\":\"wan\"}]",
        "[{\"dst\":\"default\",\"via\":\"192.0.2.1\"},{\"dst\":\"0.0.0.0/0\",\"via\":\"192.0.2.2\"}]",
        "[{\"dst\":\"::/0\"},{\"dst\":\"::/0\",\"metric\":1024}]",
    };
    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        char node[512];
        snprintf(node, sizeof(node),
                 "{\"id\":\"wan\",\"type\":\"ethernet\",\"routes\":%s}", bad[i]);
        load(node, false);
    }
    load("{\"id\":\"svc\",\"type\":\"dhcp-client\",\"routes\":[{\"dst\":\"::/0\"}]}", false);
    struct graph *g = load("{\"id\":\"wan\",\"type\":\"ethernet\",\"routes\":["
        "{\"dst\":\"192.0.2.5\"},{\"dst\":\"192.0.2.5\",\"metric\":100},"
        "{\"dst\":\"2001:db8::5\"},{\"dst\":\"::/0\"},{\"dst\":\"::/0\",\"table\":4294967295}]}", true);
    const struct feat_routes *f = (void *)node_feature_find(g->nodes, FEAT_ROUTES);
    assert(f->routes[0].dst.prefixlen == 32 && f->routes[2].dst.prefixlen == 128);
    assert(f->routes[3].table == RT_TABLE_MAIN && f->routes[4].table == UINT32_MAX);
    graph_destroy(g);
}

static void test_existing(void)
{
    struct ip_route r = { .has_via = true, .metric = 100, .table = RT_TABLE_MAIN };
    assert(ip_address_parse("0.0.0.0/0", &r.dst, true) == 0);
    assert(inet_pton(AF_INET, "192.0.2.1", r.via) == 1);
    error_index = 2;
    route_error = -EEXIST;
    for (mismatch = EXACT; mismatch <= DUMP_ERROR; mismatch++) {
        assert(kernel_route_add("wan", &r) == (mismatch == EXACT ? 0 : -EEXIST));
    }
    assert(dumps == DUMP_ERROR + 1);
    mismatch = EXACT;
    assert(ip_address_parse("::/0", &r.dst, true) == 0);
    assert(inet_pton(AF_INET6, "fe80::1", r.via) == 1);
    r.metric = LNMGR_IPV6_ROUTE_METRIC_DEFAULT;
    assert(kernel_route_add("wan", &r) == 0);
    r.has_via = false;
    assert(ip_address_parse("198.51.100.0/24", &r.dst, true) == 0);
    r.metric = 0;
    assert(kernel_route_add("wan", &r) == 0);
    /* Both table encodings, preferred source and onlink must survive
     * an exclusive add followed by exact EEXIST compatibility checking. */
    for (unsigned int family = AF_INET; ; family = AF_INET6) {
        memset(&r, 0, sizeof(r));
        r.has_via = r.has_src = r.onlink = true;
        r.metric = 100;
        r.table = family == AF_INET ? 100 : 1000;
        const char *dst = family == AF_INET ? "0.0.0.0/0" : "::/0";
        const char *via = family == AF_INET ? "198.51.100.1" : "2001:db8:20::1";
        const char *src = family == AF_INET ? "192.0.2.2" : "2001:db8:7::2";
        assert(ip_address_parse(dst, &r.dst, true) == 0);
        assert(inet_pton(family, via, r.via) == 1 && inet_pton(family, src, r.src) == 1);
        mismatch = EXACT;
        assert(kernel_route_add("wan", &r) == 0);
        struct rtmsg *m = NLMSG_DATA(&last_route.align);
        assert(m->rtm_flags & RTNH_F_ONLINK);
        assert(m->rtm_table == (family == AF_INET ? 100 : RT_TABLE_UNSPEC));
        assert(u32_attr(&last_route.align, RTA_TABLE) == (family == AF_INET ? 0u : 1000u));
        check_ip(&last_route.align, RTA_PREFSRC, src, family);
        check_ip(&last_route.align, RTA_GATEWAY, via, family);
        enum mismatch incompatible[] = { WRONG_TABLE, WRONG_SRC, WRONG_ONLINK, NO_SRC };
        for (size_t j = 0; j < ARRAY_SIZE(incompatible); j++) {
            mismatch = incompatible[j];
            assert(kernel_route_add("wan", &r) == -EEXIST);
        }
        if (family == AF_INET6)
            break;
    }
    mismatch = EXACT;
    route_error = -ENETUNREACH;
    unsigned int before = dumps;
    assert(kernel_route_add("wan", &r) == -ENETUNREACH && dumps == before);
    memset(routes, 0, sizeof(routes));
    error_index = 0;
}

static void test_graph(void)
{
    struct graph *g = load(
        "{\"id\":\"wan\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":true,"
        "\"addresses\":[\"192.0.2.2/24\",\"2001:db8:7::2/64\"],\"routes\":["
        "{\"dst\":\"default\",\"via\":\"192.0.2.1\",\"metric\":100,\"table\":1000,\"src\":\"192.0.2.2\",\"onlink\":true},"
        "{\"dst\":\"198.51.100.0/24\"},"
        "{\"dst\":\"default\",\"via\":\"fe80::1\"},"
        "{\"dst\":\"2001:db8:8::/64\",\"metric\":4294967295}]},"
        "{\"id\":\"ppp0\",\"type\":\"ppp\",\"enabled\":true,\"auto\":true,"
        "\"routes\":[{\"dst\":\"192.0.2.0/24\"}]},"
        "{\"id\":\"passive\",\"type\":\"ethernet\",\"enabled\":true,"
        "\"routes\":[{\"dst\":\"::/0\"}]},"
        "{\"id\":\"fail\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":true,"
        "\"routes\":[{\"dst\":\"198.51.100.0/24\"},"
        "{\"dst\":\"default\",\"via\":\"192.0.2.1\"},"
        "{\"dst\":\"::/0\"}]}", true);

    check_graph_order = true;
    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "fail", 10, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "passive", 11, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    error_index = 10;
    error_call = 2;
    route_error = -ENETUNREACH;
    graph_evaluate(g);
    assert(routes[2] == 4 && routes[9] == 0 && routes[10] == 2 && routes[11] == 0);
    struct node *wan = graph_find_node(g, "wan");
    assert(wan->activated && wan->state == NODE_WAITING);
    struct node *fail = graph_find_node(g, "fail");
    assert(!fail->activated && fail->state == NODE_FAILED &&
           fail->action_errno == ENETUNREACH &&
           !strcmp(fail->action_operation, "route_add") && fail->action_route);

    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    const char cmd[] = "STATUS fail\n";
    assert(write(pair[0], cmd, sizeof(cmd)-1) == (ssize_t)(sizeof(cmd)-1));
    shutdown(pair[0], SHUT_WR);
    assert(socket_handle_client(pair[1], g) == SOCKET_CLOSE);
    close(pair[1]);
    char status[1024] = {0};
    assert(read(pair[0], status, sizeof(status)-1) > 0 &&
           strstr(status, "\"operation\": \"route_add\"") &&
           strstr(status, "\"route\": { \"dst\": \"0.0.0.0/0\", \"via\": \"192.0.2.1\""));
    close(pair[0]);

    observe_link(g, "ppp0", 9, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(routes[9] == 1 && !up[9] && graph_find_node(g, "ppp0")->activated);
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    observe_link(g, "wan", 2, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(routes[2] == 4); /* carrier changes are not new activation */
    observe_link(g, "ppp0", 9, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    observe_link(g, "ppp0", 9, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(routes[9] == 2 && !up[9]);

    char path[] = "/tmp/lnmgr-saved-routes-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && graph_save_json(g, fd) == 0);
    close(fd);
    struct graph *saved = graph_create();
    assert(saved && config_load_file(saved, path) == 0 && graph_prepare(saved) == 0);
    unlink(path);
    for (struct node *n = g->nodes; n; n = n->next) {
        const struct feat_routes *original = (void *)node_feature_find(n, FEAT_ROUTES);
        const struct feat_routes *restored = (void *)node_feature_find(
            graph_find_node(saved, n->id), FEAT_ROUTES);
        assert(original && restored && original->count == restored->count &&
               !memcmp(original->routes, restored->routes,
                       original->count * sizeof(original->routes[0])));
    }
    graph_destroy(saved);

    /* A passive replacement is graph-only and does not change kernel routes. */
    unsigned int before = routes[9];
    assert(config_replace_node_json(g, "{\"id\":\"ppp0\",\"type\":\"ppp\","
          "\"enabled\":true,\"auto\":false,\"routes\":[{\"dst\":\"::/0\"}]}") == 0);
    graph_evaluate(g);
    assert(routes[9] == before && !graph_find_node(g, "ppp0")->activated);

    /* A new explicit active intent adds only the new requested route. */
    assert(config_replace_node_json(g, "{\"id\":\"ppp0\",\"type\":\"ppp\","
          "\"enabled\":true,\"auto\":true,\"routes\":[{\"dst\":\"::/0\"}]}") == 0);
    graph_evaluate(g);
    assert(routes[9] == before + 1 && graph_find_node(g, "ppp0")->activated);
    assert(graph_del_node(g, "ppp0") == 0);
    graph_evaluate(g);
    assert(routes[9] == before + 1);
    assert(config_add_node_json(g, "{\"id\":\"ppp0\",\"type\":\"ppp\","
          "\"enabled\":true,\"auto\":false,\"routes\":[{\"dst\":\"::/0\"}]}") == 0);
    graph_evaluate(g);
    assert(routes[9] == before + 1);
    graph_destroy(g);
}

int main(void)
{
    test_invalid();
    test_existing();
    test_graph();
    puts("basic static routes: OK");
    return 0;
}
