#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <linux/if.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>
#include <limits.h>

#include "graph.h"
#include "kernel/kernel_batadv.h"
#include "config.h"
#include "link_observation.h"
#include "socket.h"
#include "protocol.h"
#include "signal/signal_address.h"
#include "signal/signal_netlink.h"
#include "signal/signal_route.h"
#include "signal/signal_nl80211.h"
#include "kernel/kernel_bond.h"
#include "bond_message.h"
#include "macipvlan_message.h"
#include "vrf_message.h"
#include "signal/signal_vrf.h"
#include "kernel/kernel_macipvlan.h"
#include "kernel/kernel_tunnel.h"
#include <linux/if_tunnel.h>
#include <linux/if_tun.h>
#include "kernel/kernel_tuntap.h"
#include "kernel/kernel_can.h"
#include "kernel/kernel_ethtool.h"
#include <linux/ip6_tunnel.h>
#include <linux/if_bridge.h>
#include "kernel/kernel_bridge.h"

/* Deterministically exercise the kernel credential gate, even when the
 * tests run without privileges. The normal case still uses SO_PEERCRED. */
static bool reject_peer;
static bool fail_peer;
int __real_getsockopt(int fd, int level, int option, void *value, socklen_t *len);
int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *len);
int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *len)
{
    if (level == SOL_SOCKET && option == SO_PEERCRED && fail_peer) {
        errno = EACCES;
        return -1;
    }
    int ret = __real_getsockopt(fd, level, option, value, len);
    if (!ret && level == SOL_SOCKET && option == SO_PEERCRED && reject_peer) {
        assert(*len == sizeof(struct ucred));
        ((struct ucred *)value)->uid = geteuid() == 0 ? 1 : 0;
    }
    return ret;
}

/* Advance independent deadlines deterministically without making the
 * regression test sleep for large timeout values. */
static int64_t fake_ms = -1;
int __real_clock_gettime(clockid_t clock, struct timespec *ts);
int __wrap_clock_gettime(clockid_t clock, struct timespec *ts);
int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
    if (clock == CLOCK_MONOTONIC && fake_ms >= 0) {
        ts->tv_sec = (time_t)(fake_ms / 1000);
        ts->tv_nsec = (long)(fake_ms % 1000) * 1000000L;
        return 0;
    }
    return __real_clock_gettime(clock, ts);
}

/* Inject one allocation failure without changing the normal allocator. */
static int fail_calloc_after = -1;
static int fail_alloc_after = -1;

static bool allocation_fails(void)
{
    if (fail_alloc_after >= 0 && fail_alloc_after-- == 0) {
        errno = ENOMEM;
        return true;
    }
    return false;
}

void *__real_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size)
{
    if (allocation_fails() ||
        (fail_calloc_after >= 0 && fail_calloc_after-- == 0)) {
        errno = ENOMEM;
        return NULL;
    }
    return __real_calloc(count, size);
}

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
    return allocation_fails() ? NULL : __real_malloc(size);
}

void *__real_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size);
void *__wrap_realloc(void *ptr, size_t size)
{
    return allocation_fails() ? NULL : __real_realloc(ptr, size);
}

char *__real_strdup(const char *s);
char *__wrap_strdup(const char *s);
char *__wrap_strdup(const char *s)
{
    return allocation_fails() ? NULL : __real_strdup(s);
}

static int epfd;

static const char ok[] = "{ \"type\": \"wait\", \"result\": \"ok\" }\n";

static int request(struct graph *g, const char *cmd, int result)
{
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(write(fd[0], cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
    /* One request only; WAIT must survive a client write-half-close. */
    assert(shutdown(fd[0], SHUT_WR) == 0);
    assert(socket_handle_client(fd[1], g) == result);
    if (result != SOCKET_KEEP)
        close(fd[1]);
    return fd[0];
}

static void expect(int fd, const char *reply)
{
    char buf[8192];
    size_t i = 0;
    ssize_t n;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    assert(poll(&pfd, 1, 1000) > 0);
    while ((n = read(fd, buf + i, sizeof(buf) - i - 1)) > 0) {
        i += n;
        assert(i < sizeof(buf) - 1);
    }
    assert(n == 0);
    buf[i] = '\0';
    assert(strcmp(buf, reply) == 0);
    close(fd);
}

static void expect_pending(int fd)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    assert(poll(&pfd, 1, 0) == 0);
}

static void expect_line_filtered(int fd, const char *part, const char *excluded)
{
    char buf[8192];
    size_t i = 0;
    do {
        assert(i < sizeof(buf) - 1);
        assert(read(fd, &buf[i], 1) == 1);
    } while (buf[i++] != '\n');
    buf[i] = 0;
    assert(strstr(buf, part));
    if (excluded)
        assert(!strstr(buf, excluded));
}

static void expect_line_contains(int fd, const char *part)
{
    expect_line_filtered(fd, part, NULL);
}

/* Like the daemon, reap the entire batch before notifying any listener. */
static unsigned int reap_disconnected(void)
{
    struct epoll_event events[32];
    unsigned int total = 0;
    int count;
    while ((count = epoll_wait(epfd, events, 32, 0)) > 0) {
        for (int i = 0; i < count; i++) {
            assert(events[i].events & (EPOLLHUP | EPOLLERR));
            socket_listener_reap(events[i].data.ptr);
        }
        total += (unsigned int)count;
    }
    assert(count == 0);
    return total;
}

static void test_listener_limit(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    wan->state = NODE_WAITING;
    int listeners[SOCKET_DEFAULT_MAX_LISTENERS];
    for (unsigned int i = 0; i < SOCKET_DEFAULT_MAX_LISTENERS; i++)
        listeners[i] = request(g, "WAIT wan carrier\n", SOCKET_KEEP);

    /* A half-closed socket is not a disconnect or a wakeup. */
    assert(reap_disconnected() == 0);
    expect(request(g, "WAIT wan carrier\n", SOCKET_CLOSE),
           "{ \"error\": \"too many waiters\" }\n");
    expect(request(g, "SUBSCRIBE\n", SOCKET_CLOSE),
           "{ \"error\": \"too many listeners\" }\n");

    /* Immediate WAIT replies do not consume a listener slot. */
    wan->state = NODE_ACTIVE;
    wan->link_known = wan->kernel_present = true;
    expect(request(g, "WAIT wan up\n", SOCKET_CLOSE), ok);

    /* Disconnect a middle entry, then reuse capacity with a WATCH. */
    close(listeners[3]);
    assert(reap_disconnected() == 1);
    listeners[3] = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(listeners[3], "\"type\": \"snapshot\"");
    assert(reap_disconnected() == 0);
    expect(request(g, "WAIT wan carrier\n", SOCKET_CLOSE),
           "{ \"error\": \"too many waiters\" }\n");
    close(listeners[3]);
    assert(reap_disconnected() == 1);

    assert(graph_set_signal(g, "wan", "carrier", true));
    socket_notify_subscribers(g, true);
    for (unsigned int i = 0; i < SOCKET_DEFAULT_MAX_LISTENERS; i++)
        if (i != 3)
            expect(listeners[i], ok);
    assert(reap_disconnected() == 0);

    /* A failed epoll registration does not consume a slot. */
    socket_listener_init(-1, 1);
    expect(request(g, "WAIT wan never\n", SOCKET_CLOSE),
           "{ \"error\": \"cannot monitor listener\" }\n");
    socket_listener_init(epfd, 1);
    int fd = request(g, "WAIT wan never\n", SOCKET_KEEP);
    close(fd);
    assert(reap_disconnected() == 1);

    /* A larger runtime limit exceeds both the old cap and batch size. */
    enum { MANY = 256 };
    int many[MANY];
    socket_listener_init(epfd, MANY);
    for (int i = 0; i < MANY; i++)
        many[i] = request(g, "WAIT wan new_signal\n", SOCKET_KEEP);
    assert(reap_disconnected() == 0);
    expect(request(g, "WAIT wan new_signal\n", SOCKET_CLOSE),
           "{ \"error\": \"too many waiters\" }\n");
    for (int i = 0; i < MANY; i += 2)
        close(many[i]);
    assert(reap_disconnected() == MANY / 2);
    for (int i = 0; i < MANY; i += 2)
        many[i] = request(g, "WAIT wan new_signal\n", SOCKET_KEEP);
    assert(graph_set_signal(g, "wan", "new_signal", true));
    socket_notify_subscribers(g, true);
    for (int i = 0; i < MANY; i++)
        expect(many[i], ok);
    assert(reap_disconnected() == 0);
    socket_listener_init(epfd, SOCKET_DEFAULT_MAX_LISTENERS);

    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");
    int pending = request(g, "WAIT wan never\n", SOCKET_KEEP);
    socket_close(-1, NULL);
    expect(watch, "");
    expect(pending, "");
    assert(reap_disconnected() == 0);
    graph_destroy(g);
    puts("epoll listeners: OK");
}

static unsigned int action_calls;

static action_result_t count_action(struct node *n)
{
    (void)n;
    action_calls++;
    return ACTION_OK;
}

static void count_deactivate(struct node *n)
{
    (void)count_action(n);
}

static const struct action_ops count_ops = {
    .materialize = count_action,
    .activate = count_action,
    .deactivate = count_deactivate,
};

static void test_passive(void)
{
    char path[] = "/tmp/lnmgr-monitor-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *f = fdopen(fd, "w");
    assert(f);
    fputs("{\"version\":1,\"nodes\":["
          "{\"id\":\"eth0\",\"type\":\"ethernet\",\"enabled\":true},"
          "{\"id\":\"ppp0\",\"type\":\"ppp\",\"enabled\":true,\"auto\":false}]}", f);
    assert(fclose(f) == 0);

    struct graph *g = graph_create();
    assert(g && config_load_file(g, path) == 0 && graph_prepare(g) == 0);
    unlink(path);
    struct node *eth = graph_find_node(g, "eth0");
    struct node *ppp = graph_find_node(g, "ppp0");
    assert(eth && ppp && !eth->auto_up && !ppp->auto_up);
    eth->actions = ppp->actions = &count_ops;
    action_calls = 0;
    graph_init_presence(g);
    graph_evaluate(g);
    assert(!eth->activated && !ppp->activated && action_calls == 0);
    assert(eth->state == NODE_WAITING && ppp->state == NODE_WAITING);
    int wait_eth = request(g, "WAIT eth0 up\n", SOCKET_KEEP);
    int wait_ppp = request(g, "WAIT ppp0 up\n", SOCKET_KEEP);
    int wait_activated = request(g, "WAIT eth0 activated\n", SOCKET_KEEP);
    expect_pending(wait_eth);
    expect_pending(wait_ppp);
    expect_pending(wait_activated);
    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");

    /* Initially absent, then present but no carrier. */
    observe_link(g, "eth0", 3, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"state\": \"waiting\"");
    expect_pending(wait_eth);

    /* Manual admin/carrier up satisfies normal readiness, without actions. */
    observe_link(g, "eth0", 3, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    const char ready[] = "\"id\": \"eth0\", \"state\": \"up\", \"present\": true, \"activated\": false";
    expect_line_contains(watch, ready);
    expect(wait_eth, ok);
    expect(request(g, "WAIT eth0 up\n", SOCKET_CLOSE), ok);
    expect_pending(wait_activated);
    assert(eth->state == NODE_ACTIVE && !eth->activated && action_calls == 0);

    const char *commands[] = { "STATUS eth0\n", "STATUS\n" };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        fd = request(g, commands[i], SOCKET_CLOSE);
        expect_line_contains(fd, ready);
        close(fd);
    }
    expect(request(g, "STATUS missing\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");

    /* Admin down and up: observe changes, never request actions. */
    observe_link(g, "eth0", 3, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"state\": \"waiting\"");
    wait_eth = request(g, "WAIT eth0 up\n", SOCKET_KEEP);
    expect_pending(wait_eth);
    observe_link(g, "eth0", 3, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, ready);
    expect(wait_eth, ok);

    /* An externally created PPP netdevice can be monitored identically. */
    observe_link(g, "ppp0", 12, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"up\"");
    expect(wait_ppp, ok);
    assert(!ppp->activated);
    observe_link(g, "ppp0", 12, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"waiting\"");
    wait_ppp = request(g, "WAIT ppp0 up\n", SOCKET_KEEP);
    expect_pending(wait_ppp);
    observe_link(g, "ppp0", 13, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"up\"");
    expect(wait_ppp, ok);
    assert(!ppp->activated && action_calls == 0);

    /* Explicit readiness dependencies still matter, irrespective of auto. */
    assert(graph_add_require(g, "eth0", "ppp0") == 0);
    graph_evaluate(g);
    assert(eth->state == NODE_ACTIVE);
    observe_link(g, "ppp0", 13, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"waiting\"");
    expect_line_contains(watch, "\"id\": \"eth0\", \"state\": \"waiting\"");
    assert(eth->state == NODE_WAITING);
    observe_link(g, "ppp0", 14, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"id\": \"ppp0\", \"state\": \"up\"");
    expect_line_contains(watch, ready);

    /* Even explicitly disabling a monitored node does not bring it down. */
    assert(graph_disable_node(g, "eth0") == 0);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(wait_activated, "{ \"error\": \"node disabled\" }\n");
    expect_line_contains(watch, "\"state\": \"disabled\"");
    assert(action_calls == 0);
    close(watch);
    graph_destroy(g);
    puts("passive monitoring: OK");
}

static void test_passive_virtual(void)
{
    struct graph *g = graph_create();
    assert(g && config_load_file(g, "examples/basic_vlan.json") == 0 &&
           graph_prepare(g) == 0);
    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    struct node *br = graph_add_node(g, "br-test", KIND_L2_BRIDGE);
    assert(wan && vlan && br);
    br->enabled = true;
    wan->auto_up = vlan->auto_up = false;
    wan->actions = vlan->actions = br->actions = &count_ops;
    action_calls = 0;
    graph_init_presence(g);
    graph_evaluate(g);
    assert(br->state == NODE_WAITING && vlan->state == NODE_WAITING);
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "wan.7", 9, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "br-test", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->state == NODE_ACTIVE && vlan->state == NODE_ACTIVE &&
           br->state == NODE_ACTIVE);
    assert(!wan->activated && !vlan->activated && !br->activated);
    observe_link(g, "br-test", 10, 0, 0, AF_UNSPEC, RTM_DELLINK);
    observe_link(g, "wan.7", 9, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(br->state == NODE_WAITING && vlan->state == NODE_WAITING);
    assert(action_calls == 0);
    graph_destroy(g);
    puts("passive virtual links: OK");
}

/* Real RTNL address message including IFA_FLAGS and optional PPP peer. */
static bool observe_address_proto(struct graph *g, unsigned int index, int type,
                            int family, const char *local, unsigned int prefix,
                            unsigned int scope, uint32_t flags, const char *peer, uint8_t proto)
{
    struct {
        struct nlmsghdr nh;
        struct ifaddrmsg ifa;
        char attrs[80];
    } msg = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)),
            .nlmsg_type = type,
        },
        .ifa = {
            .ifa_family = family,
            .ifa_prefixlen = prefix,
            .ifa_index = index,
            .ifa_scope = scope,
            /* Deliberately different low flags: IFA_FLAGS overrides. */
            .ifa_flags = IFA_F_TENTATIVE,
        },
    };
    unsigned int bytes = family == AF_INET ? 4 : 16;
    struct rtattr *a = (void *)msg.attrs;
    a->rta_type = IFA_ADDRESS;
    a->rta_len = RTA_LENGTH(bytes);
    assert(inet_pton(family, peer ? peer : local, RTA_DATA(a)) == 1);
    msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    if (peer) {
        a = (void *)((char *)&msg + msg.nh.nlmsg_len);
        a->rta_type = IFA_LOCAL;
        a->rta_len = RTA_LENGTH(bytes);
        assert(inet_pton(family, local, RTA_DATA(a)) == 1);
        msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    }
    a = (void *)((char *)&msg + msg.nh.nlmsg_len);
    a->rta_type = IFA_FLAGS;
    a->rta_len = RTA_LENGTH(sizeof(flags));
    memcpy(RTA_DATA(a), &flags, sizeof(flags));
    msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    if (proto) {
        a = (void *)((char *)&msg + msg.nh.nlmsg_len);
        a->rta_type = 11; /* IFA_PROTO */
        a->rta_len = RTA_LENGTH(sizeof(proto));
        memcpy(RTA_DATA(a), &proto, sizeof(proto));
        msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    }
    assert(msg.nh.nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, &msg.nh);
}

static bool observe_address(struct graph *g, unsigned int index, int type,
                            int family, const char *local, unsigned int prefix,
                            unsigned int scope, uint32_t flags, const char *peer)
{
    return observe_address_proto(g, index, type, family, local, prefix, scope, flags, peer, 0);
}

static void test_wait_conditions(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *n = graph_add_node(g, "usb-eth", KIND_LINK_ETHERNET);
    assert(n);
    n->enabled = true;
    assert(!graph_prepare(g));
    const unsigned int flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;

    /* Unknown is neither false nor true; first observation is a baseline. */
    int absent = request(g, "WAIT usb-eth absent\n", SOCKET_KEEP);
    int present = request(g, "WAIT usb-eth present\n", SOCKET_KEEP);
    int pc = request(g, "WAIT usb-eth present_changed\n", SOCKET_KEEP);
    int cc = request(g, "WAIT usb-eth carrier_changed\n", SOCKET_KEEP);
    int nc = request(g, "WAIT usb-eth no_carrier\n", SOCKET_KEEP);
    int ad = request(g, "WAIT usb-eth admin_down\n", SOCKET_KEEP);
    int no4 = request(g, "WAIT usb-eth no_ipv4\n", SOCKET_KEEP);
    int no6 = request(g, "WAIT usb-eth no_ipv6\n", SOCKET_KEEP);
    int ac4 = request(g, "WAIT usb-eth ipv4_changed\n", SOCKET_KEEP);
    int ac6 = request(g, "WAIT usb-eth ipv6_changed\n", SOCKET_KEEP);
    int mc = request(g, "WAIT usb-eth master_changed\n", SOCKET_KEEP);
    int sc = request(g, "WAIT usb-eth state_changed\n", SOCKET_KEEP);
    socket_notify_subscribers(g, true);
    expect_pending(absent); expect_pending(present); expect_pending(pc);
    expect_pending(cc); expect_pending(nc); expect_pending(ad);
    expect_pending(no4); expect_pending(no6);
    expect_pending(ac4); expect_pending(ac6);
    expect_pending(mc); expect_pending(sc);

    /* A completed initial dump, with no interface of the configured name. */
    n->link_known = true;
    signal_address_dump_begin(g);
    signal_address_dump_end(g, true);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(absent, ok); expect(no4, ok); expect(no6, ok);
    expect_pending(pc); expect_pending(ac4); expect_pending(ac6);
    expect_pending(cc); expect_pending(nc); expect_pending(ad);
    expect_pending(mc); expect_pending(sc);

    observe_link(g, n->id, 12, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    /* In the daemon, discovery and the initial address dump are one batch. */
    int empty = request(g, "WAIT usb-eth no_ipv4\n", SOCKET_KEEP);
    int ready = request(g, "WAIT usb-eth ipv4\n", SOCKET_KEEP);
    signal_address_dump_begin(g);
    assert(observe_address(g, 12, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    signal_address_dump_end(g, true);
    socket_notify_subscribers(g, true);
    expect(ac4, ok); expect(ready, ok);
    expect(present, ok); expect(pc, ok); expect(nc, ok); expect(ad, ok);
    expect_pending(cc); expect_pending(mc); expect_pending(sc);
    expect_pending(empty); expect_pending(ac6);

    observe_link(g, n->id, 12, 9, flags, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(cc, ok); expect(mc, ok); expect(sc, ok);

    /* A known nonempty set is a baseline too; duplicate and other family
     * notifications cannot complete an IPv4-change waiter. */
    ac4 = request(g, "WAIT usb-eth ipv4_changed\n", SOCKET_KEEP);
    assert(!observe_address(g, 12, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                            RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_pending(ac4);
    assert(observe_address(g, 12, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                           RT_SCOPE_UNIVERSE, IFA_F_TENTATIVE, NULL));
    socket_notify_subscribers(g, true);
    expect(ac6, ok); expect_pending(ac4);
    ac6 = request(g, "WAIT usb-eth ipv6_changed\n", SOCKET_KEEP);
    assert(observe_address(g, 12, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_pending(ac6); expect_pending(ac4);
    assert(observe_address(g, 12, RTM_NEWADDR, AF_INET, "192.0.2.2", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect(ac4, ok); expect_pending(empty);
    ac4 = request(g, "WAIT usb-eth ipv4_changed\n", SOCKET_KEEP);
    assert(observe_address(g, 12, RTM_DELADDR, AF_INET, "192.0.2.1", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect(ac4, ok); expect_pending(empty);
    ac4 = request(g, "WAIT usb-eth ipv4_changed\n", SOCKET_KEEP);
    assert(observe_address(g, 12, RTM_DELADDR, AF_INET, "192.0.2.2", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect(ac4, ok); expect(empty, ok);

    /* An interrupted snapshot is unknown, not an empty address set.
     * Even a complete replacement snapshot must only rebase change waiters. */
    ac4 = request(g, "WAIT usb-eth ipv4_changed\n", SOCKET_KEEP);
    signal_address_dump_begin(g);
    signal_address_dump_end(g, false);
    no4 = request(g, "WAIT usb-eth no_ipv4\n", SOCKET_KEEP);
    no6 = request(g, "WAIT usb-eth no_ipv6\n", SOCKET_KEEP);
    socket_notify_subscribers(g, true);
    expect_pending(ac4); expect_pending(ac6);
    expect_pending(no4); expect_pending(no6);
    signal_address_dump_begin(g);
    assert(observe_address(g, 12, RTM_NEWADDR, AF_INET, "192.0.2.3", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    signal_address_dump_end(g, true);
    socket_notify_subscribers(g, true);
    expect(no6, ok); expect_pending(no4);
    expect_pending(ac4); expect_pending(ac6);
    assert(observe_address(g, 12, RTM_DELADDR, AF_INET, "192.0.2.3", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect(ac4, ok); expect(no4, ok);

    /* Loss followed by a resync in the same event batch also rebases. */
    pc = request(g, "WAIT usb-eth present_changed\n", SOCKET_KEEP);
    cc = request(g, "WAIT usb-eth carrier_changed\n", SOCKET_KEEP);
    signal_netlink_invalidate(g);
    int down = request(g, "WAIT usb-eth no_carrier\n", SOCKET_KEEP);
    expect_pending(down);
    observe_link(g, n->id, 12, 9, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(down, ok); expect_pending(cc); expect_pending(pc);
    /* Unplug: carrier unknown, presence known absent. */
    observe_link(g, n->id, 12, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(pc, ok); expect_pending(cc);
    nc = request(g, "WAIT usb-eth no_carrier\n", SOCKET_KEEP);
    pc = request(g, "WAIT usb-eth present_changed\n", SOCKET_KEEP);
    observe_link(g, n->id, 13, 0, flags, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(pc, ok); expect_pending(cc); expect_pending(nc);
    observe_link(g, n->id, 13, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(cc, ok); expect(nc, ok);
    close(ac6);
    assert(reap_disconnected() == 1);

    /* Initial known-present and nonempty snapshots are baselines, not
     * changes from the zero-initialized storage in a graph node. */
    struct node *late = graph_add_node(g, "late", KIND_LINK_ETHERNET);
    assert(late);
    late->enabled = true;
    pc = request(g, "WAIT late present_changed\n", SOCKET_KEEP);
    ac4 = request(g, "WAIT late ipv4_changed\n", SOCKET_KEEP);
    no4 = request(g, "WAIT late no_ipv4\n", SOCKET_KEEP);
    observe_link(g, late->id, 14, 0, flags, AF_UNSPEC, RTM_NEWLINK);
    signal_address_dump_begin(g);
    assert(observe_address(g, 14, RTM_NEWADDR, AF_INET, "192.0.2.4", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    signal_address_dump_end(g, true);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_pending(pc); expect_pending(ac4); expect_pending(no4);
    observe_link(g, late->id, 14, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(pc, ok); expect(ac4, ok); expect(no4, ok);
    assert(reap_disconnected() == 0);
    graph_destroy(g);
    puts("positive, negative and change wait conditions: OK");
}

/* A complete link message as delivered by RTNL, not by a setter. */
static bool observe_attributes(struct graph *g, const char *name,
                               unsigned int index, unsigned char family,
                               uint32_t mtu, const uint8_t *mac,
                               size_t maclen, const char *alias)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[384];
    } msg = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = RTM_NEWLINK,
        },
        .ifi = {
            .ifi_index = (int)index,
            .ifi_family = family,
            .ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
        },
    };
    const struct {
        unsigned int type;
        const void *value;
        size_t len;
    } attrs[] = {
        { IFLA_IFNAME, name, strlen(name) + 1 },
        { IFLA_MTU, &mtu, sizeof(mtu) },
        { IFLA_ADDRESS, mac, maclen },
        { IFLA_IFALIAS, alias, alias ? strlen(alias) + 1 : 0 },
    };
    for (size_t i = 0; i < ARRAY_SIZE(attrs); i++) {
        if (!attrs[i].value)
            continue;
        struct rtattr *a = (void *)((char *)&msg + msg.nh.nlmsg_len);
        a->rta_type = attrs[i].type;
        a->rta_len = RTA_LENGTH(attrs[i].len);
        msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
        assert(msg.nh.nlmsg_len <= sizeof(msg));
        memcpy(RTA_DATA(a), attrs[i].value, attrs[i].len);
    }
    return signal_netlink_apply(g, &msg.nh);
}

static bool observe_bond(struct graph *g, uint8_t mode, uint32_t active,
                         uint16_t ports)
{
    union { struct nlmsghdr align; char bytes[512]; } msg = {0};
    bond_test_message(&msg.align, "bond-test", 42, mode, active, ports);
    assert(msg.align.nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, &msg.align);
}

static void test_bond_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"bond-test\",\"type\":\"bond\","
        "\"enabled\":true,\"auto\":false,\"bond\":{\"mode\":\"active-backup\",\"miimon\":200}}"));
    struct node *n = graph_find_node(g, "bond-test");
    assert(n);
    n->actions = &count_ops;
    action_calls = 0;
    int watch = request(g, "SUBSCRIBE bond-test\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"bond\": null");

    assert(observe_bond(g, 1, 1001, 0));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"active_slave\": \"member1\", \"active_slave_ifindex\": 1001");
    assert(n->state == NODE_ACTIVE && !n->activated && !action_calls);

    /* Failover is observable without a state/carrier transition. */
    assert(observe_bond(g, 1, 1002, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"active_slave\": \"member2\", \"active_slave_ifindex\": 1002");
    assert(!observe_bond(g, 1, 1002, 0));
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    assert(observe_bond(g, 4, 0, 2));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ad_aggregator\": 2, \"ad_num_ports\": 2, \"ad_actor_key\": 15, \"ad_partner_key\": 15, \"ad_partner_mac\": \"02:00:00:00:00:63\"");
    assert(observe_bond(g, 4, 0, 1));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ad_num_ports\": 1");
    int fd = request(g, "STATUS bond-test\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"mode\": \"802.3ad\", \"miimon\": 100, \"xmit_hash_policy\": \"layer2+3\", \"lacp_rate\": \"fast\", \"min_links\": 1");
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"ad_num_ports\": 1");
    close(fd);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"bond\": { \"mode\": \"active-backup\", \"miimon\": 200 }", "ad_num_ports");
    close(fd);

    /* Missing aggregator is not stale previous aggregator data. */
    assert(observe_bond(g, 4, 0, 0));
    socket_notify_subscribers(g, true);
    expect_line_filtered(watch, "\"active_slave\": null, \"active_slave_ifindex\": 0", "ad_num_ports");
    /* Future enum value is reported numerically, not out-of-bounds. */
    assert(observe_bond(g, 250, 0, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"mode\": 250");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"bond\": null");
    assert(observe_bond(g, 1, 1001, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"active_slave\": \"member1\"");
    assert(observe_link(g, "bond-test", 42, 0, 0, AF_UNSPEC, RTM_DELLINK));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"bond\": null");
    assert(!n->bond_observed);
    close(watch);
    reap_disconnected();
    graph_destroy(g);
    puts("bond observation and watch: OK");
}

static bool observe_macipvlan(struct graph *g, const char *name,
                               unsigned int index, uint32_t parent,
                               const char *kind, uint32_t mode,
                               uint16_t flags, unsigned int fields, bool remote)
{
    union { struct nlmsghdr align; char bytes[512]; } msg = {0};
    macipvlan_test_message(&msg.align, name, index, parent, kind, mode,
                           flags, fields, remote);
    assert(msg.align.nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, &msg.align);
}

static void test_macipvlan_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"lower\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":false}"));
    assert(!config_add_node_json(g, "{\"id\":\"mac0\",\"type\":\"macvlan\",\"parent\":\"lower\","
        "\"enabled\":true,\"auto\":false,\"macvlan\":{\"mode\":\"bridge\"}}"));
    assert(!config_add_node_json(g, "{\"id\":\"ipv0\",\"type\":\"ipvlan\",\"parent\":\"lower\","
        "\"enabled\":true,\"auto\":false,\"ipvlan\":{\"mode\":\"l2\",\"flag\":\"bridge\"}}"));
    assert(!config_add_node_json(g, "{\"id\":\"ipv1\",\"type\":\"netdev\",\"enabled\":true,\"auto\":false}"));
    assert(!config_add_node_json(g, "{\"id\":\"ipv2\",\"type\":\"netdev\",\"enabled\":true,\"auto\":false}"));
    struct node *m = graph_find_node(g, "mac0");
    struct node *i = graph_find_node(g, "ipv0");
    struct node *sibling = graph_find_node(g, "ipv1");
    assert(m && i && sibling);
    m->actions = i->actions = &count_ops;
    action_calls = 0;

    int mw = request(g, "SUBSCRIBE mac0\n", SOCKET_KEEP);
    int iw = request(g, "SUBSCRIBE ipv0\n", SOCKET_KEEP);
    expect_line_contains(mw, "\"macvlan\": null");
    expect_line_contains(iw, "\"ipvlan\": null");
    assert(observe_macipvlan(g, "mac0", 10, 5, "macvlan", MACVLAN_MODE_BRIDGE, 0, 3, false));
    assert(observe_macipvlan(g, "ipv0", 11, 6, "ipvlan", IPVLAN_MODE_L2, 0, 3, false));
    assert(observe_macipvlan(g, "ipv1", 12, 6, "ipvlan", IPVLAN_MODE_L2, 0, 3, false));
    assert(observe_macipvlan(g, "ipv2", 13, 7, "ipvlan", IPVLAN_MODE_L2, 0, 3, false));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"macvlan\": { \"mode\": \"bridge\", \"nopromisc\": false, \"parent_ifindex\": 5 }");
    expect_line_contains(iw, "\"ipvlan\": { \"mode\": \"l2\", \"flag\": \"bridge\", \"parent_ifindex\": 6 }");
    assert(m->state == NODE_ACTIVE && i->state == NODE_ACTIVE && !action_calls);
    assert(!observe_macipvlan(g, "mac0", 10, 5, "macvlan", MACVLAN_MODE_BRIDGE, 0, 3, false));
    assert(!observe_macipvlan(g, "ipv0", 11, 6, "ipvlan", IPVLAN_MODE_L2, 0, 3, false));
    socket_notify_subscribers(g, true);
    expect_pending(mw);
    expect_pending(iw);

    assert(observe_macipvlan(g, "mac0", 10, 5, "macvlan", MACVLAN_MODE_PRIVATE, 0, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"mode\": \"private\", \"nopromisc\": false");
    assert(observe_macipvlan(g, "mac0", 10, 5, "macvlan", MACVLAN_MODE_PASSTHRU, MACVLAN_FLAG_NOPROMISC, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"mode\": \"passthru\", \"nopromisc\": true");
    assert(observe_macipvlan(g, "mac0", 10, 5, "macvlan", MACVLAN_MODE_PASSTHRU, 0, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"mode\": \"passthru\", \"nopromisc\": false");

    /* Shared port settings from an unmanaged sibling, including IPVTAP. */
    int sw = request(g, "SUBSCRIBE ipv1\n", SOCKET_KEEP);
    expect_line_contains(sw, "\"mode\": \"l2\", \"flag\": \"bridge\"");
    assert(observe_macipvlan(g, "external", 14, 6, "ipvlan", IPVLAN_MODE_L3, IPVLAN_F_PRIVATE, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(iw, "\"mode\": \"l3\", \"flag\": \"private\"");
    expect_line_contains(sw, "\"mode\": \"l3\", \"flag\": \"private\"");
    expect_pending(mw);
    assert(!observe_macipvlan(g, "external", 14, 6, "ipvlan", IPVLAN_MODE_L3, IPVLAN_F_PRIVATE, 3, false));
    assert(!observe_macipvlan(g, "remote", 15, 6, "ipvlan", IPVLAN_MODE_L2, 0, 3, true));
    assert(!observe_macipvlan(g, "other", 16, 8, "ipvlan", IPVLAN_MODE_L2, 0, 3, false));
    socket_notify_subscribers(g, true);
    expect_pending(iw);
    expect_pending(sw);
    assert(observe_macipvlan(g, "external-tap", 17, 6, "ipvtap", IPVLAN_MODE_L3S, IPVLAN_F_VEPA, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(iw, "\"mode\": \"l3s\", \"flag\": \"vepa\"");
    expect_line_contains(sw, "\"mode\": \"l3s\", \"flag\": \"vepa\"");
    int fd = request(g, "STATUS ipv2\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"mode\": \"l2\", \"flag\": \"bridge\", \"parent_ifindex\": 7");
    close(fd);
    fd = request(g, "STATUS ipv0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"mode\": \"l3s\", \"flag\": \"vepa\", \"parent_ifindex\": 6");
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"mode\": \"l3s\", \"flag\": \"vepa\"");
    close(fd);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"macvlan\": { \"mode\": \"bridge\" }", "parent_ifindex");
    close(fd);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"ipvlan\": { \"mode\": \"l2\", \"flag\": \"bridge\" }", "l3s");
    close(fd);

    /* Missing/unknown data is not confused with zero-valued attributes. */
    assert(observe_macipvlan(g, "mac0", 10, 5, "macvlan", 0, 0, 0, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"mode\": null, \"nopromisc\": null");
    assert(observe_macipvlan(g, "mac0", 10, 5, "macvlan", MACVLAN_MODE_SOURCE, MACVLAN_FLAG_NODST, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"mode\": \"source\", \"nopromisc\": false, \"flags\": 2");
    assert(observe_macipvlan(g, "ipv0", 11, 6, "ipvlan", 123, 32, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(iw, "\"mode\": 123, \"flag\": 32");
    expect_line_contains(sw, "\"mode\": 123, \"flag\": 32");

    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"macvlan\": null");
    expect_line_contains(iw, "\"ipvlan\": null");
    expect_line_contains(sw, "\"ipvlan\": null");
    assert(observe_macipvlan(g, "ipv0", 11, 6, "ipvlan", IPVLAN_MODE_L2, 0, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(iw, "\"mode\": \"l2\", \"flag\": \"bridge\"");
    assert(observe_link(g, "ipv0", 11, 0, 0, AF_UNSPEC, RTM_DELLINK));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(iw, "\"ipvlan\": null");
    assert(!i->macipvlan_observed && !action_calls);
    assert(observe_macipvlan(g, "ipv0", 18, 6, "macvlan", MACVLAN_MODE_VEPA, 0, 3, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(iw, "\"macvlan\": { \"mode\": \"vepa\"");

    close(mw); close(iw); close(sw);
    reap_disconnected();
    graph_destroy(g);
    puts("macvlan/ipvlan observation and watch: OK");
}

/* Native multicast/dump payloads, with asymmetric GRE options and
 * byte-order sensitive keys. Field changes do not touch readiness. */
static bool observe_tunnel(struct graph *g, const char *name, uint32_t index,
                           const char *kind, const struct tunnel_observation *t,
                           bool remote, bool malformed)
{
    union { struct nlmsghdr nh; char buf[512]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    if (remote) {
        int32_t netnsid = 0;
        bond_test_attr(nh, IFLA_LINK_NETNSID, &netnsid, sizeof(netnsid));
    }
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    bool ipv6 = !strncmp(kind, "ip6", 3);
    bool gre = !strcmp(kind, "gre") || !strcmp(kind, "gretap") ||
               !strcmp(kind, "ip6gre") || !strcmp(kind, "ip6gretap");
#define ATTR(f, g, i, v) do { if (t->mask & (1u << TUN_##f)) \
    bond_test_attr(nh, gre ? IFLA_GRE_##g : IFLA_IPTUN_##i, &(v), sizeof(v)); } while (0)
    ATTR(DEV, LINK, LINK, t->dev_ifindex);
    if (ipv6) {
        uint32_t flowinfo = htonl(t->ip6.flowinfo);
        ATTR(LOCAL, LOCAL, LOCAL, t->ip6.local);
        ATTR(REMOTE, REMOTE, REMOTE, t->ip6.remote);
        ATTR(TTL, TTL, TTL, t->ip6.hoplimit);
        ATTR(ENCAPLIMIT, ENCAP_LIMIT, ENCAP_LIMIT, t->ip6.encaplimit);
        ATTR(FLOWINFO, FLOWINFO, FLOWINFO, flowinfo);
        ATTR(FLAGS, FLAGS, FLAGS, t->ip6.flags);
    } else {
        ATTR(LOCAL, LOCAL, LOCAL, t->attrs.local);
        ATTR(REMOTE, REMOTE, REMOTE, t->attrs.remote);
        ATTR(TTL, TTL, TTL, t->attrs.ttl);
        ATTR(TOS, TOS, TOS, t->attrs.tos);
        ATTR(PMTUDISC, PMTUDISC, PMTUDISC, t->attrs.pmtudisc);
    }
    if (gre) {
        uint16_t iflags = htons(t->attrs.iflags), oflags = htons(t->attrs.oflags);
        uint32_t ikey = htonl(t->attrs.ikey), okey = htonl(t->attrs.okey);
        ATTR(IFLAGS, IFLAGS, UNSPEC, iflags);
        ATTR(OFLAGS, OFLAGS, UNSPEC, oflags);
        ATTR(IKEY, IKEY, UNSPEC, ikey);
        ATTR(OKEY, OKEY, UNSPEC, okey);
    } else {
        ATTR(PROTO, UNSPEC, PROTO, t->proto);
    }
#undef ATTR
    if (malformed)
        bond_test_attr(nh, gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL,
                       &index, sizeof(index));
    bond_test_end(nh, data);
    bond_test_end(nh, info);
    assert(nh->nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, nh);
}

static void test_tunnel_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"gre0\",\"type\":\"gre\","
           "\"enabled\":true,\"auto\":false,\"tunnel\":{\"remote\":\"192.0.2.20\",\"ttl\":64,\"key\":100}}"));
    assert(!config_add_node_json(g, "{\"id\":\"tap0\",\"type\":\"gretap\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"ipip0\",\"type\":\"ipip\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"sit0\",\"type\":\"netdev\",\"auto\":false,\"enabled\":true}"));
    static const char *const names[] = {"gre0", "tap0", "ipip0", "sit0"};
    static const char *const kinds[] = {"gre", "gretap", "ipip", "sit"};
    int w[4];
    struct tunnel_observation t = {
        .mask = (1u << TUN_PROTO) - 1,
        .dev_ifindex = 5,
        .attrs = { .ttl = 64, .tos = 1, .pmtudisc = 1,
                   .iflags = TUN_GRE_KEY | TUN_GRE_CSUM,
                   .oflags = TUN_GRE_KEY | TUN_GRE_SEQ,
                   .ikey = 0, .okey = 0x12345678 }
    };
    t.attrs.local = inet_addr("192.0.2.10");
    t.attrs.remote = inet_addr("192.0.2.20");
    action_calls = 0;
    for (unsigned int i = 0; i < ARRAY_SIZE(names); i++) {
        struct node *n = graph_find_node(g, names[i]);
        assert(n);
        n->actions = &count_ops;
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SUBSCRIBE %s\n", names[i]);
        w[i] = request(g, cmd, SOCKET_KEEP);
        expect_line_contains(w[i], i == 3 ? "\"type\": \"snapshot\"" : "\"tunnel\": null");
        if (i == 2) {
            t.mask = ((1u << TUN_IFLAGS) - 1) | (1u << TUN_PROTO);
            t.proto = IPPROTO_IPIP;
            t.attrs.ttl = 0;
            t.attrs.tos = 0;
            t.attrs.pmtudisc = 0;
        } else if (i == 3) {
            t.proto = IPPROTO_IPV6;
            t.attrs.pmtudisc = 1;
        }
        assert(observe_tunnel(g, names[i], i + 10, kinds[i], &t, false, false));
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect_line_contains(w[i], i < 2 ?
            "\"ikey\": 0, \"icsum\": true, \"iseq\": false, \"okey\": 305419896, \"ocsum\": false, \"oseq\": true" :
            i == 2 ? "\"ttl\": \"inherit\", \"tos\": 0, \"pmtudisc\": false, \"proto\": 4" :
                     "\"ttl\": \"inherit\", \"tos\": 0, \"pmtudisc\": true, \"proto\": 41");
        assert(n->state == NODE_ACTIVE && !n->activated);
        assert(!observe_tunnel(g, names[i], i + 10, kinds[i], &t, false, false));
        socket_notify_subscribers(g, true);
        expect_pending(w[i]);
    }
    assert(!action_calls);
    int fd = request(g, "STATUS gre0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"tunnel\": { \"kind\": \"gre\", \"local\": \"192.0.2.10\", \"remote\": \"192.0.2.20\", \"dev_ifindex\": 5, \"ttl\": 64, \"tos\": \"inherit\"");
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"tunnel\": { \"kind\": \"sit\"");
    close(fd);

    /* Changes on the three other tunnel kinds also publish independently. */
    t.attrs.tos = 16;
    t.proto = IPPROTO_IPIP;
    t.attrs.pmtudisc = 0;
    assert(observe_tunnel(g, "ipip0", 12, "ipip", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"tos\": 16, \"pmtudisc\": false, \"proto\": 4");
    t.proto = IPPROTO_IPV6;
    t.attrs.ttl = 32;
    t.attrs.pmtudisc = 1;
    assert(observe_tunnel(g, "sit0", 13, "sit", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[3], "\"ttl\": 32, \"tos\": 16, \"pmtudisc\": true, \"proto\": 41");
    t.mask = (1u << TUN_PROTO) - 1;
    t.attrs.okey = 201;
    assert(observe_tunnel(g, "tap0", 11, "gretap", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[1], "\"okey\": 201, \"ocsum\": false, \"oseq\": true");
    expect_pending(w[0]);

    t.attrs.ttl = 32;
    t.attrs.remote = inet_addr("192.0.2.30");
    t.attrs.iflags = 0;
    t.attrs.oflags = TUN_GRE_KEY;
    t.attrs.okey = 0;
    assert(observe_tunnel(g, "gre0", 10, "gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"ikey\": null, \"icsum\": false, \"iseq\": false, \"okey\": 0");
    assert(!observe_tunnel(g, "gre0", 10, "gre", &t, false, true));
    expect_pending(w[0]);
    assert(observe_tunnel(g, "gre0", 10, "gre", &t, true, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"remote\": \"192.0.2.30\", \"dev_ifindex\": null, \"ttl\": 32");
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"tunnel\": { \"remote\": \"192.0.2.20\", \"ttl\": 64, \"key\": 100 }", "192.0.2.30");
    close(fd);

    /* A missing TTL/key is not silently treated as inherited/zero. */
    t.mask = 0;
    assert(observe_tunnel(g, "gre0", 10, "gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_filtered(w[0], "\"tunnel\": { \"kind\": \"gre\", \"dev_ifindex\": null }", "\"ttl\"");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": null");
    struct node *n = graph_find_node(g, "gre0");
    assert(observe_tunnel(g, "gre0", 10, "gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"kind\": \"gre\"");
    assert(observe_link(g, "gre0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": null");
    assert(!n->tunnel_observed);
    assert(observe_tunnel(g, "gre0", 20, "ipip", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"kind\": \"ipip\"");
    assert(observe_link(g, "gre0", 20, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP, AF_UNSPEC, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": null");
    assert(!n->tunnel_observed && !action_calls);
    for (unsigned int i = 0; i < ARRAY_SIZE(w); i++)
        close(w[i]);
    reap_disconnected();
    graph_destroy(g);
    puts("tunnel observation and watch: OK");
}

static void test_tunnel6_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"gre6\",\"type\":\"ip6gre\","
           "\"enabled\":true,\"auto\":false,\"tunnel\":{\"remote\":\"fd00:60::20\","
           "\"hoplimit\":64,\"tclass\":46,\"flowlabel\":74565,\"encaplimit\":4,\"key\":100}}"));
    assert(!config_add_node_json(g, "{\"id\":\"tap6\",\"type\":\"ip6gretap\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"tnl6\",\"type\":\"netdev\",\"auto\":false,\"enabled\":true}"));
    static const char *const names[] = {"gre6", "tap6", "tnl6"};
    static const char *const kinds[] = {"ip6gre", "ip6gretap", "ip6tnl"};
    const uint16_t common = (1u << TUN_DEV) | (1u << TUN_LOCAL) | (1u << TUN_REMOTE) |
                            (1u << TUN_TTL) | (1u << TUN_ENCAPLIMIT) |
                            (1u << TUN_FLOWINFO) | (1u << TUN_FLAGS);
    const uint16_t gre = (1u << TUN_IFLAGS) | (1u << TUN_OFLAGS) |
                         (1u << TUN_IKEY) | (1u << TUN_OKEY);
    int w[3];
    struct tunnel_observation t = {
        .mask = common | gre, .dev_ifindex = 5,
        .attrs = { .iflags = TUN_GRE_KEY | TUN_GRE_CSUM,
                   .oflags = TUN_GRE_KEY | TUN_GRE_SEQ,
                   .ikey = 0, .okey = 0x12345678 },
        .ip6 = { .hoplimit = 64, .encaplimit = 4,
                 .flowinfo = (46u << 20) | 74565u, .flags = 0x30000u }
    };
    assert(inet_pton(AF_INET6, "fd00:60::10", t.ip6.local) == 1);
    assert(inet_pton(AF_INET6, "fd00:60::20", t.ip6.remote) == 1);
    action_calls = 0;
    for (unsigned int i = 0; i < ARRAY_SIZE(names); i++) {
        struct node *n = graph_find_node(g, names[i]);
        assert(n);
        n->actions = &count_ops;
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SUBSCRIBE %s\n", names[i]);
        w[i] = request(g, cmd, SOCKET_KEEP);
        expect_line_contains(w[i], i == 2 ? "\"type\": \"snapshot\"" : "\"tunnel\": null");
        if (i == 1) {
            t.ip6.hoplimit = 0;
            t.ip6.flags |= IP6_TNL_F_USE_ORIG_TCLASS |
                           IP6_TNL_F_USE_ORIG_FLOWLABEL | IP6_TNL_F_IGN_ENCAP_LIMIT;
        } else if (i == 2) {
            t.mask = common | (1u << TUN_PROTO);
            t.ip6.flags = 0x30000u;
            t.ip6.hoplimit = 32;
            t.ip6.encaplimit = 0;
            t.proto = IPPROTO_IPIP;
        }
        assert(observe_tunnel(g, names[i], i + 30, kinds[i], &t, false, false));
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect_line_contains(w[i], i == 0 ?
            "\"hoplimit\": 64, \"tclass\": 46, \"flowlabel\": 74565, \"encaplimit\": 4, \"ikey\": 0, \"icsum\": true, \"iseq\": false, \"okey\": 305419896" :
            i == 1 ? "\"hoplimit\": \"inherit\", \"tclass\": \"inherit\", \"flowlabel\": \"inherit\", \"encaplimit\": \"none\"" :
            "\"hoplimit\": 32, \"tclass\": 46, \"flowlabel\": 74565, \"encaplimit\": 0, \"mode\": \"ipip6\", \"proto\": 4");
        assert(n->state == NODE_ACTIVE && !n->activated);
        assert(!observe_tunnel(g, names[i], i + 30, kinds[i], &t, false, false));
        socket_notify_subscribers(g, true);
        expect_pending(w[i]);
    }
    int fd = request(g, "STATUS gre6\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"kind\": \"ip6gre\", \"local\": \"fd00:60::10\", \"remote\": \"fd00:60::20\", \"dev_ifindex\": 5", "\"ttl\"");
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"kind\": \"ip6gretap\"");
    close(fd);

    t.proto = IPPROTO_IPV6;
    assert(observe_tunnel(g, "tnl6", 32, "ip6tnl", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"mode\": \"ip6ip6\", \"proto\": 41");
    t.proto = 0;
    assert(observe_tunnel(g, "tnl6", 32, "ip6tnl", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"mode\": \"any\", \"proto\": 0");
    t.ip6.flags ^= 0x70000u;
    assert(!observe_tunnel(g, "tnl6", 32, "ip6tnl", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_pending(w[2]);

    t.mask = common | gre;
    t.ip6.flags = IP6_TNL_F_USE_ORIG_FLOWLABEL;
    t.ip6.flowinfo = 16u << 20;
    t.ip6.hoplimit = 32;
    assert(inet_pton(AF_INET6, "fd00:60::30", t.ip6.remote) == 1);
    assert(observe_tunnel(g, "gre6", 30, "ip6gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"remote\": \"fd00:60::30\", \"dev_ifindex\": 5, \"hoplimit\": 32, \"tclass\": 16, \"flowlabel\": \"inherit\", \"encaplimit\": 0");
    assert(!observe_tunnel(g, "gre6", 30, "ip6gre", &t, false, true));
    expect_pending(w[0]);
    assert(observe_tunnel(g, "tap6", 31, "ip6gretap", &t, true, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[1], "\"dev_ifindex\": null, \"hoplimit\": 32");

    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"remote\": \"fd00:60::20\", \"key\": 100, \"hoplimit\": 64, \"tclass\": 46, \"flowlabel\": 74565, \"encaplimit\": 4", "fd00:60::30");
    close(fd);

    /* A partial report cannot imply IPv6 inheritance or numeric defaults. */
    t.mask = (1u << TUN_FLOWINFO) | (1u << TUN_ENCAPLIMIT);
    assert(observe_tunnel(g, "gre6", 30, "ip6gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": { \"kind\": \"ip6gre\", \"dev_ifindex\": null }");
    t.mask = 1u << TUN_FLAGS;
    t.ip6.flags = IP6_TNL_F_IGN_ENCAP_LIMIT;
    assert(observe_tunnel(g, "gre6", 30, "ip6gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": { \"kind\": \"ip6gre\", \"dev_ifindex\": null, \"encaplimit\": \"none\" }");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": null");
    assert(observe_tunnel(g, "gre6", 30, "ip6gre", &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"kind\": \"ip6gre\"");
    assert(observe_link(g, "gre6", 30, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"tunnel\": null");
    assert(!graph_find_node(g, "gre6")->tunnel_observed && !action_calls);
    for (unsigned int i = 0; i < ARRAY_SIZE(w); i++)
        close(w[i]);
    reap_disconnected();
    graph_destroy(g);
    puts("IPv6 tunnel observation and watch: OK");
}

/* Native VTI and XFRM linkinfo payloads. Marks use different byte
 * orders and XFRM external is a zero-length attribute, not a byte. */
static bool observe_ipsec(struct graph *g, const char *name, const char *kind,
                          unsigned int index, struct tunnel_observation *t,
                          bool malformed, bool remote_ns)
{
    union { struct nlmsghdr nh; char buf[512]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    if (remote_ns) {
        int32_t netnsid = 0;
        bond_test_attr(nh, IFLA_LINK_NETNSID, &netnsid, sizeof(netnsid));
    }
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
#define ATTR(f, id, v) do { if (t->mask & (1u << TUN_##f))     bond_test_attr(nh, id, &(v), sizeof(v)); } while (0)
    if (!strcmp(kind, "xfrm")) {
        ATTR(DEV, IFLA_XFRM_LINK, t->dev_ifindex);
        ATTR(IF_ID, IFLA_XFRM_IF_ID, t->if_id);
        if (t->external || malformed)
            bond_test_attr(nh, IFLA_XFRM_COLLECT_METADATA, &index, malformed ? 4 : 0);
    } else {
        ATTR(DEV, IFLA_VTI_LINK, t->dev_ifindex);
        if (!strcmp(kind, "vti6")) {
            ATTR(LOCAL, IFLA_VTI_LOCAL, t->ip6.local);
            ATTR(REMOTE, IFLA_VTI_REMOTE, t->ip6.remote);
        } else {
            ATTR(LOCAL, IFLA_VTI_LOCAL, t->attrs.local);
            ATTR(REMOTE, IFLA_VTI_REMOTE, t->attrs.remote);
        }
        uint32_t ikey = htonl(t->attrs.ikey), okey = htonl(t->attrs.okey);
        ATTR(IKEY, IFLA_VTI_IKEY, ikey);
        ATTR(OKEY, IFLA_VTI_OKEY, okey);
        ATTR(FWMARK, IFLA_VTI_FWMARK, t->attrs.fwmark);
        if (malformed)
            bond_test_attr(nh, IFLA_VTI_FWMARK, &index, 1);
    }
#undef ATTR
    bond_test_end(nh, data);
    bond_test_end(nh, info);
    return signal_netlink_apply(g, nh);
}

static void test_ipsec_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"v0\",\"type\":\"vti\",\"enabled\":true,"
           "\"auto\":false,\"tunnel\":{\"remote\":\"192.0.2.20\",\"key\":100,\"fwmark\":42}}"));
    assert(!config_add_node_json(g, "{\"id\":\"v6\",\"type\":\"vti6\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"x0\",\"type\":\"xfrm\",\"enabled\":true,"
           "\"auto\":false,\"xfrm\":{\"if_id\":300}}"));
    assert(!config_add_node_json(g, "{\"id\":\"xe\",\"type\":\"netdev\",\"auto\":false,\"enabled\":true}"));
    const char *names[] = {"v0", "v6", "x0", "xe"};
    const char *kinds[] = {"vti", "vti6", "xfrm", "xfrm"};
    const char *expected[] = {
        "\"tunnel\": { \"kind\": \"vti\", \"local\": \"192.0.2.10\", \"remote\": \"192.0.2.20\", \"dev_ifindex\": 5, \"ikey\": 0, \"okey\": 305419896, \"fwmark\": 42 }",
        "\"tunnel\": { \"kind\": \"vti6\", \"local\": \"fd00:90::10\", \"remote\": \"fd00:90::20\", \"dev_ifindex\": 5, \"ikey\": 0, \"okey\": 305419896, \"fwmark\": 42 }",
        "\"xfrm\": { \"external\": false, \"if_id\": 300, \"dev_ifindex\": 5 }",
        "\"xfrm\": { \"external\": true, \"dev_ifindex\": null }"
    };
    struct tunnel_observation t = {
        .mask = (1u << TUN_DEV) | (1u << TUN_LOCAL) | (1u << TUN_REMOTE) |
                (1u << TUN_IKEY) | (1u << TUN_OKEY) | (1u << TUN_FWMARK),
        .dev_ifindex = 5, .attrs = {.okey = 0x12345678, .fwmark = 42}
    };
    t.attrs.local = inet_addr("192.0.2.10");
    t.attrs.remote = inet_addr("192.0.2.20");
    assert(inet_pton(AF_INET6, "fd00:90::10", t.ip6.local) == 1);
    assert(inet_pton(AF_INET6, "fd00:90::20", t.ip6.remote) == 1);
    struct tunnel_observation v = t;
    int w[4];
    action_calls = 0;
    for (unsigned int i = 0; i < ARRAY_SIZE(names); i++) {
        struct node *n = graph_find_node(g, names[i]);
        assert(n);
        n->actions = &count_ops;
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SUBSCRIBE %s\n", names[i]);
        w[i] = request(g, cmd, SOCKET_KEEP);
        expect_line_contains(w[i], i < 2 ? "\"tunnel\": null" :
                                  i == 2 ? "\"xfrm\": null" : "\"type\": \"snapshot\"");
        if (i == 2) {
            t.mask = (1u << TUN_DEV) | (1u << TUN_IF_ID);
            t.if_id = 300;
        } else if (i == 3) {
            t.mask = 0;
            t.external = true;
        }
        assert(observe_ipsec(g, names[i], kinds[i], i + 90, &t, false, false));
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect_line_contains(w[i], expected[i]);
        assert(n->state == NODE_ACTIVE && !n->activated);
        assert(!observe_ipsec(g, names[i], kinds[i], i + 90, &t, false, false));
        assert(!observe_ipsec(g, names[i], kinds[i], i + 90, &t, true, false));
        socket_notify_subscribers(g, true);
        expect_pending(w[i]);
    }
    v.attrs.fwmark = 99;
    assert(observe_ipsec(g, "v0", "vti", 90, &v, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"fwmark\": 99");
    v.attrs.okey = 0;
    assert(observe_ipsec(g, "v6", "vti6", 91, &v, false, true));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[1], "\"dev_ifindex\": null, \"ikey\": 0, \"okey\": 0, \"fwmark\": 99");
    t.mask = (1u << TUN_IF_ID);
    t.if_id = 301;
    t.external = false;
    assert(observe_ipsec(g, "x0", "xfrm", 92, &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"xfrm\": { \"external\": false, \"if_id\": 301, \"dev_ifindex\": null }");
    int fd = request(g, "STATUS x0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"if_id\": 301");
    close(fd);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"xfrm\": { \"if_id\": 300 }", "\"if_id\": 301");
    close(fd);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"fwmark\": 42", "\"fwmark\": 99");
    close(fd);
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"xfrm\": null");
    assert(observe_ipsec(g, "x0", "xfrm", 92, &t, false, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"if_id\": 301");
    assert(observe_link(g, "x0", 92, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[2], "\"xfrm\": null");
    assert(!graph_find_node(g, "x0")->tunnel_observed && !action_calls);
    for (unsigned int i = 0; i < ARRAY_SIZE(w); i++)
        close(w[i]);
    reap_disconnected();
    graph_destroy(g);
    puts("VTI/VTI6/XFRM observation and watch: OK");
}

/* Model GETLINK payloads, not the creation request: notably VXLAN's
 * TTL_INHERIT is a byte in these messages. */
static bool observe_overlay(struct graph *g, const char *name, uint32_t index,
                            bool vx, const struct overlay_attrs *a,
                            bool remote_ns, bool malformed, bool external,
                            bool inherit_known)
{
    union { struct nlmsghdr nh; char buf[512]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    if (remote_ns) {
        int32_t netnsid = 0;
        bond_test_attr(nh, IFLA_LINK_NETNSID, &netnsid, sizeof(netnsid));
    }
    const char *kind = vx ? "vxlan" : "geneve";
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    bool ip6 = a->family == AF_INET6;
    size_t addrlen = ip6 ? 16 : 4;
    if (a->fields & (OV_FIELD(OV_REMOTE) | OV_FIELD(OV_GROUP)))
        bond_test_attr(nh, vx ? (ip6 ? IFLA_VXLAN_GROUP6 : IFLA_VXLAN_GROUP) :
                      (ip6 ? IFLA_GENEVE_REMOTE6 : IFLA_GENEVE_REMOTE), a->remote, addrlen);
    if (vx && (a->fields & OV_FIELD(OV_LOCAL)))
        bond_test_attr(nh, ip6 ? IFLA_VXLAN_LOCAL6 : IFLA_VXLAN_LOCAL, a->local, addrlen);
    uint8_t ttl = a->value[OV_TTL] == OV_TTL_INHERIT ? 0 : a->value[OV_TTL];
    uint8_t inherit = a->value[OV_TTL] == OV_TTL_INHERIT;
    uint8_t tos = a->value[OV_TOS], df = a->value[OV_DF];
    uint8_t csum = a->value[OV_CSUM], ztx = a->value[OV_ZERO_TX], zrx = a->value[OV_ZERO_RX];
    uint8_t learn = a->value[OV_LEARNING];
    uint16_t port = htons(a->value[OV_PORT]);
    uint32_t label = htonl(a->value[OV_LABEL]);
    uint16_t ports[] = {htons(a->srcport[0]), htons(a->srcport[1])};
#define ATTR(f, v, gn, x) do { if (a->fields & OV_FIELD(OV_##f)) \
    bond_test_attr(nh, vx ? IFLA_VXLAN_##v : IFLA_GENEVE_##gn, &(x), sizeof(x)); } while (0)
#define VX(f, v, x) do { if (vx && (a->fields & OV_FIELD(OV_##f))) \
    bond_test_attr(nh, IFLA_VXLAN_##v, &(x), sizeof(x)); } while (0)
    ATTR(ID, ID, ID, a->value[OV_ID]);
    ATTR(PORT, PORT, PORT, port);
    ATTR(TTL, TTL, TTL, ttl);
    if (inherit_known)
        bond_test_attr(nh, vx ? IFLA_VXLAN_TTL_INHERIT : IFLA_GENEVE_TTL_INHERIT,
                       &inherit, sizeof(inherit));
    ATTR(TOS, TOS, TOS, tos);
    ATTR(DF, DF, DF, df);
    ATTR(LABEL, LABEL, LABEL, label);
    ATTR(CSUM, UDP_CSUM, UDP_CSUM, csum);
    ATTR(ZERO_TX, UDP_ZERO_CSUM6_TX, UDP_ZERO_CSUM6_TX, ztx);
    ATTR(ZERO_RX, UDP_ZERO_CSUM6_RX, UDP_ZERO_CSUM6_RX, zrx);
    VX(DEV, LINK, a->value[OV_DEV]);
    VX(LEARNING, LEARNING, learn);
    VX(AGEING, AGEING, a->value[OV_AGEING]);
    VX(LIMIT, LIMIT, a->value[OV_LIMIT]);
    VX(SRCPORT, PORT_RANGE, ports);
#undef VX
#undef ATTR
    uint8_t metadata = external;
    if (vx || external)
        bond_test_attr(nh, vx ? IFLA_VXLAN_COLLECT_METADATA : IFLA_GENEVE_COLLECT_METADATA,
                       &metadata, vx ? 1 : 0);
    if (malformed)
        bond_test_attr(nh, vx ? IFLA_VXLAN_PORT : IFLA_GENEVE_PORT,
                       &index, sizeof(index));
    bond_test_end(nh, data);
    bond_test_end(nh, info);
    assert(nh->nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, nh);
}

static void test_overlay_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"vx4\",\"type\":\"vxlan\","
           "\"enabled\":true,\"auto\":false,\"vxlan\":{\"id\":1000,\"remote\":\"192.0.2.20\","
           "\"ttl\":64,\"learning\":true}}"));
    assert(!config_add_node_json(g, "{\"id\":\"vx6\",\"type\":\"vxlan\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"gn4\",\"type\":\"geneve\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"gn6\",\"type\":\"netdev\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"mc4\",\"type\":\"netdev\",\"auto\":false,\"enabled\":true}"));
    assert(!config_add_node_json(g, "{\"id\":\"mc6\",\"type\":\"vxlan\",\"auto\":false,\"enabled\":true}"));
    const char *names[] = {"vx4", "vx6", "gn4", "gn6", "mc4", "mc6"};
    const char *expected[] = {
        "\"vxlan\": { \"id\": 1000, \"remote\": \"192.0.2.20\", \"dstport\": 4789, \"ttl\": 64, \"tos\": \"inherit\", \"df\": \"inherit\", \"flowlabel\": 0, \"udpcsum\": true, \"udp6zerocsumtx\": false, \"udp6zerocsumrx\": false, \"local\": \"192.0.2.10\", \"dev_ifindex\": 5, \"learning\": true, \"ageing\": 300, \"maxaddress\": 256, \"srcport\": [40000,45000] }",
        "\"vxlan\": { \"id\": 1001, \"remote\": \"fd00:80::20\", \"dstport\": 4789, \"ttl\": \"inherit\", \"tos\": \"inherit\", \"df\": \"inherit\", \"flowlabel\": 74565",
        "\"geneve\": { \"id\": 2000, \"remote\": \"192.0.2.20\", \"dstport\": 6081, \"ttl\": 64, \"tos\": \"inherit\", \"df\": \"inherit\", \"flowlabel\": 0, \"udpcsum\": true, \"udp6zerocsumrx\": false }",
        "\"geneve\": { \"id\": 2001, \"remote\": \"fd00:80::20\", \"dstport\": 6081, \"ttl\": \"inherit\", \"tos\": \"inherit\", \"df\": \"inherit\", \"flowlabel\": 74565, \"udp6zerocsumtx\": false, \"udp6zerocsumrx\": false }",
        "\"group\": \"239.1.1.100\", \"learning\": true",
        "\"group\": \"ff05::100\", \"learning\": true"
    };
    struct overlay_attrs all[6] = {0};
    int w[6];
    action_calls = 0;
    for (unsigned int i = 0; i < ARRAY_SIZE(names); i++) {
        struct node *n = graph_find_node(g, names[i]);
        assert(n);
        n->actions = &count_ops;
        bool vx = i < 2 || i >= 4, ip6 = i & 1;
        struct overlay_attrs *a = &all[i];
        a->family = ip6 ? AF_INET6 : AF_INET;
        a->fields = OV_FIELD(OV_ID) | OV_FIELD(OV_REMOTE) | OV_FIELD(OV_PORT) |
                    OV_FIELD(OV_TTL) | OV_FIELD(OV_TOS) | OV_FIELD(OV_DF) |
                    OV_FIELD(OV_LABEL) | OV_FIELD(OV_ZERO_RX);
        a->value[OV_ID] = (vx ? (i >= 4 ? 3000 : 1000) : 2000) + ip6;
        a->value[OV_PORT] = vx ? 4789 : 6081;
        a->value[OV_TTL] = ip6 ? OV_TTL_INHERIT : 64;
        a->value[OV_TOS] = 1;
        a->value[OV_DF] = 2;
        a->value[OV_LABEL] = ip6 ? 74565 : 0;
        if (vx || !ip6) {
            a->fields |= OV_FIELD(OV_CSUM);
            a->value[OV_CSUM] = 1;
        }
        if (vx || ip6)
            a->fields |= OV_FIELD(OV_ZERO_TX);
        if (vx) {
            a->fields |= OV_FIELD(OV_LOCAL) | OV_FIELD(OV_DEV) | OV_FIELD(OV_LEARNING) |
                         OV_FIELD(OV_AGEING) | OV_FIELD(OV_LIMIT) | OV_FIELD(OV_SRCPORT);
            a->value[OV_DEV] = 5;
            a->value[OV_LEARNING] = 1;
            a->value[OV_AGEING] = 300;
            a->value[OV_LIMIT] = 256;
            if (!i) {
                a->srcport[0] = 40000; a->srcport[1] = 45000;
            }
            assert(inet_pton(a->family, ip6 ? "fd00:80::10" : "192.0.2.10", a->local) == 1);
        }
        const char *dst = i >= 4 ? (ip6 ? "ff05::100" : "239.1.1.100") :
                                  (ip6 ? "fd00:80::20" : "192.0.2.20");
        assert(inet_pton(a->family, dst, a->remote) == 1);
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SUBSCRIBE %s\n", names[i]);
        w[i] = request(g, cmd, SOCKET_KEEP);
        expect_line_contains(w[i], i == 3 || i == 4 ? "\"type\": \"snapshot\"" :
                                   vx ? "\"vxlan\": null" : "\"geneve\": null");
        assert(observe_overlay(g, names[i], i + 70, vx, a, false, false, false, true));
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect_line_contains(w[i], expected[i]);
        assert(n->state == NODE_ACTIVE && !n->activated);
        assert(!observe_overlay(g, names[i], i + 70, vx, a, false, false, false, true));
        socket_notify_subscribers(g, true);
        expect_pending(w[i]);
    }
    int fd = request(g, "STATUS vx4\n", SOCKET_CLOSE);
    expect_line_contains(fd, expected[0]);
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, expected[3]);
    close(fd);

    struct overlay_attrs a = all[0];
    a.value[OV_TTL] = 0;
    a.value[OV_LEARNING] = 0;
    a.value[OV_AGEING] = 60;
    assert(inet_pton(AF_INET, "192.0.2.30", a.remote) == 1);
    assert(observe_overlay(g, "vx4", 70, true, &a, false, false, false, true));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"learning\": false, \"ageing\": 60");
    fd = request(g, "STATUS vx4\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"remote\": \"192.0.2.30\", \"dstport\": 4789, \"ttl\": 0");
    close(fd);
    assert(!observe_overlay(g, "vx4", 70, true, &a, false, true, false, true));
    socket_notify_subscribers(g, true);
    expect_pending(w[0]);

    struct overlay_attrs b = all[3];
    b.value[OV_TTL] = 32;
    b.value[OV_LABEL] = 1;
    assert(observe_overlay(g, "gn6", 73, false, &b, false, false, false, true));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[3], "\"ttl\": 32, \"tos\": \"inherit\", \"df\": \"inherit\", \"flowlabel\": 1");
    b.fields = 0;
    assert(observe_overlay(g, "gn6", 73, false, &b, false, false, true, false));
    socket_notify_subscribers(g, true);
    expect_line_filtered(w[3], "\"geneve\": { \"external\": true }", "\"ttl\"");
    assert(observe_overlay(g, "vx4", 70, true, &a, true, false, false, true));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"dev_ifindex\": null");
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"vxlan\": { \"id\": 1000, \"remote\": \"192.0.2.20\", \"ttl\": 64, \"learning\": true }", "192.0.2.30");
    close(fd);

    /* With missing inheritance information a raw TTL does not imply
     * fixed or inherited; metadata mode is observation only. */
    a.fields = OV_FIELD(OV_TTL);
    assert(observe_overlay(g, "vx4", 70, true, &a, false, false, true, false));
    socket_notify_subscribers(g, true);
    expect_line_filtered(w[0], "\"vxlan\": { \"dev_ifindex\": null, \"external\": true }", "\"ttl\"");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"vxlan\": null");
    assert(observe_overlay(g, "vx4", 70, true, &all[0], false, false, false, true));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], expected[0]);
    assert(observe_link(g, "vx4", 70, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"vxlan\": null");
    assert(!graph_find_node(g, "vx4")->overlay_observed);
    assert(observe_overlay(g, "vx4", 80, false, &all[2], false, false, false, true));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], expected[2]);
    assert(observe_link(g, "vx4", 80, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                        AF_UNSPEC, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w[0], "\"vxlan\": null");
    assert(!graph_find_node(g, "vx4")->overlay_observed && !action_calls);
    for (unsigned int i = 0; i < ARRAY_SIZE(w); i++)
        close(w[i]);
    reap_disconnected();
    graph_destroy(g);
    puts("VXLAN/GENEVE observation and watch: OK");
}

static bool observe_tuntap(struct graph *g, const char *name, uint32_t index,
                            unsigned int flags, const struct tuntap_observation *o,
                            bool malformed)
{
    union { struct nlmsghdr nh; char buf[512]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = flags;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_INFO_KIND, "tun", sizeof("tun"));
    struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
    bond_test_attr(nh, IFLA_TUN_TYPE, &o->type, sizeof(o->type));
    if (o->attrs.fields & TT_FIELD(TT_USER))
        bond_test_attr(nh, IFLA_TUN_OWNER, &o->attrs.user, sizeof(o->attrs.user));
    if (o->attrs.fields & TT_FIELD(TT_GROUP))
        bond_test_attr(nh, IFLA_TUN_GROUP, &o->attrs.group, sizeof(o->attrs.group));
    static const unsigned int ids[] = { IFLA_TUN_PI, IFLA_TUN_VNET_HDR, IFLA_TUN_MULTI_QUEUE };
    for (unsigned int i = 0; i < ARRAY_SIZE(ids); i++) {
        unsigned int bit = TT_FIELD(TT_PI + i);
        uint8_t value = !!(o->attrs.flags & bit);
        if (o->attrs.fields & bit)
            bond_test_attr(nh, ids[i], &value, sizeof(value));
    }
    uint8_t persist = o->persist;
    if (o->known & TT_FIELD(TT_PERSIST))
        bond_test_attr(nh, IFLA_TUN_PERSIST, &persist, sizeof(persist));
    if (o->known & TT_FIELD(TT_NUMQUEUES))
        bond_test_attr(nh, IFLA_TUN_NUM_QUEUES, &o->numqueues, sizeof(o->numqueues));
    if (o->known & TT_FIELD(TT_NUMDISABLED))
        bond_test_attr(nh, IFLA_TUN_NUM_DISABLED_QUEUES, &o->numdisabled, sizeof(o->numdisabled));
    if (malformed)
        bond_test_attr(nh, IFLA_TUN_NUM_QUEUES, &persist, sizeof(persist));
    bond_test_end(nh, data);
    bond_test_end(nh, info);
    assert(nh->nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, nh);
}

static void test_tuntap_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"tt0\",\"type\":\"tap\",\"enabled\":true,"
           "\"auto\":false,\"tuntap\":{\"user\":1000,\"pi\":false,\"multi_queue\":true}}"));
    assert(!config_add_node_json(g, "{\"id\":\"tt1\",\"type\":\"netdev\",\"enabled\":true,\"auto\":false}"));
    struct node *n = graph_find_node(g, "tt0");
    n->actions = &count_ops;
    action_calls = 0;
    int w = request(g, "SUBSCRIBE tt0\n", SOCKET_KEEP);
    expect_line_contains(w, "\"tuntap\": null");
    struct tuntap_observation o = {
        .type = IFF_TAP, .persist = true,
        .known = TT_FIELD(TT_PERSIST) | TT_FIELD(TT_NUMQUEUES) | TT_FIELD(TT_NUMDISABLED),
        .attrs = {.user = 1000, .group = 0, .fields = 31,
                  .flags = TT_FIELD(TT_VNET_HDR) | TT_FIELD(TT_MULTI_QUEUE)}
    };
    const char *initial = "\"tuntap\": { \"type\": \"tap\", \"user\": 1000, \"group\": 0, "
        "\"pi\": false, \"vnet_hdr\": true, \"multi_queue\": true, \"persist\": true, "
        "\"numqueues\": 0, \"numdisabled\": 0 }";
    assert(observe_tuntap(g, "tt0", 40, IFF_UP, &o, false));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, initial);
    int fd = request(g, "STATUS tt0\n", SOCKET_CLOSE);
    expect_line_contains(fd, initial);
    close(fd);
    assert(!observe_tuntap(g, "tt0", 40, IFF_UP, &o, false));
    socket_notify_subscribers(g, true);
    expect_pending(w);

    unsigned int up = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    o.numqueues = 2;
    assert(observe_tuntap(g, "tt0", 40, up, &o, false));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"numqueues\": 2, \"numdisabled\": 0");
    assert(n->state == NODE_ACTIVE && !n->activated);
    o.numqueues = 1;
    o.numdisabled = 1;
    assert(observe_tuntap(g, "tt0", 40, up, &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"numqueues\": 1, \"numdisabled\": 1");
    o.attrs.user = 2000;
    o.attrs.fields &= ~TT_FIELD(TT_GROUP);
    o.attrs.flags |= TT_FIELD(TT_PI);
    o.persist = false;
    assert(observe_tuntap(g, "tt0", 40, up, &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"user\": 2000, \"group\": null, \"pi\": true");
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"persist\": false, \"numqueues\": 1, \"numdisabled\": 1");
    close(fd);
    assert(!observe_tuntap(g, "tt0", 40, up, &o, true));
    socket_notify_subscribers(g, true);
    expect_pending(w);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"tuntap\": { \"user\": 1000, \"pi\": false, \"multi_queue\": true }",
                         "\"numqueues\"");
    close(fd);

    /* Single-queue device: the kernel does not expose count attributes. */
    struct tuntap_observation single = {
        .type = IFF_TUN, .known = TT_FIELD(TT_PERSIST),
        .attrs = {.fields = TT_FIELD(TT_PI) | TT_FIELD(TT_VNET_HDR) | TT_FIELD(TT_MULTI_QUEUE)}
    };
    assert(observe_tuntap(g, "tt1", 41, up, &single, false));
    fd = request(g, "STATUS tt1\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"tuntap\": { \"type\": \"tun\", \"user\": null, \"group\": null, "
                         "\"pi\": false, \"vnet_hdr\": false, \"multi_queue\": false, \"persist\": false, "
                         "\"numqueues\": null, \"numdisabled\": null }");
    close(fd);
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"tuntap\": null");
    assert(observe_tuntap(g, "tt0", 40, up, &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"numqueues\": 1, \"numdisabled\": 1");
    assert(observe_link(g, "tt0", 40, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"tuntap\": null");
    assert(!n->tuntap_observed);
    assert(observe_tuntap(g, "tt0", 50, up, &single, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"type\": \"tun\", \"user\": null");
    assert(observe_link(g, "tt0", 50, 0, up, AF_UNSPEC, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"tuntap\": null");
    assert(!n->tuntap_observed && !action_calls);
    close(w);
    reap_disconnected();
    graph_destroy(g);
    puts("TUN/TAP observation and watch: OK");
}

/* Native OVPN mode is immutable for a device, but a passive node can
 * see a different mode if the interface is recreated externally. */
static bool observe_ovpn(struct graph *g, const char *name, uint32_t index,
                         const char *kind, int mode, bool malformed)
{
    union { struct nlmsghdr nh; char buf[128]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    if (mode >= 0) {
        struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
        uint8_t v = mode;
        uint32_t wide = mode;
        /* Stable upstream IFLA_OVPN_MODE u8, independent of host headers. */
        bond_test_attr(nh, 1, malformed ? (void *)&wide : (void *)&v,
                       malformed ? sizeof(wide) : sizeof(v));
        bond_test_end(nh, data);
    }
    /* INFO_KIND deliberately follows INFO_DATA. */
    bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    bond_test_end(nh, info);
    assert(nh->nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, nh);
}

static void test_ovpn_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"ov0\",\"type\":\"ovpn\",\"enabled\":true,"
           "\"auto\":false,\"ovpn\":{\"mode\":\"mp\"}}"));
    assert(!config_add_node_json(g, "{\"id\":\"ov1\",\"type\":\"netdev\",\"enabled\":true,\"auto\":false}"));
    assert(!config_add_node_json(g, "{\"id\":\"wg0\",\"type\":\"wireguard\",\"enabled\":true,\"auto\":false}"));
    struct node *n = graph_find_node(g, "ov0");
    n->actions = &count_ops;
    action_calls = 0;
    int w = request(g, "SUBSCRIBE ov0\n", SOCKET_KEEP);
    expect_line_contains(w, "\"ovpn\": null");

    assert(observe_ovpn(g, "ov0", 40, "ovpn", 0, false));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": { \"mode\": \"p2p\" }");
    int fd = request(g, "STATUS ov0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"ovpn\": { \"mode\": \"p2p\" }");
    close(fd);
    assert(n->ovpn_mode_known && n->ovpn_mode == 0 && !n->activated);

    /* Identical snapshots and malformed data cannot generate mode events. */
    assert(!observe_ovpn(g, "ov0", 40, "ovpn", 0, false));
    assert(!observe_ovpn(g, "ov0", 40, "ovpn", 1, true));
    assert(!observe_ovpn(g, "ov0", 40, "ovpn", 2, false));
    socket_notify_subscribers(g, true);
    expect_pending(w);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"ovpn\": { \"mode\": \"mp\" }", "\"mode\": \"p2p\"");
    close(fd);

    /* Generic nodes also observe actual OVPN kind, not graph intent. */
    assert(observe_ovpn(g, "ov1", 41, "ovpn", 1, false));
    fd = request(g, "SUBSCRIBE ov1\n", SOCKET_KEEP);
    expect_line_contains(fd, "\"ovpn\": { \"mode\": \"mp\" }");
    close(fd);
    reap_disconnected();
    assert(observe_ovpn(g, "wg0", 42, "wireguard", -1, false));
    fd = request(g, "STATUS wg0\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"id\": \"wg0\"", "\"ovpn\"");
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"ovpn\": { \"mode\": \"mp\" }");
    close(fd);

    /* Missing mode -> unknown, not p2p; loss of sync hides cached data. */
    assert(observe_ovpn(g, "ov0", 40, "ovpn", -1, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": null");
    assert(observe_ovpn(g, "ov0", 40, "ovpn", 0, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": { \"mode\": \"p2p\" }");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": null");
    assert(observe_ovpn(g, "ov0", 40, "ovpn", 0, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": { \"mode\": \"p2p\" }");

    /* Delete and re-create with same name, new ifindex and different mode. */
    assert(observe_link(g, "ov0", 40, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": null");
    assert(!n->ovpn_mode_known);
    assert(observe_ovpn(g, "ov0", 50, "ovpn", 1, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": { \"mode\": \"mp\" }");
    assert(observe_ovpn(g, "ov0", 51, "dummy", -1, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"ovpn\": null");
    assert(!n->ovpn_mode_known && !action_calls);
    close(w);
    reap_disconnected();
    graph_destroy(g);
    puts("OVPN mode observation and watch: OK");
}

/* Build genuine nested RTNL link info, including XSTATS before KIND. */
static bool observe_can(struct graph *g, const char *name, uint32_t index,
                        const char *kind, const struct can_observation *o,
                        bool malformed)
{
    union { struct nlmsghdr nh; char buf[512]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
    if (o) {
        const struct can_attrs *a = &o->attrs;
        struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA | NLA_F_NESTED, NULL, 0);
        if (a->fields & CAN_FIELD(CF_BITRATE)) {
            struct can_bittiming bt = { .bitrate = a->values[CF_BITRATE],
                .sample_point = a->values[CF_SAMPLE_POINT] };
            bond_test_attr(nh, IFLA_CAN_BITTIMING, &bt, sizeof(bt));
        }
        if (a->fields & CAN_FIELD(CF_DBITRATE)) {
            struct can_bittiming bt = { .bitrate = a->values[CF_DBITRATE],
                .sample_point = a->values[CF_DSAMPLE_POINT] };
            bond_test_attr(nh, IFLA_CAN_DATA_BITTIMING, &bt, sizeof(bt));
        }
        if (a->mask) {
            /* The kernel's GETLINK mask is zero, unlike SETLINK. */
            struct can_ctrlmode cm = { .flags = a->flags };
            bond_test_attr(nh, IFLA_CAN_CTRLMODE, &cm, sizeof(cm));
        }
        if (a->fields & CAN_FIELD(CF_RESTART_MS))
            bond_test_attr(nh, IFLA_CAN_RESTART_MS, &a->values[CF_RESTART_MS], sizeof(uint32_t));
        if (a->fields & CAN_FIELD(CF_TERMINATION)) {
            uint16_t term = a->values[CF_TERMINATION];
            bond_test_attr(nh, IFLA_CAN_TERMINATION, &term, sizeof(term));
        }
        if (o->state_known)
            bond_test_attr(nh, IFLA_CAN_STATE, &o->state, sizeof(o->state));
        if (o->berr_known)
            bond_test_attr(nh, IFLA_CAN_BERR_COUNTER, &o->berr,
                           malformed ? 1 : sizeof(o->berr));
        /* Ignore unknown future attributes. */
        bond_test_attr(nh, 123, NULL, 0);
        bond_test_end(nh, data);
        if (o->stats_known)
            bond_test_attr(nh, IFLA_INFO_XSTATS, &o->stats, sizeof(o->stats));
    }
    bond_test_attr(nh, IFLA_INFO_KIND, kind, strlen(kind) + 1);
    bond_test_end(nh, info);
    assert(nh->nlmsg_len <= sizeof(msg));
    return signal_netlink_apply(g, nh);
}

static void test_can_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"can0\",\"type\":\"can\",\"enabled\":true,"
           "\"auto\":false,\"can\":{\"bitrate\":250000,\"loopback\":false}}"));
    assert(!config_add_node_json(g, "{\"id\":\"vc0\",\"type\":\"vcan\",\"enabled\":true,\"auto\":false}"));
    assert(!config_add_node_json(g, "{\"id\":\"vx0\",\"type\":\"vxcan\",\"enabled\":true,"
           "\"auto\":false,\"peer\":\"vx1\"}"));
    assert(!config_add_node_json(g, "{\"id\":\"gen0\",\"type\":\"netdev\",\"enabled\":true,\"auto\":false}"));
    struct node *n = graph_find_node(g, "can0");
    n->actions = &count_ops;
    action_calls = 0;
    int w = request(g, "SUBSCRIBE can0\n", SOCKET_KEEP);
    expect_line_contains(w, "\"can\": null");

    struct can_observation o = {
        .attrs = { .fields = (1u << CF_COUNT) - 1, .mask = UINT32_MAX,
            .values = { 500000, 875, 2000000, 800, 100, 120 },
            .flags = CAN_CTRLMODE_LOOPBACK | CAN_CTRLMODE_LISTENONLY |
                CAN_CTRLMODE_3_SAMPLES | CAN_CTRLMODE_ONE_SHOT |
                CAN_CTRLMODE_BERR_REPORTING | CAN_CTRLMODE_FD |
                CAN_CTRLMODE_FD_NON_ISO | CAN_CTRLMODE_PRESUME_ACK |
                CAN_CTRLMODE_CC_LEN8_DLC },
        .state = CAN_STATE_ERROR_ACTIVE, .state_known = true,
        .berr_known = true, .stats_known = true,
        .berr = { .txerr = 0, .rxerr = 1 },
        .stats = { .bus_error = 123, .arbitration_lost = 4,
                   .error_warning = 5, .error_passive = 6, .bus_off = 7, .restarts = 8 },
    };
    assert(observe_can(g, "can0", 40, "can", &o, false));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"can\": { \"kind\": \"can\", \"state\": \"ERROR-ACTIVE\", "
        "\"bitrate\": 500000, \"sample-point\": 0.875, \"dbitrate\": 2000000, "
        "\"dsample-point\": 0.800, \"restart-ms\": 100, \"termination\": 120, "
        "\"loopback\": true, \"listen-only\": true, \"triple-sampling\": true, "
        "\"one-shot\": true, \"berr-reporting\": true, \"fd\": true, "
        "\"fd-non-iso\": true, \"presume-ack\": true, \"cc-len8-dlc\": true, "
        "\"berr-counter\": { \"tx\": 0, \"rx\": 1 }, \"stats\": { \"re-started\": 8, "
        "\"bus-errors\": 123, \"arbit-lost\": 4, \"error-warn\": 5, \"error-pass\": 6, \"bus-off\": 7 } }");
    int fd = request(g, "STATUS can0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"state\": \"ERROR-ACTIVE\"");
    close(fd);
    assert(n->can_observed && !n->activated);

    assert(!observe_can(g, "can0", 40, "can", &o, false));
    o.attrs.flags |= CAN_CTRLMODE_TDC_AUTO;
    assert(!observe_can(g, "can0", 40, "can", &o, false));
    o.berr.rxerr = 100;
    assert(!observe_can(g, "can0", 40, "can", &o, true));
    socket_notify_subscribers(g, true);
    expect_pending(w);
    assert(n->can_observed->berr.rxerr == 1);

    /* Counter-only changes and state-only changes generate events. */
    assert(observe_can(g, "can0", 40, "can", &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"berr-counter\": { \"tx\": 0, \"rx\": 100 }");
    o.stats.bus_error++;
    assert(observe_can(g, "can0", 40, "can", &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"bus-errors\": 124");
    static const char *const states[] = {
        "\"state\": \"ERROR-WARNING\"", "\"state\": \"ERROR-PASSIVE\"",
        "\"state\": \"BUS-OFF\"", "\"state\": \"STOPPED\"", "\"state\": \"SLEEPING\""
    };
    for (unsigned int k = 0; k < ARRAY_SIZE(states); k++) {
        o.state = CAN_STATE_ERROR_WARNING + k;
        assert(observe_can(g, "can0", 40, "can", &o, false));
        socket_notify_subscribers(g, true);
        expect_line_contains(w, states[k]);
    }
    o.attrs.flags = 0;
    assert(observe_can(g, "can0", 40, "can", &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"loopback\": false, \"listen-only\": false, \"triple-sampling\": false, "
        "\"one-shot\": false, \"berr-reporting\": false, \"fd\": false, "
        "\"fd-non-iso\": false, \"presume-ack\": false, \"cc-len8-dlc\": false");
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"can\": { \"bitrate\": 250000, \"loopback\": false }", "\"berr-counter\"");
    close(fd);

    /* Missing attributes are unknown, not zero/false. Virtual links
     * only have a kind; their MTU lives in the generic link object. */
    assert(observe_can(g, "can0", 40, "can", NULL, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"can\": { \"kind\": \"can\", \"state\": null, "
        "\"bitrate\": null, \"sample-point\": null, \"dbitrate\": null, "
        "\"dsample-point\": null, \"restart-ms\": null, \"termination\": null, "
        "\"loopback\": null, \"listen-only\": null, \"triple-sampling\": null, "
        "\"one-shot\": null, \"berr-reporting\": null, \"fd\": null, "
        "\"fd-non-iso\": null, \"presume-ack\": null, \"cc-len8-dlc\": null, "
        "\"berr-counter\": null, \"stats\": null }");
    assert(observe_can(g, "vc0", 41, "vcan", NULL, false));
    assert(observe_can(g, "vx0", 42, "vxcan", NULL, false));
    assert(observe_can(g, "gen0", 43, "can", &o, false));
    fd = request(g, "STATUS vc0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"can\": { \"kind\": \"vcan\" }");
    close(fd);
    fd = request(g, "STATUS vx0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"can\": { \"kind\": \"vxcan\" }");
    close(fd);
    fd = request(g, "STATUS gen0\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"can\": { \"kind\": \"can\", \"state\": \"SLEEPING\"");
    close(fd);

    assert(observe_can(g, "can0", 40, "can", &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"state\": \"SLEEPING\"");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"can\": null");
    assert(observe_can(g, "can0", 40, "can", &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"state\": \"SLEEPING\"");
    assert(observe_link(g, "can0", 40, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"can\": null");
    assert(!n->can_observed);
    assert(observe_can(g, "can0", 50, "can", &o, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"state\": \"SLEEPING\"");
    assert(observe_can(g, "can0", 51, "dummy", NULL, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"can\": null");
    assert(!n->can_observed && !action_calls);
    close(w);
    reap_disconnected();
    graph_destroy(g);
    puts("CAN controller and virtual CAN observation and watch: OK");
}

static void test_offload_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"test0\",\"type\":\"ethernet\","
        "\"enabled\":true,\"auto\":false,\"offload\":{\"gro\":false}}"));
    struct node *n = graph_find_node(g, "test0");
    int w = request(g, "SUBSCRIBE test0\n", SOCKET_KEEP);
    expect_line_contains(w, "\"offload\": null");
    assert(observe_link(g, "test0", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                        AF_UNSPEC, RTM_NEWLINK));
    assert(graph_observe_offload(n, OFF_MASK, OFF_MASK & ~OFF_BIT(OFF_LRO)));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    const char *all = "\"offload\": { \"gro\": true, \"gso\": true, \"tso\": true, "
        "\"lro\": false, \"rx\": true, \"tx\": true, \"rxvlan\": true, \"txvlan\": true, \"sg\": true }";
    expect_line_contains(w, all);
    int fd = request(g, "STATUS test0\n", SOCKET_CLOSE);
    expect_line_contains(fd, all);
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, all);
    close(fd);
    assert(!graph_observe_offload(n, OFF_MASK, OFF_MASK & ~OFF_BIT(OFF_LRO)));
    socket_notify_subscribers(g, true);
    expect_pending(w);
    assert(graph_observe_offload(n, OFF_BIT(OFF_GRO), 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"gro\": false, \"gso\": null");
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"offload\": { \"gro\": false }", "\"gso\"");
    close(fd);
    assert(observe_link(g, "test0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"offload\": null");
    close(w);
    reap_disconnected();
    graph_destroy(g);
}

static void test_ethtool_params_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"test0\",\"type\":\"ethernet\","
        "\"auto\":false,\"channels\":{\"tx\":1},\"rings\":{\"rx\":256},"
        "\"pause\":{\"autoneg\":false}}"));
    struct node *n = graph_find_node(g, "test0");
    int w = request(g, "SUBSCRIBE test0\n", SOCKET_KEEP);
    expect_line_contains(w, "\"channels\": null, \"rings\": null, \"pause\": null");
    assert(observe_link(g, "test0", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                        AF_UNSPEC, RTM_NEWLINK));
    struct ethtool_param_observation c = {{0, 2, 0, 0}, {4, 8, 0, 0}};
    struct ethtool_param_observation r = {{512, 0, 0, 1024}, {4096, 0, 0, 4096}};
    struct ethtool_param_observation p = {{1, 0, 1, 0}, {0}};
    assert(graph_observe_ethtool_params(n, ET_PARAMS_CHANNELS, &c));
    assert(graph_observe_ethtool_params(n, ET_PARAMS_RINGS, &r));
    assert(graph_observe_ethtool_params(n, ET_PARAMS_PAUSE, &p));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    const char *all = "\"channels\": { \"rx\": 0, \"tx\": 2, \"other\": null, \"combined\": null, "
        "\"max\": { \"rx\": 4, \"tx\": 8, \"other\": 0, \"combined\": 0 } }, "
        "\"rings\": { \"rx\": 512, \"rx-mini\": null, \"rx-jumbo\": null, \"tx\": 1024, "
        "\"max\": { \"rx\": 4096, \"rx-mini\": 0, \"rx-jumbo\": 0, \"tx\": 4096 } }, "
        "\"pause\": { \"autoneg\": true, \"rx\": false, \"tx\": true }";
    expect_line_contains(w, all);
    int fd = request(g, "STATUS test0\n", SOCKET_CLOSE);
    expect_line_contains(fd, all);
    close(fd);
    fd = request(g, "STATUS\n", SOCKET_CLOSE);
    expect_line_contains(fd, all);
    close(fd);
    assert(!graph_observe_ethtool_params(n, ET_PARAMS_CHANNELS, &c));
    socket_notify_subscribers(g, true);
    expect_pending(w);
    c.max[1] = 16;
    assert(graph_observe_ethtool_params(n, ET_PARAMS_CHANNELS, &c));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"max\": { \"rx\": 4, \"tx\": 16");
    assert(graph_observe_ethtool_params(n, ET_PARAMS_RINGS, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"rings\": null");
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"channels\": { \"tx\": 1 }, \"rings\": { \"rx\": 256 }, \"pause\": { \"autoneg\": false }", "\"max\"");
    close(fd);
    assert(observe_link(g, "test0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"channels\": null, \"rings\": null, \"pause\": null");
    close(w);
    reap_disconnected();
    graph_destroy(g);
    puts("ethtool parameter STATUS/WATCH/SAVE: OK");
}

static void test_link_attribute_observation(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"id\":\"dummy0\",\"type\":\"dummy\","
        "\"enabled\":true,\"auto\":false,\"mtu\":1400,"
        "\"address\":\"02:00:00:00:00:10\",\"alias\":\"Configured\"}"));
    struct node *n = graph_find_node(g, "dummy0");
    assert(n);
    n->actions = &count_ops;
    action_calls = 0;
    int watch = request(g, "SUBSCRIBE dummy0\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"link\": null");

    uint8_t mac[6] = { 2, 0, 0, 0, 0, 16 };
    assert(observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1400,
                              mac, sizeof(mac), "Configured"));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch,
        "\"link\": { \"mtu\": 1400, \"address\": \"02:00:00:00:00:10\", \"alias\": \"Configured\" }");
    assert(n->state == NODE_ACTIVE && !n->activated && !action_calls);

    /* Each attribute independently changes WATCH with no readiness change. */
    assert(observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1450,
                              mac, sizeof(mac), "Configured"));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"mtu\": 1450");
    mac[5] = 17;
    assert(observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1450,
                              mac, sizeof(mac), "Configured"));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"address\": \"02:00:00:00:00:11\"");

    const char alias[] = "Manual \"tag\" \\ path\n\xc3\xa9\xff";
    assert(observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1450,
                              mac, sizeof(mac), alias));
    socket_notify_subscribers(g, true);
    const char expected[] = "\"alias\": \"Manual \\\"tag\\\" \\\\ path\\u000a\xc3\xa9\\u00ff\"";
    expect_line_contains(watch, expected);

    const char *commands[] = { "STATUS dummy0\n", "STATUS\n" };
    for (size_t i = 0; i < ARRAY_SIZE(commands); i++) {
        int fd = request(g, commands[i], SOCKET_CLOSE);
        expect_line_contains(fd, expected);
        close(fd);
    }
    int fd = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(fd, expected);
    close(fd);
    reap_disconnected();
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"mtu\": 1400, \"address\": \"02:00:00:00:00:10\", \"alias\": \"Configured\"",
                         "Manual");
    close(fd);
    assert(n->state == NODE_ACTIVE && !n->activated && !action_calls);

    /* Unchanged complete messages and incomplete bridge messages do not notify. */
    uint32_t revision = n->link_attr_revision;
    assert(!observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1450,
                               mac, sizeof(mac), alias));
    assert(!observe_attributes(g, "dummy0", 10, AF_BRIDGE, 9000,
                               mac, sizeof(mac), "ignored"));
    socket_notify_subscribers(g, true);
    expect_pending(watch);
    assert(n->link_attr_revision == revision);

    /* Omitted alias in a full message means the kernel alias was cleared. */
    assert(observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1450,
                              mac, sizeof(mac), NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"alias\": \"\"");
    assert(n->link_alias_known && !n->link_alias);

    /* Intent replacement preserves actual observations. */
    assert(!config_replace_node_json(g, "{\"id\":\"dummy0\",\"type\":\"dummy\","
        "\"enabled\":true,\"auto\":false,\"mtu\":1500,\"alias\":\"New intent\"}"));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"link\": { \"mtu\": 1450, \"address\": \"02:00:00:00:00:11\", \"alias\": \"\" }");

    /* Lost notifications make the observation unknown until a valid baseline. */
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"link\": null");
    assert(observe_attributes(g, "dummy0", 10, AF_UNSPEC, 1450,
                              mac, sizeof(mac), NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"mtu\": 1450");

    /* No stale attributes after removal, new lifecycle or rename. */
    assert(observe_link(g, "dummy0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"link\": null");
    assert(!n->link_mtu_known && !n->link_address_known &&
           !n->link_alias_known && !n->link_alias);
    assert(observe_attributes(g, "dummy0", 11, AF_UNSPEC, 1300,
                              NULL, 0, "New device"));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"link\": { \"mtu\": 1300, \"address\": null, \"alias\": \"New device\" }");
    assert(!observe_link(g, "dummy0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    assert(observe_attributes(g, "renamed", 11, AF_UNSPEC, 1300,
                              NULL, 0, "New device"));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"link\": null");
    assert(!n->link_alias && !n->kernel_present && !action_calls);
    close(watch);
    reap_disconnected();
    graph_destroy(g);
    puts("link attribute observation: OK");
}

/* Full-link dump AF_SPEC and partial IPv6 multicast PROTINFO carry the
 * same flags, but the latter must not modify link presence or attributes. */
static bool observe_ra_message(struct graph *g, int family, int type, int index,
                               uint32_t flags, bool malformed)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[96];
    } msg = {
        .nh = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)), .nlmsg_type = type},
        .ifi = {.ifi_family = family, .ifi_index = index,
                .ifi_flags = family == AF_UNSPEC ? IFF_UP | IFF_RUNNING | IFF_LOWER_UP : 0},
    };
    struct rtattr *a = (void *)msg.attrs;
    if (family == AF_UNSPEC) {
        a->rta_type = IFLA_IFNAME;
        a->rta_len = RTA_LENGTH(4);
        memcpy(RTA_DATA(a), "wan", 4);
        msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
        a = (void *)((char *)&msg + msg.nh.nlmsg_len);
    }
    struct rtattr *outer = a;
    outer->rta_type = family == AF_UNSPEC ? IFLA_AF_SPEC : IFLA_PROTINFO;
    a = RTA_DATA(outer);
    struct rtattr *inner = NULL;
    if (family == AF_UNSPEC) {
        inner = a;
        inner->rta_type = AF_INET6;
        a = RTA_DATA(inner);
    }
    a->rta_type = IFLA_INET6_FLAGS;
    a->rta_len = RTA_LENGTH(malformed ? 1 : sizeof(flags));
    memcpy(RTA_DATA(a), &flags, sizeof(flags));
    if (inner)
        inner->rta_len = RTA_LENGTH(RTA_ALIGN(a->rta_len));
    outer->rta_len = RTA_LENGTH(RTA_ALIGN(inner ? inner->rta_len : a->rta_len));
    msg.nh.nlmsg_len += RTA_ALIGN(outer->rta_len);
    return signal_netlink_apply(g, &msg.nh);
}

static void test_ipv6_ra_observation(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    assert(!graph_prepare(g));
    const unsigned int flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    observe_link(g, "wan", 2, 0, flags, AF_UNSPEC, RTM_NEWLINK);
    signal_address_dump_begin(g);
    signal_address_dump_end(g, true);
    int watch = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"slaac\": false, \"ra_managed\": null, \"ra_other\": null");
    int managed = request(g, "WAIT wan ra_managed\n", SOCKET_KEEP);
    int slaac = request(g, "WAIT wan slaac\n", SOCKET_KEEP);
    int other = request(g, "WAIT wan ra_other\n", SOCKET_KEEP);
    assert(observe_ra_message(g, AF_UNSPEC, RTM_NEWLINK, 2, LNMGR_RA_MANAGED, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ra_managed\": true, \"ra_other\": false");
    expect(managed, ok);
    assert(!observe_ra_message(g, AF_INET6, RTM_NEWLINK, 2, LNMGR_RA_OTHER, true));
    assert(!observe_ra_message(g, AF_INET6, RTM_NEWLINK, 3, LNMGR_RA_OTHER, false));
    assert(observe_ra_message(g, AF_INET6, RTM_NEWLINK, 2, LNMGR_RA_OTHER, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ra_managed\": false, \"ra_other\": true");
    expect(other, ok);
    assert(wan->kernel_present && wan->kernel_ifindex == 2);
    assert(!observe_ra_message(g, AF_INET6, RTM_NEWLINK, 2, LNMGR_RA_OTHER, false));
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    /* A usable address with missing provenance is unknown, not SLAAC. */
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"slaac\": null");
    expect_pending(slaac);
    /* Same address, only provenance changes: still a WATCH event. */
    assert(observe_address_proto(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                                 RT_SCOPE_UNIVERSE, 0, NULL, 2));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"slaac\": true");
    expect(slaac, ok);
    assert(observe_address_proto(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                                 RT_SCOPE_UNIVERSE, IFA_F_DADFAILED, NULL, 2));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"slaac\": false");

    const char *names[] = {"slaac", "ra_managed", "ra_other"};
    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SIGNAL wan %s true\n", names[i]);
        expect(request(g, cmd, SOCKET_CLOSE), "{ \"error\": \"read-only signal\" }\n");
        assert(graph_add_signal(g, "wan", names[i]) < 0);
        assert(!graph_set_signal(g, "wan", names[i], true));
    }
    int fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"id\": \"wan\"", "slaac");
    close(fd);
    assert(observe_ra_message(g, AF_INET6, RTM_DELLINK, 2, 0, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ra_managed\": null, \"ra_other\": null");
    assert(wan->kernel_present);
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"slaac\": null");
    close(watch);
    graph_destroy(g);
    reap_disconnected();
    puts("IPv6 RA/SLAAC observation: OK");
}

static void test_address_observation(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    assert(!graph_prepare(g));
    const unsigned int link_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    observe_link(g, "wan", 2, 0, link_flags, AF_UNSPEC, RTM_NEWLINK);
    signal_address_dump_begin(g);
    signal_address_dump_end(g, true);
    graph_evaluate(g);
    assert(wan->state == NODE_ACTIVE && !wan->activated);
    expect(request(g, "WAIT wan up\n", SOCKET_CLOSE), ok);

    int w4 = request(g, "WAIT wan ipv4\n", SOCKET_KEEP);
    int w6 = request(g, "WAIT wan ipv6\n", SOCKET_KEEP);
    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"ipv4\": false, \"ipv6\": false");
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fe80::1", 64,
                           RT_SCOPE_LINK, 0, NULL));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"addresses\": [\"fe80::1/64\"]");
    expect_pending(w4);
    expect_pending(w6);
    assert(wan->state == NODE_ACTIVE);

    /* IPv4 link-local is not a WAN-ready address, even with global scope. */
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET, "169.254.1.1", 16,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ipv4\": false, \"ipv6\": false");
    expect_pending(w4);
    assert(observe_address(g, 2, RTM_DELADDR, AF_INET, "169.254.1.1", 16,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"addresses\": [\"fe80::1/64\"]");

    /* Initial IPv4 DHCP address and a tentative IPv6 address. */
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                           RT_SCOPE_UNIVERSE, IFA_F_TENTATIVE, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ipv4\": true, \"ipv6\": false");
    expect(w4, ok);
    expect_pending(w6);
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ipv4\": true, \"ipv6\": true");
    expect(w6, ok);
    expect(request(g, "WAIT wan ipv6\n", SOCKET_CLOSE), ok);

    /* DHCP renew/address replacement with continuous readiness. */
    assert(!observe_address(g, 2, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                            RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_pending(watch);
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET, "192.0.2.2", 24,
                           RT_SCOPE_UNIVERSE, 0, "192.0.2.254"));
    assert(observe_address(g, 2, RTM_DELADDR, AF_INET, "192.0.2.1", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"addresses\": [\"192.0.2.2/24\",\"fd00::1/64\",\"fe80::1/64\"]");
    expect(request(g, "WAIT wan ipv4\n", SOCKET_CLOSE), ok);
    int fd = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"addresses\": [\"192.0.2.2/24\",\"fd00::1/64\",\"fe80::1/64\"]");
    close(fd);
    assert(wan->state == NODE_ACTIVE && !wan->activated);

    /* DAD failure unsets ipv6 even though the CIDR is still listed. */
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                           RT_SCOPE_UNIVERSE, IFA_F_DADFAILED, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ipv4\": true, \"ipv6\": false");
    w6 = request(g, "WAIT wan ipv6\n", SOCKET_KEEP);
    expect_pending(w6);

    /* A full resync sweeps a missed IPv4 deletion; unchanged entries don't
     * cause a spurious event. */
    signal_address_dump_begin(g);
    assert(!observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fd00::1", 64,
                            RT_SCOPE_UNIVERSE, IFA_F_DADFAILED, NULL));
    assert(!observe_address(g, 2, RTM_NEWADDR, AF_INET6, "fe80::1", 64,
                            RT_SCOPE_LINK, 0, NULL));
    signal_address_dump_end(g, true);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"ipv4\": false, \"ipv6\": false");
    w4 = request(g, "WAIT wan ipv4\n", SOCKET_KEEP);
    expect_pending(w4);

    /* Observed signals cannot be injected and never leak into SAVE. */
    assert(!graph_set_signal(g, "wan", "ipv4", true));
    assert(graph_add_signal(g, "wan", "ipv6") < 0);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    char saved[1024] = {0};
    ssize_t len = read(fd, saved, sizeof(saved) - 1);
    assert(len > 0 && !strstr(saved, "addresses") && !strstr(saved, "ipv4") &&
           !strstr(saved, "ipv6") && !strstr(saved, "fd00"));
    close(fd);

    /* Device removal invalidates all addresses without reactivation.
     * Late notifications for the old ifindex cannot satisfy a new device. */
    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"addresses\": []");
    assert(!observe_address(g, 2, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                            RT_SCOPE_UNIVERSE, 0, NULL));
    observe_link(g, "wan", 3, 0, link_flags, AF_UNSPEC, RTM_NEWLINK);
    signal_address_dump_begin(g);
    signal_address_dump_end(g, true);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"state\": \"up\"");
    expect_pending(w4);
    expect_pending(w6);
    assert(observe_address(g, 3, RTM_NEWADDR, AF_INET, "192.0.2.3", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"192.0.2.3/24\"");
    expect(w4, ok);

    /* Interrupted resync invalidates readiness rather than keeping stale IP. */
    signal_address_dump_begin(g);
    signal_address_dump_end(g, false);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"addresses\": []");
    expect_pending(w6);
    close(w6);
    close(watch);
    reap_disconnected();
    graph_destroy(g);
    puts("address observation and wait: OK");
}

static uint32_t observed_route_flags;

static bool observe_route(struct graph *g, unsigned int type, int family,
                          unsigned int index, const char *dst, const char *via,
                          uint32_t table, uint32_t metric, bool snapshot)
{
    struct {
        struct nlmsghdr nh;
        struct rtmsg rtm;
        char attrs[128];
    } msg = {0};
    struct ip_address ip;
    assert(ip_address_parse(dst, &ip, true) == 0 && ip.family == family);
    msg.nh.nlmsg_len = NLMSG_LENGTH(sizeof(msg.rtm));
    msg.nh.nlmsg_type = type;
    msg.rtm.rtm_family = family;
    msg.rtm.rtm_dst_len = ip.prefixlen;
    msg.rtm.rtm_type = RTN_UNICAST;
    msg.rtm.rtm_scope = via ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    msg.rtm.rtm_protocol = RTPROT_STATIC;
    msg.rtm.rtm_flags = observed_route_flags;
    size_t size = family == AF_INET ? 4 : 16;
    uint8_t gw[16];
    if (via)
        assert(inet_pton(family, via, gw) == 1);
    struct {
        unsigned int type;
        const void *value;
        size_t len;
    } attrs[] = {
        { RTA_DST, ip.bytes, ip.prefixlen ? size : 0 },
        { RTA_GATEWAY, gw, via ? size : 0 },
        { RTA_OIF, &index, sizeof(index) },
        { RTA_TABLE, &table, sizeof(table) },
        { RTA_PRIORITY, &metric, sizeof(metric) },
    };
    for (size_t i = 0; i < ARRAY_SIZE(attrs); i++) {
        if (!attrs[i].len)
            continue;
        struct rtattr *a = (void *)((char *)&msg + NLMSG_ALIGN(msg.nh.nlmsg_len));
        a->rta_type = attrs[i].type;
        a->rta_len = RTA_LENGTH(attrs[i].len);
        memcpy(RTA_DATA(a), attrs[i].value, attrs[i].len);
        msg.nh.nlmsg_len = NLMSG_ALIGN(msg.nh.nlmsg_len) + RTA_ALIGN(a->rta_len);
    }
    return signal_route_apply(g, &msg.nh, snapshot);
}

static void test_external_netdevs(void)
{
    struct graph *g = graph_create();
    assert(g && config_load_file(g, "examples/external_netdevs.json") == 0 &&
           graph_prepare(g) == 0);
    graph_init_presence(g);
    struct node *generic = graph_find_node(g, "usb-eth");
    struct node *ppp = graph_find_node(g, "ppp0");
    assert(generic && generic->kind == KIND_LINK_GENERIC && !generic->actions);
    assert(ppp && ppp->kind == KIND_LINK_PPP && !ppp->actions);
    assert(!generic->present && !ppp->present);

    /* A legacy name is still accepted; SAVE uses the canonical name. */
    assert(node_kind_lookup_name("link") == node_kind_lookup_name("netdev"));
    int save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_contains(save, "\"type\": \"netdev\"");
    close(save);
    save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_contains(save, "\"type\": \"ppp\"");
    close(save);

    /* Even opt-in activation waits for actual presence, at startup and
     * after ADD/REPLACE. No materialization or link-up action exists. */
    assert(config_add_node_json(g, "{\"id\":\"late\",\"type\":\"netdev\","
           "\"enabled\":true,\"auto\":true}") == 0);
    struct node *late = graph_find_node(g, "late");
    assert(late && !late->present && !late->actions);
    graph_evaluate(g);
    assert(!late->activated && late->state == NODE_WAITING);
    assert(config_replace_node_json(g, "{\"id\":\"ppp0\",\"type\":\"ppp\","
           "\"enabled\":true,\"auto\":true}") == 0);
    graph_evaluate(g);
    assert(!ppp->present && !ppp->activated);
    assert(config_replace_node_json(g, "{\"id\":\"ppp0\",\"type\":\"ppp\","
           "\"enabled\":true,\"auto\":false}") == 0);

    const unsigned int flags = IFF_UP | IFF_LOWER_UP | IFF_RUNNING;
    struct node *nodes[] = {generic, ppp};
    for (unsigned int i = 0; i < ARRAY_SIZE(nodes); i++) {
        struct node *n = nodes[i];
        unsigned int index = 20 + i;
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "SUBSCRIBE %s\n", n->id);
        int watch = request(g, cmd, SOCKET_KEEP);
        expect_line_contains(watch, "\"present\": false");
        snprintf(cmd, sizeof(cmd), "WAIT %s present\n", n->id);
        int present = request(g, cmd, SOCKET_KEEP);
        snprintf(cmd, sizeof(cmd), "WAIT %s up\n", n->id);
        int up = request(g, cmd, SOCKET_KEEP);
        snprintf(cmd, sizeof(cmd), "WAIT %s ipv4\n", n->id);
        int ipv4 = request(g, cmd, SOCKET_KEEP);
        snprintf(cmd, sizeof(cmd), "WAIT %s default4\n", n->id);
        int def4 = request(g, cmd, SOCKET_KEEP);
        observe_link(g, n->id, index, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect(present, ok);
        expect_line_contains(watch, "\"state\": \"waiting\"");
        expect_pending(up);
        observe_link(g, n->id, index, 0, flags, AF_UNSPEC, RTM_NEWLINK);
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect(up, ok);
        expect_line_contains(watch, "\"activated\": false");
        expect_pending(ipv4);
        expect_pending(def4);
        signal_address_dump_begin(g);
        assert(observe_address(g, index, RTM_NEWADDR, AF_INET, "192.0.2.2", 32,
                               RT_SCOPE_UNIVERSE, 0, NULL));
        signal_address_dump_end(g, true);
        socket_notify_subscribers(g, true);
        expect(ipv4, ok);
        expect_line_contains(watch, "\"192.0.2.2/32\"");
        signal_route_dump_begin(g);
        assert(observe_route(g, RTM_NEWROUTE, AF_INET, index, "0.0.0.0/0", NULL,
                             RT_TABLE_MAIN, 100, true));
        assert(signal_route_dump_end(g, true));
        socket_notify_subscribers(g, true);
        expect(def4, ok);
        expect_line_contains(watch, "\"default4\": true");
        observe_link(g, n->id, index, 0, 0, AF_UNSPEC, RTM_DELLINK);
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect_line_contains(watch, "\"present\": false");
        assert(!n->activated && !n->present && !n->observed_addresses &&
               !n->observed_routes);
        observe_link(g, n->id, index + 10, 0, flags, AF_UNSPEC, RTM_NEWLINK);
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
        expect_line_contains(watch, "\"activated\": false");
        assert(n->state == NODE_ACTIVE && !n->activated);
        close(watch);
        assert(reap_disconnected() == 1);
    }
    graph_destroy(g);
    puts("external netdev and PPP observation: OK");
}

static void test_route_observation(void)
{
    struct graph *g = graph_create();
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    assert(!graph_prepare(g));
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    int d4 = request(g, "WAIT wan default4\n", SOCKET_KEEP);
    int d6 = request(g, "WAIT wan default6\n", SOCKET_KEEP);
    int no4 = request(g, "WAIT wan no_default4\n", SOCKET_KEEP);
    int no6 = request(g, "WAIT wan no_default6\n", SOCKET_KEEP);
    int c4 = request(g, "WAIT wan default4_changed\n", SOCKET_KEEP);
    int c6 = request(g, "WAIT wan default6_changed\n", SOCKET_KEEP);
    int rc = request(g, "WAIT wan routes_changed\n", SOCKET_KEEP);
    int watch = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"routes\": null");
    socket_notify_subscribers(g, true);
    expect_pending(d4); expect_pending(d6); expect_pending(no4); expect_pending(no6);
    expect_pending(c4); expect_pending(c6); expect_pending(rc);

    /* Initial nonempty snapshot is the baseline, not a change. */
    signal_route_dump_begin(g);
    assert(observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", "192.0.2.1",
                         RT_TABLE_MAIN, 100, true));
    assert(signal_route_dump_end(g, true));
    socket_notify_subscribers(g, true);
    expect(d4, ok); expect(no6, ok);
    expect_pending(no4); expect_pending(d6);
    expect_pending(c4); expect_pending(c6); expect_pending(rc);
    expect_line_contains(watch, "\"default4\": true, \"default6\": false");
    assert(!observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", "192.0.2.1",
                          RT_TABLE_MAIN, 100, false));
    socket_notify_subscribers(g, true);
    expect_pending(watch); expect_pending(rc);

    /* All tables are observed, but only main-table defaults satisfy WAIT. */
    assert(observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", "fe80::1",
                         1000, 100, false));
    socket_notify_subscribers(g, true);
    expect(rc, ok);
    expect_pending(d6); expect_pending(c4); expect_pending(c6);
    expect_line_contains(watch, "\"table\": 1000");
    rc = request(g, "WAIT wan routes_changed\n", SOCKET_KEEP);

    /* A second route changes default set even with continuous availability. */
    assert(observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", "192.0.2.2",
                         RT_TABLE_MAIN, 200, false));
    socket_notify_subscribers(g, true);
    expect(rc, ok); expect(c4, ok);
    expect_pending(no4); expect_pending(c6);
    expect_line_contains(watch, "\"via\": \"192.0.2.2\"");
    c4 = request(g, "WAIT wan default4_changed\n", SOCKET_KEEP);
    assert(observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", "fe80::1",
                         RT_TABLE_MAIN, 100, false));
    socket_notify_subscribers(g, true);
    expect(d6, ok); expect(c6, ok); expect_pending(c4);
    expect_line_contains(watch, "\"default6\": true");

    /* Removing the last default wakes the negative predicate. */
    assert(observe_route(g, RTM_DELROUTE, AF_INET, 2, "0.0.0.0/0", "192.0.2.1",
                         RT_TABLE_MAIN, 100, false));
    assert(observe_route(g, RTM_DELROUTE, AF_INET, 2, "0.0.0.0/0", "192.0.2.2",
                         RT_TABLE_MAIN, 200, false));
    socket_notify_subscribers(g, true);
    expect(no4, ok); expect(c4, ok);
    expect_line_contains(watch, "\"default4\": false");

    /* Lost observation does not fabricate a change or an absent default. */
    c6 = request(g, "WAIT wan default6_changed\n", SOCKET_KEEP);
    rc = request(g, "WAIT wan routes_changed\n", SOCKET_KEEP);
    signal_route_dump_begin(g);
    assert(!signal_route_dump_end(g, false));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"routes\": null");
    no6 = request(g, "WAIT wan no_default6\n", SOCKET_KEEP);
    expect_pending(no6); expect_pending(c6); expect_pending(rc);
    signal_route_dump_begin(g);
    assert(signal_route_dump_end(g, true));
    socket_notify_subscribers(g, true);
    expect(no6, ok); expect_pending(c6); expect_pending(rc);
    expect_line_contains(watch, "\"routes\": []");
    assert(observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", "fe80::2",
                         RT_TABLE_MAIN, 1024, false));
    socket_notify_subscribers(g, true);
    expect(c6, ok); expect(rc, ok);
    expect_line_contains(watch, "\"via\": \"fe80::2\"");

    /* A replacement only changing onlink is a route/default set change.
     * The old row must disappear from the snapshot; readiness stays true. */
    c6 = request(g, "WAIT wan default6_changed\n", SOCKET_KEEP);
    rc = request(g, "WAIT wan routes_changed\n", SOCKET_KEEP);
    observed_route_flags = RTNH_F_ONLINK;
    assert(!observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", "fe80::2",
                          RT_TABLE_MAIN, 1024, false));
    assert(g->route_resync);
    g->route_resync = false;
    signal_route_dump_begin(g);
    assert(observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", "fe80::2",
                         RT_TABLE_MAIN, 1024, true));
    assert(signal_route_dump_end(g, true));
    socket_notify_subscribers(g, true);
    expect(c6, ok); expect(rc, ok);
    assert(wan->observed_routes && wan->observed_routes->route.onlink &&
           !wan->observed_routes->next && signal_route_default(wan, AF_INET6));
    expect_line_contains(watch, "\"onlink\": true");
    int status = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_contains(status, "\"onlink\": true");
    close(status);
    assert(!observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", "fe80::2",
                          RT_TABLE_MAIN, 1024, false));
    socket_notify_subscribers(g, true);
    expect_pending(watch);
    observed_route_flags = 0;

    /* Passive observation never mutates intent or permits spoofing signals. */
    assert(!graph_set_signal(g, "wan", "default4", true));
    assert(graph_add_signal(g, "wan", "default6") < 0);
    int fd = request(g, "SAVE\n", SOCKET_CLOSE);
    char saved[1024] = {0};
    assert(read(fd, saved, sizeof(saved) - 1) > 0);
    assert(!strstr(saved, "routes") && !strstr(saved, "default4") && !strstr(saved, "fe80"));
    close(fd);
    assert(!wan->activated);
    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_DELLINK);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"routes\": []");
    assert(!wan->observed_routes);
    expect(request(g, "WAIT wan no_default6\n", SOCKET_CLOSE), ok);
    close(watch);
    assert(reap_disconnected() == 1);
    graph_destroy(g);
    puts("route observation and wait: OK");
}

static bool observe_vrf(struct graph *g, const char *name, uint32_t index,
                        uint32_t master, const char *kind, const char *slave,
                        uint32_t table)
{
    union { struct nlmsghdr nh; char buf[512]; } msg = {0};
    vrf_test_message(&msg.nh, name, index, master, kind, slave, table);
    return signal_netlink_apply(g, &msg.nh);
}

static void test_vrf_observation(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    assert(!config_add_node_json(g, "{\"id\":\"blue\",\"type\":\"vrf\","
           "\"auto\":false,\"enabled\":true,\"vrf\":{\"table\":1000}}"));
    assert(!config_add_node_json(g, "{\"id\":\"port\",\"type\":\"ethernet\","
           "\"auto\":false,\"enabled\":true,\"master\":\"blue\"}"));
    struct node *n = graph_find_node(g, "port");
    assert(n);
    /* Member arrives before its VRF, with routes in several tables. */
    assert(observe_vrf(g, "port", 2, 15, NULL, "vrf", 0));
    signal_route_dump_begin(g);
    assert(observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", NULL, 254, 100, true));
    assert(observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", NULL, 1000, 100, true));
    assert(observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", NULL, 2000, 100, true));
    assert(signal_route_dump_end(g, true));
    int watch = request(g, "SUBSCRIBE port\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"vrf\": { \"table\": null, \"master_ifindex\": 15 }");
    int d4 = request(g, "WAIT port default4\n", SOCKET_KEEP);
    int no6 = request(g, "WAIT port no_default6\n", SOCKET_KEEP);
    int c4 = request(g, "WAIT port default4_changed\n", SOCKET_KEEP);
    int c6 = request(g, "WAIT port default6_changed\n", SOCKET_KEEP);
    socket_notify_subscribers(g, true);
    expect_pending(d4); expect_pending(no6); expect_pending(c4); expect_pending(c6);
    assert(observe_vrf(g, "blue", 15, 0, "vrf", NULL, 1000));
    socket_notify_subscribers(g, true);
    expect(d4, ok); expect(no6, ok);
    expect_pending(c4); expect_pending(c6);
    expect_line_contains(watch, "\"vrf\": { \"table\": 1000, \"master_ifindex\": 15 }");
    int status = request(g, "STATUS blue\n", SOCKET_CLOSE);
    expect_line_contains(status, "\"vrf\": { \"table\": 1000 }");
    close(status);
    assert(!observe_vrf(g, "blue", 15, 0, "vrf", NULL, 1000));
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    assert(observe_route(g, RTM_NEWROUTE, AF_INET6, 2, "::/0", NULL, 1000, 100, false));
    socket_notify_subscribers(g, true);
    expect(c6, ok); expect_pending(c4);
    expect_line_contains(watch, "\"default6\": true");
    assert(observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", NULL, 254, 200, false));
    socket_notify_subscribers(g, true);
    expect_pending(c4);
    expect_line_contains(watch, "\"metric\": 200");
    assert(observe_route(g, RTM_NEWROUTE, AF_INET, 2, "0.0.0.0/0", NULL, 1000, 200, false));
    socket_notify_subscribers(g, true);
    expect(c4, ok);
    expect_line_contains(watch, "\"table\": 1000");

    /* External master's actual table wins over the configured master. */
    observe_vrf(g, "red", 16, 0, "vrf", NULL, 2000);
    c4 = request(g, "WAIT port default4_changed\n", SOCKET_KEEP);
    c6 = request(g, "WAIT port default6_changed\n", SOCKET_KEEP);
    assert(observe_vrf(g, "port", 2, 16, NULL, "vrf", 0));
    socket_notify_subscribers(g, true);
    expect(c4, ok); expect(c6, ok);
    expect_line_contains(watch, "\"vrf\": { \"table\": 2000, \"master_ifindex\": 16 }");
    assert(!signal_route_default(n, AF_INET) && signal_route_default(n, AF_INET6));
    expect(request(g, "WAIT port no_default4\n", SOCKET_CLOSE), ok);

    /* Lost master information is unknown, not an absent default. */
    c6 = request(g, "WAIT port default6_changed\n", SOCKET_KEEP);
    assert(observe_link(g, "red", 16, 0, 0, AF_UNSPEC, RTM_DELLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"default4\": null, \"default6\": null");
    no6 = request(g, "WAIT port no_default6\n", SOCKET_KEEP);
    expect_pending(no6); expect_pending(c6);
    assert(observe_vrf(g, "port", 2, 0, NULL, NULL, 0));
    socket_notify_subscribers(g, true);
    expect(no6, ok); expect_pending(c6);
    expect_line_contains(watch, "\"vrf\": null");
    assert(signal_route_default(n, AF_INET) && !signal_route_default(n, AF_INET6));

    /* A bridge/bond member does not inherit the L3 domain of its master.
     * A VRF not configured as such is nevertheless recognized by kind. */
    signal_vrf_dump_end(g, true);
    struct node *bridge = graph_add_node(g, "br-test", KIND_L2_BRIDGE);
    struct node *leaf = graph_add_node(g, "leaf", KIND_LINK_ETHERNET);
    struct node *generic = graph_add_node(g, "external", KIND_LINK_GENERIC);
    assert(bridge && leaf && generic);
    assert(observe_vrf(g, "external", 17, 0, "vrf", NULL, 3000));
    assert(observe_vrf(g, "br-test", 18, 17, "bridge", "vrf", 0));
    assert(observe_vrf(g, "leaf", 19, 18, NULL, "bridge", 0));
    assert(generic->vrf_table == 3000 && bridge->vrf_table == 3000);
    assert(!leaf->vrf_ifindex && !leaf->vrf_context_unknown);
    assert(observe_vrf(g, "external", 17, 0, "vrf", NULL, 0));
    assert(generic->vrf_context_unknown && bridge->vrf_context_unknown);
    assert(!leaf->vrf_context_unknown);

    /* SAVE records configuration only, even after manual moves. */
    status = request(g, "SAVE\n", SOCKET_CLOSE);
    char saved[2048] = {0};
    assert(read(status, saved, sizeof(saved) - 1) > 0);
    assert(strstr(saved, "\"master\": \"blue\"") && strstr(saved, "\"table\": 1000"));
    assert(!strstr(saved, "2000") && !strstr(saved, "default4") && !strstr(saved, "master_ifindex"));
    close(status);
    assert(!n->activated);
    close(c6);
    close(watch);
    assert(reap_disconnected() == 2);
    graph_destroy(g);
    puts("VRF membership and default-route wait: OK");
}

static void test_signal_intent(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0 && config_add_node_json(g, "{\"id\":\"wan\",\"type\":\"ethernet\","
           "\"enabled\":true,\"auto\":false}") == 0);
    struct node *wan = graph_find_node(g, "wan");
    assert(wan);
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_LOWER_UP | IFF_RUNNING,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->state == NODE_ACTIVE && !wan->activated);

    int watch = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"carrier\": true");
    int waiting = request(g, "WAIT wan gateway_reachable\n", SOCKET_KEEP);
    assert(graph_set_signal(g, "wan", "gateway_reachable", false));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"gateway_reachable\": false");
    assert(wan->state == NODE_ACTIVE);
    expect_pending(waiting);
    int save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(save, "\"signals\": []", "gateway_reachable");
    close(save);

    /* A replacement can explicitly require an existing observed signal.
     * SAVE preserves only this intent, even if the value is false. */
    assert(config_replace_node_json(g, "{\"id\":\"wan\",\"type\":\"ethernet\","
           "\"enabled\":true,\"auto\":false,\"signals\":[\"gateway_reachable\"]}") == 0);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    assert(wan->state == NODE_WAITING);
    expect_line_contains(watch, "\"gateway_reachable\": false");
    save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(save, "\"signals\": [\"gateway_reachable\"]", "\"carrier\"");
    close(save);

    assert(graph_set_signal(g, "wan", "gateway_reachable", true));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    assert(wan->state == NODE_ACTIVE);
    expect(waiting, ok);
    expect_line_contains(watch, "\"gateway_reachable\": true");

    /* Removing intent preserves the observed value, not its readiness role. */
    assert(config_replace_node_json(g, "{\"id\":\"wan\",\"type\":\"ethernet\","
           "\"enabled\":true,\"auto\":false}") == 0);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"gateway_reachable\": true");
    graph_set_signal(g, "wan", "gateway_reachable", false);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"gateway_reachable\": false");
    assert(wan->state == NODE_ACTIVE);

    /* Kernel signals remain implicit readiness requirements after REPLACE. */
    observe_link(g, "wan", 2, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    assert(wan->state == NODE_WAITING);
    expect_line_contains(watch, "\"carrier\": false");
    save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(save, "\"signals\": []", "\"carrier\"");
    close(save);
    close(watch);
    assert(reap_disconnected() == 1);
    graph_destroy(g);

    /* Auto-generated AP requirements are not configuration intent. */
    g = graph_create();
    assert(g && graph_prepare(g) == 0 && config_add_node_json(g, "{\"id\":\"br-lan\",\"type\":\"bridge\"}") == 0);
    assert(config_add_node_json(g, "{\"id\":\"wlan0\",\"type\":\"wifi\","
           "\"master\":\"br-lan\",\"enabled\":true}") == 0);
    struct node *wlan = graph_find_node(g, "wlan0");
    assert(wlan && wlan->signals && !strcmp(wlan->signals->name, "ap_mode") &&
           wlan->signals->required && !wlan->signals->configured);
    save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(save, "\"signals\": []", "\"ap_mode\"");
    close(save);
    graph_destroy(g);
    puts("signal intent and observation: OK");
}

static void test_signal_protocol(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    assert(config_add_node_json(g, "{\"id\":\"wan\",\"type\":\"ethernet\","
           "\"enabled\":true,\"auto\":false}") == 0);
    struct node *wan = graph_find_node(g, "wan");
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_LOWER_UP | IFF_RUNNING,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->state == NODE_ACTIVE && !wan->activated);

    reject_peer = true;
    int watch = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"carrier\": true");
    int waiting = request(g, "WAIT wan gateway_reachable\n", SOCKET_KEEP);
    expect(request(g, "SIGNAL wan gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"error\": \"permission denied\" }\n");
    expect(request(g, "SIGNAL missing gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"error\": \"permission denied\" }\n");
    expect(request(g, "SIGNAL wan gateway_reachable unset\n", SOCKET_CLOSE),
           "{ \"error\": \"permission denied\" }\n");
    expect_pending(waiting);
    expect_pending(watch);
    int status = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_filtered(status, "\"carrier\": true", "gateway_reachable");
    close(status);
    int save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(save, "\"signals\": []", "gateway_reachable");
    close(save);
    expect(request(g, "WAIT wan carrier\n", SOCKET_CLOSE), ok);

    reject_peer = false;
    fail_peer = true;
    expect(request(g, "SIGNAL wan gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"error\": \"permission denied\" }\n");
    fail_peer = false;

    const char *reserved[] = {
        "running", "admin_up", "carrier", "ap_mode",
        "sta_mode", "sta_authenticated", "sta_associated", "sta_authorized",
        "ipv4", "ipv6", "default4", "default6", "present", "up", "routes_changed"
    };
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "SIGNAL wan %s unset\n", reserved[i]);
        expect(request(g, cmd, SOCKET_CLOSE), "{ \"error\": \"read-only signal\" }\n");
    }

    const char *bad_syntax[] = {
        "SIGNAL\n", "SIGNAL wan\n", "SIGNAL wan custom\n",
        "SIGNAL wan custom true extra\n", "SIGNAL wan bad\"name true\n",
        "SIGNAL wan bad\\name true\n",
        "SIGNAL wan aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa true\n"
    };
    for (size_t i = 0; i < sizeof(bad_syntax) / sizeof(bad_syntax[0]); i++)
        expect(request(g, bad_syntax[i], SOCKET_CLOSE), "{ \"error\": \"invalid syntax\" }\n");
    const char *bad_values[] = {"0", "1", "2", "-1", "+1", "01", "truejunk", "TRUE", "null"};
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); i++) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "SIGNAL wan custom %s\n", bad_values[i]);
        expect(request(g, cmd, SOCKET_CLOSE), "{ \"error\": \"invalid value\" }\n");
    }
    expect(request(g, "SIGNAL missing custom true\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");
    expect_pending(waiting);
    expect_pending(watch);

    expect(request(g, "SIGNAL wan gateway_reachable false\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": false, \"changed\": true }\n");
    expect_line_contains(watch, "\"gateway_reachable\": false");
    expect_pending(waiting);
    expect(request(g, "SIGNAL wan gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": true, \"changed\": true }\n");
    expect(waiting, ok);
    expect_line_contains(watch, "\"gateway_reachable\": true");
    expect(request(g, "SIGNAL wan gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": true, \"changed\": false }\n");
    expect_pending(watch);

    expect(request(g, "SIGNAL wan gateway_reachable unset\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": null, \"changed\": true }\n");
    expect_line_filtered(watch, "\"state\": \"up\"", "gateway_reachable");
    status = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_filtered(status, "\"state\": \"up\"", "gateway_reachable");
    close(status);
    waiting = request(g, "WAIT wan gateway_reachable\n", SOCKET_KEEP);
    expect(request(g, "SIGNAL wan gateway_reachable unset\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": null, \"changed\": false }\n");
    expect_pending(watch);
    expect_pending(waiting);

    /* Re-publishing the previous value must emit an event, not hit a
     * stale subscriber cache entry. */
    expect(request(g, "SIGNAL wan gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": true, \"changed\": true }\n");
    expect_line_contains(watch, "\"gateway_reachable\": true");
    expect(waiting, ok);
    assert(wan->state == NODE_ACTIVE && !wan->activated);

    /* A configured requirement survives withdrawal and blocks readiness. */
    assert(config_replace_node_json(g, "{\"id\":\"wan\",\"type\":\"ethernet\","
           "\"enabled\":true,\"auto\":false,\"signals\":[\"gateway_reachable\"]}") == 0);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"gateway_reachable\": true");
    expect(request(g, "SIGNAL wan gateway_reachable unset\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": null, \"changed\": true }\n");
    expect_line_contains(watch, "\"gateway_reachable\": null");
    assert(wan->state == NODE_WAITING);
    save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_contains(save, "\"signals\": [\"gateway_reachable\"]");
    close(save);
    status = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_contains(status, "\"gateway_reachable\": null");
    close(status);

    waiting = request(g, "WAIT wan gateway_reachable\n", SOCKET_KEEP);
    expect(request(g, "SIGNAL wan gateway_reachable false\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": false, \"changed\": true }\n");
    expect_line_contains(watch, "\"gateway_reachable\": false");
    expect_pending(waiting);
    assert(wan->state == NODE_WAITING);
    expect(request(g, "SIGNAL wan gateway_reachable unset\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": null, \"changed\": true }\n");
    expect_line_contains(watch, "\"gateway_reachable\": null");
    expect_pending(waiting);
    expect(request(g, "SIGNAL wan gateway_reachable unset\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": null, \"changed\": false }\n");
    expect_pending(watch);
    expect(request(g, "SIGNAL wan gateway_reachable true\n", SOCKET_CLOSE),
           "{ \"type\": \"signal\", \"node\": \"wan\", \"signal\": \"gateway_reachable\", \"value\": true, \"changed\": true }\n");
    expect_line_contains(watch, "\"gateway_reachable\": true");
    expect(waiting, ok);
    assert(wan->state == NODE_ACTIVE && !wan->activated);
    close(watch);
    assert(reap_disconnected() == 1);
    graph_destroy(g);
    puts("signal authorization and protocol: OK");
}

static void test_runtime_nodes(void)
{
    struct graph *g = graph_create();
    assert(g && config_load_file(g, "examples/basic_vlan.json") == 0 &&
           graph_prepare(g) == 0);
    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    assert(wan && vlan);
    wan->actions = vlan->actions = &count_ops;
    action_calls = 0;
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->activated && wan->auto_latched);
    vlan->state = NODE_FAILED;
    vlan->fail_reason = FAIL_ACTION;
    vlan->action_errno = ENOSPC;
    vlan->action_operation = "vlan_create";
    unsigned int previous_calls = action_calls;

    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");

    expect(request(g, "ADD {\"id\":\"wan\",\"type\":\"ethernet\"}\n",
                   SOCKET_CLOSE), "{ \"error\": \"node exists\" }\n");
    expect(request(g, "DELETE wan\n", SOCKET_CLOSE),
           "{ \"error\": \"node is referenced\" }\n");
    expect(request(g, "DELETE missing\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");

    const char *invalid[] = {
        "", "{}", "[]", "{\"id\":\"bad\",\"type\":}",
        "{\"id\":\"bad\" \"type\":\"ethernet\"}",
        "{\"id\":\"bad\",\"id\":\"wan\",\"type\":\"ethernet\"}",
        "{\"id\":\"bad\",\"type\":\"ethernet\"} {}",
        "{\"id\":\"bad\",\"type\":\"ethernet\",\"requires\":[\"bad\"]}",
        "{\"id\":\"bad\",\"type\":\"ethernet\",\"master\":\"missing\"}",
        "{\"id\":\"bad\",\"type\":\"vlan\",\"parent\":\"bad\",\"vid\":7}",
        "{\"id\":\"bad\",\"type\":\"vlan\",\"parent\":\"wan\"}",
        "{\"id\":\"bad\",\"type\":\"ethernet\",\"signals\":[\"ipv4\"]}",
        "{\"id\":\"bad\",\"type\":\"ethernet\",\"addresses\":[\"bad\"]}",
        "{\"id\":\"bad\",\"type\":\"ethernet\",\"addresses\":[\"192.0.2.1/24\",]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
        assert(config_add_node_json(g, invalid[i]) < 0);
        assert(!graph_find_node(g, "bad"));
        assert(g->nodes == vlan && vlan->next == wan && !wan->next);
    }

    expect(request(g, "ADD {\"id\":\"trunc\",\"type\":\"link\"}", SOCKET_CLOSE),
           "{ \"error\": \"invalid request\" }\n");
    assert(!graph_find_node(g, "trunc"));
    char *large = malloc(LNMGR_COMMAND_MAX + 3);
    assert(large);
    memset(large, ' ', LNMGR_COMMAND_MAX + 1);
    large[LNMGR_COMMAND_MAX + 1] = '\n';
    large[LNMGR_COMMAND_MAX + 2] = 0;
    int oversized = request(g, large, SOCKET_CLOSE);
    expect_line_contains(oversized, "command too long");
    close(oversized);
    free(large);
    expect_pending(watch);

    /* A valid ADD longer than the old 256-byte command limit. */
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "ADD %300s{\"id\":\"br-test\",\"type\":\"bridge\","
             "\"enabled\":true,\"bridge\":{\"vlan_filtering\":true,"
             "\"vlans\":[{\"vid\":100}]}}\n", "");
    expect(request(g, cmd, SOCKET_ADDED), LNMGR_ADD_OK);
    struct node *br = graph_find_node(g, "br-test");
    assert(br && br->topo.is_bridge && br->topo.vlan_filtering &&
           br->topo.vlans->vid == 100);
    br->actions = &count_ops;
    observe_link(g, br->id, 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"br-test\"");
    assert(br->state == NODE_ACTIVE && !br->activated);
    assert(action_calls == previous_calls);

    const char port_add[] =
        "ADD {\"id\":\"port\",\"type\":\"ethernet\",\"enabled\":true,"
        "\"auto\":true,\"master\":\"br-test\","
        "\"bridge-port\":{\"vlans\":[{\"vid\":100,\"pvid\":true,"
        "\"untagged\":true}]},\"requires\":[\"wan\"]}\n";
    expect(request(g, port_add, SOCKET_ADDED), LNMGR_ADD_OK);
    struct node *port = graph_find_node(g, "port");
    assert(port && br->topo.slaves == port && port->topo.master == br);
    port->actions = &count_ops;
    observe_link(g, port->id, 11, 10, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"port\"");
    assert(port->activated);
    previous_calls = action_calls;
    expect(request(g, "DELETE br-test\n", SOCKET_CLOSE),
           "{ \"error\": \"node is referenced\" }\n");
    int waiting = request(g, "WAIT port carrier\n", SOCKET_KEEP);
    expect_pending(waiting);
    expect(request(g, "DELETE port\n", SOCKET_CLOSE), LNMGR_DELETE_OK);
    expect(waiting, "{ \"error\": \"unknown node\" }\n");
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"port\"");
    assert(!graph_find_node(g, "port") && !br->topo.slaves);
    assert(action_calls == previous_calls);
    assert(wan->activated && wan->auto_latched && vlan->action_errno == ENOSPC);

    /* ADD uses the same VLAN and address feature parsing as startup. */
    const char vlan_add[] =
        "ADD {\"id\":\"br-test.100\",\"type\":\"vlan\","
        "\"enabled\":true,\"parent\":\"br-test\",\"vid\":100,"
        "\"addresses\":[\"192.0.2.100/24\",\"fd00:100::1/64\"]}\n";
    expect(request(g, vlan_add, SOCKET_ADDED), LNMGR_ADD_OK);
    struct node *child = graph_find_node(g, "br-test.100");
    assert(child && child->topo.parent == br && child->topo.vid == 100);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"br-test.100\"");
    expect(request(g, "DELETE br-test\n", SOCKET_CLOSE),
           "{ \"error\": \"node is referenced\" }\n");
    int intent = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_contains(intent, "\"addresses\": [\"192.0.2.100/24\",\"fd00:100::1/64\"]");
    close(intent);
    expect(request(g, "DELETE br-test.100\n", SOCKET_CLOSE), LNMGR_DELETE_OK);
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"br-test.100\"");

    /* A new passive monitor of the same kernel device reports fresh
     * state; old WATCH bookkeeping and waiters must not be reused. */
    expect(request(g, "ADD {\"id\":\"port\",\"type\":\"ethernet\","
                   "\"enabled\":true}\n", SOCKET_ADDED), LNMGR_ADD_OK);
    port = graph_find_node(g, "port");
    assert(port);
    port->actions = &count_ops;
    observe_link(g, port->id, 11, 10, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    signal_address_dump_begin(g);
    signal_address_dump_end(g, true);
    assert(observe_address(g, 11, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"port\"");
    assert(port->state == NODE_ACTIVE && !port->activated);
    assert(port->kernel_master_ifindex == 10);
    expect(request(g, "WAIT port ipv4\n", SOCKET_CLOSE), ok);
    /* The complete address dump establishes a negative SLAAC baseline
     * on other already observed interfaces too. */
    expect_line_contains(watch, "\"id\": \"br-test\"");
    expect_line_contains(watch, "\"id\": \"wan\"");

    expect(request(g, "DELETE br-test\n", SOCKET_CLOSE), LNMGR_DELETE_OK);
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"br-test\"");
    assert(port->kernel_master_ifindex == 10 && action_calls == previous_calls);
    expect(request(g, "DELETE port\n", SOCKET_CLOSE), LNMGR_DELETE_OK);
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"port\"");
    int saved = request(g, "SAVE\n", SOCKET_CLOSE);
    char buf[1024];
    ssize_t len = read(saved, buf, sizeof(buf)-1);
    assert(len > 0);
    buf[len] = 0;
    assert(!strstr(buf, "br-test") && !strstr(buf, "port"));
    close(saved);
    close(watch);
    socket_close(-1, NULL);
    graph_destroy(g);
    puts("runtime add/delete: OK");
}

static void test_runtime_add_fragment(void)
{
    struct graph *g = graph_create();
    assert(g && config_load_file(g, "examples/basic_vlan.json") == 0 &&
           graph_prepare(g) == 0);
    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    assert(wan && vlan);
    wan->actions = vlan->actions = &count_ops;
    action_calls = 0;
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->activated && wan->auto_latched);
    vlan->state = NODE_FAILED;
    vlan->fail_reason = FAIL_ACTION;
    vlan->action_errno = ENOSPC;
    vlan->action_operation = "vlan_create";

    assert(!config_add_node_json(g, "{\"id\":\"br-old\",\"type\":\"bridge\"}"));
    assert(!config_add_node_json(g, "{\"id\":\"port-old\",\"type\":\"ethernet\","
                                  "\"master\":\"br-old\"}"));
    /* An existing pair may have its other endpoint outside the graph. */
    assert(!config_add_node_json(g, "{\"id\":\"pair-old\",\"type\":\"veth\","
                                  "\"peer\":\"peer-old\"}"));
    struct node *br_old = graph_find_node(g, "br-old");
    struct node *port_old = graph_find_node(g, "port-old");
    assert(br_old->topo.slaves == port_old);
    struct node *head = g->nodes;
    struct node old_wan, old_vlan, old_br;
    memcpy(&old_wan, wan, sizeof(old_wan));
    memcpy(&old_vlan, vlan, sizeof(old_vlan));
    memcpy(&old_br, br_old, sizeof(old_br));
    unsigned int previous_calls = action_calls;

    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");

    const char *invalid[] = {
        "{\"version\":1,\"nodes\":[]}",
        "{\"version\":2,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"}]}",
        "{\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"}]}",
        "{\"version\":1,\"nodes\":{}}",
        "{\"version\":1,\"flush\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"},null]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"},"
            "{\"id\":\"a\",\"type\":\"dummy\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"ethernet\",\"master\":\"br-old\"},"
            "{\"id\":\"wan\",\"type\":\"ethernet\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"ethernet\",\"master\":\"br-old\"},"
            "{\"id\":\"b\",\"type\":\"vlan\",\"parent\":\"missing\",\"vid\":7}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\",\"requires\":[\"missing\"]},"
            "{\"id\":\"b\",\"type\":\"dummy\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"bridge\",\"requires\":[\"b\"]},"
            "{\"id\":\"b\",\"type\":\"ethernet\",\"master\":\"a\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\",\"requires\":[\"a\"]}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"veth\",\"peer\":\"b\"},"
            "{\"id\":\"b\",\"type\":\"veth\",\"peer\":\"c\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"},"
            "{\"id\":\"peer-old\",\"type\":\"bridge\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"ethernet\",\"master\":\"b\","
            "\"bridge-port\":{\"vlans\":[{\"vid\":100}]}},"
            "{\"id\":\"b\",\"type\":\"bridge\"}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"ipvlan\",\"parent\":\"wan\","
            "\"enabled\":true,\"auto\":true,\"ipvlan\":{\"mode\":\"l2\"}},"
            "{\"id\":\"b\",\"type\":\"ipvlan\",\"parent\":\"wan\","
            "\"enabled\":true,\"auto\":true,\"ipvlan\":{\"mode\":\"l3\"}}]}",
        "{\"version\":1,\"nodes\":[{\"id\":\"a\",\"type\":\"dummy\"},]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
        assert(config_add_node_json(g, invalid[i]) < 0);
        assert(g->nodes == head && !graph_find_node(g, "a") &&
               !graph_find_node(g, "b") && !graph_find_node(g, "peer-old"));
        assert(!memcmp(wan, &old_wan, sizeof(old_wan)));
        assert(!memcmp(vlan, &old_vlan, sizeof(old_vlan)));
        assert(!memcmp(br_old, &old_br, sizeof(old_br)));
        assert(g->prepared && action_calls == previous_calls);
    }
    expect(request(g, "ADD {\"version\":1,\"nodes\":["
                      "{\"id\":\"a\",\"type\":\"bridge\",\"requires\":[\"b\"]},"
                      "{\"id\":\"b\",\"type\":\"ethernet\",\"master\":\"a\"}]}\n",
                   SOCKET_CLOSE), "{ \"error\": \"dependency cycle\" }\n");
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    /* Forward references, a reciprocal veth pair, VLAN membership,
     * and a dependency on an existing live node. No action before ACK. */
    const char fragment[] =
        "ADD {\"nodes\":["
        "{\"id\":\"br-new.100\",\"type\":\"vlan\",\"parent\":\"br-new\",\"vid\":100},"
        "{\"id\":\"pair-a\",\"type\":\"veth\",\"peer\":\"pair-b\",\"master\":\"br-new\","
        "\"bridge-port\":{\"vlans\":[{\"vid\":100,\"pvid\":true,\"untagged\":true}]},"
        "\"requires\":[\"wan\"]},"
        "{\"id\":\"pair-b\",\"type\":\"veth\",\"peer\":\"pair-a\",\"master\":\"br-old\"},"
        "{\"id\":\"br-new\",\"type\":\"bridge\",\"bridge\":{\"vlan_filtering\":true,"
        "\"vlans\":[{\"vid\":100}]}}],\"version\":1}\n";
    expect(request(g, fragment, SOCKET_ADDED), LNMGR_ADD_OK);
    struct node *br = graph_find_node(g, "br-new");
    struct node *port = graph_find_node(g, "pair-a");
    struct node *peer = graph_find_node(g, "pair-b");
    struct node *upper = graph_find_node(g, "br-new.100");
    assert(br && port && peer && upper);
    assert(br->topo.slaves == port && port->topo.master == br);
    assert(port->topo.vlans && port->topo.vlans->vid == 100 &&
           port->requires->node == wan);
    assert(br_old->topo.slaves == peer && peer->topo.slave_next == port_old);
    assert(upper->topo.parent == br && upper->topo.vid == 100);
    assert(!memcmp(wan, &old_wan, sizeof(old_wan)) &&
           !memcmp(vlan, &old_vlan, sizeof(old_vlan)));
    assert(action_calls == previous_calls);
    expect(request(g, fragment, SOCKET_CLOSE), "{ \"error\": \"node exists\" }\n");
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"br-new\"");
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"pair-b\"");
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"pair-a\"");
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"br-new.100\"");
    expect_pending(watch);
    int save = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_contains(save, "\"id\": \"br-new.100\"");
    close(save);
    /* SAVE uses the same versioned envelope and must round-trip into
     * an empty, prepared graph, without invoking kernel actions. */
    FILE *file = tmpfile();
    assert(file && !graph_save_stream(g, file));
    rewind(file);
    char saved[LNMGR_COMMAND_MAX];
    size_t len = fread(saved, 1, sizeof(saved) - 1, file);
    assert(feof(file) && !ferror(file));
    fclose(file);
    saved[len] = 0;
    struct graph *copy = graph_create();
    assert(copy && !graph_prepare(copy));
    assert(!config_add_node_json(copy, saved));
    struct node *copy_port = graph_find_node(copy, "pair-a");
    assert(copy_port && copy_port->topo.master == graph_find_node(copy, "br-new") &&
           copy_port->topo.vlans && copy_port->topo.vlans->vid == 100);
    assert(action_calls == previous_calls);
    graph_destroy(copy);
    close(watch);
    socket_close(-1, NULL);
    graph_destroy(g);
    puts("transactional runtime ADD fragment: OK");
}

static void test_runtime_flush(void)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    assert(!config_add_node_json(g, "{\"version\":1,\"nodes\":["
        "{\"id\":\"old\",\"type\":\"bridge\",\"enabled\":true},"
        "{\"id\":\"port\",\"type\":\"ethernet\",\"enabled\":true,\"master\":\"old\"}]}"));
    struct node *old = graph_find_node(g, "old");
    struct node *port = graph_find_node(g, "port");
    assert(old && port && old->topo.slaves == port);
    old->actions = port->actions = &count_ops;
    old->state = port->state = NODE_ACTIVE;
    old->activated = port->activated = true;
    old->auto_latched = port->auto_latched = true;
    assert(graph_set_signal(g, "old", "custom", true));
    unsigned int previous_calls = action_calls;

    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");
    int selective = request(g, "SUBSCRIBE old\n", SOCKET_KEEP);
    expect_line_contains(selective, "\"id\": \"old\"");
    int gone = request(g, "WAIT port never\n", SOCKET_KEEP);
    int reused = request(g, "WAIT old never\n", SOCKET_KEEP);

    const char *invalid[] = {
        "{\"version\":1,\"flush\":true,\"nodes\":[{\"id\":\"new\",\"type\":\"vlan\",\"parent\":\"old\",\"vid\":100}]}",
        "{\"version\":1,\"flush\":true,\"nodes\":[{\"id\":\"new\",\"type\":\"dummy\",\"requires\":[\"port\"]}]}",
        "{\"version\":1,\"flush\":true,\"nodes\":[{\"id\":\"new\",\"type\":\"bridge\",\"requires\":[\"new\"]}]}",
        "{\"version\":1,\"flush\":true,\"nodes\":[{\"id\":\"new\",\"type\":\"dummy\"},{\"id\":\"new\",\"type\":\"dummy\"}]}",
        "{\"version\":1,\"flush\":true,\"nodes\":[],\"extra\":true}",
        "{\"version\":1,\"flush\":true,\"flush\":false,\"nodes\":[]}",
        "{\"version\":1,\"flush\":null,\"nodes\":[]}",
        "{\"version\":1,\"flush\":true}",
        "{\"version\":2,\"flush\":true,\"nodes\":[]}",
        "{\"version\":1,\"flush\":false,\"nodes\":[]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
        char command[512];
        snprintf(command, sizeof(command), "ADD %s\n", invalid[i]);
        int fd = request(g, command, SOCKET_CLOSE);
        expect_line_contains(fd, "\"error\":");
        close(fd);
        assert(g->nodes == port && port->next == old && old->topo.slaves == port);
        assert(old->activated && port->activated && action_calls == previous_calls);
    }
    reject_peer = true;
    expect(request(g, "FLUSH\n", SOCKET_CLOSE),
           "{ \"error\": \"permission denied\" }\n");
    expect(request(g, "ADD {\"version\":1,\"flush\":true,\"nodes\":[]}\n", SOCKET_CLOSE),
           "{ \"error\": \"permission denied\" }\n");
    reject_peer = false;
    expect(request(g, "FLUSH old\n", SOCKET_CLOSE),
           "{ \"error\": \"invalid node or configuration\" }\n");
    socket_notify_subscribers(g, true);
    expect_pending(watch);
    expect_pending(selective);
    expect_pending(gone);
    expect_pending(reused);

    /* Allocation failures at every staging step must leave old graph
     * nodes, runtime signals, observations and activation intact. */
    const char json[] =
        "{\"version\":1,\"flush\":true,\"nodes\":["
        "{\"id\":\"new\",\"type\":\"vlan\",\"parent\":\"old\",\"vid\":100},"
        "{\"id\":\"old\",\"type\":\"bridge\",\"enabled\":true,"
        "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":100}]}}]}";
    /* Test the same validator independently, without protocol allocation. */
    int failures = 0;
    for (int i = 0; i < 256; i++) {
        struct graph *copy = graph_create();
        assert(copy && !graph_prepare(copy));
        assert(!config_add_node_json(copy, "{\"id\":\"keep\",\"type\":\"dummy\"}"));
        struct node *keep = copy->nodes;
        fail_alloc_after = i;
        bool flushed = false;
        int ret = config_add_node_json_report(copy, json, &flushed);
        bool failed = fail_alloc_after == -1;
        fail_alloc_after = -1;
        if (failed) {
            assert(ret == -ENOMEM && !flushed && copy->nodes == keep && !keep->next);
            failures++;
        } else {
            assert(!ret && flushed && !graph_find_node(copy, "keep"));
        }
        graph_destroy(copy);
        if (!failed)
            break;
    }
    assert(failures > 10);

    char command[512];
    snprintf(command, sizeof(command), "ADD %s\n", json);
    expect(request(g, command, SOCKET_ADDED), LNMGR_ADD_OK);
    struct node *br = graph_find_node(g, "old");
    struct node *upper = graph_find_node(g, "new");
    assert(br && upper && upper->topo.parent == br && upper->topo.vid == 100);
    assert(!graph_find_node(g, "port") && !br->activated && !br->auto_latched);
    assert(action_calls == previous_calls && g->prepared);
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"port\"");
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"old\"");
    expect_line_contains(selective, "\"change\": \"delete\", \"id\": \"old\"");
    expect(gone, "{ \"error\": \"unknown node\" }\n");
    expect(reused, "{ \"error\": \"graph flushed\" }\n");
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"old\"");
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"new\"");
    expect_line_contains(selective, "\"change\": \"add\", \"id\": \"old\"");
    expect_pending(watch);
    expect_pending(selective);

    /* Explicit false is additive, not a replacement. */
    expect(request(g, "ADD {\"version\":1,\"flush\":false,\"nodes\":["
                      "{\"id\":\"extra\",\"type\":\"dummy\",\"requires\":[\"old\"]}]}\n",
                   SOCKET_ADDED), LNMGR_ADD_OK);
    assert(graph_find_node(g, "old") == br && graph_find_node(g, "extra"));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"extra\"");

    br->actions = &count_ops;
    br->state = NODE_ACTIVE;
    br->activated = true;
    int waiter = request(g, "WAIT old never\n", SOCKET_KEEP);
    expect(request(g, "FLUSH\n", SOCKET_CLOSE), LNMGR_FLUSH_OK);
    assert(!g->nodes && g->prepared && action_calls == previous_calls);
    expect(waiter, "{ \"error\": \"unknown node\" }\n");
    /* Cached subscriber order is extra, new, old. */
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"extra\"");
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"new\"");
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"old\"");
    expect_line_contains(selective, "\"change\": \"delete\", \"id\": \"old\"");
    expect(request(g, "SAVE\n", SOCKET_CLOSE), "{ \"version\": 1, \"nodes\": [] }\n");
    expect(request(g, "FLUSH\n", SOCKET_CLOSE), LNMGR_FLUSH_OK);
    expect_pending(watch);
    expect_pending(selective);

    /* Same daemon can accept new intent and flush via an empty envelope. */
    expect(request(g, "ADD {\"id\":\"old\",\"type\":\"bridge\"}\n", SOCKET_ADDED), LNMGR_ADD_OK);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"add\", \"id\": \"old\"");
    expect_line_contains(selective, "\"change\": \"add\", \"id\": \"old\"");
    expect(request(g, "ADD {\"version\":1,\"flush\":true,\"nodes\":[]}\n", SOCKET_ADDED), LNMGR_ADD_OK);
    expect_line_contains(watch, "\"change\": \"delete\", \"id\": \"old\"");
    expect_line_contains(selective, "\"change\": \"delete\", \"id\": \"old\"");
    assert(!g->nodes && g->prepared && action_calls == previous_calls);
    close(watch);
    close(selective);
    socket_close(-1, NULL);
    graph_destroy(g);
    puts("transactional FLUSH and replacement graph: OK");
}

static action_result_t fail_action(struct node *n)
{
    action_calls++;
    return action_result(n, -ENOSPC, "vlan_create", n->topo.vid);
}

static const struct action_ops fail_ops = {
    .materialize = fail_action,
};

static void test_runtime_replace(void)
{
    struct graph *g = graph_create();
    assert(g && config_load_file(g, "examples/basic_vlan.json") == 0 &&
           graph_prepare(g) == 0);
    struct node *wan = graph_find_node(g, "wan");
    struct node *vlan = graph_find_node(g, "wan.7");
    assert(wan && vlan);
    wan->actions = vlan->actions = &count_ops;
    action_calls = 0;
    observe_link(g, wan->id, 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, vlan->id, 7, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    signal_address_dump_begin(g);
    signal_address_dump_end(g, true);
    assert(observe_address(g, 7, RTM_NEWADDR, AF_INET, "192.0.2.7", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    graph_evaluate(g);
    assert(wan->activated && vlan->activated);
    assert(graph_add_signal(g, vlan->id, "unobserved") == 0);
    assert(graph_add_signal(g, vlan->id, "ready") == 0);
    graph_set_signal(g, vlan->id, "ready", false);
    graph_evaluate(g);
    assert(vlan->state == NODE_WAITING);
    unsigned int previous_calls = action_calls;
    struct observed_address *addresses = vlan->observed_addresses;
    uint32_t revision = vlan->address_revision;
    struct node_feature *features = vlan->features;
    struct signal *signals = vlan->signals;

    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");
    int waiting = request(g, "WAIT wan.7 ready\n", SOCKET_KEEP);
    int w6 = request(g, "WAIT wan.7 ipv6\n", SOCKET_KEEP);

    expect(request(g, "REPLACE {\"id\":\"missing\",\"type\":\"link\"}\n",
                   SOCKET_CLOSE), "{ \"error\": \"unknown node\" }\n");
    expect(request(g, "REPLACE {\"id\":\"wan.7\",\"type\":\"ethernet\"}\n",
                   SOCKET_CLOSE), "{ \"error\": \"node type cannot change\" }\n");
    expect(request(g, "REPLACE {\"id\":\"wan\",\"type\":\"ethernet\","
                   "\"requires\":[\"wan.7\"]}\n", SOCKET_CLOSE),
           "{ \"error\": \"dependency cycle\" }\n");
    assert(config_replace_node_json(g, "{\"id\":\"wan.7\",\"type\":\"vlan\","
           "\"parent\":\"missing\",\"vid\":7}") < 0);
    assert(config_replace_node_json(g, "{\"id\":\"wan.7\",\"type\":\"vlan\","
           "\"parent\":\"wan\",\"vid\":7,\"addresses\":[\"invalid\"]}") < 0);
    assert(vlan->features == features && vlan->signals == signals &&
           vlan->observed_addresses == addresses && !vlan->intent_revision);
    assert(vlan->activated && wan->activated && action_calls == previous_calls);
    expect_pending(watch);
    expect_pending(waiting);
    expect_pending(w6);

    const char passive[] =
        "REPLACE {\"id\":\"wan.7\",\"type\":\"vlan\",\"parent\":\"wan\","
        "\"vid\":7,\"enabled\":true,\"auto\":false,"
        "\"addresses\":[\"198.51.100.7/24\"]}\n";
    expect(request(g, passive, SOCKET_REPLACED), LNMGR_REPLACE_OK);
    assert(graph_find_node(g, "wan.7") == vlan && g->nodes == vlan);
    assert(vlan->observed_addresses == addresses &&
           vlan->address_revision == revision && vlan->kernel_ifindex == 7);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"replace\", \"id\": \"wan.7\"");
    assert(vlan->state == NODE_ACTIVE && !vlan->activated &&
           action_calls == previous_calls);
    assert(wan->activated && wan->auto_latched && vlan->intent_revision == 1);
    expect_pending(waiting);
    expect_pending(w6);
    expect(request(g, "WAIT wan.7 ipv4\n", SOCKET_CLOSE), ok);

    /* A removed custom requirement remains observable if it had a value;
     * an unobserved, omitted requirement disappears. SAVE contains intent. */
    int saved = request(g, "SAVE\n", SOCKET_CLOSE);
    char buf[1024];
    ssize_t len = read(saved, buf, sizeof(buf)-1);
    assert(len > 0);
    buf[len] = 0;
    assert(strstr(buf, "198.51.100.7/24") && !strstr(buf, "192.0.2.7/24"));
    assert(!strstr(buf, "\"ready\"") && !strstr(buf, "\"unobserved\""));
    close(saved);
    assert(graph_set_signal(g, vlan->id, "ready", true));
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(waiting, ok);
    expect_line_contains(watch, "\"ready\": true");
    assert(observe_address(g, 7, RTM_NEWADDR, AF_INET6, "fd00:7::1", 64,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect(w6, ok);
    expect_line_contains(watch, "fd00:7::1/64");

    /* Identical intent still gives a replacement event, but no kernel
     * writes for passive intent. A newly connected WATCH gets a snapshot
     * and no spurious replacement event. */
    expect(request(g, passive, SOCKET_REPLACED), LNMGR_REPLACE_OK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"replace\"");
    expect_pending(watch);
    int later = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(later, "\"type\": \"snapshot\"");
    socket_notify_subscribers(g, true);
    expect_pending(later);
    close(later);
    reap_disconnected();

    const char active[] =
        "REPLACE {\"id\":\"wan.7\",\"type\":\"vlan\",\"parent\":\"wan\","
        "\"vid\":7,\"enabled\":true,\"auto\":true}\n";
    int activation = request(g, "WAIT wan.7 activated\n", SOCKET_KEEP);
    expect(request(g, active, SOCKET_REPLACED), LNMGR_REPLACE_OK);
    vlan->actions = &count_ops;
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(activation, ok);
    expect_line_contains(watch, "\"change\": \"replace\"");
    assert(vlan->activated && action_calls == previous_calls + 2);
    graph_evaluate(g);
    assert(action_calls == previous_calls + 2);

    /* An explicit retry is allowed, and a kernel failure keeps accepted
     * intent plus its diagnostic, until a valid replacement clears it. */
    expect(request(g, active, SOCKET_REPLACED), LNMGR_REPLACE_OK);
    vlan->actions = &fail_ops;
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"operation\": \"vlan_create\"");
    assert(vlan->state == NODE_FAILED && vlan->action_errno == ENOSPC);
    assert(config_replace_node_json(g, "{\"id\":\"wan.7\",\"type\":\"vlan\"}") < 0);
    assert(vlan->state == NODE_FAILED && vlan->action_errno == ENOSPC);
    previous_calls = action_calls;
    expect(request(g, passive, SOCKET_REPLACED), LNMGR_REPLACE_OK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"change\": \"replace\"");
    assert(!vlan->action_errno && vlan->state == NODE_ACTIVE &&
           vlan->fail_reason == FAIL_NONE && action_calls == previous_calls);
    assert(wan->activated && wan->auto_latched);

    /* Explicit auto can materialize a previously deleted virtual link. */
    observe_link(g, vlan->id, 7, 0, 0, AF_UNSPEC, RTM_DELLINK);
    assert(!vlan->present);
    expect(request(g, active, SOCKET_REPLACED), LNMGR_REPLACE_OK);
    vlan->actions = &count_ops;
    graph_evaluate(g);
    assert(vlan->activated && action_calls == previous_calls + 2);
    socket_close(-1, NULL);
    close(watch);
    graph_destroy(g);
    puts("runtime replace: OK");
}

static void test_replace_topology(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    const char bridge[] =
        "{\"id\":\"br-a\",\"type\":\"bridge\",\"enabled\":true,"
        "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":100}]}}";
    assert(config_add_node_json(g, bridge) == 0);
    assert(config_add_node_json(g, "{\"id\":\"br-b\",\"type\":\"bridge\","
           "\"enabled\":true,\"bridge\":{\"vlan_filtering\":true}}") == 0);
    assert(config_add_node_json(g, "{\"id\":\"port\",\"type\":\"ethernet\","
           "\"enabled\":true,\"master\":\"br-a\","
           "\"bridge-port\":{\"vlans\":[{\"vid\":100}]}}") == 0);
    assert(config_add_node_json(g, "{\"id\":\"vlan\",\"type\":\"vlan\","
           "\"enabled\":true,\"parent\":\"br-a\",\"vid\":100}") == 0);
    assert(config_add_node_json(g, "{\"id\":\"service\",\"type\":\"link\","
           "\"requires\":[\"port\"]}") == 0);

    struct node *a = graph_find_node(g, "br-a"), *b = graph_find_node(g, "br-b");
    struct node *port = graph_find_node(g, "port"), *vlan = graph_find_node(g, "vlan");
    struct node *service = graph_find_node(g, "service");
    assert(a && b && port && vlan && service);
    assert(a->topo.slaves == port && port->topo.master == a);

    assert(config_replace_node_json(g, "{\"id\":\"br-a\",\"type\":\"bridge\","
           "\"enabled\":true}") == -EBUSY);
    assert(config_replace_node_json(g, "{\"id\":\"br-a\",\"type\":\"bridge\","
           "\"enabled\":true,\"bridge\":{\"vlan_filtering\":true},"
           "\"requires\":[\"service\"]}") == -ELOOP);
    assert(a->topo.vlan_filtering && a->topo.vlans->vid == 100 &&
           a->topo.slaves == port && !a->intent_revision);
    assert(config_replace_node_json(g, bridge) == 0);
    assert(graph_find_node(g, "br-a") == a &&
           a->topo.slaves == port && port->topo.master == a &&
           vlan->topo.parent == a);
    assert(graph_del_node(g, "br-a") == -EBUSY);

    observe_link(g, port->id, 11, 10, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    assert(config_replace_node_json(g, "{\"id\":\"port\",\"type\":\"ethernet\","
           "\"enabled\":true,\"master\":\"br-b\","
           "\"bridge-port\":{\"vlans\":[{\"vid\":200}]}}") == 0);
    assert(graph_find_node(g, "port") == port && !a->topo.slaves &&
           b->topo.slaves == port && port->topo.master == b &&
           port->topo.vlans->vid == 200 && port->kernel_master_ifindex == 10 &&
           service->requires->node == port);
    assert(config_replace_node_json(g, "{\"id\":\"port\",\"type\":\"ethernet\","
           "\"enabled\":true}") == 0);
    assert(!b->topo.slaves && !port->topo.master && !port->topo.vlans &&
           port->kernel_master_ifindex == 10 && service->requires->node == port);
    assert(graph_del_node(g, "br-b") == 0);
    assert(graph_del_node(g, "port") == -EBUSY);
    /* Parent cycles also reject before touching the old graph. */
    assert(config_add_node_json(g, "{\"id\":\"vlan2\",\"type\":\"vlan\","
           "\"parent\":\"vlan\",\"vid\":200}") == 0);
    assert(config_replace_node_json(g, "{\"id\":\"vlan\",\"type\":\"vlan\","
           "\"parent\":\"vlan2\",\"vid\":100}") == -ELOOP);
    assert(vlan->topo.parent == a && !vlan->intent_revision);

    graph_destroy(g);
    puts("runtime replace topology: OK");
}

static void test_selective_watch(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    const char wan[] =
        "{\"id\":\"wan\",\"type\":\"ethernet\",\"enabled\":true}";
    const char vlan[] =
        "{\"id\":\"wan.35\",\"type\":\"vlan\",\"parent\":\"wan\","
        "\"vid\":35,\"enabled\":true,\"auto\":false}";
    assert(config_add_node_json(g, wan) == 0);
    assert(config_add_node_json(g, vlan) == 0);
    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "wan.35", 35, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);

    expect(request(g, "SUBSCRIBE \n", SOCKET_CLOSE),
           "{ \"error\": \"invalid syntax\" }\n");
    expect(request(g, "SUBSCRIBE wan wan.35\n", SOCKET_CLOSE),
           "{ \"error\": \"invalid syntax\" }\n");
    expect(request(g, "SUBSCRIBE \"wan\"\n", SOCKET_CLOSE),
           "{ \"error\": \"invalid syntax\" }\n");

    int global = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    int w = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    int v = request(g, "SUBSCRIBE wan.35\n", SOCKET_KEEP);
    int v2 = request(g, "SUBSCRIBE wan.35\n", SOCKET_KEEP);
    int future = request(g, "SUBSCRIBE hot0\n", SOCKET_KEEP);
    expect_line_contains(global, "\"type\": \"snapshot\"");
    expect_line_filtered(w, "\"id\": \"wan\"", "\"id\": \"wan.35\"");
    expect_line_filtered(v, "\"id\": \"wan.35\"", "\"id\": \"wan\"");
    expect_line_filtered(v2, "\"id\": \"wan.35\"", "\"id\": \"wan\"");
    expect_line_contains(future, "{ \"type\": \"snapshot\", \"nodes\": [] }");

    /* Address changes on the parent are not forwarded to a VLAN watch. */
    assert(observe_address(g, 2, RTM_NEWADDR, AF_INET, "192.0.2.1", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(global, "\"id\": \"wan\"");
    expect_line_contains(w, "192.0.2.1/24");
    expect_pending(v);
    expect_pending(v2);
    expect_pending(future);

    assert(observe_address(g, 35, RTM_NEWADDR, AF_INET, "192.0.2.35", 24,
                           RT_SCOPE_UNIVERSE, 0, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(global, "192.0.2.35/24");
    expect_line_contains(v, "192.0.2.35/24");
    expect_line_contains(v2, "192.0.2.35/24");
    expect_pending(w);
    expect_pending(future);
    socket_notify_subscribers(g, true);
    expect_pending(global);
    expect_pending(v);
    expect_pending(v2);

    /* A replacement is not a new WATCH or a new identity. */
    assert(config_replace_node_json(g, vlan) == 0);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(global, "\"change\": \"replace\", \"id\": \"wan.35\"");
    expect_line_contains(v, "\"change\": \"replace\", \"id\": \"wan.35\"");
    expect_line_contains(v2, "\"change\": \"replace\", \"id\": \"wan.35\"");
    expect_pending(w);
    expect_pending(future);

    /* Disconnect only one of two selective listeners. The other survives. */
    close(v2);
    assert(reap_disconnected() == 1);

    int waiting = request(g, "WAIT wan.35 ipv6\n", SOCKET_KEEP);
    expect(request(g, "DELETE wan.35\n", SOCKET_CLOSE), LNMGR_DELETE_OK);
    expect(waiting, "{ \"error\": \"unknown node\" }\n");
    expect_line_contains(global, "\"change\": \"delete\", \"id\": \"wan.35\"");
    expect_line_contains(v, "\"change\": \"delete\", \"id\": \"wan.35\"");
    expect_pending(w);
    expect_pending(future);
    expect_pending(v);

    assert(config_add_node_json(g, vlan) == 0);
    observe_link(g, "wan.35", 35, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(global, "\"change\": \"add\", \"id\": \"wan.35\"");
    expect_line_contains(v, "\"change\": \"add\", \"id\": \"wan.35\"");
    expect_pending(w);
    expect_pending(future);

    /* A subscription to a future ID starts with an empty snapshot and
     * becomes live when that node is registered. */
    expect(request(g, "ADD {\"id\":\"hot0\",\"type\":\"ethernet\","
                   "\"enabled\":true}\n", SOCKET_ADDED), LNMGR_ADD_OK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(global, "\"change\": \"add\", \"id\": \"hot0\"");
    expect_line_contains(future, "\"change\": \"add\", \"id\": \"hot0\"");
    expect_pending(w);
    expect_pending(v);
    expect(request(g, "DELETE hot0\n", SOCKET_CLOSE), LNMGR_DELETE_OK);
    expect_line_contains(global, "\"change\": \"delete\", \"id\": \"hot0\"");
    expect_line_contains(future, "\"change\": \"delete\", \"id\": \"hot0\"");
    expect_pending(w);
    expect_pending(v);

    close(global);
    close(w);
    close(v);
    close(future);
    assert(reap_disconnected() == 4);
    graph_destroy(g);
    puts("selective watch: OK");
}

static int pending_pair(int sndbuf)
{
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    if (sndbuf)
        assert(setsockopt(fd[1], SOL_SOCKET, SO_SNDBUF,
                          &sndbuf, sizeof(sndbuf)) == 0);
    socket_client_open(fd[1]);
    return fd[0];
}

static void dispatch_client(struct graph *g)
{
    struct epoll_event event;
    assert(epoll_wait(epfd, &event, 1, 1000) == 1);
    assert(socket_is_pending(event.data.ptr));
    socket_client_event(event.data.ptr, g, event.events);
}

static void test_wait_timeouts(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;

    /* Unknown observations cannot satisfy a zero-timeout check. */
    expect(request(g, "WAIT wan ready --timeout 0\n", SOCKET_CLOSE),
           LNMGR_WAIT_TIMEOUT);
    expect(request(g, "WAIT wan --timeout 0\n", SOCKET_CLOSE),
           LNMGR_WAIT_TIMEOUT);
    expect(request(g, "WAIT absent up --timeout 0\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");
    assert(graph_set_signal(g, "wan", "ready", true));
    expect(request(g, "WAIT wan ready --timeout 0\n", SOCKET_CLOSE), ok);

    const char *invalid[] = {
        "WAIT wan --timeout\n", "WAIT wan up --timeout\n",
        "WAIT wan up --timeout -1\n", "WAIT wan up --timeout +1\n",
        "WAIT wan up --timeout 1.5\n", "WAIT wan up --timeout 4294967296\n",
        "WAIT wan up --timeout 1 --timeout 2\n",
        "WAIT wan up timeout 1\n", "WAIT wan up --timeout 1 extra\n",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        expect(request(g, invalid[i], SOCKET_CLOSE),
               "{ \"error\": \"invalid syntax\" }\n");

    fake_ms = 10000;
    int indefinite = request(g, "WAIT wan never\n", SOCKET_KEEP);
    assert(socket_client_timeout() == -1);
    /* Use the real production pending-client -> waiter transition. */
    int first = pending_pair(0);
    const char *cmd = "WAIT wan never --timeout 2\n";
    assert(write(first, cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
    assert(shutdown(first, SHUT_WR) == 0);
    dispatch_client(g);

    int long_wait = request(g, "WAIT wan never --timeout 4294967295\n",
                            SOCKET_KEEP);
    int later = request(g, "WAIT wan never --timeout 8\n", SOCKET_KEEP);
    int early = request(g, "WAIT wan early --timeout 4\n", SOCKET_KEEP);
    int control = pending_pair(0);
    assert(socket_client_timeout() == 2000);

    fake_ms = 11000;
    int equal = request(g, "WAIT wan never --timeout 1\n", SOCKET_KEEP);
    assert(socket_client_timeout() == 1000);
    expect_pending(first);
    expect_pending(equal);

    fake_ms = 12000;
    /* Both expire together; the next deadline is early (14s). */
    assert(socket_client_timeout() == 2000);
    expect(first, LNMGR_WAIT_TIMEOUT);
    expect(equal, LNMGR_WAIT_TIMEOUT);
    expect_pending(indefinite);
    expect_pending(later);

    fake_ms = 13000;
    assert(graph_set_signal(g, "wan", "early", true));
    socket_notify_subscribers(g, true);
    expect(early, ok);
    assert(socket_client_timeout() == 2000); /* incomplete control at 15s */

    fake_ms = 15000;
    assert(socket_client_timeout() == 3000); /* later at 18s */
    expect(control, "");

    fake_ms = 18000;
    /* A signal first evaluated at/after the deadline must not win. */
    assert(graph_set_signal(g, "wan", "never", true));
    socket_notify_subscribers(g, true);
    expect(later, LNMGR_WAIT_TIMEOUT);
    expect(indefinite, ok);
    expect(long_wait, ok);
    assert(socket_client_timeout() == -1);

    /* A long timeout must clamp, not wrap into an infinite epoll wait. */
    int clamped = request(g, "WAIT wan future --timeout 4294967295\n",
                          SOCKET_KEEP);
    assert(socket_client_timeout() == INT_MAX);
    close(clamped);
    assert(reap_disconnected() == 1);
    assert(socket_client_timeout() == -1);

    /* Expiration releases the listener allocation. */
    socket_listener_init(epfd, 1);
    int limited = request(g, "WAIT wan future --timeout 1\n", SOCKET_KEEP);
    expect(request(g, "WAIT wan future --timeout 2\n", SOCKET_CLOSE),
           "{ \"error\": \"too many waiters\" }\n");
    fake_ms += 1000;
    assert(socket_client_timeout() == -1);
    expect(limited, LNMGR_WAIT_TIMEOUT);
    int reused = request(g, "WAIT wan future\n", SOCKET_KEEP);
    close(reused);
    assert(reap_disconnected() == 1);
    socket_listener_init(epfd, SOCKET_DEFAULT_MAX_LISTENERS);

    /* A genuine epoll timeout, without any graph event or test-clock aid. */
    fake_ms = -1;
    int real = request(g, "WAIT wan future --timeout 1\n", SOCKET_KEEP);
    int timeout = socket_client_timeout();
    assert(timeout > 0 && timeout <= 1000);
    struct epoll_event event;
    assert(epoll_wait(epfd, &event, 1, timeout) == 0);
    assert(socket_client_timeout() == -1);
    expect(real, LNMGR_WAIT_TIMEOUT);

    graph_destroy(g);
    puts("wait deadlines and epoll: OK");
}

static void test_control_stream(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    int slow = pending_pair(0);
    assert(write(slow, "HEL", 3) == 3);
    dispatch_client(g);
    expect_pending(slow);

    int fast = pending_pair(0);
    assert(write(fast, "HELLO\nSTATUS wan\n", 17) == 17);
    dispatch_client(g);
    expect_line_contains(fast, "\"type\": \"hello\"");
    dispatch_client(g);
    expect_line_contains(fast, "\"type\": \"status\"");
    close(fast);
    dispatch_client(g);

    assert(write(slow, "LO\n", 3) == 3);
    dispatch_client(g);
    expect_line_contains(slow, "\"type\": \"hello\"");
    close(slow);
    dispatch_client(g);

    /* An epoll batch may spend time in kernel operations before dispatch.
     * An already-expired complete command must not mutate intent. */
    fake_ms = 10000;
    fast = pending_pair(0);
    const char *expired = "SIGNAL wan expired true\n";
    assert(write(fast, expired, strlen(expired)) == (ssize_t)strlen(expired));
    fake_ms += SOCKET_COMMAND_TIMEOUT_MS;
    dispatch_client(g);
    char byte;
    ssize_t closed = recv(fast, &byte, 1, 0);
    assert(closed == 0 || (closed < 0 && errno == ECONNRESET));
    close(fast);
    for (struct signal *sig = wan->signals; sig; sig = sig->next)
        assert(strcmp(sig->name, "expired"));
    fake_ms = -1;

    /* Immediate WAIT replies must use the existing bounded response
     * queue too, even if a pipelining client has filled its receive buffer. */
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    int sndbuf = 4096;
    assert(setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == 0);
    char filler[1024] = {0};
    size_t filled = 0;
    for (;;) {
        ssize_t n = send(pair[1], filler, sizeof(filler), MSG_DONTWAIT);
        if (n < 0) {
            assert(errno == EAGAIN || errno == EWOULDBLOCK);
            break;
        }
        assert(n > 0);
        filled += (size_t)n;
    }
    socket_client_open(pair[1]);
    const char *immediate = "WAIT wan never --timeout 0\n";
    assert(write(pair[0], immediate, strlen(immediate)) == (ssize_t)strlen(immediate));
    dispatch_client(g);
    while (filled) {
        size_t count = filled < sizeof(filler) ? filled : sizeof(filler);
        ssize_t n = read(pair[0], filler, count);
        assert(n > 0);
        filled -= (size_t)n;
    }
    dispatch_client(g);
    expect(pair[0], LNMGR_WAIT_TIMEOUT);

    /* WATCH still disconnects rather than retaining an event backlog. */
    slow = pending_pair(32768);
    assert(write(slow, "SUBSCRIBE wan\n", 14) == 14);
    dispatch_client(g);
    expect_line_contains(slow, "\"type\": \"snapshot\"");
    fast = pending_pair(0);
    assert(write(fast, "SUBSCRIBE wan\n", 14) == 14);
    dispatch_client(g);
    expect_line_contains(fast, "\"type\": \"snapshot\"");
    for (unsigned int i = 0; i < 128; i++) {
        assert(graph_set_signal(g, "wan", "test_signal", (i % 2) != 0));
        socket_notify_subscribers(g, true);
        expect_line_contains(fast, "\"type\": \"event\"");
    }
    char discard[1024];
    ssize_t drained;
    do {
        drained = recv(slow, discard, sizeof(discard), MSG_DONTWAIT);
        assert(drained >= 0);
    } while (drained);
    close(slow);
    close(fast);
    assert(reap_disconnected() == 1);

    /* A complete request without a newline must never become a command. */
    fast = pending_pair(0);
    assert(write(fast, "STATUS", 6) == 6);
    assert(shutdown(fast, SHUT_WR) == 0);
    dispatch_client(g);
    expect(fast, "{ \"error\": \"invalid request\" }\n");

    /* A stalled status/SAVE reader must not prevent another command.
     * Drain the queued suffix in small reads and compare all bytes. */
    for (unsigned int i = 0; i < 160; i++) {
        char id[32];
        snprintf(id, sizeof(id), "lm%03u", i);
        assert(graph_add_node(g, id, KIND_LINK_ETHERNET));
    }
    FILE *expected = tmpfile();
    assert(expected);
    assert(graph_save_stream(g, expected) == 0);
    long size = ftell(expected);
    assert(size > 8192);
    rewind(expected);
    char *want = malloc((size_t)size);
    char *got = malloc((size_t)size);
    assert(want && got);
    assert(fread(want, 1, (size_t)size, expected) == (size_t)size);
    fclose(expected);

    slow = pending_pair(4096);
    assert(write(slow, "SAVE\n", 5) == 5);
    dispatch_client(g);
    fast = pending_pair(0);
    assert(write(fast, "HELLO\n", 6) == 6);
    dispatch_client(g);
    expect_line_contains(fast, "\"type\": \"hello\"");
    close(fast);
    dispatch_client(g);
    size_t off = 0;
    for (;;) {
        char buf[1024];
        ssize_t n = recv(slow, buf, sizeof(buf), MSG_DONTWAIT);
        if (!n)
            break;
        if (n < 0) {
            assert(errno == EAGAIN || errno == EWOULDBLOCK);
            dispatch_client(g);
            continue;
        }
        assert(off + (size_t)n <= (size_t)size);
        memcpy(got + off, buf, (size_t)n);
        off += (size_t)n;
    }
    assert(off == (size_t)size && !memcmp(got, want, off));
    close(slow);
    free(want);
    free(got);

    /* The reply budget aborts oversized backlogs; no false final newline
     * is sent. The same client slot and queue capacity are reusable. */
    for (unsigned int i = 160; i < 4000; i++) {
        char id[32];
        snprintf(id, sizeof(id), "lm%04u", i);
        assert(graph_add_node(g, id, KIND_LINK_ETHERNET));
    }
    slow = pending_pair(4096);
    assert(write(slow, "SAVE\n", 5) == 5);
    dispatch_client(g);
    do {
        drained = recv(slow, discard, sizeof(discard), MSG_DONTWAIT);
        assert(drained >= 0);
        if (drained)
            assert(!memchr(discard, '\n', (size_t)drained));
    } while (drained);
    close(slow);

    /* Pending request slots are distinct from WAIT/WATCH and expire. */
    int stalled[SOCKET_MAX_PENDING_CLIENTS];
    for (unsigned int i = 0; i < SOCKET_MAX_PENDING_CLIENTS; i++)
        stalled[i] = pending_pair(0);
    expect(pending_pair(0), "{ \"error\": \"too many pending clients\" }\n");
    int wait = request(g, "WAIT wan never\n", SOCKET_KEEP);
    expect_pending(wait);
    assert(socket_client_timeout() >= 0);
    sleep(SOCKET_COMMAND_TIMEOUT_MS / 1000 + 1);
    assert(socket_client_timeout() == -1);
    for (unsigned int i = 0; i < SOCKET_MAX_PENDING_CLIENTS; i++)
        expect(stalled[i], "");
    expect_pending(wait);
    close(wait);
    assert(reap_disconnected() == 1);

    fast = pending_pair(0);
    assert(write(fast, "HELLO\n", 6) == 6);
    dispatch_client(g);
    expect_line_contains(fast, "\"type\": \"hello\"");
    close(fast);
    dispatch_client(g);
    graph_destroy(g);
    puts("nonblocking control stream: OK");
}

static void test_sta_signals(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    assert(config_add_node_json(g, "{\"id\":\"wlan0\",\"type\":\"wifi\","
                               "\"enabled\":true,\"auto\":false}") == 0);
    struct node *wlan = graph_find_node(g, "wlan0");
    observe_link(g, "wlan0", 5, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    int watchers[WIFI_STA_SIGNAL_COUNT], waiters[WIFI_STA_SIGNAL_COUNT];
    for (size_t i = 0; i < WIFI_STA_SIGNAL_COUNT; i++) {
        char cmd[128], field[96];
        snprintf(field, sizeof(field), "\"%s\": null", wifi_sta_signals[i]);
        int fd = request(g, "STATUS wlan0\n", SOCKET_CLOSE);
        expect_line_contains(fd, field);
        close(fd);
        watchers[i] = request(g, "SUBSCRIBE wlan0\n", SOCKET_KEEP);
        expect_line_contains(watchers[i], field);
        snprintf(cmd, sizeof(cmd), "WAIT wlan0 %s --timeout 0\n", wifi_sta_signals[i]);
        expect(request(g, cmd, SOCKET_CLOSE), LNMGR_WAIT_TIMEOUT);
        snprintf(cmd, sizeof(cmd), "WAIT wlan0 %s\n", wifi_sta_signals[i]);
        waiters[i] = request(g, cmd, SOCKET_KEEP);
        expect_pending(waiters[i]);
        assert(graph_set_signal(g, "wlan0", wifi_sta_signals[i], false));
    }
    socket_notify_subscribers(g, true);
    for (size_t i = 0; i < WIFI_STA_SIGNAL_COUNT; i++) {
        char field[96];
        snprintf(field, sizeof(field), "\"%s\": false", wifi_sta_signals[i]);
        expect_line_contains(watchers[i], field);
        expect_pending(waiters[i]);
        assert(graph_set_signal(g, "wlan0", wifi_sta_signals[i], true));
    }
    socket_notify_subscribers(g, true);
    for (size_t i = 0; i < WIFI_STA_SIGNAL_COUNT; i++) {
        char field[96];
        snprintf(field, sizeof(field), "\"%s\": true", wifi_sta_signals[i]);
        expect_line_contains(watchers[i], field);
        expect(waiters[i], ok);
    }
    graph_evaluate(g);
    assert(wlan->state == NODE_ACTIVE && !wlan->activated);
    assert(signal_nl80211_clear_sta(wlan));
    socket_notify_subscribers(g, true);
    for (size_t i = 0; i < WIFI_STA_SIGNAL_COUNT; i++) {
        char field[96];
        snprintf(field, sizeof(field), "\"%s\": null", wifi_sta_signals[i]);
        expect_line_contains(watchers[i], field);
        close(watchers[i]);
    }
    assert(reap_disconnected() == WIFI_STA_SIGNAL_COUNT);
    int fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"signals\": []", "sta_");
    close(fd);
    graph_destroy(g);
    puts("STA status/watch/wait and intent: OK");
}

static void test_batadv_observation(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *m = graph_add_node(g, "mesh", KIND_L2_BATADV);
    struct node *h = graph_add_node(g, "hard", KIND_LINK_ETHERNET);
    assert(m && h);
    m->link_known = h->link_known = true;
    m->kernel_present = h->kernel_present = true;
    m->kernel_ifindex = 7;
    h->kernel_ifindex = 8;
    h->kernel_master_ifindex = 7;
    h->topo.master = m;
    int watch = request(g, "SUBSCRIBE hard\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"batadv-hardif\": null");
    int mw = request(g, "SUBSCRIBE mesh\n", SOCKET_KEEP);
    expect_line_contains(mw, "\"batadv\": null");
    struct batadv_observation mo = {
        .mesh_ifindex = 7,
        .attrs = { .mask = (1u << BAT_HARD_HOP_PENALTY) - 1,
                   .value = { [BAT_ROUTING_ALGO] = 1, [BAT_ORIG_INTERVAL] = 1200,
                              [BAT_HOP_PENALTY] = 25, [BAT_AGGREGATION] = 1,
                              [BAT_FRAGMENTATION] = 1, [BAT_BLA] = 1,
                              [BAT_DAT] = 1, [BAT_MULTICAST_FANOUT] = 16 } },
    };
    assert(graph_observe_batadv(m, &mo));
    socket_notify_subscribers(g, true);
    expect_line_contains(mw, "\"batadv\": { \"routing_algo\": \"BATMAN_V\", \"orig_interval\": 1200, \"hop_penalty\": 25, \"aggregation\": true, \"fragmentation\": true, \"bonding\": false, \"bridge_loop_avoidance\": true, \"distributed_arp_table\": true, \"multicast_forceflood\": false, \"multicast_fanout\": 16, \"ap_isolation\": false }");
    expect_pending(watch);
    close(mw);
    struct batadv_observation o = {
        .mesh_ifindex = 7, .hard_ifindex = 8, .active = true,
        .attrs = { .mask = (7u << BAT_HARD_HOP_PENALTY),
                   .value = { [BAT_HARD_HOP_PENALTY] = 35,
                              [BAT_ELP_INTERVAL] = 600,
                              [BAT_THROUGHPUT_OVERRIDE] = 1000 } },
    };
    assert(graph_observe_batadv(h, &o));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"batadv-hardif\": { \"mesh_ifindex\": 7, \"active\": true, \"hop_penalty\": 35, \"elp_interval\": 600, \"throughput_override\": 100000 }");
    assert(!graph_observe_batadv(h, &o));
    socket_notify_subscribers(g, true);
    expect_pending(watch);
    o.active = false;
    o.attrs.mask = 1u << BAT_HARD_HOP_PENALTY;
    assert(graph_observe_batadv(h, &o));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"active\": false, \"hop_penalty\": 35, \"elp_interval\": null, \"throughput_override\": null");
    int fd = request(g, "STATUS hard\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"active\": false");
    close(fd);
    assert(graph_observe_batadv(h, NULL));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"batadv-hardif\": null");
    close(watch);
    graph_destroy(g);
    reap_disconnected();
    puts("BATMAN-adv observation and watch: OK");
}

/* Full RTNL snapshots plus the AF_BRIDGE messages generated by STP. */
static bool observe_bridge_test(struct graph *g, const char *name,
                               uint32_t index, uint32_t master,
                               bool port, bool partial, bool malformed,
                               uint8_t state, uint16_t type)
{
    union { struct nlmsghdr nh; char buf[1024]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = type;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    ifi->ifi_family = partial ? AF_BRIDGE : AF_UNSPEC;
    ifi->ifi_flags = partial ? 0 : IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    if (master)
        bond_test_attr(nh, IFLA_MASTER, &master, sizeof(master));
    struct rtattr *info = NULL, *data;
    if (partial) {
        /* Real kernel notifications can omit NLA_F_NESTED. */
        data = bond_test_attr(nh, IFLA_PROTINFO, NULL, 0);
    } else {
        uint32_t mtu = 1500;
        uint8_t mac[6] = {2, 0, 0, 0, 0, 42};
        bond_test_attr(nh, IFLA_MTU, &mtu, sizeof(mtu));
        bond_test_attr(nh, IFLA_ADDRESS, mac, sizeof(mac));
        info = bond_test_attr(nh, IFLA_LINKINFO | NLA_F_NESTED, NULL, 0);
        bond_test_attr(nh, port ? IFLA_INFO_SLAVE_KIND : IFLA_INFO_KIND,
                       "bridge", sizeof("bridge"));
        data = bond_test_attr(nh, port ? IFLA_INFO_SLAVE_DATA : IFLA_INFO_DATA,
                              NULL, 0);
    }
    if (port) {
        uint16_t prio = 32;
        uint32_t cost = 100;
        uint8_t on = 1, off = 0;
        bond_test_attr(nh, IFLA_BRPORT_STATE, &state, 1);
        if (!partial) {
            bond_test_attr(nh, IFLA_BRPORT_LEARNING, &off, 1);
            bond_test_attr(nh, IFLA_BRPORT_ISOLATED, &on, 1);
            bond_test_attr(nh, IFLA_BRPORT_MODE, &off, 1);
            bond_test_attr(nh, IFLA_BRPORT_UNICAST_FLOOD, &on, 1);
            bond_test_attr(nh, IFLA_BRPORT_MCAST_FLOOD, &off, 1);
            bond_test_attr(nh, IFLA_BRPORT_BCAST_FLOOD, &on, 1);
            bond_test_attr(nh, IFLA_BRPORT_PRIORITY, &prio, 2);
            bond_test_attr(nh, IFLA_BRPORT_COST, &cost, 4);
            bond_test_attr(nh, IFLA_BRPORT_GUARD, &off, 1);
            bond_test_attr(nh, IFLA_BRPORT_PROTECT, &on, 1);
        }
        if (malformed)
            bond_test_attr(nh, IFLA_BRPORT_LEARNING, &cost, 4);
    } else {
        uint8_t on = 1, off = 0;
        uint16_t prio = 4096, pvid = 0;
        uint32_t stp = 2, hz = (uint32_t)sysconf(_SC_CLK_TCK);
        uint32_t fd = 15 * hz, hello = 2 * hz, age = 20 * hz,
                 ageing = 300 * hz + hz / 2;
        bond_test_attr(nh, IFLA_BR_VLAN_FILTERING, &on, 1);
        bond_test_attr(nh, IFLA_BR_VLAN_DEFAULT_PVID, &pvid, 2);
        bond_test_attr(nh, IFLA_BR_STP_STATE, &stp, 4);
        bond_test_attr(nh, IFLA_BR_PRIORITY, &prio, 2);
        bond_test_attr(nh, IFLA_BR_FORWARD_DELAY, &fd, 4);
        bond_test_attr(nh, IFLA_BR_HELLO_TIME, &hello, 4);
        bond_test_attr(nh, IFLA_BR_MAX_AGE, &age, 4);
        bond_test_attr(nh, IFLA_BR_AGEING_TIME, &ageing, 4);
        bond_test_attr(nh, IFLA_BR_MCAST_SNOOPING, &on, 1);
        bond_test_attr(nh, IFLA_BR_MCAST_QUERIER, &off, 1);
    }
    bond_test_end(nh, data);
    if (info)
        bond_test_end(nh, info);
    return signal_netlink_apply(g, nh);
}

/* A bridge setting change can be delivered independently of port state. */
static bool observe_bridge_change(struct graph *g, bool port, uint32_t value)
{
    union { struct nlmsghdr nh; char buf[256]; } msg = {0};
    struct nlmsghdr *nh = &msg.nh;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = port ? 8 : 7;
    ifi->ifi_family = port ? AF_BRIDGE : AF_UNSPEC;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    bond_test_attr(nh, IFLA_IFNAME, port ? "port" : "br", port ? 5 : 3);
    if (port) {
        uint32_t master = 7;
        uint8_t learning = value;
        bond_test_attr(nh, IFLA_MASTER, &master, 4);
        struct rtattr *data = bond_test_attr(nh, IFLA_PROTINFO | NLA_F_NESTED, NULL, 0);
        bond_test_attr(nh, IFLA_BRPORT_LEARNING, &learning, 1);
        bond_test_end(nh, data);
    } else {
        struct rtattr *info = bond_test_attr(nh, IFLA_LINKINFO, NULL, 0);
        bond_test_attr(nh, IFLA_INFO_KIND, "bridge", sizeof("bridge"));
        struct rtattr *data = bond_test_attr(nh, IFLA_INFO_DATA, NULL, 0);
        bond_test_attr(nh, IFLA_BR_AGEING_TIME, &value, 4);
        bond_test_end(nh, data);
        bond_test_end(nh, info);
    }
    return signal_netlink_apply(g, nh);
}

static void test_bridge_observation(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    assert(!config_add_node_json(g, "{\"id\":\"br\",\"type\":\"bridge\","
           "\"auto\":false,\"bridge\":{\"stp_state\":true,\"ageing_time\":300}}"));
    assert(!config_add_node_json(g, "{\"id\":\"port\",\"type\":\"ethernet\","
           "\"auto\":false,\"master\":\"br\",\"bridge-port\":{\"learning\":true}}"));
    assert(!config_add_node_json(g, "{\"id\":\"passive\",\"type\":\"ethernet\",\"auto\":false}"));
    struct node *port = graph_find_node(g, "port");
    assert(port);
    int bw = request(g, "SUBSCRIBE br\n", SOCKET_KEEP);
    expect_line_contains(bw, "\"bridge\": null");
    assert(observe_bridge_test(g, "br", 7, 0, false, false, false, 0, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(bw, "\"ageing_time\": 300.5");
    int fd = request(g, "STATUS br\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"bridge\": { \"vlan_filtering\": true, \"vlan_default_pvid\": 0, \"stp_state\": 2, \"priority\": 4096, \"forward_delay\": 15, \"hello_time\": 2, \"max_age\": 20, \"ageing_time\": 300.5, \"mcast_snooping\": true, \"mcast_querier\": false }");
    close(fd);
    assert(observe_bridge_change(g, false, 180 * sysconf(_SC_CLK_TCK)));
    socket_notify_subscribers(g, true);
    expect_line_contains(bw, "\"ageing_time\": 180");
    close(bw);
    reap_disconnected();
    int w = request(g, "SUBSCRIBE port\n", SOCKET_KEEP);
    expect_line_contains(w, "\"bridge-port\": null");
    assert(observe_bridge_test(g, "port", 8, 7, true, false, false,
                               BR_STATE_LEARNING, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"bridge-port\": { \"state\": \"learning\", \"learning\": false, \"isolated\": true, \"hairpin\": false, \"flood\": true, \"mcast_flood\": false, \"bcast_flood\": true, \"priority\": 32, \"cost\": 100, \"guard\": false, \"root_block\": true }");
    assert(observe_bridge_test(g, "port", 8, 7, true, true, false,
                               BR_STATE_FORWARDING, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"state\": \"forwarding\", \"learning\": false");
    assert(port->link_mtu_known && port->link_mtu == 1500 &&
           port->kernel_present && port->kernel_master_ifindex == 7 &&
           port->link_address_known && port->link_address[5] == 42);
    assert(!observe_bridge_test(g, "port", 8, 7, true, true, false,
                                BR_STATE_FORWARDING, RTM_NEWLINK));
    assert(!observe_bridge_test(g, "port", 8, 7, true, true, true,
                                BR_STATE_BLOCKING, RTM_NEWLINK));
    assert(!observe_bridge_test(g, "port", 8, 99, true, true, false,
                                BR_STATE_BLOCKING, RTM_NEWLINK));
    assert(!observe_bridge_test(g, "port", 8, 7, true, true, false,
                                BR_STATE_DISABLED, RTM_DELLINK));
    assert(!observe_link(g, "port", 8, 7, 0, AF_BRIDGE, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_pending(w);
    assert(observe_bridge_change(g, true, 1));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"state\": \"forwarding\", \"learning\": true, \"isolated\": true");
    assert(observe_bridge_test(g, "passive", 9, 7, true, false, false,
                               BR_STATE_DISABLED, RTM_NEWLINK));
    fd = request(g, "STATUS passive\n", SOCKET_CLOSE);
    expect_line_contains(fd, "\"bridge-port\": { \"state\": \"disabled\"");
    close(fd);
    fd = request(g, "SAVE\n", SOCKET_CLOSE);
    expect_line_filtered(fd, "\"learning\": true", "\"isolated\"");
    close(fd);
    assert(observe_link(g, "port", 8, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"bridge-port\": null");
    assert(!observe_bridge_test(g, "port", 8, 7, true, true, false,
                                BR_STATE_FORWARDING, RTM_NEWLINK));
    assert(observe_bridge_test(g, "port", 8, 7, true, false, false,
                               BR_STATE_LISTENING, RTM_NEWLINK));
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"state\": \"listening\", \"learning\": false");
    signal_netlink_invalidate(g);
    socket_notify_subscribers(g, true);
    expect_line_contains(w, "\"bridge-port\": null");
    close(w);
    graph_destroy(g);
    reap_disconnected();
    puts("bridge and bridge-port observation: OK");
}

static void test_graph_robustness(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    struct node *mid = graph_add_node(g, "monitor-long-logical-name", KIND_SVC_MONITOR);
    struct node *leaf = graph_add_node(g, "leaf", KIND_SVC_MONITOR);
    assert(wan && mid && leaf);
    wan->enabled = mid->enabled = leaf->enabled = true;
    /* Preparing the graph is a prerequisite for evaluation. */
    mid->present = true;
    mid->auto_up = true;
    assert(!graph_evaluate(g) && !mid->activated);
    mid->auto_up = false;
    assert(!graph_add_require(g, mid->id, wan->id));
    assert(!graph_add_require(g, leaf->id, mid->id));
    assert(!graph_prepare(g));
    const unsigned int flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;

    /* Allocation failure of an implicit flag cannot create readiness. */
    wan->link_known = wan->kernel_present = wan->present = true;
    assert(graph_set_signal(g, "wan", "running", true));
    assert(graph_set_signal(g, "wan", "admin_up", true));
    fail_calloc_after = 0;
    assert(!graph_set_signal(g, "wan", "carrier", true));
    assert(fail_calloc_after == -1);
    graph_evaluate(g);
    assert(wan->state == NODE_WAITING && mid->state == NODE_WAITING &&
           leaf->state == NODE_WAITING);

    observe_link(g, "wan", 2, 0, flags, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wan->state == NODE_ACTIVE && mid->state == NODE_ACTIVE &&
           leaf->state == NODE_ACTIVE);
    wan->activated = wan->auto_latched = true;
    assert(graph_set_signal(g, "wan", "external_ready", true));

    /* Leaf precedes both prerequisites in graph order. It may not latch
     * an activation based on the previous sample after an RTNL gap. */
    leaf->auto_up = true;
    signal_netlink_invalidate(g);
    assert(graph_evaluate(g));
    assert(wan->state == NODE_WAITING && mid->state == NODE_WAITING &&
           leaf->state == NODE_WAITING && !leaf->activated && !leaf->auto_latched);
    assert(wan->activated && wan->auto_latched);
    int status = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_contains(status, "\"carrier\": null");
    close(status);
    status = request(g, "STATUS wan\n", SOCKET_CLOSE);
    expect_line_contains(status, "\"external_ready\": true");
    close(status);
    int up = request(g, "WAIT wan up\n", SOCKET_KEEP);
    socket_notify_subscribers(g, true);
    expect_pending(up);
    observe_link(g, "wan", 2, 0, flags, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    socket_notify_subscribers(g, true);
    expect(up, ok);
    assert(wan->activated && wan->auto_latched);
    assert(leaf->state == NODE_ACTIVE && leaf->activated && leaf->auto_latched);

    /* Initial and incremental WATCH caches must fail closed on OOM.
     * The third calloc is the first signal cache entry for this node. */
    fail_calloc_after = 2;
    expect(request(g, "SUBSCRIBE wan\n", SOCKET_CLOSE),
           "{ \"error\": \"out of memory\" }\n");
    assert(fail_calloc_after == -1);
    int watch = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");
    assert(graph_set_signal(g, "wan", "new_signal", true));
    fail_calloc_after = 0;
    socket_notify_subscribers(g, true);
    assert(fail_calloc_after == -1);
    expect(watch, "");
    watch = request(g, "SUBSCRIBE wan\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"new_signal\": true");
    close(watch);
    assert(reap_disconnected() == 1);

    /* Runtime and startup use the same interface-name constraints. */
    assert(config_add_node_json(g, "{\"id\":\"too-long-netdev-name\","
               "\"type\":\"ethernet\"}") < 0);
    assert(!graph_find_node(g, "too-long-netdev-name"));
    graph_destroy(g);

    g = graph_create();
    struct node *bad = graph_add_node(g, "too-long-netdev-name", KIND_LINK_ETHERNET);
    assert(bad);
    bad->enabled = bad->auto_up = true;
    assert(graph_prepare(g) < 0 && bad->state == NODE_FAILED);
    node_on_present(bad);
    node_on_absent(bad);
    assert(bad->state == NODE_FAILED && bad->fail_reason == FAIL_TOPOLOGY);
    node_on_present(bad);
    assert(!graph_evaluate(g) && !bad->activated);
    graph_destroy(g);
    puts("graph validation, observation loss, dependency order and OOM: OK");
}

/* Fail each allocation in turn, including token growth, nested VLAN
 * parsing, candidate resolution and preservation of observed signals.
 * Every rejected mutation must leave the live graph unchanged. */
static void test_memory_robustness(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan && !graph_prepare(g));
    assert(graph_set_signal(g, "wan", "external_ready", true));
    assert(config_add_node_json(g, "{\"id\":\"bad\",\"type\":\"ethernet\","
                                   "\"signals\":true}") == -EINVAL);
    assert(g->nodes == wan);

    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    fail_calloc_after = 0;
    socket_client_open(pair[1]);
    expect(pair[0], "{ \"error\": \"out of memory\" }\n");
    assert(fail_calloc_after == -1);

    char json[4096];
    size_t len = (size_t)snprintf(json, sizeof(json),
        "{\"version\":1,\"nodes\":[{\"id\":\"br0\",\"type\":\"bridge\","
        "\"requires\":[\"wan\"],\"signals\":[\"ready\"],"
        "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[");
    for (unsigned i = 1; i <= 20; i++)
        len += (size_t)snprintf(json + len, sizeof(json) - len,
                               "%s{\"vid\":%u}", i == 1 ? "" : ",", i);
    snprintf(json + len, sizeof(json) - len,
        "]}},{\"id\":\"port0\",\"type\":\"ethernet\",\"master\":\"br0\","
        "\"bridge-port\":{\"vlans\":[{\"vid\":10,\"pvid\":true}]}}]}");

    int failures = 0;
    for (int i = 0; i < 256; i++) {
        fail_alloc_after = i;
        int ret = config_add_node_json(g, json);
        bool failed = fail_alloc_after == -1;
        fail_alloc_after = -1;
        if (!failed) {
            assert(!ret);
            break;
        }
        assert(ret == -ENOMEM);
        failures++;
        assert(g->nodes == wan && !wan->next);
        assert(!graph_find_node(g, "br0") && !graph_find_node(g, "port0"));
    }
    assert(failures > 30);
    struct node *br = graph_find_node(g, "br0");
    struct node *port = graph_find_node(g, "port0");
    assert(br && port && port->topo.master == br);
    assert(br->topo.slaves == port);
    assert(graph_set_signal(g, "br0", "custom", true));

    const char *replace =
        "{\"id\":\"br0\",\"type\":\"bridge\",\"enabled\":true,"
        "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":20}]},"
        "\"requires\":[\"wan\"],\"signals\":[\"new_ready\"]}";
    struct l2_vlan *vlans = br->topo.vlans;
    failures = 0;
    for (int i = 0; i < 256; i++) {
        fail_alloc_after = i;
        int ret = config_replace_node_json(g, replace);
        bool failed = fail_alloc_after == -1;
        fail_alloc_after = -1;
        if (!failed) {
            assert(!ret);
            break;
        }
        assert(ret == -ENOMEM);
        failures++;
        assert(!br->enabled && br->topo.vlans == vlans);
        assert(br->topo.slaves == port && port->topo.master == br);
    }
    assert(failures > 10 && br->enabled && br->topo.vlans->vid == 20);
    assert(graph_find_node(g, "br0") == br);
    int status = request(g, "STATUS br0\n", SOCKET_CLOSE);
    expect_line_contains(status, "\"custom\": true");
    close(status);

    fail_calloc_after = 0;
    expect(request(g, "SAVE\n", SOCKET_CLOSE),
           "{ \"error\": \"out of memory\" }\n");
    assert(fail_calloc_after == -1);
    graph_destroy(g);

    /* No sort allocation for an empty graph. */
    g = graph_create();
    assert(g);
    fail_calloc_after = 0;
    expect(request(g, "SAVE\n", SOCKET_CLOSE),
           "{ \"version\": 1, \"nodes\": [] }\n");
    assert(fail_calloc_after == 0);
    fail_calloc_after = -1;
    graph_destroy(g);
    puts("allocation failures, atomic ADD/REPLACE and empty SAVE: OK");
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    epfd = epoll_create1(EPOLL_CLOEXEC);
    assert(epfd >= 0);
    socket_listener_init(epfd, SOCKET_DEFAULT_MAX_LISTENERS);
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    wan->enabled = true;
    wan->state = NODE_INACTIVE;

    int up = request(g, "WAIT wan\n", SOCKET_KEEP);
    expect_pending(up);
    expect(request(g, "STATUS\n", SOCKET_CLOSE),
           "{ \"type\": \"status\", \"nodes\": [{ \"id\": \"wan\", \"state\": \"waiting\", \"code\": \"signal\", \"present\": false, \"activated\": false, \"signals\": {\"ipv4\": false, \"ipv6\": false, \"default4\": null, \"default6\": null, \"slaac\": null, \"ra_managed\": null, \"ra_other\": null}, \"addresses\": [], \"routes\": null, \"link\": null, \"offload\": null, \"channels\": null, \"rings\": null, \"pause\": null }] }\n");

    wan->present = true;
    int present = request(g, "WAIT wan present\n", SOCKET_KEEP);
    expect_pending(present);
    wan->link_known = wan->kernel_present = true;
    socket_notify_subscribers(g, true);
    expect(present, ok);
    expect_pending(up);

    int activated = request(g, "WAIT wan activated\n", SOCKET_KEEP);
    assert(graph_set_signal(g, "wan", "admin_up", true));
    wan->activated = true;
    wan->state = NODE_WAITING;
    socket_notify_subscribers(g, true);
    expect(activated, ok);
    expect(request(g, "WAIT wan admin_up\n", SOCKET_CLOSE), ok);

    int carrier = request(g, "WAIT wan carrier\n", SOCKET_KEEP);
    int assoc = request(g, "WAIT wan associated\n", SOCKET_KEEP);
    expect_pending(carrier);
    expect_pending(assoc);
    assert(graph_set_signal(g, "wan", "carrier", true));
    socket_notify_subscribers(g, true);
    expect(carrier, ok);
    expect_pending(up);

    wan->state = NODE_ACTIVE;
    socket_notify_subscribers(g, true);
    expect(up, ok);
    expect(request(g, "WAIT wan up\n", SOCKET_CLOSE), ok);
    assert(graph_set_signal(g, "wan", "associated", true));
    socket_notify_subscribers(g, true);
    expect(assoc, ok);

    expect(request(g, "WAIT missing up\n", SOCKET_CLOSE),
           "{ \"error\": \"unknown node\" }\n");
    expect(request(g, "WAIT wan up extra\n", SOCKET_CLOSE),
           "{ \"error\": \"invalid syntax\" }\n");

    wan->state = NODE_WAITING;
    int failed = request(g, "WAIT wan up\n", SOCKET_KEEP);
    int watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"type\": \"snapshot\"");
    assert(action_result(wan, -ENOSPC, "vlan_add", 200) == ACTION_FAIL);
    wan->state = NODE_FAILED;
    wan->fail_reason = FAIL_ACTION;
    socket_notify_subscribers(g, true);
    expect(failed, "{ \"error\": \"node failed\" }\n");
    char diagnostic[256], reply[1024];
    snprintf(diagnostic, sizeof(diagnostic),
             ", \"errno\": %d, \"operation\": \"vlan_add\", \"vid\": 200, \"message\": \"%s\"",
             ENOSPC, strerror(ENOSPC));
    expect_line_contains(watch, diagnostic);
    close(watch);
    watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, diagnostic);
    close(watch);
    snprintf(reply, sizeof(reply),
             "{ \"type\": \"status\", \"nodes\": [{ \"id\": \"wan\", \"state\": \"failed\", \"code\": \"failed\", \"present\": true, \"activated\": true%s, \"signals\": {\"associated\": true, \"carrier\": true, \"admin_up\": true, \"ipv4\": false, \"ipv6\": false, \"default4\": null, \"default6\": null, \"slaac\": null, \"ra_managed\": null, \"ra_other\": null}, \"addresses\": [], \"routes\": null, \"link\": { \"mtu\": null, \"address\": null, \"alias\": null }, \"offload\": null, \"channels\": null, \"rings\": null, \"pause\": null }] }\n",
             diagnostic);
    expect(request(g, "STATUS\n", SOCKET_CLOSE), reply);
    snprintf(reply, sizeof(reply),
             "{ \"type\": \"status\", \"id\": \"wan\", \"state\": \"failed\", \"code\": \"failed\", \"present\": true, \"activated\": true%s, \"signals\": {\"associated\": true, \"carrier\": true, \"admin_up\": true, \"ipv4\": false, \"ipv6\": false, \"default4\": null, \"default6\": null, \"slaac\": null, \"ra_managed\": null, \"ra_other\": null}, \"addresses\": [], \"routes\": null, \"link\": { \"mtu\": null, \"address\": null, \"alias\": null }, \"offload\": null, \"channels\": null, \"rings\": null, \"pause\": null }\n",
             diagnostic);
    expect(request(g, "STATUS wan\n", SOCKET_CLOSE), reply);

    wan->enabled = false;
    socket_notify_subscribers(g, true);
    expect(request(g, "WAIT wan up\n", SOCKET_CLOSE),
           "{ \"error\": \"node disabled\" }\n");
    expect(request(g, "WAIT wan carrier\n", SOCKET_CLOSE), ok);

    int gone = request(g, "WAIT wan never\n", SOCKET_KEEP);
    close(gone);
    assert(reap_disconnected() >= 1);
    assert(reap_disconnected() == 0);

    int pending = request(g, "WAIT wan never\n", SOCKET_KEEP);
    socket_close(-1, NULL);
    expect(pending, "");
    graph_destroy(g);
    /* Topology changes can be observed independently of link readiness. */
    g = graph_create();
    assert(g);
    struct node *br = graph_add_node(g, "br-lan", KIND_L2_BRIDGE);
    struct node *port = graph_add_node(g, "lan2", KIND_LINK_ETHERNET);
    assert(br && port);
    br->enabled = port->enabled = true;
    br->activated = port->activated = true;
    br->state = port->state = NODE_ACTIVE;
    br->present = port->present = true;
    br->kernel_present = port->kernel_present = true;
    port->topo.master = br;
    assert(graph_observe_link(br, 10, 0));
    assert(graph_observe_link(port, 3, 10));
    assert(graph_set_signal(g, "lan2", "carrier", true));

    watch = request(g, "SUBSCRIBE\n", SOCKET_KEEP);
    expect_line_contains(watch, "\"master_ifindex\": 10, \"master_matches\": true");
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    assert(graph_observe_link(port, 3, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch,
        "\"id\": \"lan2\", \"state\": \"up\", \"present\": true, \"activated\": true, \"master_ifindex\": 0, \"master_matches\": false");
    assert(port->activated && port->state == NODE_ACTIVE);
    expect(request(g, "WAIT lan2 activated\n", SOCKET_CLOSE), ok);
    assert(!graph_observe_link(port, 3, 0));
    socket_notify_subscribers(g, true);
    expect_pending(watch);

    const char *commands[] = { "STATUS lan2\n", "STATUS\n", "DUMP\n" };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        int fd = request(g, commands[i], SOCKET_CLOSE);
        expect_line_contains(fd, "\"master_ifindex\": 0, \"master_matches\": false");
        close(fd);
    }

    assert(graph_observe_link(port, 3, 77));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"master_ifindex\": 77, \"master_matches\": false");
    assert(graph_observe_link(port, 3, 10));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"master_ifindex\": 10, \"master_matches\": true");

    /* Removing the expected master invalidates the comparison. */
    assert(graph_observe_link(br, 0, 0));
    socket_notify_subscribers(g, true);
    expect_line_contains(watch, "\"master_ifindex\": 10, \"master_matches\": null");
    close(watch);
    graph_destroy(g);
    puts("wait protocol: OK");
    reap_disconnected();
    test_passive();
    reap_disconnected();
    test_passive_virtual();
    test_listener_limit();
    test_wait_conditions();
    test_address_observation();
    test_ipv6_ra_observation();
    test_link_attribute_observation();
    test_offload_observation();
    test_ethtool_params_observation();
    test_batadv_observation();
    test_bridge_observation();
    test_bond_observation();
    test_macipvlan_observation();
    test_tunnel_observation();
    test_tunnel6_observation();
    test_overlay_observation();
    test_ipsec_observation();
    test_tuntap_observation();
    test_ovpn_observation();
    test_can_observation();
    test_route_observation();
    test_vrf_observation();
    test_external_netdevs();
    test_signal_intent();
    test_signal_protocol();
    test_sta_signals();
    reap_disconnected();
    test_runtime_nodes();
    test_runtime_add_fragment();
    test_runtime_flush();
    test_runtime_replace();
    test_replace_topology();
    test_selective_watch();
    test_control_stream();
    test_wait_timeouts();
    test_graph_robustness();
    test_memory_robustness();
    close(epfd);
    return 0;
}
