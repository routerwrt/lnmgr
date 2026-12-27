/* Exercise actual nl80211 request/notification parsing and graph actions. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>
#include <linux/if.h>


#include "config.h"
#include "graph.h"
#include "kernel/kernel_bridge.h"
#include "kernel/kernel_link.h"
#include "signal/signal_nl80211.h"
#include "link_observation.h"

#define FAMILY 37
#define GROUP 123
#define WLAN_INDEX 5
#define FD 17

static bool bridge_exists, want_filtering;
static unsigned int bridge_up, port_add, self_vlan, port_vlan, queries;
static uint32_t query_seq;
static bool joined;
static union {
    struct nlmsghdr align;
    char data[256];
} reply;
static size_t pending;

int __wrap_socket(int domain, int type, int protocol);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen);
int __wrap_close(int fd);
unsigned int __wrap_if_nametoindex(const char *name);
char *__wrap_if_indextoname(unsigned int index, char *name);
bool __wrap_kernel_link_exists(const char *name);
int __wrap_kernel_bridge_create(const char *br, bool vlan_filtering);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_bridge_add_port(const char *br, const char *port);
int __wrap_kernel_bridge_vlan_add(const char *dev, uint16_t vid,
                                  bool untagged, bool pvid, bool self);

static struct nlmsghdr *message(uint16_t family, uint8_t cmd, uint32_t sequence)
{
    assert(!pending);
    memset(&reply, 0, sizeof(reply));
    struct nlmsghdr *nh = &reply.align;
    nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nh->nlmsg_type = family;
    nh->nlmsg_seq = sequence;
    struct genlmsghdr *genl = NLMSG_DATA(nh);
    genl->cmd = cmd;
    return nh;
}

static struct nlattr *put(struct nlmsghdr *nh, uint16_t type,
                          const void *value, size_t len)
{
    struct nlattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    assert(nh->nlmsg_len + NLA_ALIGN(NLA_HDRLEN + len) <= sizeof(reply.data));
    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + len;
    if (len)
        memcpy((char *)a + NLA_HDRLEN, value, len);
    nh->nlmsg_len += NLA_ALIGN(a->nla_len);
    return a;
}

static void end_nest(struct nlmsghdr *nh, struct nlattr *a)
{
    a->nla_len = (char *)nh + nh->nlmsg_len - (char *)a;
}

static void family_reply(uint32_t sequence)
{
    struct nlmsghdr *nh = message(GENL_ID_CTRL, CTRL_CMD_NEWFAMILY, sequence);
    uint16_t family = FAMILY;
    struct nlattr *id = put(nh, CTRL_ATTR_FAMILY_ID, &family, sizeof(family));
    /* u16 family ID, padding deliberately non-zero. */
    memset((char *)id + id->nla_len, 0xa5, NLA_ALIGN(id->nla_len) - id->nla_len);
    struct nlattr *groups = put(nh, CTRL_ATTR_MCAST_GROUPS | NLA_F_NESTED, NULL, 0);
    uint32_t group_id = 99;
    struct nlattr *group = put(nh, 1 | NLA_F_NESTED, NULL, 0);
    put(nh, CTRL_ATTR_MCAST_GRP_NAME, "mlme", sizeof("mlme"));
    put(nh, CTRL_ATTR_MCAST_GRP_ID, &group_id, sizeof(group_id));
    end_nest(nh, group);
    group_id = GROUP;
    group = put(nh, 2 | NLA_F_NESTED, NULL, 0);
    put(nh, CTRL_ATTR_MCAST_GRP_ID, &group_id, sizeof(group_id));
    put(nh, CTRL_ATTR_MCAST_GRP_NAME, "config", sizeof("config"));
    end_nest(nh, group);
    end_nest(nh, groups);
    pending = nh->nlmsg_len;
}

static void mode_reply(uint8_t cmd, uint32_t sequence, uint32_t mode,
                       bool have_mode)
{
    struct nlmsghdr *nh = message(FAMILY, cmd, sequence);
    uint32_t index = WLAN_INDEX;
    put(nh, NL80211_ATTR_IFINDEX, &index, sizeof(index));
    if (have_mode)
        put(nh, NL80211_ATTR_IFTYPE, &mode, sizeof(mode));
    pending = nh->nlmsg_len;
}

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) && protocol == NETLINK_GENERIC);
    return FD;
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    assert(fd == FD && addr->sa_family == AF_NETLINK &&
           len == sizeof(struct sockaddr_nl));
    return 0;
}

int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    assert(fd == FD);
    if (level == SOL_SOCKET && opt == SO_RCVTIMEO)
        return 0;
    assert(level == SOL_NETLINK && opt == NETLINK_ADD_MEMBERSHIP);
    assert(len == sizeof(uint32_t) && *(const uint32_t *)value == GROUP);
    joined = true;
    return 0;
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == FD);
    const struct nlmsghdr *nh = buf;
    assert(nh->nlmsg_len == len && nh->nlmsg_flags == NLM_F_REQUEST);
    const struct genlmsghdr *genl = NLMSG_DATA(nh);
    if (nh->nlmsg_type == GENL_ID_CTRL) {
        assert(genl->cmd == CTRL_CMD_GETFAMILY);
        family_reply(nh->nlmsg_seq);
    } else {
        assert(joined && nh->nlmsg_type == FAMILY);
        assert(genl->cmd == NL80211_CMD_GET_INTERFACE);
        const struct nlattr *a = (const void *)((const char *)genl + GENL_HDRLEN);
        assert(a->nla_type == NL80211_ATTR_IFINDEX);
        assert(a->nla_len == NLA_HDRLEN + sizeof(uint32_t));
        uint32_t index;
        memcpy(&index, (const char *)a + NLA_HDRLEN, sizeof(index));
        assert(index == WLAN_INDEX);
        query_seq = nh->nlmsg_seq;
        queries++;
    }
    return len;
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == FD);
    if (!pending) {
        errno = EAGAIN;
        return -1;
    }
    assert(len >= pending);
    size_t size = pending;
    memcpy(buf, reply.data, size);
    pending = 0;
    return size;
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen)
{
    assert(*addrlen >= sizeof(struct sockaddr_nl));
    struct sockaddr_nl sender = { .nl_family = AF_NETLINK };
    memcpy(addr, &sender, sizeof(sender));
    *addrlen = sizeof(sender);
    return __wrap_recv(fd, buf, len, flags);
}

int __wrap_close(int fd)
{
    assert(fd == FD);
    return 0;
}

unsigned int __wrap_if_nametoindex(const char *name)
{
    assert(!strcmp(name, "wlan0"));
    return WLAN_INDEX;
}

char *__wrap_if_indextoname(unsigned int index, char *name)
{
    assert(index == WLAN_INDEX);
    return strcpy(name, "wlan0");
}

bool __wrap_kernel_link_exists(const char *name)
{
    assert(!strcmp(name, "br-lan"));
    return bridge_exists;
}

int __wrap_kernel_bridge_create(const char *br, bool vlan_filtering)
{
    assert(!strcmp(br, "br-lan") && vlan_filtering == want_filtering);
    bridge_exists = true;
    return 0;
}

int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    /* hostapd, not lnmgr, controls wlan0 admin state. */
    assert(!strcmp(name, "br-lan") && up && self_vlan == (unsigned int)want_filtering);
    bridge_up++;
    return 0;
}

int __wrap_kernel_bridge_add_port(const char *br, const char *port)
{
    assert(!strcmp(br, "br-lan") && !strcmp(port, "wlan0"));
    assert(bridge_exists && bridge_up);
    port_add++;
    return 0;
}

int __wrap_kernel_bridge_vlan_add(const char *dev, uint16_t vid,
                                  bool untagged, bool pvid, bool self)
{
    assert(vid == 100 && untagged && pvid);
    if (self) {
        assert(!strcmp(dev, "br-lan"));
        self_vlan++;
    } else {
        assert(!strcmp(dev, "wlan0") && port_add);
        port_vlan++;
    }
    return 0;
}

static struct graph *load(bool present, bool filtering)
{
    bridge_exists = false;
    want_filtering = filtering;
    bridge_up = port_add = self_vlan = port_vlan = queries = 0;
    struct graph *g = graph_create();
    assert(g && config_load_file(g, filtering ? "examples/bridge_wifi.json" :
                                                  "examples/basic_wifi_bridge.json") == 0);
    assert(graph_prepare(g) == 0);
    if (present)
        observe_link(g, "wlan0", WLAN_INDEX, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    return g;
}

static void expect_attached(struct graph *g)
{
    struct node *wlan = graph_find_node(g, "wlan0");
    graph_evaluate(g);
    assert(wlan->activated && port_add == 1 && port_vlan == (unsigned int)want_filtering);
    graph_evaluate(g);
    assert(port_add == 1 && port_vlan == (unsigned int)want_filtering);
}

int main(void)
{
    assert(signal_nl80211_fd() == FD && joined);

    /* hostapd started first: query AP mode on startup. */
    struct graph *g = load(true, true);
    struct node *wlan = graph_find_node(g, "wlan0");
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    assert(signal_nl80211_sync(g) == 0 && queries == 1);
    graph_evaluate(g);
    assert(wlan->state == NODE_WAITING && !wlan->activated && !port_add);
    mode_reply(NL80211_CMD_NEW_INTERFACE, query_seq, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    expect_attached(g);
    /* Observe membership and a hostapd restart on the same interface. */
    observe_link(g, "br-lan", 10, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "wlan0", WLAN_INDEX, 10, IFF_UP | IFF_RUNNING | IFF_LOWER_UP,
                 AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wlan->kernel_master_ifindex == 10 && wlan->activated && port_add == 1);

    observe_link(g, "wlan0", WLAN_INDEX, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(wlan->activated && wlan->state == NODE_WAITING && port_add == 1);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_STATION, true);
    assert(signal_nl80211_handle(g));
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    graph_evaluate(g);
    assert(wlan->activated && wlan->kernel_master_ifindex == 0 &&
           port_add == 1 && port_vlan == 1);

    /* A real netdevice disappearance and reappearance permits auto-up. */
    observe_link(g, "wlan0", WLAN_INDEX, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(!wlan->present && !wlan->activated && port_add == 1);
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(!wlan->activated && port_add == 1);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    graph_evaluate(g);
    assert(wlan->activated && port_add == 2 && port_vlan == 2);
    graph_evaluate(g);
    assert(port_add == 2 && port_vlan == 2);
    graph_destroy(g);

    /* lnmgrd started first: station is not a failure, just not eligible. */
    g = load(true, true);
    wlan = graph_find_node(g, "wlan0");
    assert(signal_nl80211_sync(g) == 0);
    mode_reply(NL80211_CMD_NEW_INTERFACE, query_seq, NL80211_IFTYPE_STATION, true);
    assert(signal_nl80211_handle(g)); /* first observed false is new information */
    graph_evaluate(g);
    assert(wlan->state == NODE_WAITING && !wlan->activated && !port_add);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_AP, false);
    assert(!signal_nl80211_handle(g)); /* no valid iftype */
    graph_evaluate(g);
    assert(!port_add);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    graph_evaluate(g);
    assert(!wlan->activated && !port_add);
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    expect_attached(g);
    graph_destroy(g);

    /* Late device appearance: RTNL state leads to an initial query. */
    g = load(false, true);
    assert(signal_nl80211_sync(g) == 0 && !queries);
    graph_evaluate(g);
    assert(!port_add);
    wlan = graph_find_node(g, "wlan0");
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    assert(signal_nl80211_sync(g) == 0 && queries == 1);
    mode_reply(NL80211_CMD_NEW_INTERFACE, query_seq, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    expect_attached(g);
    graph_destroy(g);

    /* VLAN-unaware bridge: no VLAN command at all. */
    g = load(true, false);
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    assert(signal_nl80211_sync(g) == 0 && queries == 1);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    expect_attached(g);
    graph_destroy(g);

    signal_nl80211_close();
    puts("basic Wi-Fi bridge: OK");
    return 0;
}
