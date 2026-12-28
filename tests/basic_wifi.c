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
static bool joined, mlme_joined;
static uint32_t sta_seq;
static unsigned int sta_queries;
static uint32_t sta_index;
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

static void mode_reply_index(uint8_t cmd, uint32_t sequence, uint32_t mode,
                             bool have_mode, uint32_t index)
{
    struct nlmsghdr *nh = message(FAMILY, cmd, sequence);
    put(nh, NL80211_ATTR_IFINDEX, &index, sizeof(index));
    if (have_mode)
        put(nh, NL80211_ATTR_IFTYPE, &mode, sizeof(mode));
    pending = nh->nlmsg_len;
}

static void mode_reply(uint8_t cmd, uint32_t sequence, uint32_t mode,
                       bool have_mode)
{
    mode_reply_index(cmd, sequence, mode, have_mode, WLAN_INDEX);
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
    assert(len == sizeof(uint32_t));
    if (*(const uint32_t *)value == GROUP)
        joined = true;
    else {
        assert(*(const uint32_t *)value == 99);
        mlme_joined = true;
    }
    return 0;
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    (void)flags;
    assert(fd == FD);
    const struct nlmsghdr *nh = buf;
    assert(nh->nlmsg_len == len && (nh->nlmsg_flags & NLM_F_REQUEST));
    const struct genlmsghdr *genl = NLMSG_DATA(nh);
    if (nh->nlmsg_type == GENL_ID_CTRL) {
        assert(genl->cmd == CTRL_CMD_GETFAMILY);
        family_reply(nh->nlmsg_seq);
    } else {
        assert(joined && nh->nlmsg_type == FAMILY);
        assert(genl->cmd == NL80211_CMD_GET_INTERFACE || genl->cmd == NL80211_CMD_GET_STATION);
        const struct nlattr *a = (const void *)((const char *)genl + GENL_HDRLEN);
        assert(a->nla_type == NL80211_ATTR_IFINDEX);
        assert(a->nla_len == NLA_HDRLEN + sizeof(uint32_t));
        uint32_t index;
        memcpy(&index, (const char *)a + NLA_HDRLEN, sizeof(index));
        assert(index == WLAN_INDEX || index == WLAN_INDEX + 1);
        if (genl->cmd == NL80211_CMD_GET_STATION) {
            assert(nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_DUMP));
            sta_seq = nh->nlmsg_seq;
            sta_index = index;
            sta_queries++;
        } else {
            assert(nh->nlmsg_flags == NLM_F_REQUEST);
            query_seq = nh->nlmsg_seq;
            queries++;
        }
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
    assert(!strcmp(name, "wlan0") || !strcmp(name, "wlan1"));
    return WLAN_INDEX + (unsigned int)(!strcmp(name, "wlan1"));
}

char *__wrap_if_indextoname(unsigned int index, char *name)
{
    assert(index == WLAN_INDEX || index == WLAN_INDEX + 1);
    return strcpy(name, index == WLAN_INDEX ? "wlan0" : "wlan1");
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

/* Station data is multipart; no observation is committed before DONE. */
static const uint8_t ap1[] = {2, 0, 0, 0, 0, 1};
static const uint8_t ap2[] = {2, 0, 0, 0, 0, 2};
#define AUTH (1U << NL80211_STA_FLAG_AUTHENTICATED)
#define ASSOC (1U << NL80211_STA_FLAG_ASSOCIATED)
#define AUTHORIZED (1U << NL80211_STA_FLAG_AUTHORIZED)
#define TDLS (1U << NL80211_STA_FLAG_TDLS_PEER)

static void station_reply(uint32_t sequence, const uint8_t *peer,
                          uint32_t mask, uint32_t set)
{
    struct nlmsghdr *nh = message(FAMILY, NL80211_CMD_NEW_STATION, sequence);
    nh->nlmsg_flags = NLM_F_MULTI;
    uint32_t index = sta_index;
    put(nh, NL80211_ATTR_IFINDEX, &index, sizeof(index));
    put(nh, NL80211_ATTR_MAC, peer, 6);
    struct nlattr *info = put(nh, NL80211_ATTR_STA_INFO | NLA_F_NESTED, NULL, 0);
    struct nl80211_sta_flag_update flags = { .mask = mask, .set = set };
    put(nh, NL80211_STA_INFO_STA_FLAGS, &flags, sizeof(flags));
    end_nest(nh, info);
    pending = nh->nlmsg_len;
}

static void station_done(uint32_t sequence, bool interrupted)
{
    struct nlmsghdr *nh = message(NLMSG_DONE, 0, sequence);
    nh->nlmsg_flags = NLM_F_MULTI | (interrupted ? NLM_F_DUMP_INTR : 0);
    /* DONE carries a signed error code rather than a genl header. */
    pending = nh->nlmsg_len;
}

static void mlme_reply(uint8_t cmd, const uint8_t *peer, int status)
{
    struct nlmsghdr *nh = message(FAMILY, cmd, 0);
    uint32_t index = WLAN_INDEX;
    put(nh, NL80211_ATTR_IFINDEX, &index, sizeof(index));
    if (peer)
        put(nh, NL80211_ATTR_MAC, peer, 6);
    if (status >= 0) {
        uint16_t code = (uint16_t)status;
        put(nh, NL80211_ATTR_STATUS_CODE, &code, sizeof(code));
    }
    pending = nh->nlmsg_len;
}

static void expect_signal(const struct node *n, const char *name, int value)
{
    const struct signal *s = n->signals;
    while (s && strcmp(s->name, name))
        s = s->next;
    assert(s && !s->configured && !s->required);
    assert(value < 0 ? !s->observed : s->observed && s->value == (bool)value);
}

static void expect_sta(const struct node *n, int mode, int auth, int assoc, int authorized)
{
    expect_signal(n, "sta_mode", mode);
    expect_signal(n, "sta_authenticated", auth);
    expect_signal(n, "sta_associated", assoc);
    expect_signal(n, "sta_authorized", authorized);
}

static void test_sta(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    assert(config_add_node_json(g, "{\"id\":\"wlan0\",\"type\":\"wifi\","
                               "\"enabled\":true,\"auto\":false}") == 0);
    struct node *wlan = graph_find_node(g, "wlan0");
    expect_sta(wlan, -1, -1, -1, -1);
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    sta_queries = 0;
    assert(signal_nl80211_sync(g) == 0);
    mode_reply(NL80211_CMD_NEW_INTERFACE, query_seq, NL80211_IFTYPE_STATION, true);
    assert(signal_nl80211_handle(g) && sta_queries == 1);
    expect_sta(wlan, 1, -1, -1, -1);

    /* TDLS is not the infrastructure AP; an unavailable authz flag
     * is unknown even if the other two flags are true. */
    station_reply(sta_seq, ap2, AUTH | ASSOC | AUTHORIZED | TDLS,
                  AUTH | ASSOC | AUTHORIZED | TDLS);
    assert(!signal_nl80211_handle(g));
    station_reply(sta_seq, ap1, AUTH | ASSOC | TDLS, AUTH | ASSOC);
    assert(!signal_nl80211_handle(g));
    expect_sta(wlan, 1, -1, -1, -1);
    station_done(sta_seq, false);
    assert(signal_nl80211_handle(g));
    expect_sta(wlan, 1, 1, 1, -1);

    /* Link activity re-queries, never periodically. */
    assert(!signal_nl80211_handle(g) && sta_queries == 1);
    assert(signal_nl80211_sync(g) == 0);
    mode_reply(NL80211_CMD_NEW_INTERFACE, query_seq, NL80211_IFTYPE_STATION, true);
    assert(!signal_nl80211_handle(g) && sta_queries == 2);
    station_reply(sta_seq, ap1, AUTH | ASSOC | AUTHORIZED, AUTH | ASSOC);
    assert(!signal_nl80211_handle(g));
    station_done(sta_seq, false);
    assert(signal_nl80211_handle(g));
    expect_sta(wlan, 1, 1, 1, 0);

    /* Authorize while a snapshot is outstanding; stale data cannot win. */
    mlme_reply(NL80211_CMD_SET_STATION, ap1, -1);
    assert(!signal_nl80211_handle(g) && sta_queries == 3);
    uint32_t old_seq = sta_seq;
    station_reply(old_seq, ap1, AUTH | ASSOC | AUTHORIZED, AUTH | ASSOC);
    assert(!signal_nl80211_handle(g));
    mlme_reply(NL80211_CMD_PORT_AUTHORIZED, ap1, -1);
    assert(signal_nl80211_handle(g));
    expect_sta(wlan, 1, 1, 1, 1);
    station_done(old_seq, false);
    assert(!signal_nl80211_handle(g));
    expect_sta(wlan, 1, 1, 1, 1);

    /* Roaming invalidates the old authorization, not the station mode. */
    mlme_reply(NL80211_CMD_ROAM, ap2, -1);
    assert(signal_nl80211_handle(g) && sta_queries == 4);
    expect_sta(wlan, 1, 1, 1, -1);
    mlme_reply(NL80211_CMD_PORT_AUTHORIZED, ap1, -1);
    assert(!signal_nl80211_handle(g));
    expect_sta(wlan, 1, 1, 1, -1);
    station_reply(sta_seq, ap2, AUTH | ASSOC, AUTH | ASSOC);
    assert(!signal_nl80211_handle(g));
    station_done(sta_seq, false);
    assert(!signal_nl80211_handle(g));
    mlme_reply(NL80211_CMD_PORT_AUTHORIZED, ap2, -1);
    assert(signal_nl80211_handle(g));
    expect_sta(wlan, 1, 1, 1, 1);

    mlme_reply(NL80211_CMD_DISCONNECT, NULL, -1);
    assert(signal_nl80211_handle(g));
    expect_sta(wlan, 1, 0, 0, 0);
    /* An explicit failed connection attempt cannot produce true. */
    mlme_reply(NL80211_CMD_CONNECT, ap1, 1);
    assert(!signal_nl80211_handle(g) && sta_queries == 5);
    station_done(sta_seq, false);
    assert(!signal_nl80211_handle(g));
    expect_sta(wlan, 1, 0, 0, 0);

    mlme_reply(NL80211_CMD_CONNECT, ap1, 0);
    assert(signal_nl80211_handle(g) && sta_queries == 6);
    expect_sta(wlan, 1, 1, 1, -1);
    station_reply(sta_seq, ap1, AUTHORIZED, AUTHORIZED);
    assert(!signal_nl80211_handle(g));
    station_done(sta_seq, true);
    assert(!signal_nl80211_handle(g)); /* interrupted result not published */
    expect_sta(wlan, 1, 1, 1, -1);

    assert(signal_nl80211_invalidate(g));
    expect_sta(wlan, -1, -1, -1, -1);
    assert(signal_nl80211_sync(g) == 0);
    mode_reply(NL80211_CMD_NEW_INTERFACE, query_seq, NL80211_IFTYPE_STATION, true);
    assert(signal_nl80211_handle(g));
    station_done(sta_seq, false);
    assert(!signal_nl80211_handle(g));
    expect_sta(wlan, 1, -1, -1, -1);

    observe_link(g, "wlan0", WLAN_INDEX, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    expect_sta(wlan, 1, 0, 0, 0);
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_AP, true);
    assert(signal_nl80211_handle(g));
    expect_sta(wlan, 0, -1, -1, -1);
    observe_link(g, "wlan0", WLAN_INDEX, 0, 0, AF_UNSPEC, RTM_DELLINK);
    expect_sta(wlan, -1, -1, -1, -1);
    graph_destroy(g);
    puts("Wi-Fi STA mode, flags, MLME and observation loss: OK");
}

static void test_two_sta(void)
{
    struct graph *g = graph_create();
    assert(g && graph_prepare(g) == 0);
    assert(config_add_node_json(g, "{\"id\":\"wlan0\",\"type\":\"wifi\","
                               "\"enabled\":true,\"auto\":false}") == 0);
    assert(config_add_node_json(g, "{\"id\":\"wlan1\",\"type\":\"wifi\","
                               "\"enabled\":true,\"auto\":false}") == 0);
    struct node *a = graph_find_node(g, "wlan0");
    struct node *b = graph_find_node(g, "wlan1");
    observe_link(g, "wlan0", WLAN_INDEX, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "wlan1", WLAN_INDEX + 1, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    sta_queries = 0;
    mode_reply(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_STATION, true);
    assert(signal_nl80211_handle(g) && sta_queries == 1 && sta_index == WLAN_INDEX);
    mode_reply_index(NL80211_CMD_SET_INTERFACE, 0, NL80211_IFTYPE_STATION, true,
                     WLAN_INDEX + 1);
    assert(signal_nl80211_handle(g) && sta_queries == 1);
    station_reply(sta_seq, ap1, AUTH | ASSOC | AUTHORIZED | TDLS,
                  AUTH | ASSOC | AUTHORIZED);
    assert(!signal_nl80211_handle(g));
    station_done(sta_seq, false);
    assert(signal_nl80211_handle(g) && sta_queries == 2 && sta_index == WLAN_INDEX + 1);
    expect_sta(a, 1, 1, 1, 1);
    expect_sta(b, 1, -1, -1, -1);
    station_reply(sta_seq, ap2, AUTH | ASSOC | AUTHORIZED | TDLS, AUTH | ASSOC);
    assert(!signal_nl80211_handle(g));
    station_done(sta_seq, false);
    assert(signal_nl80211_handle(g));
    expect_sta(a, 1, 1, 1, 1);
    expect_sta(b, 1, 1, 1, 0);
    graph_destroy(g);
    puts("Concurrent Wi-Fi STA snapshots: OK");
}

/* Legacy wireless events use RTM_NEWLINK but carry only IFNAME and
 * IFLA_WIRELESS. Full link notifications include MTU, and omission of
 * MASTER/IFALIAS there means detach/clear, not "unchanged". */
static bool wifi_link_message(struct graph *g, unsigned int index,
                              unsigned int flags, bool full, bool attached)
{
    struct {
        struct nlmsghdr nh;
        struct ifinfomsg ifi;
        char attrs[256];
    } msg = {
        .nh = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
            .nlmsg_type = RTM_NEWLINK,
        },
        .ifi = { .ifi_index = (int)index, .ifi_flags = flags },
    };
    const uint32_t mtu = 1500, master = 10;
    const uint8_t mac[6] = {2, 0, 0, 0, 0, 5};
    const uint8_t wext[8] = {0};
    struct {
        uint16_t type;
        const void *value;
        size_t size;
    } attrs[] = {
        { IFLA_IFNAME, "wlan0", sizeof("wlan0") },
        { IFLA_WIRELESS, wext, sizeof(wext) },
        { IFLA_MTU, &mtu, sizeof(mtu) },
        { IFLA_ADDRESS, mac, sizeof(mac) },
        { IFLA_MASTER, &master, sizeof(master) },
        { IFLA_IFALIAS, "test alias", sizeof("test alias") },
    };
    size_t count = !full ? 2 : attached ? 6 : 4;
    for (size_t i = 0; i < count; i++) {
        struct rtattr *a = (void *)((char *)&msg + msg.nh.nlmsg_len);
        a->rta_type = attrs[i].type;
        a->rta_len = RTA_LENGTH(attrs[i].size);
        memcpy(RTA_DATA(a), attrs[i].value, attrs[i].size);
        msg.nh.nlmsg_len += RTA_ALIGN(a->rta_len);
    }
    return signal_netlink_apply(g, &msg.nh);
}

static void test_partial_link(void)
{
    struct graph *g = load(false, false);
    struct node *wlan = graph_find_node(g, "wlan0");
    unsigned int flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;

    /* WEXT alone is not evidence of device creation. */
    assert(!wifi_link_message(g, WLAN_INDEX, flags, false, false));
    assert(!wlan->kernel_present && !wlan->link_mtu_known);
    assert(wifi_link_message(g, WLAN_INDEX, flags, true, true));
    assert(wlan->kernel_present && wlan->kernel_master_ifindex == 10);
    assert(wlan->link_mtu_known && wlan->link_mtu == 1500);
    assert(wlan->link_address_known && wlan->link_address[5] == 5);
    assert(wlan->link_alias_known && !strcmp(wlan->link_alias, "test alias"));
    uint32_t revision = wlan->link_attr_revision;
    unsigned int lifecycle = wlan->link_lifecycle;

    /* A delayed wireless notification must not erase the existing
     * snapshot or overwrite a more recent full notification's flags. */
    assert(!wifi_link_message(g, WLAN_INDEX, IFF_UP, false, false));
    assert(!wifi_link_message(g, WLAN_INDEX + 1, 0, false, false));
    assert(wlan->kernel_ifindex == WLAN_INDEX &&
           wlan->kernel_master_ifindex == 10 &&
           wlan->link_lifecycle == lifecycle &&
           wlan->link_attr_revision == revision);
    assert(wlan->link_mtu_known && wlan->link_mtu == 1500 &&
           wlan->link_address_known && wlan->link_address[5] == 5 &&
           wlan->link_alias_known && !strcmp(wlan->link_alias, "test alias"));
    for (const struct signal *s = wlan->signals; s; s = s->next)
        if (!strcmp(s->name, "carrier") || !strcmp(s->name, "running") ||
            !strcmp(s->name, "admin_up"))
            assert(s->observed && s->value);

    /* A complete report still reflects a real detach and alias clear. */
    assert(wifi_link_message(g, WLAN_INDEX, IFF_UP, true, false));
    assert(!wlan->kernel_master_ifindex && wlan->link_alias_known &&
           !wlan->link_alias && wlan->link_mtu_known);
    assert(!wifi_link_message(g, WLAN_INDEX, IFF_UP, true, false));
    observe_link(g, "wlan0", WLAN_INDEX, 0, 0, AF_UNSPEC, RTM_DELLINK);
    assert(!wifi_link_message(g, WLAN_INDEX, flags, false, false));
    assert(!wlan->kernel_present && !wlan->link_mtu_known &&
           !wlan->link_address_known && !wlan->link_alias_known);
    graph_destroy(g);
    puts("Partial wireless RTNL notifications preserve link snapshots: OK");
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    assert(msg->msg_iovlen == 1);
    msg->msg_flags = 0;
    return __wrap_recvfrom(fd, msg->msg_iov->iov_base, msg->msg_iov->iov_len,
                           flags | MSG_TRUNC, msg->msg_name, &msg->msg_namelen);
}

int main(void)
{
    assert(signal_nl80211_fd() == FD && joined && mlme_joined);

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

    test_partial_link();
    test_sta();
    test_two_sta();
    signal_nl80211_close();
    puts("basic Wi-Fi bridge: OK");
    return 0;
}
