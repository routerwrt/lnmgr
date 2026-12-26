/* Native WireGuard/OVPN creation and adoption, including actual VRF
 * RTNL ordering; no kernel modules, secrets or privileges required. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>

#include "config.h"
#include "graph.h"
#include "kernel/kernel_virtual.h"
#include "kernel/kernel_address.h"
#include "kernel/kernel_route.h"
#include "link_observation.h"

/* Stable UAPI values independent of the installed kernel headers. */
#define OVPN_MODE_ATTR 1

struct test_link {
    const char *name, *kind;
    uint32_t index, master, table, mtu;
    uint8_t mode;
    bool up;
};
static struct test_link links[] = {
    {.name = "lmwg0", .kind = "wireguard"},
    {.name = "lmovpn0", .kind = "ovpn"},
    {.name = "lmovpn1", .kind = "ovpn"},
    {.name = "lmvpnvrf", .kind = "vrf"},
};
static unsigned int creates, attaches, ups, addresses, routes, mtu_sets;
static int create_error;
static bool missing_mode, malformed_mode;

unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr);
int __wrap_kernel_route_add(const char *name, const struct ip_route *route);

static struct test_link *byname(const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (!strcmp(links[i].name, name))
            return &links[i];
    assert(!"unexpected interface name");
    return NULL;
}
static struct test_link *byindex(unsigned int index)
{
    assert(index && index <= ARRAY_SIZE(links));
    struct test_link *l = &links[index - 1];
    assert(l->index == index);
    return l;
}
unsigned int __wrap_if_nametoindex(const char *name)
{
    struct test_link *l = byname(name);
    if (!l->index)
        errno = ENODEV;
    return l->index;
}
static struct rtattr *find(struct rtattr *a, int len, unsigned int type)
{
    for (; RTA_OK(a, len); a = RTA_NEXT(a, len))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}
static struct rtattr *nested(struct rtattr *a, unsigned int type)
{
    return a ? find(RTA_DATA(a), RTA_PAYLOAD(a), type) : NULL;
}
static struct rtattr *put(struct nlmsghdr *nh, uint16_t type,
                          const void *value, size_t len)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(a), value, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}
static void end(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_type == RTM_NEWLINK && (nh->nlmsg_flags & NLM_F_ACK));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    struct rtattr *a = IFLA_RTA(ifi);
    int len = IFLA_PAYLOAD(nh);
    if (nh->nlmsg_flags & NLM_F_CREATE) {
        assert(nh->nlmsg_flags & NLM_F_EXCL);
        struct rtattr *name = find(a, len, IFLA_IFNAME);
        assert(name);
        struct test_link *l = byname(RTA_DATA(name));
        assert(!l->index);
        struct rtattr *info = find(a, len, IFLA_LINKINFO);
        assert(info && (info->rta_type & NLA_F_NESTED));
        struct rtattr *kind = nested(info, IFLA_INFO_KIND);
        assert(kind && !strcmp(l->kind, RTA_DATA(kind)));
        struct rtattr *data = nested(info, IFLA_INFO_DATA);
        if (!strcmp(l->kind, "wireguard")) {
            assert(!data); /* no protocol configuration */
        } else {
            assert(data && (data->rta_type & NLA_F_NESTED));
            if (!strcmp(l->kind, "ovpn")) {
                struct rtattr *mode = nested(data, OVPN_MODE_ATTR);
                assert(mode && RTA_PAYLOAD(mode) == 1);
                l->mode = *(uint8_t *)RTA_DATA(mode);
                assert(l->mode <= 1);
            } else {
                struct rtattr *table = nested(data, IFLA_VRF_TABLE);
                assert(table && RTA_PAYLOAD(table) == sizeof(l->table));
                memcpy(&l->table, RTA_DATA(table), sizeof(l->table));
            }
        }
        creates++;
        if (create_error)
            return create_error;
        l->index = 1 + (unsigned int)(l - links);
        l->master = 0;
        l->mtu = 1500;
        l->up = false;
    } else {
        struct test_link *l = byindex(ifi->ifi_index);
        struct rtattr *m = find(a, len, IFLA_MASTER);
        struct rtattr *mtu = find(a, len, IFLA_MTU);
        assert(!ifi->ifi_change);
        if (m) {
            assert(RTA_PAYLOAD(m) == 4 && !l->master);
            memcpy(&l->master, RTA_DATA(m), 4);
            assert(byindex(l->master)->up && byindex(l->master)->table == 9100);
            attaches++;
        } else {
            assert(mtu && RTA_PAYLOAD(mtu) == 4);
            memcpy(&l->mtu, RTA_DATA(mtu), 4);
            mtu_sets++;
        }
    }
    return 0;
}
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    struct test_link *l = byindex(index);
    assert(size >= 256);
    memset(buf, 0, size);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    if (l->master)
        put(nh, IFLA_MASTER, &l->master, sizeof(l->master));
    put(nh, IFLA_MTU, &l->mtu, sizeof(l->mtu));
    struct rtattr *info = put(nh, IFLA_LINKINFO, NULL, 0);
    /* The mode must be checked even when it is returned before INFO_KIND. */
    if (!strcmp(l->kind, "ovpn") && !missing_mode) {
        struct rtattr *data = put(nh, IFLA_INFO_DATA, NULL, 0);
        uint32_t wrong_size = l->mode;
        put(nh, OVPN_MODE_ATTR, malformed_mode ? (void *)&wrong_size : (void *)&l->mode,
            malformed_mode ? sizeof(wrong_size) : sizeof(l->mode));
        end(nh, data);
    } else if (!strcmp(l->kind, "vrf")) {
        struct rtattr *data = put(nh, IFLA_INFO_DATA, NULL, 0);
        put(nh, IFLA_VRF_TABLE, &l->table, sizeof(l->table));
        end(nh, data);
    }
    put(nh, IFLA_INFO_KIND, l->kind, strlen(l->kind) + 1);
    end(nh, info);
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    struct test_link *l = byname(name);
    assert(l->index && up);
    if (l == &links[0] || l == &links[2])
        assert(l->master && byindex(l->master)->up);
    l->up = true;
    ups++;
    return 0;
}
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr)
{
    struct test_link *l = byname(name);
    assert(l->up && (addr->family == AF_INET || addr->family == AF_INET6));
    if (l == &links[0] || l == &links[2])
        assert(l->master && byindex(l->master)->table == 9100);
    addresses++;
    return 0;
}
int __wrap_kernel_route_add(const char *name, const struct ip_route *route)
{
    struct test_link *l = byname(name);
    assert(l->up && l->master && route->table == 9100 && addresses >= 2);
    assert(route->dst.family == AF_INET || route->dst.family == AF_INET6);
    routes++;
    return 0;
}
static struct graph *load(const char *nodes)
{
    char path[] = "/tmp/lnmgr-vpn-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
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

#define VRF "{\"id\":\"lmvpnvrf\",\"type\":\"vrf\",\"auto\":true,\"enabled\":true,\"vrf\":{\"table\":9100}}"
#define WG "{\"id\":\"lmwg0\",\"type\":\"wireguard\",\"auto\":true,\"enabled\":true," \
    "\"master\":\"lmvpnvrf\",\"mtu\":1420,\"addresses\":[\"10.214.0.1/24\",\"fd00:214::1/64\"]," \
    "\"routes\":[{\"dst\":\"192.0.2.0/24\",\"table\":9100},{\"dst\":\"2001:db8:214::/64\",\"table\":9100}]}"
#define P2P "{\"id\":\"lmovpn0\",\"type\":\"ovpn\",\"auto\":true,\"enabled\":true," \
    "\"mtu\":1400,\"addresses\":[\"10.215.0.1/30\",\"fd00:215::1/64\"]}"
#define MP "{\"id\":\"lmovpn1\",\"type\":\"ovpn\",\"auto\":true,\"enabled\":true," \
    "\"ovpn\":{\"mode\":\"mp\"},\"master\":\"lmvpnvrf\",\"mtu\":1400," \
    "\"addresses\":[\"10.216.0.1/24\",\"fd00:216::1/64\"]," \
    "\"routes\":[{\"dst\":\"198.51.100.0/24\",\"table\":9100},{\"dst\":\"2001:db8:216::/64\",\"table\":9100}]}"
#define BR "{\"id\":\"br\",\"type\":\"bridge\",\"enabled\":true,\"auto\":true}"
#define BOND "{\"id\":\"bond\",\"type\":\"bond\",\"enabled\":true,\"auto\":true}"

int main(void)
{
    struct graph *g = load(WG "," P2P "," MP "," VRF);
    assert(g && !creates && !ups);
    graph_evaluate(g);
    assert(creates == 4 && ups == 4 && attaches == 2 && mtu_sets == 3);
    assert(addresses == 6 && routes == 4);
    assert(links[1].mode == 0 && links[2].mode == 1);
    assert(links[0].mtu == 1420 && links[1].mtu == 1400 && links[2].mtu == 1400);
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        assert(graph_find_node(g, links[i].name)->activated);
    graph_evaluate(g);
    assert(creates == 4 && ups == 4 && addresses == 6 && routes == 4);
    FILE *f = tmpfile();
    assert(f && !graph_save_json(g, fileno(f)));
    rewind(f);
    char saved[4096];
    assert(fgets(saved, sizeof(saved), f));
    assert(strstr(saved, "\"ovpn\": { \"mode\": \"mp\" }"));
    assert(!strstr(saved, "\"mode\": \"p2p\"")); /* omitted default remains omitted */
    fclose(f);
    graph_destroy(g);

    /* Restart adopts devices, does not recreate or reattach them. */
    g = load(WG "," P2P "," MP "," VRF);
    assert(g);
    graph_evaluate(g);
    assert(creates == 4 && attaches == 2 && mtu_sets == 3 && ups == 8);
    graph_destroy(g);
    assert(!kernel_wireguard_create("lmwg0"));
    assert(!kernel_ovpn_create("lmovpn0", LNMGR_OVPN_P2P));
    assert(!kernel_ovpn_create("lmovpn1", LNMGR_OVPN_MP));
    assert(kernel_ovpn_create("lmovpn0", LNMGR_OVPN_MP) == -EINVAL);
    assert(kernel_ovpn_create("lmwg0", LNMGR_OVPN_P2P) == -EINVAL);
    assert(kernel_wireguard_create("lmovpn0") == -EINVAL);
    assert(kernel_ovpn_create("lmovpn0", (enum lnmgr_ovpn_mode)2) == -EINVAL);
    missing_mode = true;
    assert(kernel_ovpn_create("lmovpn0", LNMGR_OVPN_P2P) == -EINVAL);
    missing_mode = false;
    malformed_mode = true;
    assert(kernel_ovpn_create("lmovpn0", LNMGR_OVPN_P2P) == -EINVAL);
    malformed_mode = false;

    /* Passive mode does not enforce configured modes or touch the kernel. */
    g = load("{\"id\":\"lmovpn0\",\"type\":\"ovpn\",\"enabled\":true,\"auto\":false,\"ovpn\":{\"mode\":\"mp\"}},"
             "{\"id\":\"lmwg0\",\"type\":\"wireguard\",\"enabled\":true,\"auto\":false}");
    assert(g);
    assert(observe_link(g, "lmovpn0", 2, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK));
    assert(observe_link(g, "lmwg0", 1, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP, AF_UNSPEC, RTM_NEWLINK));
    graph_evaluate(g);
    assert(!graph_find_node(g, "lmovpn0")->activated &&
           graph_find_node(g, "lmwg0")->state == NODE_ACTIVE);
    assert(creates == 4 && ups == 8);
    graph_destroy(g);

    /* Explicit p2p saved, driver failure sticky; no recreation on delete. */
    links[1].index = 0;
    g = load("{\"id\":\"lmovpn0\",\"type\":\"ovpn\",\"enabled\":true,\"auto\":true,\"ovpn\":{\"mode\":\"p2p\"}}");
    assert(g);
    create_error = -EOPNOTSUPP;
    graph_evaluate(g);
    struct node *n = graph_find_node(g, "lmovpn0");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP);
    assert(!strcmp(n->action_operation, "ovpn_create"));
    graph_evaluate(g);
    assert(creates == 5 && ups == 8);
    graph_destroy(g);
    create_error = 0;
    g = load("{\"id\":\"lmovpn0\",\"type\":\"ovpn\",\"enabled\":true,\"auto\":true,\"ovpn\":{\"mode\":\"p2p\"}}");
    assert(g);
    graph_evaluate(g);
    n = graph_find_node(g, "lmovpn0");
    assert(n->activated && links[1].mode == 0);
    assert(creates == 6 && ups == 9);
    f = tmpfile();
    assert(f && !graph_save_json(g, fileno(f)));
    rewind(f);
    assert(fgets(saved, sizeof(saved), f) && strstr(saved, "\"mode\": \"p2p\""));
    fclose(f);
    node_on_absent(n);
    links[1].index = 0;
    graph_evaluate(g);
    assert(creates == 6 && !n->activated);
    graph_destroy(g);

    assert(!load("{\"id\":\"x\",\"type\":\"wireguard\",\"ovpn\":{\"mode\":\"mp\"}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"ovpn\",\"ovpn\":{\"mode\":0}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"ovpn\",\"ovpn\":{\"mode\":\"invalid\"}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"ovpn\",\"ovpn\":{\"mode\":\"mp\",\"key\":\"test\"}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"ovpn\",\"ovpn\":{\"mode\":\"p2p\",\"mode\":\"mp\"}}"));
    assert(!load("{\"id\":\"0123456789abcdef\",\"type\":\"wireguard\"}"));
    assert(!load("{\"id\":\"x\",\"type\":\"wireguard\",\"address\":\"02:00:00:00:00:10\"}"));
    assert(!load("{\"id\":\"x\",\"type\":\"ovpn\",\"address\":\"02:00:00:00:00:10\"}"));
    assert(!load(BR ",{\"id\":\"x\",\"type\":\"ovpn\",\"master\":\"br\"}"));
    assert(!load(BOND ",{\"id\":\"x\",\"type\":\"wireguard\",\"master\":\"bond\"}"));
    assert(!load(VRF ",{\"id\":\"x\",\"type\":\"ovpn\",\"master\":\"lmvpnvrf\",\"routes\":[{\"dst\":\"192.0.2.0/24\"}]}"));
    puts("basic WireGuard/OVPN: OK");
    return 0;
}
