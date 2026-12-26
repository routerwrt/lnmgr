/* Exercise config, activation, real RTM_NEWADDR encoding and ACK results.
 * No privileges or real network changes required.
 */
#include <assert.h>
#include <errno.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "graph.h"
#include "features/features_address.h"
#include "kernel/kernel_address.h"
#include "link_observation.h"
#include "socket.h"

static unsigned int bridge_index, vlan_index;
static unsigned int calls[16], up[16];
static unsigned int fail_index, fail_call;
static int address_error;
static struct ip_address existing;
static const char *existing_name;
static bool existing_query_failed;
static struct ifaddrs ifa;
static struct sockaddr_storage local, mask;

unsigned int __wrap_if_nametoindex(const char *id);
int __wrap_kernel_link_set_updown(const char *id, bool enabled);
int __wrap_kernel_bridge_create(const char *id, bool filtering);
int __wrap_kernel_vlan_create(const char *id, const char *parent, uint16_t vid);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_getifaddrs(struct ifaddrs **list);
void __wrap_freeifaddrs(struct ifaddrs *list);

unsigned int __wrap_if_nametoindex(const char *id)
{
    if (!strcmp(id, "lo")) return 1;
    if (!strcmp(id, "wan")) return 2;
    if (!strcmp(id, "br-lan")) return bridge_index;
    if (!strcmp(id, "br-lan.100")) return vlan_index;
    if (!strcmp(id, "ppp0")) return 9;
    if (!strcmp(id, "fail")) return 10;
    if (!strcmp(id, "lan2")) return 11;
    errno = ENODEV;
    return 0;
}

int __wrap_kernel_link_set_updown(const char *id, bool enabled)
{
    unsigned int index = __wrap_if_nametoindex(id);
    assert(index && enabled && index < ARRAY_SIZE(up));
    up[index]++;
    return 0;
}

int __wrap_kernel_bridge_create(const char *id, bool filtering)
{
    assert(!strcmp(id, "br-lan") && !filtering);
    bridge_index = 7;
    return 0;
}

int __wrap_kernel_vlan_create(const char *id, const char *parent, uint16_t vid)
{
    assert(!strcmp(id, "br-lan.100") && !strcmp(parent, "br-lan"));
    assert(bridge_index == 7 && up[7] && calls[7] == 3 && vid == 100);
    vlan_index = 8;
    return 0;
}

static struct ip_address address(const char *text, int family, unsigned int prefix)
{
    struct ip_address a = { .family = family, .prefixlen = prefix };
    assert(inet_pton(family, text, a.bytes) == 1);
    return a;
}

static struct ip_address expected_address(unsigned int index, unsigned int call)
{
    switch (index) {
    case 1:
        return call == 1 ? address("127.0.0.1", AF_INET, 8) :
                           address("::1", AF_INET6, 128);
    case 2:
        return address("192.0.2.2", AF_INET, 24);
    case 7:
        if (call % 3 == 1) return address("192.168.1.1", AF_INET, 24);
        if (call % 3 == 2) return address("192.168.2.1", AF_INET, 24);
        return address("fd00:100::1", AF_INET6, 64);
    case 8:
        return address("198.51.100.1", AF_INET, 25);
    case 9:
        return address("2001:db8::1", AF_INET6, 128);
    case 10:
        return call == 1 ? address("192.0.2.3", AF_INET, 24) :
                           address("2001:db8::2", AF_INET6, 64);
    default:
        assert(!"unexpected address assignment");
        return address("::", AF_INET6, 0);
    }
}

int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_type == RTM_NEWADDR);
    assert(nh->nlmsg_flags == (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL));
    struct ifaddrmsg *msg = NLMSG_DATA(nh);
    unsigned int index = msg->ifa_index;
    assert(index < ARRAY_SIZE(calls));
    assert(index == 9 || up[index]);
    struct ip_address expected = expected_address(index, ++calls[index]);
    assert(msg->ifa_family == expected.family &&
           msg->ifa_prefixlen == expected.prefixlen);
    assert(msg->ifa_scope == (index == 1 ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE));

    int len = IFA_PAYLOAD(nh);
    bool have_address = false, have_local = false;
    for (struct rtattr *a = IFA_RTA(msg); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        size_t bytes = expected.family == AF_INET ? 4 : 16;
        assert(RTA_PAYLOAD(a) == bytes && !memcmp(RTA_DATA(a), expected.bytes, bytes));
        if (a->rta_type == IFA_ADDRESS) {
            assert(!have_address);
            have_address = true;
        } else {
            assert(a->rta_type == IFA_LOCAL && !have_local);
            have_local = true;
        }
    }
    assert(!len && have_address && have_local == (expected.family == AF_INET));
    if (index == fail_index && calls[index] == fail_call)
        return address_error;
    return 0;
}

int __wrap_getifaddrs(struct ifaddrs **list)
{
    if (existing_query_failed) {
        errno = EIO;
        return -1;
    }
    memset(&ifa, 0, sizeof(ifa));
    memset(&local, 0, sizeof(local));
    memset(&mask, 0, sizeof(mask));
    ifa.ifa_name = (char *)existing_name;
    ifa.ifa_addr = (struct sockaddr *)&local;
    ifa.ifa_netmask = (struct sockaddr *)&mask;
    local.ss_family = mask.ss_family = existing.family;
    void *l, *m;
    unsigned int bytes;
    if (existing.family == AF_INET) {
        l = &((struct sockaddr_in *)&local)->sin_addr;
        m = &((struct sockaddr_in *)&mask)->sin_addr;
        bytes = 4;
    } else {
        l = &((struct sockaddr_in6 *)&local)->sin6_addr;
        m = &((struct sockaddr_in6 *)&mask)->sin6_addr;
        bytes = 16;
    }
    memcpy(l, existing.bytes, bytes);
    for (unsigned int i = 0; i < existing.prefixlen; i++)
        ((uint8_t *)m)[i / 8] |= 0x80 >> (i % 8);
    *list = &ifa;
    return 0;
}

void __wrap_freeifaddrs(struct ifaddrs *list)
{
    assert(list == &ifa);
}

static struct graph *load(const char *nodes, bool valid)
{
    char path[] = "/tmp/lnmgr-addresses-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
    struct graph *g = graph_create();
    assert(g);
    int ret = config_load_file(g, path);
    unlink(path);
    if (ret == 0)
        ret = graph_prepare(g);
    if (!valid) {
        assert(ret != 0);
        graph_destroy(g);
        return NULL;
    }
    assert(ret == 0);
    graph_init_presence(g);
    return g;
}

static void test_invalid(void)
{
    const char *bad[] = {
        "\"192.0.2.1/24\"", "[\"192.0.2.256/24\"]",
        "[\"192.0.2.1\"]", "[\"192.0.2.1/33\"]", "[\"::1/129\"]",
        "[\"::1/-1\"]", "[\"::1/+1\"]", "[\"::1/\"]", "[\"::1/128x\"]",
        "[\"::1/128/64\"]", "[\"fe80::1%lo/64\"]",
        "[\"192.0.2.1/24\",true]", "[{}]",
        "[\"2001:db8::1/64\",\"2001:0db8:0:0::1/64\"]",
    };
    for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
        char node[512];
        snprintf(node, sizeof(node),
                 "{\"id\":\"wan\",\"type\":\"ethernet\",\"addresses\":%s}", bad[i]);
        load(node, false);
    }
    load("{\"id\":\"wan\",\"type\":\"ethernet\",\"addresses\":[],\"addresses\":[]}", false);
    load("{\"id\":\"svc\",\"type\":\"dhcp-client\",\"addresses\":[\"192.0.2.1/24\"]}", false);
    struct graph *g = load("{\"id\":\"wan\",\"type\":\"ethernet\",\"addresses\":[\"192.0.2.1/0\",\"::1/128\"]}", true);
    graph_destroy(g);
}

static void test_existing(void)
{
    for (unsigned int i = 0; i < 2; i++) {
        fail_index = i ? 9 : 2;
        address_error = -EEXIST;
        existing_name = i ? "ppp0" : "wan";
        existing = expected_address(fail_index, 1);
        struct ip_address requested = existing;
        up[fail_index] = 1;
        fail_call = calls[fail_index] + 1;
        assert(kernel_address_add(existing_name, &requested) == 0);
        existing.prefixlen--;
        fail_call++;
        assert(kernel_address_add(existing_name, &requested) == -EEXIST);
        existing.prefixlen++;
        existing_query_failed = true;
        fail_call++;
        assert(kernel_address_add(existing_name, &requested) == -EEXIST);
        existing_query_failed = false;
    }
    fail_index = fail_call = 0;
    memset(calls, 0, sizeof(calls));
    memset(up, 0, sizeof(up));
}

static void test_graph(void)
{
    struct graph *g = load(
        "{\"id\":\"lo\",\"type\":\"loopback\",\"enabled\":true,\"auto\":true,"
        "\"addresses\":[\"127.0.0.1/8\",\"::1/128\"]},"
        "{\"id\":\"wan\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":true,"
        "\"addresses\":[\"192.0.2.2/24\"]},"
        "{\"id\":\"br-lan\",\"type\":\"bridge\",\"enabled\":true,\"auto\":true,"
        "\"addresses\":[\"192.168.1.1/24\",\"192.168.2.1/24\",\"fd00:100::1/64\"]},"
        "{\"id\":\"br-lan.100\",\"type\":\"vlan\",\"enabled\":true,\"auto\":true,"
        "\"parent\":\"br-lan\",\"vid\":100,\"addresses\":[\"198.51.100.1/25\"]},"
        "{\"id\":\"ppp0\",\"type\":\"ppp\",\"enabled\":true,\"auto\":true,"
        "\"addresses\":[\"2001:0db8::1/128\"]},"
        "{\"id\":\"lan2\",\"type\":\"ethernet\",\"enabled\":true,"
        "\"addresses\":[\"192.0.2.4/24\"]},"
        "{\"id\":\"fail\",\"type\":\"ethernet\",\"enabled\":true,\"auto\":true,"
        "\"addresses\":[\"192.0.2.3/24\",\"2001:db8::2/64\",\"192.0.2.5/24\"]}", true);

    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "lo", 1, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "lan2", 11, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP, AF_UNSPEC, RTM_NEWLINK);
    observe_link(g, "fail", 10, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    fail_index = 10;
    fail_call = 2;
    address_error = -ENOSPC;
    graph_evaluate(g);
    assert(calls[1] == 2 && calls[2] == 1 && calls[7] == 3 && calls[8] == 1);
    assert(calls[9] == 0 && calls[10] == 2 && calls[11] == 0);
    assert(graph_find_node(g, "br-lan")->activated);
    assert(graph_find_node(g, "wan")->activated);
    assert(graph_find_node(g, "wan")->state == NODE_WAITING);
    assert(!graph_find_node(g, "lan2")->activated);
    assert(graph_find_node(g, "lan2")->state == NODE_ACTIVE);
    struct node *failed = graph_find_node(g, "fail");
    assert(failed->state == NODE_FAILED && !failed->activated &&
           failed->action_errno == ENOSPC && !strcmp(failed->action_operation, "address_add"));
    char text[IP_ADDRESS_TEXT_SIZE];
    assert(ip_address_format(failed->action_address, text, sizeof(text)) == 0 &&
           !strcmp(text, "2001:db8::2/64"));

    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    const char cmd[] = "STATUS fail\n";
    assert(write(pair[0], cmd, sizeof(cmd) - 1) == (ssize_t)(sizeof(cmd) - 1));
    shutdown(pair[0], SHUT_WR);
    assert(socket_handle_client(pair[1], g) == SOCKET_CLOSE);
    close(pair[1]);
    char status[1024] = {0};
    assert(read(pair[0], status, sizeof(status) - 1) > 0 &&
           strstr(status, "\"operation\": \"address_add\"") &&
           strstr(status, "\"address\": \"2001:db8::2/64\""));
    close(pair[0]);

    /* Observe an external link appearing: address assignment, no carrier needed. */
    observe_link(g, "ppp0", 9, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(calls[9] == 1 && !up[9] && graph_find_node(g, "ppp0")->activated);

    observe_link(g, "wan", 2, 0, IFF_UP | IFF_RUNNING | IFF_LOWER_UP, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(calls[2] == 1 && calls[10] == 2);
    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(calls[2] == 1);
    observe_link(g, "wan", 2, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(calls[2] == 2);

    observe_link(g, "ppp0", 9, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(calls[9] == 1);
    observe_link(g, "ppp0", 9, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(calls[9] == 2 && !up[9]);

    /* A deleted virtual device is not automatically recreated. Reappearance
     * re-arms its address intent. */
    observe_link(g, "br-lan", 7, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    observe_link(g, "br-lan", 7, 0, 0, AF_UNSPEC, RTM_DELLINK);
    graph_evaluate(g);
    assert(calls[7] == 3);
    observe_link(g, "br-lan", 7, 0, 0, AF_UNSPEC, RTM_NEWLINK);
    graph_evaluate(g);
    assert(calls[7] == 6);

    char path[] = "/tmp/lnmgr-saved-addresses-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && graph_save_json(g, fd) == 0);
    close(fd);
    struct graph *saved = graph_create();
    assert(saved && config_load_file(saved, path) == 0 && graph_prepare(saved) == 0);
    unlink(path);
    for (struct node *n = g->nodes; n; n = n->next) {
        struct feat_addresses *original = (void *)node_feature_find(n, FEAT_ADDRESSES);
        struct feat_addresses *restored = (void *)node_feature_find(graph_find_node(saved, n->id), FEAT_ADDRESSES);
        assert(original && restored && original->count == restored->count &&
               !memcmp(original->addresses, restored->addresses,
                       original->count * sizeof(original->addresses[0])));
    }
    graph_destroy(saved);
    graph_destroy(g);
}

int main(void)
{
    test_invalid();
    test_existing();
    test_graph();
    puts("basic static addresses: OK");
    return 0;
}
