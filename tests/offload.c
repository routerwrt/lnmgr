/* Exercise actual ioctl payloads and activation without privileges. */
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/ethtool.h>
#include <linux/ethtool_netlink.h>
#include <linux/genetlink.h>
#include <linux/sockios.h>

#include "config.h"
#include "graph.h"
#include "kernel/kernel_ethtool.h"
#include "kernel/kernel_address.h"
#include "link_observation.h"
#include "signal/signal_ethtool.h"

#define COUNT 66
#define BLOCKS ((COUNT + 31) / 32)
#define TEST_FD 12345
/* Non-native, sparse bit indices exercise name discovery, not guessed
 * kernel bit positions. Some groups deliberately span word boundaries. */
static const char *const names[COUNT] = {
    [0] = "rx-gro", [2] = "tx-generic-segmentation",
    [3] = "tx-tcp-segmentation", [33] = "tx-tcp6-segmentation",
    [34] = "tx-tcp-ecn-segmentation", [36] = "rx-lro",
    [5] = "rx-checksum", [6] = "tx-checksum-ipv4",
    [45] = "tx-checksum-ip-generic", [46] = "tx-checksum-sctp",
    [47] = "rx-vlan-hw-parse", [48] = "tx-vlan-hw-insert",
    [31] = "tx-scatter-gather", [65] = "tx-scatter-gather-fraglist",
    [10] = "rx-gro-hw", [16] = "tx-udp-segmentation",
    [17] = "tx-vlan-stag-hw-insert", [18] = "rx-vlan-stag-hw-parse",
    [19] = "tx-tcp-mangleid-segmentation",
};
static struct ethtool_get_features_block actual[BLOCKS];
static struct ethtool_set_features_block last[BLOCKS];
static unsigned int opens, closes, reads, writes, ups, address_adds;
static bool up, refuse, bad_count, missing_name, fail_write, fail_read;

int __wrap_socket(int domain, int type, int protocol);
int __wrap_close(int fd);
int __real_close(int fd);
int __wrap_ioctl(int fd, unsigned long op, ...);
int __wrap_kernel_link_set_updown(const char *name, bool value);
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr);

static uint32_t bit(unsigned int i)
{
    return UINT32_C(1) << (i % 32);
}

static void reset(void)
{
    memset(actual, 0, sizeof(actual));
    memset(last, 0, sizeof(last));
    for (unsigned int i = 0; i < COUNT; i++) {
        if (!names[i])
            continue;
        actual[i / 32].available |= bit(i);
        actual[i / 32].active |= bit(i);
        actual[i / 32].requested |= bit(i);
    }
    /* LRO fixed off, one TX checksum member fixed off. */
    actual[36 / 32].available &= ~bit(36);
    actual[36 / 32].never_changed |= bit(36);
    actual[36 / 32].active &= ~bit(36);
    actual[36 / 32].requested &= ~bit(36);
    actual[46 / 32].available &= ~bit(46);
    actual[46 / 32].active &= ~bit(46);
    actual[46 / 32].requested &= ~bit(46);
    opens = closes = reads = writes = ups = address_adds = 0;
    up = refuse = bad_count = missing_name = fail_write = fail_read = false;
}
int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_INET && type == (SOCK_DGRAM | SOCK_CLOEXEC) && !protocol);
    opens++;
    return TEST_FD;
}
int __wrap_close(int fd)
{
    if (fd != TEST_FD)
        return __real_close(fd);
    closes++;
    return 0;
}
int __wrap_ioctl(int fd, unsigned long op, ...)
{
    assert(fd == TEST_FD && op == SIOCETHTOOL);
    va_list ap;
    va_start(ap, op);
    struct ifreq *ifr = va_arg(ap, struct ifreq *);
    va_end(ap);
    assert(!strcmp(ifr->ifr_name, "test0"));
    void *data = ifr->ifr_data;
    switch (*(uint32_t *)data) {
    case ETHTOOL_GSSET_INFO: {
        struct ethtool_sset_info *i = data;
        assert(i->sset_mask == (UINT64_C(1) << ETH_SS_FEATURES));
        i->data[0] = bad_count ? UINT32_MAX : COUNT;
        return 0;
    }
    case ETHTOOL_GSTRINGS: {
        struct ethtool_gstrings *s = data;
        assert(s->string_set == ETH_SS_FEATURES && s->len == COUNT);
        memset(s->data, 0, COUNT * ETH_GSTRING_LEN);
        for (unsigned int i = 0; i < COUNT; i++)
            if (names[i] && !(missing_name && i == 0))
                memcpy(s->data + i * ETH_GSTRING_LEN, names[i], strlen(names[i]));
        return 0;
    }
    case ETHTOOL_GFEATURES: {
        struct ethtool_gfeatures *s = data;
        assert(s->size == BLOCKS);
        reads++;
        if (fail_read) {
            errno = ENODEV;
            return -1;
        }
        memcpy(s->features, actual, sizeof(actual));
        return 0;
    }
    case ETHTOOL_SFEATURES: {
        struct ethtool_sfeatures *s = data;
        assert(s->size == BLOCKS);
        writes++;
        memcpy(last, s->features, sizeof(last));
        if (fail_write) {
            errno = EPERM;
            return -1;
        }
        for (unsigned int i = 0; i < BLOCKS; i++) {
            uint32_t valid = s->features[i].valid;
            uint32_t wanted = s->features[i].requested;
            assert(!(valid & ~actual[i].available));
            assert(!(valid & actual[i].never_changed));
            assert(!(wanted & ~valid));
            actual[i].requested = (actual[i].requested & ~valid) | wanted;
            if (!refuse)
                actual[i].active = (actual[i].active & ~valid) | wanted;
        }
        return refuse ? ETHTOOL_F_WISH : 0;
    }
    }
    assert(!"unexpected ethtool request");
    return -1;
}
int __wrap_kernel_link_set_updown(const char *name, bool value)
{
    assert(!strcmp(name, "test0") && value);
    up = true;
    ups++;
    return 0;
}
int __wrap_kernel_address_add(const char *name, const struct ip_address *addr)
{
    assert(!strcmp(name, "test0") && up && reads);
    assert(addr->family == AF_INET);
    address_adds++;
    return 0;
}
static struct graph *load(const char *node)
{
    struct graph *g = graph_create();
    assert(g && !graph_prepare(g));
    if (config_add_node_json(g, node)) {
        graph_destroy(g);
        return NULL;
    }
    return g;
}
#define PREFIX "{\"id\":\"test0\",\"type\":\"ethernet\",\"enabled\":true,"
#define INTENT PREFIX "\"auto\":true,\"addresses\":[\"192.0.2.1/24\"],\"offload\":{\"gro\":false,\"gso\":false,\"lro\":false}}"

static void appear(struct graph *g)
{
    assert(observe_link(g, "test0", 10, 0, 0, AF_UNSPEC, RTM_NEWLINK));
    graph_evaluate(g);
}
static void expect_saved(struct graph *g, const char *part)
{
    FILE *f = tmpfile();
    assert(f && !graph_save_json(g, fileno(f)));
    rewind(f);
    char buf[4096];
    assert(fgets(buf, sizeof(buf), f) && strstr(buf, part));
    fclose(f);
}
static int feature_event(struct graph *g, uint32_t index, uint8_t cmd)
{
    struct {
        struct nlmsghdr nh;
        struct genlmsghdr genl;
        struct nlattr header, dev;
        uint32_t index;
    } msg = {
        .nh = { .nlmsg_len = sizeof(msg), .nlmsg_type = 42 },
        .genl = { .cmd = cmd },
        .header = { .nla_type = ETHTOOL_A_FEATURES_HEADER | NLA_F_NESTED,
                    .nla_len = 2 * NLA_HDRLEN + sizeof(index) },
        .dev = { .nla_type = ETHTOOL_A_HEADER_DEV_INDEX,
                 .nla_len = NLA_HDRLEN + sizeof(index) },
        .index = index,
    };
    return signal_ethtool_apply(g, &msg.nh, 42);
}

static void test_observation(void)
{
    reset();
    struct graph *g = load(PREFIX "\"auto\":false,\"offload\":{\"gro\":false}}");
    assert(g);
    struct node *n = graph_find_node(g, "test0");
    struct offload_attrs obs;
    assert(!kernel_ethtool_get("test0", &obs));
    assert(obs.fields == OFF_MASK && obs.enabled == (OFF_MASK & ~OFF_BIT(OFF_LRO)));
    assert(reads == 1 && !writes && opens == closes);
    missing_name = true;
    assert(!kernel_ethtool_get("test0", &obs));
    assert(!(obs.fields & OFF_BIT(OFF_GRO)));
    missing_name = false;
    fail_read = true;
    assert(kernel_ethtool_get("test0", &obs) == -ENODEV);
    assert(!obs.fields && !obs.enabled && !writes);
    fail_read = false;

    appear(g);
    assert(n->offload_refresh_pending && signal_ethtool_refresh(g));
    assert(n->offload_known == OFF_MASK && n->offload_enabled & OFF_BIT(OFF_GRO));
    unsigned int previous = reads;
    observe_link(g, "test0", 10, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    assert(!n->offload_refresh_pending && !signal_ethtool_refresh(g) && reads == previous);
    assert(!feature_event(g, 11, ETHTOOL_MSG_FEATURES_NTF));
    assert(!feature_event(g, 10, ETHTOOL_MSG_LINKINFO_NTF));
    assert(!signal_ethtool_refresh(g) && reads == previous);
    actual[0].active &= ~bit(0);
    assert(!feature_event(g, 10, ETHTOOL_MSG_FEATURES_NTF));
    assert(!feature_event(g, 10, ETHTOOL_MSG_FEATURES_NTF));
    assert(signal_ethtool_refresh(g) && reads == previous + 1);
    assert(!(n->offload_enabled & OFF_BIT(OFF_GRO)));
    previous = reads;
    assert(!feature_event(g, 10, ETHTOOL_MSG_FEATURES_NTF));
    assert(!signal_ethtool_refresh(g) && reads == previous + 1);
    /* Unrelated changes do not revise the nine-group observation. */
    actual[0].active &= ~bit(10);
    assert(!feature_event(g, 10, ETHTOOL_MSG_FEATURES_NTF));
    assert(!signal_ethtool_refresh(g));
    signal_ethtool_resync(g);
    fail_read = true;
    assert(signal_ethtool_refresh(g) && !n->offload_known);
    fail_read = false;
    signal_ethtool_resync(g);
    assert(signal_ethtool_refresh(g) && n->offload_known == OFF_MASK);
    signal_netlink_invalidate(g);
    observe_link(g, "test0", 10, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    assert(n->offload_refresh_pending);
    signal_ethtool_refresh(g);
    assert(observe_link(g, "test0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    assert(!n->offload_known && !n->offload_refresh_pending);
    appear(g);
    assert(signal_ethtool_refresh(g) && n->offload_known == OFF_MASK);
    assert(signal_ethtool_clear(g) && !n->offload_known);
    expect_saved(g, "\"offload\": { \"gro\": false }");
    assert(!writes && !ups && opens == closes);
    graph_destroy(g);
}

int main(void)
{
    reset();
    struct offload_attrs a = {.fields = OFF_MASK, .enabled = 0};
    assert(!kernel_ethtool_set("test0", &a));
    assert(opens == 1 && closes == 1 && reads == 2 && writes == 1);
    /* All nine groups mapped; fixed-off bits never written and unrelated
     * UDP segmentation, S-tag VLAN, and hardware GRO remain untouched. */
    assert(last[0].valid == (bit(0)|bit(2)|bit(3)|bit(5)|bit(6)|bit(19)|bit(31)));
    assert(last[1].valid == (bit(33)|bit(34)|bit(45)|bit(47)|bit(48)));
    assert(last[2].valid == bit(65));
    assert(actual[0].active == (bit(10)|bit(16)|bit(17)|bit(18)));
    assert(!actual[1].active && !actual[2].active);
    assert(!kernel_ethtool_set("test0", &a));
    assert(opens == 2 && closes == 2 && reads == 3 && writes == 1);
    a.fields = OFF_MASK & ~OFF_BIT(OFF_LRO);
    a.enabled = a.fields;
    assert(!kernel_ethtool_set("test0", &a));
    assert(writes == 2 && actual[1].active & bit(45) && actual[2].active & bit(65));
    assert(!(actual[1].active & bit(46))); /* fixed off checksum variant */
    a.fields = a.enabled = OFF_BIT(OFF_LRO);
    assert(kernel_ethtool_set("test0", &a) == -EOPNOTSUPP && writes == 2);

    /* Fixed-on state cannot be disabled, but already on is a no-op. */
    actual[0].available &= ~bit(0);
    actual[0].never_changed |= bit(0);
    a.fields = OFF_BIT(OFF_GRO);
    a.enabled = a.fields;
    assert(!kernel_ethtool_set("test0", &a) && writes == 2);
    a.enabled = 0;
    assert(kernel_ethtool_set("test0", &a) == -EOPNOTSUPP && writes == 2);
    assert(opens == closes);
    reset();
    missing_name = true;
    assert(kernel_ethtool_set("test0", &a) == -EOPNOTSUPP && !writes);
    missing_name = false;
    bad_count = true;
    assert(kernel_ethtool_set("test0", &a) == -EOVERFLOW && !writes);
    bad_count = false;
    fail_read = true;
    assert(kernel_ethtool_set("test0", &a) == -ENODEV && !writes);
    fail_read = false;
    fail_write = true;
    assert(kernel_ethtool_set("test0", &a) == -EPERM && writes == 1);
    fail_write = false;
    refuse = true;
    assert(kernel_ethtool_set("test0", &a) == -EOPNOTSUPP && writes == 2);
    assert(opens == closes);
    a.fields = 0;
    unsigned int previous = opens;
    assert(!kernel_ethtool_set("test0", &a) && opens == previous);

    reset();
    struct graph *g = load(INTENT);
    assert(g && !opens);
    graph_evaluate(g);
    assert(!opens && !ups);
    appear(g);
    struct node *n = graph_find_node(g, "test0");
    assert(n->activated && ups == 1 && opens == 1 && writes == 1 && address_adds == 1);
    assert(!(actual[0].active & (bit(0)|bit(2))));
    /* Manual changes never trigger a write, SAVE is intent. */
    actual[0].active |= bit(0);
    graph_evaluate(g);
    assert(writes == 1 && opens == 1);
    expect_saved(g, "\"offload\": { \"gro\": false, \"gso\": false, \"lro\": false }");
    graph_destroy(g);
    /* Restart reapplies changed flags and leaves omitted ones untouched. */
    g = load(INTENT);
    assert(g);
    appear(g);
    assert(writes == 2 && opens == 2 && !(actual[0].active & bit(0)));
    graph_destroy(g);

    reset();
    g = load(PREFIX "\"auto\":false,\"offload\":{\"gro\":false}}");
    assert(g);
    appear(g);
    assert(!opens && !ups);
    expect_saved(g, "\"offload\": { \"gro\": false }");
    graph_destroy(g);
    g = load(PREFIX "\"auto\":true}");
    assert(g);
    appear(g);
    assert(!opens && ups == 1);
    graph_destroy(g);

    reset();
    g = load(INTENT);
    assert(g);
    refuse = true;
    appear(g);
    n = graph_find_node(g, "test0");
    assert(!n->activated && n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP &&
           !strcmp(n->action_operation, "offload_set"));
    assert(up && !address_adds && writes == 1 && closes == opens);
    graph_evaluate(g);
    assert(writes == 1 && ups == 1);
    graph_destroy(g);

    assert(!load(PREFIX "\"offload\":{\"gro\":\"off\"}}"));
    assert(!load(PREFIX "\"offload\":{\"gro\":0}}"));
    assert(!load(PREFIX "\"offload\":{\"gro\":null}}"));
    assert(!load(PREFIX "\"offload\":{\"gro\":[]}}"));
    assert(!load(PREFIX "\"offload\":{}}"));
    assert(!load(PREFIX "\"offload\":{\"gso\":false,\"gso\":true}}"));
    assert(!load(PREFIX "\"offload\":{\"gros\":false}}"));
    assert(!load("{\"id\":\"svc\",\"type\":\"monitor\",\"offload\":{\"gro\":false}}"));
    test_observation();
    puts("ethtool offload intent, activation and observation: OK");
    return 0;
}
