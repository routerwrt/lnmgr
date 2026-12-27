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
static struct ethtool_channels channels;
static struct ethtool_ringparam rings;
static struct ethtool_pauseparam pause_params;
static unsigned param_reads[ET_PARAMS_COUNT], param_writes[ET_PARAMS_COUNT];
static bool require_params_first;
static int param_errno;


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
    channels = (struct ethtool_channels){
        .max_rx = 8, .max_tx = 8, .max_other = 2, .max_combined = 8,
        .rx_count = 2, .tx_count = 4, .other_count = 1, .combined_count = 0,
    };
    rings = (struct ethtool_ringparam){
        .rx_max_pending = 4096, .rx_mini_max_pending = 256,
        .rx_jumbo_max_pending = 256, .tx_max_pending = 4096,
        .rx_pending = 512, .rx_mini_pending = 32, .rx_jumbo_pending = 64,
        .tx_pending = 1024,
    };
    pause_params = (struct ethtool_pauseparam){ .autoneg = 1, .rx_pause = 1, .tx_pause = 1 };
    memset(param_reads, 0, sizeof(param_reads));
    memset(param_writes, 0, sizeof(param_writes));
    require_params_first = false;
    param_errno = 0;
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
    case ETHTOOL_GCHANNELS:
        param_reads[ET_PARAMS_CHANNELS]++;
        if (fail_read) { errno = ENODEV; return -1; }
        *(struct ethtool_channels *)data = channels;
        return 0;
    case ETHTOOL_SCHANNELS:
        param_writes[ET_PARAMS_CHANNELS]++;
        if (param_errno) { errno = param_errno; return -1; }
        if (!refuse)
            channels = *(struct ethtool_channels *)data;
        return 0;
    case ETHTOOL_GRINGPARAM:
        param_reads[ET_PARAMS_RINGS]++;
        if (fail_read) { errno = EOPNOTSUPP; return -1; }
        *(struct ethtool_ringparam *)data = rings;
        return 0;
    case ETHTOOL_SRINGPARAM:
        param_writes[ET_PARAMS_RINGS]++;
        if (param_errno) { errno = param_errno; return -1; }
        if (!refuse)
            rings = *(struct ethtool_ringparam *)data;
        return 0;
    case ETHTOOL_GPAUSEPARAM:
        param_reads[ET_PARAMS_PAUSE]++;
        if (fail_read) { errno = EOPNOTSUPP; return -1; }
        *(struct ethtool_pauseparam *)data = pause_params;
        return 0;
    case ETHTOOL_SPAUSEPARAM:
        param_writes[ET_PARAMS_PAUSE]++;
        if (param_errno) { errno = param_errno; return -1; }
        if (!refuse)
            pause_params = *(struct ethtool_pauseparam *)data;
        return 0;
    case ETHTOOL_GSSET_INFO: {
        if (require_params_first)
            for (unsigned i = 0; i < ET_PARAMS_COUNT; i++)
                assert(param_reads[i] == 2 && param_writes[i] == 1);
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

static void test_params_observation(void)
{
    reset();
    struct graph *g = load(PREFIX "\"auto\":false,\"channels\":{\"tx\":1}}");
    assert(g);
    struct node *n = graph_find_node(g, "test0");
    struct ethtool_param_observation **o = n->ethtool_params_observed;
    appear(g);
    assert(n->ethtool_params_pending == ET_PARAMS_MASK);
    assert(signal_ethtool_refresh(g));
    assert(o[0] && o[1] && o[2]);
    assert(!memcmp(o[0]->value, (uint32_t[]){2, 4, 1, 0}, sizeof(o[0]->value)));
    assert(!memcmp(o[0]->max, (uint32_t[]){8, 8, 2, 8}, sizeof(o[0]->max)));
    assert(!memcmp(o[1]->value, (uint32_t[]){512, 32, 64, 1024}, sizeof(o[1]->value)));
    assert(!memcmp(o[1]->max, (uint32_t[]){4096, 256, 256, 4096}, sizeof(o[1]->max)));
    assert(!memcmp(o[2]->value, (uint32_t[]){1, 1, 1, 0}, sizeof(o[2]->value)));
    assert(!signal_ethtool_refresh(g));
    assert(!feature_event(g, 11, ETHTOOL_MSG_RINGS_NTF));
    assert(!signal_ethtool_refresh(g));
    assert(param_reads[0] == 1 && param_reads[1] == 1 && param_reads[2] == 1);

    channels.max_tx = 16;
    assert(!feature_event(g, 10, ETHTOOL_MSG_CHANNELS_NTF));
    assert(!feature_event(g, 10, ETHTOOL_MSG_CHANNELS_NTF));
    assert(signal_ethtool_refresh(g) && o[0]->max[1] == 16);
    assert(param_reads[0] == 2 && param_reads[1] == 1 && param_reads[2] == 1);
    assert(!feature_event(g, 10, ETHTOOL_MSG_CHANNELS_NTF));
    assert(!signal_ethtool_refresh(g) && param_reads[0] == 3);

    rings.tx_pending = 256;
    pause_params.autoneg = 0;
    assert(!feature_event(g, 10, ETHTOOL_MSG_RINGS_NTF));
    assert(!feature_event(g, 10, ETHTOOL_MSG_PAUSE_NTF));
    assert(signal_ethtool_refresh(g));
    assert(o[1]->value[3] == 256 && o[2]->value[0] == 0);
    assert(param_reads[0] == 3 && param_reads[1] == 2 && param_reads[2] == 2);
    fail_read = true;
    assert(!feature_event(g, 10, ETHTOOL_MSG_RINGS_NTF));
    assert(signal_ethtool_refresh(g) && o[0] && !o[1] && o[2]);
    fail_read = false;
    signal_ethtool_resync(g);
    assert(signal_ethtool_refresh(g) && o[1]);
    signal_netlink_invalidate(g);
    observe_link(g, "test0", 10, 0, IFF_UP, AF_UNSPEC, RTM_NEWLINK);
    assert(n->ethtool_params_pending == ET_PARAMS_MASK);
    signal_ethtool_refresh(g);
    assert(observe_link(g, "test0", 10, 0, 0, AF_UNSPEC, RTM_DELLINK));
    assert(!o[0] && !o[1] && !o[2] && !n->ethtool_params_pending);
    appear(g);
    assert(signal_ethtool_refresh(g) && o[0] && o[1] && o[2]);
    assert(signal_ethtool_clear(g) && !o[0] && !o[1] && !o[2]);
    expect_saved(g, "\"channels\": { \"tx\": 1 }");
    assert(!writes && !param_writes[0] && !param_writes[1] && !param_writes[2]);
    assert(opens == closes);
    graph_destroy(g);
    puts("ethtool parameter notification/readback observation: OK");
}

static void test_params(void)
{
    reset();
    /* The C50 needs TX only. Preserve all omitted channel counts. */
    struct ethtool_params a = { .fields = 2, .value = { 0, 1 } };
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_CHANNELS, &a));
    assert(channels.rx_count == 2 && channels.tx_count == 1 &&
           channels.other_count == 1 && channels.combined_count == 0 &&
           channels.max_rx == 8 && channels.max_tx == 8);
    assert(param_reads[0] == 2 && param_writes[0] == 1);
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_CHANNELS, &a));
    assert(param_reads[0] == 3 && param_writes[0] == 1);
    a = (struct ethtool_params){ .fields = 15, .value = { 0, 0, 2, 4 } };
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_CHANNELS, &a));
    assert(!channels.rx_count && !channels.tx_count &&
           channels.other_count == 2 && channels.combined_count == 4);
    a = (struct ethtool_params){ .fields = 1, .value = { 256 } };
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_RINGS, &a));
    assert(rings.rx_pending == 256 && rings.rx_mini_pending == 32 &&
           rings.rx_jumbo_pending == 64 && rings.tx_pending == 1024);
    a = (struct ethtool_params){ .fields = 15, .value = { 256, 0, 128, 256 } };
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_RINGS, &a));
    assert(rings.rx_pending == 256 && !rings.rx_mini_pending &&
           rings.rx_jumbo_pending == 128 && rings.tx_pending == 256);
    a = (struct ethtool_params){ .fields = 2, .value = { 0, 0 } };
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_PAUSE, &a));
    assert(pause_params.autoneg == 1 && !pause_params.rx_pause && pause_params.tx_pause == 1);
    a = (struct ethtool_params){ .fields = 7, .value = { 0, 1, 0 } };
    assert(!kernel_ethtool_params_set("test0", ET_PARAMS_PAUSE, &a));
    assert(!pause_params.autoneg && pause_params.rx_pause == 1 && !pause_params.tx_pause);
    a.value[0] = 2;
    unsigned previous = opens;
    assert(kernel_ethtool_params_set("test0", ET_PARAMS_PAUSE, &a) == -EINVAL);
    assert(kernel_ethtool_params_set("test0", ET_PARAMS_COUNT, &a) == -EINVAL);
    assert(opens == previous);
    a = (struct ethtool_params){ .fields = 2, .value = { 0, 1 } };
    fail_read = true;
    assert(kernel_ethtool_params_set("test0", ET_PARAMS_RINGS, &a) == -EOPNOTSUPP);
    assert(param_writes[1] == 2);
    fail_read = false;
    param_errno = EBUSY;
    assert(kernel_ethtool_params_set("test0", ET_PARAMS_CHANNELS, &a) == -EBUSY);
    param_errno = 0;
    refuse = true;
    assert(kernel_ethtool_params_set("test0", ET_PARAMS_CHANNELS, &a) == -EOPNOTSUPP);
    assert(opens == closes);

    reset();
    struct graph *g = load(PREFIX "\"auto\":true,"
        "\"channels\":{\"tx\":1},\"rings\":{\"rx\":256,\"tx\":256},"
        "\"pause\":{\"autoneg\":false,\"rx\":false,\"tx\":false},"
        "\"offload\":{\"gro\":false},\"addresses\":[\"192.0.2.1/24\"]}");
    assert(g);
    graph_evaluate(g);
    assert(!opens && !ups);
    require_params_first = true;
    appear(g);
    struct node *n = graph_find_node(g, "test0");
    assert(n->activated && ups == 1 && address_adds == 1 && writes == 1);
    expect_saved(g, "\"channels\": { \"tx\": 1 }");
    expect_saved(g, "\"rings\": { \"rx\": 256, \"tx\": 256 }");
    expect_saved(g, "\"pause\": { \"autoneg\": false, \"rx\": false, \"tx\": false }");
    channels.tx_count = 3;
    previous = opens;
    graph_evaluate(g);
    assert(opens == previous && channels.tx_count == 3);
    expect_saved(g, "\"channels\": { \"tx\": 1 }");
    graph_destroy(g);

    reset();
    g = load(PREFIX "\"auto\":true,\"channels\":{\"tx\":1}}");
    assert(g);
    param_errno = EBUSY;
    appear(g);
    n = graph_find_node(g, "test0");
    assert(!n->activated && n->state == NODE_FAILED && n->action_errno == EBUSY &&
           !strcmp(n->action_operation, "channels_set"));
    graph_evaluate(g);
    assert(param_writes[0] == 1 && opens == closes);
    graph_destroy(g);

    reset();
    g = load(PREFIX "\"auto\":false,\"channels\":{\"tx\":1},"
             "\"rings\":{\"rx\":256},\"pause\":{\"rx\":false}}");
    assert(g);
    appear(g);
    assert(!opens && !ups);
    graph_destroy(g);

    /* An initial configuration containing every supported field, including
     * zeros, must survive SAVE without adding any runtime values. */
    g = load(PREFIX "\"auto\":true,"
             "\"channels\":{\"rx\":0,\"tx\":0,\"other\":2,\"combined\":4},"
             "\"rings\":{\"rx\":256,\"rx-mini\":0,\"rx-jumbo\":128,\"tx\":256},"
             "\"pause\":{\"autoneg\":false,\"rx\":true,\"tx\":false}}");
    assert(g);
    expect_saved(g, "\"channels\": { \"rx\": 0, \"tx\": 0, \"other\": 2, \"combined\": 4 }");
    expect_saved(g, "\"rings\": { \"rx\": 256, \"rx-mini\": 0, \"rx-jumbo\": 128, \"tx\": 256 }");
    expect_saved(g, "\"pause\": { \"autoneg\": false, \"rx\": true, \"tx\": false }");
    appear(g);
    n = graph_find_node(g, "test0");
    assert(n->activated && channels.combined_count == 4 &&
           rings.rx_jumbo_pending == 128 && !pause_params.tx_pause);
    graph_destroy(g);

    reset();
    g = load(PREFIX "\"auto\":true,\"rings\":{\"rx\":256},\"pause\":{\"rx\":false}}");
    assert(g);
    param_errno = EOPNOTSUPP;
    appear(g);
    n = graph_find_node(g, "test0");
    assert(n->state == NODE_FAILED && !strcmp(n->action_operation, "rings_set"));
    assert(!param_writes[ET_PARAMS_PAUSE] && !writes);
    graph_destroy(g);
    reset();
    g = load(PREFIX "\"auto\":true,\"pause\":{\"rx\":false}}");
    assert(g);
    refuse = true;
    appear(g);
    n = graph_find_node(g, "test0");
    assert(n->state == NODE_FAILED && n->action_errno == EOPNOTSUPP &&
           !strcmp(n->action_operation, "pause_set"));
    graph_destroy(g);

    assert(!load(PREFIX "\"channels\":{}}"));
    assert(!load(PREFIX "\"channels\":{\"tx\":-1}}"));
    assert(!load(PREFIX "\"channels\":{\"rx\":4294967296}}"));
    assert(!load(PREFIX "\"channels\":{\"tx\":true}}"));
    assert(!load(PREFIX "\"channels\":{\"combined\":1,\"combined\":2}}"));
    assert(!load(PREFIX "\"rings\":{\"rx_mini\":16}}"));
    assert(!load(PREFIX "\"rings\":{\"tx\":1.5}}"));
    assert(!load(PREFIX "\"pause\":{\"autoneg\":1}}"));
    assert(!load(PREFIX "\"pause\":{\"rx\":null}}"));
    assert(!load(PREFIX "\"pause\":{\"rx\":true,\"rx\":false}}"));
    assert(!load("{\"id\":\"svc\",\"type\":\"monitor\",\"channels\":{\"tx\":1}}"));
    assert(!load("{\"id\":\"can0\",\"type\":\"can\",\"rings\":{\"rx\":1}}"));
    puts("ethtool channels, rings and pause intent/activation: OK");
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
    test_params();
    test_params_observation();
    puts("ethtool offload intent, activation and observation: OK");
    return 0;
}
