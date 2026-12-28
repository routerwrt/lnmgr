#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include <linux/genetlink.h>
#include <linux/batman_adv.h>

#include "config.h"
#include "graph.h"
#include "actions/actions_batadv.h"
#include "actions/actions_bridge_port.h"
#include "features/features_batadv.h"
#include "kernel/kernel_link.h"
#include "signal/signal_genl.h"
#include "signal/signal_batadv.h"
#include "link_observation.h"

#define FAMILY 42
static bool exists;
static unsigned algorithm, creates, sets, attaches, ups;
static uint32_t master;
static bool omit_fanout, ignore_set, active, omit_v, wrong_index;
static unsigned gets;
static uint32_t values[BATADV_ATTR_MAX + 1], hard_values[BATADV_ATTR_MAX + 1];
static union { struct nlmsghdr nh; char buf[8192]; } reply;
static const unsigned mesh_types[] = {
    BATADV_ATTR_ORIG_INTERVAL, BATADV_ATTR_HOP_PENALTY,
    BATADV_ATTR_AGGREGATED_OGMS_ENABLED, BATADV_ATTR_FRAGMENTATION_ENABLED,
    BATADV_ATTR_BONDING_ENABLED, BATADV_ATTR_BRIDGE_LOOP_AVOIDANCE_ENABLED,
    BATADV_ATTR_DISTRIBUTED_ARP_TABLE_ENABLED, BATADV_ATTR_MULTICAST_FORCEFLOOD_ENABLED,
    BATADV_ATTR_MULTICAST_FANOUT, BATADV_ATTR_AP_ISOLATION_ENABLED,
};
static const unsigned hard_types[] = {
    BATADV_ATTR_HOP_PENALTY, BATADV_ATTR_ELP_INTERVAL, BATADV_ATTR_THROUGHPUT_OVERRIDE,
};
static bool u32(unsigned type)
{
    return type == BATADV_ATTR_ORIG_INTERVAL || type == BATADV_ATTR_MULTICAST_FANOUT ||
           type == BATADV_ATTR_ELP_INTERVAL || type == BATADV_ATTR_THROUGHPUT_OVERRIDE;
}
static void put(struct nlmsghdr *nh, unsigned type, const void *value, size_t size)
{
    struct nlattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + size;
    memcpy((char *)a + NLA_HDRLEN, value, size);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + NLA_ALIGN(a->nla_len);
}
static const struct nlattr *find(const struct nlmsghdr *nh, size_t hdr, unsigned type)
{
    int len = nh->nlmsg_len - NLMSG_LENGTH(hdr);
    for (const struct nlattr *a = (void *)((char *)NLMSG_DATA(nh) + hdr);
         nla_ok(a, len); a = nla_next(a, &len))
        if ((a->nla_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}
static uint32_t read32(const struct nlattr *a)
{
    uint32_t v;
    assert(a && nla_read(a, &v, sizeof(v)));
    return v;
}

unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_socket(int domain, int type, int protocol);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_setsockopt(int fd, int level, int opt, const void *v, socklen_t len);
int __wrap_close(int fd);
int __real_close(int fd);
ssize_t __wrap_send(int fd, const void *data, size_t len, int flags);
ssize_t __wrap_recvfrom(int fd, void *data, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen);

unsigned int __wrap_if_nametoindex(const char *name)
{
    if (!strcmp(name, "mesh") && exists) return 7;
    if (!strcmp(name, "hard")) return 8;
    errno = ENODEV;
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    assert(up && (!strcmp(name, "mesh") || !strcmp(name, "hard")));
    if (!strcmp(name, "hard"))
        assert(master == 7);
    ups++;
    return 0;
}
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_type == RTM_NEWLINK);
    if (nh->nlmsg_flags & NLM_F_CREATE) {
        const struct nlattr *info = find(nh, sizeof(struct ifinfomsg), IFLA_LINKINFO);
        assert(info);
        const struct nlattr *data = NULL;
        int left = info->nla_len - NLA_HDRLEN;
        for (const struct nlattr *a = (void *)((char *)info + NLA_HDRLEN);
             nla_ok(a, left); a = nla_next(a, &left)) {
            if ((a->nla_type & NLA_TYPE_MASK) == IFLA_INFO_KIND)
                assert(!strcmp((char *)a + NLA_HDRLEN, "batadv"));
            if ((a->nla_type & NLA_TYPE_MASK) == IFLA_INFO_DATA)
                data = a;
        }
        assert(data);
        const struct nlattr *a = (void *)((char *)data + NLA_HDRLEN);
        assert(a->nla_type == 1);
        const char *name = (char *)a + NLA_HDRLEN;
        assert(!strcmp(name, "BATMAN_IV") || !strcmp(name, "BATMAN_V"));
        algorithm = !strcmp(name, "BATMAN_V");
        creates++;
        exists = true;
    } else {
        assert(((struct ifinfomsg *)NLMSG_DATA(nh))->ifi_index == 8);
        master = read32(find(nh, sizeof(struct ifinfomsg), IFLA_MASTER));
        assert(master == 7);
        attaches++;
    }
    return 0;
}
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    assert(index == 8 && size >= 128);
    memset(buf, 0, size);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    nh->nlmsg_type = RTM_NEWLINK;
    put(nh, IFLA_MASTER, &master, sizeof(master));
    return 0;
}
int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && (type & SOCK_CLOEXEC) && protocol == NETLINK_GENERIC);
    return 12345;
}
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    assert(fd == 12345 && addr->sa_family == AF_NETLINK && len == sizeof(struct sockaddr_nl));
    return 0;
}
int __wrap_setsockopt(int fd, int level, int opt, const void *v, socklen_t len)
{
    (void)v; (void)len;
    assert(fd == 12345 && level == SOL_SOCKET &&
           (opt == SO_RCVTIMEO || opt == SO_SNDTIMEO));
    return 0;
}
int __wrap_close(int fd)
{
    return fd == 12345 ? 0 : __real_close(fd);
}
ssize_t __wrap_send(int fd, const void *data, size_t len, int flags)
{
    (void)flags;
    const struct nlmsghdr *nh = data;
    const struct genlmsghdr *g = NLMSG_DATA(nh);
    assert(fd == 12345 && len == nh->nlmsg_len && g->version == 1);
    memset(&reply, 0, sizeof(reply));
    reply.nh.nlmsg_seq = nh->nlmsg_seq;
    reply.nh.nlmsg_type = nh->nlmsg_type;
    reply.nh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    struct genlmsghdr *out = NLMSG_DATA(&reply.nh);
    out->cmd = g->cmd;
    if (nh->nlmsg_type == GENL_ID_CTRL) {
        assert(g->cmd == CTRL_CMD_GETFAMILY);
        const struct nlattr *a = find(nh, GENL_HDRLEN, CTRL_ATTR_FAMILY_NAME);
        assert(a && !strcmp((char *)a + NLA_HDRLEN, "batadv"));
        uint16_t family = FAMILY;
        out->cmd = CTRL_CMD_NEWFAMILY;
        put(&reply.nh, CTRL_ATTR_FAMILY_ID, &family, sizeof(family));
        return len;
    }
    assert(nh->nlmsg_type == FAMILY);
    uint32_t mesh = read32(find(nh, GENL_HDRLEN, BATADV_ATTR_MESH_IFINDEX));
    assert(mesh == 7 && exists);
    bool hard = g->cmd == BATADV_CMD_GET_HARDIF || g->cmd == BATADV_CMD_SET_HARDIF;
    bool set = g->cmd == BATADV_CMD_SET_MESH || g->cmd == BATADV_CMD_SET_HARDIF;
    assert(set || g->cmd == BATADV_CMD_GET_MESH || g->cmd == BATADV_CMD_GET_HARDIF);
    uint32_t *v = hard ? hard_values : values;
    if (hard)
        assert(master == mesh && read32(find(nh, GENL_HDRLEN, BATADV_ATTR_HARD_IFINDEX)) == 8);
    const unsigned *types = hard ? hard_types : mesh_types;
    unsigned count = hard ? ARRAY_SIZE(hard_types) : ARRAY_SIZE(mesh_types);
    if (set) {
        assert(nh->nlmsg_flags & NLM_F_ACK);
        sets++;
        for (unsigned i = 0; i < count; i++) {
            unsigned type = types[i];
            const struct nlattr *a = find(nh, GENL_HDRLEN, type);
            if (!a) continue;
            uint32_t val;
            if (u32(type))
                val = read32(a);
            else {
                uint8_t byte;
                assert(nla_read(a, &byte, 1));
                val = byte;
            }
            if (!ignore_set)
                v[type] = val;
        }
        reply.nh.nlmsg_type = NLMSG_ERROR;
        reply.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
        memset(NLMSG_DATA(&reply.nh), 0, sizeof(struct nlmsgerr));
        return len;
    }
    assert(!(nh->nlmsg_flags & NLM_F_ACK));
    gets++;
    put(&reply.nh, BATADV_ATTR_MESH_IFINDEX, &mesh, sizeof(mesh));
    if (hard) {
        uint32_t index = wrong_index ? 99 : 8;
        put(&reply.nh, BATADV_ATTR_HARD_IFINDEX, &index, sizeof(index));
        if (active)
            put(&reply.nh, BATADV_ATTR_ACTIVE, "", 0);
    } else {
        const char *algo = batadv_algo_name(algorithm);
        put(&reply.nh, BATADV_ATTR_ALGO_NAME, algo, strlen(algo) + 1);
    }
    for (unsigned i = 0; i < count; i++) {
        unsigned type = types[i];
        if ((omit_fanout && type == BATADV_ATTR_MULTICAST_FANOUT) ||
            (omit_v && hard && type != BATADV_ATTR_HOP_PENALTY))
            continue;
        if (u32(type))
            put(&reply.nh, type, &v[type], sizeof(v[type]));
        else {
            uint8_t byte = v[type];
            put(&reply.nh, type, &byte, 1);
        }
    }
    return len;
}
ssize_t __wrap_recvfrom(int fd, void *data, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen)
{
    assert(fd == 12345 && (flags & MSG_TRUNC) && len >= reply.nh.nlmsg_len);
    assert(*addrlen >= sizeof(struct sockaddr_nl));
    struct sockaddr_nl sa = {.nl_family = AF_NETLINK};
    memcpy(addr, &sa, sizeof(sa));
    *addrlen = sizeof(sa);
    memcpy(data, reply.buf, reply.nh.nlmsg_len);
    return reply.nh.nlmsg_len;
}

static struct graph *load(const char *path)
{
    struct graph *g = graph_create();
    assert(g);
    if (config_load_file(g, path) || graph_prepare(g)) {
        graph_destroy(g);
        return NULL;
    }
    return g;
}
static struct graph *intent(const char *nodes)
{
    char path[] = "/tmp/lnmgr-batadv-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "{\"version\":1,\"nodes\":[%s]}", nodes) > 0);
    close(fd);
    struct graph *g = load(path);
    unlink(path);
    return g;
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
    struct graph *g = load("examples/basic_batadv.json");
    assert(g);
    struct node *m = graph_find_node(g, "lmbat0");
    struct node *h = graph_find_node(g, "lmbath1");
    assert(m && h && h->actions == &action_batadv_hardif_ops);
    assert(graph_find_node(g, "lmbat1")->actions == &action_bridge_port_ops);
    assert(graph_find_node(g, "lmbat0.100")->topo.parent == m);
    const struct feat_batadv *f = (const struct feat_batadv *)node_feature_find(m, FEAT_BATADV);
    const struct feat_batadv *hf = (const struct feat_batadv *)node_feature_find(h, FEAT_BATADV_HARDIF);
    assert(f && hf && f->attrs.mask == (1u << BAT_HARD_HOP_PENALTY) - 1);
    assert(hf->attrs.mask == (7u << BAT_HARD_HOP_PENALTY));
    struct batadv_attrs attrs = f->attrs;
    assert(!kernel_batadv_create("mesh", &attrs));
    assert(creates == 1 && sets == 1 && algorithm == 0);
    for (unsigned i = 0; i < ARRAY_SIZE(mesh_types); i++)
        assert(values[mesh_types[i]] == attrs.value[i + BAT_ORIG_INTERVAL]);
    assert(!kernel_batadv_create("mesh", &attrs) && creates == 1 && sets == 1);
    assert(kernel_batadv_attach("mesh", "hard", &hf->attrs) == -EOPNOTSUPP && !attaches);
    attrs.value[BAT_ROUTING_ALGO] = 1;
    assert(kernel_batadv_create("mesh", &attrs) == -EINVAL);
    exists = false;
    assert(!kernel_batadv_create("mesh", &attrs) && algorithm == 1 && creates == 2);
    assert(!kernel_batadv_attach("mesh", "hard", &hf->attrs));
    assert(attaches == 1 && hard_values[BATADV_ATTR_HOP_PENALTY] == 35 &&
           hard_values[BATADV_ATTR_ELP_INTERVAL] == 600 &&
           hard_values[BATADV_ATTR_THROUGHPUT_OVERRIDE] == 1000);
    unsigned before = sets;
    assert(!kernel_batadv_attach("mesh", "hard", &hf->attrs) && attaches == 1 && sets == before);
    master = 9;
    assert(kernel_batadv_attach("mesh", "hard", &hf->attrs) == -EBUSY);
    omit_fanout = true;
    assert(kernel_batadv_create("mesh", &attrs) == -EOPNOTSUPP && sets == before);
    omit_fanout = false;
    ignore_set = true;
    attrs.value[BAT_ORIG_INTERVAL]++;
    assert(kernel_batadv_create("mesh", &attrs) == -EOPNOTSUPP);
    char path[] = "/tmp/lnmgr-batadv-save-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    struct graph *saved = load(path);
    unlink(path);
    assert(saved);
    const struct feat_batadv *sf = (const struct feat_batadv *)
        node_feature_find(graph_find_node(saved, "lmbat0"), FEAT_BATADV);
    assert(sf && !memcmp(&sf->attrs, &f->attrs, sizeof(sf->attrs)));
    graph_destroy(saved);
    graph_destroy(g);
#define M "{\"id\":\"m\",\"type\":\"batadv\",\"batadv\":"
    assert(!intent(M "{\"routing_algo\":\"BATMAN_III\"}}"));
    assert(!intent(M "{\"hop_penalty\":256}}"));
    assert(!intent(M "{\"bonding\":1}}"));
    assert(!intent(M "{\"orig_interval\":0}}"));
    assert(!intent(M "{\"aggregation\":true,\"aggregation\":false}}"));
    assert(!intent("{\"id\":\"h\",\"type\":\"ethernet\",\"batadv-hardif\":{}}"));
    assert(!intent(M "{\"routing_algo\":\"BATMAN_IV\"}},"
                   "{\"id\":\"h\",\"type\":\"wifi\",\"master\":\"m\","
                   "\"batadv-hardif\":{\"elp_interval\":500}}"));
    assert(!intent(M "{\"routing_algo\":\"BATMAN_V\"}},"
                   "{\"id\":\"h\",\"type\":\"wifi\",\"master\":\"m\","
                   "\"batadv-hardif\":{\"throughput_override\":101}}"));
    g = intent(M "{\"routing_algo\":\"BATMAN_V\"}},"
                 "{\"id\":\"h\",\"type\":\"wifi\",\"master\":\"m\","
                 "\"batadv-hardif\":{\"throughput_override\":0}}");
    assert(g);
    assert(graph_find_node(g, "h")->actions == &action_batadv_hardif_ops);
    graph_destroy(g);
    /* Exercise the actual graph activation and topology ordering. */
    exists = false;
    master = 0;
    ignore_set = false;
    g = intent("{\"id\":\"mesh\",\"type\":\"batadv\",\"enabled\":true,"
               "\"auto\":true,\"batadv\":{\"routing_algo\":\"BATMAN_V\"}},"
               "{\"id\":\"hard\",\"type\":\"wifi\",\"enabled\":true,"
               "\"auto\":true,\"master\":\"mesh\","
               "\"batadv-hardif\":{\"hop_penalty\":45}}");
    assert(g);
    m = graph_find_node(g, "mesh");
    h = graph_find_node(g, "hard");
    h->present = h->kernel_present = true;
    graph_evaluate(g);
    assert(m->activated && h->activated && ups == 2 && master == 7);
    assert(hard_values[BATADV_ATTR_HOP_PENALTY] == 45);
    graph_evaluate(g);
    assert(ups == 2);
    /* Complete query, optional feature omission, actual membership and
     * ACTIVE flag; repeated notifications coalesce into one read. */
    m->link_known = h->link_known = true;
    m->kernel_present = h->kernel_present = true;
    m->kernel_ifindex = 7;
    union { struct nlmsghdr nh; char buf[128]; } link = {0};
    link.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    link.nh.nlmsg_type = RTM_NEWLINK;
    ((struct ifinfomsg *)NLMSG_DATA(&link.nh))->ifi_index = 7;
    put(&link.nh, IFLA_IFNAME, "mesh", sizeof("mesh"));
    uint32_t off = link.nh.nlmsg_len;
    put(&link.nh, IFLA_LINKINFO, "", 0);
    put(&link.nh, IFLA_INFO_KIND, "batadv", sizeof("batadv"));
    ((struct nlattr *)(link.buf + off))->nla_len = link.nh.nlmsg_len - off;
    signal_netlink_apply(g, &link.nh);
    assert(m->batadv_mesh_hint && m->batadv_refresh_pending);
    h->kernel_ifindex = 8;
    h->kernel_master_ifindex = 7;
    active = true;
    signal_batadv_resync(g);
    before = gets;
    assert(signal_batadv_refresh(g) && gets == before + 2);
    assert(m->batadv_observed && m->batadv_observed->attrs.mask ==
           (1u << BAT_HARD_HOP_PENALTY) - 1);
    assert(h->batadv_observed && h->batadv_observed->active &&
           h->batadv_observed->mesh_ifindex == 7 &&
           h->batadv_observed->hard_ifindex == 8 &&
           h->batadv_observed->attrs.mask == (7u << BAT_HARD_HOP_PENALTY));
    assert(!signal_batadv_refresh(g) && gets == before + 2);

    union { struct nlmsghdr nh; char buf[128]; } ntf = {0};
    ntf.nh.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    ntf.nh.nlmsg_type = FAMILY;
    ((struct genlmsghdr *)NLMSG_DATA(&ntf.nh))->cmd = BATADV_CMD_SET_HARDIF;
    uint32_t mesh = 7, hard = 8;
    put(&ntf.nh, BATADV_ATTR_MESH_IFINDEX, &mesh, sizeof(mesh));
    put(&ntf.nh, BATADV_ATTR_HARD_IFINDEX, &hard, sizeof(hard));
    active = false;
    omit_v = true;
    hard_values[BATADV_ATTR_HOP_PENALTY] = 50;
    assert(!signal_batadv_apply(g, &ntf.nh, FAMILY));
    assert(!signal_batadv_apply(g, &ntf.nh, FAMILY));
    before = gets;
    assert(signal_batadv_refresh(g) && gets == before + 1);
    assert(!h->batadv_observed->active &&
           h->batadv_observed->attrs.mask == (1u << BAT_HARD_HOP_PENALTY) &&
           h->batadv_observed->attrs.value[BAT_HARD_HOP_PENALTY] == 50);
    assert(!signal_batadv_apply(g, &ntf.nh, FAMILY));
    assert(!signal_batadv_refresh(g));
    wrong_index = true;
    assert(!signal_batadv_apply(g, &ntf.nh, FAMILY));
    assert(signal_batadv_refresh(g) && !h->batadv_observed);
    wrong_index = false;
    signal_batadv_resync(g);
    assert(signal_batadv_refresh(g));
    /* SAVE remains configuration, even with live divergent observations. */
    char obs_path[] = "/tmp/lnmgr-batadv-observed-XXXXXX";
    fd = mkstemp(obs_path);
    assert(fd >= 0 && !graph_save_json(g, fd));
    close(fd);
    saved = load(obs_path);
    unlink(obs_path);
    assert(saved);
    const struct feat_batadv *saved_hard = (const struct feat_batadv *)
        node_feature_find(graph_find_node(saved, "hard"), FEAT_BATADV_HARDIF);
    assert(saved_hard && saved_hard->attrs.value[BAT_HARD_HOP_PENALTY] == 45);
    assert(!graph_find_node(saved, "hard")->batadv_observed);
    graph_destroy(saved);
    /* Mesh notifications refresh the mesh and its hard interfaces. */
    ((struct genlmsghdr *)NLMSG_DATA(&ntf.nh))->cmd = BATADV_CMD_SET_MESH;
    values[BATADV_ATTR_ORIG_INTERVAL] = 1234;
    assert(!signal_batadv_apply(g, &ntf.nh, FAMILY));
    assert(signal_batadv_refresh(g));
    assert(m->batadv_observed->attrs.value[BAT_ORIG_INTERVAL] == 1234);

    assert(observe_link(g, "hard", 8, 0, 0, AF_UNSPEC, RTM_NEWLINK));
    assert(!h->kernel_master_ifindex && h->batadv_refresh_pending);
    before = gets;
    assert(signal_batadv_refresh(g) && !h->batadv_observed && gets == before);
    graph_destroy(g);
    puts("basic BATMAN-adv and observation: OK");
    return 0;
}
