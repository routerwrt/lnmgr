/* Mock the kernel boundary: ioctl creation, RTNL adoption, and graph
 * ordering. The test deliberately does not require /dev/net/tun or root. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "graph.h"
#include "kernel/kernel_tuntap.h"
#include "kernel/kernel_virtual.h"

struct link {
    const char *name, *kind;
    unsigned int index;
    uint16_t flags;
    uint32_t user, group;
    bool persist, up;
};
static struct link links[] = {
    {.name = "lmtun0", .kind = "tun"},
    {.name = "lmtap0", .kind = "tun"},
    {.name = "lmifb0", .kind = "ifb"},
    {.name = "lmtapbr", .kind = "bridge"}
};
static struct link *attached;
static unsigned int opens, closes, persists, ifbs, ups, enslaves, vlans;
static unsigned long fail_ioctl;
static bool open_error;

unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_open(const char *name, int flags, ...);
int __real_open(const char *name, int flags, ...);
int __wrap_close(int fd);
int __real_close(int fd);
int __wrap_ioctl(int fd, unsigned long request, ...);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh);
int __wrap_kernel_link_set_updown(const char *name, bool up);
int __wrap_kernel_bridge_create(const char *name, bool filtering);
int __wrap_kernel_bridge_add_port(const char *name, const char *port);
int __wrap_kernel_bridge_vlan_add(const char *name, uint16_t vid, bool untagged,
                                  bool pvid, bool self);

static struct link *lookup(const char *name)
{
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (!strcmp(links[i].name, name))
            return &links[i];
    return NULL;
}
static void create(struct link *l)
{
    l->index = 10 + (unsigned int)(l - links);
    l->user = l->group = UINT32_MAX;
}
unsigned int __wrap_if_nametoindex(const char *name)
{
    struct link *l = lookup(name);
    if (l && l->index)
        return l->index;
    errno = ENODEV;
    return 0;
}
int __wrap_open(const char *name, int flags, ...)
{
    if (strcmp(name, "/dev/net/tun")) {
        assert(!(flags & O_CREAT));
        return __real_open(name, flags);
    }
    assert(flags == (O_RDWR | O_CLOEXEC) && !attached);
    if (open_error) {
        errno = ENOENT;
        return -1;
    }
    opens++;
    return 12345;
}
int __wrap_close(int fd)
{
    if (fd != 12345)
        return __real_close(fd);
    if (attached && !attached->persist)
        attached->index = 0;
    attached = NULL;
    closes++;
    return 0;
}
int __wrap_ioctl(int fd, unsigned long request, ...)
{
    assert(fd == 12345);
    if (request == fail_ioctl) {
        errno = EPERM;
        return -1;
    }
    va_list ap;
    va_start(ap, request);
    if (request == TUNSETIFF) {
        struct ifreq *ifr = va_arg(ap, struct ifreq *);
        assert(!attached && (ifr->ifr_flags & IFF_TUN_EXCL));
        attached = lookup(ifr->ifr_name);
        assert(attached && !attached->index);
        create(attached);
        attached->flags = ifr->ifr_flags;
        attached->persist = false;
    } else {
        unsigned long value = va_arg(ap, unsigned long);
        assert(attached && !attached->persist);
        if (request == TUNSETOWNER)
            attached->user = value;
        else if (request == TUNSETGROUP)
            attached->group = value;
        else {
            assert(request == TUNSETPERSIST && value == 1);
            attached->persist = true;
            persists++;
        }
    }
    va_end(ap);
    return 0;
}

static struct rtattr *put(struct nlmsghdr *nh, uint16_t type,
                          const void *value, size_t size)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(size);
    if (size)
        memcpy(RTA_DATA(a), value, size);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}
static void end(struct nlmsghdr *nh, struct rtattr *a)
{
    a->rta_len = (char *)nh + nh->nlmsg_len - (char *)a;
}
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    struct link *l = NULL;
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        if (links[i].index == (unsigned int)index)
            l = &links[i];
    assert(l && size >= 256);
    memset(buf, 0, size);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    struct rtattr *info = put(nh, IFLA_LINKINFO, NULL, 0);
    put(nh, IFLA_INFO_KIND, l->kind, strlen(l->kind) + 1);
    if (!strcmp(l->kind, "tun")) {
        struct rtattr *data = put(nh, IFLA_INFO_DATA, NULL, 0);
        uint8_t mode = l->flags & (IFF_TUN | IFF_TAP);
        uint8_t pi = !(l->flags & IFF_NO_PI), vnet = !!(l->flags & IFF_VNET_HDR);
        uint8_t mq = !!(l->flags & IFF_MULTI_QUEUE), persist = l->persist;
        put(nh, IFLA_TUN_TYPE, &mode, 1);
        put(nh, IFLA_TUN_PI, &pi, 1);
        put(nh, IFLA_TUN_VNET_HDR, &vnet, 1);
        put(nh, IFLA_TUN_MULTI_QUEUE, &mq, 1);
        put(nh, IFLA_TUN_PERSIST, &persist, 1);
        if (l->user != UINT32_MAX)
            put(nh, IFLA_TUN_OWNER, &l->user, 4);
        if (l->group != UINT32_MAX)
            put(nh, IFLA_TUN_GROUP, &l->group, 4);
        end(nh, data);
    }
    end(nh, info);
    return 0;
}
int __wrap_kernel_rtnl_ack(struct nlmsghdr *nh)
{
    assert(nh->nlmsg_type == RTM_NEWLINK && (nh->nlmsg_flags & NLM_F_CREATE) &&
           (nh->nlmsg_flags & NLM_F_EXCL));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    const char *name = NULL;
    bool ifb = false;
    int len = IFLA_PAYLOAD(nh);
    for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type == IFLA_IFNAME)
            name = RTA_DATA(a);
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_LINKINFO) {
            int ilen = RTA_PAYLOAD(a);
            for (struct rtattr *i = RTA_DATA(a); RTA_OK(i, ilen); i = RTA_NEXT(i, ilen))
                if (i->rta_type == IFLA_INFO_KIND)
                    ifb = !strcmp(RTA_DATA(i), "ifb");
        }
    }
    assert(ifb && name && !strcmp(name, "lmifb0") && !links[2].index);
    create(&links[2]);
    ifbs++;
    return 0;
}
int __wrap_kernel_link_set_updown(const char *name, bool up)
{
    struct link *l = lookup(name);
    assert(l && l->index && up);
    if (l == &links[1])
        assert(enslaves && vlans);
    l->up = true;
    ups++;
    return 0;
}
int __wrap_kernel_bridge_create(const char *name, bool filtering)
{
    assert(!strcmp(name, "lmtapbr") && filtering);
    create(&links[3]);
    return 0;
}
int __wrap_kernel_bridge_add_port(const char *name, const char *port)
{
    assert(!strcmp(name, "lmtapbr") && !strcmp(port, "lmtap0"));
    assert(links[1].index && links[1].persist && links[3].up);
    enslaves++;
    return 0;
}
int __wrap_kernel_bridge_vlan_add(const char *name, uint16_t vid, bool untagged,
                                  bool pvid, bool self)
{
    assert(vid == 100 && untagged && pvid);
    assert(!strcmp(name, self ? "lmtapbr" : "lmtap0"));
    if (!self)
        assert(enslaves);
    vlans++;
    return 0;
}

#define TUN "{\"id\":\"lmtun0\",\"type\":\"tun\",\"auto\":true,\"enabled\":true," \
            "\"tuntap\":{\"pi\":true,\"multi_queue\":true}}"
#define TAP "{\"id\":\"lmtap0\",\"type\":\"tap\",\"auto\":true,\"enabled\":true," \
            "\"master\":\"lmtapbr\",\"tuntap\":{\"user\":1000,\"group\":1001,\"vnet_hdr\":true,\"pi\":false}," \
            "\"bridge-port\":{\"vlans\":[{\"vid\":100,\"pvid\":true,\"untagged\":true}]}}"
#define BR "{\"id\":\"lmtapbr\",\"type\":\"bridge\",\"auto\":true,\"enabled\":true," \
           "\"bridge\":{\"vlan_filtering\":true,\"vlans\":[{\"vid\":100,\"pvid\":true,\"untagged\":true}]}}"
#define IFB "{\"id\":\"lmifb0\",\"type\":\"ifb\",\"auto\":true,\"enabled\":true}"

static struct graph *load(const char *nodes)
{
    char path[] = "/tmp/lnmgr-tuntap-XXXXXX";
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

int main(void)
{
    struct graph *g = load(TUN "," TAP "," BR "," IFB);
    assert(g && !opens && !ifbs);
    graph_evaluate(g);
    assert(opens == 2 && closes == 2 && persists == 2 && ifbs == 1);
    assert(ups == 4 && enslaves == 1 && vlans == 2);
    assert((links[0].flags & (IFF_TUN | IFF_MULTI_QUEUE | IFF_NO_PI)) ==
           (IFF_TUN | IFF_MULTI_QUEUE));
    assert((links[1].flags & (IFF_TAP | IFF_VNET_HDR | IFF_NO_PI | IFF_MULTI_QUEUE)) ==
           (IFF_TAP | IFF_VNET_HDR | IFF_NO_PI));
    assert(links[1].user == 1000 && links[1].group == 1001);
    assert(links[0].user == UINT32_MAX && links[0].group == UINT32_MAX);
    for (size_t i = 0; i < ARRAY_SIZE(links); i++)
        assert(graph_find_node(g, links[i].name)->activated);
    graph_evaluate(g);
    assert(opens == 2 && ups == 4);
    FILE *f = tmpfile();
    assert(f && !graph_save_json(g, fileno(f)));
    rewind(f);
    char saved[4096];
    assert(fgets(saved, sizeof(saved), f));
    assert(strstr(saved, "\"tuntap\": { \"pi\": true, \"multi_queue\": true }"));
    assert(strstr(saved, "\"tuntap\": { \"user\": 1000, \"group\": 1001, \"pi\": false, \"vnet_hdr\": true }"));
    fclose(f);
    graph_destroy(g);
    g = load(TUN "," TAP "," BR "," IFB);
    assert(g);
    graph_evaluate(g);
    assert(opens == 2 && ifbs == 1 && ups == 8);
    graph_destroy(g);

    const struct tuntap_attrs a = {.fields = TT_FIELD(TT_PI) | TT_FIELD(TT_MULTI_QUEUE),
                                   .flags = TT_FIELD(TT_PI) | TT_FIELD(TT_MULTI_QUEUE)};
    assert(!kernel_tuntap_create("lmtun0", false, &a));
    assert(kernel_tuntap_create("lmtun0", true, &a) == -EINVAL);
    assert(kernel_tuntap_create("lmifb0", false, &a) == -EINVAL);
    links[0].persist = false;
    assert(kernel_tuntap_create("lmtun0", false, &a) == -EINVAL);
    links[0].persist = true;
    links[0].user = 123;
    assert(kernel_tuntap_create("lmtun0", false, &a) == -EINVAL);
    links[0].user = UINT32_MAX;
    assert(kernel_ifb_create("lmtun0") == -EINVAL);
    links[0].index = 0;
    open_error = true;
    assert(kernel_tuntap_create("lmtun0", false, &a) == -ENOENT);
    open_error = false;
    struct tuntap_attrs owned = a;
    owned.fields |= TT_FIELD(TT_USER) | TT_FIELD(TT_GROUP);
    owned.user = 1000; owned.group = 1001;
    const unsigned long failures[] = {TUNSETIFF, TUNSETOWNER, TUNSETGROUP, TUNSETPERSIST};
    for (size_t i = 0; i < ARRAY_SIZE(failures); i++) {
        fail_ioctl = failures[i];
        assert(kernel_tuntap_create("lmtun0", false, &owned) == -EPERM);
        assert(!links[0].index && !attached && opens == closes);
    }
    fail_ioctl = 0;
    g = load("{\"id\":\"lmtun0\",\"type\":\"tun\",\"enabled\":true,\"auto\":false}");
    assert(g);
    graph_evaluate(g);
    assert(!links[0].index && !graph_find_node(g, "lmtun0")->activated);
    graph_destroy(g);
    g = load(TUN);
    assert(g);
    graph_evaluate(g);
    struct node *n = graph_find_node(g, "lmtun0");
    assert(n->activated);
    node_on_absent(n);
    links[0].index = 0;
    graph_evaluate(g);
    assert(!links[0].index && !n->activated);
    graph_destroy(g);

    assert(!load("{\"id\":\"x\",\"type\":\"ifb\",\"tuntap\":{}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"tun\",\"tuntap\":{\"user\":4294967295}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"tun\",\"tuntap\":{\"group\":-1}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"tun\",\"tuntap\":{\"pi\":1}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"tun\",\"tuntap\":{\"pi\":false,\"pi\":true}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"tun\",\"tuntap\":{\"bogus\":true}}"));
    assert(!load("{\"id\":\"x\",\"type\":\"tun\",\"address\":\"02:00:00:00:00:10\"}"));
    assert(!load(BR ",{\"id\":\"x\",\"type\":\"tun\",\"master\":\"lmtapbr\"}"));
    assert(!load(BR ",{\"id\":\"x\",\"type\":\"ifb\",\"master\":\"lmtapbr\"}"));
    puts("basic TUN/TAP and IFB: OK");
    return 0;
}
