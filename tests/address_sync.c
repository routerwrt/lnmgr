/* Exercise the complete RTNL dump/notification path with kernel datagrams. */
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "graph.h"
#include "signal/signal_netlink.h"
#include "signal/signal_address.h"
#include "signal/signal_route.h"
#include "kernel/kernel_bond.h"
#include "bond_message.h"
#include "macipvlan_message.h"
#include "vrf_message.h"
#include "kernel/kernel_macipvlan.h"

static union { struct nlmsghdr align; char bytes[2048]; } queue;
static size_t queued;
static int pair[2];
static bool lost, missing, interrupt_once, interleaved_delete;
static unsigned int getlinks, getaddrs, getroutes;
static unsigned int timeout_type;
static uint32_t abandoned_seq, mock_groups;

int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
    assert(count == 1 && fds[0].fd == pair[0] && timeout > 0 && timeout <= 1000);
    return 0;
}
static const char *gateway = "192.0.2.254";
static const char *name = "wan";
static const char *v4 = "192.0.2.1";

int __wrap_socket(int domain, int type, int protocol);
int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) && protocol == NETLINK_ROUTE);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    return pair[0];
}

int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len)
{
    (void)value; (void)len;
    assert(fd == pair[0] && level == SOL_SOCKET && opt == SO_RCVBUF);
    return 0;
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    const struct sockaddr_nl *nl = (const struct sockaddr_nl *)addr;
    assert(fd == pair[0] && len == sizeof(*nl));
    assert(nl->nl_groups == (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
                            RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_IPV6_IFINFO));
    return 0;
}

static struct nlmsghdr *message(unsigned int type, uint32_t seq, size_t size)
{
    struct nlmsghdr *nh = (void *)(queue.bytes + queued);
    memset(nh, 0, NLMSG_SPACE(size));
    nh->nlmsg_type = type;
    nh->nlmsg_seq = seq;
    nh->nlmsg_flags = seq ? NLM_F_MULTI : 0;
    nh->nlmsg_len = NLMSG_LENGTH(size);
    return nh;
}

static void attr(struct nlmsghdr *nh, int type, const void *data, size_t len)
{
    struct rtattr *a = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

static void finish(struct nlmsghdr *nh)
{
    queued += NLMSG_ALIGN(nh->nlmsg_len);
    assert(queued <= sizeof(queue.bytes));
}

static bool bond_dump, bond_query_error, ipvlan_dump, vrf_dump;
static uint32_t vrf_table = 1000;

static void queue_vrf(uint32_t seq, const char *ifname, uint32_t index,
                      uint32_t master, const char *kind, const char *slave,
                      uint32_t table)
{
    struct nlmsghdr *nh = message(RTM_NEWLINK, seq, sizeof(struct ifinfomsg));
    vrf_test_message(nh, ifname, index, master, kind, slave, table);
    finish(nh);
}
static uint16_t ipvlan_mode = IPVLAN_MODE_L2, ipvlan_flags;

static void queue_ipvlan(uint32_t seq, const char *ifname, unsigned int index)
{
    struct nlmsghdr *nh = message(RTM_NEWLINK, seq, sizeof(struct ifinfomsg));
    macipvlan_test_message(nh, ifname, index, 99, "ipvlan",
                           ipvlan_mode, ipvlan_flags, 3, false);
    finish(nh);
}
static unsigned int targeted_bond_gets;
static uint8_t bond_mode = 1;
static uint32_t active_member = 1001;
static uint16_t ad_ports = 2;

int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size);
int __wrap_kernel_rtnl_getlink(int index, void *buf, size_t size)
{
    assert(bond_dump && index == 2 && size >= 512);
    targeted_bond_gets++;
    if (bond_query_error)
        return -EIO;
    memset(buf, 0, size);
    bond_test_message(buf, name, index, bond_mode, active_member, ad_ports);
    return 0;
}

static void queue_member(unsigned int index, unsigned int master)
{
    struct nlmsghdr *nh = message(RTM_NEWLINK, 0, sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = index;
    const char *member = index == 1001 ? "member1" : "member2";
    attr(nh, IFLA_IFNAME, member, strlen(member) + 1);
    if (master)
        attr(nh, IFLA_MASTER, &master, sizeof(master));
    finish(nh);
}

static uint32_t mtu = 1500;
static const char *alias = "WAN";
static uint8_t mac[6] = {2, 0, 0, 0, 0, 1};

static void queue_link(uint32_t seq)
{
    if (vrf_dump) {
        queue_vrf(seq, name, 2, 99, NULL, "vrf", 0);
        queue_vrf(seq, "external-vrf", 99, 0, "vrf", NULL, vrf_table);
        return;
    }
    if (ipvlan_dump) {
        queue_ipvlan(seq, name, 2);
        return;
    }
    struct nlmsghdr *nh = message(RTM_NEWLINK, seq, sizeof(struct ifinfomsg));
    if (bond_dump) {
        bond_test_message(nh, name, 2, bond_mode, active_member, ad_ports);
        finish(nh);
        return;
    }
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = 2;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    attr(nh, IFLA_MTU, &mtu, sizeof(mtu));
    attr(nh, IFLA_ADDRESS, mac, sizeof(mac));
    if (alias)
        attr(nh, IFLA_IFALIAS, alias, strlen(alias) + 1);
    finish(nh);
}

static void addr(unsigned int type, uint32_t seq, int family, const char *ip,
                 unsigned int scope, uint32_t flags)
{
    struct nlmsghdr *nh = message(type, seq, sizeof(struct ifaddrmsg));
    struct ifaddrmsg *ifa = NLMSG_DATA(nh);
    ifa->ifa_index = 2;
    ifa->ifa_family = family;
    ifa->ifa_prefixlen = family == AF_INET ? 24 : 64;
    ifa->ifa_scope = scope;
    uint8_t bytes[16];
    assert(inet_pton(family, ip, bytes) == 1);
    attr(nh, IFA_ADDRESS, bytes, family == AF_INET ? 4 : 16);
    attr(nh, IFA_FLAGS, &flags, sizeof(flags));
    finish(nh);
}

static void route(unsigned int type, uint32_t seq, int family,
                  const char *via, uint32_t table, uint32_t metric)
{
    struct nlmsghdr *nh = message(type, seq, sizeof(struct rtmsg));
    struct rtmsg *m = NLMSG_DATA(nh);
    m->rtm_family = family;
    m->rtm_type = RTN_UNICAST;
    m->rtm_protocol = RTPROT_STATIC;
    m->rtm_table = table <= 255 ? table : RT_TABLE_UNSPEC;
    uint32_t index = 2;
    uint8_t bytes[16] = {0};
    assert(inet_pton(family, via, bytes) == 1);
    attr(nh, RTA_GATEWAY, bytes, family == AF_INET ? 4 : 16);
    attr(nh, RTA_OIF, &index, sizeof(index));
    attr(nh, RTA_PRIORITY, &metric, sizeof(metric));
    attr(nh, RTA_TABLE, &table, sizeof(table));
    finish(nh);
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    (void)flags;
    const struct nlmsghdr *nh = buf;
    assert(fd == pair[0] && !queued && nh->nlmsg_len == len);
    if (nh->nlmsg_type == RTM_GETLINK) {
        getlinks++;
        if (!missing)
            queue_link(nh->nlmsg_seq);
    } else if (nh->nlmsg_type == RTM_GETADDR) {
        getaddrs++;
        if (!missing) {
            addr(RTM_NEWADDR, nh->nlmsg_seq, AF_INET, v4, RT_SCOPE_UNIVERSE, 0);
            addr(RTM_NEWADDR, nh->nlmsg_seq, AF_INET6, "fd00::1",
                 RT_SCOPE_UNIVERSE, IFA_F_TENTATIVE);
        }
    } else {
        assert(nh->nlmsg_type == RTM_GETROUTE);
        getroutes++;
        if (!missing) {
            if (interleaved_delete) {
                /* Delete arrives before a stale row in the same dump. */
                route(RTM_DELROUTE, 0, AF_INET, "192.0.2.200", RT_TABLE_MAIN, 900);
                route(RTM_NEWROUTE, nh->nlmsg_seq, AF_INET, "192.0.2.200", RT_TABLE_MAIN, 900);
                interleaved_delete = false;
            }
            route(RTM_NEWROUTE, nh->nlmsg_seq, AF_INET, gateway, vrf_dump ? vrf_table : RT_TABLE_MAIN, 100);
            route(RTM_NEWROUTE, nh->nlmsg_seq, AF_INET6, "fe80::1", vrf_dump ? vrf_table : RT_TABLE_MAIN, 1024);
        }
    }
    if (timeout_type == nh->nlmsg_type) {
        timeout_type = 0;
        abandoned_seq = nh->nlmsg_seq;
        return len;
    }
    struct nlmsghdr *done = message(NLMSG_DONE, nh->nlmsg_seq, sizeof(int));
    if (interrupt_once && nh->nlmsg_type == RTM_GETADDR) {
        done->nlmsg_flags |= NLM_F_DUMP_INTR;
        interrupt_once = false;
    }
    finish(done);
    /* Multicast update after DONE in the same datagram must not be lost. */
    if (!missing && nh->nlmsg_type == RTM_GETADDR)
        addr(RTM_NEWADDR, 0, AF_INET6, "fd00::1", RT_SCOPE_UNIVERSE, 0);
    return len;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    (void)flags;
    assert(fd == pair[0]);
    if (lost) {
        lost = false;
        errno = ENOBUFS;
        return -1;
    }
    if (!queued) {
        errno = EAGAIN;
        return -1;
    }
    assert(msg->msg_iovlen == 1 && msg->msg_iov->iov_len >= queued);
    memcpy(msg->msg_iov->iov_base, queue.bytes, queued);
    *(struct sockaddr_nl *)msg->msg_name = (struct sockaddr_nl){ .nl_family = AF_NETLINK, .nl_groups = mock_groups };
    mock_groups = 0;
    size_t len = queued;
    queued = 0;
    return len;
}

static void expect_v4(struct node *n, const char *expected)
{
    assert(signal_address_ready(n, AF_INET));
    char text[IP_ADDRESS_TEXT_SIZE];
    assert(n->observed_addresses &&
           ip_address_format(&n->observed_addresses->local, text, sizeof(text)) == 0);
    assert(!strcmp(text, expected));
    assert(n->observed_addresses->next &&
           n->observed_addresses->next->local.family == AF_INET6);
}

int main(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    struct node *usb = graph_add_node(g, "usb-eth", KIND_LINK_ETHERNET);
    assert(wan && usb);
    wan->enabled = usb->enabled = true;
    assert(!wan->link_known && !usb->link_known &&
           !wan->address_known && !usb->address_known);
    assert(signal_netlink_fd() >= 0);
    interrupt_once = true;
    assert(signal_netlink_sync(g) == 0);
    assert(getlinks == 1 && getaddrs == 2);
    assert(wan->link_known && wan->address_known && wan->kernel_present);
    assert(usb->link_known && usb->address_known && !usb->kernel_present);
    expect_v4(wan, "192.0.2.1/24");
    assert(signal_address_ready(wan, AF_INET6));
    assert(getroutes == 1 && wan->route_known && usb->route_known);
    assert(signal_route_default(wan, AF_INET) && signal_route_default(wan, AF_INET6));
    assert(!signal_route_default(usb, AF_INET));
    /* Attributes arrive in the existing initial dump and ordinary multicast
     * messages. Neither changes nor repeats require any further dumps. */
    assert(wan->link_mtu_known && wan->link_mtu == 1500 &&
           wan->link_address_known && wan->link_address[5] == 1 &&
           wan->link_alias_known && !strcmp(wan->link_alias, "WAN"));
    bool link_activity = true;
    uint32_t attrs_revision = wan->link_attr_revision;
    queue_link(0);
    assert(!signal_netlink_handle(g, &link_activity) && link_activity);
    assert(wan->link_attr_revision == attrs_revision);
    mtu = 1400;
    mac[5] = 2;
    alias = "Manual WAN";
    queue_link(0);
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(wan->link_attr_revision != attrs_revision &&
           wan->link_mtu == 1400 && wan->link_address[5] == 2 &&
           !strcmp(wan->link_alias, alias));
    assert(getlinks == 1 && getaddrs == 2 && getroutes == 1);

    /* Duplicate notifications do not trigger another snapshot or revision. */
    uint32_t revision = wan->route_revision;
    route(RTM_NEWROUTE, 0, AF_INET, gateway, RT_TABLE_MAIN, 100);
    assert(!signal_netlink_handle(g, &link_activity) && !link_activity);
    assert(getroutes == 1 && wan->route_revision == revision);
    /* Route replace can change the gateway without a DELROUTE. */
    gateway = "192.0.2.253";
    route(RTM_NEWROUTE, 0, AF_INET, gateway, RT_TABLE_MAIN, 100);
    assert(signal_netlink_handle(g, &link_activity) && !link_activity);
    assert(getroutes == 2 && wan->route_revision != revision);
    const struct observed_route *r = wan->observed_routes;
    char via[INET_ADDRSTRLEN];
    assert(r && r->next && !r->next->next);
    assert(inet_ntop(AF_INET, r->route.via, via, sizeof(via)) && !strcmp(via, gateway));
    /* Ordinary route additions/deletions neither dump nor query Wi-Fi. */
    route(RTM_NEWROUTE, 0, AF_INET, gateway, 1234, 200);
    assert(signal_netlink_handle(g, &link_activity) && !link_activity);
    route(RTM_DELROUTE, 0, AF_INET, gateway, 1234, 200);
    assert(signal_netlink_handle(g, &link_activity) && !link_activity);
    assert(getroutes == 2);

    /* Address-only events need neither another dump nor Wi-Fi sync. */
    addr(RTM_NEWADDR, 0, AF_INET, "192.0.2.2", RT_SCOPE_UNIVERSE, 0);
    addr(RTM_DELADDR, 0, AF_INET, "192.0.2.1", RT_SCOPE_UNIVERSE, 0);
    assert(signal_netlink_handle(g, &link_activity) && !link_activity);
    expect_v4(wan, "192.0.2.2/24");
    assert(getlinks == 1 && getaddrs == 2);

    /* Recovery after an overrun removes addresses no longer in the dump. */
    uint32_t link_epoch = wan->link_epoch, address_epoch = wan->address_epoch;
    lost = true;
    v4 = "192.0.2.3";
    mtu = 1300;
    alias = NULL;
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    expect_v4(wan, "192.0.2.3/24");
    assert(wan->link_mtu_known && wan->link_mtu == 1300 &&
           wan->link_alias_known && !wan->link_alias);
    assert(wan->link_known && wan->address_known &&
           wan->link_epoch != link_epoch && wan->address_epoch != address_epoch);
    assert(getlinks == 2 && getaddrs == 3 && getroutes == 3);

    /* Rename transfers observations to the configured new name, not the
     * existing address list of the old name. */
    name = "usb-eth";
    queue_link(0);
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(!wan->kernel_present && !wan->observed_addresses &&
           !wan->link_mtu_known && !wan->link_address_known &&
           !wan->link_alias_known && !wan->link_alias);
    assert(usb->link_mtu_known && usb->link_mtu == 1300);
    assert(wan->link_known && wan->address_known && usb->link_known && usb->address_known);
    expect_v4(usb, "192.0.2.3/24");
    assert(getlinks == 2 && getaddrs == 4 && getroutes == 4);
    assert(!wan->observed_routes && signal_route_default(usb, AF_INET));

    /* A missed link deletion also invalidates its address readiness. */
    lost = missing = true;
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(!usb->kernel_present && !usb->observed_addresses &&
           !signal_address_ready(usb, AF_INET6));
    assert(usb->link_known && usb->address_known &&
           !usb->link_mtu_known && !usb->link_alias_known);
    assert(usb->route_known && !usb->observed_routes);

    /* A deletion for a not-yet-seen route must not be resurrected by
     * an interleaved stale dump record. The second snapshot settles it. */
    unsigned int before = getroutes;
    missing = false;
    interleaved_delete = true;
    queue_link(0);
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(getroutes == before + 2 && usb->route_known);
    assert(usb->observed_routes && usb->observed_routes->next &&
           !usb->observed_routes->next->next);
    signal_netlink_close();
    close(pair[1]);
    graph_destroy(g);
    puts("RTNL address snapshot and resync: OK");

    /* Realistic member-only multicast updates: no bond carrier edge.
     * Even ports outside the graph trigger one targeted read per batch. */
    g = graph_create();
    assert(g);
    name = "bond-test";
    struct node *bond = graph_add_node(g, name, KIND_L2_BOND);
    assert(bond);
    bond->enabled = true;
    bond_dump = true;
    assert(signal_netlink_fd() >= 0);
    assert(!signal_netlink_sync(g));
    assert(bond->bond_observed && bond->bond_observed->active_slave_ifindex == 1001);
    assert(targeted_bond_gets == 0);
    unsigned int full_gets = getlinks;
    active_member = 1002;
    queue_member(1001, 2);
    queue_member(1002, 2);
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(bond->bond_observed->active_slave_ifindex == 1002 &&
           targeted_bond_gets == 1 && getlinks == full_gets);
    queue_member(1002, 2);
    assert(!signal_netlink_handle(g, &link_activity) && link_activity);
    assert(targeted_bond_gets == 2);
    queue_member(1001, 99);
    assert(!signal_netlink_handle(g, &link_activity) && link_activity);
    assert(targeted_bond_gets == 2);

    /* Full master multicast data does not require the targeted read. */
    bond_mode = 4;
    active_member = 0;
    queue_link(0);
    assert(signal_netlink_handle(g, &link_activity));
    assert(bond->bond_observed->ad_value[BOND_AD_NUM_PORTS] == 2 &&
           targeted_bond_gets == 2);
    ad_ports = 1;
    queue_member(1001, 2);
    assert(signal_netlink_handle(g, &link_activity));
    assert(bond->bond_observed->ad_value[BOND_AD_NUM_PORTS] == 1 &&
           targeted_bond_gets == 3 && getlinks == full_gets);
    bond_query_error = true;
    queue_member(1001, 2);
    assert(signal_netlink_handle(g, &link_activity) && !bond->bond_observed);
    bond_query_error = false;
    queue_member(1001, 2);
    assert(signal_netlink_handle(g, &link_activity) && bond->bond_observed);
    lost = true;
    ad_ports = 2;
    assert(signal_netlink_handle(g, &link_activity));
    assert(bond->bond_observed->ad_value[BOND_AD_NUM_PORTS] == 2);
    signal_netlink_close();
    close(pair[1]);
    graph_destroy(g);
    puts("RTNL bond member refresh: OK");

    /* Initial and recovery dumps carry the type data. An unmanaged
     * sibling notification supplies the shared settings with no extra
     * GETLINK, not even a targeted query. */
    g = graph_create();
    assert(g);
    name = "ipvlan-test";
    struct node *ip = graph_add_node(g, name, KIND_LINK_IPVLAN);
    assert(ip);
    ip->enabled = true;
    bond_dump = false;
    ipvlan_dump = true;
    assert(signal_netlink_fd() >= 0);
    assert(!signal_netlink_sync(g));
    assert(ip->macipvlan_observed && ip->macipvlan_observed->attrs.mode_set &&
           ip->macipvlan_observed->attrs.mode == IPVLAN_MODE_L2 &&
           ip->macipvlan_observed->attrs.flags_set &&
           !ip->macipvlan_observed->attrs.flags &&
           ip->macipvlan_observed->parent_ifindex == 99);
    full_gets = getlinks;
    unsigned int address_gets = getaddrs, route_gets = getroutes;
    ipvlan_mode = IPVLAN_MODE_L3;
    ipvlan_flags = IPVLAN_F_PRIVATE;
    queue_ipvlan(0, "unmanaged", 42);
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(ip->macipvlan_observed->attrs.mode == IPVLAN_MODE_L3 &&
           ip->macipvlan_observed->attrs.flags == IPVLAN_F_PRIVATE);
    queue_ipvlan(0, "unmanaged", 42);
    assert(!signal_netlink_handle(g, &link_activity) && link_activity);
    assert(getlinks == full_gets && getaddrs == address_gets && getroutes == route_gets);
    lost = true;
    ipvlan_mode = IPVLAN_MODE_L3S;
    ipvlan_flags = IPVLAN_F_VEPA;
    assert(signal_netlink_handle(g, &link_activity));
    assert(ip->macipvlan_observed->attrs.mode == IPVLAN_MODE_L3S &&
           ip->macipvlan_observed->attrs.flags == IPVLAN_F_VEPA);
    missing = true;
    assert(!signal_netlink_sync(g));
    assert(!ip->macipvlan_observed && !ip->kernel_present);
    signal_netlink_close();
    close(pair[1]);
    graph_destroy(g);
    puts("RTNL macvlan/ipvlan snapshot and shared port observation: OK");
    /* Untracked VRFs resolve even when their member precedes them in
     * the link dump. No extra targeted read or full dump on live updates. */
    g = graph_create();
    assert(g);
    name = "vrf-port";
    struct node *port = graph_add_node(g, name, KIND_LINK_ETHERNET);
    assert(port);
    port->enabled = true;
    missing = ipvlan_dump = false;
    vrf_dump = true;
    assert(signal_netlink_fd() >= 0);
    assert(!signal_netlink_sync(g));
    assert(g->vrf_cache_complete && port->vrf_ifindex == 99 &&
           port->vrf_table == 1000 && signal_route_default(port, AF_INET) &&
           signal_route_default(port, AF_INET6));
    full_gets = getlinks;
    address_gets = getaddrs;
    route_gets = getroutes;
    /* A detached member selects main, not the configured or previous VRF. */
    queue_vrf(0, name, 2, 0, NULL, NULL, 0);
    assert(signal_netlink_handle(g, &link_activity));
    assert(!port->vrf_ifindex && !signal_route_default(port, AF_INET));
    queue_vrf(0, name, 2, 99, NULL, "vrf", 0);
    assert(signal_netlink_handle(g, &link_activity));
    assert(port->vrf_table == 1000 && signal_route_default(port, AF_INET));
    queue_vrf(0, "external-vrf", 99, 0, "vrf", NULL, 1000);
    assert(!signal_netlink_handle(g, &link_activity));
    assert(getlinks == full_gets && getaddrs == address_gets && getroutes == route_gets);
    lost = true;
    vrf_table = 2000;
    assert(signal_netlink_handle(g, &link_activity));
    assert(port->vrf_table == 2000 && signal_route_default(port, AF_INET) &&
           signal_route_default(port, AF_INET6));
    missing = true;
    assert(!signal_netlink_sync(g));
    assert(!g->observed_vrfs && !port->kernel_present && !port->vrf_ifindex);
    signal_netlink_close();
    close(pair[1]);
    graph_destroy(g);
    puts("RTNL VRF snapshot and recovery: OK");

    g = graph_create();
    name = "timeout-test";
    missing = vrf_dump = false;
    wan = graph_add_node(g, name, KIND_LINK_ETHERNET);
    assert(wan && signal_netlink_fd() >= 0);
    timeout_type = RTM_GETLINK;
    assert(signal_netlink_sync(g) < 0);
    assert(!wan->link_known && !wan->address_known && !wan->route_known);
    assert(signal_netlink_handle(g, &link_activity));
    assert(wan->link_known && wan->address_known && wan->route_known);
    /* Late unicast data is stale, even without NLM_F_MULTI. */
    queue_link(abandoned_seq);
    queue.align.nlmsg_flags = 0;
    ((struct ifinfomsg *)NLMSG_DATA(&queue.align))->ifi_flags = 0;
    assert(!signal_netlink_handle(g, &link_activity));
    assert(!link_activity);
    /* Actual multicast can carry the initiating request's sequence. */
    queue_link(abandoned_seq);
    queue.align.nlmsg_flags = 0;
    ((struct ifinfomsg *)NLMSG_DATA(&queue.align))->ifi_flags = 0;
    mock_groups = RTMGRP_LINK;
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    timeout_type = RTM_GETADDR;
    assert(signal_netlink_sync(g) < 0 && !wan->address_known);
    assert(signal_netlink_handle(g, &link_activity) && wan->address_known);
    timeout_type = RTM_GETROUTE;
    assert(signal_netlink_sync(g) < 0 && !wan->route_known);
    assert(signal_netlink_handle(g, &link_activity) && wan->route_known);
    signal_netlink_close();
    close(pair[1]);
    graph_destroy(g);
    puts("RTNL bounded dumps and late reply isolation: OK");
    return 0;
}
