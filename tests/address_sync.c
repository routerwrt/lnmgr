/* Exercise the complete RTNL dump/notification path with kernel datagrams. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "graph.h"
#include "signal/signal_netlink.h"
#include "signal/signal_address.h"

static union { struct nlmsghdr align; char bytes[2048]; } queue;
static size_t queued;
static int pair[2];
static bool lost, missing, interrupt_once;
static unsigned int getlinks, getaddrs;
static const char *name = "wan";
static const char *v4 = "192.0.2.1";

int __wrap_socket(int domain, int type, int protocol);
int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len);
int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == SOCK_RAW && protocol == NETLINK_ROUTE);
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
    assert(nl->nl_groups == (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR));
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

static void queue_link(uint32_t seq)
{
    struct nlmsghdr *nh = message(RTM_NEWLINK, seq, sizeof(struct ifinfomsg));
    struct ifinfomsg *ifi = NLMSG_DATA(nh);
    ifi->ifi_index = 2;
    ifi->ifi_flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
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

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    (void)flags;
    const struct nlmsghdr *nh = buf;
    assert(fd == pair[0] && !queued && nh->nlmsg_len == len);
    if (nh->nlmsg_type == RTM_GETLINK) {
        getlinks++;
        if (!missing)
            queue_link(nh->nlmsg_seq);
    } else {
        assert(nh->nlmsg_type == RTM_GETADDR);
        getaddrs++;
        if (!missing) {
            addr(RTM_NEWADDR, nh->nlmsg_seq, AF_INET, v4, RT_SCOPE_UNIVERSE, 0);
            addr(RTM_NEWADDR, nh->nlmsg_seq, AF_INET6, "fd00::1",
                 RT_SCOPE_UNIVERSE, IFA_F_TENTATIVE);
        }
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
    memset(msg->msg_name, 0, sizeof(struct sockaddr_nl));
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

    /* Address-only events need neither another dump nor Wi-Fi sync. */
    addr(RTM_NEWADDR, 0, AF_INET, "192.0.2.2", RT_SCOPE_UNIVERSE, 0);
    addr(RTM_DELADDR, 0, AF_INET, "192.0.2.1", RT_SCOPE_UNIVERSE, 0);
    bool link_activity = true;
    assert(signal_netlink_handle(g, &link_activity) && !link_activity);
    expect_v4(wan, "192.0.2.2/24");
    assert(getlinks == 1 && getaddrs == 2);

    /* Recovery after an overrun removes addresses no longer in the dump. */
    uint32_t link_epoch = wan->link_epoch, address_epoch = wan->address_epoch;
    lost = true;
    v4 = "192.0.2.3";
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    expect_v4(wan, "192.0.2.3/24");
    assert(wan->link_known && wan->address_known &&
           wan->link_epoch != link_epoch && wan->address_epoch != address_epoch);
    assert(getlinks == 2 && getaddrs == 3);

    /* Rename transfers observations to the configured new name, not the
     * existing address list of the old name. */
    name = "usb-eth";
    queue_link(0);
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(!wan->kernel_present && !wan->observed_addresses);
    assert(wan->link_known && wan->address_known && usb->link_known && usb->address_known);
    expect_v4(usb, "192.0.2.3/24");
    assert(getlinks == 2 && getaddrs == 4);

    /* A missed link deletion also invalidates its address readiness. */
    lost = missing = true;
    assert(signal_netlink_handle(g, &link_activity) && link_activity);
    assert(!usb->kernel_present && !usb->observed_addresses &&
           !signal_address_ready(usb, AF_INET6));
    assert(usb->link_known && usb->address_known);
    signal_netlink_close();
    close(pair[1]);
    graph_destroy(g);
    puts("RTNL address snapshot and resync: OK");
    return 0;
}
