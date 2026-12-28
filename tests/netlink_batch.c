#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/netlink.h>
#include "graph.h"
#include "kernel/kernel_netlink.h"
#include "signal/signal_netlink.h"
#include "signal/signal_nl80211.h"
#include "signal/signal_ethtool.h"
#include "signal/signal_batadv.h"

/* A real datagram socket/epoll pair models a continuously readable
 * Netlink source without privileges or a particular kernel driver.
 * Only the receive boundary is mocked, substituting kernel sender info. */
static int test_fd;
static unsigned attempts, received;
static bool interrupt_receive, foreign_sender;

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __wrap_recvfrom(int fd, void *buf, size_t size, int flags,
                        struct sockaddr *addr, socklen_t *addrlen);

static ssize_t receive(void *buf, size_t size, int flags,
                       struct sockaddr_nl *sender)
{
    assert(flags & MSG_DONTWAIT);
    attempts++;
    if (interrupt_receive) {
        errno = EINTR;
        return -1;
    }
    ssize_t n = recv(test_fd, buf, size, flags);
    if (n >= 0) {
        received++;
        *sender = (struct sockaddr_nl){
            .nl_family = AF_NETLINK, .nl_pid = foreign_sender ? 42 : 0,
            .nl_groups = 1
        };
    }
    return n;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    (void)fd;
    assert(msg->msg_iovlen == 1 && msg->msg_namelen == sizeof(struct sockaddr_nl));
    return receive(msg->msg_iov->iov_base, msg->msg_iov->iov_len,
                   flags, msg->msg_name);
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t size, int flags,
                        struct sockaddr *addr, socklen_t *addrlen)
{
    (void)fd;
    assert(*addrlen == sizeof(struct sockaddr_nl));
    return receive(buf, size, flags, (struct sockaddr_nl *)addr);
}

static void rtnl(struct graph *g)
{
    bool link_activity = true;
    assert(!signal_netlink_handle(g, &link_activity) && !link_activity);
}

static void wifi(struct graph *g)
{
    assert(!signal_nl80211_handle(g));
}

static void enqueue(int fd, unsigned count)
{
    /* Multiple complete messages per datagram, including the last one. */
    const struct nlmsghdr data[2] = {
        { .nlmsg_len = NLMSG_HDRLEN, .nlmsg_type = NLMSG_NOOP },
        { .nlmsg_len = NLMSG_HDRLEN, .nlmsg_type = NLMSG_NOOP }
    };
    for (unsigned i = 0; i < count; i++)
        assert(send(fd, data, sizeof(data), 0) == sizeof(data));
}

static void test_source(struct graph *g, void (*handle)(struct graph *),
                        bool generic)
{
    int queue[2], control[2];
    assert(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, queue));
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, control));
    test_fd = queue[0];
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    assert(epfd >= 0);
    struct epoll_event event = { .events = EPOLLIN, .data.fd = queue[0] };
    assert(!epoll_ctl(epfd, EPOLL_CTL_ADD, queue[0], &event));
    event.data.fd = control[0];
    assert(!epoll_ctl(epfd, EPOLL_CTL_ADD, control[0], &event));

    /* More than one batch already available: return to epoll even when
     * EAGAIN has not occurred, and preserve the remainder in the socket. */
    enqueue(queue[1], NETLINK_EVENT_BATCH_MAX + 3);
    assert(write(control[1], "x", 1) == 1);
    struct epoll_event events[2];
    assert(epoll_wait(epfd, events, 2, 0) == 2);
    attempts = received = 0;
    handle(g);
    assert(attempts == NETLINK_EVENT_BATCH_MAX && received == attempts);

    /* A different ready client can run before the next Netlink batch. */
    char byte;
    assert(read(control[0], &byte, 1) == 1 && byte == 'x');
    assert(epoll_wait(epfd, events, 2, 0) == 1 && events[0].data.fd == queue[0]);
    attempts = received = 0;
    handle(g);
    assert(attempts == 4 && received == 3); /* three datagrams, then EAGAIN */
    assert(epoll_wait(epfd, events, 2, 0) == 0);

    /* EINTR cannot make a dispatch unbounded. The RTNL path yields on
     * its first EINTR; the Generic Netlink paths retry within the budget. */
    enqueue(queue[1], 1);
    attempts = received = 0;
    interrupt_receive = true;
    handle(g);
    interrupt_receive = false;
    assert(attempts == (generic ? NETLINK_EVENT_BATCH_MAX : 1) && !received);
    assert(epoll_wait(epfd, events, 2, 0) == 1);
    attempts = received = 0;
    handle(g);
    assert(attempts == 2 && received == 1);

    if (generic) {
        /* Even ignored non-kernel datagrams consume the batch budget. */
        enqueue(queue[1], NETLINK_EVENT_BATCH_MAX + 1);
        foreign_sender = true;
        attempts = received = 0;
        handle(g);
        assert(attempts == NETLINK_EVENT_BATCH_MAX && received == attempts);
        assert(epoll_wait(epfd, events, 2, 0) == 1);
        attempts = received = 0;
        handle(g);
        foreign_sender = false;
        assert(attempts == 2 && received == 1);
    }
    assert(epoll_wait(epfd, events, 2, 0) == 0);
    close(epfd);
    close(queue[0]);
    close(queue[1]);
    close(control[0]);
    close(control[1]);
}

int main(void)
{
    struct graph *g = graph_create();
    assert(g);
    test_source(g, rtnl, false);
    test_source(g, wifi, true);
    test_source(g, signal_ethtool_handle, true);
    test_source(g, signal_batadv_handle, true);
    graph_destroy(g);
    puts("bounded RTNL/nl80211/ethtool/BATMAN event batches: OK");
    return 0;
}
