#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <linux/rtnetlink.h>
#include "kernel/kernel_link.h"
#include "kernel/kernel_netlink.h"

enum scenario {
    OK, DENIED, BAD_ACK, WRONG_SEQ, WRONG_INDEX, TRUNCATED, FOREIGN,
    SHORT_SEND, SILENT, INTERRUPTED, POLL_ERROR, CONTINUOUS
};
static enum scenario mode;
static unsigned sends, closes, polls, receives;
static int64_t now;
static struct nlmsghdr request;

int __wrap_socket(int domain, int type, int protocol);
int __wrap_close(int fd);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *dest, socklen_t destlen);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout);

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC));
    assert(protocol == NETLINK_ROUTE);
    return 123;
}
int __wrap_close(int fd)
{
    assert(fd == 123);
    closes++;
    return 0;
}
int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
    assert(id == CLOCK_MONOTONIC);
    ts->tv_sec = now / 1000;
    ts->tv_nsec = (now % 1000) * 1000000;
    return 0;
}
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *dest, socklen_t destlen)
{
    assert(fd == 123 && flags == MSG_DONTWAIT);
    assert(destlen == sizeof(struct sockaddr_nl) && dest->sa_family == AF_NETLINK);
    request = *(const struct nlmsghdr *)buf;
    sends++;
    return mode == SHORT_SEND ? len - 1 : len;
}
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    assert(fd == 123 && flags == MSG_DONTWAIT && msg->msg_iovlen == 1);
    receives++;
    if (mode == SILENT || mode == INTERRUPTED || mode == POLL_ERROR) {
        errno = EAGAIN;
        return -1;
    }
    if (mode == CONTINUOUS)
        now += 250;
    *(struct sockaddr_nl *)msg->msg_name = (struct sockaddr_nl){
        .nl_family = AF_NETLINK, .nl_pid = mode == FOREIGN ? 42 : 0
    };
    if (mode == TRUNCATED)
        msg->msg_flags |= MSG_TRUNC;
    struct nlmsghdr *nh = msg->msg_iov->iov_base;
    memset(nh, 0, NLMSG_SPACE(sizeof(struct nlmsgerr)));
    nh->nlmsg_seq = request.nlmsg_seq + (mode == WRONG_SEQ);
    if (request.nlmsg_type == RTM_GETLINK) {
        nh->nlmsg_type = RTM_NEWLINK;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
        ((struct ifinfomsg *)NLMSG_DATA(nh))->ifi_index = mode == WRONG_INDEX ? 3 : 2;
    } else {
        nh->nlmsg_type = NLMSG_ERROR;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
        ((struct nlmsgerr *)NLMSG_DATA(nh))->error = mode == DENIED ? -EPERM : mode == BAD_ACK ? 1 : 0;
    }
    return NLMSG_ALIGN(nh->nlmsg_len);
}
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
    assert(count == 1 && fds->fd == 123 && fds->events == POLLIN);
    assert(timeout == NETLINK_TIMEOUT_MS - now);
    polls++;
    if (mode == INTERRUPTED) {
        now += 400;
        errno = EINTR;
        return -1;
    }
    if (mode == POLL_ERROR) {
        fds->revents = POLLERR;
        return 1;
    }
    assert(mode == SILENT);
    now += timeout;
    return 0;
}
static void reset(enum scenario s)
{
    mode = s;
    sends = closes = polls = receives = 0;
    now = 0;
}
static void ack(enum scenario s, int expected)
{
    reset(s);
    struct nlmsghdr nh = {
        .nlmsg_len = sizeof(nh), .nlmsg_type = RTM_NEWLINK,
        .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK, .nlmsg_seq = 7
    };
    assert(kernel_rtnl_ack(&nh) == expected);
    assert(sends == 1 && closes == 1);
}
int main(void)
{
    ack(OK, 0);
    ack(DENIED, -EPERM);
    ack(BAD_ACK, -EPROTO);
    ack(WRONG_SEQ, -EPROTO);
    ack(TRUNCATED, -EMSGSIZE);
    ack(FOREIGN, -EPROTO);
    ack(SHORT_SEND, -EIO);
    assert(!receives && !polls);
    ack(SILENT, -ETIMEDOUT);
    assert(polls == 1);
    ack(INTERRUPTED, -ETIMEDOUT);
    assert(polls == 3);
    ack(POLL_ERROR, -ENOBUFS);
    union { struct nlmsghdr align; char bytes[128]; } reply;
    reset(OK);
    assert(!kernel_rtnl_getlink(2, reply.bytes, sizeof(reply.bytes)));
    reset(WRONG_INDEX);
    assert(kernel_rtnl_getlink(2, reply.bytes, sizeof(reply.bytes)) == -EPROTO);
    reset(CONTINUOUS);
    int64_t deadline = kernel_nl_deadline();
    for (unsigned i = 0; i < 4; i++)
        assert(kernel_nl_recv_until(123, reply.bytes, sizeof(reply.bytes), deadline, NULL) > 0);
    assert(kernel_nl_recv_until(123, reply.bytes, sizeof(reply.bytes), deadline, NULL) == -ETIMEDOUT);
    assert(!polls && receives == 4);
    puts("bounded Netlink waits and reply validation: OK");
    return 0;
}
