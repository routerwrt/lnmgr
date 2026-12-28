#include <errno.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include "kernel_netlink.h"

static int64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -errno;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int64_t kernel_nl_deadline(void)
{
    int64_t now = now_ms();
    return now < 0 ? now : now + NETLINK_TIMEOUT_MS;
}

/* Return a complete kernel datagram, never silently accept truncation. */
ssize_t kernel_nl_recv(int fd, void *buf, size_t size, uint32_t *groups)
{
    struct sockaddr_nl sender = {0};
    struct iovec iov = { .iov_base = buf, .iov_len = size };
    struct msghdr msg = { .msg_name = &sender, .msg_namelen = sizeof(sender),
                          .msg_iov = &iov, .msg_iovlen = 1 };
    ssize_t len = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (len < 0)
        return -errno;
    if ((msg.msg_flags & MSG_TRUNC) || (size_t)len > size)
        return -EMSGSIZE;
    if (!len || msg.msg_namelen != sizeof(sender) ||
        sender.nl_family != AF_NETLINK || sender.nl_pid != 0)
        return -EPROTO;
    if (groups)
        *groups = sender.nl_groups;
    return len;
}

ssize_t kernel_nl_recv_until(int fd, void *buf, size_t size, int64_t deadline, uint32_t *groups)
{
    for (;;) {
        int64_t now = now_ms();
        if (now < 0)
            return now;
        if (now >= deadline)
            return -ETIMEDOUT;
        ssize_t len = kernel_nl_recv(fd, buf, size, groups);
        if (len == -EINTR)
            continue;
        if (len != -EAGAIN && len != -EWOULDBLOCK)
            return len;

        now = now_ms();
        if (now < 0)
            return now;
        if (now >= deadline)
            return -ETIMEDOUT;
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int ready = poll(&pfd, 1, (int)(deadline - now));
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            return -errno;
        if (!ready)
            return -ETIMEDOUT;
        if (pfd.revents & POLLNVAL)
            return -EBADF;
        if (!(pfd.revents & POLLIN))
            return pfd.revents & POLLERR ? -ENOBUFS : -EIO;
    }
}
