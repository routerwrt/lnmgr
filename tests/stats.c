#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "graph.h"
#include "socket.h"
#include "kernel/kernel_stats.h"

/* Exercise the real rtnetlink request/parser and socket protocol without
 * requiring a live interface or privileges. */
enum { STATS_FD = 9000 };
enum response { NORMAL, INTERRUPTED, TRUNCATED, TIMEOUT, FAILED };
static enum response response;
static unsigned requests, receives, closes;
static char selected[64];
static uint32_t seq;
static bool dump;

int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                     const struct sockaddr *addr, socklen_t addrlen);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_close(int fd);
int __real_close(int fd);

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_NETLINK && protocol == NETLINK_ROUTE);
    assert(type == (SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC));
    receives = 0;
    return STATS_FD;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                     const struct sockaddr *addr, socklen_t addrlen)
{
    (void)flags;
    assert(fd == STATS_FD && addrlen == sizeof(struct sockaddr_nl));
    assert(((const struct sockaddr_nl *)addr)->nl_pid == 0);
    const struct nlmsghdr *nh = buf;
    assert(nh->nlmsg_type == RTM_GETLINK && nh->nlmsg_len == len);
    assert(nh->nlmsg_flags & NLM_F_REQUEST);
    seq = nh->nlmsg_seq;
    dump = (nh->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    selected[0] = 0;
    if (!dump) {
        const struct ifinfomsg *ifi = NLMSG_DATA(nh);
        const struct rtattr *rta = IFLA_RTA(ifi);
        assert(rta->rta_type == IFLA_IFNAME);
        assert(RTA_PAYLOAD(rta) <= sizeof(selected));
        strcpy(selected, RTA_DATA(rta));
    }
    requests++;
    return (ssize_t)len;
}

int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
    assert(n == 1 && fds[0].fd == STATS_FD && timeout > 0 && timeout <= 1000);
    fds[0].revents = POLLIN;
    return response == TIMEOUT ? 0 : 1;
}

static void attr(struct nlmsghdr *nh, unsigned type, const void *data, size_t len)
{
    struct rtattr *rta = (void *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

static size_t link_message(void *buf, const char *name, bool wide)
{
    struct nlmsghdr *nh = buf;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    nh->nlmsg_type = RTM_NEWLINK;
    nh->nlmsg_seq = seq;
    nh->nlmsg_flags = dump ? NLM_F_MULTI : 0;
    attr(nh, IFLA_IFNAME, name, strlen(name) + 1);
    struct link_stats stats = {
        .rx_packets = UINT64_C(4294967297), .tx_packets = 42,
        .rx_bytes = UINT64_C(9223372036854775808), .tx_bytes = UINT64_MAX,
        .rx_errors = 1, .tx_errors = 2, .rx_dropped = 3, .tx_dropped = 4,
    };
    if (wide)
        attr(nh, IFLA_STATS64, &stats, sizeof(stats));
    else {
        struct rtnl_link_stats legacy = { .rx_packets = 123 };
        attr(nh, IFLA_STATS, &legacy, sizeof(legacy));
    }
    return NLMSG_ALIGN(nh->nlmsg_len);
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
    (void)flags;
    assert(fd == STATS_FD && msg->msg_iovlen == 1);
    if (response == TIMEOUT) {
        errno = EAGAIN;
        return -1;
    }
    struct sockaddr_nl *sender = msg->msg_name;
    *sender = (struct sockaddr_nl){ .nl_family = AF_NETLINK };
    msg->msg_namelen = sizeof(*sender);
    msg->msg_flags = response == TRUNCATED ? MSG_TRUNC : 0;
    void *buf = msg->msg_iov[0].iov_base;
    memset(buf, 0, msg->msg_iov[0].iov_len);
    struct nlmsghdr *nh = buf;
    nh->nlmsg_seq = seq;
    unsigned index = receives++;
    if (response == FAILED || (!dump && !strcmp(selected, "absent"))) {
        nh->nlmsg_type = NLMSG_ERROR;
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
        ((struct nlmsgerr *)NLMSG_DATA(nh))->error =
            response == FAILED ? -EIO : -ENODEV;
        return nh->nlmsg_len;
    }
    if (!dump)
        return link_message(buf, selected, strcmp(selected, "legacy") != 0);
    if (!index) {
        size_t len = link_message(buf, "wan", true);
        len += link_message((char *)buf + len, "legacy", false);
        len += link_message((char *)buf + len, "untracked", true);
        len += link_message((char *)buf + len, "service", true);
        return (ssize_t)len;
    }
    assert(index == 1);
    nh->nlmsg_type = NLMSG_DONE;
    nh->nlmsg_flags = NLM_F_MULTI |
        (response == INTERRUPTED ? NLM_F_DUMP_INTR : 0);
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(int));
    return nh->nlmsg_len;
}

int __wrap_close(int fd)
{
    if (fd == STATS_FD) {
        closes++;
        return 0;
    }
    return __real_close(fd);
}

static void request(struct graph *g, const char *command, const char *expected)
{
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    assert(write(fd[0], command, strlen(command)) == (ssize_t)strlen(command));
    assert(shutdown(fd[0], SHUT_WR) == 0);
    assert(socket_handle_client(fd[1], g) == SOCKET_CLOSE);
    close(fd[1]);
    char buf[4096];
    size_t off = 0;
    ssize_t n;
    while ((n = read(fd[0], buf + off, sizeof(buf) - off - 1)) > 0) {
        off += (size_t)n;
        assert(off < sizeof(buf) - 1);
    }
    assert(!n);
    buf[off] = 0;
    assert(!strcmp(buf, expected));
    close(fd[0]);
}

#define COUNTERS "{ \"rx_packets\": 4294967297, \"tx_packets\": 42, " \
    "\"rx_bytes\": 9223372036854775808, \"tx_bytes\": 18446744073709551615, " \
    "\"rx_errors\": 1, \"tx_errors\": 2, \"rx_dropped\": 3, \"tx_dropped\": 4 }"
#define ERROR "{ \"error\": \"statistics snapshot failed\" }\n"

int main(void)
{
    struct graph *g = graph_create();
    assert(g);
    struct node *wan = graph_add_node(g, "wan", KIND_LINK_ETHERNET);
    assert(wan);
    assert(graph_add_node(g, "legacy", KIND_LINK_GENERIC));
    assert(graph_add_node(g, "absent", KIND_LINK_GENERIC));
    assert(graph_add_node(g, "service", KIND_SVC_MONITOR));
    request(g, "STATS wan\n",
            "{ \"type\": \"stats\", \"id\": \"wan\", \"stats\": " COUNTERS " }\n");
    assert(requests == 1 && receives == 1 && closes == 1);
    request(g, "STATS\n", "{ \"type\": \"stats\", \"nodes\": [{ \"id\": \"service\", "
            "\"stats\": null },{ \"id\": \"absent\", \"stats\": null },"
            "{ \"id\": \"legacy\", \"stats\": null },{ \"id\": \"wan\", \"stats\": "
            COUNTERS " }] }\n");
    assert(requests == 2 && receives == 2 && closes == 2);
    request(g, "STATS absent\n",
            "{ \"type\": \"stats\", \"id\": \"absent\", \"stats\": null }\n");
    request(g, "STATS legacy\n",
            "{ \"type\": \"stats\", \"id\": \"legacy\", \"stats\": null }\n");
    request(g, "STATS service\n",
            "{ \"type\": \"stats\", \"id\": \"service\", \"stats\": null }\n");
    request(g, "STATS missing\n", "{ \"error\": \"unknown node\" }\n");
    request(g, "STATS wan extra\n", "{ \"error\": \"invalid syntax\" }\n");
    assert(requests == 4 && closes == 4);
    response = INTERRUPTED;
    request(g, "STATS\n", ERROR);
    response = TRUNCATED;
    request(g, "STATS wan\n", ERROR);
    response = TIMEOUT;
    request(g, "STATS\n", ERROR);
    response = FAILED;
    request(g, "STATS\n", ERROR);
    assert(requests == 8 && closes == 8);
    assert(!wan->link_known && !wan->kernel_present && !wan->activated);
    graph_destroy(g);
    puts("64-bit statistics snapshots: OK");
    return 0;
}
