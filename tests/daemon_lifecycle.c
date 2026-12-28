/* Run the real daemon/event loop with deterministic kernel-source failures.
 * All control connections, signal handling, epoll and locks are real. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include "graph.h"
#include "socket.h"
#include "signal/signal_netlink.h"
#include "signal/signal_nl80211.h"
#include "signal/signal_ethtool.h"

static int route_pipe[2] = {-1, -1};

static bool fault(const char *name)
{
    const char *value = getenv("LNMGR_TEST_FAULT");
    return value && !strcmp(value, name);
}

int __real_socket_listen(const char *);
void __real_socket_close(int, const char *);
int __wrap_socket_listen(const char *);
void __wrap_socket_close(int, const char *);
int __wrap_signal_netlink_fd(void);
int __wrap_signal_netlink_sync(struct graph *);
void __wrap_signal_netlink_close(void);
int __wrap_signal_nl80211_fd(void);
int __wrap_signal_ethtool_fd(void);
int __real_epoll_create1(int);
int __wrap_epoll_create1(int);
int __real_accept4(int, struct sockaddr *, socklen_t *, int);
int __wrap_accept4(int, struct sockaddr *, socklen_t *, int);

int __wrap_socket_listen(const char *path)
{
    (void)path;
    return __real_socket_listen(getenv("LNMGR_TEST_SOCKET"));
}

void __wrap_socket_close(int fd, const char *path)
{
    (void)path;
    __real_socket_close(fd, getenv("LNMGR_TEST_SOCKET"));
}

int __wrap_signal_netlink_fd(void)
{
    if (fault("netlink")) {
        errno = ENOBUFS;
        return -1;
    }
    if (pipe2(route_pipe, O_NONBLOCK | O_CLOEXEC) < 0)
        return -1;
    if (fault("hangup")) {
        close(route_pipe[1]);
        route_pipe[1] = -1;
    }
    return route_pipe[0];
}

int __wrap_signal_netlink_sync(struct graph *g)
{
    (void)g;
    return 0;
}

void __wrap_signal_netlink_close(void)
{
    for (int i = 0; i < 2; i++)
        if (route_pipe[i] >= 0)
            close(route_pipe[i]);
}

int __wrap_signal_nl80211_fd(void) { return -1; }
int __wrap_signal_ethtool_fd(void) { return -1; }

int __wrap_epoll_create1(int flags)
{
    if (fault("epoll")) {
        errno = EMFILE;
        return -1;
    }
    return __real_epoll_create1(flags);
}

int __wrap_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags)
{
    if (fault("accept")) {
        errno = EMFILE;
        return -1;
    }
    return __real_accept4(fd, addr, len, flags);
}
