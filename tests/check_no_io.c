/* A check must not initialize daemon/kernel resources, even on failure. */
#include <stdio.h>
#include <stdlib.h>
#include <ifaddrs.h>

int __wrap_socket(int domain, int type, int protocol);
int __wrap_pipe(int pipefd[2]);
int __wrap_epoll_create1(int flags);
int __wrap_unlink(const char *path);
unsigned int __wrap_if_nametoindex(const char *name);
int __wrap_getifaddrs(struct ifaddrs **ifap);

static void unexpected(void)
{
    fputs("check attempted kernel I/O or daemon initialization\n", stderr);
    exit(125);
}

int __wrap_socket(int domain, int type, int protocol)
{
    (void)domain; (void)type; (void)protocol;
    unexpected();
    return -1;
}

int __wrap_pipe(int pipefd[2])
{
    (void)pipefd;
    unexpected();
    return -1;
}

int __wrap_epoll_create1(int flags)
{
    (void)flags;
    unexpected();
    return -1;
}

int __wrap_unlink(const char *path)
{
    (void)path;
    unexpected();
    return -1;
}

unsigned int __wrap_if_nametoindex(const char *name)
{
    (void)name;
    unexpected();
    return 0;
}

int __wrap_getifaddrs(struct ifaddrs **ifap)
{
    (void)ifap;
    unexpected();
    return -1;
}
