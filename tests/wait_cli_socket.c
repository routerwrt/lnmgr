/* Supply the CLI with an inherited socketpair endpoint for unprivileged tests. */
#include <assert.h>
#include <stdlib.h>
#include <sys/socket.h>

int __wrap_socket(int domain, int type, int protocol);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len);

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_UNIX && type == (SOCK_STREAM | SOCK_CLOEXEC) && protocol == 0);
    const char *fd = getenv("LNMGR_TEST_FD");
    assert(fd);
    return atoi(fd);
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    (void)fd;
    (void)addr;
    (void)len;
    return 0;
}
