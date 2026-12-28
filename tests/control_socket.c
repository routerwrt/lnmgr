/* Exercise ownership and failure paths without a live listening socket.
 * flock, the filesystem and inode checks are real. Socket operations are
 * wrapped so the same tests work in restricted build environments. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include "socket.h"

static int probe_error = ECONNREFUSED, listen_error, bind_error;
static unsigned int binds;
int __wrap_socket(int, int, int);
int __wrap_bind(int, const struct sockaddr *, socklen_t);
int __wrap_connect(int, const struct sockaddr *, socklen_t);
int __wrap_listen(int, int);

int __wrap_socket(int domain, int type, int protocol)
{
    assert(domain == AF_UNIX);
    assert(type == (SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC));
    assert(!protocol);
    int pair[2];
    assert(socketpair(domain, type, 0, pair) == 0);
    close(pair[1]);
    return pair[0];
}

int __wrap_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    (void)fd;
    assert(len == sizeof(struct sockaddr_un));
    binds++;
    if (bind_error) {
        errno = bind_error;
        return -1;
    }
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
    return mknod(un->sun_path, S_IFSOCK | 0600, 0);
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    (void)fd; (void)addr; (void)len;
    errno = probe_error;
    return probe_error ? -1 : 0;
}

int __wrap_listen(int fd, int backlog)
{
    (void)fd; (void)backlog;
    errno = listen_error;
    return listen_error ? -1 : 0;
}

static void rejected(const char *path, int error)
{
    assert(socket_listen(path) == -1 && errno == error);
}

int main(void)
{
    char dir[] = "/tmp/lnmgr-socket-XXXXXX";
    assert(mkdtemp(dir));
    char path[108], lock[113], other[108];
    snprintf(path, sizeof(path), "%s/control.sock", dir);
    snprintf(lock, sizeof(lock), "%s.lock", path);
    snprintf(other, sizeof(other), "%s/old.sock", dir);
    struct stat st, before;
    char too_long[200];
    memset(too_long, 'x', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = 0;
    rejected(too_long, ENAMETOOLONG);

    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(fd >= 0);
    close(fd);
    rejected(path, EEXIST);
    assert(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    assert(unlink(path) == 0);
    assert(symlink(lock, path) == 0);
    rejected(path, EEXIST);
    assert(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    assert(unlink(path) == 0);

    /* A separate lock holder must not lose its endpoint. */
    fd = open(lock, O_RDWR);
    assert(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    rejected(path, EALREADY);
    close(fd);
    assert(mknod(path, S_IFSOCK | 0600, 0) == 0);
    assert(lstat(path, &before) == 0);
    probe_error = 0;
    rejected(path, EADDRINUSE);
    probe_error = EAGAIN;
    rejected(path, EADDRINUSE);
    probe_error = EACCES;
    rejected(path, EACCES);
    assert(lstat(path, &st) == 0 && st.st_ino == before.st_ino && !binds);

    probe_error = ECONNREFUSED;
    fd = socket_listen(path);
    assert(fd >= 0 && binds == 1);
    assert(lstat(path, &st) == 0 && (st.st_mode & 0777) == 0666);
    rejected(path, EALREADY);
    assert(rename(path, other) == 0);
    assert(mknod(path, S_IFSOCK | 0600, 0) == 0);
    assert(lstat(path, &before) == 0);
    socket_close(fd, path);
    assert(lstat(path, &st) == 0 && st.st_ino == before.st_ino);
    assert(unlink(other) == 0);
    assert(unlink(path) == 0);

    bind_error = EACCES;
    rejected(path, EACCES);
    assert(lstat(path, &st) < 0 && errno == ENOENT);
    bind_error = 0;
    listen_error = EIO;
    rejected(path, EIO);
    assert(lstat(path, &st) < 0 && errno == ENOENT);
    listen_error = 0;

    fd = socket_listen(path);
    assert(fd >= 0);
    socket_close(fd, path);
    assert(lstat(path, &st) < 0 && errno == ENOENT);
    assert(lstat(lock, &st) == 0 && S_ISREG(st.st_mode));
    assert(unlink(lock) == 0);
    assert(rmdir(dir) == 0);
    puts("control socket ownership and failed startup cleanup: OK");
    return 0;
}
