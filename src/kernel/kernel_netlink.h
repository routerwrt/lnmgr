#ifndef LNMGR_KERNEL_NETLINK_H
#define LNMGR_KERNEL_NETLINK_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

/* One absolute CLOCK_MONOTONIC deadline per request, including multipart
 * replies. No periodic polling or retry of a mutating request. */
#define NETLINK_TIMEOUT_MS 1000
int64_t kernel_nl_deadline(void);
ssize_t kernel_nl_recv(int fd, void *buf, size_t size, uint32_t *groups);
ssize_t kernel_nl_recv_until(int fd, void *buf, size_t size, int64_t deadline, uint32_t *groups);

#endif
