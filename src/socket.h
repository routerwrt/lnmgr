#ifndef LNMGR_SOCKET_H
#define LNMGR_SOCKET_H

#include "lnmgr_status.h"
#include <stdint.h>

struct graph;

enum socket_result {
    SOCKET_ERROR = -1,
    SOCKET_CLOSE = 0,
    SOCKET_KEEP  = 1,
    SOCKET_MUTATE = 2,
    SOCKET_ADDED = 3, /* observe newly added node, then evaluate */
    SOCKET_REPLACED = 4, /* refresh observations, then evaluate */
};

/* create, bind, listen */
int socket_listen(const char *path);

/*
 * socket_handle_client()
 *
 * Returns:
 *   0  → request handled, caller must close fd
 *   1  → fd is a pending WAIT or subscriber, socket layer owns it
 *   2  → graph mutated, caller must close fd
 *   3  → node added, caller must close fd and resync
 *   4  → node replaced, caller must close fd and resync
 *  -1  → protocol error, caller should close fd
 */
int socket_handle_client(int fd, struct graph *g);

/* Short-lived control requests: one command per ready event. */
#define SOCKET_MAX_PENDING_CLIENTS 16
#define SOCKET_COMMAND_TIMEOUT_MS 5000
#define SOCKET_MAX_REPLY_QUEUE (256u * 1024u)
#define SOCKET_MAX_QUEUED_BYTES (1024u * 1024u)
void socket_client_open(int fd);
bool socket_is_pending(const void *ptr);
int socket_client_event(void *ptr, struct graph *g, uint32_t events);
/* Expire due clients/waiters and return the nearest deadline for epoll. */
int socket_client_timeout(void);

/* cleanup */
void socket_close(int fd, const char *path);

void socket_notify_subscribers(struct graph *g, bool admin_up);

/* Shared, dynamically allocated WAIT/WATCH listener budget. */
#define SOCKET_DEFAULT_MAX_LISTENERS 32
void socket_listener_init(int epfd, unsigned int max_listeners);
/* Reap a listener from epoll_event.data.ptr, before any notifications. */
void socket_listener_reap(void *ptr);

#endif
