#ifndef LNMGR_SOCKET_H
#define LNMGR_SOCKET_H

#include <poll.h>

#include "lnmgr_status.h"

struct graph;

enum socket_result {
    SOCKET_ERROR = -1,
    SOCKET_CLOSE = 0,
    SOCKET_KEEP  = 1,
    SOCKET_MUTATE = 2,
};

struct signal_state {
    char *name;
    bool value;

    struct signal_state *next;
};

struct node_state {
    char *id;                      /* node id */
    struct lnmgr_explain last;     /* last state/code seen */

    unsigned int ifindex;
    unsigned int master_ifindex;
    unsigned int configured_master_ifindex;
    bool present;
    bool activated;

    struct signal_state *signals;  /* NEW: per-subscriber signal snapshot */

    struct node_state *next;
};

struct subscriber {
    int fd;

    struct node_state *states;

    struct subscriber *next;
};

/* create, bind, listen */
int socket_listen(const char *path);

/*
 * socket_handle_client()
 *
 * Returns:
 *   0  → request handled, caller must close fd
 *   1  → fd is a subscriber, caller must keep it open
 *  -1  → protocol error, caller should close fd
 */
int socket_handle_client(int fd, struct graph *g);

/* cleanup */
void socket_close(int fd, const char *path);

void socket_add_subscriber(struct graph *g, int fd);

void socket_notify_subscribers(struct graph *g, bool admin_up);

/* Bound pending WAIT connections; monitor disconnects in the main poll(). */
#define SOCKET_MAX_WAITERS 32
nfds_t socket_waiter_pollfds(struct pollfd *pfds);
void socket_waiter_reap(const struct pollfd *pfds, nfds_t count);

#endif