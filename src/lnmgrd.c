#define _GNU_SOURCE
/*
 * lnmgrd — Link Manager Daemon
 *
 * lnmgrd is a minimal, event-driven network link manager for Linux.
 *
 * Responsibilities:
 *  - Owns the in-memory dependency graph of network objects (devices, links,
 *    bridges, tunnels, services).
 *  - Reacts to kernel events (netlink) and external signals.
 *  - Evaluates link readiness based on explicit dependencies and signals.
 *  - Executes activation/deactivation actions when graph state changes.
 *  - Exposes runtime configuration and introspection via a local UNIX control socket.
 *
 * Design principles:
 *  - Single-threaded, deterministic event loop.
 *  - Kernel-facing logic (netlink) separated from policy and presentation.
 *  - No implicit policy: only explicit configuration and signals.
 *  - No background retries, timers, or heuristics.
 *  - No dependency on systemd, dbus, or external frameworks.
 *
 * Non-goals:
 *  - No dynamic policy engine.
 *  - No automatic network configuration or probing.
 *  - No UI logic or user interaction.
 *  - No unbounded long-lived client connections.
 *
 * The daemon is intentionally small and conservative. Higher-level behavior
 * (CLI, policy, orchestration, UI) is implemented outside of lnmgrd via the
 * control socket.
 */

/* libc */
#include <stdio.h>
#include <stdlib.h>
#include <stdio.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdbool.h>
#include <sys/epoll.h>
#include <limits.h>
#include <stdint.h>
#include <fcntl.h>


/* sockets */
#include <sys/socket.h>

/* linux netlink */
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

/* project */
#include "graph.h"
#include "config.h"
#include "socket.h"
#include "signal/signal_netlink.h"
#include "signal/signal_nl80211.h"
#include "signal/signal_ethtool.h"
#include "signal/signal_batadv.h"

#define LNMGR_SOCKET_PATH "/run/lnmgr.sock"

static int sigpipe[2] = { -1, -1 };
/*
 * Minimal lnmgr v0
 *
 * - static intent
 * - no config
 * - no hotplug
 * - no signals
 * - no sockets
 */

int signals_handle_netlink(struct graph *g, int nl_fd);

static volatile sig_atomic_t running = 1;

static void on_sigint(int signo)
{
    (void)signo;
    running = false;

    if (sigpipe[1] >= 0) {
        /* wake epoll_wait */
        ssize_t r = write(sigpipe[1], "x", 1);
        (void)r;
    }
}

static void setup_signals(void)
{
    if (pipe(sigpipe) < 0) {
        perror("pipe");
        exit(1);
    }

    if (fcntl(sigpipe[0], F_SETFL, O_NONBLOCK) < 0)
        perror("fcntl(sigpipe[0])");

    if (fcntl(sigpipe[1], F_SETFL, O_NONBLOCK) < 0)
        perror("fcntl(sigpipe[1])");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;   /* NO SA_RESTART */

    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    signal(SIGPIPE, SIG_IGN);
}

/* Keep the small-router default; larger systems can opt in at startup. */
static bool listener_limit(unsigned int *limit)
{
    const char *value = getenv("LNMGR_MAX_LISTENERS");
    *limit = SOCKET_DEFAULT_MAX_LISTENERS;
    if (!value)
        return true;

    char *end;
    errno = 0;
    unsigned long n = strtoul(value, &end, 10);
    if (value[0] < '0' || value[0] > '9' || *end ||
        errno || n == 0 || n > UINT_MAX)
        return false;
    *limit = (unsigned int)n;
    return true;
}

/* Static sources use their address as a unique tag. All other event
 * pointers refer to registered, dynamically allocated socket listeners.
 */
static int register_source(int epfd, int *fd)
{
    struct epoll_event event = {
        .events = EPOLLIN,
        .data.ptr = fd,
    };
    return epoll_ctl(epfd, EPOLL_CTL_ADD, *fd, &event);
}

static bool batadv_update(int epfd, int *fd, struct graph *g)
{
    if (*fd < 0) {
        *fd = signal_batadv_fd(g);
        if (*fd >= 0 && register_source(epfd, fd) < 0) {
            signal_batadv_close();
            *fd = -1;
        }
    }
    return signal_batadv_refresh(g);
}

int main(int argc, char **argv)
{
    bool check = argc == 3 && !strcmp(argv[1], "--check");
    if (!check && (argc != 2 || !strcmp(argv[1], "--check"))) {
        fprintf(stderr, "usage: %s [--check] <config.json>\n", argv[0]);
        return 1;
    }

    const char *path = argv[check ? 2 : 1];
    struct graph *g = graph_create();
    if (!g) {
        perror("graph_create");
        return 1;
    }

    if (config_load_file(g, path) < 0) {
        /* The shared loader has already emitted a diagnostic. */
        graph_destroy(g);
        return 1;
    }

    bool config_valid = graph_prepare(g) == 0;
    if (check) {
        graph_destroy(g);
        if (!config_valid) {
            fprintf(stderr, "%s: invalid configuration\n", path);
            return 1;
        }
        printf("%s: configuration OK\n", path);
        return 0;
    }

    unsigned int max_listeners;
    if (!listener_limit(&max_listeners)) {
        fprintf(stderr, "invalid LNMGR_MAX_LISTENERS\n");
        graph_destroy(g);
        return 1;
    }
    setup_signals();

    if (!config_valid) {
        fprintf(stderr, "invalid configuration\n");

        for (struct node *n = g->nodes; n; n = n->next) {
            if (n->enabled) {
                n->state = NODE_FAILED;
                n->fail_reason = FAIL_TOPOLOGY;
            }
        }
        
        /* stay alive, but do NOT touch kernel */
    }

    /* ---------- control + signal init ---------- */

    int ctl_fd  = socket_listen(LNMGR_SOCKET_PATH);
    int nl_fd   = signal_netlink_fd();
    int wifi_fd = signal_nl80211_fd();
    int ethtool_fd = signal_ethtool_fd();
    int batadv_fd = -1;

    if (ctl_fd < 0 || nl_fd < 0) {
        perror("initialization failed");
        graph_destroy(g);
        return 1;
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0 ||
        register_source(epfd, &sigpipe[0]) < 0 ||
        register_source(epfd, &nl_fd) < 0 ||
        (wifi_fd >= 0 && register_source(epfd, &wifi_fd) < 0) ||
        (ethtool_fd >= 0 && register_source(epfd, &ethtool_fd) < 0) ||
        register_source(epfd, &ctl_fd) < 0) {
        perror("epoll initialization");
        socket_close(ctl_fd, LNMGR_SOCKET_PATH);
        signal_netlink_close();
        signal_nl80211_close();
        signal_ethtool_close();
        graph_destroy(g);
        if (epfd >= 0)
            close(epfd);
        return 1;
    }
    socket_listener_init(epfd, max_listeners);

    /* topology, features, validation already done */
    graph_init_presence(g);

    /* establish initial facts */
    signal_netlink_sync(g);
    if (wifi_fd >= 0)
        signal_nl80211_sync(g);

    /* ---------- initial evaluation (AUTO + config) ---------- */

    if (config_valid)
        graph_evaluate(g);
    if (ethtool_fd >= 0)
        signal_ethtool_refresh(g);
    batadv_update(epfd, &batadv_fd, g);
    socket_notify_subscribers(g, /* admin_up = */ true);

    printf("lnmgrd: configuration loaded, running (Ctrl+C to exit)\n");

    /* ---------- main event loop ---------- */
    /* Batch size bounds stack use, not the number of registered fds. */
    struct epoll_event events[32];
    int exit_status = 0;
    while (running) {
        int count = epoll_wait(epfd, events,
                               sizeof(events) / sizeof(events[0]),
                               socket_client_timeout());
        if (count < 0) {
            if (errno == EINTR)
                continue;
            perror("epoll_wait");
            exit_status = 1;
            break;
        }

        uint32_t sig_events = 0, nl_events = 0, wifi_events = 0,
                 ctl_events = 0, ethtool_events = 0, batadv_events = 0;

        struct epoll_event pending[32];
        int pending_count = 0;

        /* Reap disconnected listeners first, while every returned pointer
         * is still valid. Notifications can free other listeners; accepting
         * a client can also reuse their fd or allocation.
         */
        for (int i = 0; i < count; i++) {
            void *tag = events[i].data.ptr;
            uint32_t mask = events[i].events;
            if (tag == &sigpipe[0])
                sig_events |= mask;
            else if (tag == &nl_fd)
                nl_events |= mask;
            else if (tag == &wifi_fd)
                wifi_events |= mask;
            else if (tag == &ethtool_fd)
                ethtool_events |= mask;
            else if (tag == &batadv_fd)
                batadv_events |= mask;
            else if (tag == &ctl_fd)
                ctl_events |= mask;
            else if (socket_is_pending(tag))
                pending[pending_count++] = events[i];
            else if (mask & (EPOLLERR | EPOLLHUP))
                socket_listener_reap(tag);
        }

        bool changed = false;
        bool nl_activity = false;
        bool link_activity = false;

        /* ---------- signal pipe ---------- */
        if (sig_events || !running) {
            char buf[32];
            while (read(sigpipe[0], buf, sizeof(buf)) > 0) {
                /* drain */
            }
            break;
        }

        /* ---------- rtnetlink ---------- */
        if (nl_events & EPOLLIN) {
            DPRINTF("epoll nl_fd=%d\n", nl_fd);
            nl_activity = signal_netlink_handle(g, &link_activity);
            changed |= nl_activity;
        }

        if (nl_events & (EPOLLERR | EPOLLHUP)) {
            DPRINTF("netlink error → resync\n");
            signal_netlink_invalidate(g);
            signal_netlink_sync(g);
            changed = true;
            link_activity = true;
        }
        /* Re-query present Wi-Fi candidates on RTNL changes (including a
         * newly discovered wlan interface and driver/admin state changes).
         * Config notifications cover type-only changes.
         */
        if (wifi_fd >= 0 && link_activity)
            signal_nl80211_sync(g);

        /* ---------- nl80211 ---------- */
        if (wifi_events & EPOLLIN)
            changed |= signal_nl80211_handle(g);

        if (wifi_events & (EPOLLERR | EPOLLHUP)) {
            signal_nl80211_invalidate(g);
            signal_nl80211_sync(g);
            changed = true;
        }

        /* ---------- ethtool feature notifications ---------- */
        if (ethtool_fd >= 0) {
            if (ethtool_events & EPOLLHUP) {
                epoll_ctl(epfd, EPOLL_CTL_DEL, ethtool_fd, NULL);
                signal_ethtool_close();
                ethtool_fd = -1;
                changed |= signal_ethtool_clear(g);
            } else {
                if (ethtool_events & EPOLLERR)
                    signal_ethtool_resync(g);
                if (ethtool_events & (EPOLLIN | EPOLLERR))
                    signal_ethtool_handle(g);
                if (ethtool_events || nl_activity || link_activity)
                    changed |= signal_ethtool_refresh(g);
            }
        }

        /* Optional BATMAN-adv configuration multicast + RTNL refreshes.
         * Subscribe lazily after a mesh appears, without any timer. */
        if (batadv_fd >= 0 && (batadv_events & EPOLLHUP)) {
            epoll_ctl(epfd, EPOLL_CTL_DEL, batadv_fd, NULL);
            signal_batadv_close();
            batadv_fd = -1;
            signal_batadv_resync(g);
        }
        if (batadv_fd >= 0) {
            if (batadv_events & EPOLLERR)
                signal_batadv_resync(g);
            if (batadv_events & (EPOLLIN | EPOLLERR))
                signal_batadv_handle(g);
        }
        if (batadv_events || link_activity || nl_activity)
            changed |= batadv_update(epfd, &batadv_fd, g);

        /* Resolve kernel events before serving a new WAIT or STATUS. */
        if (changed || nl_activity) {
            if (config_valid)
                graph_evaluate(g);
            socket_notify_subscribers(g, true);
            changed = nl_activity = false;
        }

        /* ---------- pending control requests ---------- */
        for (int i = 0; i < pending_count; i++) {
            int r = socket_client_event(pending[i].data.ptr, g, pending[i].events);
            if (r == SOCKET_ADDED || r == SOCKET_REPLACED) {
                /* Preserve one mutation's observation/evaluation boundary
                 * before handling another command from the same batch. */
                signal_netlink_sync(g);
                if (wifi_fd >= 0)
                    signal_nl80211_sync(g);
                if (ethtool_fd >= 0)
                    signal_ethtool_refresh(g);
                batadv_update(epfd, &batadv_fd, g);
                changed = true;
            } else if (r == SOCKET_MUTATE) {
                changed = true;
            }
            if (changed) {
                if (config_valid)
                    graph_evaluate(g);
                socket_notify_subscribers(g, true);
                changed = false;
            }
        }

        /* Accept one connection per batch; read it on its own epoll event. */
        if (ctl_events & EPOLLIN) {
            int cfd = accept4(ctl_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0)
                socket_client_open(cfd);
            else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
                perror("accept");
        }

        if (ctl_events & (EPOLLERR | EPOLLHUP)) {
            fprintf(stderr, "control socket error\n");
            exit_status = 1;
            break;
        }

        /* ---------- evaluate + notify ONCE ---------- */
        if (changed || nl_activity) {
            if (config_valid)
                graph_evaluate(g);
            socket_notify_subscribers(g, true);
        }
    }    
    printf("lnmgrd: shutting down\n");

    socket_close(ctl_fd, LNMGR_SOCKET_PATH);
    close(epfd);
    signal_netlink_close();
    signal_nl80211_close();
    signal_ethtool_close();
    signal_batadv_close();
    graph_destroy(g);

    return exit_status;
}