#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <time.h>
#include <limits.h>
#include <inttypes.h>

#include "socket.h"
#include "config.h"
#include "protocol.h"
#include "enum_str.h"
#include "actions/actions.h"
#include "graph.h"
#include "signal/signal_nl80211.h"
#include "kernel/kernel_address.h"
#include "kernel/kernel_stats.h"
#include "kernel/kernel_ethtool.h"
#include "kernel/kernel_bridge.h"
#include "kernel/kernel_route.h"
#include "features/features_bond.h"
#include "features/features_batadv.h"
#include "features/features_macipvlan.h"
#include "features/features_tunnel.h"
#include "features/features_overlay.h"
#include "kernel/kernel_tuntap.h"
#include "features/features_can.h"
#include "kernel/kernel_virtual.h"
#include <linux/if_tun.h>
#include <linux/if_link.h>
#include <linux/if_bridge.h>
#include <linux/ip6_tunnel.h>
#include "signal/signal_address.h"
#include "signal/signal_netlink.h"
#include "signal/signal_route.h"

/* Both long-lived client types share a limit, with no preallocated slots.
 * The intrusive links allow O(1) removal on an epoll disconnect.
 */
struct listener {
    int fd;
    struct listener *next;
    struct listener **prev;
    bool watch;
    bool pending;
};

struct signal_state {
    bool value;
    bool initialized;
    bool observed;
    bool seen;
    struct signal_state *next;
    char name[];
};

struct node_state {
    struct lnmgr_explain last;
    unsigned int ifindex;
    unsigned int master_ifindex;
    unsigned int configured_master_ifindex;
    bool present;
    bool activated;
    uint32_t link_attr_revision;
    bool link_attrs_visible;
    uint32_t address_revision;
    uint32_t route_revision;
    bool route_known;
    int slaac, ra_managed, ra_other;
    uint32_t intent_revision;
    struct signal_state *signals;
    struct node_state *next;
    char id[];
};

struct subscriber {
    struct listener listener;
    struct node_state *states;
    char filter[]; /* empty = all nodes; otherwise persistent node ID */
};

/* A one-shot change waiter remembers its first complete observation.
 * Epochs prevent comparing samples across lost observations. */
struct wait_sample {
    bool known;
    uint32_t value;
    uint32_t epoch;
    uint32_t lifecycle;
};

struct waiter {
    struct listener listener;
    struct wait_sample baseline;
    int64_t deadline;   /* zero = indefinite */
    char args[];        /* node followed by condition, both NUL-terminated */
};

/* Pending commands have their own budget, independent of WAIT/WATCH.
 * Response storage is allocated only after the socket becomes full. */
struct pending_client {
    struct listener listener;
    char *line, *out;
    size_t len, cap, out_len, out_off, out_cap;
    int64_t deadline;
    bool close_after_write, output_failed;
};

static struct listener *clients;
static unsigned int client_count;
static size_t queued_capacity;
static struct pending_client *reply_client;

static struct listener *subscribers;
static struct listener *waiters;
static unsigned int listener_count;
static unsigned int listener_limit = SOCKET_DEFAULT_MAX_LISTENERS;
static int listener_epfd = -1;

/* Keep the lock file in place: unlinking a locked inode lets another
 * daemon lock a newly created inode at the same path. */
static int control_lock = -1, control_fd = -1;
static struct stat control_inode;

static bool same_inode(const char *path, const struct stat *expected)
{
    struct stat current;
    return lstat(path, &current) == 0 &&
           current.st_dev == expected->st_dev &&
           current.st_ino == expected->st_ino && S_ISSOCK(current.st_mode);
}

void socket_listener_init(int epfd, unsigned int max_listeners)
{
    listener_epfd = epfd;
    listener_limit = max_listeners;
}

static int listener_add(struct listener *l, struct listener **head, int fd,
                        bool watch)
{
    /* A client may shutdown(SHUT_WR) after sending WAIT/SUBSCRIBE.
     * Only full hangup/error is terminal, never EPOLLIN or EPOLLRDHUP.
     */
    struct epoll_event event = {
        .events = EPOLLHUP | EPOLLERR,
        .data.ptr = l,
    };
    if (epoll_ctl(listener_epfd, EPOLL_CTL_ADD, fd, &event) < 0)
        return -1;

    l->fd = fd;
    l->watch = watch;
    l->pending = false;
    l->next = *head;
    l->prev = head;
    if (*head)
        (*head)->prev = &l->next;
    *head = l;
    listener_count++;
    return 0;
}

static void free_signal_states(struct node_state *ns)
{
    while (ns->signals) {
        struct signal_state *ss = ns->signals;
        ns->signals = ss->next;
        free(ss);
    }
}

static void free_node_state(struct node_state *ns)
{
    free_signal_states(ns);
    free(ns);
}

static void free_subscriber(struct subscriber *s)
{
    while (s->states) {
        struct node_state *ns = s->states;
        s->states = ns->next;
        free_node_state(ns);
    }
    free(s);
}

static void client_release_output(struct pending_client *c)
{
    queued_capacity -= c->out_cap;
    free(c->out);
    c->out = NULL;
    c->out_cap = c->out_len = c->out_off = 0;
}

static void client_free(struct pending_client *c, bool close_fd)
{
    struct listener *l = &c->listener;
    *l->prev = l->next;
    if (l->next)
        l->next->prev = l->prev;
    if (close_fd)
        close(l->fd);
    client_release_output(c);
    free(c->line);
    free(c);
    client_count--;
}

bool socket_is_pending(const void *ptr)
{
    return ((const struct listener *)ptr)->pending;
}

void socket_listener_reap(void *ptr)
{
    struct listener *l = ptr;
    if (l->pending) {
        client_free((struct pending_client *)l, true);
        return;
    }
    *l->prev = l->next;
    if (l->next)
        l->next->prev = l->prev;

    /* Closing the owned fd removes its registration from epoll. */
    close(l->fd);
    if (l->watch)
        free_subscriber((struct subscriber *)l);
    else
        free(l);
    listener_count--;
}

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool write_all(int fd, const char *buf, size_t len);

static bool wait_reply_frame(int fd, const char *reply)
{
    size_t len = strlen(reply);
    /* A synchronous WAIT/error reply is an ordinary pending response.
     * Deferred WAIT completions remain best effort (no new queue). */
    if (reply_client && reply_client->listener.fd == fd)
        return write_all(fd, reply, len);
    return send(fd, reply, len, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len;
}

static bool wait_reply(int fd, const char *error)
{
    char buf[128];
    const char *reply = LNMGR_WAIT_OK;
    if (error) {
        snprintf(buf, sizeof(buf), "{ \"error\": \"%s\" }\n", error);
        reply = buf;
    }

    return wait_reply_frame(fd, reply);
}

static bool netdev_node(const struct node *n)
{
    return n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE;
}

static struct wait_sample observed_signal(const struct node *n, const char *name)
{
    struct wait_sample sample = {0};
    bool link_signal = !strcmp(name, "carrier") || !strcmp(name, "admin_up") ||
                       !strcmp(name, "running") || !strcmp(name, "ap_mode") ||
                       signal_nl80211_is_sta_signal(name);
    if (link_signal && (!n->link_known || !n->kernel_present))
        return sample;

    for (const struct signal *s = n->signals; s; s = s->next) {
        if (!strcmp(s->name, name) && s->observed) {
            sample.known = true;
            sample.value = s->value;
            if (link_signal) {
                sample.epoch = n->link_epoch;
                sample.lifecycle = n->link_lifecycle;
            }
            break;
        }
    }
    return sample;
}

static bool change_ready(struct wait_sample *baseline, struct wait_sample now)
{
    bool changed = baseline->known && now.known &&
                   baseline->epoch == now.epoch &&
                   baseline->lifecycle == now.lifecycle &&
                   baseline->value != now.value;
    *baseline = now;
    return changed;
}

/* Return 1 when ready, 0 while pending, or -1 on a terminal error. */
static int wait_condition(struct graph *g, const char *id,
                          const char *condition, struct wait_sample *baseline,
                          const char **error)
{
    struct node *n = graph_find_node(g, id);
    if (!n) {
        *error = "unknown node";
        return -1;
    }

    if (!strcmp(condition, "up") || !strcmp(condition, "activated")) {
        if (!n->enabled || n->state == NODE_FAILED) {
            *error = n->enabled ? "node failed" : "node disabled";
            return -1;
        }
        if (!strcmp(condition, "activated"))
            return n->activated;
        if (netdev_node(n) && !n->link_known)
            return 0;
        for (const struct signal *s = n->signals; s; s = s->next)
            if (s->required && !s->observed)
                return 0;
        return n->state == NODE_ACTIVE;
    }

    struct wait_sample now = {0};
    bool invert = false, change = false;
    int family = signal_address_family(condition);
    if (!strcmp(condition, "no_ipv4") || !strcmp(condition, "ipv4_changed")) {
        family = AF_INET;
    } else if (!strcmp(condition, "no_ipv6") || !strcmp(condition, "ipv6_changed")) {
        family = AF_INET6;
    }
    int route_family = signal_route_family(condition);
    if (!strcmp(condition, "no_default4") || !strcmp(condition, "default4_changed"))
        route_family = AF_INET;
    else if (!strcmp(condition, "no_default6") || !strcmp(condition, "default6_changed"))
        route_family = AF_INET6;
    if (route_family != AF_UNSPEC || !strcmp(condition, "routes_changed")) {
        now.known = route_family == AF_UNSPEC ? n->route_known :
                    signal_route_default_known(n);
        now.epoch = n->route_epoch;
        if (route_family != AF_UNSPEC)
            now.lifecycle = n->default_epoch;
        change = !strcmp(condition, "default4_changed") ||
                 !strcmp(condition, "default6_changed") ||
                 !strcmp(condition, "routes_changed");
        invert = !strcmp(condition, "no_default4") || !strcmp(condition, "no_default6");
        if (change)
            now.value = route_family == AF_INET ? n->default4_revision :
                        route_family == AF_INET6 ? n->default6_revision : n->route_revision;
        else
            now.value = signal_route_default(n, route_family);
    } else if (!strcmp(condition, "slaac") || !strcmp(condition, "ra_managed") ||
               !strcmp(condition, "ra_other")) {
        int value = !strcmp(condition, "slaac") ? signal_slaac(n) :
                    signal_ra_flag(n, !strcmp(condition, "ra_managed") ?
                                   LNMGR_RA_MANAGED : LNMGR_RA_OTHER);
        now.known = value >= 0;
        now.value = value > 0;
    } else if (family != AF_UNSPEC) {
        now.known = n->address_known;
        now.epoch = n->address_epoch;
        change = !strcmp(condition, "ipv4_changed") ||
                 !strcmp(condition, "ipv6_changed");
        invert = !strcmp(condition, "no_ipv4") || !strcmp(condition, "no_ipv6");
        now.value = change ? (family == AF_INET ? n->ipv4_revision : n->ipv6_revision)
                           : signal_address_ready(n, family);
    } else if (!strcmp(condition, "present") || !strcmp(condition, "absent") ||
               !strcmp(condition, "present_changed")) {
        now.known = n->link_known;
        now.epoch = n->link_epoch;
        now.value = n->kernel_present;
        invert = !strcmp(condition, "absent");
        change = !strcmp(condition, "present_changed");
    } else if (!strcmp(condition, "master_changed")) {
        now.known = n->link_known && n->kernel_present;
        now.value = n->kernel_master_ifindex;
        now.epoch = n->link_epoch;
        now.lifecycle = n->link_lifecycle;
        change = true;
    } else if (!strcmp(condition, "state_changed")) {
        now.value = lnmgr_status_for_node(g, n, true).status;
        now.known = now.value != LNMGR_STATUS_UNKNOWN &&
                    (!netdev_node(n) || n->link_known ||
                     now.value == LNMGR_STATUS_DISABLED ||
                     now.value == LNMGR_STATUS_FAILED);
        now.epoch = n->link_epoch;
        change = true;
    } else {
        const char *signal = condition;
        if (!strcmp(condition, "admin_down")) {
            signal = "admin_up";
            invert = true;
        } else if (!strcmp(condition, "no_carrier")) {
            signal = "carrier";
            invert = true;
        } else if (!strcmp(condition, "carrier_changed")) {
            signal = "carrier";
            change = true;
        }
        now = observed_signal(n, signal);
    }

    if (change)
        return change_ready(baseline, now);
    /* Unknown is neither true nor false, even for negated predicates. */
    return now.known && (invert ? !now.value : !!now.value);
}

/* Safe only when no outstanding epoll event refers to this waiter. */
static bool expire_waiter(struct waiter *w, int64_t now)
{
    if (!w->deadline || (now >= 0 && now < w->deadline))
        return false;
    if (now < 0)
        wait_reply(w->listener.fd, "clock unavailable");
    else
        wait_reply_frame(w->listener.fd, LNMGR_WAIT_TIMEOUT);
    socket_listener_reap(&w->listener);
    return true;
}

static void notify_waiters(struct graph *g)
{
    int64_t now = waiters ? monotonic_ms() : 0;
    for (struct listener *l = waiters, *next; l; l = next) {
        next = l->next;
        struct waiter *w = (struct waiter *)l;
        if (expire_waiter(w, now))
            continue;
        const char *error = NULL;
        const char *condition = w->args + strlen(w->args) + 1;
        if (wait_condition(g, w->args, condition, &w->baseline, &error)) {
            wait_reply(l->fd, error);
            socket_listener_reap(l);
        }
    }
}

static int handle_wait_cmd(int fd, struct graph *g, char *args)
{
    char *saveptr;
    const char *id = strtok_r(args, " \t", &saveptr);
    const char *condition = strtok_r(NULL, " \t", &saveptr);
    uint32_t seconds = 0;
    bool timed = false;
    const char *option = NULL;
    if (condition && !strcmp(condition, "--timeout")) {
        option = condition;
        condition = NULL;
    } else if (condition) {
        option = strtok_r(NULL, " \t", &saveptr);
    }
    if (!id)
        goto invalid;
    if (option) {
        const char *value = strtok_r(NULL, " \t", &saveptr);
        if (strcmp(option, "--timeout") || !value ||
            !lnmgr_wait_seconds(value, &seconds) ||
            strtok_r(NULL, " \t", &saveptr))
            goto invalid;
        timed = true;
    }
    if (!condition)
        condition = "up";

    const char *error = NULL;
    struct wait_sample baseline = {0};
    int result = wait_condition(g, id, condition, &baseline, &error);
    if (result) {
        wait_reply(fd, error);
        return SOCKET_CLOSE;
    }

    if (timed && !seconds) {
        wait_reply_frame(fd, LNMGR_WAIT_TIMEOUT);
        return SOCKET_CLOSE;
    }

    int64_t deadline = 0;
    if (timed) {
        int64_t now = monotonic_ms();
        if (now < 0) {
            wait_reply(fd, "clock unavailable");
            return SOCKET_CLOSE;
        }
        deadline = now + (int64_t)seconds * 1000;
    }

    if (listener_count >= listener_limit) {
        wait_reply(fd, "too many waiters");
        return SOCKET_CLOSE;
    }

    size_t id_len = strlen(id) + 1;
    size_t condition_len = strlen(condition) + 1;
    struct waiter *w = malloc(sizeof(*w) + id_len + condition_len);
    if (!w) {
        wait_reply(fd, "out of memory");
        return SOCKET_CLOSE;
    }

    w->baseline = baseline;
    w->deadline = deadline;
    memcpy(w->args, id, id_len);
    memcpy(w->args + id_len, condition, condition_len);
    if (listener_add(&w->listener, &waiters, fd, false) < 0) {
        free(w);
        wait_reply(fd, "cannot monitor listener");
        return SOCKET_CLOSE;
    }
    return SOCKET_KEEP;

invalid:
    wait_reply(fd, "invalid syntax");
    return SOCKET_CLOSE;
}

static bool queue_output(struct pending_client *c, const char *buf, size_t len)
{
    if (c->output_failed || len > SOCKET_MAX_REPLY_QUEUE - c->out_len)
        goto fail;
    size_t need = c->out_len + len;
    if (need > c->out_cap) {
        size_t cap = c->out_cap ? c->out_cap : 1024;
        while (cap < need)
            cap *= 2;
        if (cap - c->out_cap > SOCKET_MAX_QUEUED_BYTES - queued_capacity)
            cap = need;
        if (cap - c->out_cap > SOCKET_MAX_QUEUED_BYTES - queued_capacity)
            goto fail;
        char *out = realloc(c->out, cap);
        if (!out)
            goto fail;
        queued_capacity += cap - c->out_cap;
        c->out = out;
        c->out_cap = cap;
    }
    memcpy(c->out + c->out_len, buf, len);
    c->out_len += len;
    return true;
fail:
    c->output_failed = true;
    return false;
}

/* WATCH is best effort. Ordinary replies can queue a bounded unsent suffix
 * and drain it via EPOLLOUT, without ever waiting on the socket here. */
static bool write_all(int fd, const char *buf, size_t len)
{
    struct pending_client *c = reply_client;
    if (c && c->listener.fd != fd)
        c = NULL;
    if (c && c->output_failed)
        return false;
    while (len > 0) {
        if (c && c->out_len)
            return queue_output(c, buf, len);
        ssize_t n = send(fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            buf += n;
            len -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (c && n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return queue_output(c, buf, len);
        if (c)
            c->output_failed = true;
        return false;
    }
    return true;
}

static bool fd_printf_nb(int fd, const char *fmt, ...)
{
    char local[256];
    va_list ap, copy;
    va_start(ap, fmt);
    va_copy(copy, ap);
    int len = vsnprintf(local, sizeof(local), fmt, ap);
    va_end(ap);
    char *buf = local;
    bool ok = false;
    if (len >= 0) {
        if ((size_t)len >= sizeof(local)) {
            buf = malloc((size_t)len + 1);
            if (!buf || vsnprintf(buf, (size_t)len + 1, fmt, copy) != len)
                goto out;
        }
        ok = write_all(fd, buf, (size_t)len);
    }
out:
    va_end(copy);
    if (buf != local)
        free(buf);
    if (!ok && reply_client && reply_client->listener.fd == fd)
        reply_client->output_failed = true;
    return ok;
}

/* Keep JSON valid even for an arbitrary kernel alias. Pass valid UTF-8
 * through unchanged; represent invalid bytes as individual U+00xx escapes. */
static size_t utf8_span(const unsigned char *p)
{
    size_t len = *p >= 0xc2 && *p <= 0xdf ? 2 :
                 *p >= 0xe0 && *p <= 0xef ? 3 :
                 *p >= 0xf0 && *p <= 0xf4 ? 4 : 0;
    for (size_t i = 1; i < len; i++)
        if ((p[i] & 0xc0) != 0x80)
            return 0;
    if (len >= 3 && ((*p == 0xe0 && p[1] < 0xa0) ||
                     (*p == 0xed && p[1] >= 0xa0) ||
                     (*p == 0xf0 && p[1] < 0x90) ||
                     (*p == 0xf4 && p[1] >= 0x90)))
        return 0;
    return len;
}

static bool json_emit_string_nb(int fd, const char *value)
{
    if (!write_all(fd, "\"", 1))
        return false;
    const char *start = value;
    for (const char *p = value; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c >= 0x80) {
            size_t len = utf8_span((const unsigned char *)p);
            if (len) {
                p += len - 1;
                continue;
            }
        } else if (c >= 0x20 && c != '"' && c != '\\') {
            continue;
        }
        if (!write_all(fd, start, (size_t)(p - start)))
            return false;
        if (c < 0x20 || c >= 0x80) {
            if (!fd_printf_nb(fd, "\\u%04x", (unsigned int)c))
                return false;
        } else if (!fd_printf_nb(fd, "\\%c", c)) {
            return false;
        }
        start = p + 1;
    }
    const char *end = value + strlen(value);
    return write_all(fd, start, (size_t)(end - start)) &&
           write_all(fd, "\"", 1);
}

/* Runtime diagnostics only; never included in SAVE. */
static bool json_emit_action_error(int fd, const struct node *n)
{
    if (!n || !n->enabled || n->state != NODE_FAILED || !n->action_errno)
        return true;

    if (!fd_printf_nb(fd, ", \"errno\": %d, \"operation\": \"%s\"",
                      n->action_errno, n->action_operation))
        return false;
    if (n->action_vid && !fd_printf_nb(fd, ", \"vid\": %u", n->action_vid))
        return false;

    if (n->action_address) {
        char addr[IP_ADDRESS_TEXT_SIZE];
        if (ip_address_format(n->action_address, addr, sizeof(addr)) < 0 ||
            !fd_printf_nb(fd, ", \"address\": \"%s\"", addr))
            return false;
    }

    if (n->action_route) {
        char route[IP_ROUTE_JSON_SIZE];
        if (ip_route_format_json(n->action_route, route, sizeof(route)) < 0 ||
            !fd_printf_nb(fd, ", \"route\": %s", route))
            return false;
    }

    /* strerror() gives the libc message, not a netlink extended ACK. */
    return fd_printf_nb(fd, ", \"message\": ") &&
           json_emit_string_nb(fd, strerror(n->action_errno));
}

/* Observed topology is independent of readiness, activation and SAVE. */
static bool json_emit_master(int fd, const struct node *n)
{
    if (!n || (!n->kernel_ifindex && !n->topo.master))
        return true;

    if (n->kernel_ifindex) {
        if (!fd_printf_nb(fd, ", \"master_ifindex\": %u", n->kernel_master_ifindex))
            return false;
    } else if (!fd_printf_nb(fd, ", \"master_ifindex\": null")) {
        return false;
    }

    if (n->topo.master) {
        unsigned int expected = n->topo.master->kernel_ifindex;
        const char *matches = !n->kernel_ifindex || !expected ? "null" :
            n->kernel_master_ifindex == expected ? "true" : "false";
        return fd_printf_nb(fd, ", \"master_matches\": %s", matches);
    }
    return true;
}

static bool master_changed(struct node_state *ns, const struct node *n)
{
    unsigned int expected = n->topo.master ? n->topo.master->kernel_ifindex : 0;
    bool changed = ns->ifindex != n->kernel_ifindex ||
                   ns->master_ifindex != n->kernel_master_ifindex ||
                   ns->configured_master_ifindex != expected;
    ns->ifindex = n->kernel_ifindex;
    ns->master_ifindex = n->kernel_master_ifindex;
    ns->configured_master_ifindex = expected;
    return changed;
}

static bool link_attrs_visible(const struct node *n)
{
    return netdev_node(n) && n->link_known && n->kernel_present;
}

static bool json_emit_link_attrs(int fd, const struct node *n)
{
    if (!netdev_node(n))
        return true;
    if (!link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"link\": null");

    if (!fd_printf_nb(fd, ", \"link\": { \"mtu\": "))
        return false;
    if (n->link_mtu_known) {
        if (!fd_printf_nb(fd, "%u", n->link_mtu))
            return false;
    } else if (!write_all(fd, "null", 4)) {
        return false;
    }
    if (!fd_printf_nb(fd, ", \"address\": "))
        return false;
    if (n->link_address_known) {
        const uint8_t *a = n->link_address;
        if (!fd_printf_nb(fd, "\"%02x:%02x:%02x:%02x:%02x:%02x\"",
                         (unsigned int)a[0], (unsigned int)a[1],
                         (unsigned int)a[2], (unsigned int)a[3],
                         (unsigned int)a[4], (unsigned int)a[5]))
            return false;
    } else if (!write_all(fd, "null", 4)) {
        return false;
    }
    if (!fd_printf_nb(fd, ", \"alias\": "))
        return false;
    if (n->link_alias_known) {
        if (!json_emit_string_nb(fd, n->link_alias ? n->link_alias : ""))
            return false;
    } else if (!write_all(fd, "null", 4)) {
        return false;
    }
    return write_all(fd, " }", 2);
}

/* Keep the public timer unit consistent with intent, including
 * fractional seconds from external changes. */
static bool json_emit_bridge_timer(int fd, uint32_t ticks, long hz)
{
    if (hz <= 0)
        return fd_printf_nb(fd, "null");
    uint32_t whole = ticks / (unsigned long)hz;
    uint32_t rem = ticks % (unsigned long)hz;
    if (!rem)
        return fd_printf_nb(fd, "%u", whole);
    unsigned fraction = (uint64_t)rem * 1000000000u / (unsigned long)hz;
    char digits[10];
    snprintf(digits, sizeof(digits), "%09u", fraction);
    size_t len = strlen(digits);
    while (len > 1 && digits[len - 1] == '0')
        digits[--len] = 0;
    return fd_printf_nb(fd, "%u.%s", whole, digits);
}

static bool json_emit_bridge(int fd, const struct node *n)
{
    const struct bridge_observation *o = n->bridge_observed;
    bool bridge = n->kind == KIND_L2_BRIDGE;
    bool port = n->topo.master && n->topo.master->kind == KIND_L2_BRIDGE;
    if (!o && !bridge && !port)
        return true;
    if (o && link_attrs_visible(n)) {
        bool is_port = o->kind == BR_PARAMS_PORT;
        const char *name = is_port ? "bridge-port" : "bridge";
        if (!fd_printf_nb(fd, ", \"%s\": { ", name))
            return false;
        if (is_port) {
            static const char *const states[] = {
                [BR_STATE_DISABLED] = "disabled",
                [BR_STATE_LISTENING] = "listening",
                [BR_STATE_LEARNING] = "learning",
                [BR_STATE_FORWARDING] = "forwarding",
                [BR_STATE_BLOCKING] = "blocking",
            };
            if (!fd_printf_nb(fd, "\"state\": "))
                return false;
            if (!o->state_known) {
                if (!fd_printf_nb(fd, "null"))
                    return false;
            } else if (o->state < sizeof(states) / sizeof(states[0]) &&
                       states[o->state]) {
                if (!json_emit_string_nb(fd, states[o->state]))
                    return false;
            } else if (!fd_printf_nb(fd, "%u", (unsigned)o->state)) {
                return false;
            }
        } else if (!fd_printf_nb(fd, "\"vlan_filtering\": %s",
                     !o->vlan_filtering_known ? "null" :
                     o->vlan_filtering ? "true" : "false")) {
            return false;
        }
        unsigned count = is_port ? BR_PARAM_PORT_COUNT : BR_PARAM_BR_COUNT;
        long hz = is_port ? 0 : sysconf(_SC_CLK_TCK);
        for (unsigned i = 0; i < count; i++) {
            const struct bridge_param_spec *s = &bridge_param_specs[o->kind][i];
            uint32_t v = o->params.value[i];
            if (!fd_printf_nb(fd, ", \"%s\": ", s->name))
                return false;
            if (!(o->params.mask & (1u << i))) {
                if (!fd_printf_nb(fd, "null"))
                    return false;
            } else if (s->type == BR_PARAM_BOOL8) {
                if (!fd_printf_nb(fd, "%s", v ? "true" : "false"))
                    return false;
            } else if (s->type == BR_PARAM_SECONDS) {
                if (!json_emit_bridge_timer(fd, v, hz))
                    return false;
            } else if (!fd_printf_nb(fd, "%u", v)) {
                /* stp_state is the actual kernel mode (0/1/2), not
                 * the boolean accepted for configuration. */
                return false;
            }
        }
        if (!write_all(fd, " }", 2))
            return false;
        bridge &= is_port;
        port &= !is_port;
    }
    return (!bridge || fd_printf_nb(fd, ", \"bridge\": null")) &&
           (!port || fd_printf_nb(fd, ", \"bridge-port\": null"));
}

static bool json_emit_bond(int fd, const struct node *n)
{
    const struct bond_observation *b = n->bond_observed;
    if (!b && n->kind != KIND_L2_BOND)
        return true;
    if (!b || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"bond\": null");
    if (!fd_printf_nb(fd, ", \"bond\": {"))
        return false;
    bool first = true;
    for (unsigned int i = 0; i < BOND_OPTION_COUNT; i++) {
        if (!(b->attrs.mask & (1u << i)))
            continue;
        if (!fd_printf_nb(fd, "%s \"%s\": ", first ? "" : ",", bond_option_name(i)))
            return false;
        first = false;
        const char *name = bond_option_value_name(i, b->attrs.value[i]);
        if (name ? !json_emit_string_nb(fd, name) :
                   !fd_printf_nb(fd, "%u", b->attrs.value[i]))
            return false;
    }
    if (!fd_printf_nb(fd, "%s \"active_slave\": ", first ? "" : ","))
        return false;
    if (b->active_slave[0] ? !json_emit_string_nb(fd, b->active_slave) :
                            !fd_printf_nb(fd, "null"))
        return false;
    if (b->active_slave_known) {
        if (!fd_printf_nb(fd, ", \"active_slave_ifindex\": %u", b->active_slave_ifindex))
            return false;
    } else if (!fd_printf_nb(fd, ", \"active_slave_ifindex\": null")) {
        return false;
    }
    static const char *const ad_names[] = {
        "ad_aggregator", "ad_num_ports", "ad_actor_key", "ad_partner_key"
    };
    for (unsigned int i = 0; i < BOND_AD_PARTNER_MAC; i++)
        if ((b->ad_mask & (1u << i)) &&
            !fd_printf_nb(fd, ", \"%s\": %u", ad_names[i],
                          (unsigned int)b->ad_value[i]))
            return false;
    if (b->ad_mask & (1u << BOND_AD_PARTNER_MAC)) {
        const uint8_t *a = b->ad_partner_mac;
        if (!fd_printf_nb(fd, ", \"ad_partner_mac\": \"%02x:%02x:%02x:%02x:%02x:%02x\"",
                          (unsigned int)a[0], (unsigned int)a[1], (unsigned int)a[2],
                          (unsigned int)a[3], (unsigned int)a[4], (unsigned int)a[5]))
            return false;
    }
    return write_all(fd, " }", 2);
}

static bool json_emit_macipvlan(int fd, const struct node *n)
{
    const struct macipvlan_observation *m = n->macipvlan_observed;
    if (!m && !feature_macipvlan_kind(n->kind))
        return true;
    bool ipvlan = m ? m->kind == MACIPVLAN_IP :
                  n->kind == KIND_LINK_IPVLAN;
    const char *kind = ipvlan ? "ipvlan" : "macvlan";
    if (!m || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"%s\": null", kind);
    if (!fd_printf_nb(fd, ", \"%s\": { \"mode\": ", kind))
        return false;
    const char *mode = macipvlan_mode_name(ipvlan, m->attrs.mode);
    if (!m->attrs.mode_set) {
        if (!write_all(fd, "null", 4))
            return false;
    } else if (mode ? !json_emit_string_nb(fd, mode) :
                      !fd_printf_nb(fd, "%u", m->attrs.mode)) {
        return false;
    }
    if (!fd_printf_nb(fd, ", \"%s\": ", ipvlan ? "flag" : "nopromisc"))
        return false;
    if (!m->attrs.flags_set) {
        if (!write_all(fd, "null", 4))
            return false;
    } else if (ipvlan) {
        const char *flag = ipvlan_flag_name(m->attrs.flags);
        if (flag ? !json_emit_string_nb(fd, flag) :
                   !fd_printf_nb(fd, "%u", (unsigned int)m->attrs.flags))
            return false;
    } else {
        if (!fd_printf_nb(fd, "%s", m->attrs.flags & MACVLAN_FLAG_NOPROMISC ?
                          "true" : "false"))
            return false;
        /* Preserve externally configured or future flag bits without
         * claiming they are supported as configuration attributes. */
        if ((m->attrs.flags & ~MACVLAN_FLAG_NOPROMISC) &&
            !fd_printf_nb(fd, ", \"flags\": %u", (unsigned int)m->attrs.flags))
            return false;
    }
    if (m->parent_ifindex) {
        if (!fd_printf_nb(fd, ", \"parent_ifindex\": %u", m->parent_ifindex))
            return false;
    } else if (!fd_printf_nb(fd, ", \"parent_ifindex\": null")) {
        return false;
    }
    return write_all(fd, " }", 2);
}

static bool json_emit_tunnel(int fd, const struct node *n)
{
    const struct tunnel_observation *t = n->tunnel_observed;
    if ((t && t->kind == KIND_LINK_XFRM) || (!t && n->kind == KIND_LINK_XFRM)) {
        if (!t || !link_attrs_visible(n))
            return fd_printf_nb(fd, ", \"xfrm\": null");
        if (!fd_printf_nb(fd, ", \"xfrm\": { \"external\": %s",
                          t->external ? "true" : "false"))
            return false;
        if ((t->mask & (1u << TUN_IF_ID)) &&
            !fd_printf_nb(fd, ", \"if_id\": %u", t->if_id))
            return false;
        if ((t->mask & (1u << TUN_DEV)) && t->dev_ifindex) {
            if (!fd_printf_nb(fd, ", \"dev_ifindex\": %u", t->dev_ifindex))
                return false;
        } else if (!fd_printf_nb(fd, ", \"dev_ifindex\": null")) {
            return false;
        }
        return write_all(fd, " }", 2);
    }
    if (!t && !feature_tunnel_kind(n->kind))
        return true;
    if (!t || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"tunnel\": null");
    if (!fd_printf_nb(fd, ", \"tunnel\": { \"kind\": \"%s\"",
                      node_kind_lookup(t->kind)->name))
        return false;
    const struct tunnel_attrs *a = &t->attrs;
    const struct tunnel6_attrs *ip6 = &t->ip6;
    bool ipv6 = feature_tunnel6_kind(t->kind);
#define KNOWN(f) (t->mask & (1u << (f)))
    int family = ipv6 ? AF_INET6 : AF_INET;
    char buf[INET6_ADDRSTRLEN];
    if (KNOWN(TUN_LOCAL) &&
        (!inet_ntop(family, ipv6 ? (const void *)ip6->local : (const void *)&a->local,
                    buf, sizeof(buf)) ||
         !fd_printf_nb(fd, ", \"local\": \"%s\"", buf)))
        return false;
    if (KNOWN(TUN_REMOTE) &&
        (!inet_ntop(family, ipv6 ? (const void *)ip6->remote : (const void *)&a->remote,
                    buf, sizeof(buf)) ||
         !fd_printf_nb(fd, ", \"remote\": \"%s\"", buf)))
        return false;
    if (KNOWN(TUN_DEV) && t->dev_ifindex) {
        if (!fd_printf_nb(fd, ", \"dev_ifindex\": %u", t->dev_ifindex))
            return false;
    } else if (!fd_printf_nb(fd, ", \"dev_ifindex\": null")) {
        return false;
    }
    if (feature_vti_kind(t->kind)) {
        if (KNOWN(TUN_IKEY) && !fd_printf_nb(fd, ", \"ikey\": %u", a->ikey))
            return false;
        if (KNOWN(TUN_OKEY) && !fd_printf_nb(fd, ", \"okey\": %u", a->okey))
            return false;
        if (KNOWN(TUN_FWMARK) && !fd_printf_nb(fd, ", \"fwmark\": %u", a->fwmark))
            return false;
        return write_all(fd, " }", 2);
    }
    if (ipv6) {
        if (KNOWN(TUN_TTL) &&
            !(ip6->hoplimit ? fd_printf_nb(fd, ", \"hoplimit\": %u", (unsigned int)ip6->hoplimit) :
                              fd_printf_nb(fd, ", \"hoplimit\": \"inherit\"")))
            return false;
        /* Inheritance flags are required to distinguish fixed from inherited
         * values. Do not invent a default from a partial report. */
        if (KNOWN(TUN_FLAGS)) {
            if (ip6->flags & IP6_TNL_F_USE_ORIG_TCLASS) {
                if (!fd_printf_nb(fd, ", \"tclass\": \"inherit\""))
                    return false;
            } else if (KNOWN(TUN_FLOWINFO) &&
                       !fd_printf_nb(fd, ", \"tclass\": %u", (ip6->flowinfo >> 20) & 0xffu))
                return false;
            if (ip6->flags & IP6_TNL_F_USE_ORIG_FLOWLABEL) {
                if (!fd_printf_nb(fd, ", \"flowlabel\": \"inherit\""))
                    return false;
            } else if (KNOWN(TUN_FLOWINFO) &&
                       !fd_printf_nb(fd, ", \"flowlabel\": %u", ip6->flowinfo & 0xfffffu))
                return false;
            if (ip6->flags & IP6_TNL_F_IGN_ENCAP_LIMIT) {
                if (!fd_printf_nb(fd, ", \"encaplimit\": \"none\""))
                    return false;
            } else if (KNOWN(TUN_ENCAPLIMIT) &&
                       !fd_printf_nb(fd, ", \"encaplimit\": %u", (unsigned int)ip6->encaplimit))
                return false;
            if ((ip6->flags & ~(IP6_TNL_F_USE_ORIG_TCLASS |
                                IP6_TNL_F_USE_ORIG_FLOWLABEL | IP6_TNL_F_IGN_ENCAP_LIMIT)) &&
                !fd_printf_nb(fd, ", \"flags\": %u", ip6->flags))
                return false;
        }
        if (KNOWN(TUN_PROTO)) {
            const char *mode = t->proto == IPPROTO_IPIP ? "ipip6" :
                               t->proto == IPPROTO_IPV6 ? "ip6ip6" :
                               t->proto == 0 ? "any" : NULL;
            if (mode && !fd_printf_nb(fd, ", \"mode\": \"%s\"", mode))
                return false;
        }
    } else {
        if (KNOWN(TUN_TTL) &&
            !(a->ttl ? fd_printf_nb(fd, ", \"ttl\": %u", (unsigned int)a->ttl) :
                        fd_printf_nb(fd, ", \"ttl\": \"inherit\"")))
            return false;
        if (KNOWN(TUN_TOS) &&
            !(a->tos == 1 ? fd_printf_nb(fd, ", \"tos\": \"inherit\"") :
                           fd_printf_nb(fd, ", \"tos\": %u", (unsigned int)a->tos)))
            return false;
        if (KNOWN(TUN_PMTUDISC) &&
            !fd_printf_nb(fd, ", \"pmtudisc\": %s", a->pmtudisc ? "true" : "false"))
            return false;
    }
    if (KNOWN(TUN_PROTO) &&
        !fd_printf_nb(fd, ", \"proto\": %u", (unsigned int)t->proto))
        return false;
    for (unsigned int out = 0; out < 2; out++) {
        if (!KNOWN(out ? TUN_OFLAGS : TUN_IFLAGS))
            continue;
        char dir = out ? 'o' : 'i';
        uint16_t flags = out ? a->oflags : a->iflags;
        if (!fd_printf_nb(fd, ", \"%ckey\": ", dir))
            return false;
        if ((flags & TUN_GRE_KEY) && KNOWN(out ? TUN_OKEY : TUN_IKEY)) {
            if (!fd_printf_nb(fd, "%u", out ? a->okey : a->ikey))
                return false;
        } else if (!write_all(fd, "null", 4)) {
            return false;
        }
        if (!fd_printf_nb(fd, ", \"%ccsum\": %s, \"%cseq\": %s",
                          dir, flags & TUN_GRE_CSUM ? "true" : "false",
                          dir, flags & TUN_GRE_SEQ ? "true" : "false"))
            return false;
        if ((flags & ~(TUN_GRE_KEY | TUN_GRE_CSUM | TUN_GRE_SEQ)) &&
            !fd_printf_nb(fd, ", \"%cflags\": %u", dir, (unsigned int)flags))
            return false;
    }
#undef KNOWN
    return write_all(fd, " }", 2);
}

/* Configuration-style names, but only actual kernel values. */
static bool json_emit_overlay(int fd, const struct node *n)
{
    const struct overlay_observation *o = n->overlay_observed;
    node_kind_t kind = o ? o->kind : n->kind;
    if (!feature_overlay_kind(kind))
        return true;
    const char *name = node_kind_lookup(kind)->name;
    if (!o || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"%s\": null", name);

    /* Bounded fixed-size fields only; batch the object into one write so
     * an all-node snapshot does not consume a socket buffer per field. */
    char json[768];
    size_t used = 0;
#define APPEND(...) do { \
    int count = snprintf(json + used, sizeof(json) - used, __VA_ARGS__); \
    if (count < 0 || (size_t)count >= sizeof(json) - used) return false; \
    used += (size_t)count; \
} while (0)
    APPEND(", \"%s\": {", name);
    const struct overlay_attrs *a = &o->attrs;
    bool first = true;
    for (unsigned int f = 0; f < OV_COUNT; f++) {
        /* Like the other link types, report an unbound/unknown underlay
         * as null, never a foreign network namespace's ifindex. */
        if (!(a->fields & OV_FIELD(f)) &&
            !(f == OV_DEV && kind == KIND_LINK_VXLAN))
            continue;
        const char *key = f == OV_DEV ? "dev_ifindex" : feature_overlay_field_name(f);
        APPEND("%s \"%s\": ", first ? "" : ",", key);
        first = false;
        uint32_t v = a->value[f];
        switch (f) {
        case OV_REMOTE: case OV_GROUP: case OV_LOCAL: {
            char buf[INET6_ADDRSTRLEN];
            if (!inet_ntop(a->family, f == OV_LOCAL ? a->local : a->remote,
                           buf, sizeof(buf)))
                return false;
            APPEND("\"%s\"", buf);
            break;
        }
        case OV_DEV:
            if (v)
                APPEND("%u", v);
            else
                APPEND("null");
            break;
        case OV_SRCPORT:
            APPEND("[%u,%u]", (unsigned)a->srcport[0], (unsigned)a->srcport[1]);
            break;
        case OV_DF: {
            const char *df = feature_overlay_df_name(v);
            if (df)
                APPEND("\"%s\"", df);
            else
                APPEND("%u", v);
            break;
        }
        case OV_LEARNING: case OV_CSUM: case OV_ZERO_TX: case OV_ZERO_RX:
            APPEND("%s", v ? "true" : "false");
            break;
        default:
            if ((f == OV_TTL && v == OV_TTL_INHERIT) || (f == OV_TOS && v == 1))
                APPEND("\"inherit\"");
            else
                APPEND("%u", v);
            break;
        }
    }
    if (o->external)
        APPEND("%s \"external\": true", first ? "" : ",");
    APPEND(" }");
#undef APPEND
    return write_all(fd, json, used);
}

/* Keep absent attributes distinct from a reported zero/false. */
static const char *tuntap_number(char *buf, bool known, uint32_t value)
{
    if (!known)
        return "null";
    snprintf(buf, 11, "%u", value);
    return buf;
}

static const char *tuntap_bool(bool known, bool value)
{
    return !known ? "null" : value ? "true" : "false";
}

static bool json_emit_tuntap(int fd, const struct node *n)
{
    const struct tuntap_observation *o = n->tuntap_observed;
    if (!o && n->kind != KIND_LINK_TUN && n->kind != KIND_LINK_TAP)
        return true;
    if (!o || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"tuntap\": null");

    char user[11], group[11], queues[11], disabled[11];
    const struct tuntap_attrs *a = &o->attrs;
#define FLAG(f) tuntap_bool(a->fields & TT_FIELD(f), a->flags & TT_FIELD(f))
    return fd_printf_nb(fd, ", \"tuntap\": { \"type\": \"%s\", \"user\": %s, "
                        "\"group\": %s, \"pi\": %s, \"vnet_hdr\": %s, "
                        "\"multi_queue\": %s, \"persist\": %s, "
                        "\"numqueues\": %s, \"numdisabled\": %s }",
                        o->type == IFF_TAP ? "tap" : "tun",
                        tuntap_number(user, a->fields & TT_FIELD(TT_USER), a->user),
                        tuntap_number(group, a->fields & TT_FIELD(TT_GROUP), a->group),
                        FLAG(TT_PI), FLAG(TT_VNET_HDR), FLAG(TT_MULTI_QUEUE),
                        tuntap_bool(o->known & TT_FIELD(TT_PERSIST), o->persist),
                        tuntap_number(queues, o->known & TT_FIELD(TT_NUMQUEUES), o->numqueues),
                        tuntap_number(disabled, o->known & TT_FIELD(TT_NUMDISABLED), o->numdisabled));
#undef FLAG
}

static bool json_emit_can(int fd, const struct node *n)
{
    const struct can_observation *o = n->can_observed;
    if (!o && !feature_can_kind(n->kind))
        return true;
    if (!o || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"can\": null");
    const char *kind = o->kind == CAN_LINK_PHYSICAL ? "can" :
                       o->kind == CAN_LINK_VCAN ? "vcan" : "vxcan";
    if (o->kind != CAN_LINK_PHYSICAL)
        return fd_printf_nb(fd, ", \"can\": { \"kind\": \"%s\" }", kind);

    /* A CAN object has bounded fields; emit it in one write rather
     * than consuming a socket buffer per individual flag/counter. */
    char json[768];
    size_t used = 0;
#define APPEND(...) do { \
    int count = snprintf(json + used, sizeof(json) - used, __VA_ARGS__); \
    if (count < 0 || (size_t)count >= sizeof(json) - used) return false; \
    used += (size_t)count; \
} while (0)
    APPEND(", \"can\": { \"kind\": \"%s\"", kind);
    static const char *const states[] = {
        [CAN_STATE_ERROR_ACTIVE] = "ERROR-ACTIVE",
        [CAN_STATE_ERROR_WARNING] = "ERROR-WARNING",
        [CAN_STATE_ERROR_PASSIVE] = "ERROR-PASSIVE",
        [CAN_STATE_BUS_OFF] = "BUS-OFF",
        [CAN_STATE_STOPPED] = "STOPPED",
        [CAN_STATE_SLEEPING] = "SLEEPING",
    };
    if (o->state_known && o->state < ARRAY_SIZE(states) && states[o->state])
        APPEND(", \"state\": \"%s\"", states[o->state]);
    else
        APPEND(", \"state\": null");

    const struct can_attrs *a = &o->attrs;
    for (unsigned int k = 0; k < CF_COUNT; k++) {
        uint32_t v = a->values[k];
        APPEND(", \"%s\": ", can_field_names[k]);
        if (!(a->fields & CAN_FIELD(k)) ||
            ((k == CF_BITRATE || k == CF_DBITRATE) && (!v || v == UINT32_MAX)))
            APPEND("null");
        else if (k == CF_SAMPLE_POINT || k == CF_DSAMPLE_POINT)
            APPEND("%u.%03u", v / 1000, v % 1000);
        else
            APPEND("%u", v);
    }
    for (unsigned int k = 0; k < CAN_MODE_COUNT; k++) {
        uint32_t bit = can_modes[k].bit;
        APPEND(", \"%s\": %s", can_modes[k].name,
               tuntap_bool(a->mask & bit, a->flags & bit));
    }
    if (o->berr_known)
        APPEND(", \"berr-counter\": { \"tx\": %u, \"rx\": %u }",
               (unsigned)o->berr.txerr, (unsigned)o->berr.rxerr);
    else
        APPEND(", \"berr-counter\": null");

    if (o->stats_known) {
        const struct can_device_stats *st = &o->stats;
        APPEND(", \"stats\": { \"re-started\": %u, \"bus-errors\": %u, "
               "\"arbit-lost\": %u, \"error-warn\": %u, \"error-pass\": %u, "
               "\"bus-off\": %u }", st->restarts, st->bus_error,
               st->arbitration_lost, st->error_warning,
               st->error_passive, st->bus_off);
    } else
        APPEND(", \"stats\": null");
    APPEND(" }");
#undef APPEND
    return write_all(fd, json, used);
}

static bool json_emit_offload(int fd, const struct node *n)
{
    if (!netdev_node(n))
        return true;
    if (!n->offload_known || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"offload\": null");
    if (!fd_printf_nb(fd, ", \"offload\": { "))
        return false;
    for (unsigned int i = 0; i < OFF_COUNT; i++)
        if (!fd_printf_nb(fd, "%s\"%s\": %s", i ? ", " : "",
                          offload_names[i],
                          tuntap_bool(n->offload_known & OFF_BIT(i),
                                      n->offload_enabled & OFF_BIT(i))))
            return false;
    return fd_printf_nb(fd, " }");
}

static bool json_emit_ethtool_params(int fd, const struct node *n)
{
    static const char *const groups[] = { "channels", "rings", "pause" };
    if (!netdev_node(n))
        return true;
    for (unsigned k = 0; k < ET_PARAMS_COUNT; k++) {
        const struct ethtool_param_observation *o = n->ethtool_params_observed[k];
        if (!fd_printf_nb(fd, ", \"%s\": ", groups[k]))
            return false;
        if (!o || !link_attrs_visible(n)) {
            if (!write_all(fd, "null", 4))
                return false;
            continue;
        }
        if (!write_all(fd, "{ ", 2))
            return false;
        unsigned count = k == ET_PARAMS_PAUSE ? 3 : 4;
        for (unsigned i = 0; i < count; i++) {
            if (!fd_printf_nb(fd, "%s\"%s\": ", i ? ", " : "",
                              ethtool_param_names[k][i]))
                return false;
            if (k == ET_PARAMS_PAUSE) {
                if (!fd_printf_nb(fd, "%s", o->value[i] ? "true" : "false"))
                    return false;
            } else if (!o->max[i] && !o->value[i]) {
                if (!write_all(fd, "null", 4))
                    return false;
            } else if (!fd_printf_nb(fd, "%" PRIu32, o->value[i]))
                return false;
        }
        if (k != ET_PARAMS_PAUSE) {
            if (!fd_printf_nb(fd, ", \"max\": { "))
                return false;
            for (unsigned i = 0; i < count; i++)
                if (!fd_printf_nb(fd, "%s\"%s\": %" PRIu32, i ? ", " : "",
                                  ethtool_param_names[k][i], o->max[i]))
                    return false;
            if (!write_all(fd, " }", 2))
                return false;
        }
        if (!write_all(fd, " }", 2))
            return false;
    }
    return true;
}

static bool json_emit_batadv(int fd, const struct node *n)
{
    const struct batadv_observation *o = n->batadv_observed;
    bool hard = o ? o->hard_ifindex != 0 :
                n->topo.master && n->topo.master->kind == KIND_L2_BATADV;
    if (!o && !hard && !n->batadv_mesh_hint && n->kind != KIND_L2_BATADV)
        return true;
    if (!fd_printf_nb(fd, ", \"%s\": ", hard ? "batadv-hardif" : "batadv"))
        return false;
    if (!o || !link_attrs_visible(n))
        return write_all(fd, "null", 4);
    if (!write_all(fd, "{ ", 2))
        return false;
    if (hard && !fd_printf_nb(fd, "\"mesh_ifindex\": %u, \"active\": %s, ",
                              o->mesh_ifindex, o->active ? "true" : "false"))
        return false;
    unsigned first = hard ? BAT_HARD_HOP_PENALTY : 0;
    unsigned end = hard ? BAT_OPTION_COUNT : BAT_HARD_HOP_PENALTY;
    for (unsigned i = first; i < end; i++) {
        if (!fd_printf_nb(fd, "%s\"%s\": ", i == first ? "" : ", ",
                          batadv_option_name(i)))
            return false;
        uint32_t v = o->attrs.value[i];
        if (!(o->attrs.mask & (1u << i))) {
            if (!write_all(fd, "null", 4))
                return false;
        } else if (i == BAT_ROUTING_ALGO) {
            if (!fd_printf_nb(fd, "\"%s\"", batadv_algo_name(v)))
                return false;
        } else if (batadv_option_boolean(i)) {
            if (!fd_printf_nb(fd, "%s", v ? "true" : "false"))
                return false;
        } else if (!fd_printf_nb(fd, "%" PRIu64,
                                 (uint64_t)v * (i == BAT_THROUGHPUT_OVERRIDE ? 100 : 1)))
            return false;
    }
    return write_all(fd, " }", 2);
}

static bool json_emit_ovpn(int fd, const struct node *n)
{
    if (!n->ovpn_mode_known && n->kind != KIND_LINK_OVPN)
        return true;
    if (!n->ovpn_mode_known || !link_attrs_visible(n))
        return fd_printf_nb(fd, ", \"ovpn\": null");
    return fd_printf_nb(fd, ", \"ovpn\": { \"mode\": \"%s\" }",
                        n->ovpn_mode == LNMGR_OVPN_MP ? "mp" : "p2p");
}

static bool json_emit_vrf(int fd, const struct node *n)
{
    bool relevant = n->vrf_ifindex || n->kind == KIND_L3_VRF ||
                    (n->topo.master && n->topo.master->kind == KIND_L3_VRF);
    if (!relevant)
        return true;
    if (!link_attrs_visible(n) || !n->vrf_ifindex)
        return fd_printf_nb(fd, ", \"vrf\": null");
    if (!fd_printf_nb(fd, ", \"vrf\": { \"table\": "))
        return false;
    if (n->vrf_context_unknown || !n->vrf_table) {
        if (!write_all(fd, "null", 4))
            return false;
    } else if (!fd_printf_nb(fd, "%u", n->vrf_table)) {
        return false;
    }
    if (n->vrf_ifindex != n->kernel_ifindex &&
        !fd_printf_nb(fd, ", \"master_ifindex\": %u", n->vrf_ifindex))
        return false;
    return write_all(fd, " }", 2);
}

static bool readiness_changed(struct node_state *ns, const struct node *n)
{
    bool visible = link_attrs_visible(n);
    int slaac = signal_slaac(n);
    int managed = signal_ra_flag(n, LNMGR_RA_MANAGED);
    int other = signal_ra_flag(n, LNMGR_RA_OTHER);
    bool changed = ns->present != n->kernel_present ||
                   ns->activated != n->activated ||
                   ns->link_attrs_visible != visible ||
                   ns->link_attr_revision != n->link_attr_revision ||
                   ns->address_revision != n->address_revision ||
                   ns->route_revision != n->route_revision ||
                   ns->route_known != n->route_known ||
                   ns->slaac != slaac || ns->ra_managed != managed || ns->ra_other != other;
    ns->slaac = slaac;
    ns->ra_managed = managed;
    ns->ra_other = other;
    ns->link_attrs_visible = visible;
    ns->link_attr_revision = n->link_attr_revision;
    ns->address_revision = n->address_revision;
    ns->route_revision = n->route_revision;
    ns->route_known = n->route_known;
    ns->present = n->kernel_present;
    ns->activated = n->activated;
    return changed;
}

static const char *json_tristate(int value)
{
    return value < 0 ? "null" : value ? "true" : "false";
}

static bool json_emit_signals_nb(int fd, struct node *n)
{
    if (!write_all(fd, ", \"signals\": {", 14))
        return false;

    bool first = true;

    for (struct signal *s = n->signals; s; s = s->next) {
        if (!first) {
            if (!write_all(fd, ", ", 2))
                return false;
        }
        first = false;

        char buf[256];
        int len = snprintf(buf, sizeof(buf),
            "\"%s\": %s",
            s->name,
            !s->observed ? "null" : s->value ? "true" : "false");

        if (len < 0 || len >= (int)sizeof(buf))
            return false;

        if (!write_all(fd, buf, len))
            return false;
    }

    return fd_printf_nb(fd, "%s\"ipv4\": %s, \"ipv6\": %s, \"default4\": %s, \"default6\": %s, \"slaac\": %s, \"ra_managed\": %s, \"ra_other\": %s}",
                      first ? "" : ", ",
                      signal_address_ready(n, AF_INET) ? "true" : "false",
                      signal_address_ready(n, AF_INET6) ? "true" : "false",
                      !signal_route_default_known(n) ? "null" : signal_route_default(n, AF_INET) ? "true" : "false",
                      !signal_route_default_known(n) ? "null" : signal_route_default(n, AF_INET6) ? "true" : "false",
                      json_tristate(signal_slaac(n)),
                      json_tristate(signal_ra_flag(n, LNMGR_RA_MANAGED)),
                      json_tristate(signal_ra_flag(n, LNMGR_RA_OTHER)));
}

static bool json_emit_addresses(int fd, const struct node *n)
{
    if (!fd_printf_nb(fd, ", \"addresses\": ["))
        return false;
    for (const struct observed_address *a = n->observed_addresses; a; a = a->next) {
        char text[IP_ADDRESS_TEXT_SIZE];
        if (ip_address_format(&a->local, text, sizeof(text)) < 0 ||
            !fd_printf_nb(fd, "%s\"%s\"", a == n->observed_addresses ? "" : ",", text))
            return false;
    }
    return write_all(fd, "]", 1);
}

static bool json_emit_routes(int fd, const struct node *n)
{
    if (!n->route_known)
        return fd_printf_nb(fd, ", \"routes\": null");
    if (!fd_printf_nb(fd, ", \"routes\": ["))
        return false;
    for (const struct observed_route *r = n->observed_routes; r; r = r->next) {
        char dst[IP_ADDRESS_TEXT_SIZE], via[INET6_ADDRSTRLEN], src[INET6_ADDRSTRLEN];
        if (ip_address_format(&r->route.dst, dst, sizeof(dst)) < 0 ||
            !fd_printf_nb(fd, "%s{ \"dst\": \"%s\"", r == n->observed_routes ? "" : ",", dst))
            return false;
        if (r->route.has_via &&
            (!inet_ntop(r->route.dst.family, r->route.via, via, sizeof(via)) ||
             !fd_printf_nb(fd, ", \"via\": \"%s\"", via)))
            return false;
        if (r->route.has_src &&
            (!inet_ntop(r->route.dst.family, r->route.src, src, sizeof(src)) ||
             !fd_printf_nb(fd, ", \"src\": \"%s\"", src)))
            return false;
        if (!fd_printf_nb(fd, ", \"metric\": %u, \"table\": %u, \"proto\": %u, \"scope\": %u, \"onlink\": %s }",
                          r->route.metric, r->route.table, r->proto, r->scope,
                          r->route.onlink ? "true" : "false"))
            return false;
    }
    return write_all(fd, "]", 1);
}

static struct node_state *node_state_create(const char *id)
{
    size_t len = strlen(id) + 1;
    struct node_state *ns = calloc(1, sizeof(*ns) + len);
    if (ns)
        memcpy(ns->id, id, len);
    return ns;
}

static struct node_state *
subscriber_get_node(struct subscriber *s, const char *id)
{
    for (struct node_state *ns = s->states; ns; ns = ns->next) {
        if (strcmp(ns->id, id) == 0)
            return ns;
    }

    struct node_state *ns = node_state_create(id);
    if (!ns)
        return NULL;

    ns->last.status = LNMGR_STATUS_UNKNOWN;
    ns->last.code   = LNMGR_CODE_NONE;

    ns->next = s->states;
    s->states = ns;

    return ns;
}

static struct signal_state *
signal_state_get(struct signal_state **list, const char *name)
{
    for (struct signal_state *ss = *list; ss; ss = ss->next) {
        if (strcmp(ss->name, name) == 0)
            return ss;
    }

    size_t len = strlen(name) + 1;
    struct signal_state *ss = calloc(1, sizeof(*ss) + len);
    if (!ss)
        return NULL;
    memcpy(ss->name, name, len);

    ss->value = false;

    ss->next = *list;
    *list = ss;

    return ss;
}

static bool
signals_changed(struct node_state *ns, struct node *n, bool *changed)
{
    for (struct signal *s = n->signals; s; s = s->next) {
        struct signal_state *ss =
            signal_state_get(&ns->signals, s->name);
        if (!ss)
            return false;

        ss->seen = true;
        if (!ss->initialized || ss->observed != s->observed ||
            ss->value != s->value) {
            ss->initialized = true;
            ss->observed = s->observed;
            ss->value = s->value;
            *changed = true;
        }
    }

    /* Remove stale cache entries too: the next publish of the same name
     * is a new observation, even if its value equals the previous one. */
    struct signal_state **pp = &ns->signals;
    while (*pp) {
        struct signal_state *ss = *pp;
        if (ss->seen) {
            ss->seen = false;
            pp = &ss->next;
        } else {
            *pp = ss->next;
            free(ss);
            *changed = true;
        }
    }
    return true;
}

/* Common node fields for STATUS and SUBSCRIBE. The enclosing "type"
 * describes the message, except for the historical kind in snapshots.
 */
static bool json_emit_node_status(int fd, struct node *n,
                                  const struct lnmgr_explain *ex,
                                  bool snapshot)
{
    if (!fd_printf_nb(fd, "\"id\": \"%s\", \"state\": \"%s\"",
                      n->id, lnmgr_status_to_str(ex->status)))
        return false;

    if (snapshot && !fd_printf_nb(fd, ", \"type\": \"%s\"",
                                  node_kind_to_str(n->kind)))
        return false;

    const char *code = lnmgr_code_to_str(ex->code);
    if (code && !fd_printf_nb(fd, ", \"code\": \"%s\"", code))
        return false;

    if (!fd_printf_nb(fd, ", \"present\": %s, \"activated\": %s",
                      n->kernel_present ? "true" : "false",
                      n->activated ? "true" : "false"))
        return false;

    return json_emit_action_error(fd, n) && json_emit_master(fd, n) &&
           json_emit_signals_nb(fd, n) && json_emit_addresses(fd, n) &&
           json_emit_routes(fd, n) && json_emit_link_attrs(fd, n) &&
           json_emit_bridge(fd, n) && json_emit_bond(fd, n) && json_emit_macipvlan(fd, n) &&
           json_emit_vrf(fd, n) && json_emit_tunnel(fd, n) &&
           json_emit_overlay(fd, n) && json_emit_tuntap(fd, n) &&
           json_emit_ovpn(fd, n) && json_emit_offload(fd, n) &&
           json_emit_ethtool_params(fd, n) && json_emit_can(fd, n) &&
           json_emit_batadv(fd, n);
}

static bool socket_send_event(int fd, struct node *n,
                              const struct lnmgr_explain *ex, const char *change)
{
    return fd_printf_nb(fd, "{ \"type\": \"event\", ") &&
           (!change || fd_printf_nb(fd, "\"change\": \"%s\", ", change)) &&
           json_emit_node_status(fd, n, ex, false) &&
           fd_printf_nb(fd, " }\n");
}

static bool subscriber_notify_node(struct subscriber *s, struct graph *g,
                                   struct node *n, bool admin_up)
{
    struct lnmgr_explain now = lnmgr_status_for_node(g, n, admin_up);
    struct node_state *ns = subscriber_get_node(s, n->id);
    if (!ns)
        return false; /* reconnect for a consistent snapshot */

    bool added = ns->last.status == LNMGR_STATUS_UNKNOWN;
    bool replaced = ns->intent_revision != n->intent_revision;
    ns->intent_revision = n->intent_revision;
    if (replaced)
        free_signal_states(ns); /* omitted requirements may disappear */
    bool changed = added || replaced;

    if (ns->last.status != now.status || ns->last.code != now.code) {
        ns->last = now;
        changed = true;
    }

    if (!signals_changed(ns, n, &changed))
        return false;
    changed |= master_changed(ns, n);
    changed |= readiness_changed(ns, n);

    return !changed ||
           socket_send_event(s->listener.fd, n, &now,
                             added ? "add" : replaced ? "replace" : NULL);
}

static void notify_subscribers(struct graph *g, bool admin_up)
{
    for (struct listener *l = subscribers, *next; l; l = next) {
        next = l->next;
        struct subscriber *s = (struct subscriber *)l;
        bool alive = true;

        if (s->filter[0]) {
            /* Resolve by name on every update: deletion/re-addition must
             * never leave a subscriber holding a stale node pointer. */
            struct node *n = graph_find_node(g, s->filter);
            if (n)
                alive = subscriber_notify_node(s, g, n, admin_up);
        } else {
            for (struct node *n = g->nodes; n; n = n->next) {
                if (!subscriber_notify_node(s, g, n, admin_up)) {
                    alive = false;
                    break;
                }
            }
        }

        if (!alive)
            socket_listener_reap(l);
    }
}

void socket_notify_subscribers(struct graph *g, bool admin_up)
{
    notify_subscribers(g, admin_up);
    notify_waiters(g);
}

static bool send_snapshot(int fd, struct subscriber *s, struct graph *g)
{
    if (!fd_printf_nb(fd, "{ \"type\": \"snapshot\", \"nodes\": ["))
        return false;

    bool first = true;
    for (struct node_state *ns = s->states; ns; ns = ns->next) {
        struct node *n = graph_find_node(g, ns->id);
        if (!n)
            continue;
        if (!first && !write_all(fd, ",", 1))
            return false;
        first = false;
        if (!write_all(fd, "{ ", 2) ||
            !json_emit_node_status(fd, n, &ns->last, true) ||
            !write_all(fd, " }", 2))
            return false;
    }

    return write_all(fd, "] }\n", 4);
}

static bool subscriber_init_states(struct subscriber *s, struct graph *g)
{
    struct node_state *tail = NULL;

    struct node *first = s->filter[0] ? graph_find_node(g, s->filter) : g->nodes;
    for (struct node *n = first; n; n = s->filter[0] ? NULL : n->next) {
        struct node_state *ns = node_state_create(n->id);
        if (!ns)
            return false;
        ns->last = lnmgr_status_for_node(g, n, true /* admin_up placeholder */);
        master_changed(ns, n);
        readiness_changed(ns, n);
        ns->intent_revision = n->intent_revision;
        bool changed = false;
        if (!signals_changed(ns, n, &changed)) {
            free_node_state(ns);
            return false;
        }

        if (!tail)
            s->states = ns;
        else
            tail->next = ns;

        tail = ns;
    }
    return true;
}

/*
 * Subscribers are best-effort observers.
 * They may be disconnected at any time.
 * Reconnection + snapshot is the only recovery mechanism.
 */
static int add_subscriber(int fd, struct graph *g, const char *filter)
{
    if (filter && !lnmgr_valid_name(filter)) {
        wait_reply(fd, "invalid syntax");
        return SOCKET_CLOSE;
    }
    if (listener_count >= listener_limit) {
        wait_reply(fd, "too many listeners");
        return SOCKET_CLOSE;
    }

    size_t len = filter ? strlen(filter) : 0;
    struct subscriber *s = calloc(1, sizeof(*s) + len + 1);
    if (!s) {
        wait_reply(fd, "out of memory");
        return SOCKET_CLOSE;
    }

    if (filter)
        memcpy(s->filter, filter, len + 1);

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        goto fail;

    if (!subscriber_init_states(s, g)) {
        wait_reply(fd, "out of memory");
        goto fail;
    }
    /* An incomplete snapshot is not useful to a subscriber. */
    if (!send_snapshot(fd, s, g))
        goto fail;

    if (listener_add(&s->listener, &subscribers, fd, true) < 0)
        goto fail;

    return SOCKET_KEEP;

fail:
    free_subscriber(s);
    return SOCKET_CLOSE;
}

int socket_listen(const char *path)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    size_t len = strlen(path);
    if (!len || len >= sizeof(addr.sun_path)) {
        errno = len ? ENAMETOOLONG : EINVAL;
        return -1;
    }
    if (control_lock >= 0) {
        errno = EALREADY;
        return -1;
    }
    memcpy(addr.sun_path, path, len + 1);
    char lockpath[sizeof(addr.sun_path) + sizeof(".lock")];
    snprintf(lockpath, sizeof(lockpath), "%s.lock", path);
    int lock = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW |
                    O_NONBLOCK, 0600);
    if (lock < 0)
        return -1;
    int fd = -1;
    bool bound = false;
    struct stat st;
    if (fstat(lock, &st) < 0)
        goto fail;
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1) {
        errno = EACCES;
        goto fail;
    }
    if (flock(lock, LOCK_EX | LOCK_NB) < 0) {
        /* Distinguish our ownership lock from a pathname conflict. */
        if (errno == EWOULDBLOCK)
            errno = EALREADY;
        goto fail;
    }

    /* Only remove a demonstrably stale socket. Never remove a regular
     * file/symlink, or steal a live endpoint from an older daemon. */
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) {
            errno = EEXIST;
            goto fail;
        }
        int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (probe < 0)
            goto fail;
        int ret = connect(probe, (struct sockaddr *)&addr, sizeof(addr));
        int error = errno;
        close(probe);
        if (ret == 0 || error != ECONNREFUSED) {
            errno = ret == 0 || error == EAGAIN || error == EINPROGRESS ?
                    EADDRINUSE : error;
            goto fail;
        }
        if (!same_inode(path, &st)) {
            errno = EADDRINUSE;
            goto fail;
        }
        if (unlink(path) < 0)
            goto fail;
    } else if (errno != ENOENT) {
        goto fail;
    }

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        goto fail;
    if (lstat(path, &control_inode) < 0)
        goto fail;
    if (!S_ISSOCK(control_inode.st_mode) || control_inode.st_uid != geteuid()) {
        errno = EACCES;
        goto fail;
    }
    bound = true;
    if (chmod(path, 0666) < 0 || listen(fd, 5) < 0)
        goto fail;
    control_lock = lock;
    control_fd = fd;
    return fd;

fail: {
        int error = errno;
        if (bound && same_inode(path, &control_inode))
            unlink(path);
        if (fd >= 0)
            close(fd);
        close(lock);
        errno = error;
        return -1;
    }
}

/* Peek up to the newline so a coalesced next request remains in the
 * kernel buffer. At most one command is executed per epoll dispatch.
 * 1 = complete line, 0 = would block, -ENODATA = clean EOF. */
static int read_command(struct pending_client *c)
{
    int fd = c->listener.fd;
    for (;;) {
        char chunk[1024];
        ssize_t n = recv(fd, chunk, sizeof(chunk), MSG_PEEK | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                return 0;
            return -errno;
        }
        if (!n)
            return c->len ? -EINVAL : -ENODATA;
        char *nl = memchr(chunk, '\n', (size_t)n);
        size_t take = nl ? (size_t)(nl - chunk) + 1 : (size_t)n;
        if (take > LNMGR_COMMAND_MAX + 1 - c->len)
            return -E2BIG;
        size_t need = c->len + take;
        if (need > c->cap) {
            size_t cap = c->cap ? c->cap : 256;
            while (cap < need)
                cap *= 2;
            if (cap > LNMGR_COMMAND_MAX + 1)
                cap = LNMGR_COMMAND_MAX + 1;
            char *line = realloc(c->line, cap);
            if (!line)
                return -ENOMEM;
            c->line = line;
            c->cap = cap;
        }
        n = recv(fd, c->line + c->len, take, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                return 0;
            return -errno;
        }
        if (!n)
            return -EINVAL;
        if (memchr(c->line + c->len, '\0', (size_t)n))
            return -EINVAL;
        c->len += (size_t)n;
        if (c->line[c->len - 1] == '\n') {
            c->line[c->len - 1] = 0;
            return 1;
        }
        if (c->len > LNMGR_COMMAND_MAX)
            return -E2BIG;
    }
}

static bool reply_status_one(int fd, struct graph *g, const char *id)
{
    struct node *n = graph_find_node(g, id);
    if (!n)
        return fd_printf_nb(fd, "{ \"error\": \"unknown node\" }\n");

    struct lnmgr_explain ex = lnmgr_status_for_node(g, n, true);
    return fd_printf_nb(fd, "{ \"type\": \"status\", ") &&
           json_emit_node_status(fd, n, &ex, false) &&
           fd_printf_nb(fd, " }\n");
}

static bool reply_status_all(int fd, struct graph *g)
{
    if (!fd_printf_nb(fd, "{ \"type\": \"status\", \"nodes\": ["))
        return false;

    bool first = true;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!first && !write_all(fd, ",", 1))
            return false;
        first = false;

        struct lnmgr_explain ex = lnmgr_status_for_node(g, n, true);
        if (!write_all(fd, "{ ", 2) ||
            !json_emit_node_status(fd, n, &ex, false) ||
            !write_all(fd, " }", 2))
            return false;
    }

    return write_all(fd, "] }\n", 4);
}

struct stats_row {
    const struct node *node;
    struct link_stats stats;
    bool available;
};

struct stats_snapshot {
    struct stats_row *rows;
    size_t count;
};

static void collect_stats(const char *name, const struct link_stats *stats,
                          void *arg)
{
    struct stats_snapshot *snapshot = arg;
    for (size_t i = 0; i < snapshot->count; i++) {
        struct stats_row *row = &snapshot->rows[i];
        if (netdev_node(row->node) && !strcmp(row->node->id, name)) {
            row->stats = *stats;
            row->available = true;
            return;
        }
    }
}

static bool emit_stats(int fd, const struct stats_row *row)
{
    if (!row->available)
        return fd_printf_nb(fd, "\"id\": \"%s\", \"stats\": null", row->node->id);
    const struct link_stats *s = &row->stats;
    return fd_printf_nb(fd,
        "\"id\": \"%s\", \"stats\": { "
        "\"rx_packets\": %" PRIu64 ", \"tx_packets\": %" PRIu64 ", "
        "\"rx_bytes\": %" PRIu64 ", \"tx_bytes\": %" PRIu64 ", "
        "\"rx_errors\": %" PRIu64 ", \"tx_errors\": %" PRIu64 ", "
        "\"rx_dropped\": %" PRIu64 ", \"tx_dropped\": %" PRIu64 " }",
        row->node->id, s->rx_packets, s->tx_packets, s->rx_bytes, s->tx_bytes,
        s->rx_errors, s->tx_errors, s->rx_dropped, s->tx_dropped);
}

static bool reply_stats(int fd, struct graph *g, const char *id)
{
    struct stats_snapshot snapshot = {0};
    struct node *selected = id ? graph_find_node(g, id) : NULL;
    if (id && !selected)
        return fd_printf_nb(fd, "{ \"error\": \"unknown node\" }\n");
    if (selected)
        snapshot.count = 1;
    else
        for (struct node *n = g->nodes; n; n = n->next)
            snapshot.count++;

    if (snapshot.count) {
        snapshot.rows = calloc(snapshot.count, sizeof(*snapshot.rows));
        if (!snapshot.rows)
            return fd_printf_nb(fd, "{ \"error\": \"out of memory\" }\n");
    }
    size_t i = 0;
    for (struct node *n = selected ? selected : g->nodes;
         n; n = selected ? NULL : n->next)
        snapshot.rows[i++].node = n;

    bool ok;
    int ret = 0;
    if (snapshot.count && (!selected || netdev_node(selected)))
        ret = kernel_stats_snapshot(id, collect_stats, &snapshot);
    if (ret) {
        ok = fd_printf_nb(fd, "{ \"error\": \"%s\" }\n",
                          ret == -ENOMEM ? "out of memory" : "statistics snapshot failed");
    } else if (selected) {
        ok = fd_printf_nb(fd, "{ \"type\": \"stats\", ") &&
             emit_stats(fd, snapshot.rows) && fd_printf_nb(fd, " }\n");
    } else {
        ok = fd_printf_nb(fd, "{ \"type\": \"stats\", \"nodes\": [");
        for (i = 0; ok && i < snapshot.count; i++)
            ok = fd_printf_nb(fd, "%s{ ", i ? "," : "") &&
                 emit_stats(fd, &snapshot.rows[i]) &&
                 fd_printf_nb(fd, " }");
        ok = ok && fd_printf_nb(fd, "] }\n");
    }
    free(snapshot.rows);
    return ok;
}

static bool reply_dump(int fd, struct graph *g)
{
    if (!fd_printf_nb(fd, "{ \"type\": \"dump\", \"nodes\": ["))
        return false;

    struct node *n = g->nodes;
    bool first = true;

    while (n) {
        if (!first)
            if (!fd_printf_nb(fd, ","))
                return false;

        first = false;

        const struct node_kind_desc *kd = node_kind_lookup(n->kind);

        if (!fd_printf_nb(fd,
            "{ \"id\": \"%s\", "
            "\"type\": \"%s\", "
            "\"enabled\": %s, "
            "\"auto\": %s",
            n->id,
            kd ? kd->name : "unknown",
            n->enabled ? "true" : "false",
            n->auto_up ? "true" : "false"))
            return false;

        /* ---- requires[] ---- */
        if (!fd_printf_nb(fd, ", \"requires\": ["))
            return false;

        bool rfirst = true;
        for (struct require *r = n->requires; r; r = r->next) {
            if (!rfirst)
                if (!fd_printf_nb(fd, ","))
                    return false;
        
            rfirst = false;

            if (!fd_printf_nb(fd, "\"%s\"", r->node->id))
                return false;
        }
        if (!fd_printf_nb(fd, "]"))
            return false;

        /* ---- actions (presence only) ---- */
        if (!fd_printf_nb(fd,
            ", \"actions\": { "
            "\"activate\": %s, "
            "\"deactivate\": %s }",
            (n->actions && n->actions->activate)   ? "true" : "false",
            (n->actions && n->actions->deactivate) ? "true" : "false"))
            return false;

        if (!json_emit_master(fd, n) || !fd_printf_nb(fd, " }"))
            return false;

        n = n->next;
    }

    if (!fd_printf_nb(fd, "] }\n"))
        return false;
    
    return true;
}

static ssize_t save_write(void *cookie, const char *buf, size_t len)
{
    return write_all(*(int *)cookie, buf, len) ? (ssize_t)len : -1;
}

static bool reply_save(int fd, struct graph *g)
{
    cookie_io_functions_t io = { .write = save_write };
    FILE *out = fopencookie(&fd, "w", io);
    if (!out)
        return fd_printf_nb(fd, "{ \"error\": \"cannot allocate SAVE stream\" }\n");
    int ret = graph_save_stream(g, out);
    if (fclose(out) == EOF)
        return false;
    /* The sort array is allocated before any JSON is written. */
    if (ret == -ENOMEM)
        return fd_printf_nb(fd, "{ \"error\": \"out of memory\" }\n");
    return ret == 0;
}

/* Mutating the graph can initiate privileged kernel operations. Keep
 * read-only observers accessible, but authorize mutation commands
 * using the kernel-supplied Unix peer credentials. */
static bool can_mutate(int fd)
{
    struct ucred cred;
    socklen_t len = sizeof(cred);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 &&
           len == sizeof(cred) && cred.uid == geteuid();
}

/* External producers cannot impersonate kernel observations or shadow
 * built-in WAIT predicates. Internal netlink producers are unchanged. */
static bool reserved_signal(const char *name)
{
    if (signal_nl80211_is_sta_signal(name))
        return true;
    static const char *const reserved[] = {
        "running", "admin_up", "carrier", "ap_mode",
        "ipv4", "ipv6", "default4", "default6", "slaac", "ra_managed", "ra_other",
        "up", "activated", "present", "absent", "admin_down", "no_carrier",
        "no_ipv4", "no_ipv6", "no_default4", "no_default6",
        "present_changed", "carrier_changed", "master_changed", "state_changed",
        "ipv4_changed", "ipv6_changed", "default4_changed", "default6_changed",
        "routes_changed"
    };
    for (size_t i = 0; i < ARRAY_SIZE(reserved); i++)
        if (!strcmp(name, reserved[i]))
            return true;
    return false;
}

static int handle_signal_cmd(int fd, struct graph *g, char *args)
{
    const char *error = NULL;
    if (!can_mutate(fd)) {
        error = "permission denied";
        goto fail;
    }

    char *saveptr;
    const char *node = strtok_r(args, " \t", &saveptr);
    const char *sig = strtok_r(NULL, " \t", &saveptr);
    const char *value = strtok_r(NULL, " \t", &saveptr);
    if (!node || !sig || !value || strtok_r(NULL, " \t", &saveptr) ||
        !lnmgr_valid_name(node) || !lnmgr_valid_name(sig)) {
        error = "invalid syntax";
        goto fail;
    }
    const char *json_value = lnmgr_signal_value(value);
    if (!json_value) {
        error = "invalid value";
        goto fail;
    }
    struct node *n = graph_find_node(g, node);
    if (!n) {
        error = "unknown node";
        goto fail;
    }
    if (reserved_signal(sig)) {
        error = "read-only signal";
        goto fail;
    }

    bool unset = !strcmp(value, "unset");
    bool val = !strcmp(value, "true");
    bool changed = unset ? graph_unset_signal(g, node, sig) :
                           graph_set_signal(g, node, sig, val);
    if (!unset && !changed) {
        /* graph_set_signal also returns false on allocation failure. */
        const struct signal *s = n->signals;
        while (s && strcmp(s->name, sig))
            s = s->next;
        if (!s || !s->observed || s->value != val) {
            error = "out of memory";
            goto fail;
        }
    }

    if (changed) {
        graph_evaluate(g);
        socket_notify_subscribers(g, true);
    }
    fd_printf_nb(fd, LNMGR_SIGNAL_REPLY, node, sig,
                 json_value, changed ? "true" : "false");
    return SOCKET_CLOSE;

fail:
    wait_reply(fd, error);
    return SOCKET_CLOSE;
}

static void notify_deleted(struct graph *g, const char *id)
{
    for (struct listener *l = subscribers, *next; l; l = next) {
        next = l->next;
        struct subscriber *s = (struct subscriber *)l;
        if (s->filter[0] && strcmp(s->filter, id))
            continue;
        struct node_state **pp = &s->states;
        while (*pp && strcmp((*pp)->id, id))
            pp = &(*pp)->next;
        if (*pp) {
            struct node_state *ns = *pp;
            *pp = ns->next;
            free_node_state(ns);
        }
        if (!fd_printf_nb(l->fd,
            "{ \"type\": \"event\", \"change\": \"delete\", \"id\": \"%s\" }\n", id))
            socket_listener_reap(l);
    }
    notify_waiters(g); /* deleted ID now returns "unknown node" */
}

/* A flush ends all old node lifecycles, even for IDs in the new graph.
 * Drop subscriber caches and terminate old waiters before new observations.
 * This walks only existing listener state and allocates no new nodes. */
static void notify_flushed(struct graph *g)
{
    for (struct listener *l = subscribers, *next; l; l = next) {
        next = l->next;
        struct subscriber *s = (struct subscriber *)l;
        while (s->states) {
            struct node_state *ns = s->states;
            if (!fd_printf_nb(l->fd,
                "{ \"type\": \"event\", \"change\": \"delete\", \"id\": \"%s\" }\n", ns->id)) {
                socket_listener_reap(l);
                break;
            }
            s->states = ns->next;
            free_node_state(ns);
        }
    }

    int64_t now = waiters ? monotonic_ms() : 0;
    for (struct listener *l = waiters, *next; l; l = next) {
        next = l->next;
        struct waiter *w = (struct waiter *)l;
        if (expire_waiter(w, now))
            continue;
        wait_reply(l->fd, graph_find_node(g, w->args) ?
                   "graph flushed" : "unknown node");
        socket_listener_reap(l);
    }
}

static int handle_graph_cmd(int fd, struct graph *g, char *line)
{
    if (!can_mutate(fd)) {
        wait_reply(fd, "permission denied");
        return SOCKET_CLOSE;
    }

    bool add = !strncmp(line, "ADD", 3);
    bool replace = !strncmp(line, "REPLACE", 7);
    bool flush = !strcmp(line, "FLUSH");
    bool flushed = false;
    const char *arg = strchr(line, ' ');
    int ret = -EINVAL;
    if (!g->prepared)
        ret = -EPERM;
    else if (flush)
        ret = graph_flush(g);
    else if (arg && arg[1] && strncmp(line, "FLUSH", 5)) {
        arg++;
        if (add)
            ret = config_add_node_json_report(g, arg, &flushed);
        else if (replace)
            ret = config_replace_node_json(g, arg);
        else if (!strpbrk(arg, " \t\r\n\"\\"))
            ret = graph_del_node(g, arg);
    }

    if (ret) {
        const char *error;
        switch (-ret) {
        case EEXIST: error = "node exists"; break;
        case ENOENT: error = add || replace ? "unknown dependency" : "unknown node"; break;
        case ESRCH: error = "unknown node"; break;
        case ELOOP: error = "dependency cycle"; break;
        case EOPNOTSUPP: error = "node type cannot change"; break;
        case EBUSY: error = replace ? "incompatible dependent node" : "node is referenced"; break;
        case EPERM: error = "invalid startup graph"; break;
        case ENOMEM: error = "out of memory"; break;
        default: error = "invalid node or configuration"; break;
        }
        wait_reply(fd, error);
        return SOCKET_CLOSE;
    }

    if (flush || flushed)
        notify_flushed(g);

    if (flush) {
        write_all(fd, LNMGR_FLUSH_OK, sizeof(LNMGR_FLUSH_OK) - 1);
        return SOCKET_CLOSE; /* No observation sync or graph evaluation. */
    }

    if (add) {
        /* ACK means accepted intent, not successful kernel activation.
         * The daemon takes an observation snapshot before evaluation. */
        write_all(fd, LNMGR_ADD_OK, sizeof(LNMGR_ADD_OK) - 1);
        return SOCKET_ADDED;
    }

    if (replace) {
        write_all(fd, LNMGR_REPLACE_OK, sizeof(LNMGR_REPLACE_OK) - 1);
        return SOCKET_REPLACED;
    }

    notify_deleted(g, arg);
    write_all(fd, LNMGR_DELETE_OK, sizeof(LNMGR_DELETE_OK) - 1);
    return SOCKET_CLOSE;
}

enum { SOCKET_CONTINUE = 5 };

static int handle_command(int fd, struct graph *g, char *line)
{

    if (strcmp(line, "HELLO") == 0) {
        if (!fd_printf_nb(fd,
            "{ \"type\": \"hello\", \"version\": 1, "
            "\"features\": [\"status\",\"stats\",\"dump\",\"save\",\"subscribe\",\"subscribe-node\",\"wait\",\"wait-timeout\",\"add\",\"delete\",\"replace\",\"signal\",\"flush\"] }\n"))
            return SOCKET_ERROR;
        return SOCKET_CONTINUE;
    }
    if (!strcmp(line, "ADD") || !strncmp(line, "ADD ", 4) ||
        !strcmp(line, "DELETE") || !strncmp(line, "DELETE ", 7) ||
        !strcmp(line, "REPLACE") || !strncmp(line, "REPLACE ", 8) ||
        !strcmp(line, "FLUSH") || !strncmp(line, "FLUSH ", 6))
        return handle_graph_cmd(fd, g, line);

    if (strcmp(line, "SUBSCRIBE") == 0)
        return add_subscriber(fd, g, NULL);
    if (!strncmp(line, "SUBSCRIBE ", 10))
        return add_subscriber(fd, g, line + 10);

    if (strcmp(line, "WAIT") == 0) {
        wait_reply(fd, "invalid syntax");
        return SOCKET_CLOSE;
    }
    if (strncmp(line, "WAIT ", 5) == 0)
        return handle_wait_cmd(fd, g, line + 5);

    if (strcmp(line, "STATUS") == 0)
        return reply_status_all(fd, g) ? SOCKET_CONTINUE : SOCKET_ERROR;
    if (strncmp(line, "STATUS ", 7) == 0)
        return reply_status_one(fd, g, line + 7) ? SOCKET_CONTINUE : SOCKET_ERROR;
    if (!strcmp(line, "STATS"))
        return reply_stats(fd, g, NULL) ? SOCKET_CONTINUE : SOCKET_ERROR;
    if (!strncmp(line, "STATS ", 6)) {
        if (!lnmgr_valid_name(line + 6))
            return fd_printf_nb(fd, "{ \"error\": \"invalid syntax\" }\n") ?
                   SOCKET_CONTINUE : SOCKET_ERROR;
        return reply_stats(fd, g, line + 6) ? SOCKET_CONTINUE : SOCKET_ERROR;
    }
    if (strcmp(line, "DUMP") == 0)
        return reply_dump(fd, g) ? SOCKET_CONTINUE : SOCKET_ERROR;
    if (strcmp(line, "SAVE") == 0) {
        return reply_save(fd, g) ? SOCKET_CLOSE : SOCKET_ERROR;
    }
    if (!strcmp(line, "SIGNAL") || !strncmp(line, "SIGNAL ", 7))
        return handle_signal_cmd(fd, g, line + (line[6] ? 7 : 6));
    return fd_printf_nb(fd, "{ \"error\": \"unknown command\" }\n") ?
           SOCKET_CONTINUE : SOCKET_ERROR;
}

/* Called before epoll_wait, when no batch holds pointers to clients. */
int socket_client_timeout(void)
{
    int64_t now = monotonic_ms();
    int timeout = -1;
    for (struct listener *l = clients, *next; l; l = next) {
        next = l->next;
        struct pending_client *c = (struct pending_client *)l;
        int64_t left = c->deadline - now;
        if (now < 0 || left <= 0) {
            client_free(c, true);
            continue;
        }
        if (timeout < 0 || left < timeout)
            timeout = (int)left;
    }
    for (struct listener *l = waiters, *next; l; l = next) {
        next = l->next;
        struct waiter *w = (struct waiter *)l;
        if (!w->deadline || expire_waiter(w, now))
            continue;
        int64_t left = w->deadline - now;
        /* epoll_wait takes int milliseconds; represent longer deadlines
         * without overflow and recompute after each wakeup. */
        int ms = left > INT_MAX ? INT_MAX : (int)left;
        if (timeout < 0 || ms < timeout)
            timeout = ms;
    }
    return timeout;
}

static bool client_arm(struct pending_client *c, int op)
{
    struct epoll_event event = {
        .events = c->out_len ? EPOLLOUT : EPOLLIN,
        .data.ptr = &c->listener,
    };
    return epoll_ctl(listener_epfd, op, c->listener.fd, &event) == 0;
}

/* Takes ownership even on rejection. */
void socket_client_open(int fd)
{
    if (client_count >= SOCKET_MAX_PENDING_CLIENTS) {
        wait_reply(fd, "too many pending clients");
        close(fd);
        return;
    }
    struct pending_client *c = calloc(1, sizeof(*c));
    int64_t now = monotonic_ms();
    if (!c || now < 0) {
        wait_reply(fd, c ? "clock unavailable" : "out of memory");
        free(c);
        close(fd);
        return;
    }
    c->listener.fd = fd;
    c->listener.pending = true;
    c->deadline = now + SOCKET_COMMAND_TIMEOUT_MS;
    if (!client_arm(c, EPOLL_CTL_ADD)) {
        free(c);
        close(fd);
        return;
    }
    c->listener.next = clients;
    c->listener.prev = &clients;
    if (clients)
        clients->prev = &c->listener.next;
    clients = &c->listener;
    client_count++;
}

static void command_error(int fd, int rc)
{
    if (rc != -ENODATA)
        wait_reply(fd, rc == -E2BIG ? "command too long" :
                       rc == -ENOMEM ? "out of memory" : "invalid request");
}

/* One ready pending client, with a bounded read/flush per dispatch.
 * Transfer fd ownership to WAIT/WATCH only after removing its registration. */
int socket_client_event(void *ptr, struct graph *g, uint32_t events)
{
    struct pending_client *c = ptr;
    int fd = c->listener.fd;
    /* Kernel work earlier in this batch may have consumed the remaining
     * command budget. Do not execute an already expired mutation. */
    int64_t now = monotonic_ms();
    if (now < 0 || now >= c->deadline || (events & (EPOLLERR | EPOLLHUP))) {
        client_free(c, true);
        return SOCKET_CLOSE;
    }
    if (c->out_len) {
        size_t left = c->out_len - c->out_off;
        if (left > 65536)
            left = 65536;
        ssize_t n = send(fd, c->out + c->out_off, left,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                return SOCKET_KEEP;
            client_free(c, true);
            return SOCKET_CLOSE;
        }
        c->out_off += (size_t)n;
        if (c->out_off < c->out_len)
            return SOCKET_KEEP;
        client_release_output(c);
        if (c->close_after_write || !client_arm(c, EPOLL_CTL_MOD)) {
            client_free(c, true);
            return SOCKET_CLOSE;
        }
        return SOCKET_KEEP;
    }
    int rc = read_command(c);
    if (!rc)
        return SOCKET_KEEP;
    if (rc < 0) {
        command_error(fd, rc);
        client_free(c, true);
        return SOCKET_CLOSE;
    }
    if (epoll_ctl(listener_epfd, EPOLL_CTL_DEL, fd, NULL) < 0) {
        client_free(c, true);
        return SOCKET_CLOSE;
    }
    /* A WATCH snapshot and subsequent events never queue. Deferred WAIT
     * completions are best effort; immediate replies may use EPOLLOUT. */
    if (strncmp(c->line, "SUBSCRIBE", 9))
        reply_client = c;
    int result = handle_command(fd, g, c->line);
    reply_client = NULL;
    c->len = 0;
    if (result == SOCKET_KEEP) {
        client_free(c, false);
        return result;
    }

    now = monotonic_ms();
    c->deadline = now + SOCKET_COMMAND_TIMEOUT_MS;
    if (now >= 0 && !c->output_failed && result != SOCKET_ERROR &&
        (result == SOCKET_CONTINUE || c->out_len)) {
        c->close_after_write = result != SOCKET_CONTINUE;
        if (client_arm(c, EPOLL_CTL_ADD))
            return result == SOCKET_CONTINUE ? SOCKET_KEEP : result;
    }
    client_free(c, true);
    return result == SOCKET_CONTINUE ? SOCKET_CLOSE : result;
}

/* Synchronous unit-test entry point for complete, half-closed socketpair
 * requests. Production uses socket_client_open/event exclusively. */
int socket_handle_client(int fd, struct graph *g)
{
    struct pending_client c = { .listener.fd = fd };
    int result;
    do {
        int rc = read_command(&c);
        if (rc <= 0) {
            if (rc < 0)
                command_error(fd, rc);
            result = SOCKET_CLOSE;
            break;
        }
        result = handle_command(fd, g, c.line);
        c.len = 0;
    } while (result == SOCKET_CONTINUE);
    free(c.line);
    return result;
}

void socket_close(int fd, const char *path)
{
    while (clients)
        socket_listener_reap(clients);
    while (waiters)
        socket_listener_reap(waiters);
    while (subscribers)
        socket_listener_reap(subscribers);
    if (fd >= 0 && fd == control_fd) {
        /* Do not unlink a replacement endpoint installed by another owner. */
        if (path && same_inode(path, &control_inode))
            unlink(path);
        close(fd);
        control_fd = -1;
        close(control_lock);
        control_lock = -1;
    } else if (fd >= 0) {
        close(fd);
    }
    if (fd >= 0)
        listener_epfd = -1;
}