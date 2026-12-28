// SPDX-License-Identifier: MIT
#include <linux/netlink.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <net/if.h>

#include "signal_nl80211.h"
#include "signal_genl.h"
#include "kernel/kernel_netlink.h"
#include "graph.h"

enum { STA_MODE, STA_AUTH, STA_ASSOC, STA_AUTHORIZED };
const char *const wifi_sta_signals[WIFI_STA_SIGNAL_COUNT] = {
    "sta_mode", "sta_authenticated", "sta_associated", "sta_authorized"
};

static const uint32_t sta_bits[] = {
    0, 1U << NL80211_STA_FLAG_AUTHENTICATED,
    1U << NL80211_STA_FLAG_ASSOCIATED, 1U << NL80211_STA_FLAG_AUTHORIZED
};

static int nl_fd = -1;
static uint16_t nl80211_family;
static uint32_t seq;

/* Netlink permits one multipart dump in flight per socket. Coalesce
 * requests per interface, and publish the selected peer only at DONE. */
static struct {
    uint32_t seq;
    bool found, ambiguous, interrupted;
    uint8_t peer[6];
    struct nl80211_sta_flag_update flags;
} station_dump;

bool signal_nl80211_is_sta_signal(const char *name)
{
    for (size_t i = 0; i < WIFI_STA_SIGNAL_COUNT; i++)
        if (!strcmp(name, wifi_sta_signals[i]))
            return true;
    return false;
}

static bool signal_true(const struct node *n, const char *name)
{
    for (const struct signal *s = n->signals; s; s = s->next)
        if (!strcmp(s->name, name))
            return s->observed && s->value;
    return false;
}

static bool forget_signal(struct node *n, size_t i)
{
    for (struct signal *s = n->signals; s; s = s->next)
        if (!strcmp(s->name, wifi_sta_signals[i]) && s->observed) {
            s->observed = false;
            s->value = false;
            return true;
        }
    return false;
}

static void cancel_station(struct node *n)
{
    n->wifi_sta_seq = 0;
    n->wifi_sta_pending = false;
}

static bool forget_connection(struct node *n)
{
    bool changed = false;
    cancel_station(n);
    memset(n->wifi_peer, 0, sizeof(n->wifi_peer));
    n->wifi_sta_event_known = 0;
    for (size_t i = STA_AUTH; i < WIFI_STA_SIGNAL_COUNT; i++)
        changed |= forget_signal(n, i);
    return changed;
}

bool signal_nl80211_clear_sta(struct node *n)
{
    n->wifi_mode_seq = 0;
    bool changed = forget_connection(n);
    return forget_signal(n, STA_MODE) || changed;
}

static bool set_connection(struct graph *g, struct node *n, bool value)
{
    bool changed = false;
    for (size_t i = STA_AUTH; i < WIFI_STA_SIGNAL_COUNT; i++) {
        n->wifi_sta_event_known |= 1U << i;
        changed |= graph_set_signal(g, n->id, wifi_sta_signals[i], value);
    }
    return changed;
}

bool signal_nl80211_link_down(struct graph *g, struct node *n)
{
    cancel_station(n);
    memset(n->wifi_peer, 0, sizeof(n->wifi_peer));
    return signal_true(n, wifi_sta_signals[STA_MODE]) &&
           set_connection(g, n, false);
}

static bool have_peer(const uint8_t *peer)
{
    static const uint8_t zero[6];
    return memcmp(peer, zero, sizeof(zero)) != 0;
}

static bool eligible(const struct node *n)
{
    return n->kind == KIND_LINK_WIFI && n->kernel_present && n->link_known;
}

static bool station_up(const struct node *n)
{
    return eligible(n) && signal_true(n, wifi_sta_signals[STA_MODE]) &&
           signal_true(n, "admin_up");
}

int signal_nl80211_fd(void)
{
    if (nl_fd < 0) {
        nl_fd = signal_genl_subscribe_extra("nl80211", "config", "mlme",
                                          &nl80211_family);
        seq = 1;
    }
    return nl_fd;
}

static int request(uint8_t cmd, uint16_t flags, uint32_t ifindex,
                   uint32_t *request_seq)
{
    if (++seq == 0)
        ++seq;
    struct {
        struct nlmsghdr nlh;
        struct genlmsghdr genl;
        struct nlattr attr;
        uint32_t ifindex;
    } req = {
        .nlh = {
            .nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN) +
                         NLA_ALIGN(NLA_HDRLEN + sizeof(ifindex)),
            .nlmsg_type = nl80211_family,
            .nlmsg_flags = NLM_F_REQUEST | flags,
            .nlmsg_seq = seq,
        },
        .genl = { .cmd = cmd },
        .attr = {
            .nla_type = NL80211_ATTR_IFINDEX,
            .nla_len = NLA_HDRLEN + sizeof(ifindex),
        },
        .ifindex = ifindex,
    };
    ssize_t len = send(nl_fd, &req, req.nlh.nlmsg_len, MSG_DONTWAIT);
    if (len < 0)
        return -errno;
    if (len != (ssize_t)req.nlh.nlmsg_len)
        return -EIO;
    *request_seq = seq;
    return 0;
}

/* Snapshot requests are asynchronous; replies use NEW_INTERFACE. */
int signal_nl80211_sync(struct graph *g)
{
    if (nl_fd < 0)
        return -ENODEV;

    int ret = 0;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!eligible(n) || !n->enabled)
            continue;

        uint32_t ifindex = if_nametoindex(n->id);
        if (!ifindex || ifindex != n->kernel_ifindex)
            continue;
        int r = request(NL80211_CMD_GET_INTERFACE, 0, ifindex,
                        &n->wifi_mode_seq);
        if (r < 0)
            ret = r;
    }
    return ret;
}

/* Called only after draining a notification batch. Never poll for STA
 * info, and never issue a station dump for an AP interface. */
static bool start_station_dump(struct graph *g)
{
    bool changed = false;
    if (station_dump.seq)
        return false;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->wifi_sta_pending)
            continue;
        n->wifi_sta_pending = false;
        if (!station_up(n))
            continue;
        memset(&station_dump, 0, sizeof(station_dump));
        if (request(NL80211_CMD_GET_STATION, NLM_F_DUMP, n->kernel_ifindex,
                    &station_dump.seq) == 0) {
            n->wifi_sta_seq = station_dump.seq;
            return changed;
        }
        for (size_t i = STA_AUTH; i < WIFI_STA_SIGNAL_COUNT; i++)
            if (!(n->wifi_sta_event_known & (1U << i)))
                changed |= forget_signal(n, i);
    }
    return changed;
}

static struct node *dump_node(struct graph *g)
{
    if (station_dump.seq)
        for (struct node *n = g->nodes; n; n = n->next)
            if (n->wifi_sta_seq == station_dump.seq && station_up(n))
                return n;
    return NULL;
}

static bool finish_dump(struct graph *g, bool complete)
{
    struct node *n = dump_node(g);
    bool changed = false;
    if (n) {
        n->wifi_sta_seq = 0;
        if (complete && !station_dump.interrupted &&
            station_dump.found && !station_dump.ambiguous) {
            memcpy(n->wifi_peer, station_dump.peer, sizeof(n->wifi_peer));
            for (size_t i = STA_AUTH; i < WIFI_STA_SIGNAL_COUNT; i++) {
                if (station_dump.flags.mask & sta_bits[i]) {
                    n->wifi_sta_event_known &= ~(1U << i);
                    changed |= graph_set_signal(g, n->id, wifi_sta_signals[i],
                              !!(station_dump.flags.set & sta_bits[i]));
                } else if (!(n->wifi_sta_event_known & (1U << i))) {
                    changed |= forget_signal(n, i);
                }
            }
        } else {
            /* Unsupported/ambiguous dump results are unknown. Direct
             * connection events remain evidence until invalidated. */
            for (size_t i = STA_AUTH; i < WIFI_STA_SIGNAL_COUNT; i++)
                if (!(n->wifi_sta_event_known & (1U << i)))
                    changed |= forget_signal(n, i);
            if (!n->wifi_sta_event_known)
                memset(n->wifi_peer, 0, sizeof(n->wifi_peer));
        }
    }
    memset(&station_dump, 0, sizeof(station_dump));
    return changed;
}

static void collect_station(struct node *n, const uint8_t *peer,
                            const struct nlattr *info)
{
    if (!have_peer(peer) || !info)
        return;
    struct nl80211_sta_flag_update flags = {0};
    int rem = info->nla_len - NLA_HDRLEN;
    for (struct nlattr *a = (void *)((char *)info + NLA_HDRLEN);
         nla_ok(a, rem); a = nla_next(a, &rem))
        if ((a->nla_type & NLA_TYPE_MASK) == NL80211_STA_INFO_STA_FLAGS)
            nla_read(a, &flags, sizeof(flags));
    if (rem)
        return;

    /* Only observe the infrastructure peer. A TDLS peer must never
     * satisfy the WAN's readiness. If the driver doesn't identify TDLS,
     * require an AP address learned from a connection event. */
    uint32_t tdls = 1U << NL80211_STA_FLAG_TDLS_PEER;
    if ((flags.mask & tdls) && (flags.set & tdls))
        return;
    if (have_peer(n->wifi_peer)) {
        if (memcmp(n->wifi_peer, peer, sizeof(n->wifi_peer)))
            return;
    } else if (!(flags.mask & tdls)) {
        return;
    }

    if (station_dump.found) {
        station_dump.ambiguous = true;
        return;
    }
    station_dump.found = true;
    memcpy(station_dump.peer, peer, sizeof(station_dump.peer));
    station_dump.flags = flags;
}

static bool handle_mode(struct graph *g, struct node *n, uint32_t mode)
{
    bool sta = mode == NL80211_IFTYPE_STATION;
    bool was_sta = signal_true(n, wifi_sta_signals[STA_MODE]);
    bool changed = mode > NL80211_IFTYPE_UNSPECIFIED && mode < NUM_NL80211_IFTYPES
                 ? graph_set_signal(g, n->id, wifi_sta_signals[STA_MODE], sta)
                 : forget_signal(n, STA_MODE);
    if (n->topo.is_bridge_port)
        changed |= graph_set_signal(g, n->id, "ap_mode", mode == NL80211_IFTYPE_AP);
    if (!sta || !was_sta)
        changed |= forget_connection(n);
    if (sta) {
        if (station_up(n))
            n->wifi_sta_pending = true;
        else
            changed |= signal_nl80211_link_down(g, n);
    }
    return changed;
}

static bool handle_mlme(struct graph *g, struct node *n, uint8_t cmd,
                        const uint8_t *peer, bool have_status, uint16_t status)
{
    if (!station_up(n))
        return false;
    bool changed = false;
    switch (cmd) {
    case NL80211_CMD_CONNECT:
        if (!have_status)
            break;
        if (status) {
            /* Failed attempts need not tear down an existing connection. */
            break;
        }
        /* fall through */
    case NL80211_CMD_ROAM:
        changed |= forget_connection(n);
        if (have_peer(peer))
            memcpy(n->wifi_peer, peer, sizeof(n->wifi_peer));
        n->wifi_sta_event_known |= (1U << STA_AUTH) | (1U << STA_ASSOC);
        changed |= graph_set_signal(g, n->id, wifi_sta_signals[STA_AUTH], true);
        changed |= graph_set_signal(g, n->id, wifi_sta_signals[STA_ASSOC], true);
        break;
    case NL80211_CMD_DISCONNECT:
        cancel_station(n);
        memset(n->wifi_peer, 0, sizeof(n->wifi_peer));
        return set_connection(g, n, false);
    case NL80211_CMD_PORT_AUTHORIZED:
        if (!have_peer(peer) ||
            (have_peer(n->wifi_peer) && memcmp(n->wifi_peer, peer, sizeof(n->wifi_peer))))
            return false;
        cancel_station(n);
        memcpy(n->wifi_peer, peer, sizeof(n->wifi_peer));
        return set_connection(g, n, true);
    case NL80211_CMD_DEAUTHENTICATE:
    case NL80211_CMD_DISASSOCIATE:
        /* MLME frames may refer to a previous AP, not the current
         * association. Re-read station flags rather than guessing. */
        changed |= forget_connection(n);
        break;
    case NL80211_CMD_AUTHENTICATE:
    case NL80211_CMD_ASSOCIATE:
        if (!signal_true(n, wifi_sta_signals[STA_ASSOC]))
            changed |= forget_connection(n);
        break;
    case NL80211_CMD_NEW_STATION:
    case NL80211_CMD_SET_STATION:
        break;
    case NL80211_CMD_DEL_STATION:
        if (have_peer(peer) && !memcmp(n->wifi_peer, peer, sizeof(n->wifi_peer)))
            changed |= forget_connection(n);
        break;
    default:
        return false;
    }
    /* A reply generated before this event must not overwrite it. */
    cancel_station(n);
    n->wifi_sta_pending = true;
    return changed;
}

static bool handle_message(struct graph *g, struct nlmsghdr *nh)
{
    if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
        if (!station_dump.seq || nh->nlmsg_seq != station_dump.seq) {
            if (nh->nlmsg_type == NLMSG_ERROR && nh->nlmsg_seq)
                for (struct node *n = g->nodes; n; n = n->next)
                    if (n->wifi_mode_seq == nh->nlmsg_seq)
                        return signal_nl80211_clear_sta(n);
            return false;
        }
        int status = 0;
        if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof(status)))
            memcpy(&status, NLMSG_DATA(nh), sizeof(status));
        return finish_dump(g, nh->nlmsg_type == NLMSG_DONE &&
                           !(nh->nlmsg_flags & NLM_F_DUMP_INTR) && !status);
    }
    if (nh->nlmsg_type != nl80211_family ||
        nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
        return false;

    const struct genlmsghdr *genl = NLMSG_DATA(nh);
    uint32_t ifindex = 0, mode = NL80211_IFTYPE_UNSPECIFIED;
    uint16_t status = 0;
    uint8_t peer[6] = {0};
    bool have_mode = false, have_status = false;
    const struct nlattr *info = NULL;
    int rem = nh->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
    for (struct nlattr *a = (void *)((char *)genl + GENL_HDRLEN);
         nla_ok(a, rem); a = nla_next(a, &rem)) {
        switch (a->nla_type & NLA_TYPE_MASK) {
        case NL80211_ATTR_IFINDEX:
            nla_read(a, &ifindex, sizeof(ifindex));
            break;
        case NL80211_ATTR_IFTYPE:
            have_mode = nla_read(a, &mode, sizeof(mode));
            break;
        case NL80211_ATTR_MAC:
            nla_read(a, peer, sizeof(peer));
            break;
        case NL80211_ATTR_STATUS_CODE:
            have_status = nla_read(a, &status, sizeof(status));
            break;
        case NL80211_ATTR_STA_INFO:
            info = a;
            break;
        }
    }
    if (rem || !ifindex)
        return false;

    char ifname[IF_NAMESIZE];
    if (!if_indextoname(ifindex, ifname))
        return false;
    struct node *n = graph_find_node(g, ifname);
    if (!n || !eligible(n) || n->kernel_ifindex != ifindex)
        return false;

    if (genl->cmd == NL80211_CMD_NEW_INTERFACE ||
        genl->cmd == NL80211_CMD_SET_INTERFACE ||
        genl->cmd == NL80211_CMD_DEL_INTERFACE) {
        if (nh->nlmsg_seq && nh->nlmsg_seq != n->wifi_mode_seq)
            return false;
        n->wifi_mode_seq = 0;
        if (genl->cmd == NL80211_CMD_DEL_INTERFACE) {
            bool changed = signal_nl80211_clear_sta(n);
            if (n->topo.is_bridge_port)
                changed |= graph_set_signal(g, ifname, "ap_mode", false);
            return changed;
        }
        return have_mode && handle_mode(g, n, mode);
    }

    if (nh->nlmsg_seq) {
        if (genl->cmd == NL80211_CMD_NEW_STATION &&
            nh->nlmsg_seq == station_dump.seq && n == dump_node(g)) {
            station_dump.interrupted |= !!(nh->nlmsg_flags & NLM_F_DUMP_INTR);
            collect_station(n, peer, info);
        }
        return false;
    }
    return handle_mlme(g, n, genl->cmd, peer, have_status, status);
}

/* A missed notification invalidates both mode and connection observations. */
bool signal_nl80211_invalidate(struct graph *g)
{
    bool changed = false;
    memset(&station_dump, 0, sizeof(station_dump));
    for (struct node *n = g->nodes; n; n = n->next) {
        if (n->kind == KIND_LINK_WIFI)
            changed |= signal_nl80211_clear_sta(n);
        for (struct signal *s = n->signals; s; s = s->next)
            if (!strcmp(s->name, "ap_mode") && s->observed) {
                s->observed = false;
                changed = true;
            }
    }
    return changed;
}

bool signal_nl80211_handle(struct graph *g)
{
    bool changed = false;
    for (unsigned int i = 0; i < NETLINK_EVENT_BATCH_MAX; i++) {
        union { struct nlmsghdr align; char buf[8192]; } reply;
        struct sockaddr_nl sender;
        socklen_t slen = sizeof(sender);
        ssize_t len = recvfrom(nl_fd, reply.buf, sizeof(reply.buf),
                               MSG_DONTWAIT | MSG_TRUNC,
                               (struct sockaddr *)&sender, &slen);
        if (len < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOBUFS) {
                changed |= signal_nl80211_invalidate(g);
                signal_nl80211_sync(g);
            }
            break;
        }
        if (!len)
            break;
        if (slen != sizeof(sender) || sender.nl_pid != 0)
            continue;
        if ((size_t)len > sizeof(reply.buf)) {
            changed |= signal_nl80211_invalidate(g);
            signal_nl80211_sync(g);
            continue;
        }
        for (struct nlmsghdr *nh = (void *)reply.buf; NLMSG_OK(nh, len);
             nh = NLMSG_NEXT(nh, len))
            changed |= handle_message(g, nh);
        if (len > 0) {
            changed |= signal_nl80211_invalidate(g);
            signal_nl80211_sync(g);
        }
    }
    changed |= start_station_dump(g);
    return changed;
}

void signal_nl80211_close(void)
{
    if (nl_fd >= 0) {
        close(nl_fd);
        nl_fd = -1;
    }
    memset(&station_dump, 0, sizeof(station_dump));
}
