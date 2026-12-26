#include <stdlib.h>
#include <string.h>
#include <linux/rtnetlink.h>

#include "graph.h"
#include "signal_route.h"

int signal_route_family(const char *name)
{
    if (!strcmp(name, "default4"))
        return AF_INET;
    if (!strcmp(name, "default6"))
        return AF_INET6;
    return AF_UNSPEC;
}

static uint32_t default_table(const struct node *n)
{
    return n->vrf_context_unknown ? 0 : n->vrf_table ? n->vrf_table : RT_TABLE_MAIN;
}

static bool is_default(const struct node *n, const struct observed_route *r)
{
    uint32_t table = default_table(n);
    return table && r->route.table == table && !r->route.dst.prefixlen;
}

bool signal_route_default_known(const struct node *n)
{
    return n->route_known && !n->vrf_context_unknown;
}

/* On known table changes, a default set may change without a route
 * notification. The selected table is part of each route's identity.
 * Unknown intervals establish a new baseline, never a false change. */
bool signal_route_set_vrf(struct node *n, uint32_t ifindex,
                          uint32_t table, bool unknown)
{
    if (n->vrf_ifindex == ifindex && n->vrf_table == table &&
        n->vrf_context_unknown == unknown)
        return false;
    uint32_t previous = default_table(n);
    bool old_unknown = n->vrf_context_unknown;
    n->vrf_ifindex = ifindex;
    n->vrf_table = table;
    n->vrf_context_unknown = unknown;
    uint32_t next = default_table(n);
    if (unknown != old_unknown) {
        n->default_epoch++;
    } else if (previous != next && !unknown) {
        bool v4 = false, v6 = false;
        for (const struct observed_route *r = n->observed_routes; r; r = r->next)
            if (!r->route.dst.prefixlen &&
                (r->route.table == previous || r->route.table == next)) {
                if (r->route.dst.family == AF_INET)
                    v4 = true;
                else if (r->route.dst.family == AF_INET6)
                    v6 = true;
            }
        n->default4_revision += v4;
        n->default6_revision += v6;
    }
    n->link_attr_revision++;
    return true;
}

bool signal_route_default(const struct node *n, int family)
{
    if (!signal_route_default_known(n) || !n->kernel_present)
        return false;
    for (const struct observed_route *r = n->observed_routes; r; r = r->next)
        if (is_default(n, r) && r->route.dst.family == family)
            return true;
    return false;
}

static void route_changed(struct node *n, const struct observed_route *r)
{
    n->route_revision++;
    if (is_default(n, r)) {
        if (r->route.dst.family == AF_INET)
            n->default4_revision++;
        else
            n->default6_revision++;
    }
}

static void remove_route(struct node *n, struct observed_route **pp)
{
    struct observed_route *r = *pp;
    *pp = r->next;
    route_changed(n, r);
    free(r);
}

bool signal_route_clear(struct node *n)
{
    bool changed = n->observed_routes != NULL;
    while (n->observed_routes)
        remove_route(n, &n->observed_routes);
    return changed;
}

void signal_route_dump_begin(struct graph *g)
{
    g->route_incomplete = false;
    g->route_dumping = true;
    for (struct node *n = g->nodes; n; n = n->next)
        for (struct observed_route *r = n->observed_routes; r; r = r->next)
            r->seen = false;
}

bool signal_route_dump_end(struct graph *g, bool complete)
{
    complete = complete && !g->route_incomplete;
    g->route_dumping = false;
    for (struct node *n = g->nodes; n; n = n->next) {
        bool known = complete && n->link_known;
        n->route_known = known;
        if (!complete)
            n->route_epoch++;
        struct observed_route **pp = &n->observed_routes;
        while (*pp) {
            if (!complete || !(*pp)->seen)
                remove_route(n, pp);
            else
                pp = &(*pp)->next;
        }
    }
    return complete;
}

/* The FIB key used to detect potentially replacing notifications. Multiple
 * nexthops can legitimately share it, so do not guess which one was removed. */
static int key_cmp(const struct observed_route *a, const struct observed_route *b)
{
    int c = memcmp(&a->route.dst, &b->route.dst, sizeof(a->route.dst));
    if (c)
        return c;
    if (a->route.table != b->route.table)
        return a->route.table < b->route.table ? -1 : 1;
    if (a->route.metric != b->route.metric)
        return a->route.metric < b->route.metric ? -1 : 1;
    return 0;
}

static int route_cmp(const struct observed_route *a, const struct observed_route *b)
{
    int c = key_cmp(a, b);
    if (c)
        return c;
    if (a->route.has_via != b->route.has_via)
        return (int)a->route.has_via - b->route.has_via;
    c = memcmp(a->route.via, b->route.via, sizeof(a->route.via));
    if (c)
        return c;
    if (a->proto != b->proto)
        return (int)a->proto - b->proto;
    if (a->scope != b->scope)
        return (int)a->scope - b->scope;
    if (a->route.onlink != b->route.onlink)
        return (int)a->route.onlink - b->route.onlink;
    if (a->route.has_src != b->route.has_src)
        return (int)a->route.has_src - b->route.has_src;
    return memcmp(a->route.src, b->route.src, sizeof(a->route.src));
}

/* Observe ordinary unicast routes with an explicit output interface.
 * Source-specific routes, TOS selectors, ECMP and nexthop objects are
 * intentionally outside this first observation model. */
bool signal_route_apply(struct graph *g, const struct nlmsghdr *nh, bool snapshot)
{
    if (nh->nlmsg_type != RTM_NEWROUTE && nh->nlmsg_type != RTM_DELROUTE)
        return false;
    if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)))
        goto malformed;
    const struct rtmsg *m = NLMSG_DATA(nh);
    size_t size;
    if (m->rtm_family == AF_INET && m->rtm_dst_len <= 32)
        size = 4;
    else if (m->rtm_family == AF_INET6 && m->rtm_dst_len <= 128)
        size = 16;
    else
        return false;
    if (m->rtm_src_len || m->rtm_tos || (m->rtm_flags & RTM_F_CLONED))
        return false;

    struct observed_route r = {
        .route.dst = { .family = m->rtm_family, .prefixlen = m->rtm_dst_len },
        .route.table = m->rtm_table,
        .route.onlink = !!(m->rtm_flags & RTNH_F_ONLINK),
        .proto = m->rtm_protocol, .scope = m->rtm_scope,
    };
    bool unsupported = m->rtm_type != RTN_UNICAST;
    bool have_dst = false;
    uint32_t index = 0;
    int len = RTM_PAYLOAD(nh);
    for (struct rtattr *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        uint32_t *value = NULL;
        switch (a->rta_type & NLA_TYPE_MASK) {
        case RTA_DST:
            if (RTA_PAYLOAD(a) != size)
                goto malformed;
            memcpy(r.route.dst.bytes, RTA_DATA(a), size);
            have_dst = true;
            break;
        case RTA_GATEWAY:
            if (RTA_PAYLOAD(a) != size)
                goto malformed;
            memcpy(r.route.via, RTA_DATA(a), size);
            r.route.has_via = true;
            break;
        case RTA_PREFSRC:
            if (RTA_PAYLOAD(a) != size)
                goto malformed;
            memcpy(r.route.src, RTA_DATA(a), size);
            r.route.has_src = true;
            break;
        case RTA_OIF: value = &index; break;
        case RTA_PRIORITY: value = &r.route.metric; break;
        case RTA_TABLE: value = &r.route.table; break;
        case RTA_MULTIPATH:
        case RTA_NH_ID:
        case RTA_VIA:
        case RTA_ENCAP:
        case RTA_ENCAP_TYPE:
            unsupported = true;
            break;
        default: break;
        }
        if (value) {
            if (RTA_PAYLOAD(a) != sizeof(*value))
                goto malformed;
            memcpy(value, RTA_DATA(a), sizeof(*value));
        }
    }
    if (len || (!have_dst && m->rtm_dst_len))
        goto malformed;

    struct node *n = NULL;
    if (!unsupported && index)
        for (n = g->nodes; n; n = n->next)
            if (n->kernel_present && n->kernel_ifindex == index)
                break;

    struct observed_route **pp = n ? &n->observed_routes : NULL;
    while (pp && *pp && route_cmp(*pp, &r) < 0)
        pp = &(*pp)->next;
    bool exists = pp && *pp && !route_cmp(*pp, &r);

    if (nh->nlmsg_type == RTM_DELROUTE && exists) {
        remove_route(n, pp);
        return true;
    }
    if (nh->nlmsg_type == RTM_NEWROUTE && exists) {
        (*pp)->seen = true;
        if (!snapshot && (nh->nlmsg_flags & NLM_F_REPLACE))
            g->route_resync = true;
        return false;
    }

    /* A replacement may move to another (even unmonitored) output device,
     * or change gateway/protocol without an accompanying DELROUTE. For
     * ambiguous keys, reconcile from an authoritative dump, not a guess.
     * Ordinary additions/deletions stay entirely event-driven. */
    if (!snapshot) {
        /* Even a deletion absent from the current cache may precede
         * a stale row in an in-progress snapshot. */
        if (n && g->route_dumping && nh->nlmsg_type == RTM_DELROUTE) {
            g->route_resync = true;
            return false;
        }
        if (n && (nh->nlmsg_flags & NLM_F_REPLACE)) {
            g->route_resync = true;
            return false;
        }
        for (struct node *old = g->nodes; old; old = old->next)
            for (struct observed_route *x = old->observed_routes; x; x = x->next)
                if (!key_cmp(x, &r)) {
                    g->route_resync = true;
                    return false;
                }
    }
    if (!n || nh->nlmsg_type == RTM_DELROUTE)
        return false;
    struct observed_route *new = malloc(sizeof(*new));
    if (!new)
        goto malformed;
    *new = r;
    new->seen = true;
    new->next = *pp;
    *pp = new;
    route_changed(n, new);
    return true;

malformed:
    g->route_incomplete = true;
    for (struct node *node = g->nodes; node; node = node->next) {
        node->route_known = false;
        node->route_epoch++;
    }
    return true;
}
