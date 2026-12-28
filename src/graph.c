#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>

#include "graph.h"
#include "signal/signal_nl80211.h"
#include "actions/actions.h"
#include "actions/actions_bridge_port.h"
#include "actions/actions_bond.h"
#include "actions/actions_batadv.h"
#include "features/features_batadv.h"
#include "actions/actions_vrf.h"
#include "actions/actions_virtual.h"
#include "features/features_vrf.h"
#include "features/features_tunnel.h"
#include "features/features_overlay.h"
#include "features/features_bond.h"
#include "kernel/kernel_virtual.h"
#include "enum_str.h"

#include "features/features.h"
#include "features/features_master.h"
#include "features/features_vlan.h"
#include "features/features_macipvlan.h"
#include "features/features_peer.h"
#include "features/features_tuntap.h"
#include "features/features_vpn.h"
#include "features/features_bridge.h"
#include "kernel/kernel_bridge.h"
#include "features/features_bridge_port.h"
#include "features/features_address.h"
#include "features/features_link_attrs.h"
#include "features/features_offload.h"
#include "features/features_can.h"
#include "features/features_route.h"
#include "signal/signal_address.h"
#include "signal/signal_route.h"
#include "signal/signal_vrf.h"

static struct signal *find_signal(struct node *n, const char *name)
{
    for (struct signal *s = n->signals; s; s = s->next) {
        if (strcmp(s->name, name) == 0)
            return s;
    }
    return NULL;
}

static struct node *node_create(const char *id, node_kind_t kind)
{
    const struct node_kind_desc *kd;
    struct node *n;

    kd = node_kind_lookup(kind);
    if (!kd)
        return NULL;

    size_t len = strlen(id) + 1;
    n = calloc(1, sizeof(*n) + len);
    if (!n)
        return NULL;
    memcpy(n->id, id, len);
    n->kind      = kind;
    n->type      = kd->type;

    n->auto_up      = false;
    n->present      = false;
    n->auto_latched = false;
    n->enabled   = false;
    n->state     = NODE_INACTIVE;
    n->activated = false;
    n->fail_reason = FAIL_NONE;

    n->requires  = NULL;
    n->actions = action_ops_for_kind(n->kind);

    return n;
}

static void node_free_intent(struct node *n)
{
    struct require *r = n->requires;
    while (r) {
        struct require *tmp = r;
        r = r->next;
        free(tmp);
    }

    struct signal *s = n->signals;
    while (s) {
        struct signal *tmp = s;
        s = s->next;
        free(tmp);
    }

    node_features_free(n->features);
    while (n->topo.vlans) {
        struct l2_vlan *v = n->topo.vlans;
        n->topo.vlans = v->next;
        free(v);
    }

    n->requires = NULL;
    n->signals = NULL;
    n->features = NULL;
}

static void node_destroy(struct node *n)
{
    node_free_intent(n);
    graph_clear_link_attrs(n);
    signal_address_clear(n);
    signal_route_clear(n);
    free(n);
}

/*
 * Graph lifecycle
 */

static void graph_error(struct graph *g,
                        struct node *n,
                        const char *fmt, ...)
{
    (void)g;

    va_list ap;
    va_start(ap, fmt);

    fprintf(stderr, "node '%s': ", n->id);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");

    va_end(ap);
}

struct graph *graph_create(void)
{
    return calloc(1, sizeof(struct graph));
}

void graph_destroy(struct graph *g)
{
    struct node *n = g->nodes;
    while (n) {
        struct node *tmp = n;
        n = n->next;
        node_destroy(tmp);
    }
    signal_vrf_clear(g);
    free(g);
}

/*
 * Node management
 */
struct node *graph_find_node(struct graph *g, const char *id)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        if (strcmp(n->id, id) == 0)
            return n;
    }
    return NULL;
}

struct node *graph_add_node(struct graph *g,
                            const char *id,
                            node_kind_t kind)
{
    if (graph_find_node(g, id))
        return NULL;

    const struct node_kind_desc *kd = node_kind_lookup(kind);
    if (!kd)
        return NULL;

    struct node *n = node_create(id, kind);
    if (!n)
        return NULL;

    n->next = g->nodes;
    g->nodes = n;
    return n;
}

static void graph_unlink_slave(struct node *n)
{
    /* Unlink the reverse topology edge, without any kernel action. */
    if (n->topo.master) {
        struct node **pp = &n->topo.master->topo.slaves;
        while (*pp && *pp != n)
            pp = &(*pp)->topo.slave_next;
        if (*pp)
            *pp = n->topo.slave_next;
    }

    n->topo.slave_next = NULL;
}

int graph_del_node(struct graph *g, const char *id)
{
    struct node *victim = graph_find_node(g, id);
    if (!victim)
        return -ENOENT;

    for (struct node *n = g->nodes; n; n = n->next) {
        if (n == victim)
            continue;
        if (n->topo.parent == victim || n->topo.master == victim)
            return -EBUSY;
        for (struct require *r = n->requires; r; r = r->next)
            if (r->node == victim)
                return -EBUSY;
    }

    graph_unlink_slave(victim);

    struct node **pp = &g->nodes;
    while (*pp != victim)
        pp = &(*pp)->next;
    *pp = victim->next;
    node_destroy(victim);
    return 0;
}

static bool implicit_signal(const struct node *n, const char *name)
{
    if (n->type != NODE_LINK && n->type != NODE_L2_AGGREGATE)
        return false;
    return !strcmp(name, "carrier") || !strcmp(name, "admin_up") ||
           !strcmp(name, "running") ||
           (n->kind == KIND_LINK_WIFI && n->topo.is_bridge_port &&
            !strcmp(name, "ap_mode"));
}

static struct signal *signal_create(const char *name)
{
    size_t len = strlen(name) + 1;
    struct signal *s = calloc(1, sizeof(*s) + len);
    if (s)
        memcpy(s->name, name, len);
    return s;
}

static int node_add_signal(struct node *n, const char *signal, bool configured)
{
    if (!n || !signal)
        return -EINVAL;

    if (signal_address_family(signal) != AF_UNSPEC || signal_route_family(signal) != AF_UNSPEC ||
        !strcmp(signal, "slaac") || !strcmp(signal, "ra_managed") || !strcmp(signal, "ra_other") ||
        find_signal(n, signal))
        return -EINVAL;  /* duplicate or built-in */

    struct signal *s = signal_create(signal);
    if (!s)
        return -ENOMEM;

    s->value = false;
    s->configured = configured;
    s->required = configured || implicit_signal(n, signal);
    s->next = n->signals;
    n->signals = s;

    return 0;
}

int graph_add_signal(struct graph *g, const char *node_id, const char *signal)
{
    return node_add_signal(graph_find_node(g, node_id), signal, true);
}

/*
 * Sets a signal value on a node.
 *
 * Returns:
 *   true  - signal value changed (new or updated)
 *   false - no change or error
 */
bool graph_set_signal(struct graph *g,
                      const char *node_id,
                      const char *signal,
                      bool value)
{
    struct node *n = graph_find_node(g, node_id);
    if (!n || !signal)
        return false;

    if (signal_address_family(signal) != AF_UNSPEC || signal_route_family(signal) != AF_UNSPEC ||
        !strcmp(signal, "slaac") || !strcmp(signal, "ra_managed") || !strcmp(signal, "ra_other"))
        return false;

    struct signal *s = find_signal(n, signal);
    if (!s) {
        /* dynamic signal */
        s = signal_create(signal);
        if (!s)
            return false;

        s->value = value;
        s->required = implicit_signal(n, signal);
        s->observed = true;
        s->next = n->signals;
        n->signals = s;
        return true; /* NEW signal => changed */
    }

    bool first = !s->observed;
    s->observed = true;
    if (s->value == value)
        return first; /* no change */

    s->value = value;
    return true;
}

bool graph_unset_signal(struct graph *g, const char *node_id, const char *signal)
{
    struct node *n = graph_find_node(g, node_id);
    if (!n || !signal)
        return false;

    struct signal **pp = &n->signals;
    while (*pp && strcmp((*pp)->name, signal))
        pp = &(*pp)->next;
    struct signal *s = *pp;
    if (!s)
        return false;

    if (s->required) {
        bool changed = s->observed;
        s->observed = false;
        s->value = false;
        return changed;
    }

    *pp = s->next;
    free(s);
    return true;
}

int graph_flush(struct graph *g)
{
    /* Disable everything first (deactivate where appropriate) */
    for (struct node *n = g->nodes; n; n = n->next) {
        if (n->enabled)
            graph_disable_node(g, n->id);
    }

    /* Free all nodes (and attached requires/signals) */
    while (g->nodes) {
        struct node *n = g->nodes;
        g->nodes = n->next;
        node_destroy(n);
    }
    return 0;
}

/*
 * Dependencies
 */

int graph_add_require(struct graph *g,
                      const char *node_id,
                      const char *require_id)
{
    struct node *n = graph_find_node(g, node_id);
    struct node *r = graph_find_node(g, require_id);

    if (!n || !r)
        return -ENOENT;

    struct require *req = calloc(1, sizeof(*req));
    if (!req)
        return -ENOMEM;

    req->node = r;
    req->next = n->requires;
    n->requires = req;
    return 0;
}

int graph_del_require(struct graph *g,
                      const char *node_id,
                      const char *require_id)
{
    struct node *n = graph_find_node(g, node_id);
    if (!n)
        return -1;

    struct require **pp = &n->requires;
    while (*pp) {
        if (strcmp((*pp)->node->id, require_id) == 0) {
            struct require *victim = *pp;
            *pp = victim->next;
            free(victim);
            return 0;
        }
        pp = &(*pp)->next;
    }
    return -1;
}

/*
 * Enable / disable
 */

int graph_enable_node(struct graph *g, const char *id)
{
    struct node *n = graph_find_node(g, id);
    if (!n)
        return -1;

    n->enabled = true;
    if (n->state == NODE_INACTIVE)
        n->state = NODE_WAITING;

    return 0;
}

int graph_disable_node(struct graph *g, const char *id)
{
    struct node *n = graph_find_node(g, id);
    if (!n)
        return -1;

    if (n->state == NODE_ACTIVE && n->activated &&
        n->actions &&
        n->actions->deactivate) {
        n->actions->deactivate(n);
    }

    n->enabled = false;
    n->bond_prepared = false;
    n->state = NODE_INACTIVE;
    n->activated = false;

    return 0;
}

static void node_topology_reset(struct node *n)
{
    n->topo.parent     = NULL;
    n->topo.vid        = 0;
    n->topo.master     = NULL;
    n->topo.slaves     = NULL;
    n->topo.slave_next = NULL;
    n->topo.is_bridge = n->kind == KIND_L2_BRIDGE;
    n->topo.is_bridge_port = false;
}

static int graph_features_validate(struct graph *g, struct node *n)
{
    for (struct node_feature *f = n->features; f; f = f->next) {

        const struct node_feature_ops *ops =
            node_feature_ops_lookup_type(f->type);

        if (!ops) {
            graph_error(g, n,
                "unknown feature type %d", f->type);
            return -1;
        }

        if (ops->validate) {
            if (ops->validate(g, n, f) != 0) {
                graph_error(g, n, "invalid feature '%s'", ops->name);
                return -1;
            }
        }
    }
    return 0;
}

static int graph_features_resolve(struct graph *g, struct node *n)
{
    for (struct node_feature *f = n->features; f; f = f->next) {
        const struct node_feature_ops *ops =
            node_feature_ops_lookup_type(f->type);

        if (!ops || !ops->resolve)
            continue;

        int ret = ops->resolve(g, n, f);
        if (ret != 0) {
            if (ret == -ENOMEM) {
                graph_error(g, n, "out of memory resolving feature '%s'", ops->name);
                return ret;
            }
            if (f->type == FEAT_PARENT)
                graph_error(g, n, "cannot resolve parent '%s'",
                            ((struct feat_parent *)f)->parent_id);
            else if (f->type == FEAT_MASTER)
                graph_error(g, n, "cannot resolve master '%s'",
                            ((struct feat_master *)f)->master_id);
            else
                graph_error(g, n, "cannot resolve feature '%s'", ops->name);
            return -1;
        }
    }
    return 0;
}

static int graph_features_cap_check(struct graph *g, struct node *n)
{
    for (struct node_feature *f = n->features; f; f = f->next) {
        const struct node_feature_ops *ops =
            node_feature_ops_lookup_type(f->type);

        if (!ops || !ops->cap_check)
            continue;

        if (ops->cap_check(g, n, f) != 0) {
            graph_error(g, n, "unsupported feature '%s'", ops->name);
            return -1;
        }
    }
    return 0;
}

/*
 * Evaluation logic
 *
 */
static bool requirements_met(struct node *n)
{
    for (struct require *r = n->requires; r; r = r->next) {
        if (r->node->state != NODE_ACTIVE)
            return false;
    }
    return true;
}

/* Kernel topology observations never re-arm activation. */
bool graph_observe_link(struct node *n, unsigned int ifindex,
                        unsigned int master_ifindex)
{
    bool changed = n->kernel_ifindex != ifindex ||
                   n->kernel_master_ifindex != master_ifindex;
    n->kernel_ifindex = ifindex;
    n->kernel_master_ifindex = master_ifindex;
    return changed;
}

/* Keep one small runtime cache per node; allocate only nonempty aliases.
 * A failed allocation makes that field unknown, not a stale observation. */
bool graph_observe_link_attrs(struct node *n, const struct link_attrs *attrs)
{
    bool changed = n->link_mtu_known != attrs->mtu_known ||
                   (attrs->mtu_known && n->link_mtu != attrs->mtu) ||
                   n->link_address_known != attrs->address_known ||
                   (attrs->address_known &&
                    memcmp(n->link_address, attrs->address, LINK_ADDRESS_SIZE));
    n->link_mtu_known = attrs->mtu_known;
    n->link_mtu = attrs->mtu;
    n->link_address_known = attrs->address_known;
    memcpy(n->link_address, attrs->address, LINK_ADDRESS_SIZE);

    const char *old_alias = n->link_alias ? n->link_alias : "";
    if (!n->link_alias_known || strcmp(old_alias, attrs->alias)) {
        char *alias = *attrs->alias ? strdup(attrs->alias) : NULL;
        bool known = !*attrs->alias || alias;
        changed |= n->link_alias_known != known ||
                   (known && strcmp(old_alias, attrs->alias));
        free(n->link_alias);
        n->link_alias = alias;
        n->link_alias_known = known;
    }

    if (changed)
        n->link_attr_revision++;
    return changed;
}

/* Runtime-only; share the existing link revision with WATCH. Compare
 * actual fields, not structure padding. NULL denotes unknown/not a bridge or port. */
bool graph_observe_bridge(struct node *n, const struct bridge_observation *obs)
{
    struct bridge_observation *old = n->bridge_observed;
    if (!obs || !obs->valid) {
        if (!old)
            return false;
        free(old);
        n->bridge_observed = NULL;
    } else {
        if (old && old->kind == obs->kind &&
            old->params.mask == obs->params.mask &&
            !memcmp(old->params.value, obs->params.value, sizeof(old->params.value)) &&
            old->vlan_filtering_known == obs->vlan_filtering_known &&
            old->vlan_filtering == obs->vlan_filtering &&
            old->state_known == obs->state_known && old->state == obs->state)
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->bridge_observed = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

/* Runtime-only bond observation. NULL denotes unknown/not a bond. */
bool graph_observe_bond(struct node *n, const struct bond_observation *obs)
{
    struct bond_observation *old = n->bond_observed;
    if (!obs || !obs->is_bond) {
        if (!old)
            return false;
        free(old);
        n->bond_observed = NULL;
        n->link_attr_revision++;
        return true;
    }
    if (old && old->attrs.mask == obs->attrs.mask &&
        !memcmp(old->attrs.value, obs->attrs.value, sizeof(old->attrs.value)) &&
        old->active_slave_known == obs->active_slave_known &&
        old->active_slave_ifindex == obs->active_slave_ifindex &&
        !strcmp(old->active_slave, obs->active_slave) &&
        old->ad_mask == obs->ad_mask &&
        !memcmp(old->ad_value, obs->ad_value, sizeof(old->ad_value)) &&
        !memcmp(old->ad_partner_mac, obs->ad_partner_mac, sizeof(old->ad_partner_mac)))
        return false;
    if (!old) {
        old = malloc(sizeof(*old));
        if (!old)
            return false;
        n->bond_observed = old;
    }
    *old = *obs;
    n->link_attr_revision++;
    return true;
}

/* Same revision as other observed link properties; no activation side
 * effects. Compare fields, not padding. */
bool graph_observe_macipvlan(struct node *n, const struct macipvlan_observation *obs)
{
    struct macipvlan_observation *old = n->macipvlan_observed;
    if (!obs || obs->kind == MACIPVLAN_NONE || obs->kind == MACIPVLAN_IPVTAP) {
        if (!old)
            return false;
        free(old);
        n->macipvlan_observed = NULL;
        n->link_attr_revision++;
        return true;
    }
    if (old && old->kind == obs->kind &&
        old->parent_ifindex == obs->parent_ifindex &&
        old->attrs.mode_set == obs->attrs.mode_set &&
        old->attrs.flags_set == obs->attrs.flags_set &&
        (!obs->attrs.mode_set || old->attrs.mode == obs->attrs.mode) &&
        (!obs->attrs.flags_set || old->attrs.flags == obs->attrs.flags))
        return false;
    if (!old) {
        old = malloc(sizeof(*old));
        if (!old)
            return false;
        n->macipvlan_observed = old;
    }
    *old = *obs;
    n->link_attr_revision++;
    return true;
}

bool graph_observe_tunnel(struct node *n, const struct tunnel_observation *obs)
{
    struct tunnel_observation *old = n->tunnel_observed;
    if (!obs || !obs->kind) {
        if (!old)
            return false;
        free(old);
        n->tunnel_observed = NULL;
    } else {
        /* Compare semantic fields rather than structure padding. */
        const struct tunnel_attrs *a = &obs->attrs;
        if (old && old->kind == obs->kind && old->mask == obs->mask &&
            old->dev_ifindex == obs->dev_ifindex && old->proto == obs->proto &&
            old->attrs.local == a->local && old->attrs.remote == a->remote &&
            old->attrs.ttl == a->ttl && old->attrs.tos == a->tos &&
            old->attrs.pmtudisc == a->pmtudisc && old->attrs.iflags == a->iflags &&
            old->attrs.oflags == a->oflags && old->attrs.ikey == a->ikey &&
            old->attrs.okey == a->okey && old->attrs.fwmark == a->fwmark &&
            old->if_id == obs->if_id && old->external == obs->external &&
            !memcmp(old->ip6.local, obs->ip6.local, sizeof(obs->ip6.local)) &&
            !memcmp(old->ip6.remote, obs->ip6.remote, sizeof(obs->ip6.remote)) &&
            old->ip6.hoplimit == obs->ip6.hoplimit &&
            old->ip6.encaplimit == obs->ip6.encaplimit &&
            old->ip6.flowinfo == obs->ip6.flowinfo &&
            old->ip6.flags == obs->ip6.flags)
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->tunnel_observed = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

bool graph_observe_overlay(struct node *n, const struct overlay_observation *obs)
{
    struct overlay_observation *old = n->overlay_observed;
    if (!obs || !obs->kind) {
        if (!old)
            return false;
        free(old);
        n->overlay_observed = NULL;
    } else {
        const struct overlay_attrs *a = &obs->attrs;
        if (old && old->kind == obs->kind && old->external == obs->external &&
            old->attrs.fields == a->fields && old->attrs.family == a->family &&
            !memcmp(old->attrs.local, a->local, sizeof(a->local)) &&
            !memcmp(old->attrs.remote, a->remote, sizeof(a->remote)) &&
            !memcmp(old->attrs.value, a->value, sizeof(a->value)) &&
            !memcmp(old->attrs.srcport, a->srcport, sizeof(a->srcport)))
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->overlay_observed = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

bool graph_observe_tuntap(struct node *n, const struct tuntap_observation *obs)
{
    struct tuntap_observation *old = n->tuntap_observed;
    if (!obs || !obs->type) {
        if (!old)
            return false;
        free(old);
        n->tuntap_observed = NULL;
    } else {
        if (old && old->type == obs->type && old->known == obs->known &&
            old->attrs.fields == obs->attrs.fields &&
            old->attrs.flags == obs->attrs.flags &&
            old->attrs.user == obs->attrs.user && old->attrs.group == obs->attrs.group &&
            old->persist == obs->persist && old->numqueues == obs->numqueues &&
            old->numdisabled == obs->numdisabled)
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->tuntap_observed = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

bool graph_observe_can(struct node *n, const struct can_observation *obs)
{
    struct can_observation *old = n->can_observed;
    if (!obs || !obs->kind) {
        if (!old)
            return false;
        free(old);
        n->can_observed = NULL;
    } else {
        const struct can_attrs *a = &obs->attrs;
        if (old && old->kind == obs->kind &&
            old->attrs.fields == a->fields && old->attrs.mask == a->mask &&
            old->attrs.flags == a->flags &&
            !memcmp(old->attrs.values, a->values, sizeof(a->values)) &&
            old->state_known == obs->state_known && old->state == obs->state &&
            old->berr_known == obs->berr_known &&
            old->berr.txerr == obs->berr.txerr && old->berr.rxerr == obs->berr.rxerr &&
            old->stats_known == obs->stats_known &&
            !memcmp(&old->stats, &obs->stats, sizeof(obs->stats)))
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->can_observed = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

bool graph_observe_ovpn(struct node *n, int mode)
{
    bool known = mode >= 0;
    if (n->ovpn_mode_known == known && (!known || n->ovpn_mode == mode))
        return false;
    n->ovpn_mode_known = known;
    n->ovpn_mode = known ? (uint8_t)mode : 0;
    n->link_attr_revision++;
    return true;
}

bool graph_observe_offload(struct node *n, uint16_t known, uint16_t enabled)
{
    enabled &= known;
    if (n->offload_known == known && n->offload_enabled == enabled)
        return false;
    n->offload_known = known;
    n->offload_enabled = enabled;
    n->link_attr_revision++;
    return true;
}

bool graph_observe_ethtool_params(struct node *n, enum ethtool_param_kind kind,
                                  const struct ethtool_param_observation *obs)
{
    if ((unsigned)kind >= ET_PARAMS_COUNT)
        return false;
    struct ethtool_param_observation *old = n->ethtool_params_observed[kind];
    if (!obs) {
        if (!old)
            return false;
        free(old);
        n->ethtool_params_observed[kind] = NULL;
    } else {
        if (old && !memcmp(old, obs, sizeof(*old)))
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->ethtool_params_observed[kind] = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

bool graph_observe_batadv(struct node *n, const struct batadv_observation *obs)
{
    struct batadv_observation *old = n->batadv_observed;
    if (!obs) {
        if (!old)
            return false;
        free(old);
        n->batadv_observed = NULL;
    } else {
        if (old && old->mesh_ifindex == obs->mesh_ifindex &&
            old->hard_ifindex == obs->hard_ifindex && old->active == obs->active &&
            old->attrs.mask == obs->attrs.mask &&
            !memcmp(old->attrs.value, obs->attrs.value, sizeof(obs->attrs.value)))
            return false;
        if (!old) {
            old = malloc(sizeof(*old));
            if (!old)
                return false;
            n->batadv_observed = old;
        }
        *old = *obs;
    }
    n->link_attr_revision++;
    return true;
}

bool graph_clear_link_attrs(struct node *n)
{
    bool changed = n->link_mtu_known || n->link_address_known ||
                   n->link_alias_known;
    n->link_mtu_known = n->link_address_known = n->link_alias_known = false;
    n->link_mtu = 0;
    memset(n->link_address, 0, sizeof(n->link_address));
    free(n->link_alias);
    n->link_alias = NULL;
    if (changed)
        n->link_attr_revision++;
    n->bond_refresh_pending = false;
    n->batadv_refresh_pending = n->batadv_mesh_hint = false;
    changed |= graph_observe_batadv(n, NULL);
    n->offload_refresh_pending = false;
    n->ethtool_params_pending = 0;
    for (unsigned i = 0; i < ET_PARAMS_COUNT; i++)
        changed |= graph_observe_ethtool_params(n, i, NULL);
    changed |= graph_observe_offload(n, 0, 0);
    changed |= graph_observe_bond(n, NULL);
    changed |= graph_observe_bridge(n, NULL);
    changed |= graph_observe_macipvlan(n, NULL);
    changed |= graph_observe_tunnel(n, NULL);
    changed |= graph_observe_overlay(n, NULL);
    changed |= graph_observe_tuntap(n, NULL);
    changed |= graph_observe_ovpn(n, -1);
    changed |= graph_observe_can(n, NULL);
    return changed;
}

/* Master port activation handles membership; the underlying virtual
 * device still needs its own materializer before attachment. */
static const struct action_ops *materialize_ops(struct node *n)
{
    if (n->actions == &action_bridge_port_ops || n->actions == &action_bond_port_ops ||
        n->actions == &action_batadv_hardif_ops)
        return action_ops_for_kind(n->kind);
    return n->actions;
}

/* Linux bonds can start with an all-zero address until the first
 * enslavement. A bridge port or VLAN upper needs a usable Ethernet MAC.
 * Use existing link notifications; no carrier requirement or timer. */
static bool bond_address_ready(const struct node *n)
{
    static const uint8_t zero[LINK_ADDRESS_SIZE];
    return n->link_known && n->kernel_present && n->link_address_known &&
           !(n->link_address[0] & 1) &&
           memcmp(n->link_address, zero, sizeof(zero));
}

static bool lower_address_ready(const struct node *n)
{
    return feature_tunnel_kind(n->kind) || n->kind == KIND_LINK_XFRM || feature_overlay_kind(n->kind) ||
           !n->topo.parent ||
           n->topo.parent->kind != KIND_L2_BOND ||
           bond_address_ready(n->topo.parent);
}

/* An Ethernet port can be attached without carrier; lnmgr owns admin UP.
 * For an externally managed AP, wait for AP mode AND hostapd's admin UP.
 */
static bool activation_ready(struct node *n)
{
    /* A lost observation is different from a not-yet-created virtual
     * device. Never act on stale presence or a stale lower link. */
    if (((n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
         !n->link_known && n->link_epoch) || !lower_address_ready(n))
        return false;
    /* Existing-only interfaces must appear before applying link attributes,
     * addresses or routes. Materializers create their device in the same attempt. */
    const struct action_ops *ops = materialize_ops(n);
    if (!n->kernel_present && (!ops || !ops->materialize)) {
        if (n->actions == &action_bond_port_ops ||
            n->actions == &action_batadv_hardif_ops ||
            (n->topo.master && n->topo.master->kind == KIND_L3_VRF))
            return false;
        const struct feat_addresses *f =
            (const struct feat_addresses *)node_feature_find(n, FEAT_ADDRESSES);
        const struct feat_routes *r =
            (const struct feat_routes *)node_feature_find(n, FEAT_ROUTES);
        if ((f && f->count) || (r && r->count) || feature_link_attrs_present(n) ||
            node_feature_find(n, FEAT_OFFLOAD) || feature_ethtool_params_present(n) ||
            n->kind == KIND_LINK_CAN)
            return false;
    }

    if (n->kind != KIND_LINK_WIFI || !n->topo.is_bridge_port)
        return true;
    struct signal *mode = find_signal(n, "ap_mode");
    struct signal *admin = find_signal(n, "admin_up");
    return mode && mode->observed && mode->value &&
           admin && admin->observed && admin->value;
}

static bool signals_met(struct node *n)
{
    /* Missing implicit signals (including allocation failure) must not
     * make readiness vacuously true. */
    if (n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) {
        if (!n->link_known || !n->kernel_present)
            return false;
        static const char *const names[] = {"running", "admin_up", "carrier"};
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            struct signal *s = find_signal(n, names[i]);
            if (!s || !s->observed || !s->value)
                return false;
        }
    } else if (!n->present) {
        return false;
    }

    for (struct signal *s = n->signals; s; s = s->next) {
        if (s->required && (!s->observed || !s->value))
            return false;
    }
    return true;
}

static void clear_action_error(struct node *n)
{
    n->action_errno = 0;
    n->action_operation = NULL;
    n->action_vid = 0;
    n->action_address = NULL;
    n->action_route = NULL;
}

static bool prepare_link(struct node *n)
{
    clear_action_error(n);
    const struct action_ops *ops = materialize_ops(n);
    if ((ops && ops->materialize && ops->materialize(n) != ACTION_OK) ||
        action_can_prepare(n) != ACTION_OK ||
        action_link_attrs_activate(n) != ACTION_OK) {
        n->state = NODE_FAILED;
        n->fail_reason = FAIL_ACTION;
        return false;
    }
    return true;
}

static bool graph_activate_node(struct graph *g, struct node *n)
{
    (void)g;

    if (!n->bond_prepared && !prepare_link(n))
        return false;

    if (action_vrf_attach(n) != ACTION_OK ||
        (n->actions && n->actions->activate &&
         n->actions->activate(n) != ACTION_OK) ||
        action_ethtool_params_activate(n) != ACTION_OK ||
        action_offload_activate(n) != ACTION_OK ||
        action_addresses_activate(n) != ACTION_OK ||
        action_routes_activate(n) != ACTION_OK) {
        n->state = NODE_FAILED;
        n->fail_reason = FAIL_ACTION;
        return false;
    }

    DPRINTF("activating %s\n", n->id);

    return true;
}

/* A topology prerequisite managed by someone else needs only to exist.
 * For auto-managed masters/lower links, preserve action ordering.
 */
static bool topology_ready(const struct node *n)
{
    return !n || (n->enabled && n->state != NODE_FAILED &&
                  (n->link_known || !n->link_epoch) &&
                  (n->activated || (!n->auto_up && n->kernel_present)));
}

/* A bond joining a bridge has a two-phase activation. Its members
 * may attach once it is materialized/configured, even before the bond
 * itself has a usable address and can join the bridge. */
static bool master_ready(const struct node *n)
{
    const struct node *m = n->topo.master;
    return topology_ready(m) ||
           (m && m->kind == KIND_L2_BOND && m->enabled &&
            m->state != NODE_FAILED && (m->link_known || !m->link_epoch) &&
            m->bond_prepared);
}

/* Settle readiness before performing any irreversible activation attempt.
 * In particular, dependants can precede their prerequisites in the list.
 * Readiness reflects the observed link, not configured master membership. */
static bool graph_update_readiness(struct graph *g)
{
    bool changed = false, progress;
    do {
        progress = false;
        for (struct node *n = g->nodes; n; n = n->next) {
            if (!n->enabled || n->state == NODE_FAILED)
                continue;
            node_state_t next = requirements_met(n) && signals_met(n) ?
                                NODE_ACTIVE : NODE_WAITING;
            if (n->state != next) {
                n->state = next;
                changed = progress = true;
            }
        }
    } while (progress);
    return changed;
}

bool graph_state_machine(struct graph *g)
{
    if (!g->prepared)
        return false;

    bool changed = false, progress;
    do {
        changed |= graph_update_readiness(g);
        progress = false;

        for (struct node *n = g->nodes; n; n = n->next) {
            if (!n->enabled || n->state == NODE_FAILED)
                continue;

            /* Auto permits one activation attempt per lifecycle, not
             * enforcement. Readiness is evaluated independently.
             */
            if (n->auto_up && !n->auto_latched && !n->activated &&
                n->present && requirements_met(n) &&
                master_ready(n) &&
                topology_ready(n->topo.parent) &&
                activation_ready(n)) {

                if (n->kind == KIND_L2_BOND && n->topo.is_bridge_port) {
                    if (!n->bond_prepared) {
                        if (!prepare_link(n)) {
                            n->auto_latched = true;
                            changed = progress = true;
                            break;
                        }
                        n->bond_prepared = true;
                        changed = progress = true;
                    }
                    if (!bond_address_ready(n))
                        continue;
                }

                n->auto_latched = true;
                if (!graph_activate_node(g, n)) {
                    n->state = NODE_FAILED;
                    n->fail_reason = FAIL_ACTION;
                    changed = progress = true;
                    break;
                }

                n->activated = true;
                changed = progress = true;
            }
        }
    } while (progress);

    return changed;
}


void graph_materialize_topology(struct graph *g)
{
    if (!g->prepared)
        return;
    for (struct node *n = g->nodes; n; n = n->next) {
        if (!n->enabled || !n->auto_up)
            continue;

        const struct action_ops *ops = materialize_ops(n);
        if (!ops || !ops->materialize)
            continue;

        clear_action_error(n);
        if (ops->materialize(n) != ACTION_OK) {
            n->state = NODE_FAILED;
            n->fail_reason = FAIL_ACTION;
        }
        DPRINTF("materializing %s\n", n->id);
    }
}

bool graph_evaluate(struct graph *g)
{
    return graph_state_machine(g);
}

struct explain graph_explain_node(struct graph *g, const char *id)
{
    struct explain e = { EXPLAIN_NONE, NULL };
    struct node *n = graph_find_node(g, id);

    if (!n)
        return e;

    if (!n->enabled) {
        e.type = EXPLAIN_DISABLED;
        return e;
    }

    if (n->state == NODE_FAILED) {
        e.type = EXPLAIN_FAILED;
        return e;
    }

    if (n->state == NODE_WAITING) {

        /* Lower-link activation is structural, not carrier readiness. */
        if (n->auto_up && !n->auto_latched &&
            (!topology_ready(n->topo.parent) || !lower_address_ready(n))) {
            e.type = EXPLAIN_BLOCKED;
            e.detail = n->topo.parent->id;
            return e;
        }

        /* Master activation is structural, not carrier readiness. */
        if (n->auto_up && !n->auto_latched && !master_ready(n)) {
            e.type = EXPLAIN_BLOCKED;
            e.detail = n->topo.master->id;
            return e;
        }

        /* 1. dependencies first */
        for (struct require *r = n->requires; r; r = r->next) {
            if (r->node->state != NODE_ACTIVE) {
                e.type = EXPLAIN_BLOCKED;
                e.detail = r->node->id;
                return e;
            }
        }

        /* 2. then presence/signals */
        if ((n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
            !n->kernel_present) {
            e.type = EXPLAIN_SIGNAL;
            e.detail = "present";
            return e;
        }

        for (struct signal *s = n->signals; s; s = s->next) {
            if (s->required && (!s->observed || !s->value)) {
                e.type = EXPLAIN_SIGNAL;
                e.detail = s->name;
                return e;
            }
        }
    }

    return e;
}

static int node_cmp_id(const void *a, const void *b)
{
    const struct node *na = *(const struct node **)a;
    const struct node *nb = *(const struct node **)b;
    return strcmp(na->id, nb->id);
}

static void save_vlans(FILE *out, const struct l2_vlan *v)
{
    fprintf(out, "[");
    for (; v; v = v->next) {
        fprintf(out, "{ \"vid\": %u", v->vid);
        if (v->pvid)
            fprintf(out, ", \"pvid\": true");
        if (v->untagged)
            fprintf(out, ", \"untagged\": true");
        fprintf(out, " }%s", v->next ? "," : "");
    }
    fprintf(out, "]");
}

int graph_save_stream(struct graph *g, FILE *out)
{
    size_t count = 0;
    for (struct node *n = g->nodes; n; n = n->next)
        count++;

    struct node **arr = count ? calloc(count, sizeof(*arr)) : NULL;
    if (count && !arr)
        return -ENOMEM;

    size_t i = 0;
    for (struct node *n = g->nodes; n; n = n->next)
        arr[i++] = n;

    if (count > 1)
        qsort(arr, count, sizeof(*arr), node_cmp_id);

    fprintf(out, "{ \"version\": 1, \"nodes\": [");

    bool first = true;
    for (i = 0; i < count; i++) {
        struct node *n = arr[i];

        if (!first)
            fprintf(out, ",");
        first = false;

        fprintf(out,
            "{ \"id\": \"%s\", \"type\": \"%s\", "
            "\"enabled\": %s, \"auto\": %s",
            n->id,
            node_kind_to_str(n->kind),
            n->enabled ? "true" : "false",
            n->auto_up ? "true" : "false");

        if (n->topo.master)
            fprintf(out, ", \"master\": \"%s\"", n->topo.master->id);
        if (n->topo.parent && !feature_tunnel_kind(n->kind) && n->kind != KIND_LINK_XFRM && !feature_overlay_kind(n->kind))
            fprintf(out, ", \"parent\": \"%s\"", n->topo.parent->id);
        if (n->kind == KIND_LINK_VLAN)
            fprintf(out, ", \"vid\": %u", n->topo.vid);

        const struct feat_peer *peer =
            (const struct feat_peer *)node_feature_find(n, FEAT_PEER);
        if (peer)
            fprintf(out, ", \"peer\": \"%s\"", peer->name);

        const struct feat_bridge *br =
            (const struct feat_bridge *)node_feature_find(n, FEAT_BRIDGE);
        const struct feat_bridge_port *bp =
            (const struct feat_bridge_port *)node_feature_find(n, FEAT_BRIDGE_PORT);
        if (n->topo.is_bridge && (n->topo.vlan_filtering ||
            (br && (br->have_filtering || br->params.mask)))) {
            fprintf(out, ", \"bridge\": {");
            bool first_attr = true;
            if (n->topo.vlan_filtering || (br && br->have_filtering)) {
                fprintf(out, " \"vlan_filtering\": %s", n->topo.vlan_filtering ? "true" : "false");
                first_attr = false;
            }
            if (n->topo.vlan_filtering) {
                fprintf(out, "%s \"vlans\": ", first_attr ? "" : ",");
                save_vlans(out, n->topo.vlans);
                first_attr = false;
            }
            if (br)
                feature_bridge_params_save(out, BR_PARAMS_BRIDGE, &br->params, &first_attr);
            fprintf(out, " }");
        } else if (n->topo.is_bridge_port && (n->topo.vlans || (bp && bp->params.mask))) {
            fprintf(out, ", \"bridge-port\": {");
            bool first_attr = true;
            if (n->topo.vlans) {
                fprintf(out, " \"vlans\": ");
                save_vlans(out, n->topo.vlans);
                first_attr = false;
            }
            if (bp)
                feature_bridge_params_save(out, BR_PARAMS_PORT, &bp->params, &first_attr);
            fprintf(out, " }");
        }

        feature_bond_save(n, out);
        feature_batadv_save(n, out);
        feature_vrf_save(n, out);
        feature_tunnel_save(n, out);
        feature_tuntap_save(n, out);
        feature_ovpn_save(n, out);
        feature_xfrm_save(n, out);
        feature_overlay_save(n, out);
        feature_macipvlan_save(n, out);
        feature_link_attrs_save(n, out);
        feature_offload_save(n, out);
        feature_ethtool_params_save(n, out);
        feature_can_save(n, out);

        const struct feat_addresses *addresses =
            (const struct feat_addresses *)node_feature_find(n, FEAT_ADDRESSES);
        if (addresses) {
            fprintf(out, ", \"addresses\": [");
            for (unsigned int j = 0; j < addresses->count; j++) {
                char text[IP_ADDRESS_TEXT_SIZE];
                if (ip_address_format(&addresses->addresses[j], text,
                                      sizeof(text)) < 0) {
                    free(arr);
                    return -1;
                }
                fprintf(out, "%s\"%s\"", j ? "," : "", text);
            }
            fprintf(out, "]");
        }

        const struct feat_routes *routes =
            (const struct feat_routes *)node_feature_find(n, FEAT_ROUTES);
        if (routes) {
            fprintf(out, ", \"routes\": [");
            for (unsigned int j = 0; j < routes->count; j++) {
                char text[IP_ROUTE_JSON_SIZE];
                if (ip_route_format_json(&routes->routes[j], text,
                                         sizeof(text)) < 0) {
                    free(arr);
                    return -1;
                }
                fprintf(out, "%s%s", j ? "," : "", text);
            }
            fprintf(out, "]");
        }

        /* signals */
        fprintf(out, ", \"signals\": [");
        bool sfirst = true;
        for (struct signal *s = n->signals; s; s = s->next) {
            if (!s->configured)
                continue;
            if (!sfirst)
                fprintf(out, ",");
            sfirst = false;
            fprintf(out, "\"%s\"", s->name);
        }
        fprintf(out, "]");

        /* requires */
        fprintf(out, ", \"requires\": [");
        bool rfirst = true;
        for (struct require *r = n->requires; r; r = r->next) {
            if (!rfirst)
                fprintf(out, ",");
            rfirst = false;
            fprintf(out, "\"%s\"", r->node->id);
        }
        fprintf(out, "]");

        fprintf(out, " }");
        if (ferror(out)) {
            free(arr);
            return -1;
        }
    }

    free(arr);
    /* Never terminate an already failed frame. */
    if (ferror(out) || fprintf(out, "] }\n") < 0 || fflush(out) == EOF)
        return -1;
    return ferror(out) ? -1 : 0;
}

/* Used by standalone callers and tests; preserve ownership of fd. */
int graph_save_json(struct graph *g, int fd)
{
    int copy = dup(fd);
    if (copy < 0)
        return -1;
    FILE *out = fdopen(copy, "w");
    if (!out) {
        close(copy);
        return -1;
    }
    int ret = graph_save_stream(g, out);
    if (fclose(out) == EOF)
        ret = -1;
    return ret;
}

static int graph_build_node_topology(struct node *n)
{
    /* Explicit null until nl80211 supplies an observation. Neither the
     * mode nor connection flags are implicit readiness requirements. */
    if (n->kind == KIND_LINK_WIFI)
        for (size_t i = 0; i < WIFI_STA_SIGNAL_COUNT; i++)
            if (!find_signal(n, wifi_sta_signals[i]) &&
                node_add_signal(n, wifi_sta_signals[i], false) < 0)
                return -ENOMEM;

    struct feat_parent *fp =
        (struct feat_parent *)node_feature_find(n, FEAT_PARENT);
    struct feat_vlan *fv =
        (struct feat_vlan *)node_feature_find(n, FEAT_VLAN);
    struct feat_master *fm =
        (struct feat_master *)node_feature_find(n, FEAT_MASTER);

    const struct feat_tunnel *ft =
        (const struct feat_tunnel *)node_feature_find(n, FEAT_TUNNEL);
    if (fp)
        n->topo.parent = fp->parent;
    if (ft)
        n->topo.parent = ft->dev_node;
    const struct feat_xfrm *fx = (const struct feat_xfrm *)node_feature_find(n, FEAT_XFRM);
    if (fx)
        n->topo.parent = fx->dev_node;
    const struct feat_overlay *fo = feature_overlay_find(n);
    if (fo)
        n->topo.parent = fo->dev_node;
    if (fv)
        n->topo.vid = fv->vid;
    if (!fm)
        return 0;
    if (!fm->master)
        return -EINVAL;

    n->topo.master = fm->master;
    if (fm->master->topo.is_bridge) {
        n->topo.is_bridge_port = true;
        n->actions = &action_bridge_port_ops;
        if (n->kind == KIND_LINK_WIFI &&
            !find_signal(n, "ap_mode") &&
            node_add_signal(n, "ap_mode", false) < 0)
            return -ENOMEM;
    } else if (fm->master->kind == KIND_L2_BOND) {
        n->actions = &action_bond_port_ops;
    } else if (fm->master->kind == KIND_L2_BATADV) {
        n->actions = &action_batadv_hardif_ops;
    }
    return 0;
}

static void graph_link_slave(struct node *n)
{
    if (n->topo.master) {
        n->topo.slave_next = n->topo.master->topo.slaves;
        n->topo.master->topo.slaves = n;
    }
}

static int graph_build_topology(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        int r = graph_build_node_topology(n);
        if (r)
            return r;
        graph_link_slave(n);
    }
    return 0;
}

static int graph_validate_node_topology(struct graph *g, struct node *n)
{
    /* ---------- basic topology sanity ---------- */
    if (feature_peer_validate_node(g, n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid virtual link name or pair peer");
        return -EINVAL;
    }


    if ((n->type == NODE_LINK || n->type == NODE_L2_AGGREGATE) &&
        !kernel_virtual_name_valid(n->id)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid interface name");
        return -EINVAL;
    }

    if (feature_macipvlan_validate_node(g, n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid macvlan/ipvlan parent or conflicting settings");
        return -EINVAL;
    }

    if (feature_tunnel_validate_node(n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid tunnel configuration");
        return -EINVAL;
    }

    if (feature_overlay_validate_node(n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid overlay configuration");
        return -EINVAL;
    }

    if (feature_tuntap_validate_node(n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid TUN/TAP or IFB configuration");
        return -EINVAL;
    }

    if (feature_vpn_validate_node(n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid WireGuard or OVPN configuration");
        return -EINVAL;
    }

    if (feature_can_validate_node(n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid CAN/VCAN/VXCAN configuration");
        return -EINVAL;
    }

    if (feature_batadv_validate_node(n)) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "invalid BATMAN-adv configuration or hard interface");
        return -EINVAL;
    }

    bool vrf_member = n->topo.master && n->topo.master->kind == KIND_L3_VRF;
    if (n->kind == KIND_LINK_VLAN &&
        (!n->topo.parent || !n->topo.vid || (n->topo.master && !vrf_member))) {
        /* VLAN upper links may now join an L3 VRF. */
        n->fail_reason = FAIL_TOPOLOGY;
        return -EINVAL;
    }

    /* A bridge may join a VRF, but not another L2 master. */
    if (n->topo.is_bridge && n->topo.master && !vrf_member) {
        n->fail_reason = FAIL_TOPOLOGY;
        return -EINVAL;
    }

    /* A bridge port must have a master */
    if (node_feature_find(n, FEAT_BRIDGE_PORT) && !n->topo.is_bridge_port) {
        n->fail_reason = FAIL_TOPOLOGY;
        return -EINVAL;
    }

    /* For now only L2-producing links can join a bridge. */
    if (n->topo.is_bridge_port &&
        !(node_kind_lookup(n->kind)->flags & NKF_PRODUCES_L2)) {
        n->fail_reason = FAIL_TOPOLOGY;
        return -EINVAL;
    }

    if (n->kind == KIND_L2_BOND && !kernel_virtual_name_valid(n->id)) {
        n->fail_reason = FAIL_TOPOLOGY;
        return -EINVAL;
    }

    if (n->kind == KIND_L3_VRF &&
        (!kernel_virtual_name_valid(n->id) || n->topo.master ||
         !node_feature_find(n, FEAT_VRF))) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "VRF requires a valid name, table and no master");
        return -EINVAL;
    }
    if (vrf_member &&
        !(n->kind == KIND_LINK_ETHERNET || n->kind == KIND_LINK_DUMMY ||
          n->kind == KIND_LINK_VETH || n->kind == KIND_LINK_VLAN ||
          n->kind == KIND_LINK_TUN || n->kind == KIND_LINK_TAP ||
          feature_vpn_kind(n->kind) ||
          n->kind == KIND_L2_BRIDGE || n->kind == KIND_L2_BOND ||
          feature_tunnel_kind(n->kind) || n->kind == KIND_LINK_XFRM || feature_overlay_kind(n->kind))) {
        n->fail_reason = FAIL_TOPOLOGY;
        graph_error(g, n, "unsupported VRF member kind");
        return -EINVAL;
    }
    if (vrf_member || n->kind == KIND_L3_VRF) {
        const struct feat_routes *routes =
            (const struct feat_routes *)node_feature_find(n, FEAT_ROUTES);
        if (routes && !routes->all_tables_explicit) {
            n->fail_reason = FAIL_TOPOLOGY;
            graph_error(g, n, "VRF routes require an explicit table");
            return -EINVAL;
        }
    }

    /* Initial bond members are Ethernet-like links, including veth.
     * Wi-Fi, nested bonds and VLAN members need separate semantics. */
    if (n->topo.master && !n->topo.is_bridge_port && !vrf_member &&
        n->topo.master->kind != KIND_L2_BATADV) {
        if (n->topo.master->kind != KIND_L2_BOND ||
            !(node_kind_lookup(n->kind)->flags & NKF_PRODUCES_L2) ||
            n->kind == KIND_LINK_WIFI || n->kind == KIND_L2_BOND) {
            n->fail_reason = FAIL_TOPOLOGY;
            return -EINVAL;
        }
    }
    return 0;
}

/* All three dependency edge types form one graph. Checking them in
 * isolation misses mixed cycles (e.g. a bridge requiring its own port). */
static bool dependency_cycle(struct graph *g, struct node *n)
{
    if (!n)
        return false;
    if (n->validation_visiting) {
        graph_error(g, n, "dependency cycle");
        n->fail_reason = FAIL_CYCLE;
        return true;
    }
    if (n->validation_seen)
        return false;

    n->validation_visiting = true;
    bool cycle = dependency_cycle(g, n->topo.parent) ||
                 dependency_cycle(g, n->topo.master);
    for (struct require *r = n->requires; r && !cycle; r = r->next)
        cycle = dependency_cycle(g, r->node);
    n->validation_visiting = false;
    n->validation_seen = !cycle;
    return cycle;
}

static int graph_validate_topology(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        if (graph_validate_node_topology(g, n)) {
            graph_error(g, n, "invalid topology");
            return -EINVAL;
        }
    }

    bool cycle = false;
    for (struct node *n = g->nodes; n && !cycle; n = n->next)
        cycle = dependency_cycle(g, n);
    for (struct node *n = g->nodes; n; n = n->next)
        n->validation_seen = n->validation_visiting = false;
    return cycle ? -ELOOP : 0;
}

/* Membership is explicit: no inheritance and no implicit PVID. */
static int graph_validate_node_vlans(struct node *n)
{
    if (!n->topo.vlans)
        return 0;
    struct node *br = n->topo.is_bridge ? n : n->topo.master;
    return (!br || !br->topo.is_bridge || !br->topo.vlan_filtering) ?
           -EINVAL : 0;
}

static int graph_resolve_vlans(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next)
        if (graph_validate_node_vlans(n)) {
            graph_error(g, n, "VLAN membership requires a vlan_filtering bridge");
            return -EINVAL;
        }
    return 0;
}

/* The staged list is a private prefix of the live graph. All IDs are
 * already installed in this lookup view, but reverse edges and runtime
 * state remain untouched until every new node has passed validation. */
int graph_install_nodes(struct graph *g, struct node *first)
{
    struct node *live = g->nodes;
    struct graph view = { .nodes = first };

    for (struct node *n = first; n != live; n = n->next) {
        node_topology_reset(n);
        if (graph_features_validate(&view, n))
            return -EINVAL;
    }
    for (struct node *n = first; n != live; n = n->next) {
        int ret = graph_features_resolve(&view, n);
        if (ret)
            return ret == -ENOMEM ? ret : -EINVAL;
    }
    for (struct node *n = first; n != live; n = n->next)
        if (graph_features_cap_check(&view, n))
            return -EINVAL;

    /* All lower links and masters must have derived topology before
     * cross-node checks (e.g. bridge VLANs or ipvlan port settings). */
    for (struct node *n = first; n != live; n = n->next) {
        int ret = graph_build_node_topology(n);
        if (ret)
            return ret;
    }
    for (struct node *n = first; n != live; n = n->next)
        if (graph_validate_node_topology(&view, n) ||
            graph_validate_node_vlans(n))
            return -EINVAL;

    /* Existing dependency edges are already valid and cannot reference
     * new IDs. Treat that subgraph as visited, bounding recursion by
     * the number of nodes in this request, not the live graph size. */
    for (struct node *n = live; n; n = n->next)
        n->validation_seen = true;
    bool cycle = false;
    for (struct node *n = first; n != live && !cycle; n = n->next)
        cycle = dependency_cycle(&view, n);
    for (struct node *n = first; n; n = n->next)
        n->validation_seen = n->validation_visiting = false;
    if (cycle)
        return -ELOOP;

    /* Commit: no allocation or other fallible operation remains. */
    for (struct node *n = first; n != live; n = n->next) {
        if (!(node_kind_lookup(n->kind)->flags & (NKF_PHYSICAL | NKF_EXTERNAL)))
            n->present = true;
        graph_link_slave(n);
    }
    g->nodes = first;
    return 0;
}

/* Prepare detached intent. Resolution reads the live graph but does not
 * change it; reverse edges are installed only after validation succeeds. */
static int graph_prepare_candidate(struct graph *g, struct node *n)
{
    node_topology_reset(n);
    if (graph_features_validate(g, n))
        return -EINVAL;
    int ret = graph_features_resolve(g, n);
    if (ret)
        return ret == -ENOMEM ? ret : -EINVAL;
    if (graph_features_cap_check(g, n))
        return -EINVAL;
    ret = graph_build_node_topology(n);
    if (ret)
        return ret;
    if (graph_validate_node_topology(g, n) || graph_validate_node_vlans(n))
        return -EINVAL;

    if (!(node_kind_lookup(n->kind)->flags & (NKF_PHYSICAL | NKF_EXTERNAL)))
        n->present = true;
    return 0;
}

/* Follow all three kinds of prerequisites, not just parent chains.
 * The queue is bounded by the current graph size, with a temporary
 * visited bit to keep the traversal linear and avoid recursive stacks. */
static bool enqueue_dependency(struct node *n, struct node *old,
                               struct node **queue, size_t *end)
{
    if (!n)
        return false;
    if (n == old)
        return true;
    if (!n->validation_seen) {
        n->validation_seen = true;
        queue[(*end)++] = n;
    }
    return false;
}

static int replacement_cycle(struct graph *g, struct node *candidate,
                             struct node *old)
{
    size_t count = 0;
    for (struct node *n = g->nodes; n; n = n->next)
        count++;
    struct node **queue = calloc(count, sizeof(*queue));
    if (!queue)
        return -ENOMEM;

    size_t end = 0, pos = 0;
    bool cycle = false;
    struct node *n = candidate;
    do {
        cycle = enqueue_dependency(n->topo.parent, old, queue, &end) ||
                enqueue_dependency(n->topo.master, old, queue, &end);
        for (struct require *r = n->requires; r && !cycle; r = r->next)
            cycle = enqueue_dependency(r->node, old, queue, &end);
        if (cycle || pos == end)
            break;
        n = queue[pos++];
    } while (true);

    for (size_t i = 0; i < end; i++)
        queue[i]->validation_seen = false;
    free(queue);
    return cycle ? -ELOOP : 0;
}


/* Keep actual observations, not the previous list of configured
 * requirements. Kernel link signals remain implicit readiness signals.
 * Explicitly omitted custom signals remain observable but not required.
 */
static int preserve_signals(struct node *candidate, struct node *old)
{
    for (struct signal *s = old->signals; s; s = s->next) {
        if (!s->observed)
            continue;
        /* nl80211 currently observes AP mode only for bridge ports. */
        if (old->kind == KIND_LINK_WIFI && !strcmp(s->name, "ap_mode") &&
            !candidate->topo.is_bridge_port)
            continue;
        struct signal *dst = find_signal(candidate, s->name);
        if (!dst) {
            if (node_add_signal(candidate, s->name, false))
                return -ENOMEM;
            dst = find_signal(candidate, s->name);
        }
        dst->value = s->value;
        dst->observed = true;
    }
    return 0;
}

int graph_install_node(struct graph *g, struct node *candidate, struct node *old)
{
    if (old && old->kind != candidate->kind)
        return -EOPNOTSUPP;
    int ret = graph_prepare_candidate(g, candidate);
    if (ret)
        return ret;

    if (!old) {
        candidate->next = g->nodes;
        g->nodes = candidate;
        graph_link_slave(candidate);
        return 0;
    }

    /* A bridge's existing port membership still has to be valid. */
    if (old->topo.is_bridge && !candidate->topo.vlan_filtering)
        for (struct node *p = old->topo.slaves; p; p = p->topo.slave_next)
            if (p->topo.vlans)
                return -EBUSY;

    ret = replacement_cycle(g, candidate, old);
    if (ret)
        return ret;
    ret = preserve_signals(candidate, old);
    if (ret)
        return ret;

    /* Commit: no further allocation or validation can fail. The node
     * address remains stable for all incoming dependency references.
     * Keep kernel ifindex, presence, address list and observation revision.
     */
    struct node *slaves = old->topo.slaves;
    graph_unlink_slave(old);
    clear_action_error(old);
    node_free_intent(old);

    old->enabled = candidate->enabled;
    old->auto_up = candidate->auto_up;
    old->signals = candidate->signals;
    old->requires = candidate->requires;
    old->features = candidate->features;
    old->topo = candidate->topo;
    old->topo.slaves = slaves;
    old->actions = candidate->actions;
    graph_link_slave(old);

    /* A new explicit intent authorizes one new attempt; passive or
     * disabled replacements make no kernel changes. Explicit auto may
     * also materialize an absent virtual device again. */
    if (old->enabled && old->auto_up && candidate->present)
        old->present = true;
    old->auto_latched = false;
    old->bond_prepared = false;
    old->activated = false;
    old->state = old->enabled ? NODE_WAITING : NODE_INACTIVE;
    old->fail_reason = FAIL_NONE;
    old->intent_revision++;

    candidate->signals = NULL;
    candidate->requires = NULL;
    candidate->features = NULL;
    candidate->topo.vlans = NULL;
    node_destroy(candidate);
    return 0;
}

void graph_init_presence(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        const struct node_kind_desc *kd =
            node_kind_lookup(n->kind);

        if (!(kd->flags & (NKF_PHYSICAL | NKF_EXTERNAL))) {
            n->present = true;
        }
    }
}

int graph_prepare(struct graph *g)
{
    int r;
    g->prepared = false;

    /* --------------------------------------------------
     * Phase 0: reset derived / runtime state
     * -------------------------------------------------- */
    for (struct node *n = g->nodes; n; n = n->next) {
        n->fail_reason = FAIL_NONE;
        clear_action_error(n);
        node_topology_reset(n);
    }

    /* --------------------------------------------------
     * Phase 1: feature-level validation (pure intent)
     * -------------------------------------------------- */
    for (struct node *n = g->nodes; n; n = n->next) {
        r = graph_features_validate(g, n);
        if (r)
            return r;
    }   /* config error, nothing to mark yet */

    /* --------------------------------------------------
     * Phase 2: feature resolution (IDs → pointers)
     * -------------------------------------------------- */
    for (struct node *n = g->nodes; n; n = n->next) {
        r = graph_features_resolve(g, n);
        if (r)
            return r;
    }   /* missing references, fatal */

    /* --------------------------------------------------
     * Phase 3: structural feature capability checks (no kernel I/O)
     * -------------------------------------------------- */
    for (struct node *n = g->nodes; n; n = n->next) {
        r = graph_features_cap_check(g, n);
        if (r)
            return r;
    }   /* unsupported feature */

    /* --------------------------------------------------
     * Phase 4: build derived topology
     * -------------------------------------------------- */
    r = graph_build_topology(g);
    if (r)
        return r;   /* internal inconsistency */

    /* --------------------------------------------------
     * Phase 4.5: initialize presence (virtual vs physical)
     * -------------------------------------------------- */
    for (struct node *n = g->nodes; n; n = n->next) {
        const struct node_kind_desc *kd =
            node_kind_lookup(n->kind);

        if (!(kd->flags & (NKF_PHYSICAL | NKF_EXTERNAL))) {
            DPRINTF("set present: %s\n", n->id);
            n->present = true;
        }
    }

    /* --------------------------------------------------
     * Phase 5: topology validation
     * (THIS is where FAIL_* is assigned)
     * -------------------------------------------------- */
    r = graph_validate_topology(g);
    if (r) {
        for (struct node *n = g->nodes; n; n = n->next) {
            if (n->fail_reason != FAIL_NONE)
                n->state = NODE_FAILED;
        }
        return r;
    }

    /* --------------------------------------------------
     * Phase 6: VLAN resolution (derived intent)
     * -------------------------------------------------- */
    r = graph_resolve_vlans(g);
    if (r) {
        for (struct node *n = g->nodes; n; n = n->next) {
            if (n->state != NODE_FAILED) {
                n->state = NODE_FAILED;
                n->fail_reason = FAIL_TOPOLOGY;
            }
        }
        return r;
    }

    g->prepared = true;
    return 0;
}

#ifdef LNMGR_DEBUG
void graph_debug_dump(struct graph *g)
{
    for (struct node *n = g->nodes; n; n = n->next) {
        struct explain e = graph_explain_node(g, n->id);

        printf("graph: %s state=%d explain=%d",
               n->id,
               n->state,
               e.type);

        if (e.detail)
            printf(" detail=%s", e.detail);

        printf("\n");
    }
}
#endif