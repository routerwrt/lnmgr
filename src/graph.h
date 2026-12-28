#ifndef LNMGR_GRAPH_H
#define LNMGR_GRAPH_H
#include <stdio.h>

#include <stdbool.h>
#include <stddef.h>

#include "node.h"
#include "actions/actions.h"
#include "kernel/kernel_link_attrs.h"
#include "kernel/kernel_ethtool.h"

#ifdef LNMGR_DEBUG
#define DPRINTF(fmt, ...) fprintf(stderr, fmt, ##__VA_ARGS__)
#else
#define DPRINTF(fmt, ...) do {} while (0)
#endif

/* Internal failure classification (not user-visible) */
typedef enum {
    FAIL_NONE = 0,

    FAIL_CYCLE,        /* graph cycle detected */
    FAIL_TOPOLOGY,     /* invalid structural configuration */
    FAIL_ACTION        /* activation/deactivation failure */

} fail_reason_t;

/*
 * graph explain_type_t:
 * Structural reasons only.
 * No protocol, policy, or user semantics.
 * Interpretation is the responsibility of the manager layer.
 */
typedef enum {
    EXPLAIN_NONE = 0,
    EXPLAIN_DISABLED,
    EXPLAIN_BLOCKED,
    EXPLAIN_SIGNAL,
    EXPLAIN_FAILED
} explain_type_t;

struct explain {
    explain_type_t type;
    const char *detail; /* blocking node id OR signal name */
};

struct signal {
    bool value;
    bool required; /* explicit or implicit readiness requirement */
    bool configured; /* explicitly listed in node intent (SAVE) */
    bool observed; /* value supplied by an observation/signal update */
    struct signal *next;
    char name[];
};

struct node;
struct ip_address;
struct ip_route;
struct observed_address;
struct observed_route;
struct observed_vrf;
struct bond_observation;
struct bridge_observation;
struct macipvlan_observation;
struct tunnel_observation;
struct overlay_observation;
struct tuntap_observation;
struct can_observation;

/*
 * Dependency edge
 */
struct require {
    struct node *node;
    struct require *next;
};

/*
 * Graph node
 */ 
struct node {
    node_kind_t         kind;
    node_type_t         type;
    int                 have_kind;
    bool                enabled;
 
    bool                auto_up;
    bool present;        /* eligible for activation/materialization */
    bool validation_seen; /* temporary dependency traversal marker */
    bool validation_visiting; /* active startup DFS path */
    bool link_seen;      /* temporary marker during RTM_GETLINK dump */
    bool link_known;     /* complete presence observation */
    bool address_known;  /* complete address set */
    uint8_t ra_flags; /* observed IFLA_INET6_FLAGS M/O bits */
    bool ra_flags_known;
    uint32_t link_epoch, address_epoch; /* observation gaps */
    uint32_t link_lifecycle; /* distinguishes successive netdevices */
    bool kernel_present; /* observed RTNL interface presence */
    unsigned int kernel_ifindex;
    unsigned int kernel_master_ifindex; /* 0 = no master */
    /* Async nl80211 requests: zero means no current request. */
    uint32_t wifi_mode_seq, wifi_sta_seq;
    bool wifi_sta_pending;
    uint8_t wifi_sta_event_known; /* connection facts supplied by MLME */
    uint8_t wifi_peer[6]; /* known infrastructure peer; zero if unknown */
    uint32_t link_attr_revision;
    uint32_t link_mtu;
    uint8_t link_address[LINK_ADDRESS_SIZE];
    bool link_mtu_known, link_address_known, link_alias_known;
    struct bond_observation *bond_observed; /* allocated only for kernel bonds */
    struct bridge_observation *bridge_observed;
    bool bond_refresh_pending;
    struct batadv_observation *batadv_observed;
    bool batadv_mesh_hint, batadv_refresh_pending;
    uint16_t offload_known, offload_enabled;
    bool offload_refresh_pending;
    uint8_t ethtool_params_pending;
    struct ethtool_param_observation *ethtool_params_observed[ET_PARAMS_COUNT];
    bool ovpn_mode_known;
    uint8_t ovpn_mode; /* actual kernel mode, not configured intent */
    struct macipvlan_observation *macipvlan_observed; /* allocated only for these kernel links */
    struct tunnel_observation *tunnel_observed; /* allocated only for kernel tunnels */
    struct overlay_observation *overlay_observed; /* allocated only for UDP overlays */
    struct tuntap_observation *tuntap_observed; /* allocated only for kernel tun/tap */
    struct can_observation *can_observed; /* allocated only for kernel CAN links */
    char *link_alias; /* NULL for known-empty or unknown; allocate only nonempty */
    struct observed_address *observed_addresses;
    uint32_t ipv4_revision, ipv6_revision; /* address-set changes only */
    uint32_t address_revision; /* WATCH change detection */
    struct observed_route *observed_routes;
    bool route_known;
    uint32_t route_epoch, route_revision;
    uint32_t default4_revision, default6_revision;
    uint32_t default_epoch; /* VRF context observation gaps */
    uint32_t vrf_ifindex, vrf_table; /* actual VRF, zero if none/unknown */
    bool vrf_context_unknown, vrf_member_hint, vrf_self_hint;
    uint32_t intent_revision; /* successful runtime REPLACE */
    bool bond_prepared;  /* configured bond pending bridge attachment */
    bool auto_latched;   /* auto-up already attempted this lifecycle */
    bool                activated;

    struct signal       *signals;
    struct require      *requires;
    struct node_feature *features;

    node_state_t        state;
    const struct action_ops *actions;
    fail_reason_t       fail_reason;

    /* Diagnostic for the failed action (positive errno; 0 = none). */
    int                 action_errno;
    const char         *action_operation;
    uint16_t            action_vid;
    const struct ip_address *action_address; /* points into address intent */
    const struct ip_route *action_route; /* points into route intent */

    /* ---- derived topology (single source of truth) ---- */
    struct node_topology topo;

    struct node         *next;
    char id[];
};

/*
 * Graph container
 */
struct graph {
    struct node *nodes;
    bool route_incomplete, route_resync, route_dumping;
    struct observed_vrf *observed_vrfs;
    bool vrf_cache_complete, vrf_cache_incomplete;
    bool address_incomplete; /* allocation failure during address observation */
    bool prepared; /* startup graph passed structural validation */
};

/* graph lifecycle */
struct graph *graph_create(void);
void graph_destroy(struct graph *g);

/* node management */
struct node *graph_add_node(struct graph *g,
                            const char *id,
                            node_kind_t kind);

int graph_del_node(struct graph *g, const char *id);

struct node *graph_find_node(struct graph *g, const char *id);

/* dependencies */
int graph_add_require(struct graph *g,
                      const char *node_id,
                      const char *require_id);

int graph_del_require(struct graph *g,
                      const char *node_id,
                      const char *require_id);

/* state control */
int graph_enable_node(struct graph *g, const char *id);
int graph_disable_node(struct graph *g, const char *id);

int graph_prepare(struct graph *g);
/* Takes ownership of candidate on success; on failure it remains detached. */
int graph_install_node(struct graph *g, struct node *candidate, struct node *old);
/* Validate/commit a private prefix whose final next points to g->nodes.
 * On failure the caller still owns that prefix; live nodes are unchanged. */
int graph_install_nodes(struct graph *g, struct node *first);

bool graph_state_machine(struct graph *g);

bool graph_evaluate(struct graph *g);

/* Update observed topology from a full RTNL link observation. */
bool graph_observe_link(struct node *n, unsigned int ifindex,
                        unsigned int master_ifindex);

/* Actual link attributes; never used as intent or activation conditions. */
bool graph_observe_link_attrs(struct node *n, const struct link_attrs *attrs);
bool graph_observe_batadv(struct node *n, const struct batadv_observation *obs);
bool graph_clear_link_attrs(struct node *n);
bool graph_observe_ethtool_params(struct node *n, enum ethtool_param_kind kind,
                                  const struct ethtool_param_observation *obs);
bool graph_observe_offload(struct node *n, uint16_t known, uint16_t enabled);
bool graph_observe_bridge(struct node *n, const struct bridge_observation *obs);
bool graph_observe_bond(struct node *n, const struct bond_observation *obs);
bool graph_observe_tunnel(struct node *n, const struct tunnel_observation *obs);
/* A negative mode clears the observation. */
bool graph_observe_can(struct node *n, const struct can_observation *obs);
bool graph_observe_ovpn(struct node *n, int mode);
bool graph_observe_tuntap(struct node *n, const struct tuntap_observation *obs);
bool graph_observe_overlay(struct node *n, const struct overlay_observation *obs);
bool graph_observe_macipvlan(struct node *n, const struct macipvlan_observation *obs);

struct explain graph_explain_node(struct graph *g, const char *id);

int graph_add_signal(struct graph *g,
                     const char *node_id,
                     const char *signal);

bool graph_set_signal(struct graph *g,
                     const char *node_id,
                     const char *signal,
                     bool value);

/* Withdraw a custom observation; retain any configured requirement. */
bool graph_unset_signal(struct graph *g, const char *node_id, const char *signal);

/* Forget all intent and observations, without kernel actions. */
int graph_flush(struct graph *g);

int graph_save_stream(struct graph *g, FILE *out);
int graph_save_json(struct graph *g, int fd);

void graph_materialize_topology(struct graph *g);

void graph_init_presence(struct graph *g);

#ifdef LNMGR_DEBUG
void graph_debug_dump(struct graph *g);
#endif

#endif /* LNMGR_GRAPH_H */