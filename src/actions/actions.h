#pragma once

#include "node.h"

typedef enum {
    ACTION_OK = 0,
    ACTION_FAIL,
} action_result_t;

/* Preserve a negative kernel/helper return without changing action policy.
 * operation must be a static string; vid 0 means no VLAN involved.
 */
action_result_t action_result(struct node *n, int ret,
                             const char *operation, uint16_t vid);

/* Apply optional link configuration after materialization, before UP. */
action_result_t action_link_attrs_activate(struct node *n);

/* Apply ethtool settings after link-specific activation, before addresses. */
action_result_t action_ethtool_params_activate(struct node *n);
action_result_t action_offload_activate(struct node *n);

/* Apply static local addresses after link-specific activation succeeds. */
action_result_t action_addresses_activate(struct node *n);
action_result_t action_routes_activate(struct node *n);

struct action_ops {
    node_kind_t kind;   /* authoritative discriminator */

    action_result_t (*materialize)(struct node *n);
    action_result_t (*activate)(struct node *n);
    void (*deactivate)(struct node *n);
};

const struct action_ops *
action_ops_for_kind(node_kind_t kind);
