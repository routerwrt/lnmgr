#pragma once

#include "node.h"

typedef enum {
    ACTION_OK = 0,
    ACTION_FAIL,
} action_result_t;

struct action_ops {
    node_kind_t kind;   /* authoritative discriminator */

    action_result_t (*materialize)(struct node *n);
    action_result_t (*activate)(struct node *n);
    void (*deactivate)(struct node *n);
};

const struct action_ops *
action_ops_for_kind(node_kind_t kind);
