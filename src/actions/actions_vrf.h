#pragma once

#include "actions/actions.h"

extern const struct action_ops action_vrf_ops;
action_result_t action_vrf_attach(struct node *n);
