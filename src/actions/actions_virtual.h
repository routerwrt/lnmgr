#pragma once

#include "actions/actions.h"

extern const struct action_ops action_dummy_ops;
extern const struct action_ops action_veth_ops;
extern const struct action_ops action_tun_ops;
extern const struct action_ops action_tap_ops;
extern const struct action_ops action_ifb_ops;
extern const struct action_ops action_wireguard_ops;
extern const struct action_ops action_ovpn_ops;
extern const struct action_ops action_can_ops;
extern const struct action_ops action_vcan_ops;
extern const struct action_ops action_vxcan_ops;
action_result_t action_can_prepare(struct node *n);
