#pragma once
#include "actions/actions.h"
extern const struct action_ops action_gre_ops, action_gretap_ops;
extern const struct action_ops action_ipip_ops, action_sit_ops;
extern const struct action_ops action_ip6gre_ops, action_ip6gretap_ops, action_ip6tnl_ops;
extern const struct action_ops action_vxlan_ops, action_geneve_ops;
extern const struct action_ops action_vti_ops, action_vti6_ops, action_xfrm_ops;
