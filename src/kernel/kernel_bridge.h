// src/kernel/kernel_bridge.h
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Shared intent schema: only fields selected in mask are applied. */
enum bridge_param_kind { BR_PARAMS_BRIDGE, BR_PARAMS_PORT };
enum bridge_param_type {
    BR_PARAM_BOOL8, BR_PARAM_BOOL32, BR_PARAM_U16, BR_PARAM_U32,
    BR_PARAM_SECONDS
};
enum { BR_PARAM_PVID, BR_PARAM_BR_COUNT = 9, BR_PARAM_PORT_COUNT = 10 };
struct bridge_params {
    uint16_t mask;
    uint32_t value[BR_PARAM_PORT_COUNT];
};
struct bridge_param_spec {
    const char *name;
    uint16_t attr;
    uint8_t type;
    uint32_t max;
};
extern const struct bridge_param_spec bridge_param_specs[2][BR_PARAM_PORT_COUNT];
/* Actual RTNL state, separate from configured intent. Timers are raw
 * clock ticks until serialized; missing fields are explicitly unknown. */
struct bridge_observation {
    struct bridge_params params;
    enum bridge_param_kind kind;
    bool valid;
    bool vlan_filtering_known, vlan_filtering;
    bool state_known;
    uint8_t state;
};
struct rtattr;
int kernel_bridge_parse_data(const struct rtattr *data,
                             struct bridge_observation *obs);
int kernel_bridge_parse_linkinfo(const struct rtattr *info,
                                 struct bridge_observation *obs);
int kernel_bridge_params_set(const char *dev, enum bridge_param_kind kind,
                             const struct bridge_params *params);
int kernel_bridge_create_pvid(const char *br, bool vlan_filtering,
                              uint16_t pvid);

/* lifecycle */
int kernel_bridge_create(const char *br, bool vlan_filtering);
int kernel_bridge_delete(const char *br);

/* admin state */
int kernel_bridge_set_up(const char *br);

/* ports */
int kernel_bridge_add_port(const char *br, const char *port);
int kernel_bridge_del_port(const char *br, const char *port);

int kernel_bridge_vlan_add(const char *dev, uint16_t vid,
                           bool untagged, bool pvid, bool self);
int kernel_bridge_vlan_del(const char *dev, uint16_t vid, bool self);
