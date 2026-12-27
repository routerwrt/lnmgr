#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <linux/rtnetlink.h>

enum batadv_option {
    BAT_ROUTING_ALGO, BAT_ORIG_INTERVAL, BAT_HOP_PENALTY,
    BAT_AGGREGATION, BAT_FRAGMENTATION, BAT_BONDING, BAT_BLA, BAT_DAT,
    BAT_MULTICAST_FORCEFLOOD, BAT_MULTICAST_FANOUT, BAT_AP_ISOLATION,
    BAT_HARD_HOP_PENALTY, BAT_ELP_INTERVAL, BAT_THROUGHPUT_OVERRIDE,
    BAT_OPTION_COUNT
};
struct batadv_attrs {
    uint32_t mask;
    uint32_t value[BAT_OPTION_COUNT];
};
struct batadv_observation {
    struct batadv_attrs attrs;
    uint32_t mesh_ifindex, hard_ifindex;
    bool active;
};
bool kernel_batadv_linkinfo(const struct rtattr *info);
bool kernel_batadv_is_mesh(uint32_t index);
int kernel_batadv_get(uint32_t mesh, uint32_t hard,
                      struct batadv_observation *obs);
const char *batadv_algo_name(uint32_t value);
int kernel_batadv_create(const char *name, const struct batadv_attrs *attrs);
int kernel_batadv_attach(const char *mesh, const char *hardif,
                         const struct batadv_attrs *attrs);
