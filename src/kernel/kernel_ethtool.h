#pragma once

#include <stdint.h>

enum offload_field {
    OFF_GRO, OFF_GSO, OFF_TSO, OFF_LRO, OFF_RX, OFF_TX,
    OFF_RXVLAN, OFF_TXVLAN, OFF_SG, OFF_COUNT
};
#define OFF_BIT(f) (1u << (f))
#define OFF_MASK (OFF_BIT(OFF_COUNT) - 1u)

struct offload_attrs {
    uint16_t fields; /* configured or observed-known groups */
    uint16_t enabled;
};

/* The three device parameter groups are independent. Omitted values are
 * preserved from the driver's GET reply, including explicit zero counts. */
enum ethtool_param_kind {
    ET_PARAMS_CHANNELS, ET_PARAMS_RINGS, ET_PARAMS_PAUSE, ET_PARAMS_COUNT
};
#define ET_PARAMS_MASK ((1u << ET_PARAMS_COUNT) - 1u)
struct ethtool_param_observation {
    uint32_t value[4];
    uint32_t max[4];
};
struct ethtool_params {
    uint8_t fields;
    uint32_t value[4];
};
int kernel_ethtool_params_get(const char *name, enum ethtool_param_kind kind,
                              struct ethtool_param_observation *obs);
extern const char *const ethtool_param_names[ET_PARAMS_COUNT][4];
int kernel_ethtool_params_set(const char *name, enum ethtool_param_kind kind,
                              const struct ethtool_params *params);

extern const char *const offload_names[OFF_COUNT];
int kernel_ethtool_set(const char *name, const struct offload_attrs *attrs);
int kernel_ethtool_get(const char *name, struct offload_attrs *observed);
