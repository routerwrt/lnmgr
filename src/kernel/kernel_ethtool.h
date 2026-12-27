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

extern const char *const offload_names[OFF_COUNT];
int kernel_ethtool_set(const char *name, const struct offload_attrs *attrs);
int kernel_ethtool_get(const char *name, struct offload_attrs *observed);
