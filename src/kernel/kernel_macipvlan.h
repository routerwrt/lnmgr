#pragma once

#include <stdbool.h>
#include <stdint.h>

struct macipvlan_attrs {
    uint32_t mode;
    uint16_t flags;
    bool mode_set;
    bool flags_set;
};

int kernel_macipvlan_create(const char *name, const char *parent, bool ipvlan,
                            const struct macipvlan_attrs *attrs);
