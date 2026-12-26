#pragma once

#include <stdint.h>

enum bond_option {
    BOND_MODE,
    BOND_MIIMON,
    BOND_XMIT_HASH_POLICY,
    BOND_LACP_RATE,
    BOND_MIN_LINKS,
    BOND_OPTION_COUNT
};

/* Only explicitly configured values are applied or compared on adoption. */
struct bond_attrs {
    unsigned int mask;
    uint32_t value[BOND_OPTION_COUNT];
};

int kernel_bond_create(const char *name, const struct bond_attrs *attrs);
int kernel_bond_add_port(const char *bond, const char *port);
