#pragma once

#include <stdbool.h>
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

/* Runtime state, independent of configured bond_attrs. Mask bits identify
 * attributes actually supplied by the kernel, including explicit zeroes. */
enum bond_ad_field {
    BOND_AD_AGGREGATOR,
    BOND_AD_NUM_PORTS,
    BOND_AD_ACTOR_KEY,
    BOND_AD_PARTNER_KEY,
    BOND_AD_PARTNER_MAC,
    BOND_AD_FIELD_COUNT
};

struct bond_observation {
    bool is_bond;
    struct bond_attrs attrs;
    bool active_slave_known;
    uint32_t active_slave_ifindex;
    char active_slave[16]; /* Linux IF_NAMESIZE, including NUL */
    unsigned int ad_mask;
    uint16_t ad_value[BOND_AD_PARTNER_MAC];
    uint8_t ad_partner_mac[6];
};

struct rtattr;
int kernel_bond_parse_linkinfo(const struct rtattr *info,
                              struct bond_observation *obs);
int kernel_bond_get_observation(int index, struct bond_observation *obs);
void kernel_bond_resolve_active(struct bond_observation *obs);
