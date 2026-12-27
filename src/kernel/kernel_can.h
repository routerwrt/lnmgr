#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <linux/can/netlink.h>

/* Rates in bit/s, sample points in thousandths (0 = automatic).
 * Numeric fields and ctrlmode mask preserve omitted vs explicit zero/off. */
enum can_field {
    CF_BITRATE, CF_SAMPLE_POINT, CF_DBITRATE, CF_DSAMPLE_POINT,
    CF_RESTART_MS, CF_TERMINATION, CF_COUNT
};
#define CAN_FIELD(f) (1u << (f))
struct can_attrs {
    uint32_t values[CF_COUNT];
    uint16_t fields;
    uint32_t mask, flags;
};

/* Actual kernel kind, independent of configured node type. */
enum can_link_kind { CAN_LINK_NONE, CAN_LINK_PHYSICAL, CAN_LINK_VCAN, CAN_LINK_VXCAN };
struct can_observation {
    enum can_link_kind kind;
    struct can_attrs attrs;
    uint32_t state;
    bool state_known, berr_known, stats_known;
    struct can_berr_counter berr;
    struct can_device_stats stats;
};

struct rtattr;
int kernel_can_parse_linkinfo(const struct rtattr *info, struct can_observation *obs);

#define CAN_MODE_COUNT 9
extern const char *const can_field_names[CF_COUNT];
struct can_mode_desc { const char *name; uint32_t bit; };
extern const struct can_mode_desc can_modes[CAN_MODE_COUNT];

int kernel_can_configure(const char *name, const struct can_attrs *attrs);
