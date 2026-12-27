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

int kernel_can_configure(const char *name, const struct can_attrs *attrs);
