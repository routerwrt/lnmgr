#pragma once

#include <stdbool.h>
#include <stdint.h>

enum tuntap_field {
    TT_USER, TT_GROUP, TT_PI, TT_VNET_HDR, TT_MULTI_QUEUE
};
#define TT_FIELD(f) (1u << (f))

struct tuntap_attrs {
    uint32_t user, group;
    uint8_t fields, flags; /* presence and true boolean fields */
};

int kernel_tuntap_create(const char *name, bool tap, const struct tuntap_attrs *attrs);
