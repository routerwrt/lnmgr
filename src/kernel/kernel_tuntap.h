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

/* Actual kernel state, not creation intent. Queue counts are optional:
 * Linux only exports them for multiqueue devices. */
enum tuntap_runtime_field {
    TT_PERSIST, TT_NUMQUEUES, TT_NUMDISABLED
};

struct tuntap_observation {
    struct tuntap_attrs attrs;
    uint32_t numqueues, numdisabled;
    uint8_t type; /* IFF_TUN or IFF_TAP; zero = unknown/not tun */
    uint8_t known;
    bool persist;
};

struct rtattr;
int kernel_tuntap_parse_linkinfo(const struct rtattr *info,
                                struct tuntap_observation *obs);
int kernel_tuntap_create(const char *name, bool tap, const struct tuntap_attrs *attrs);
