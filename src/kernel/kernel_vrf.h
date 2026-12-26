#pragma once

#include <stdbool.h>
#include <stdint.h>

bool kernel_vrf_table_valid(uint32_t table);
int kernel_vrf_create(const char *name, uint32_t table);
int kernel_vrf_add_port(const char *vrf, uint32_t table, const char *port);

/* Only facts supplied by the kernel, never configured defaults. */
struct vrf_link_info {
    bool is_vrf;
    bool vrf_slave;
    bool slave_kind_known;
    uint32_t table; /* zero = unknown */
};
struct rtattr;
int kernel_vrf_parse_linkinfo(const struct rtattr *info,
                              struct vrf_link_info *obs);
