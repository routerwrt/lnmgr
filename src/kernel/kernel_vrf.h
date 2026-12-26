#pragma once

#include <stdbool.h>
#include <stdint.h>

bool kernel_vrf_table_valid(uint32_t table);
int kernel_vrf_create(const char *name, uint32_t table);
int kernel_vrf_add_port(const char *vrf, uint32_t table, const char *port);
