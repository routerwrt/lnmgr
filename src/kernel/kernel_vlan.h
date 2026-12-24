#pragma once

#include <stdint.h>

int kernel_vlan_create(const char *name, const char *parent, uint16_t vid);
