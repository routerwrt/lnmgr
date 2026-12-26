#pragma once

#include <stdbool.h>

bool kernel_virtual_name_valid(const char *name);
int kernel_ifb_create(const char *name);
int kernel_dummy_create(const char *name);
int kernel_veth_create(const char *name, const char *peer);
