// src/kernel/kernel_bridge.h
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* lifecycle */
int kernel_bridge_create(const char *br, bool vlan_filtering);
int kernel_bridge_delete(const char *br);

/* admin state */
int kernel_bridge_set_up(const char *br);

/* ports */
int kernel_bridge_add_port(const char *br, const char *port);
int kernel_bridge_del_port(const char *br, const char *port);

int kernel_bridge_vlan_add(const char *dev, uint16_t vid,
                           bool untagged, bool pvid, bool self);
int kernel_bridge_vlan_del(const char *dev, uint16_t vid, bool self);
