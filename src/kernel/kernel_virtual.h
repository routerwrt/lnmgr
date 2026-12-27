#pragma once

#include <stdbool.h>

bool kernel_virtual_name_valid(const char *name);
/* Stable upstream OVPN rtnetlink ABI, also usable with older UAPI headers. */
enum lnmgr_ovpn_mode {
    LNMGR_OVPN_P2P = 0,
    LNMGR_OVPN_MP = 1
};
struct rtattr;
/* mode = -1 when absent/unknown, otherwise enum lnmgr_ovpn_mode. */
int kernel_ovpn_parse_linkinfo(const struct rtattr *info, int *mode);
int kernel_wireguard_create(const char *name);
int kernel_ovpn_create(const char *name, enum lnmgr_ovpn_mode mode);
int kernel_ifb_create(const char *name);
int kernel_dummy_create(const char *name);
int kernel_veth_create(const char *name, const char *peer);
int kernel_vcan_create(const char *name);
int kernel_vxcan_create(const char *name, const char *peer);
