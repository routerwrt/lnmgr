#pragma once

#include <stdbool.h>
#include <stdint.h>

#define LINK_ADDRESS_SIZE 6
#define LINK_ALIAS_SIZE 256 /* Linux IFALIASZ, including terminating NUL */

struct link_attrs {
    uint32_t mtu;
    bool mtu_known;
    uint8_t address[LINK_ADDRESS_SIZE];
    bool address_known;
    char alias[LINK_ALIAS_SIZE];
};

struct rtattr;
int kernel_link_parse_attr(struct link_attrs *attrs, const struct rtattr *a);
int kernel_link_get_attrs(int index, struct link_attrs *attrs);
int kernel_link_set_mtu(int index, uint32_t mtu);
int kernel_link_set_address(int index, const uint8_t address[LINK_ADDRESS_SIZE]);
int kernel_link_set_alias(int index, const char *alias);
