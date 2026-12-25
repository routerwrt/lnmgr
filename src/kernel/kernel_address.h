#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <arpa/inet.h>

/* Local address and prefix only; no routing or peer-address policy. */
struct ip_address {
    uint8_t family;
    uint8_t prefixlen;
    uint8_t bytes[16];
};

#define IP_ADDRESS_TEXT_SIZE (INET6_ADDRSTRLEN + sizeof("/128"))

int ip_address_parse(const char *text, struct ip_address *addr, bool require_prefix);
int ip_address_format(const struct ip_address *addr, char *buf, size_t len);
int kernel_address_add(const char *ifname, const struct ip_address *addr);
