#pragma once
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static inline bool nla_ok(const struct nlattr *nla, int rem)
{
    return rem >= (int)sizeof(*nla) &&
           nla->nla_len >= sizeof(*nla) &&
           nla->nla_len <= rem;
}

static inline struct nlattr *nla_next(const struct nlattr *nla, int *rem)
{
    int len = NLA_ALIGN(nla->nla_len);
    *rem -= len;
    return (struct nlattr *)((char *)nla + len);
}

static inline bool nla_read(const struct nlattr *nla, void *out, size_t size)
{
    if (nla->nla_len != NLA_HDRLEN + size)
        return false;
    memcpy(out, (const char *)nla + NLA_HDRLEN, size);
    return true;
}

/* Resolve and subscribe to a named kernel generic-netlink multicast group. */
int signal_genl_subscribe(const char *family, const char *group, uint16_t *id);
/* Optionally join a second group on the same socket. */
int signal_genl_subscribe_extra(const char *family, const char *group,
                                const char *extra, uint16_t *id);
