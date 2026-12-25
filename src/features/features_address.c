#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "graph.h"
#include "features/features_address.h"

static int parse_address(const char *js, const jsmntok_t *tok,
                         struct ip_address *addr)
{
    char buf[IP_ADDRESS_TEXT_SIZE];
    if (tok->type != JSMN_STRING || tok->end <= tok->start ||
        (size_t)(tok->end - tok->start) >= sizeof(buf))
        return -EINVAL;
    tok_strncpy(js, tok, buf, sizeof(buf));

    char *prefix = strchr(buf, '/');
    if (!prefix)
        return -EINVAL;
    *prefix++ = 0;

    unsigned int max;
    if (inet_pton(AF_INET, buf, addr->bytes) == 1) {
        addr->family = AF_INET;
        max = 32;
    } else if (inet_pton(AF_INET6, buf, addr->bytes) == 1) {
        addr->family = AF_INET6;
        max = 128;
    } else {
        return -EINVAL;
    }

    if (!*prefix)
        return -EINVAL;
    unsigned int n = 0;
    for (; *prefix; prefix++) {
        if (*prefix < '0' || *prefix > '9')
            return -EINVAL;
        n = n * 10 + (unsigned int)(*prefix - '0');
        if (n > max)
            return -EINVAL;
    }
    addr->prefixlen = n;
    return 0;
}

static int addresses_parse(const char *js, const jsmntok_t *toks,
                           int *idx, struct node_tmp *n)
{
    const jsmntok_t *a = &toks[*idx];
    if (a->type != JSMN_ARRAY || a->size < 0)
        return -EINVAL;

    /* Configuration is already bounded by the JSON token buffer. */
    struct feat_addresses *f = calloc(1, sizeof(*f) +
                                       a->size * sizeof(f->addresses[0]));
    if (!f)
        return -ENOMEM;

    f->base.type = FEAT_ADDRESSES;
    f->count = a->size;
    int i = *idx + 1;
    for (unsigned int j = 0; j < f->count; j++) {
        if (parse_address(js, &toks[i++], &f->addresses[j]) < 0)
            goto invalid;
        for (unsigned int k = 0; k < j; k++) {
            if (!memcmp(&f->addresses[k], &f->addresses[j],
                        sizeof(f->addresses[j])))
                goto invalid;
        }
    }

    node_tmp_add_feature(n, &f->base);
    *idx = i;
    return 0;

invalid:
    free(f);
    return -EINVAL;
}

static int addresses_validate(struct graph *g, struct node *n,
                              struct node_feature *f)
{
    (void)g;
    if (node_feature_find(n, FEAT_ADDRESSES) != f ||
        (n->type != NODE_LINK && n->type != NODE_L2_AGGREGATE))
        return FAIL_TOPOLOGY;

    return 0;
}

const struct node_feature_ops feature_address_ops = {
    .type = FEAT_ADDRESSES,
    .name = "addresses",
    .parse = addresses_parse,
    .validate = addresses_validate,
};
