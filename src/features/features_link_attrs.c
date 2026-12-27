#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "config_helper.h"
#include "features/features_link_attrs.h"

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int mtu_parse(const char *js, const jsmntok_t *toks,
                     int *idx, struct node_tmp *n)
{
    int mtu;
    if (tok_int(js, &toks[*idx], &mtu) < 0 || mtu <= 0)
        return -EINVAL;
    struct feat_mtu *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_MTU;
    f->mtu = (uint32_t)mtu;
    node_tmp_add_feature(n, &f->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int address_parse(const char *js, const jsmntok_t *toks,
                         int *idx, struct node_tmp *n)
{
    const jsmntok_t *t = &toks[*idx];
    if (t->type != JSMN_STRING ||
        t->end - t->start != LINK_ADDRESS_SIZE * 3 - 1)
        return -EINVAL;
    const char *p = js + t->start;
    uint8_t address[LINK_ADDRESS_SIZE];
    for (size_t i = 0; i < sizeof(address); i++, p += 3) {
        int hi = hex_digit(p[0]), lo = hex_digit(p[1]);
        if (hi < 0 || lo < 0 || (i + 1 < sizeof(address) && p[2] != ':'))
            return -EINVAL;
        address[i] = (uint8_t)((hi << 4) | lo);
    }
    struct feat_link_address *f = calloc(1, sizeof(*f));
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_LINK_ADDRESS;
    memcpy(f->address, address, sizeof(address));
    node_tmp_add_feature(n, &f->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int alias_parse(const char *js, const jsmntok_t *toks,
                       int *idx, struct node_tmp *n)
{
    const jsmntok_t *t = &toks[*idx];
    if (t->type != JSMN_STRING || t->end < t->start ||
        t->end - t->start >= LINK_ALIAS_SIZE)
        return -EINVAL;
    size_t len = t->end - t->start;
    /* The shared config parser rejects escaped strings/control bytes.
     * Spaces and raw UTF-8 are fine. Empty alias explicitly clears it. */
    struct feat_alias *f = calloc(1, sizeof(*f) + len + 1);
    if (!f)
        return -ENOMEM;
    f->base.type = FEAT_ALIAS;
    memcpy(f->alias, js + t->start, len);
    node_tmp_add_feature(n, &f->base);
    *idx = tok_skip(toks, *idx);
    return 0;
}

static int attrs_validate(struct graph *g, struct node *n,
                          struct node_feature *f)
{
    (void)g;
    if (node_feature_find(n, f->type) != f ||
        (n->type != NODE_LINK && n->type != NODE_L2_AGGREGATE))
        return FAIL_TOPOLOGY;
    return 0;
}

const struct node_feature_ops feature_mtu_ops = {
    .type = FEAT_MTU, .name = "mtu",
    .parse = mtu_parse, .validate = attrs_validate,
};
const struct node_feature_ops feature_link_address_ops = {
    .type = FEAT_LINK_ADDRESS, .name = "address",
    .parse = address_parse, .validate = attrs_validate,
};
const struct node_feature_ops feature_alias_ops = {
    .type = FEAT_ALIAS, .name = "alias",
    .parse = alias_parse, .validate = attrs_validate,
};

bool feature_link_attrs_present(struct node *n)
{
    return node_feature_find(n, FEAT_MTU) ||
           node_feature_find(n, FEAT_LINK_ADDRESS) ||
           node_feature_find(n, FEAT_ALIAS);
}

void feature_link_attrs_save(struct node *n, FILE *out)
{
    const struct feat_mtu *mtu =
        (const struct feat_mtu *)node_feature_find(n, FEAT_MTU);
    const struct feat_link_address *address =
        (const struct feat_link_address *)node_feature_find(n, FEAT_LINK_ADDRESS);
    const struct feat_alias *alias =
        (const struct feat_alias *)node_feature_find(n, FEAT_ALIAS);
    if (mtu)
        fprintf(out, ", \"mtu\": %u", mtu->mtu);
    if (address) {
        fprintf(out, ", \"address\": \"");
        for (size_t i = 0; i < LINK_ADDRESS_SIZE; i++)
            fprintf(out, "%s%02x", i ? ":" : "", (unsigned int)address->address[i]);
        fprintf(out, "\"");
    }
    if (alias)
        fprintf(out, ", \"alias\": \"%s\"", alias->alias);
}
